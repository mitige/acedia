#![forbid(unsafe_code)]
//! Updates only a pre-existing, task-owned finding. Evidence comes from the
//! sealed store, never from the proposed text or the live capture service.

use super::{HandlerOutput, ToolContext, ToolError, ToolRuntime, bindings, graph, write};
use acedia_core::{Finding, Id, NodeKind, VerificationStatus, Workspace, evidence::assess_quotes};
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::sync::Arc;

struct Proposal<'a> {
    node: Id,
    body: &'a str,
    version: Option<i64>,
    level: u8,
    quotes: Vec<String>,
}

impl<'a> Proposal<'a> {
    fn parse(args: &'a Value) -> Result<Self, ToolError> {
        // In particular reject expected_version (the binding argument) rather
        // than silently treating such a write as unconditional.
        if !args.as_object().is_some_and(|object| {
            object.keys().all(|key| {
                matches!(
                    key.as_str(),
                    "finding_id" | "report" | "evidence_version" | "poe_level" | "evidence_quotes"
                )
            })
        }) {
            return Err(ToolError::InvalidInput("unknown report argument".into()));
        }
        let node = graph::required_id(args, "finding_id")?;
        let body = args
            .get("report")
            .and_then(Value::as_str)
            .filter(|body| !body.contains('\0'))
            .ok_or_else(|| {
                ToolError::InvalidInput("report must be a markdown string without nul".into())
            })?;
        let version = args
            .get("evidence_version")
            .map(|v| {
                v.as_i64().filter(|n| *n >= 0).ok_or_else(|| {
                    ToolError::InvalidInput(
                        "evidence_version must be a nonnegative 64-bit integer".into(),
                    )
                })
            })
            .transpose()?;
        let level = match args.get("poe_level") {
            None => 0,
            Some(v) => v.as_u64().filter(|n| *n <= 4).ok_or_else(|| {
                ToolError::InvalidInput("poe_level must be an integer from 0 to 4".into())
            })? as u8,
        };
        let quotes = write::quote_list(args.get("evidence_quotes"))?;
        Ok(Self {
            node,
            body,
            version,
            level,
            quotes,
        })
    }
}

fn owner(workspace: &Workspace, task: Id, node: Id) -> Result<&Finding, ToolError> {
    let invalid =
        || ToolError::InvalidInput("finding_id must name one finding node of this task".into());
    if node.is_nil()
        || workspace.findings.contains_key(&node)
        || !workspace.nodes.get(&node).is_some_and(|row| {
            row.id == node && row.task_id == task && row.kind == NodeKind::Finding
        })
    {
        return Err(invalid());
    }
    let mut matches = workspace
        .findings
        .iter()
        .filter(|(_, row)| row.node_id == node);
    let (key, finding) = matches.next().ok_or_else(invalid)?;
    if matches.next().is_some() || workspace.standalone_finding(task, *key).is_none() {
        return Err(invalid());
    }
    Ok(finding)
}

impl ToolRuntime {
    /// Associate report writes with the application's workspace revision. A
    /// successful receipt must not precede the save it describes.
    pub fn with_report_target(mut self, id: &'static str, revision: Arc<Mutex<u64>>) -> Self {
        self.report_target = Some((id, revision));
        self
    }

    pub(crate) fn report_reference(args: &Value) -> Value {
        json!({
            "finding_id": graph::required_id(args, "finding_id").ok(),
            "evidence_version": args.get("evidence_version").and_then(Value::as_u64),
        })
    }

    pub(super) fn update_finding_report(
        &self,
        ctx: &ToolContext,
        args: &Value,
    ) -> Result<HandlerOutput, ToolError> {
        let p = Proposal::parse(args)?;
        let mut current = self.workspace.write();
        Self::check_context(&current, ctx)?;
        let original = owner(&current, ctx.task_id, p.node)?;
        let version = i64::try_from(original.evidence_version)
            .map_err(|_| ToolError::Failed("evidence version exhausted".into()))?;
        if p.version.is_some_and(|expected| expected != version) {
            return Err(ToolError::Failed(
                "traffic evidence has changed; review the new version before replacing the report"
                    .into(),
            ));
        }
        let mut finding = original.clone();
        finding.report = p.body.to_owned();
        finding.report_evidence_version = p.version.unwrap_or(if version == 0 { 0 } else { -1 });
        finding.report_quotes = Some(p.quotes);
        finding.poe = p.level;
        let (assessment, note) = match bindings::load(self, &finding) {
            Ok(records) => assess_quotes(&finding, &records),
            Err(_) => (
                VerificationStatus::NotAssessed,
                "evidence body unreadable or binding inconsistent",
            ),
        };
        finding.verification_status = assessment;
        finding.verification_note = note.to_owned();
        let result = json!({
            "finding_id": finding.id, "finding_node_id": p.node, "report_bytes": p.body.len(),
            "evidence_version": version, "report_evidence_version": finding.report_evidence_version,
            "report_stale": finding.report_stale(), "poe_level": p.level,
            "verification_status": assessment, "verification_note": note,
            "warning": (assessment != VerificationStatus::Verified).then_some("the finding is not verified"),
        });
        // The claim may have expired while reading evidence. The write lock
        // prevents a concurrent append or task edit between check and save.
        Self::check_context(&current, ctx)?;
        let mut next = current.clone();
        let id = finding.id;
        next.findings.insert(id, finding);
        next.activity(
            Some(ctx.task_id),
            &ctx.actor(),
            "finding_report_updated",
            &id.to_string(),
        );
        if let Some((workspace, revision)) = &self.report_target {
            let database = self.database.as_ref().ok_or(ToolError::ReportPublication)?;
            let mut rev = revision.lock();
            *rev = database
                .save_workspace_at(workspace, &next, *rev, "runtime", "finding_report_updated")
                .map_err(|_| ToolError::ReportPublication)?;
        }
        *current = next;
        Ok(HandlerOutput::changed(result))
    }
}
