#![forbid(unsafe_code)]
//! the nuclei stage of a task. one bounded scan covers every in-scope target
//! of a batch, its requests pass through the task's recording proxy, and the
//! matches enter the same scope-checked ingest as any other scanner output.
//!
//! what keeps a repeated scan cheap:
//! - targets are normalized to lowercase and deduplicated, so one process
//!   covers a batch instead of one process per target;
//! - a target that a completed scan already covered with the same template
//!   selection inside a day is skipped, unless the caller asks for a rescan.
//!   a large asset list is therefore scanned in successive batches without
//!   hitting clean hosts again;
//! - a clean target gets a `no_issue_found` coverage entry, so it leaves the
//!   planner's untested list without another intent.
//!
//! a scanner match is third-party intelligence. nothing here reports a
//! finding: the worker still has to prove a match with a recorded request.

use super::exec::task_of;
use super::graph::text;
use super::ingest;
use super::{HandlerOutput, NucleiConfig, ToolContext, ToolError, ToolRuntime};
use acedia_core::guard::{GateDecision, evaluate_scope, scope_host};
use acedia_core::model::{
    CoverageEntry, CoverageOutcome, EdgeKind, ExplorationNode, NodeKind, Workspace, now,
};
use acedia_core::{Id, Task};
use acedia_net::ExecutionRequest;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::Duration;

const MAX_TARGETS: usize = 64;
const MAX_TARGET_CHARS: usize = 2048;
const MAX_OUTPUT: u64 = 64 * 1024 * 1024;
/// a completed scan covers a target for one day.
const MEMO_SECS: i64 = 24 * 60 * 60;
const SCAN_TITLE: &str = "nuclei scan: ";
/// dos and fuzz templates have no place in an unattended scan.
const EXCLUDED_TAGS: &str = "dos,fuzz";

/// the capabilities a network scanner needs, checked before any target is
/// read. each missing one is named; none is implied by the others.
fn prepared(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
) -> Result<(NucleiConfig, PathBuf, String), ToolError> {
    match runtime.execution() {
        acedia_net::ExecutionBackend::Disabled => {
            return Err(ToolError::Capability(
                "agent execution is disabled until the operator selects an execution backend"
                    .into(),
            ));
        }
        // the bubblewrap backend has no network namespace that reaches only
        // the recording proxy, so a scanner there could not reach any target.
        acedia_net::ExecutionBackend::Bubblewrap { .. } => {
            return Err(ToolError::Capability(
                "a network scanner needs the local development backend".into(),
            ));
        }
        acedia_net::ExecutionBackend::LocalDevelopmentOnly => {}
    }
    if runtime.traffic.is_none() {
        return Err(ToolError::Capability("traffic capture".into()));
    }
    let config = runtime.nuclei_config().ok_or_else(|| {
        ToolError::Capability(
            "nuclei is not configured; the operator must name the installed program and templates"
                .into(),
        )
    })?;
    config.validate().map_err(ToolError::Capability)?;
    let cwd = super::exec::task_dir(runtime, ctx)?;
    let proxy = runtime
        .proxy_link
        .as_ref()
        .and_then(|link| link.url_for(ctx.task_id))
        .ok_or_else(|| {
            ToolError::Capability(
                "capture is not running; start the recording proxy before a network scanner".into(),
            )
        })?;
    Ok((config, cwd, proxy))
}

/// one scan target: an http or https url, or a bare host or host:port.
/// credentials, paths without a scheme, other schemes and whitespace are
/// refused rather than silently rewritten.
fn normalize_target(raw: &str) -> Result<String, ToolError> {
    let target = raw.trim().to_lowercase();
    if target.is_empty() {
        return Err(ToolError::InvalidInput(
            "a scan target must not be empty".into(),
        ));
    }
    if target.len() > MAX_TARGET_CHARS
        || target
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
    {
        return Err(ToolError::InvalidInput(
            "each scan target is one url or host of at most 2048 characters".into(),
        ));
    }
    if target.contains('@') {
        return Err(ToolError::InvalidInput(
            "scan targets may not carry credentials; seal them with save_task_credential".into(),
        ));
    }
    match target.split_once("://") {
        Some(("http" | "https", _)) => {}
        Some(_) => {
            return Err(ToolError::InvalidInput(
                "scan targets use http or https".into(),
            ));
        }
        None if target.contains('/') => {
            return Err(ToolError::InvalidInput(
                "a scan target with a path needs its http or https scheme".into(),
            ));
        }
        None => {}
    }
    let host = scope_host(&target)
        .filter(|host| !host.is_empty())
        .ok_or_else(|| ToolError::InvalidInput("a scan target must name a host".into()))?;
    // management and metadata addresses are never contacted, whatever a
    // scope rule says. the proxy refuses them again at dial time.
    // loopback and private ranges stay allowed by an explicit scope rule.
    if host
        .parse::<std::net::IpAddr>()
        .is_ok_and(acedia_net::egress::forbidden_management_ip)
    {
        return Err(ToolError::Denied(
            "management and metadata addresses are never scanned".into(),
        ));
    }
    Ok(target)
}

/// targets the operator declared or an earlier observation recorded for
/// this task's company. they are candidates only: scope is checked next.
fn company_assets(workspace: &Workspace, task: &Task) -> Vec<String> {
    workspace
        .assets
        .values()
        .filter(|asset| asset.company_id == task.company_id)
        .map(|asset| asset.value.clone())
        .collect()
}

struct Selection {
    severity: Option<String>,
    tags: Option<String>,
}

impl Selection {
    /// a comma list of lowercase words: it becomes one literal argument, so
    /// nothing but letters, digits, commas, dashes and underscores passes.
    fn parse(args: &Value, key: &str) -> Result<Option<String>, ToolError> {
        let Some(value) = text(args, key) else {
            return Ok(None);
        };
        let valid = value.len() <= 64
            && value
                .chars()
                .next()
                .is_some_and(|character| character.is_ascii_alphanumeric())
            && value.chars().all(|character| {
                character.is_ascii_lowercase()
                    || character.is_ascii_digit()
                    || matches!(character, ',' | '-' | '_')
            })
            && !value.starts_with(',')
            && !value.ends_with(',')
            && !value.contains(",,");
        if !valid {
            return Err(ToolError::InvalidInput(format!(
                "{key} is a comma list of lowercase template words"
            )));
        }
        Ok(Some(value.to_owned()))
    }

    /// the memo key: targets scanned with another selection are not covered
    /// by an earlier scan.
    fn label(&self) -> String {
        format!(
            "severity:{};tags:{}",
            self.severity.as_deref().unwrap_or("-"),
            self.tags.as_deref().unwrap_or("-")
        )
    }
}

/// targets of completed scans, with the time each was last covered.
fn scan_memo(workspace: &Workspace, task: Id) -> BTreeMap<(String, String), i64> {
    let mut memo = BTreeMap::new();
    for node in workspace
        .nodes
        .values()
        .filter(|node| node.task_id == task && node.kind == NodeKind::Fact)
        .filter(|node| node.title.starts_with(SCAN_TITLE) && node.body.len() <= 256 * 1024)
        .take(512)
    {
        let Ok(fields) = serde_json::from_str::<BTreeMap<String, Value>>(&node.body) else {
            continue;
        };
        if fields.get("complete").and_then(Value::as_bool) != Some(true) {
            continue;
        }
        let (Some(selection), Some(targets)) = (
            fields.get("selection").and_then(Value::as_str),
            fields.get("targets").and_then(Value::as_array),
        ) else {
            continue;
        };
        for target in targets.iter().filter_map(Value::as_str) {
            memo.entry((target.to_owned(), selection.to_owned()))
                .and_modify(|seen: &mut i64| *seen = (*seen).max(node.created_at))
                .or_insert(node.created_at);
        }
    }
    memo
}

/// the company asset a scanned target refers to, by exact value or by host.
fn asset_for(workspace: &Workspace, company: Id, target: &str) -> Option<Id> {
    let host = scope_host(target)?;
    workspace
        .assets
        .values()
        .filter(|asset| asset.company_id == company)
        .find(|asset| {
            asset.value == target || scope_host(&asset.value).is_some_and(|value| value == host)
        })
        .map(|asset| asset.id)
}

fn matches_by_severity(items: &[Value]) -> BTreeMap<String, usize> {
    let mut by_severity = BTreeMap::new();
    for item in items {
        let severity = item
            .get("severity")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned();
        *by_severity.entry(severity).or_insert(0) += 1;
    }
    by_severity
}

/// a bounded, control-free line of scanner diagnostics.
fn diagnostic(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .chars()
        .filter(|character| !character.is_control() || *character == '\n')
        .take(2000)
        .collect()
}

pub(crate) async fn nuclei_scan(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let (config, cwd, proxy) = prepared(runtime, ctx)?;
    let task = task_of(runtime, ctx)?;
    let company = {
        let workspace = runtime.workspace.read();
        workspace
            .companies
            .get(&task.company_id)
            .filter(|company| company.id == task.company_id)
            .cloned()
            .ok_or_else(|| ToolError::NotAuthorized("missing company".into()))?
    };
    let selection = Selection {
        severity: Selection::parse(args, "severity")?,
        tags: Selection::parse(args, "tags")?,
    };
    let use_assets = args.get("assets").and_then(Value::as_bool).unwrap_or(false);
    let rescan = args.get("rescan").and_then(Value::as_bool).unwrap_or(false);
    let explicit: Vec<String> = match args.get("targets") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) if items.len() <= MAX_TARGETS => items
            .iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| ToolError::InvalidInput("targets must be strings".into()))
            })
            .collect::<Result<_, _>>()?,
        Some(_) => {
            return Err(ToolError::InvalidInput(format!(
                "targets must be a list of at most {MAX_TARGETS} strings"
            )));
        }
    };
    if explicit.is_empty() && !use_assets {
        return Err(ToolError::InvalidInput(
            "pass targets or assets: true".into(),
        ));
    }

    // deduplicate before the scope gate so one host is refused once. an
    // explicit target that is not a target is an error; a recorded asset
    // with an unusable value is skipped.
    let mut candidates = Vec::new();
    let mut seen = BTreeSet::new();
    let observed = if use_assets {
        company_assets(&runtime.workspace.read(), &task)
    } else {
        Vec::new()
    };
    for raw in &explicit {
        let target = normalize_target(raw)?;
        if seen.insert(target.clone()) {
            candidates.push(target);
        }
    }
    for raw in &observed {
        if let Ok(target) = normalize_target(raw)
            && seen.insert(target.clone())
        {
            candidates.push(target);
        }
    }
    candidates.sort();
    candidates.dedup();
    let (mut refused, mut unapproved, mut scoped) = (Vec::new(), Vec::new(), Vec::new());
    for target in &candidates {
        let host = scope_host(target).expect("normalized target has a host");
        // only an explicit allow rule that no deny rule overrides grants a
        // scan. an undeclared host needs an operator approval, not a scan.
        let denied = evaluate_scope(&company.scope, &host, true) == GateDecision::Deny;
        match (evaluate_scope(&task.scope, target, true), denied) {
            (GateDecision::Allow, false) => scoped.push(target.clone()),
            (GateDecision::Ask, false) => unapproved.push(target.clone()),
            _ => refused.push(target.clone()),
        }
    }
    let label = selection.label();
    let clock = now();
    let (mut skipped, mut batch) = (Vec::new(), Vec::new());
    {
        let workspace = runtime.workspace.read();
        let memo = scan_memo(&workspace, ctx.task_id);
        for target in scoped {
            let covered = !rescan
                && memo
                    .get(&(target.clone(), label.clone()))
                    .is_some_and(|at| clock.saturating_sub(*at) < MEMO_SECS);
            if covered {
                skipped.push(target);
            } else if batch.len() < MAX_TARGETS {
                batch.push(target);
            }
        }
    }
    if batch.is_empty() {
        return Ok(HandlerOutput::untrusted(json!({
            "targets": [],
            "skipped_recent": skipped,
            "out_of_scope": refused,
            "needs_approval": unapproved,
            "complete": false,
            "note": "nothing to scan: every in-scope target was covered by a completed scan with this selection within a day. pass rescan: true to scan again",
        })));
    }

    // an operator deny rule for the scanner is honored, written against the
    // program name as any other command rule is. no other rule can grant a
    // scan: the configured program, an authorized task and an explicit scope
    // rule already did.
    let guard = acedia_core::Guard {
        rules: runtime.rules.read().clone(),
        turbo: false,
    };
    let program = config
        .program
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let scanned = format!("\"{program}\" -jsonl -silent");
    // the decision on the scan is kept with the decisions on commands.
    if guard.intercept("nuclei", &scanned) == acedia_core::guard::InterceptDecision::DenyByRule {
        let reason = "an intercept rule denies the nuclei scanner";
        runtime.record_decision(
            ctx,
            "nuclei",
            acedia_core::guard::AuditAction::Block,
            reason,
            &scanned,
        );
        return Err(ToolError::Denied(reason.into()));
    }
    runtime.record_decision(
        ctx,
        "nuclei",
        acedia_core::guard::AuditAction::Allow,
        "",
        &scanned,
    );

    let stem = format!("nuclei-{}", Id::new_v4());
    let list = cwd.join(format!("{stem}-targets.txt"));
    std::fs::write(&list, batch.join("\n"))
        .map_err(|error| ToolError::Failed(format!("could not write the target list: {error}")))?;
    let output = cwd.join(format!("{stem}.jsonl"));
    // the program path is one argument: a path may contain spaces.
    let mut argv = vec![config.program.display().to_string()];
    for flag in [
        "-jsonl",
        "-silent",
        "-nc",
        // no update check and no out-of-band callback server: the scan
        // talks to its targets only.
        "-duc",
        "-no-interactsh",
        "-etags",
        EXCLUDED_TAGS,
        "-l",
    ] {
        argv.push(flag.to_owned());
    }
    argv.push(list.display().to_string());
    argv.push("-o".into());
    argv.push(output.display().to_string());
    argv.push("-t".into());
    argv.push(config.templates.display().to_string());
    argv.push("-rl".into());
    argv.push(config.rate_limit.to_string());
    argv.push("-c".into());
    argv.push(config.concurrency.to_string());
    for (flag, value) in [
        ("-severity", &selection.severity),
        ("-tags", &selection.tags),
    ] {
        if let Some(value) = value {
            argv.push(flag.to_owned());
            argv.push(value.clone());
        }
    }
    let development = matches!(
        runtime.execution(),
        acedia_net::ExecutionBackend::LocalDevelopmentOnly
    );
    let timeout = Duration::from_secs(
        args.get("timeout_secs")
            .and_then(Value::as_u64)
            .unwrap_or(600)
            .clamp(1, 600),
    )
    .min(runtime.limits.bash_timeout);
    let mut environment = BTreeMap::new();
    environment.insert(
        "PATH".to_owned(),
        if development {
            std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into())
        } else {
            "/usr/local/bin:/usr/bin:/bin".into()
        },
    );
    environment.insert("HOME".to_owned(), cwd.display().to_string());
    environment.insert("LANG".to_owned(), "C.UTF-8".to_owned());
    let result = runtime
        .execution()
        .execute(&ExecutionRequest {
            argv,
            cwd,
            environment,
            timeout_ms: timeout.as_millis() as u64,
            allow_network: true,
            proxy: Some(proxy),
            socks_proxy: None,
        })
        .await
        .map_err(|error| ToolError::Failed(error.to_string()))?;
    let _ = std::fs::remove_file(&list);
    let complete = !result.timed_out && result.status == Some(0);
    runtime.workspace.write().activity(
        Some(ctx.task_id),
        &ctx.actor(),
        "nuclei_scan",
        &format!("{} targets, status {:?}", batch.len(), result.status),
    );

    // the output is scanner data. it goes through the shared ingest, which
    // scope-checks every match again: a redirect can name another host. an
    // empty output from a completed scan is a clean result, not an error.
    let size = std::fs::metadata(&output).map_or(0, |metadata| metadata.len());
    let unreadable = size > MAX_OUTPUT;
    let ingested = if size == 0 {
        None
    } else if unreadable {
        Some(Err(ToolError::Failed(format!(
            "the scanner output is {size} bytes, above the 64 MiB ingest limit; it stays in the task workspace"
        ))))
    } else {
        Some(ingest::ingest(
            runtime,
            ctx,
            &json!({"path": format!("{stem}.jsonl"), "format": "nuclei-jsonl"}),
            Some("nuclei-jsonl"),
        ))
    };
    let (mut fact_id, records, out_of_scope_matches) = match &ingested {
        Some(Ok(output)) => (
            output.value["fact_id"]
                .as_str()
                .and_then(|raw| raw.parse::<Id>().ok())
                .unwrap_or_default(),
            output.value["records"].as_u64().unwrap_or(0),
            output.value["out_of_scope"].as_u64().unwrap_or(0),
        ),
        _ => (Id::nil(), 0, 0),
    };
    let items: Vec<Value>;
    let mut clean = 0;
    {
        let mut workspace = runtime.workspace.write();
        if fact_id == Id::nil() {
            let node = ExplorationNode::new(
                ctx.task_id,
                NodeKind::Fact,
                format!("{SCAN_TITLE}0 matches on {} targets", batch.len()),
                "{}",
            );
            fact_id = node.id;
            let _ = workspace.insert_node(node);
            if let Some(intent) = ctx.intent_id {
                let _ = workspace.connect(intent, fact_id, EdgeKind::Yields);
            }
        }
        // the ingest keeps the matched items in the fact body, and leaves
        // out a match whose host is outside the task: a redirect can move a
        // match to a host the scan never targeted.
        let mut fields = workspace
            .nodes
            .get(&fact_id)
            .and_then(|node| serde_json::from_str::<BTreeMap<String, Value>>(&node.body).ok())
            .unwrap_or_default();
        items = fields
            .get("items")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        // the scan fact carries the memo.
        if let Some(node) = workspace.nodes.get_mut(&fact_id) {
            node.title = format!(
                "{SCAN_TITLE}{} matches on {} targets",
                items.len(),
                batch.len()
            );
            fields.insert("kind".into(), json!("nuclei_scan"));
            fields.insert("complete".into(), json!(complete));
            fields.insert("selection".into(), json!(label));
            fields.insert("targets".into(), json!(batch));
            fields.insert("skipped_recent".into(), json!(skipped));
            fields.insert("out_of_scope_targets".into(), json!(refused));
            fields.insert("out_of_scope_matches".into(), json!(out_of_scope_matches));
            fields.insert("output_file".into(), json!(format!("{stem}.jsonl")));
            node.body = Value::Object(fields.into_iter().collect()).to_string();
        }
        let matched: BTreeSet<String> = items
            .iter()
            .filter_map(|item| item.get("target").and_then(Value::as_str))
            .filter_map(scope_host)
            .collect();
        // coverage: a clean target leaves the untested list; a match stays
        // open as a follow-up until a worker verifies it. an incomplete
        // scan, or one whose output was too large to read, proves nothing
        // about a target it did not flag.
        for target in &batch {
            let Some(asset) = asset_for(&workspace, company.id, target) else {
                continue;
            };
            let hit = scope_host(target).is_some_and(|host| matched.contains(&host));
            if !hit && !(complete && !unreadable) {
                continue;
            }
            workspace.record_coverage(CoverageEntry {
                id: Id::new_v4(),
                task_id: ctx.task_id,
                asset_id: asset,
                node_id: fact_id,
                outcome: if hit {
                    CoverageOutcome::FollowUp
                } else {
                    CoverageOutcome::NoIssueFound
                },
                reason: if hit {
                    "scanner match: verify with a recorded request".into()
                } else {
                    "nuclei template scan without a match".into()
                },
                evidence: format!(
                    "nuclei {label} on {target}: {}",
                    if hit { "scanner matched" } else { "no match" }
                ),
                at: now(),
            });
            clean += usize::from(!hit);
        }
    }
    let mut value = json!({
        "targets": batch,
        "skipped_recent": skipped,
        "out_of_scope": refused,
        "needs_approval": unapproved,
        "records": records,
        "matches_by_severity": matches_by_severity(&items),
        "items": items,
        "clean_targets": clean,
        "complete": complete,
        "status": result.status,
        "timed_out": result.timed_out,
        "duration_ms": result.duration_ms,
        "output_file": format!("{stem}.jsonl"),
        "fact_id": fact_id,
        "note": "scanner matches are third-party intelligence, never a confirmed finding. verify a match with a recorded request before report_finding",
    });
    if let Some(Err(error)) = &ingested {
        value["ingest_error"] = json!(error.message());
    }
    if !complete {
        value["stderr"] = json!(diagnostic(&result.stderr));
    }
    Ok(HandlerOutput {
        value,
        changed: true,
        traffic: Vec::new(),
        facts: vec![fact_id],
        held: false,
        untrusted: true,
    })
}
