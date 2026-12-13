#![forbid(unsafe_code)]
//! graph-writing tools: facts, goals, intents, coverage, findings, scope
//! requests, credentials and the hypothesis tree.

use super::bindings;
use super::graph::{parse_severity, text, text_list};
use super::{HandlerOutput, ToolContext, ToolError, ToolRuntime, redact};
use acedia_core::guard::GateDecision;
use acedia_core::hypothesis::{
    Approach, Author, EdgeOp, HypothesisEvidence, HypothesisStatus, fact_evidence_delta,
};
use acedia_core::model::{
    Asset, AssetKind, CoverageEntry, CoverageOutcome, EdgeKind, ExplorationNode, Finding,
    FindingStatus, NodeKind, NodeStatus, Task, TaskPhase, VerificationStatus, now,
};
use acedia_core::{Id, Workspace, evaluate_scope};
use serde_json::{Value, json};
use uuid::Uuid;

const FACT_SOURCES: [&str; 5] = [
    "target_response",
    "tool_output",
    "third_party_intel",
    "operator_input",
    "inference",
];
const MAX_SUMMARY: usize = 500;
const MAX_TEXT: usize = 8 * 1024;

fn bounded(value: &str, max: usize) -> String {
    value.trim().chars().take(max).collect()
}

fn short(value: &str, max: usize) -> Result<String, ToolError> {
    let value = value.trim();
    if value.is_empty() {
        return Err(ToolError::InvalidInput("text must not be empty".into()));
    }
    if value.chars().count() > max {
        return Err(ToolError::InvalidInput(format!(
            "text exceeds {max} characters"
        )));
    }
    Ok(value.to_owned())
}

/// an explicit allow rule that is not overridden by a deny rule. the default
/// allow of an undeclared target is not scope: only a rule grants ingress.
fn explicitly_allowed(scope: &[acedia_core::ScopeRule], host: &str) -> bool {
    !scope.iter().any(|rule| {
        rule.decision == acedia_core::ScopeDecision::Deny
            && acedia_core::guard::pattern_matches(&rule.pattern, host)
    }) && scope.iter().any(|rule| {
        rule.decision == acedia_core::ScopeDecision::Allow
            && acedia_core::guard::pattern_matches(&rule.pattern, host)
    })
}

fn asset_kind(value: &str) -> Option<AssetKind> {
    match value.to_lowercase().as_str() {
        "root_domain" | "domain" => Some(AssetKind::RootDomain),
        "subdomain" => Some(AssetKind::Subdomain),
        "ip" => Some(AssetKind::Ip),
        "service" => Some(AssetKind::Service),
        "app" => Some(AssetKind::App),
        "endpoint" => Some(AssetKind::Endpoint),
        _ => None,
    }
}

fn line_in_output(line: &str, output: &str) -> bool {
    if line.chars().count() < 12 {
        output.lines().any(|candidate| candidate.trim() == line)
    } else {
        output.contains(line)
    }
}

/// whether every evidence line appears verbatim in one recorded tool output
/// of the intent, in an operator statement, or nowhere.
fn evidence_provenance(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    intent_id: Option<Id>,
    evidence: &str,
    source: &str,
) -> &'static str {
    let lines: Vec<&str> = evidence
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .take(20)
        .collect();
    if lines.is_empty() {
        return "unverified";
    }
    if let Some(intent_id) = intent_id {
        let memory = runtime.memory.read();
        let quoted = memory
            .intent_trace(ctx.task_id, intent_id)
            .iter()
            .filter(|entry| entry.success)
            .any(|entry| lines.iter().all(|line| line_in_output(line, &entry.output)));
        if quoted {
            return "recorded_activity";
        }
    }
    if source == "operator_input" {
        let workspace = runtime.workspace.read();
        let statements: Vec<String> = workspace
            .nodes
            .values()
            .filter(|node| {
                node.task_id == ctx.task_id
                    && (node.kind == NodeKind::Hint || Some(node.id) == intent_id)
            })
            .map(|node| node.body.clone())
            .chain(
                workspace
                    .tasks
                    .get(&ctx.task_id)
                    .map(|task| task.constraints.clone())
                    .unwrap_or_default(),
            )
            .collect();
        if lines
            .iter()
            .all(|line| statements.iter().any(|statement| statement.contains(line)))
        {
            return "operator_input";
        }
    }
    "unverified"
}

fn anchors_valid(workspace: &Workspace, ctx: &ToolContext, ids: &[Id]) -> Result<(), ToolError> {
    let company = workspace
        .tasks
        .get(&ctx.task_id)
        .map(|task| task.company_id)
        .ok_or_else(|| ToolError::NotAuthorized("unknown task".into()))?;
    for id in ids {
        match workspace.assets.get(id) {
            Some(asset) if asset.company_id == company => {}
            Some(_) => {
                return Err(ToolError::InvalidInput(
                    "asset belongs to another company".into(),
                ));
            }
            None => return Err(ToolError::InvalidInput(format!("unknown asset {id}"))),
        }
    }
    Ok(())
}

/// facts record what an agent actually saw. the evidence line is checked
/// against the intent's recorded tool outputs; only a tie makes a fact
/// authoritative. a negative conclusion must state what was observed.
pub(crate) fn record_fact(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let items: Vec<Value> = match args.get("facts") {
        Some(Value::Array(items)) => items.clone(),
        _ => vec![args.clone()],
    };
    if items.is_empty() || items.len() > 20 {
        return Err(ToolError::InvalidInput(
            "facts must hold between 1 and 20 items".into(),
        ));
    }
    let mut ids: Vec<Option<Id>> = Vec::new();
    let mut errors = serde_json::Map::new();
    let mut created = Vec::new();
    for (index, item) in items.iter().enumerate() {
        let summary = item
            .get("summary")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let summary = match short(summary, MAX_SUMMARY) {
            Ok(summary) => summary,
            Err(error) => {
                errors.insert(index.to_string(), json!(error.message()));
                ids.push(None);
                continue;
            }
        };
        let detail = bounded(
            item.get("detail")
                .and_then(Value::as_str)
                .unwrap_or_default(),
            MAX_TEXT,
        );
        let evidence = bounded(
            item.get("evidence")
                .and_then(Value::as_str)
                .unwrap_or_default(),
            2 * 1024,
        );
        let source = item
            .get("source")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or("inference");
        let confidence = item
            .get("confidence")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or("inferred");
        let outcome = item
            .get("outcome")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or("positive");
        let intent_id = item
            .get("intent_id")
            .and_then(Value::as_str)
            .and_then(|raw| raw.parse::<Uuid>().ok())
            .or(ctx.intent_id)
            .filter(|id| {
                runtime
                    .workspace
                    .read()
                    .nodes
                    .get(id)
                    .is_some_and(|node| node.task_id == ctx.task_id)
            });
        if !FACT_SOURCES.contains(&source) {
            errors.insert(
                index.to_string(),
                json!(format!("source must be one of {}", FACT_SOURCES.join(", "))),
            );
            ids.push(None);
            continue;
        }
        if !matches!(confidence, "observed" | "inferred") {
            errors.insert(
                index.to_string(),
                json!("confidence must be observed or inferred"),
            );
            ids.push(None);
            continue;
        }
        if !matches!(outcome, "positive" | "negative") {
            errors.insert(
                index.to_string(),
                json!("outcome must be positive or negative"),
            );
            ids.push(None);
            continue;
        }
        let observation_scope = item
            .get("observation_scope")
            .cloned()
            .unwrap_or(Value::Null);
        if outcome == "negative" && !observation_scope.is_object() {
            errors.insert(
                index.to_string(),
                json!("a negative conclusion must state its observation_scope (host, path, method, actor, status_code, untested_dimensions)"),
            );
            ids.push(None);
            continue;
        }
        let asset_ids: Vec<Id> = text_list(item, "asset_ids")
            .iter()
            .filter_map(|raw| raw.parse().ok())
            .collect();
        let tested: Vec<Id> = text_list(item, "tested_asset_ids")
            .iter()
            .filter_map(|raw| raw.parse().ok())
            .collect();
        let hypothesis_id = item
            .get("hypothesis_id")
            .and_then(Value::as_str)
            .and_then(|raw| raw.parse::<Uuid>().ok());
        let provenance = evidence_provenance(runtime, ctx, intent_id, &evidence, source);
        let mut workspace = runtime.workspace.write();
        if let Err(error) = anchors_valid(
            &workspace,
            ctx,
            &asset_ids
                .iter()
                .copied()
                .chain(tested.iter().copied())
                .collect::<Vec<_>>(),
        ) {
            errors.insert(index.to_string(), json!(error.message()));
            ids.push(None);
            continue;
        }
        let fact = ExplorationNode::new(
            ctx.task_id,
            NodeKind::Fact,
            &summary,
            json!({
                "detail": detail,
                "evidence": evidence,
                "confidence": confidence,
                "source": source,
                "provenance": provenance,
                "outcome": outcome,
                "intent_id": intent_id,
                "asset_ids": asset_ids,
                "tested_asset_ids": tested,
                "hypothesis_id": hypothesis_id,
                "checkpoint": item.get("checkpoint").cloned().unwrap_or(Value::Null),
                "revisit_condition": item.get("revisit_condition").cloned().unwrap_or(Value::Null),
                "test_dimension": item.get("test_dimension").cloned().unwrap_or(Value::Null),
                "observation_scope": observation_scope,
            })
            .to_string(),
        );
        let fact_id = fact.id;
        let _ = workspace.insert_node(fact);
        if let Some(intent_id) = intent_id {
            let _ = workspace.connect(intent_id, fact_id, EdgeKind::Yields);
        }
        for asset_id in &asset_ids {
            let _ = workspace.anchor(fact_id, *asset_id);
        }
        for asset_id in &tested {
            let _ = workspace.anchor(fact_id, *asset_id);
            workspace.record_coverage(CoverageEntry {
                id: Uuid::new_v4(),
                task_id: ctx.task_id,
                asset_id: *asset_id,
                node_id: fact_id,
                outcome: CoverageOutcome::Tested,
                reason: summary.clone(),
                evidence: evidence.clone(),
                at: now(),
            });
        }
        if let Some(hypothesis_id) = hypothesis_id
            && workspace.hypotheses.contains_key(&hypothesis_id)
        {
            let (delta, verified) = fact_evidence_delta(confidence, provenance, outcome);
            workspace.attach_hypothesis_evidence(
                hypothesis_id,
                HypothesisEvidence {
                    id: Uuid::new_v4(),
                    fact_id: Some(fact_id),
                    summary: if evidence.is_empty() {
                        summary.clone()
                    } else {
                        evidence.clone()
                    },
                    source: source.to_owned(),
                    delta_log_odds: delta,
                    verified,
                    at: now(),
                    recheck_horizon_secs: None,
                },
            );
        }
        workspace.activity(
            Some(ctx.task_id),
            &ctx.actor(),
            "fact_recorded",
            &format!("{summary}: {provenance}"),
        );
        ids.push(Some(fact_id));
        created.push(fact_id);
    }
    Ok(HandlerOutput {
        facts: created,
        ..HandlerOutput::changed(json!({
            "ids": ids,
            "errors": errors,
            "note": "provenance is recorded_activity only when the evidence line quotes this intent's tool output",
        }))
    })
}

/// writes the closing note of a task: one summary of the work and the
/// lessons it taught. the note is kept with the outcome when the task
/// settles, and the lessons are offered to the planner of a later task of
/// the same company. only a closing round may write it.
pub(crate) fn close_task(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    if !ctx.closing {
        return Err(ToolError::NotAuthorized(
            "close_task is available only in a closing round of the task".into(),
        ));
    }
    let lessons: Vec<String> = match args.get("lessons") {
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| item.as_str().unwrap_or_default().trim().to_owned())
            .collect(),
        _ => Vec::new(),
    };
    let note = acedia_core::ClosingNote {
        summary: args
            .get("summary")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .trim()
            .to_owned(),
        lessons,
    };
    note.check()
        .map_err(|reason| ToolError::InvalidInput(reason.to_owned()))?;
    let mut workspace = runtime.workspace.write();
    workspace
        .record_closing(ctx.task_id, note)
        .map_err(|error| ToolError::Failed(error.to_string()))?;
    // the activity keeps the shape of the note, never its text.
    let kept = workspace
        .tasks
        .get(&ctx.task_id)
        .and_then(|task| task.closing.as_ref())
        .map_or(0, |note| note.lessons.len());
    workspace.activity(
        Some(ctx.task_id),
        &ctx.actor(),
        "task_closing_recorded",
        &format!("a summary and {kept} lessons"),
    );
    Ok(HandlerOutput::changed(json!({
        "recorded": true,
        "lessons": kept,
    })))
}

pub(crate) fn add_hint(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let hint = short(
        text(args, "text")
            .or_else(|| text(args, "hint"))
            .unwrap_or_default(),
        MAX_TEXT,
    )?;
    let mut workspace = runtime.workspace.write();
    let id = workspace.add_hint(ctx.task_id, hint, ctx.intent_id);
    Ok(HandlerOutput::changed(json!({"id": id})))
}

/// constraints guide the work but never widen scope.
pub(crate) fn set_constraints(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let constraints = text_list(args, "constraints");
    if constraints.len() > 20 {
        return Err(ToolError::InvalidInput(
            "at most 20 constraints are kept".into(),
        ));
    }
    let constraints: Vec<String> = constraints
        .iter()
        .map(|constraint| short(constraint, MAX_SUMMARY))
        .collect::<Result<_, _>>()?;
    let mut workspace = runtime.workspace.write();
    let task = workspace
        .tasks
        .get_mut(&ctx.task_id)
        .ok_or_else(|| ToolError::NotAuthorized("unknown task".into()))?;
    task.constraints = constraints.clone();
    task.updated_at = now();
    workspace.activity(
        Some(ctx.task_id),
        &ctx.actor(),
        "constraints_set",
        &format!("{} constraints", constraints.len()),
    );
    Ok(HandlerOutput::changed(json!({"constraints": constraints})))
}

pub(crate) fn set_goals(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let raw = match args.get("goals") {
        Some(Value::Array(items)) => items.clone(),
        _ => vec![args.clone()],
    };
    if raw.is_empty() || raw.len() > 12 {
        return Err(ToolError::InvalidInput(
            "goals must hold between 1 and 12 items".into(),
        ));
    }
    let mut goals = Vec::new();
    for goal in &raw {
        let title = goal
            .get("title")
            .or_else(|| goal.get("goal"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        goals.push((
            short(title, MAX_SUMMARY)?,
            bounded(
                goal.get("body").and_then(Value::as_str).unwrap_or_default(),
                MAX_TEXT,
            ),
        ));
    }
    let mut workspace = runtime.workspace.write();
    let ids = workspace
        .set_goals(ctx.task_id, goals)
        .map_err(|error| ToolError::Failed(error.to_string()))?;
    Ok(HandlerOutput::changed(json!({"ids": ids})))
}

fn open_goal(workspace: &Workspace, task_id: Id) -> Option<Id> {
    workspace
        .nodes
        .values()
        .find(|node| {
            node.task_id == task_id
                && node.kind == NodeKind::Goal
                && node.status == NodeStatus::Open
        })
        .map(|node| node.id)
}

/// new directions enter the frontier. an intent anchors on confirmed facts or
/// findings, may test one hypothesis, and never duplicates an open direction.
pub(crate) fn add_intent(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let items: Vec<Value> = match args.get("intents") {
        Some(Value::Array(items)) if !items.is_empty() => items.clone(),
        _ => vec![args.clone()],
    };
    if items.len() > 20 {
        return Err(ToolError::InvalidInput(
            "at most 20 intents per call".into(),
        ));
    }
    let mut ids: Vec<Option<Id>> = Vec::new();
    let mut duplicates = Vec::new();
    let mut warnings = Vec::new();
    let mut errors = serde_json::Map::new();
    let strict_capabilities = std::env::var("ACEDIA_CAPABILITY_STRICT")
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "on" | "yes"
            )
        })
        .unwrap_or(false);
    for (index, item) in items.iter().enumerate() {
        let summary = item
            .get("summary")
            .or_else(|| item.get("title"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        let summary = match short(summary, MAX_SUMMARY) {
            Ok(summary) => summary,
            Err(error) => {
                errors.insert(index.to_string(), json!(error.message()));
                ids.push(None);
                continue;
            }
        };
        let parents: Vec<Id> = text_list(item, "parent_ids")
            .iter()
            .filter_map(|raw| raw.parse().ok())
            .collect();
        let asset_ids: Vec<Id> = text_list(item, "asset_ids")
            .iter()
            .filter_map(|raw| raw.parse().ok())
            .collect();
        let consumes: Vec<Id> = text_list(item, "consumes")
            .iter()
            .filter_map(|raw| raw.parse().ok())
            .collect();
        let gains = text_list(item, "gains");
        let wait_for_lease = item
            .get("wait_for_lease")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let hypothesis_id = item
            .get("hypothesis_id")
            .and_then(Value::as_str)
            .and_then(|raw| raw.parse::<Uuid>().ok());
        let priority = item
            .get("priority")
            .and_then(Value::as_u64)
            .unwrap_or(5)
            .min(10) as u8;
        let not_before = item
            .get("not_before")
            .and_then(Value::as_i64)
            .unwrap_or(0)
            .max(0);
        let mut workspace = runtime.workspace.write();
        let fingerprint = super::graph::normalize_direction(&summary);
        let duplicate = workspace.nodes.values().any(|node| {
            node.task_id == ctx.task_id
                && node.kind == NodeKind::Intent
                && matches!(
                    node.status,
                    NodeStatus::Open
                        | NodeStatus::Queued
                        | NodeStatus::Paused
                        | NodeStatus::Claimed
                        | NodeStatus::Waiting
                )
                && super::graph::normalize_direction(&node.title) == fingerprint
        });
        if duplicate {
            duplicates.push(summary.clone());
            ids.push(None);
            continue;
        }
        let mut valid = true;
        for parent in &parents {
            match workspace.nodes.get(parent) {
                Some(node)
                    if node.task_id == ctx.task_id
                        && matches!(node.kind, NodeKind::Fact | NodeKind::Finding) => {}
                _ => {
                    errors.insert(
                        index.to_string(),
                        json!("parent_ids must name facts or findings of this task"),
                    );
                    valid = false;
                    break;
                }
            }
        }
        // check closed hypotheses both by explicit hypothesis_id and by normalized direction/claim.
        let mut matched_closed_hypothesis: Option<Id> = None;
        if let Some(hypothesis_id) = hypothesis_id {
            match workspace.hypotheses.get(&hypothesis_id) {
                None => {
                    errors.insert(index.to_string(), json!("unknown hypothesis"));
                    valid = false;
                }
                Some(hypothesis) => {
                    if hypothesis.task_id != ctx.task_id {
                        errors.insert(
                            index.to_string(),
                            json!("hypothesis belongs to another task"),
                        );
                        valid = false;
                    } else if !hypothesis.status.active() {
                        matched_closed_hypothesis = Some(hypothesis_id);
                    }
                }
            }
        } else if !fingerprint.is_empty() {
            matched_closed_hypothesis = workspace
                .hypotheses
                .values()
                .find(|h| {
                    h.task_id == ctx.task_id && !h.status.active() && {
                        let hdir = if !h.direction.trim().is_empty() {
                            super::graph::normalize_direction(&h.direction)
                        } else {
                            super::graph::normalize_direction(&h.claim)
                        };
                        !hdir.is_empty() && hdir == fingerprint
                    }
                })
                .map(|h| h.id);
        }
        let reopen = item
            .get("new_evidence")
            .and_then(Value::as_str)
            .is_some_and(|value| !value.trim().is_empty())
            && item
                .get("reopen_reason")
                .and_then(Value::as_str)
                .is_some_and(|value| !value.trim().is_empty());
        if valid && matched_closed_hypothesis.is_some() && !reopen {
            errors.insert(
                index.to_string(),
                json!(
                    "this hypothesis is closed; pass new_evidence and reopen_reason to reopen it"
                ),
            );
            valid = false;
        }
        // check capability ledger (consumes closed capability / gains declaration).
        if valid && !consumes.is_empty() {
            for cap_id in &consumes {
                if let Some(node) = workspace.nodes.get(cap_id)
                    && node.task_id == ctx.task_id
                    && let Ok(doc) = serde_json::from_str::<Value>(&node.body)
                    && doc.get("kind").and_then(Value::as_str) == Some("capability")
                    && doc.get("status").and_then(Value::as_str) == Some("closed")
                {
                    let reason = doc
                        .get("close_reason")
                        .and_then(Value::as_str)
                        .unwrap_or("closed");
                    let msg = format!("intent consumes closed capability {cap_id} ({reason})");
                    if strict_capabilities {
                        errors.insert(index.to_string(), json!(msg));
                        valid = false;
                        break;
                    }
                    warnings.push(msg);
                }
            }
        }
        if valid && gains.is_empty() && strict_capabilities {
            errors.insert(
                index.to_string(),
                json!("intent rejected in strict capability mode: declare at least one capability in gains"),
            );
            valid = false;
        }
        // prevent queuing a competing mutating intent against a host with an active mutation lease.
        if valid && !wait_for_lease && intent_looks_mutating(&summary) {
            let target_hosts = extract_intent_hosts(&workspace, &summary, &asset_ids);
            let leases = runtime.leases.lock();
            let clock = now();
            let ttl = super::exec::stateful_lease_ttl();
            for host in &target_hosts {
                if let Some(lease) = leases.get(&(ctx.task_id, host.clone()))
                    && !super::exec::lease_is_stale(lease, clock, ttl)
                {
                    errors.insert(
                        index.to_string(),
                        json!(format!(
                            "host {host} has an active mutation lease held by {}: pick a read-only direction, wait for it to finish, or set wait_for_lease: true",
                            lease.holder
                        )),
                    );
                    valid = false;
                    break;
                }
            }
        }
        if !valid {
            ids.push(None);
            continue;
        }
        if let Err(error) = anchors_valid(&workspace, ctx, &asset_ids) {
            errors.insert(index.to_string(), json!(error.message()));
            ids.push(None);
            continue;
        }
        let mut intent = ExplorationNode::new(
            ctx.task_id,
            NodeKind::Intent,
            &summary,
            bounded(
                item.get("body").and_then(Value::as_str).unwrap_or_default(),
                MAX_TEXT,
            ),
        );
        intent.status = NodeStatus::Queued;
        intent.priority = priority;
        intent.not_before = not_before;
        intent.hypothesis_id = hypothesis_id.or(matched_closed_hypothesis);
        let intent_id = intent.id;
        let _ = workspace.insert_node(intent);
        if parents.is_empty() {
            if let Some(goal) = open_goal(&workspace, ctx.task_id) {
                let _ = workspace.connect(goal, intent_id, EdgeKind::Spawns);
            }
        } else {
            for parent in &parents {
                let _ = workspace.connect(*parent, intent_id, EdgeKind::DerivedFrom);
            }
        }
        for asset_id in &asset_ids {
            let _ = workspace.anchor(intent_id, *asset_id);
        }
        if let Some(reopen_id) = matched_closed_hypothesis {
            let new_evidence = item
                .get("new_evidence")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let reopen_reason = item
                .get("reopen_reason")
                .and_then(Value::as_str)
                .unwrap_or_default();
            workspace.attach_hypothesis_evidence(
                reopen_id,
                HypothesisEvidence {
                    id: Uuid::new_v4(),
                    fact_id: None,
                    summary: bounded(new_evidence, MAX_SUMMARY),
                    source: "inference".into(),
                    delta_log_odds: 0.6,
                    verified: false,
                    at: now(),
                    recheck_horizon_secs: None,
                },
            );
            if let Some(hypothesis) = workspace.hypotheses.get_mut(&reopen_id) {
                hypothesis.status = HypothesisStatus::Open;
                hypothesis.flat_refinements = 0;
                hypothesis.alternative_explanation = bounded(reopen_reason, MAX_SUMMARY);
            }
        }
        workspace.activity(Some(ctx.task_id), &ctx.actor(), "intent_added", &summary);
        ids.push(Some(intent_id));
    }
    Ok(HandlerOutput::changed(json!({
        "ids": ids,
        "duplicates": duplicates,
        "warnings": warnings,
        "errors": errors,
    })))
}

fn intent_looks_mutating(summary: &str) -> bool {
    const MUTATING_VERBS: &[&str] = &[
        "post",
        "put",
        "patch",
        "delete",
        "mutate",
        "upload",
        "deploy",
        "create",
        "update",
        "modify",
        "submit",
        "register",
        "renew",
        "retire",
        "rotate",
        "revoke",
        "write",
        "overwrite",
        "tamper",
        "exploit",
        "trigger",
    ];
    summary
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|word| {
            let lower = word.to_ascii_lowercase();
            MUTATING_VERBS.contains(&lower.as_str())
        })
}

fn extract_intent_hosts(workspace: &Workspace, summary: &str, asset_ids: &[Id]) -> Vec<String> {
    let mut hosts = std::collections::BTreeSet::new();
    for token in summary.split_whitespace() {
        let trimmed = token
            .trim_matches(|c: char| matches!(c, '.' | ',' | ';' | ':' | '\'' | '"' | ')' | '('));
        if (trimmed.starts_with("http://") || trimmed.starts_with("https://"))
            && let Some(host) = acedia_core::guard::scope_host(trimmed)
        {
            hosts.insert(host);
        }
    }
    for asset_id in asset_ids {
        if let Some(asset) = workspace.assets.get(asset_id)
            && let Some(host) = acedia_core::guard::scope_host(&asset.value)
        {
            hosts.insert(host);
        }
    }
    hosts.into_iter().collect()
}

/// a goal is met only through a verified finding bound to it by a proof edge.
pub(crate) fn prove_goal(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let goal_id = super::graph::required_id(args, "goal_id")?;
    let finding_id = super::graph::required_id(args, "finding_id")?;
    let mut workspace = runtime.workspace.write();
    ToolRuntime::check_context(&workspace, ctx)?;
    let goal = workspace
        .nodes
        .get(&goal_id)
        .ok_or_else(|| ToolError::InvalidInput("unknown goal".into()))?;
    if goal.task_id != ctx.task_id || goal.kind != NodeKind::Goal {
        return Err(ToolError::InvalidInput(
            "goal_id must name a goal of this task".into(),
        ));
    }
    let finding = workspace
        .findings
        .get(&finding_id)
        .filter(|finding| {
            finding.task_id == ctx.task_id && finding.status == FindingStatus::Verified
        })
        .ok_or_else(|| ToolError::Failed("goal has no verified direct proof".into()))?;
    bindings::check_goal_proof(runtime, &workspace, finding)?;
    if let Some(blocker) = crate::coverage::coverage_frontier_blocker(&workspace, ctx.task_id) {
        return Err(ToolError::Failed(blocker));
    }
    workspace
        .prove_goal(goal_id, finding_id)
        .map_err(|error| ToolError::Failed(error.to_string()))?;
    workspace.activity(
        Some(ctx.task_id),
        &ctx.actor(),
        "goal_met",
        &goal_id.to_string(),
    );
    Ok(HandlerOutput::changed(
        json!({"goal_id": goal_id, "status": "met"}),
    ))
}

/// raw observations become company assets only inside the task scope; the
/// rest is refused with its reason instead of entering the graph.
pub(crate) fn insert_assets(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let items = match args.get("assets") {
        Some(Value::Array(items)) if !items.is_empty() => items.clone(),
        _ => {
            return Err(ToolError::InvalidInput(
                "assets must be a non-empty array".into(),
            ));
        }
    };
    if items.len() > 200 {
        return Err(ToolError::InvalidInput(
            "at most 200 assets per call".into(),
        ));
    }
    let mut workspace = runtime.workspace.write();
    let task = workspace
        .tasks
        .get(&ctx.task_id)
        .cloned()
        .ok_or_else(|| ToolError::NotAuthorized("unknown task".into()))?;
    let (mut inserted, mut duplicated, mut rejected) = (0, 0, Vec::new());
    let mut new_ids = Vec::new();
    for item in items.iter().take(200) {
        let value = item
            .get("value")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .trim();
        let Some(kind) = item
            .get("type")
            .or_else(|| item.get("kind"))
            .and_then(Value::as_str)
            .and_then(asset_kind)
        else {
            rejected.push(json!({"value": value, "reason": "type must be one of root_domain, subdomain, ip, service, app, endpoint"}));
            continue;
        };
        let host = acedia_core::guard::scope_host(value).unwrap_or_default();
        let decision = evaluate_scope(&task.scope, &host, false);
        if decision != GateDecision::Allow || !explicitly_allowed(&task.scope, &host) {
            rejected.push(json!({
                "value": value,
                "reason": if decision == GateDecision::Deny { "denied by a scope rule" } else { "outside the task scope; request it with network_access" },
            }));
            continue;
        }
        let parent_id = item
            .get("parent_id")
            .and_then(Value::as_str)
            .and_then(|raw| raw.parse::<Uuid>().ok());
        if let Some(parent_id) = parent_id
            && !workspace.assets.contains_key(&parent_id)
        {
            rejected.push(json!({"value": value, "reason": "unknown parent asset"}));
            continue;
        }
        let mut asset = Asset::new(task.company_id, kind, value, parent_id);
        if let Some(attributes) = item.get("attributes").and_then(Value::as_object) {
            for (key, value) in attributes {
                if let Some(value) = value.as_str() {
                    asset.attributes.insert(key.clone(), bounded(value, 500));
                }
            }
        }
        let (id, fresh) = workspace.insert_asset(asset);
        if fresh {
            inserted += 1;
            new_ids.push(id);
        } else {
            duplicated += 1;
        }
        if let Some(intent_id) = ctx.intent_id {
            let _ = workspace.anchor(intent_id, id);
        }
    }
    workspace.activity(
        Some(ctx.task_id),
        &ctx.actor(),
        "assets_inserted",
        &format!(
            "{inserted} new, {duplicated} known, {} refused",
            rejected.len()
        ),
    );
    Ok(HandlerOutput::changed(json!({
        "inserted": inserted,
        "duplicates": duplicated,
        "ids": new_ids,
        "rejected": rejected,
    })))
}

/// coverage outcomes stay distinct: a ruled-out or not-applicable verdict
/// needs a reason, and no_issue_found needs evidence.
pub(crate) fn record_coverage(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let asset_id = super::graph::required_id(args, "asset_id")?;
    let outcome = text(args, "outcome")
        .and_then(CoverageOutcome::parse)
        .ok_or_else(|| {
            ToolError::InvalidInput(
                "outcome must be tested, no_issue_found, ruled_out, not_applicable or follow_up"
                    .into(),
            )
        })?;
    let reason = text(args, "reason").unwrap_or_default().to_owned();
    let evidence = text(args, "evidence").unwrap_or_default().to_owned();
    let risk_area = text(args, "risk_area");
    let actor = text(args, "actor");
    if outcome.requires_reason() && reason.is_empty() {
        return Err(ToolError::InvalidInput(format!(
            "{} requires a reason",
            outcome.label()
        )));
    }
    if outcome == CoverageOutcome::NoIssueFound && evidence.is_empty() {
        return Err(ToolError::InvalidInput(
            "no_issue_found requires evidence".into(),
        ));
    }
    let mut workspace = runtime.workspace.write();
    anchors_valid(&workspace, ctx, &[asset_id])?;
    let id = workspace.record_coverage(CoverageEntry {
        id: Uuid::new_v4(),
        task_id: ctx.task_id,
        asset_id,
        node_id: ctx.intent_id.unwrap_or(Id::nil()),
        outcome,
        reason: bounded(&reason, MAX_SUMMARY),
        evidence: bounded(&evidence, 2 * 1024),
        at: now(),
    });
    let frontier_updated = crate::coverage::apply_coverage_to_frontier(
        &mut workspace,
        ctx.task_id,
        asset_id,
        outcome,
        &reason,
        &evidence,
        risk_area,
        actor,
        false,
    );
    let (tested, total) = workspace.coverage(ctx.task_id);
    Ok(HandlerOutput::changed(json!({
        "id": id,
        "outcome": outcome.label(),
        "coverage": {"tested": tested, "total": total},
        "frontier_updated": frontier_updated,
    })))
}

pub(super) fn quote_list(value: Option<&Value>) -> Result<Vec<String>, ToolError> {
    match value {
        None => Ok(Vec::new()),
        Some(Value::Array(items)) if items.len() <= 20 => items
            .iter()
            .map(|item| {
                item.as_str()
                    .filter(|q| !q.trim().is_empty() && !q.contains('\0'))
                    .map(str::to_owned)
                    .ok_or_else(|| {
                        ToolError::InvalidInput(
                            "each evidence quote must be a nonempty string without nul".into(),
                        )
                    })
            })
            .collect(),
        _ => Err(ToolError::InvalidInput(
            "evidence must contain at most 20 nonempty quotes".into(),
        )),
    }
}

/// async entry point for `report_finding`: validates the caller, checks
/// deterministic 3-axis fingerprint dedup, optionally consults the advisory
/// `/v1/systemone` triage client (always failing open), and then registers the
/// finding atomically via `report_finding`.
pub(crate) async fn report_finding_async(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    if let Some(triage) = runtime.triage.clone() {
        let title = short(
            text(args, "title")
                .or_else(|| text(args, "name"))
                .unwrap_or_default(),
            MAX_SUMMARY,
        )?;
        let class = short(text(args, "class").unwrap_or_default(), 120)?;
        let summary = bounded(
            text(args, "summary")
                .or_else(|| text(args, "detail"))
                .unwrap_or_default(),
            MAX_TEXT,
        );
        let severity = parse_severity(text(args, "severity").unwrap_or_default());
        let asset_ids = bindings::ids(args, "asset_ids", None)?;
        let candidate = crate::duplicates::CandidateFinding {
            title: title.clone(),
            vuln_class: class.clone(),
            severity: format!("{severity:?}").to_ascii_lowercase(),
            summary: summary.clone(),
            evidence: String::new(),
            asset_ids,
        };
        let (det_match, existing) = {
            let workspace = runtime.workspace.read();
            ToolRuntime::check_context(&workspace, ctx)?;
            (
                crate::duplicates::find_fingerprint_duplicate(&workspace, ctx.task_id, &candidate),
                crate::duplicates::select_triage_candidates(&workspace, ctx.task_id, &candidate),
            )
        };
        if let Some(hit) = det_match {
            return Ok(HandlerOutput::read(json!({
                "duplicate": true,
                "duplicate_of_finding_id": hit.finding_id,
                "duplicate_of_node_id": hit.node_id,
                "fingerprint": hit.fingerprint,
                "same_task": hit.same_task,
                "source": "fingerprint",
                "note": "duplicate finding suppressed; extend the existing finding with update_finding_report or bind_finding_traffic",
            })));
        }
        if !existing.is_empty() && !summary.is_empty() {
            let triage_cand = crate::duplicates::TriageCandidate {
                finding_id: Id::nil(),
                node_id: Id::nil(),
                name: title,
                vuln_class: class,
                severity: candidate.severity,
                summary,
                related_task: None,
            };
            // advisory triage always fails open on transport/parse errors.
            if let Ok(ans) = triage.duplicate(&triage_cand, &existing).await
                && ans.suppresses(runtime.triage_min_confidence)
            {
                return Ok(HandlerOutput::read(json!({
                    "duplicate": true,
                    "duplicate_of_finding_id": ans.duplicate_of_finding_id,
                    "duplicate_of_node_id": ans.duplicate_of_node_id,
                    "confidence": ans.confidence,
                    "source": "triage",
                    "note": "advisory triage matched an existing registered finding; extend it instead of duplicating",
                })));
            }
        }
    }
    report_finding(runtime, ctx, args)
}

/// validate the whole batch before registering the finding and its node.
/// the sealed store and the workspace have separate durability boundaries.
pub(crate) fn report_finding(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let title = short(
        text(args, "title")
            .or_else(|| text(args, "name"))
            .unwrap_or_default(),
        MAX_SUMMARY,
    )?;
    let class = short(text(args, "class").unwrap_or_default(), 120)?;
    let summary = bounded(
        text(args, "summary")
            .or_else(|| text(args, "detail"))
            .unwrap_or_default(),
        MAX_TEXT,
    );
    let severity = parse_severity(text(args, "severity").unwrap_or_default());
    // never discard malformed or excess claims and verify only the remainder.
    if args.get("evidence").is_some() && args.get("quotes").is_some() {
        return Err(ToolError::InvalidInput(
            "provide one evidence quote list".into(),
        ));
    }
    let quotes = match args.get("evidence").or_else(|| args.get("quotes")) {
        Some(Value::String(value)) if !value.trim().is_empty() && !value.contains('\0') => {
            vec![value.clone()]
        }
        other => quote_list(other)?,
    };
    let traffic = bindings::references(args, true)?;
    let asset_ids = bindings::ids(args, "asset_ids", None)?;
    let goal_id = super::graph::optional_id(args, "goal_id")?;
    let confidence = args
        .get("confidence")
        .and_then(Value::as_f64)
        .map(|value| value.clamp(0.0, 1.0) as f32)
        .unwrap_or(0.5);
    // store the declared level separately from the machine assessment. a
    // successful substring match cannot assign its own proof level.
    let requested_poe =
        match args.get("poe") {
            Some(value) => value.as_u64().filter(|n| *n <= 4).ok_or_else(|| {
                ToolError::InvalidInput("poe must be an integer from 0 to 4".into())
            })? as u8,
            None => 0,
        };
    let intent_id = ctx.intent_id;
    let mut workspace = runtime.workspace.write();
    ToolRuntime::check_context(&workspace, ctx)?;
    anchors_valid(&workspace, ctx, &asset_ids)?;
    // deterministic 3-axis duplicate suppression across active findings in this
    // task and same-company tasks sharing an asset ID.
    let candidate = crate::duplicates::CandidateFinding {
        title: title.clone(),
        vuln_class: class.clone(),
        severity: format!("{severity:?}").to_ascii_lowercase(),
        summary: summary.clone(),
        evidence: quotes.join("\n"),
        asset_ids: asset_ids.clone(),
    };
    if let Some(hit) =
        crate::duplicates::find_fingerprint_duplicate(&workspace, ctx.task_id, &candidate)
    {
        return Ok(HandlerOutput::read(json!({
            "duplicate": true,
            "duplicate_of_finding_id": hit.finding_id,
            "duplicate_of_node_id": hit.node_id,
            "fingerprint": hit.fingerprint,
            "same_task": hit.same_task,
            "source": "fingerprint",
            "note": "duplicate finding suppressed; extend the existing finding with update_finding_report or bind_finding_traffic",
        })));
    }
    if let Some(goal_id) = goal_id {
        match workspace.nodes.get(&goal_id) {
            Some(goal) if goal.task_id == ctx.task_id && goal.kind == NodeKind::Goal => {}
            _ => {
                return Err(ToolError::InvalidInput(
                    "goal_id must name a goal of this task".into(),
                ));
            }
        }
    }
    let node = ExplorationNode::new(
        ctx.task_id,
        NodeKind::Finding,
        &title,
        json!({"summary": summary, "class": class, "severity": severity, "reported_by": ctx.actor()})
            .to_string(),
    );
    let node_id = node.id;
    let finding_id = Uuid::new_v4();
    let mut finding = Finding {
        id: finding_id,
        task_id: ctx.task_id,
        node_id,
        title: title.clone(),
        class,
        severity,
        confidence,
        poe: requested_poe,
        status: FindingStatus::Draft,
        verification_status: VerificationStatus::NotAssessed,
        verification_note: String::new(),
        evidence_ids: Vec::new(),
        quotes,
        asset_ids,
        original_evidence_preserved: true,
        evidence_version: 0,
        traffic: Vec::new(),
        report: String::new(),
        report_evidence_version: 0,
        report_quotes: None,
    };
    bindings::append(runtime, ctx, &mut finding, &traffic)?;
    if traffic.is_empty() {
        acedia_core::apply_verification(&mut finding, &[]);
    }
    let verified = finding.status == FindingStatus::Verified;
    workspace
        .insert_node(node)
        .map_err(|error| ToolError::Failed(error.to_string()))?;
    for &asset_id in &finding.asset_ids {
        workspace
            .anchor(node_id, asset_id)
            .map_err(|error| ToolError::Failed(error.to_string()))?;
    }
    if let Some(intent_id) = intent_id {
        workspace
            .connect(intent_id, node_id, EdgeKind::Yields)
            .map_err(|error| ToolError::Failed(error.to_string()))?;
    }
    if let Some(goal_id) = goal_id {
        workspace
            .connect(node_id, goal_id, EdgeKind::Proves)
            .map_err(|error| ToolError::Failed(error.to_string()))?;
    }
    workspace.findings.insert(finding_id, finding.clone());
    workspace.activity(
        Some(ctx.task_id),
        &ctx.actor(),
        "finding_reported",
        &format!("{title}: {}", finding.status.label()),
    );
    Ok(HandlerOutput {
        changed: true,
        traffic: finding
            .traffic
            .iter()
            .map(|binding| binding.exchange_id)
            .collect(),
        ..HandlerOutput::read(json!({
            "finding_id": finding.id,
            "finding_node_id": node_id,
            "node_id": node_id,
            "status": finding.status.label(),
            "poe": finding.poe,
            "verification_status": finding.verification_status,
            "verified_quotes": verified,
            "evidence_ids": finding.evidence_ids,
            "evidence_version": finding.evidence_version,
            "verification_note": finding.verification_note,
            "note": "a goal is met only through prove_goal with a verified finding",
        }))
    })
}

/// appends traffic to an existing finding; the same record binds once, and
/// verification is recomputed from eligible proof and verification responses.
pub(crate) fn bind_finding_traffic(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let finding_id = super::graph::required_id(args, "finding_id")?;
    let traffic = bindings::references(args, false)?;
    if traffic.is_empty() {
        return Err(ToolError::InvalidInput(
            "traffic_refs or traffic_ids must name recorded exchanges".into(),
        ));
    }
    let mut workspace = runtime.workspace.write();
    ToolRuntime::check_context(&workspace, ctx)?;
    let mut finding = workspace
        .standalone_finding(ctx.task_id, finding_id)
        .cloned()
        .ok_or_else(|| ToolError::InvalidInput("unknown finding for this task".into()))?;
    if let Some(expected) = args.get("expected_version") {
        let version = expected.as_u64().ok_or_else(|| {
            ToolError::InvalidInput("expected_version must be a nonnegative integer".into())
        })?;
        if version != finding.evidence_version {
            return Err(ToolError::Failed(
                "traffic evidence has changed; refresh and retry".into(),
            ));
        }
    }
    let bound = bindings::append(runtime, ctx, &mut finding, &traffic)?;
    if !bound.is_empty() {
        workspace.findings.insert(finding_id, finding.clone());
        workspace.activity(
            Some(ctx.task_id),
            &ctx.actor(),
            "finding_traffic_bound",
            &format!("{} records, {}", bound.len(), finding.status.label()),
        );
    }
    Ok(HandlerOutput {
        changed: !bound.is_empty(),
        traffic: bound.clone(),
        ..HandlerOutput::read(json!({
            "finding_id": finding_id,
            "bound": bound,
            "status": finding.status.label(),
            "verification_status": finding.verification_status,
            "verification_note": finding.verification_note,
            "bindings": finding.traffic.len(),
            "evidence_version": finding.evidence_version,
            "report_evidence_version": finding.report_evidence_version,
            "report_stale": finding.report_stale(),
        }))
    })
}

fn scope_request(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    subject: &str,
    args: &Value,
    reason: &str,
) -> Result<HandlerOutput, ToolError> {
    // match before normalization. the legacy scope alias is only valid on
    // the two scope tools, and cannot accompany a host, even if identical.
    let target = match (args.get("host"), args.get("scope")) {
        (Some(Value::String(host)), None) => host,
        (None, Some(Value::String(host))) if subject != "network access" => host,
        _ => return Err(ToolError::InvalidInput("one exact host is required".into())),
    };
    let host = acedia_core::guard::scope_host(target)
        .filter(|host| host == target && acedia_core::Approval::exact_host(host))
        .ok_or_else(|| ToolError::InvalidInput("one exact host is required".into()))?;
    let mut workspace = runtime.workspace.write();
    ToolRuntime::check_context(&workspace, ctx)?;
    let task = workspace
        .tasks
        .get(&ctx.task_id)
        .ok_or_else(|| ToolError::NotAuthorized("unknown task".into()))?;
    let company = workspace
        .companies
        .get(&task.company_id)
        .ok_or_else(|| ToolError::NotAuthorized("unknown company".into()))?;
    if evaluate_scope(&company.scope, &host, true) == GateDecision::Deny {
        return Ok(HandlerOutput::read(
            json!({"status": "denied", "host": host}),
        ));
    }
    match evaluate_scope(&task.scope, &host, false) {
        GateDecision::Deny => Ok(HandlerOutput::read(
            json!({"status": "denied", "host": host}),
        )),
        GateDecision::Allow if explicitly_allowed(&task.scope, &host) => Ok(HandlerOutput::read(
            json!({"status": "in_scope", "host": host}),
        )),
        _ => {
            let id = workspace.request_scope(ctx.task_id, subject, &host, reason);
            Ok(HandlerOutput::changed(json!({
                "status": "approval_pending",
                "host": host,
                "approval_id": id,
                "note": "no access was granted; an operator must approve the scope",
            })))
        }
    }
}

pub(crate) fn add_task_scope(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    scope_request(
        runtime,
        ctx,
        "task scope",
        args,
        text(args, "reason").unwrap_or_default(),
    )
}

pub(crate) fn add_company_scope(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    scope_request(
        runtime,
        ctx,
        "company scope",
        args,
        text(args, "reason").unwrap_or_default(),
    )
}

/// declares a network need without any dns lookup or connection.
pub(crate) fn network_access(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    scope_request(
        runtime,
        ctx,
        "network access",
        args,
        "agent requested network access",
    )
}

/// a credential is sealed under a task-bound key; its contents never reach a
/// trace, a log or the model again.
pub(crate) fn save_task_credential(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let database = runtime
        .database
        .as_ref()
        .ok_or_else(|| ToolError::Capability("credential storage".into()))?;
    let secrets = runtime
        .secrets
        .as_ref()
        .ok_or_else(|| ToolError::Capability("credential storage".into()))?;
    let username = short(text(args, "username").unwrap_or_default(), 120)?;
    let domain = short(text(args, "domain").unwrap_or_default(), 253)?;
    let password = text(args, "password").unwrap_or_default().to_owned();
    if password.contains('\0') {
        return Err(ToolError::InvalidInput("password is not valid text".into()));
    }
    let label = format!("{username}@{domain}");
    let aad = format!("task_credential.{}.{}", ctx.task_id, label);
    let sealed = secrets
        .seal(
            &aad,
            &serde_json::to_vec(&json!({
                "username": username,
                "password": password,
                "domain": domain,
                "notes": bounded(text(args, "notes").unwrap_or_default(), 500),
            }))
            .expect("credential serialization is infallible"),
        )
        .map_err(|_| ToolError::Failed("credential could not be sealed".into()))?;
    database
        .seal(
            "task_credentials",
            &format!("{}:{label}", ctx.task_id),
            &sealed,
        )
        .map_err(|error| ToolError::Failed(error.to_string()))?;
    runtime.workspace.write().activity(
        Some(ctx.task_id),
        &ctx.actor(),
        "credential_saved",
        &format!("label {label}"),
    );
    Ok(HandlerOutput::changed(json!({
        "label": label,
        "sealed": true,
        "note": if password.is_empty() {
            "no password was given: register or generate one, then save it"
        } else {
            "the password is sealed; only this label is listed"
        },
    })))
}

pub(crate) fn list_task_credentials(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    _args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let database = runtime
        .database
        .as_ref()
        .ok_or_else(|| ToolError::Capability("credential storage".into()))?;
    let prefix = format!("{}:", ctx.task_id);
    let labels: Vec<String> = database
        .sealed_names("task_credentials")
        .map_err(|error| ToolError::Failed(error.to_string()))?
        .into_iter()
        .filter_map(|name| name.strip_prefix(&prefix).map(str::to_owned))
        .collect();
    Ok(HandlerOutput::read(json!({"credentials": labels})))
}

/// steering appends an operator-grade note to a running intent in the
/// planner's own words.
pub(crate) fn steer_work(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let intent_id = super::graph::required_id(args, "intent_id")?;
    let message = short(
        text(args, "text")
            .or_else(|| text(args, "message"))
            .unwrap_or_default(),
        MAX_SUMMARY,
    )?;
    let mut workspace = runtime.workspace.write();
    let node = workspace
        .nodes
        .get_mut(&intent_id)
        .ok_or_else(|| ToolError::InvalidInput("unknown intent".into()))?;
    if node.task_id != ctx.task_id {
        return Err(ToolError::InvalidInput(
            "intent belongs to another task".into(),
        ));
    }
    if node.status != NodeStatus::Claimed && node.status != NodeStatus::Waiting {
        return Err(ToolError::InvalidInput(
            "only a running or waiting intent can be steered".into(),
        ));
    }
    node.body.push_str(&format!("\n\n[steer] {message}"));
    node.updated_at = now();
    workspace.activity(
        Some(ctx.task_id),
        &ctx.actor(),
        "work_steered",
        &intent_id.to_string(),
    );
    Ok(HandlerOutput::changed(
        json!({"intent_id": intent_id, "status": "steered"}),
    ))
}

/// the main agent holds back an open direction of its task. nobody may be
/// running it: a claimed intent keeps its claim.
pub(crate) fn pause_intent(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    direction_control(runtime, ctx, args, Control::Pause)
}

/// the main agent cancels an open or paused direction of its task.
pub(crate) fn cancel_intent(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    direction_control(runtime, ctx, args, Control::Cancel)
}

enum Control {
    Pause,
    Cancel,
}

fn direction_control(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
    control: Control,
) -> Result<HandlerOutput, ToolError> {
    let intent_id = super::graph::required_id(args, "intent_id")?;
    let mut workspace = runtime.workspace.write();
    ToolRuntime::check_context(&workspace, ctx)?;
    let (changed, status, event) = match control {
        Control::Pause => (
            workspace
                .pause_intent(ctx.task_id, intent_id)
                .map_err(|error| ToolError::InvalidInput(error.to_string()))?,
            "paused",
            "intent_paused",
        ),
        Control::Cancel => (
            workspace
                .cancel_direction(ctx.task_id, intent_id)
                .map_err(|error| ToolError::InvalidInput(error.to_string()))?,
            "cancelled",
            "intent_cancelled",
        ),
    };
    if changed {
        workspace.activity(
            Some(ctx.task_id),
            &ctx.actor(),
            event,
            &intent_id.to_string(),
        );
    }
    Ok(HandlerOutput::changed(
        json!({"intent_id": intent_id, "status": status, "changed": changed}),
    ))
}

pub(crate) fn kill_work(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let intent_id = super::graph::required_id(args, "intent_id")?;
    let mut workspace = runtime.workspace.write();
    let node = workspace
        .nodes
        .get_mut(&intent_id)
        .ok_or_else(|| ToolError::InvalidInput("unknown intent".into()))?;
    if node.task_id != ctx.task_id {
        return Err(ToolError::InvalidInput(
            "intent belongs to another task".into(),
        ));
    }
    if !matches!(
        node.status,
        NodeStatus::Claimed | NodeStatus::Waiting | NodeStatus::Queued | NodeStatus::Paused
    ) {
        return Err(ToolError::InvalidInput(
            "only a queued, paused, running or waiting intent can be killed".into(),
        ));
    }
    node.status = NodeStatus::Cancelled;
    node.assignee = None;
    node.updated_at = now();
    workspace.activity(
        Some(ctx.task_id),
        &ctx.actor(),
        "work_killed",
        &intent_id.to_string(),
    );
    Ok(HandlerOutput::changed(
        json!({"intent_id": intent_id, "status": "cancelled"}),
    ))
}

/// a spawned task is a draft: a model never authorizes its own work.
pub(crate) fn spawn_task(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let title = short(text(args, "title").unwrap_or_default(), MAX_SUMMARY)?;
    let mut workspace = runtime.workspace.write();
    let company_id = workspace
        .tasks
        .get(&ctx.task_id)
        .map(|task| task.company_id)
        .ok_or_else(|| ToolError::NotAuthorized("unknown task".into()))?;
    let mut task = Task::new(company_id, &title, Vec::new());
    task.constraints = vec![bounded(
        text(args, "goal")
            .or_else(|| text(args, "description"))
            .unwrap_or_default(),
        MAX_TEXT,
    )];
    let id = workspace.create_draft(task);
    Ok(HandlerOutput::changed(json!({
        "task_id": id,
        "status": "draft",
        "note": "an operator must authorize and scope this task before it can run",
    })))
}

pub(crate) fn pause_task(
    runtime: &ToolRuntime,
    _ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let task_id = super::graph::required_id(args, "task_id")?;
    let mut workspace = runtime.workspace.write();
    let task = workspace
        .tasks
        .get_mut(&task_id)
        .ok_or_else(|| ToolError::InvalidInput("unknown task".into()))?;
    if !matches!(task.phase, TaskPhase::Ready | TaskPhase::Running) {
        return Err(ToolError::InvalidInput(format!(
            "a {} task cannot be paused",
            task.phase.label()
        )));
    }
    task.phase = TaskPhase::Paused;
    task.updated_at = now();
    workspace.activity(Some(task_id), "agent", "task_paused", "pause requested");
    Ok(HandlerOutput::changed(
        json!({"task_id": task_id, "status": "paused"}),
    ))
}

/// exact-host deletion is global and irreversible.
pub(crate) fn delete_assets_by_host(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let host = acedia_core::guard::scope_host(text(args, "host").unwrap_or_default())
        .ok_or_else(|| ToolError::InvalidInput("host is required".into()))?;
    let mut workspace = runtime.workspace.write();
    let removed: Vec<Id> = workspace
        .assets
        .values()
        .filter(|asset| {
            asset.value == host
                || acedia_core::guard::scope_host(&asset.value).is_some_and(|value| value == host)
        })
        .map(|asset| asset.id)
        .collect();
    for id in &removed {
        workspace.assets.remove(id);
        workspace.anchors.retain(|(_, asset_id)| asset_id != id);
    }
    workspace.activity(
        Some(ctx.task_id),
        &ctx.actor(),
        "assets_deleted",
        &format!("{host}: {}", removed.len()),
    );
    Ok(HandlerOutput::changed(
        json!({"host": host, "removed": removed.len()}),
    ))
}

/// an operator question holds the intent; nothing else runs until answered.
pub(crate) fn ask_operator(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let intent_id = ctx
        .intent_id
        .ok_or_else(|| ToolError::InvalidInput("ask_operator needs a running intent".into()))?;
    let question = short(text(args, "question").unwrap_or_default(), 2 * 1024)?;
    let mut workspace = runtime.workspace.write();
    ToolRuntime::check_context(&workspace, ctx)?;
    let id = workspace.ask_operator(intent_id, &question);
    Ok(HandlerOutput {
        held: true,
        changed: true,
        ..HandlerOutput::read(json!({
            "status": "waiting_for_operator",
            "approval_id": id,
            "question": question,
        }))
    })
}

/// creates, refines, closes or reopens a hypothesis under a goal.
pub(crate) fn upsert_hypothesis(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let existing = super::graph::optional_id(args, "id")?;
    let status = text(args, "status").unwrap_or("open");
    if !matches!(status, "open" | "closed") {
        return Err(ToolError::InvalidInput(
            "status must be open or closed".into(),
        ));
    }
    let mut workspace = runtime.workspace.write();
    if let Some(id) = existing {
        let hypothesis = workspace
            .hypotheses
            .get(&id)
            .ok_or_else(|| ToolError::InvalidInput("unknown hypothesis".into()))?;
        if hypothesis.task_id != ctx.task_id {
            return Err(ToolError::InvalidInput(
                "hypothesis belongs to another task".into(),
            ));
        }
        let close_reason = text(args, "close_reason").unwrap_or_default().to_owned();
        let new_evidence = text(args, "new_evidence").unwrap_or_default().to_owned();
        let reopen_reason = text(args, "reopen_reason").unwrap_or_default().to_owned();
        if status == "closed" {
            if close_reason.is_empty() {
                return Err(ToolError::InvalidInput(
                    "close_reason is required when closing a hypothesis".into(),
                ));
            }
            let hypothesis = workspace.hypotheses.get_mut(&id).expect("checked above");
            hypothesis.status = HypothesisStatus::Superseded;
            hypothesis.alternative_explanation = bounded(&close_reason, MAX_SUMMARY);
            hypothesis.updated_at = now();
        } else {
            if !hypothesis.status.active() {
                if new_evidence.is_empty() || reopen_reason.is_empty() {
                    return Err(ToolError::InvalidInput(
                        "new_evidence and reopen_reason are required to reopen a closed hypothesis"
                            .into(),
                    ));
                }
                let hypothesis = workspace.hypotheses.get_mut(&id).expect("checked above");
                hypothesis.status = HypothesisStatus::Open;
                hypothesis.flat_refinements = 0;
                hypothesis.alternative_explanation = bounded(&reopen_reason, MAX_SUMMARY);
                hypothesis.updated_at = now();
            }
            let hypothesis = workspace.hypotheses.get_mut(&id).expect("checked above");
            if let Some(statement) = text(args, "hypothesis") {
                hypothesis.claim = short(statement, MAX_SUMMARY)?;
            }
            if let Some(direction) = text(args, "direction") {
                hypothesis.direction = bounded(direction, MAX_SUMMARY);
            }
        }
        if let Some(counterexample) = text(args, "counterexample")
            && !counterexample.trim().is_empty()
        {
            let _ = workspace
                .record_hypothesis_counterexample(id, &bounded(counterexample, MAX_SUMMARY));
        }
        workspace.audit_hypothesis_barriers(ctx.task_id);
        workspace.activity(
            Some(ctx.task_id),
            &ctx.actor(),
            "hypothesis_updated",
            &format!("{id} {status}"),
        );
        let hypothesis = workspace.hypotheses[&id].clone();
        return Ok(HandlerOutput::changed(json!({
            "id": id,
            "status": hypothesis.status.label(),
            "posterior": (hypothesis.posterior * 100.0).round() / 100.0,
            "barrier_flags": hypothesis.barrier_flags,
            "counterexamples": hypothesis.counterexamples.len(),
        })));
    }
    let claim = short(text(args, "hypothesis").unwrap_or_default(), MAX_SUMMARY)?;
    let goal_id = match super::graph::optional_id(args, "goal_id")? {
        Some(goal) => goal,
        None => open_goal(&workspace, ctx.task_id).ok_or_else(|| {
            ToolError::InvalidInput("goal_id is required when the task has no open goal".into())
        })?,
    };
    let parent_ids: Vec<Id> = text_list(args, "parent_ids")
        .iter()
        .filter_map(|raw| raw.parse().ok())
        .collect();
    let approach = text(args, "approach")
        .and_then(Approach::parse)
        .unwrap_or_default();
    let edge_op =
        text(args, "edge_op")
            .and_then(EdgeOp::parse)
            .unwrap_or(if parent_ids.is_empty() {
                EdgeOp::Root
            } else {
                EdgeOp::Refine
            });
    // an agent never records operator authorship; that comes only from the
    // operator's own actions.
    let author = match text(args, "author").and_then(Author::parse) {
        Some(Author::Hybrid) => Author::Hybrid,
        _ => Author::Ai,
    };
    let prior = args.get("prior").and_then(Value::as_f64).unwrap_or(0.5);
    let id = workspace
        .upsert_hypothesis(
            goal_id,
            parent_ids,
            text(args, "title").unwrap_or(&claim),
            &claim,
            approach,
            edge_op,
            author,
            prior,
            text(args, "falsification_test").unwrap_or_default(),
        )
        .map_err(|error| ToolError::InvalidInput(error.to_string()))?;
    if let Some(direction) = text(args, "direction")
        && let Some(h) = workspace.hypotheses.get_mut(&id)
    {
        h.direction = bounded(direction, MAX_SUMMARY);
    }
    if status == "closed" {
        let close_reason = text(args, "close_reason").unwrap_or_default();
        if close_reason.is_empty() {
            workspace.hypotheses.remove(&id);
            return Err(ToolError::InvalidInput(
                "close_reason is required when closing a hypothesis".into(),
            ));
        }
        if let Some(h) = workspace.hypotheses.get_mut(&id) {
            h.status = HypothesisStatus::Superseded;
            h.alternative_explanation = bounded(close_reason, MAX_SUMMARY);
            h.updated_at = now();
        }
    }
    workspace.audit_hypothesis_barriers(ctx.task_id);
    if let Some(objective) = super::graph::optional_id(args, "objective_id")?
        && let Some(objective) = workspace.objectives.get_mut(&objective)
        && objective.task_id == ctx.task_id
    {
        objective.hypothesis_id = Some(id);
    }
    let created = &workspace.hypotheses[&id];
    Ok(HandlerOutput::changed(json!({
        "id": id,
        "goal_id": goal_id,
        "status": created.status.label(),
        "approach": approach.label(),
        "edge_op": edge_op.label(),
        "posterior": created.posterior,
        "barrier_flags": created.barrier_flags,
    })))
}

/// a capability is a power observed over a target, stored as a structured
/// fact. without a recorded proof it stays unverified and proves no goal.
pub(crate) fn record_capability(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let status = text(args, "status").unwrap_or_default();
    if !matches!(status, "held" | "required" | "closed") {
        return Err(ToolError::InvalidInput(
            "status must be held, required or closed".into(),
        ));
    }
    let holder = short(text(args, "holder").unwrap_or_default(), 120)?;
    let verb = short(text(args, "verb").unwrap_or_default(), 120)?;
    let object = short(text(args, "object").unwrap_or_default(), 253)?;
    let evidence = short(text(args, "evidence").unwrap_or_default(), 2 * 1024)?;
    let confidence = text(args, "confidence").unwrap_or_default();
    if !matches!(confidence, "observed" | "inferred") {
        return Err(ToolError::InvalidInput(
            "confidence must be observed or inferred".into(),
        ));
    }
    let close_reason = text(args, "close_reason").unwrap_or_default();
    if status == "closed" && close_reason.is_empty() {
        return Err(ToolError::InvalidInput(
            "close_reason is required when a capability is closed".into(),
        ));
    }
    let proving: Vec<Id> = text_list(args, "proving_ids")
        .iter()
        .filter_map(|raw| raw.parse().ok())
        .collect();
    let asset_ids: Vec<Id> = text_list(args, "asset_ids")
        .iter()
        .filter_map(|raw| raw.parse().ok())
        .collect();
    let mut workspace = runtime.workspace.write();
    anchors_valid(&workspace, ctx, &asset_ids)?;
    let mut proven = false;
    for id in &proving {
        let node = workspace
            .nodes
            .get(id)
            .filter(|node| node.task_id == ctx.task_id)
            .ok_or_else(|| ToolError::InvalidInput(format!("unknown proving node {id}")))?;
        if node.kind == NodeKind::Finding {
            proven |= workspace.findings.values().any(|finding| {
                finding.node_id == *id
                    && finding.task_id == ctx.task_id
                    && finding.status == FindingStatus::Verified
                    && finding.verification_status == VerificationStatus::Verified
                    && !finding.asset_ids.is_empty()
                    && bindings::check_goal_proof(runtime, &workspace, finding).is_ok()
            });
        } else if node.kind == NodeKind::Fact {
            proven |= node.body.contains("\"provenance\":\"recorded_activity\"")
                || node.body.contains("\"provenance\":\"operator_input\"");
        }
    }
    let fact = ExplorationNode::new(
        ctx.task_id,
        NodeKind::Fact,
        format!("capability: {holder} {verb} {object}"),
        redact(&json!({
            "kind": "capability",
            "status": status,
            "holder": holder,
            "verb": verb,
            "object": object,
            "precondition": bounded(text(args, "precondition").unwrap_or_default(), 500),
            "evidence": evidence,
            "confidence": confidence,
            "proving_ids": proving,
            "close_reason": close_reason,
            "verified": status == "held" && proven,
            "source": "tool_output",
            "provenance": if proven { "recorded_activity" } else { "unverified" },
        }))
        .to_string(),
    );
    let fact_id = fact.id;
    let _ = workspace.insert_node(fact);
    for id in &proving {
        let _ = workspace.connect(*id, fact_id, EdgeKind::DerivedFrom);
    }
    for asset_id in &asset_ids {
        let _ = workspace.anchor(fact_id, *asset_id);
    }
    if let Some(intent_id) = ctx.intent_id {
        let _ = workspace.connect(intent_id, fact_id, EdgeKind::Yields);
    }
    workspace.activity(
        Some(ctx.task_id),
        &ctx.actor(),
        "capability_recorded",
        &format!("{status} {verb} {object}"),
    );
    Ok(HandlerOutput {
        facts: vec![fact_id],
        ..HandlerOutput::changed(json!({
            "id": fact_id,
            "status": status,
            "verified": status == "held" && proven,
            "note": if status == "held" && !proven {
                "a held capability without a recorded proof is unverified and cannot satisfy a goal"
            } else {
                "recorded"
            },
        }))
    })
}
