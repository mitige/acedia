#![forbid(unsafe_code)]
//! read-only graph, task, trace and hypothesis tools.

use super::{HandlerOutput, ToolContext, ToolError, ToolRuntime};
use crate::memory::MemoryEntry;
use acedia_core::hypothesis::{
    Gate, HypothesisStatus, ObjectiveStatus, Route, adapt_split, rank_hypotheses, route,
};
use acedia_core::model::{
    CoverageOutcome, ExplorationNode, Finding, NodeKind, NodeStatus, Severity,
};
use acedia_core::{Hypothesis, Id, Workspace};
use serde_json::{Value, json};
use uuid::Uuid;

pub(crate) fn text<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

pub(crate) fn text_list(args: &Value, key: &str) -> Vec<String> {
    match args.get(key) {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|item| item.as_str())
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .map(str::to_owned)
            .collect(),
        Some(Value::String(value)) if !value.trim().is_empty() => vec![value.trim().to_owned()],
        _ => Vec::new(),
    }
}

fn parse_id(value: &Value) -> Result<Option<Id>, ToolError> {
    let Some(raw) = value.as_str().map(str::trim).filter(|raw| !raw.is_empty()) else {
        return Ok(None);
    };
    raw.parse::<Uuid>()
        .map(Some)
        .map_err(|_| ToolError::InvalidInput("invalid node id".into()))
}

pub(crate) fn optional_id(args: &Value, key: &str) -> Result<Option<Id>, ToolError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => parse_id(value),
    }
}

pub(crate) fn required_id(args: &Value, key: &str) -> Result<Id, ToolError> {
    optional_id(args, key)?.ok_or_else(|| ToolError::InvalidInput(format!("{key} is required")))
}

pub(crate) fn id_list(args: &Value, key: &str) -> Result<Vec<Id>, ToolError> {
    let Some(value) = args.get(key) else {
        return Ok(Vec::new());
    };
    let items: Vec<&Value> = match value {
        Value::Array(items) => items.iter().collect(),
        other => vec![other],
    };
    items
        .iter()
        .map(|item| parse_id(item))
        .collect::<Result<Vec<Option<Id>>, ToolError>>()
        .map(|ids| ids.into_iter().flatten().collect())
}

pub(crate) fn limit(args: &Value, key: &str, default: usize, max: usize) -> usize {
    args.get(key)
        .and_then(Value::as_u64)
        .map_or(default, |value| value as usize)
        .clamp(1, max)
}

pub(crate) fn kind_label(kind: acedia_core::AssetKind) -> String {
    format!("{kind:?}").to_lowercase()
}

fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Info => "info",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
        Severity::Unknown => "unknown",
    }
}

fn severity(value: &str) -> Severity {
    match value.to_lowercase().as_str() {
        "info" => Severity::Info,
        "low" => Severity::Low,
        "medium" => Severity::Medium,
        "high" => Severity::High,
        "critical" => Severity::Critical,
        _ => Severity::Unknown,
    }
}

fn node_brief(node: &ExplorationNode) -> Value {
    json!({
        "id": node.id,
        "kind": node.kind.label(),
        "title": node.title,
        "status": node.status.label(),
        "hypothesis_id": node.hypothesis_id,
    })
}

fn finding_brief(finding: &Finding) -> Value {
    json!({
        "id": finding.id,
        "finding_id": finding.id,
        "node_id": finding.node_id,
        "finding_node_id": finding.node_id,
        "has_report": !finding.report.is_empty(),
        "report_evidence_version": finding.report_evidence_version,
        "report_stale": finding.report_stale(),
        "task_id": finding.task_id,
        "title": finding.title,
        "class": finding.class,
        "severity": severity_label(finding.severity),
        "status": finding.status.label(),
        "poe": finding.poe,
        "confidence": finding.confidence,
        "verification_status": finding.verification_status,
        "verification_note": finding.verification_note,
        "assets": finding.asset_ids.len(),
        "evidence": finding.evidence_ids.len(),
        "evidence_version": finding.evidence_version,
        "traffic": finding.traffic.len(),
    })
}

fn scope_patterns(workspace: &Workspace, task_id: Id) -> Vec<String> {
    workspace
        .tasks
        .get(&task_id)
        .map(|task| {
            task.scope
                .iter()
                .map(|rule| format!("{} {}", rule.decision.label(), rule.pattern))
                .collect()
        })
        .unwrap_or_default()
}

/// case-folded direction with digits collapsed, so the same direction written
/// with different ids or counts has one fingerprint.
pub(crate) fn normalize_direction(summary: &str) -> String {
    let mut fingerprint = String::new();
    let mut digit = false;
    for character in summary.to_lowercase().chars() {
        if character.is_whitespace() {
            if !fingerprint.is_empty() && !fingerprint.ends_with(' ') {
                fingerprint.push(' ');
            }
            digit = false;
        } else if character.is_ascii_digit() {
            if !digit {
                fingerprint.push('#');
            }
            digit = true;
        } else {
            digit = false;
            fingerprint.push(character);
        }
    }
    fingerprint.trim().to_owned()
}

/// a direction repeated this often among finished intents with no finding
/// since its first attempt is stagnation rather than progress.
pub(crate) fn detect_stagnation(done: &[&ExplorationNode], first_finding_at: i64) -> Vec<Value> {
    const MIN_REPEATS: usize = 3;
    let mut seen: Vec<(String, i64, String, usize)> = Vec::new();
    for node in done {
        let fingerprint = normalize_direction(&node.title);
        if fingerprint.is_empty() {
            continue;
        }
        match seen
            .iter_mut()
            .find(|(known, _, _, _)| *known == fingerprint)
        {
            Some((_, at, _, repeats)) => {
                *at = (*at).min(node.created_at);
                *repeats += 1;
            }
            None => seen.push((fingerprint, node.created_at, node.title.clone(), 1)),
        }
    }
    seen.into_iter()
        .filter(|(_, at, _, _)| *at >= first_finding_at)
        .filter(|(_, _, _, repeats)| *repeats >= MIN_REPEATS)
        .map(|(_, _, title, repeats)| json!({"direction": title, "repeats": repeats}))
        .take(3)
        .collect()
}

fn intents_view(workspace: &Workspace, task_id: Id, done_only: bool) -> Vec<Value> {
    let mut nodes: Vec<&ExplorationNode> = workspace
        .nodes
        .values()
        .filter(|node| node.task_id == task_id && node.kind == NodeKind::Intent)
        .filter(|node| (node.status == NodeStatus::Done) == done_only)
        .collect();
    nodes.sort_by_key(|node| std::cmp::Reverse(node.updated_at));
    nodes
        .into_iter()
        .take(if done_only { 10 } else { 40 })
        .map(|node| {
            json!({
                "id": node.id,
                "summary": node.title,
                "state": node.status.label(),
                "hypothesis_id": node.hypothesis_id,
                "parents": workspace.parents_of(node.id, acedia_core::EdgeKind::DerivedFrom),
                "yields": workspace.children_of(node.id, acedia_core::EdgeKind::Yields),
            })
        })
        .collect()
}

fn objectives_view(workspace: &Workspace, goal_id: Id) -> Vec<Value> {
    workspace
        .objectives_of(goal_id)
        .into_iter()
        .map(|objective| {
            json!({
                "id": objective.id,
                "parent_id": objective.parent_id,
                "title": objective.title,
                "gate": objective.gate.label(),
                "status": objective.status.label(),
                "solvability": (objective.solvability * 100.0).round() / 100.0,
                "depth": objective.depth,
                "verification_check": objective.verification_check,
            })
        })
        .collect()
}

fn hypothesis_view(hypothesis: &Hypothesis) -> Value {
    json!({
        "id": hypothesis.id,
        "goal_id": hypothesis.goal_id,
        "parent_ids": hypothesis.parent_ids,
        "title": hypothesis.title,
        "claim": hypothesis.claim,
        "approach": hypothesis.approach.label(),
        "edge_op": hypothesis.edge_op.label(),
        "status": hypothesis.status.label(),
        "author": hypothesis.author.label(),
        "posterior": (hypothesis.posterior * 100.0).round() / 100.0,
        "verified_evidence": hypothesis.verified_evidence(),
        "evidence": hypothesis.evidence.len(),
        "flat_refinements": hypothesis.flat_refinements,
        "falsification_test": hypothesis.falsification_test,
        "visits": hypothesis.visits,
    })
}

fn routing_view(workspace: &Workspace, task_id: Id) -> Value {
    let routing = route(workspace.routing_signals(task_id));
    json!({"impasse": routing.impasse, "route": routing.route.label()})
}

pub(crate) fn graph_overview(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    _args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let workspace = runtime.workspace.read();
    let task = workspace
        .tasks
        .get(&ctx.task_id)
        .ok_or_else(|| ToolError::NotAuthorized("unknown task".into()))?;
    let goals: Vec<Value> = workspace
        .nodes
        .values()
        .filter(|node| node.task_id == ctx.task_id && node.kind == NodeKind::Goal)
        .map(|node| {
            json!({
                "id": node.id,
                "title": node.title,
                "status": node.status.label(),
                "solvability": workspace
                    .objectives_of(node.id)
                    .iter()
                    .find(|objective| objective.parent_id.is_none())
                    .map(|objective| (objective.solvability * 100.0).round() / 100.0),
                "subobjectives": objectives_view(&workspace, node.id),
                "hypotheses": rank_hypotheses(workspace.hypotheses_of(node.id))
                    .into_iter()
                    .take(6)
                    .map(hypothesis_view)
                    .collect::<Vec<_>>(),
            })
        })
        .collect();
    let facts = workspace.task_nodes(ctx.task_id, NodeKind::Fact);
    let intents = workspace.task_nodes(ctx.task_id, NodeKind::Intent);
    let done: Vec<_> = intents
        .iter()
        .copied()
        .filter(|node| node.status == NodeStatus::Done)
        .collect();
    let findings: Vec<&Finding> = workspace
        .findings
        .values()
        .filter(|finding| finding.task_id == ctx.task_id)
        .collect();
    let first_finding_at = findings
        .iter()
        .filter_map(|finding| workspace.nodes.get(&finding.node_id))
        .map(|node| node.created_at)
        .min()
        .unwrap_or(i64::MIN);
    let (tested, total) = workspace.coverage(ctx.task_id);
    let value = json!({
        "task": {
            "id": task.id,
            "title": task.title,
            "phase": task.phase.label(),
            "scope": scope_patterns(&workspace, ctx.task_id),
            "constraints": task.constraints,
            "budget": {
                "used_tokens": task.budget.used_tokens,
                "max_tokens": task.budget.max_tokens,
                "max_turns": task.budget.max_turns,
            },
        },
        "counts": {
            "goals_open": workspace.open_goals(ctx.task_id).len(),
            "intents_ready": workspace.ready_frontier(ctx.task_id).len(),
            "intents_running": intents.iter().filter(|node| matches!(node.status, NodeStatus::Claimed | NodeStatus::Waiting)).count(),
            "intents_done": done.len(),
            "facts": facts.len(),
            "findings": findings.len(),
            "assets": workspace.assets.values().filter(|asset| asset.company_id == task.company_id).count(),
            "coverage": {"tested": tested, "total": total, "ledger_entries": workspace.coverage_of(ctx.task_id).len()},
        },
        "goals": goals,
        "intents": intents_view(&workspace, ctx.task_id, false),
        "recent_done_intents": intents_view(&workspace, ctx.task_id, true),
        "findings": findings.iter().take(20).map(|finding| finding_brief(finding)).collect::<Vec<_>>(),
        "assets": workspace.assets.values().filter(|asset| asset.company_id == task.company_id).take(60)
            .map(|asset| json!({"id": asset.id, "type": kind_label(asset.kind), "value": asset.value}))
            .collect::<Vec<_>>(),
        "hints": workspace.nodes.values()
            .filter(|node| node.task_id == ctx.task_id && node.kind == NodeKind::Hint)
            .map(|node| json!({"id": node.id, "hint": node.body}))
            .collect::<Vec<_>>(),
        "stagnation": detect_stagnation(&done, first_finding_at),
        "routing": routing_view(&workspace, ctx.task_id),
    });
    Ok(HandlerOutput::read(value))
}

pub(crate) fn task_brief(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    _args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let workspace = runtime.workspace.read();
    let task = workspace
        .tasks
        .get(&ctx.task_id)
        .ok_or_else(|| ToolError::NotAuthorized("unknown task".into()))?;
    Ok(HandlerOutput::read(json!({
        "id": task.id,
        "title": task.title,
        "phase": task.phase.label(),
        "category": task.category,
        "scope": scope_patterns(&workspace, ctx.task_id),
        "constraints": task.constraints,
        "goals": workspace.open_goals(ctx.task_id)
            .into_iter()
            .filter_map(|id| workspace.nodes.get(&id))
            .map(|node| json!({"id": node.id, "title": node.title, "body": node.body}))
            .collect::<Vec<_>>(),
        "hints": workspace.nodes.values()
            .filter(|node| node.task_id == ctx.task_id && node.kind == NodeKind::Hint)
            .map(|node| node.body.clone())
            .collect::<Vec<_>>(),
    })))
}

pub(crate) fn intent_context(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let intent_id = required_id(args, "intent_id")?;
    let workspace = runtime.workspace.read();
    let node = workspace
        .nodes
        .get(&intent_id)
        .ok_or_else(|| ToolError::InvalidInput("unknown intent".into()))?;
    if node.task_id != ctx.task_id {
        return Err(ToolError::InvalidInput(
            "intent belongs to another task".into(),
        ));
    }
    let yields: Vec<Id> = workspace.children_of(intent_id, acedia_core::EdgeKind::Yields);
    let parents: Vec<Value> = workspace
        .parents_of(intent_id, acedia_core::EdgeKind::DerivedFrom)
        .into_iter()
        .filter_map(|id| workspace.nodes.get(&id))
        .map(|parent| {
            json!({"id": parent.id, "kind": parent.kind.label(), "title": parent.title, "body": parent.body})
        })
        .collect();
    let assets: Vec<Value> = workspace
        .anchors
        .iter()
        .filter(|(node_id, _)| *node_id == intent_id)
        .filter_map(|(_, asset_id)| workspace.assets.get(asset_id))
        .map(|asset| json!({"id": asset.id, "type": kind_label(asset.kind), "value": asset.value}))
        .collect();
    let hypothesis = node
        .hypothesis_id
        .and_then(|id| workspace.hypotheses.get(&id))
        .map(hypothesis_view);
    Ok(HandlerOutput::read(json!({
        "intent": {"id": node.id, "title": node.title, "body": node.body, "state": node.status.label()},
        "parents": parents,
        "yields": yields,
        "assets": assets,
        "hypothesis": hypothesis,
        "constraints": workspace.tasks.get(&ctx.task_id).map(|task| task.constraints.clone()).unwrap_or_default(),
    })))
}

fn node_detail_in(workspace: &Workspace, task_id: Id, id: Id) -> Result<HandlerOutput, ToolError> {
    let node = workspace
        .nodes
        .get(&id)
        .ok_or_else(|| ToolError::InvalidInput("unknown node".into()))?;
    if node.task_id != task_id {
        return Err(ToolError::InvalidInput(
            "node belongs to another task".into(),
        ));
    }
    Ok(HandlerOutput::read(json!({
        "id": node.id,
        "kind": node.kind.label(),
        "title": node.title,
        "body": node.body,
        "status": node.status.label(),
        "hypothesis_id": node.hypothesis_id,
        "output": node.output,
        "parents": workspace.parents_of(id, acedia_core::EdgeKind::DerivedFrom),
        "yields": workspace.children_of(id, acedia_core::EdgeKind::Yields),
        "assets": workspace.anchors.iter().filter(|(node_id, _)| *node_id == id).map(|(_, asset_id)| *asset_id).collect::<Vec<_>>(),
    })))
}

pub(crate) fn node_detail(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    node_detail_in(
        &runtime.workspace.read(),
        ctx.task_id,
        required_id(args, "id")?,
    )
}

pub(crate) fn task_node_detail(
    runtime: &ToolRuntime,
    _ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let task_id = required_id(args, "task_id")?;
    let workspace = runtime.workspace.read();
    if !workspace.tasks.contains_key(&task_id) {
        return Err(ToolError::InvalidInput("unknown task".into()));
    }
    node_detail_in(&workspace, task_id, required_id(args, "id")?)
}

pub(crate) fn list_facts(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let intent_id = optional_id(args, "intent_id")?;
    let max = limit(args, "limit", 30, 200);
    let workspace = runtime.workspace.read();
    let mut facts: Vec<&ExplorationNode> = workspace
        .nodes
        .values()
        .filter(|node| node.task_id == ctx.task_id && node.kind == NodeKind::Fact)
        .filter(|node| {
            intent_id.is_none_or(|intent| {
                workspace
                    .parents_of(node.id, acedia_core::EdgeKind::Yields)
                    .contains(&intent)
                    || workspace
                        .parents_of(node.id, acedia_core::EdgeKind::DerivedFrom)
                        .contains(&intent)
            })
        })
        .collect();
    facts.sort_by_key(|node| std::cmp::Reverse(node.created_at));
    Ok(HandlerOutput::read(json!(facts
        .into_iter()
        .take(max)
        .map(|node| json!({"id": node.id, "title": node.title, "body": node.body, "created_at": node.created_at, "hypothesis_id": node.hypothesis_id}))
        .collect::<Vec<_>>())))
}

fn findings_for(
    runtime: &ToolRuntime,
    task_id: Id,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let max = limit(args, "limit", 50, 200);
    let status = text(args, "status").map(str::to_lowercase);
    let workspace = runtime.workspace.read();
    if !workspace.tasks.contains_key(&task_id) {
        return Err(ToolError::InvalidInput("unknown task".into()));
    }
    Ok(HandlerOutput::read(json!(
        workspace
            .findings
            .values()
            .filter(|finding| finding.task_id == task_id)
            .filter(|finding| status
                .as_deref()
                .is_none_or(|status| finding.status.label() == status))
            .take(max)
            .map(finding_brief)
            .collect::<Vec<_>>()
    )))
}

pub(crate) fn list_findings(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    if optional_id(args, "task_id")?.is_some_and(|id| id != ctx.task_id) {
        return Err(ToolError::Denied(
            "cannot list another task's findings".into(),
        ));
    }
    findings_for(runtime, ctx.task_id, args)
}

pub(crate) fn list_task_findings(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    if required_id(args, "task_id")? != ctx.task_id {
        return Err(ToolError::Denied(
            "cannot list another task's findings".into(),
        ));
    }
    findings_for(runtime, ctx.task_id, args)
}

pub(crate) fn list_goals(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    _args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let workspace = runtime.workspace.read();
    Ok(HandlerOutput::read(json!(workspace
        .nodes
        .values()
        .filter(|node| node.task_id == ctx.task_id && node.kind == NodeKind::Goal)
        .map(|node| {
            json!({
                "id": node.id,
                "title": node.title,
                "body": node.body,
                "status": node.status.label(),
                "proofs": workspace.parents_of(node.id, acedia_core::EdgeKind::Proves),
                "hypotheses": rank_hypotheses(workspace.hypotheses_of(node.id)).into_iter().take(4).map(hypothesis_view).collect::<Vec<_>>(),
                "subobjectives": objectives_view(&workspace, node.id),
            })
        })
        .collect::<Vec<_>>())))
}

/// unfinished goals with no ready or running work need a new direction.
pub(crate) fn planning_continuations(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    _args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let workspace = runtime.workspace.read();
    let ready = workspace.ready_frontier(ctx.task_id);
    let running: Vec<Id> = workspace
        .task_nodes(ctx.task_id, NodeKind::Intent)
        .into_iter()
        .filter(|node| matches!(node.status, NodeStatus::Claimed | NodeStatus::Waiting))
        .map(|node| node.id)
        .collect();
    let goals: Vec<Value> = workspace
        .open_goals(ctx.task_id)
        .into_iter()
        .map(|goal| {
            json!({
                "goal_id": goal,
                "title": workspace.nodes.get(&goal).map(|node| node.title.clone()).unwrap_or_default(),
                "blocked_objectives": workspace.objectives_of(goal).into_iter().filter(|objective| objective.status == ObjectiveStatus::Blocked).map(|objective| objective.id).collect::<Vec<_>>(),
                "open_hypotheses": rank_hypotheses(workspace.hypotheses_of(goal)).into_iter().take(3).map(hypothesis_view).collect::<Vec<_>>(),
            })
        })
        .collect();
    Ok(HandlerOutput::read(json!({
        "needs_planning": ready.is_empty() && running.is_empty() && !goals.is_empty(),
        "ready_intents": ready,
        "running_intents": running,
        "goals": goals,
    })))
}

fn company_assets<'a>(
    workspace: &'a Workspace,
    ctx: &ToolContext,
) -> Result<impl Iterator<Item = &'a acedia_core::Asset>, ToolError> {
    let task = workspace
        .tasks
        .get(&ctx.task_id)
        .ok_or_else(|| ToolError::NotAuthorized("unknown task".into()))?;
    Ok(workspace
        .assets
        .values()
        .filter(move |asset| asset.company_id == task.company_id))
}

pub(crate) fn list_assets(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let kind = text(args, "kind").map(str::to_lowercase);
    let max = limit(args, "limit", 100, 500);
    let workspace = runtime.workspace.read();
    Ok(HandlerOutput::read(json!(company_assets(&workspace, ctx)?
        .filter(|asset| kind.as_deref().is_none_or(|kind| kind_label(asset.kind) == kind))
        .take(max)
        .map(|asset| json!({"id": asset.id, "type": kind_label(asset.kind), "value": asset.value, "parent_id": asset.parent_id, "attributes": asset.attributes}))
        .collect::<Vec<_>>())))
}

pub(crate) fn list_untested_assets(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let max = limit(args, "limit", 50, 500);
    let workspace = runtime.workspace.read();
    let covered: std::collections::BTreeSet<Id> = workspace
        .coverage_of(ctx.task_id)
        .into_iter()
        // a justified verdict closes a check; a follow-up keeps it open.
        .filter(|entry| entry.outcome != CoverageOutcome::FollowUp)
        .map(|entry| entry.asset_id)
        .chain(
            workspace
                .anchors
                .iter()
                .filter(|(node_id, _)| {
                    workspace.nodes.get(node_id).is_some_and(|node| {
                        node.task_id == ctx.task_id && node.status == NodeStatus::Done
                    })
                })
                .map(|(_, asset_id)| *asset_id),
        )
        .collect();
    Ok(HandlerOutput::read(json!(company_assets(&workspace, ctx)?
        .filter(|asset| !covered.contains(&asset.id))
        .take(max)
        .map(|asset| json!({"id": asset.id, "type": kind_label(asset.kind), "value": asset.value}))
        .collect::<Vec<_>>())))
}

pub(crate) fn list_companies(
    runtime: &ToolRuntime,
    _ctx: &ToolContext,
    _args: &Value,
) -> Result<HandlerOutput, ToolError> {
    Ok(HandlerOutput::read(json!(runtime
        .workspace
        .read()
        .companies
        .values()
        .map(|company| {
            json!({
                "id": company.id,
                "name": company.name,
                "scope": company.scope.iter().map(|rule| format!("{} {}", rule.decision.label(), rule.pattern)).collect::<Vec<_>>(),
            })
        })
        .collect::<Vec<_>>())))
}

pub(crate) fn list_tasks(
    runtime: &ToolRuntime,
    _ctx: &ToolContext,
    _args: &Value,
) -> Result<HandlerOutput, ToolError> {
    Ok(HandlerOutput::read(json!(runtime
        .workspace
        .read()
        .tasks
        .values()
        .map(|task| json!({"id": task.id, "title": task.title, "phase": task.phase.label(), "company_id": task.company_id}))
        .collect::<Vec<_>>())))
}

pub(crate) fn task_graph(
    runtime: &ToolRuntime,
    _ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let task_id = required_id(args, "task_id")?;
    let workspace = runtime.workspace.read();
    if !workspace.tasks.contains_key(&task_id) {
        return Err(ToolError::InvalidInput("unknown task".into()));
    }
    Ok(HandlerOutput::read(json!({
        "nodes": workspace.nodes.values().filter(|node| node.task_id == task_id).take(200).map(node_brief).collect::<Vec<_>>(),
        "edges": workspace.edges.iter().filter(|edge| workspace.nodes.get(&edge.from).is_some_and(|node| node.task_id == task_id)).take(400)
            .map(|edge| json!({"from": edge.from, "to": edge.to, "kind": format!("{:?}", edge.kind).to_lowercase()}))
            .collect::<Vec<_>>(),
    })))
}

fn trace_view(entry: &MemoryEntry) -> Value {
    json!({
        "id": entry.id,
        "sequence": entry.sequence,
        "worker": entry.worker,
        "intent_id": entry.intent_id,
        "tool": entry.tool,
        "input": entry.input,
        "output": entry.output.chars().take(1500).collect::<String>(),
        "success": entry.success,
    })
}

pub(crate) fn list_worker_traces(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    _args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let workers = runtime.memory.read().list_worker_traces(ctx.task_id);
    let intents: Vec<Value> = runtime
        .workspace
        .read()
        .task_nodes(ctx.task_id, NodeKind::Intent)
        .into_iter()
        .map(|node| json!({"intent_id": node.id, "summary": node.title, "state": node.status.label()}))
        .collect();
    Ok(HandlerOutput::read(json!({
        "workers": workers
            .into_iter()
            .map(|(worker, calls, last)| json!({"worker": worker, "steps": calls, "last_sequence": last}))
            .collect::<Vec<_>>(),
        "intents": intents,
    })))
}

/// a worker's steps, one intent's steps, or the selected step ids of either.
pub(crate) fn get_worker_trace(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let intent_id = optional_id(args, "intent_id")?;
    let steps = id_list(args, "step_ids")?;
    let max = limit(args, "limit", 40, 200);
    let memory = runtime.memory.read();
    let mut entries: Vec<MemoryEntry> = match intent_id {
        Some(intent) => memory.intent_trace(ctx.task_id, intent),
        None => memory
            .get_worker_trace(ctx.task_id, &ctx.worker)
            .into_iter()
            .cloned()
            .collect(),
    };
    entries.sort_by_key(|entry| entry.sequence);
    let selected: Vec<MemoryEntry> = if steps.is_empty() {
        entries.into_iter().take(max).collect()
    } else {
        steps
            .iter()
            .filter_map(|step| entries.iter().find(|entry| entry.id == *step).cloned())
            .collect()
    };
    Ok(HandlerOutput::untrusted(json!(
        selected.iter().map(trace_view).collect::<Vec<_>>()
    )))
}

pub(crate) fn search_traces(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    search_traces_in(runtime, ctx.task_id, args)
}

// there is no inherited-session grant in this build. knowing another task's
// uuid, even in the same company, is not permission to read its trace.
fn trace_owner(ctx: &ToolContext, args: &Value) -> Result<Id, ToolError> {
    let id = required_id(args, "task_id")?;
    if id != ctx.task_id {
        return Err(ToolError::Denied(
            "worker traces are private to the active task".into(),
        ));
    }
    Ok(id)
}

pub(crate) fn task_worker_trace(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let task_id = trace_owner(ctx, args)?;
    let intent_id = required_id(args, "intent_id")?;
    if !runtime.workspace.read().tasks.contains_key(&task_id) {
        return Err(ToolError::InvalidInput("unknown task".into()));
    }
    let entries = runtime.memory.read().intent_trace(task_id, intent_id);
    Ok(HandlerOutput::untrusted(json!(
        entries.iter().map(trace_view).collect::<Vec<_>>()
    )))
}

pub(crate) fn task_worker_traces(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    trace_owner(ctx, args)?;
    list_worker_traces(runtime, ctx, args)
}

pub(crate) fn search_task_traces(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    search_traces_in(runtime, trace_owner(ctx, args)?, args)
}

fn search_traces_in(
    runtime: &ToolRuntime,
    task_id: Id,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let query =
        text(args, "query").ok_or_else(|| ToolError::InvalidInput("query is required".into()))?;
    let max = limit(args, "limit", 20, 100);
    if !runtime.workspace.read().tasks.contains_key(&task_id) {
        return Err(ToolError::InvalidInput("unknown task".into()));
    }
    let found: Vec<MemoryEntry> = runtime
        .memory
        .read()
        .search_all_worker_traces(task_id, query, max)
        .into_iter()
        .cloned()
        .collect();
    Ok(HandlerOutput::untrusted(json!(
        found.iter().map(trace_view).collect::<Vec<_>>()
    )))
}

pub(crate) fn worker_output(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let intent_id = required_id(args, "intent_id")?;
    let workspace = runtime.workspace.read();
    let node = workspace
        .nodes
        .get(&intent_id)
        .ok_or_else(|| ToolError::InvalidInput("unknown intent".into()))?;
    if node.task_id != ctx.task_id {
        return Err(ToolError::InvalidInput(
            "intent belongs to another task".into(),
        ));
    }
    Ok(HandlerOutput::untrusted(json!({
        "intent_id": node.id,
        "state": node.status.label(),
        "output": node.output.clone().unwrap_or_default(),
        "facts": workspace.children_of(intent_id, acedia_core::EdgeKind::Yields)
            .into_iter()
            .filter_map(|id| workspace.nodes.get(&id))
            .filter(|node| node.kind == NodeKind::Fact)
            .map(|node| json!({"id": node.id, "title": node.title}))
            .collect::<Vec<_>>(),
    })))
}

pub(crate) fn llm_profiles(
    runtime: &ToolRuntime,
    _ctx: &ToolContext,
    _args: &Value,
) -> Result<HandlerOutput, ToolError> {
    Ok(HandlerOutput::read(json!(runtime
        .pool
        .profiles()
        .into_iter()
        .map(|profile| {
            json!({
                "id": profile.id,
                "provider": profile.provider.label(),
                "model": profile.model,
                "credential": profile.api_key_ref.as_ref().map(|_| "reference").unwrap_or("keyless"),
            })
        })
        .collect::<Vec<_>>())))
}

/// ranked hypotheses, their sub-objectives and the next-turn routing.
pub(crate) fn hypothesis_tree(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let goal_id = optional_id(args, "goal_id")?;
    let workspace = runtime.workspace.read();
    let goals: Vec<Id> = match goal_id {
        Some(goal) => vec![goal],
        None => workspace.open_goals(ctx.task_id),
    };
    let mut active: Vec<&Hypothesis> = goals
        .iter()
        .flat_map(|goal| workspace.hypotheses_of(*goal))
        .filter(|hypothesis| hypothesis.status.active())
        .collect();
    active.sort_by_key(|hypothesis| std::cmp::Reverse(hypothesis.created_at));
    let duplicates = acedia_core::hypothesis::near_duplicates(&active);
    let objectives: Vec<Value> = goals
        .iter()
        .flat_map(|goal| objectives_view(&workspace, *goal))
        .collect();
    let routing = route(workspace.routing_signals(ctx.task_id));
    Ok(HandlerOutput::read(json!({
        "hypotheses": rank_hypotheses(active.iter().copied()).into_iter().take(12).map(hypothesis_view).collect::<Vec<_>>(),
        "subobjectives": objectives,
        "near_duplicates": duplicates.into_iter()
            .map(|(left, right, overlap)| json!({"left": left, "right": right, "overlap": (overlap * 100.0).round() / 100.0}))
            .collect::<Vec<_>>(),
        "routing": {
            "impasse": routing.impasse,
            "route": routing.route.label(),
            "note": match routing.route {
                Route::Act => "plan or claim the intent that tests the highest ranked hypothesis",
                Route::Verify => "verify strong but unproven claims before opening new directions",
                Route::AskHuman => "an operator decision is needed: use ask_operator, then wait",
                Route::Abstain => "the budget is nearly spent with nothing supported: settle and report honestly",
            },
        },
    })))
}

/// splits a blocked sub-objective into a minimal probe, the core validation
/// and a false-positive check.
pub(crate) fn decompose_goal(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let goal_id = required_id(args, "goal_id")?;
    let mut workspace = runtime.workspace.write();
    match workspace.nodes.get(&goal_id) {
        Some(goal) if goal.task_id == ctx.task_id && goal.kind == NodeKind::Goal => {}
        _ => {
            return Err(ToolError::InvalidInput(
                "goal_id must name a goal of this task".into(),
            ));
        }
    }
    let objective_id =
        optional_id(args, "objective_id")?.unwrap_or_else(|| workspace.objective_for_goal(goal_id));
    let children =
        adapt_split(&mut workspace.objectives, objective_id).map_err(ToolError::InvalidInput)?;
    let views: Vec<Value> = children
        .iter()
        .map(|id| {
            let objective = &workspace.objectives[id];
            json!({
                "id": objective.id,
                "title": objective.title,
                "statement": objective.statement,
                "tactic_hint": objective.tactic_hint,
                "verification_check": objective.verification_check,
            })
        })
        .collect();
    let solvability = workspace.objectives[&objective_id].solvability;
    workspace.activity(
        Some(ctx.task_id),
        &ctx.actor(),
        "goal_decomposed",
        &format!("{objective_id} split into three checks"),
    );
    Ok(HandlerOutput::changed(json!({
        "objective_id": objective_id,
        "gate": Gate::And.label(),
        "children": views,
        "solvability": (solvability * 100.0).round() / 100.0,
    })))
}

pub(crate) fn finding_traffic(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let finding_id = required_id(args, "finding_id")?;
    let workspace = runtime.workspace.read();
    let finding = workspace
        .standalone_finding(ctx.task_id, finding_id)
        .ok_or_else(|| ToolError::InvalidInput("unknown finding for this task".into()))?;
    let records = super::bindings::load(runtime, finding)?;
    let bindings: Vec<Value> = finding
        .traffic
        .iter()
        .zip(&records)
        .map(|(binding, record)| {
            json!({
                "exchange_id": binding.exchange_id,
                "rewritten": record.source.as_ref().map(|source| source.rewritten),
                "rewrite_rule_ids": record.source.as_ref().map(|source| &source.rewrite_rule_ids),
                "evidence_id": binding.evidence_id,
                "role": binding.role.label(),
                "note": binding.note,
                "bound_by": binding.bound_by,
            })
        })
        .collect();
    let digests: Vec<_> = records.iter().map(|record| &record.sha256).collect();
    let (assessment, note) = acedia_core::evidence::assess_quotes(finding, &records);
    let verified = assessment == acedia_core::VerificationStatus::Verified;
    Ok(HandlerOutput::untrusted(json!({
        "verification_status": assessment,
        "verification_note": note,
        "version": finding.evidence_version,
        "finding_id": finding.id,
        "finding_node_id": finding.node_id,
        "report_evidence_version": finding.report_evidence_version,
        "report_stale": finding.report_stale(),
        "bindings": bindings,
        "evidence_version": finding.evidence_version,
        "quotes_verified": verified,
        "evidence_digests": digests,
        "quotes": finding.quotes,
        "verification_basis": if finding.report_quotes.is_some() || !finding.report.is_empty() { "report claims" } else { "original quotes" },
        "status": finding.status.label(),
    })))
}

pub(crate) fn retest_context(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let finding_id = required_id(args, "finding_id")?;
    let workspace = runtime.workspace.read();
    let finding = workspace
        .standalone_finding(ctx.task_id, finding_id)
        .ok_or_else(|| ToolError::InvalidInput("unknown finding for this task".into()))?;
    let history: Vec<Value> = workspace
        .retests
        .iter()
        .filter(|retest| retest.finding_id == finding_id)
        .map(|retest| json!({"result": retest.result, "conditions": retest.conditions, "at": retest.at}))
        .collect();
    Ok(HandlerOutput::untrusted(json!({
        "finding": finding_brief(finding),
        "traffic": finding.traffic.iter().map(|binding| binding.exchange_id).collect::<Vec<_>>(),
        "retests": history,
    })))
}

/// keeps the hypothesis tree in sync with intent claims: a claim puts its
/// hypothesis under test.
pub(crate) fn mark_testing(workspace: &mut Workspace, intent_id: Id) {
    let Some(hypothesis_id) = workspace
        .nodes
        .get(&intent_id)
        .and_then(|node| node.hypothesis_id)
    else {
        return;
    };
    if let Some(hypothesis) = workspace.hypotheses.get_mut(&hypothesis_id)
        && hypothesis.status == HypothesisStatus::Open
    {
        hypothesis.status = HypothesisStatus::Testing;
        hypothesis.visits += 1;
    }
}

/// a severity parsed from tool input; unknown words stay unknown rather than
/// being silently upgraded.
pub(crate) fn parse_severity(value: &str) -> Severity {
    severity(value)
}
