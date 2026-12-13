#![forbid(unsafe_code)]
//! Active-SLAM coverage frontier and operator waivers (mirrors upstream
//! `db/coverage_frontier.go` and `agent/coverage_frontier.go`).
//!
//! cells are `(surface, risk_area, actor)` bounded to 2,000 cells/task and 32
//! risk classes. built-in profiles are `web_api`, `auth_access`, and
//! `recon_surface`. in coverage mode, goal settlement / `prove_goal` is
//! blocked while any `untested` or `running` cell remains unless an operator
//! waives it with a reason.

use crate::envelope::DataEnvelope;
use acedia_core::guard::{GateDecision, evaluate_scope, scope_host};
use acedia_core::model::{
    CoverageOutcome, FrontierCell, FrontierState, Id, TaskMode, Workspace, now,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_FRONTIER_CELLS_PER_TASK: usize = 2000;
pub const MAX_COVERAGE_RISK_CLASSES: usize = 32;
pub const MAX_COVERAGE_RISK_AREA_CHARS: usize = 64;
pub const MAX_COVERAGE_ACTOR_CHARS: usize = 128;
pub const MAX_WAIVER_REASON_CHARS: usize = 500;
const FRONTIER_FIELD: &str = "coverage_frontier";
const PLANNER_TOP_UNCOVERED: usize = 10;
const BLOCKER_PREVIEW: usize = 5;

pub fn coverage_profile_names() -> &'static [&'static str] {
    &["auth_access", "recon_surface", "web_api"]
}

pub fn coverage_profile_classes(profile: &str) -> Option<&'static [&'static str]> {
    match profile.trim().to_ascii_lowercase().as_str() {
        "web_api" => Some(&[
            "route_discovery",
            "authn_authz",
            "idor_bola",
            "injection",
            "ssrf",
            "business_logic",
            "misconfig",
        ]),
        "auth_access" => Some(&[
            "authn_bypass",
            "session_mgmt",
            "idor_bola",
            "privilege_escalation",
            "csrf_cors",
        ]),
        "recon_surface" => Some(&[
            "subdomain_asset",
            "port_service",
            "route_discovery",
            "js_static_secrets",
            "misconfig",
        ]),
        _ => None,
    }
}

fn normalize_field(raw: &str) -> String {
    raw.trim()
        .to_ascii_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join("_")
}

/// validates `task_mode`, `coverage_profile`, and custom `risk_classes`.
/// in coverage mode with neither profile nor classes, defaults to `web_api`.
pub fn normalize_task_mode_and_coverage(
    mode: &str,
    profile: &str,
    classes: &[String],
) -> Result<(TaskMode, String, Vec<String>), String> {
    let parsed_mode = TaskMode::parse(mode)
        .ok_or_else(|| "invalid task_mode: must be goal or coverage".to_owned())?;
    let mut prof = profile.trim().to_ascii_lowercase();
    let mut merged: Vec<String> = Vec::new();
    if !prof.is_empty() {
        let preset = coverage_profile_classes(&prof).ok_or_else(|| {
            format!(
                "unknown coverage_profile {prof:?} (valid: {})",
                coverage_profile_names().join(", ")
            )
        })?;
        merged.extend(preset.iter().map(|s| (*s).to_owned()));
    }
    for raw in classes {
        let c = normalize_field(raw);
        if c.is_empty() {
            continue;
        }
        if c.chars().count() > MAX_COVERAGE_RISK_AREA_CHARS {
            return Err(format!(
                "coverage risk class exceeds max length {MAX_COVERAGE_RISK_AREA_CHARS}"
            ));
        }
        merged.push(c);
    }
    if parsed_mode == TaskMode::Coverage && merged.is_empty() {
        prof = "web_api".to_owned();
        merged.extend(
            coverage_profile_classes("web_api")
                .expect("built-in profile")
                .iter()
                .map(|s| (*s).to_owned()),
        );
    }
    let mut seen = BTreeSet::new();
    let mut deduped = Vec::new();
    for c in merged {
        if seen.insert(c.clone()) {
            deduped.push(c);
            if deduped.len() == MAX_COVERAGE_RISK_CLASSES {
                break;
            }
        }
    }
    Ok((parsed_mode, prof, deduped))
}

/// configures coverage mode on an existing task and materializes its frontier.
pub fn configure_task_coverage(
    workspace: &mut Workspace,
    task_id: Id,
    mode: &str,
    profile: &str,
    classes: &[String],
) -> Result<usize, String> {
    let (parsed_mode, prof, risk_classes) =
        normalize_task_mode_and_coverage(mode, profile, classes)?;
    {
        let task = workspace
            .tasks
            .get_mut(&task_id)
            .ok_or_else(|| "unknown task".to_owned())?;
        task.mode = parsed_mode;
        task.coverage_profile = prof;
        task.coverage_risk_classes = risk_classes;
        task.updated_at = now();
    }
    Ok(materialize_frontier(workspace, task_id))
}

/// materializes `(surface, risk_area, actor)` cells from in-scope company
/// assets × configured risk classes up to `MAX_FRONTIER_CELLS_PER_TASK` (2,000),
/// preserving states of existing cells.
pub fn materialize_frontier(workspace: &mut Workspace, task_id: Id) -> usize {
    let Some(task) = workspace.tasks.get(&task_id).cloned() else {
        return 0;
    };
    if task.mode != TaskMode::Coverage {
        return 0;
    }
    let company_scope = workspace
        .companies
        .get(&task.company_id)
        .map(|c| c.scope.clone())
        .unwrap_or_default();
    let risk_classes = if task.coverage_risk_classes.is_empty() {
        coverage_profile_classes("web_api")
            .unwrap_or(&[])
            .iter()
            .map(|s| (*s).to_owned())
            .collect::<Vec<_>>()
    } else {
        task.coverage_risk_classes.clone()
    };
    let mut assets: Vec<(Id, String)> = workspace
        .assets
        .values()
        .filter(|a| a.company_id == task.company_id)
        .filter(|a| {
            scope_host(&a.value).is_some_and(|host| {
                evaluate_scope(&company_scope, &host, true) != GateDecision::Deny
                    && evaluate_scope(&task.scope, &a.value, true) == GateDecision::Allow
            })
        })
        .map(|a| (a.id, a.value.clone()))
        .collect();
    assets.sort_by(|a, b| a.1.cmp(&b.1));

    let cells = workspace.frontier.entry(task_id).or_default();
    let mut existing: BTreeSet<(String, String, String)> = cells
        .iter()
        .map(|c| (c.surface.clone(), c.risk_area.clone(), c.actor.clone()))
        .collect();
    let clock = now();
    let mut added = 0usize;
    'outer: for (asset_id, surface) in assets {
        for risk_area in &risk_classes {
            if cells.len() >= MAX_FRONTIER_CELLS_PER_TASK {
                break 'outer;
            }
            let key = (surface.clone(), risk_area.clone(), String::new());
            if existing.insert(key) {
                cells.push(FrontierCell {
                    surface: surface.clone(),
                    risk_area: risk_area.clone(),
                    actor: String::new(),
                    state: FrontierState::Untested,
                    asset_id: Some(asset_id),
                    intent_id: None,
                    evidence: String::new(),
                    waiver_reason: String::new(),
                    waived_by: String::new(),
                    updated_at: clock,
                });
                added += 1;
            }
        }
    }
    added
}

/// maps a `record_coverage` outcome (with evidence/reason) to a frontier state.
pub fn frontier_state_for_outcome(
    outcome: CoverageOutcome,
    reason: &str,
    evidence: &str,
) -> FrontierState {
    match outcome {
        CoverageOutcome::Tested => {
            if !evidence.trim().is_empty() {
                FrontierState::VerifiedClean
            } else {
                FrontierState::Untested
            }
        }
        CoverageOutcome::NoIssueFound => {
            if !evidence.trim().is_empty() {
                FrontierState::VerifiedClean
            } else {
                FrontierState::Untested
            }
        }
        CoverageOutcome::RuledOut | CoverageOutcome::NotApplicable => {
            if !reason.trim().is_empty() {
                FrontierState::OutOfScope
            } else {
                FrontierState::Untested
            }
        }
        CoverageOutcome::FollowUp => FrontierState::Untested,
    }
}

/// updates matching frontier cell(s) when coverage is recorded for an asset.
/// if `risk_area` is provided, updates that specific cell; otherwise updates
/// matching open cells for `asset_id`.
#[allow(clippy::too_many_arguments)]
pub fn apply_coverage_to_frontier(
    workspace: &mut Workspace,
    task_id: Id,
    asset_id: Id,
    outcome: CoverageOutcome,
    reason: &str,
    evidence: &str,
    risk_area: Option<&str>,
    actor: Option<&str>,
    vulnerable: bool,
) -> usize {
    let state = if vulnerable {
        FrontierState::Vulnerable
    } else {
        frontier_state_for_outcome(outcome, reason, evidence)
    };
    let surface = workspace
        .assets
        .get(&asset_id)
        .map(|a| a.value.clone())
        .unwrap_or_default();
    let norm_risk = risk_area.map(normalize_field).filter(|s| !s.is_empty());
    let norm_actor = actor.map(normalize_field).unwrap_or_default();
    let clock = now();
    let mut updated = 0usize;
    if let Some(cells) = workspace.frontier.get_mut(&task_id) {
        for cell in cells.iter_mut() {
            let asset_matches =
                cell.asset_id == Some(asset_id) || (!surface.is_empty() && cell.surface == surface);
            if !asset_matches {
                continue;
            }
            if let Some(ref target_risk) = norm_risk
                && &cell.risk_area != target_risk
            {
                continue;
            }
            if !norm_actor.is_empty() && cell.actor != norm_actor {
                continue;
            }
            if cell.state == FrontierState::Waived {
                continue;
            }
            cell.state = state;
            if !evidence.trim().is_empty() {
                cell.evidence = evidence.trim().chars().take(500).collect();
            }
            cell.updated_at = clock;
            updated += 1;
        }
    }
    updated
}

/// operator waiver for a frontier cell. requires a non-empty reason (<= 500 chars)
/// and `waived_by == "operator"`.
pub fn waive_frontier_cell(
    workspace: &mut Workspace,
    task_id: Id,
    surface: &str,
    risk_area: &str,
    actor: &str,
    reason: &str,
    waived_by: &str,
) -> Result<(), String> {
    if waived_by != "operator" {
        return Err("only the operator may waive a coverage frontier cell".into());
    }
    let reason = reason.trim();
    if reason.is_empty() {
        return Err("waiver reason is required".into());
    }
    if reason.chars().count() > MAX_WAIVER_REASON_CHARS {
        return Err(format!(
            "waiver reason exceeds max length {MAX_WAIVER_REASON_CHARS}"
        ));
    }
    let surface_l = surface.trim().to_ascii_lowercase();
    let risk_l = normalize_field(risk_area);
    let actor_l = normalize_field(actor);
    if actor_l.chars().count() > MAX_COVERAGE_ACTOR_CHARS {
        return Err(format!(
            "actor exceeds max length {MAX_COVERAGE_ACTOR_CHARS}"
        ));
    }
    let cells = workspace
        .frontier
        .get_mut(&task_id)
        .ok_or_else(|| "task has no coverage frontier".to_owned())?;
    let cell = cells
        .iter_mut()
        .find(|c| c.surface == surface_l && c.risk_area == risk_l && c.actor == actor_l)
        .ok_or_else(|| "matching frontier cell not found".to_owned())?;
    cell.state = FrontierState::Waived;
    cell.waiver_reason = reason.to_owned();
    cell.waived_by = waived_by.to_owned();
    cell.updated_at = now();
    let label = cell.label();
    workspace.activity(
        Some(task_id),
        "operator",
        "frontier_cell_waived",
        &format!("{label} ({reason})"),
    );
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageFrontierReport {
    pub task_mode: TaskMode,
    pub profile: String,
    pub risk_classes: Vec<String>,
    pub counts_by_state: BTreeMap<String, usize>,
    pub open_count: usize,
    pub total_count: usize,
    pub capped: bool,
    pub top_uncovered: Vec<FrontierCell>,
}

pub fn frontier_summary(
    workspace: &Workspace,
    task_id: Id,
    top_n: usize,
) -> Option<CoverageFrontierReport> {
    let task = workspace.tasks.get(&task_id)?;
    let cells = workspace
        .frontier
        .get(&task_id)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let mut counts = BTreeMap::new();
    let mut open = Vec::new();
    for cell in cells {
        *counts.entry(cell.state.label().to_owned()).or_insert(0) += 1;
        if cell.state.is_open() {
            open.push(cell.clone());
        }
    }
    open.sort_by(|a, b| {
        (
            a.state != FrontierState::Untested,
            &a.risk_area,
            &a.surface,
            &a.actor,
        )
            .cmp(&(
                b.state != FrontierState::Untested,
                &b.risk_area,
                &b.surface,
                &b.actor,
            ))
    });
    let open_count = open.len();
    let limit = if top_n == 0 {
        PLANNER_TOP_UNCOVERED
    } else {
        top_n
    };
    open.truncate(limit);
    Some(CoverageFrontierReport {
        task_mode: task.mode,
        profile: task.coverage_profile.clone(),
        risk_classes: task.coverage_risk_classes.clone(),
        counts_by_state: counts,
        open_count,
        total_count: cells.len(),
        capped: cells.len() >= MAX_FRONTIER_CELLS_PER_TASK,
        top_uncovered: open,
    })
}

/// renders the coverage-mode Active-SLAM frontier block inside `env` for the
/// planner prompt. returns empty string in goal mode.
pub fn render_coverage_frontier(
    report: &CoverageFrontierReport,
    wrapup: bool,
    env: &DataEnvelope,
) -> String {
    if report.task_mode != TaskMode::Coverage {
        return String::new();
    }
    let states: Vec<String> = [
        "untested",
        "running",
        "verified_clean",
        "vulnerable",
        "out_of_scope",
        "waived",
    ]
    .iter()
    .filter_map(|st| {
        report
            .counts_by_state
            .get(*st)
            .filter(|n| **n > 0)
            .map(|n| format!("{st} {n}"))
    })
    .collect();
    let summary = if states.is_empty() {
        "empty".to_owned()
    } else {
        states.join(", ")
    };
    let mut out = if wrapup {
        format!(
            "\n\n[coverage frontier (coverage mode, wrap-up): {} uncovered blind spot(s) remaining out of {} total ({summary}).]",
            report.open_count, report.total_count
        )
    } else {
        let mut head = format!(
            "\n\n[coverage frontier (coverage mode): open {} / total {} ({summary}); task completion requires 0 uncovered cells or operator waiver]",
            report.open_count, report.total_count
        );
        if !report.risk_classes.is_empty() {
            head.push_str(&format!(
                " risk_classes=[{}]",
                report.risk_classes.join(", ")
            ));
        }
        head
    };
    if report.top_uncovered.is_empty() {
        return out;
    }
    let lines: Vec<String> = report
        .top_uncovered
        .iter()
        .map(|c| format!("- {}", c.label()))
        .collect();
    out.push_str(
        "\ntop uncovered blind spots (dispatch intents targeting these and record outcomes via record_coverage):\n",
    );
    out.push_str(&env.wrap(FRONTIER_FIELD, &lines.join("\n")));
    let rem = report.open_count.saturating_sub(report.top_uncovered.len());
    if rem > 0 {
        out.push_str(&format!("\n- and {rem} more uncovered cells"));
    }
    out
}

/// returns a non-empty refusal message when a coverage-mode task still has
/// uncovered (`untested` or `running`) frontier cells. returns `None` in goal
/// mode or once 0 open cells remain.
pub fn coverage_frontier_blocker(workspace: &Workspace, task_id: Id) -> Option<String> {
    let report = frontier_summary(workspace, task_id, BLOCKER_PREVIEW)?;
    if report.task_mode != TaskMode::Coverage || report.open_count == 0 {
        return None;
    }
    let preview: Vec<String> = report
        .top_uncovered
        .iter()
        .map(FrontierCell::label)
        .collect();
    let rem = report.open_count.saturating_sub(preview.len());
    let detail = if rem > 0 {
        format!("{} (+{rem} more)", preview.join("; "))
    } else {
        preview.join("; ")
    };
    Some(format!(
        "coverage mode requires 0 uncovered frontier cells ({} remaining: {detail}); cover them via record_coverage or have an operator waive them",
        report.open_count
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use acedia_core::model::{Asset, AssetKind, ScopeRule, Task};

    #[test]
    fn profiles_caps_materialization_waivers_and_completion_blocker_work() {
        // default profile in coverage mode is web_api; 32-class cap enforced.
        let (mode, prof, classes) = normalize_task_mode_and_coverage("coverage", "", &[]).unwrap();
        assert_eq!(mode, TaskMode::Coverage);
        assert_eq!(prof, "web_api");
        assert_eq!(classes.len(), 7);
        let many: Vec<String> = (0..40).map(|i| format!("risk_{i}")).collect();
        let (_, _, capped) = normalize_task_mode_and_coverage("coverage", "", &many).unwrap();
        assert_eq!(capped.len(), MAX_COVERAGE_RISK_CLASSES);
        assert!(normalize_task_mode_and_coverage("coverage", "unknown", &[]).is_err());

        let mut ws = Workspace::default();
        let company = ws.add_company("lab", vec![]);
        let a1 = ws
            .insert_asset(Asset::new(company, AssetKind::Ip, "127.0.0.1", None))
            .0;
        let _out = ws
            .insert_asset(Asset::new(
                company,
                AssetKind::RootDomain,
                "outside.test",
                None,
            ))
            .0;
        let mut task = Task::new(company, "cov", vec![ScopeRule::allow("127.0.0.1")]);
        task.authorized = true;
        let task_id = ws.create_task(task).unwrap();
        let added =
            configure_task_coverage(&mut ws, task_id, "coverage", "auth_access", &[]).unwrap();
        // only in-scope 127.0.0.1 materialized × 5 auth_access classes = 5 cells.
        assert_eq!(added, 5);
        let blocker = coverage_frontier_blocker(&ws, task_id).expect("5 open cells block");
        assert!(blocker.contains("5 remaining"), "{blocker}");
        // planner block frames blind spots in DataEnvelope.
        let rep = frontier_summary(&ws, task_id, 10).unwrap();
        let env = DataEnvelope::with_nonce("abc123", true);
        let block = render_coverage_frontier(&rep, false, &env);
        assert!(block.contains("[[ACEDIA_DATA nonce=abc123 field=coverage_frontier]]"));
        assert!(block.contains("authn_bypass @ 127.0.0.1"));

        // operator waiver requires non-empty reason and operator role.
        assert!(
            waive_frontier_cell(
                &mut ws,
                task_id,
                "127.0.0.1",
                "csrf_cors",
                "",
                "reason",
                "agent"
            )
            .is_err()
        );
        assert!(
            waive_frontier_cell(
                &mut ws,
                task_id,
                "127.0.0.1",
                "csrf_cors",
                "",
                "",
                "operator"
            )
            .is_err()
        );
        waive_frontier_cell(
            &mut ws,
            task_id,
            "127.0.0.1",
            "csrf_cors",
            "",
            "api uses bearer tokens only",
            "operator",
        )
        .unwrap();
        // cover the remaining 4 cells with evidence -> blocker clears!
        for risk in [
            "authn_bypass",
            "session_mgmt",
            "idor_bola",
            "privilege_escalation",
        ] {
            let n = apply_coverage_to_frontier(
                &mut ws,
                task_id,
                a1,
                CoverageOutcome::NoIssueFound,
                "",
                "checked with recorded GET/POST controls",
                Some(risk),
                None,
                false,
            );
            assert_eq!(n, 1);
        }
        assert!(coverage_frontier_blocker(&ws, task_id).is_none());
    }

    #[test]
    fn frontier_enforces_2000_cell_cap_per_task() {
        let mut ws = Workspace::default();
        let company = ws.add_company("lab", vec![]);
        for i in 0..100 {
            ws.insert_asset(Asset::new(
                company,
                AssetKind::Subdomain,
                format!("s{i}.example.test"),
                None,
            ));
        }
        let mut task = Task::new(company, "big", vec![ScopeRule::allow("*.example.test")]);
        task.authorized = true;
        let task_id = ws.create_task(task).unwrap();
        let classes: Vec<String> = (0..30).map(|i| format!("c{i}")).collect();
        let added = configure_task_coverage(&mut ws, task_id, "coverage", "", &classes).unwrap();
        assert_eq!(added, MAX_FRONTIER_CELLS_PER_TASK);
        let rep = frontier_summary(&ws, task_id, 5).unwrap();
        assert!(rep.capped);
        assert_eq!(rep.total_count, MAX_FRONTIER_CELLS_PER_TASK);
    }
}
