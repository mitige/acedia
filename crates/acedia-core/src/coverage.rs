#![forbid(unsafe_code)]
//! the coverage ledger of a task: which assets of its scope were examined,
//! with what verdict, and what is still open. it is computed from the
//! recorded entries each time it is read, never stored, so it cannot drift
//! from them.
//!
//! acedia records a verdict per asset. the reference application records one
//! per surface and risk class. the rules are the same in both:
//!
//! - a follow-up is an open gap;
//! - a negative verdict without its evidence is a gap, never a clean result;
//! - a ruled-out or not-applicable verdict without its reason is a gap;
//! - an asset of the scope with no entry was never examined. it is listed
//!   first, and it is never clean.
//!
//! the absence of a finding closes nothing.

use crate::model::{CoverageEntry, CoverageOutcome, Id, TaskPhase, Workspace};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gap {
    Unrecorded,
    FollowUp,
    MissingEvidence,
    MissingReason,
}

impl Gap {
    pub fn label(self) -> &'static str {
        match self {
            Self::Unrecorded => "unrecorded_asset",
            Self::FollowUp => "needs_follow_up",
            Self::MissingEvidence => "missing_evidence",
            Self::MissingReason => "missing_reason",
        }
    }
}

/// one open item of the ledger.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageGap {
    pub kind: String,
    pub asset_id: Id,
    /// the entry whose verdict left the gap. absent when the asset has no
    /// entry.
    pub entry_id: Option<Id>,
}

/// whether the run ended as a complete scan. the caveat is always set: an
/// incomplete run is never reported without saying so.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageCompleteness {
    pub complete: bool,
    /// complete, in_progress, paused, timeout, budget or aborted.
    pub state: String,
    pub caveat: String,
}

impl CoverageCompleteness {
    /// maps how a task stands to its completeness. only a task that reached
    /// its end on its own is complete. a timeout, a budget wrap-up, a pause,
    /// a failure and a task still running are not.
    pub fn of(phase: TaskPhase, end_reason: Option<&str>) -> Self {
        let budget = end_reason.is_some_and(|reason| reason.contains("budget"));
        let (complete, state, caveat) = match phase {
            TaskPhase::Archived => (
                false,
                "archived",
                "incomplete scan (archived): the run was put away before it ended. the absence of a finding does not mean the target is clean. unexamined assets and open gaps were not covered.",
            ),
            TaskPhase::Timeout if budget => (
                false,
                "budget",
                "incomplete scan (budget): the run ended when its budget was spent. the absence of a finding does not mean the target is clean. unexamined assets and open gaps were not covered.",
            ),
            TaskPhase::Timeout => (
                false,
                "timeout",
                "incomplete scan (timeout): the run ended before its time was up. the absence of a finding does not mean the target is clean. unexamined assets and open gaps were not covered.",
            ),
            TaskPhase::Failed => (
                false,
                "aborted",
                "incomplete scan (aborted): the run failed. the absence of a finding does not mean the target is clean. unexamined assets and open gaps were not covered.",
            ),
            TaskPhase::Paused => (
                false,
                "paused",
                "incomplete scan (paused): the run is held. the absence of a finding does not mean the target is clean. unexamined assets and open gaps were not covered.",
            ),
            TaskPhase::Done => (
                true,
                "complete",
                "the run ended on its own. assets listed as unexamined were not tested and are not clean.",
            ),
            TaskPhase::Draft | TaskPhase::Ready | TaskPhase::Running | TaskPhase::Settling => (
                false,
                "in_progress",
                "incomplete scan (in progress): the run has not ended. the absence of a finding does not mean the target is clean. unexamined assets and open gaps are not covered yet.",
            ),
        };
        Self {
            complete,
            state: state.to_owned(),
            caveat: caveat.to_owned(),
        }
    }
}

/// the ledger of one task.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageLedger {
    pub task_id: Id,
    /// the newest verdict of each asset that has one, in order of the value
    /// of the asset. an earlier verdict is replaced by a later one.
    pub entries: Vec<CoverageEntry>,
    /// the open items. an asset that was never examined comes first.
    pub gaps: Vec<CoverageGap>,
    /// the assets of the scope that have no entry.
    pub unexamined: Vec<Id>,
    /// how many findings of the task name each asset. this is what the
    /// application observed, and it closes no gap.
    pub findings_by_asset: BTreeMap<Id, usize>,
    pub completeness: CoverageCompleteness,
    /// the run ended on its own and nothing is open. a task with no asset in
    /// its scope is covered once it ends.
    pub covered: bool,
}

impl CoverageLedger {
    /// builds the ledger of a task from the entries recorded on it. `None`
    /// when the task does not exist.
    pub fn build(workspace: &Workspace, task_id: Id) -> Option<Self> {
        let task = workspace.tasks.get(&task_id)?;
        // the assets of the scope: every asset of the task's company.
        let mut assets: Vec<_> = workspace
            .assets
            .values()
            .filter(|asset| asset.company_id == task.company_id)
            .collect();
        assets.sort_by(|left, right| left.value.cmp(&right.value));
        // the newest verdict of each asset is the one that counts.
        let mut newest: BTreeMap<Id, &CoverageEntry> = BTreeMap::new();
        for entry in workspace
            .coverage
            .values()
            .filter(|entry| entry.task_id == task_id)
        {
            let replace = newest
                .get(&entry.asset_id)
                .is_none_or(|current| entry.at > current.at);
            if replace {
                newest.insert(entry.asset_id, entry);
            }
        }
        let mut entries = Vec::new();
        let mut gaps = Vec::new();
        let mut unexamined = Vec::new();
        let findings: Vec<_> = workspace
            .findings
            .values()
            .filter(|finding| finding.task_id == task_id)
            .collect();
        let mut findings_by_asset = BTreeMap::new();
        for asset in &assets {
            let named = findings
                .iter()
                .filter(|finding| finding.asset_ids.contains(&asset.id))
                .count();
            findings_by_asset.insert(asset.id, named);
            match newest.get(&asset.id) {
                None => unexamined.push(asset.id),
                Some(entry) => {
                    entries.push((*entry).clone());
                    let gap = match entry.outcome {
                        CoverageOutcome::FollowUp => Some(Gap::FollowUp),
                        CoverageOutcome::NoIssueFound if entry.evidence.trim().is_empty() => {
                            Some(Gap::MissingEvidence)
                        }
                        CoverageOutcome::RuledOut | CoverageOutcome::NotApplicable
                            if entry.reason.trim().is_empty() =>
                        {
                            Some(Gap::MissingReason)
                        }
                        _ => None,
                    };
                    if let Some(kind) = gap {
                        gaps.push(CoverageGap {
                            kind: kind.label().to_owned(),
                            asset_id: asset.id,
                            entry_id: Some(entry.id),
                        });
                    }
                }
            }
        }
        // an asset that was never examined comes before any open verdict.
        let unrecorded: Vec<CoverageGap> = unexamined
            .iter()
            .map(|asset_id| CoverageGap {
                kind: Gap::Unrecorded.label().to_owned(),
                asset_id: *asset_id,
                entry_id: None,
            })
            .collect();
        let completeness = CoverageCompleteness::of(task.phase, task.end_reason.as_deref());
        let covered = completeness.complete && gaps.is_empty() && unexamined.is_empty();
        gaps.splice(0..0, unrecorded);
        Some(Self {
            task_id,
            entries,
            gaps,
            unexamined,
            findings_by_asset,
            completeness,
            covered,
        })
    }

    /// the verdicts by outcome, as a count for each.
    pub fn by_outcome(&self) -> BTreeMap<&'static str, usize> {
        let mut counts = BTreeMap::new();
        for entry in &self.entries {
            *counts.entry(entry.outcome.label()).or_insert(0) += 1;
        }
        counts
    }

    /// one line for a panel, a command or an activity. it never says that a
    /// target is clean.
    pub fn summary(&self) -> String {
        let examined = self.entries.len();
        let total = examined + self.unexamined.len();
        let open = self.gaps.len();
        let mut line = format!(
            "coverage: {examined} of {total} assets examined, {open} open, run {}",
            self.completeness.state
        );
        if self.covered {
            line.push_str(". covered");
        }
        line
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Asset, AssetKind, Finding, ScopeRule, Task};

    /// a finding as it is stored, naming the assets it is about.
    fn finding(task: Id, assets: Vec<Id>) -> Finding {
        serde_json::from_value(serde_json::json!({
            "id": Id::new_v4(), "task_id": task, "node_id": Id::new_v4(),
            "title": "a finding", "class": "a class", "severity": "info",
            "confidence": 1.0, "poe": 3, "status": "draft", "verification_note": "",
            "evidence_ids": [], "quotes": [], "asset_ids": assets,
            "original_evidence_preserved": true
        }))
        .unwrap()
    }

    struct Fixture {
        workspace: Workspace,
        task: Id,
        assets: Vec<Id>,
    }

    /// a task whose company holds six assets. the first four have a verdict.
    fn fixture(phase: TaskPhase, end_reason: Option<&str>) -> Fixture {
        let mut workspace = Workspace::default();
        let company = workspace.add_company("laboratory", vec![]);
        let mut task = Task::new(company, "fixture", vec![ScopeRule::allow("127.0.0.1")]);
        task.authorized = true;
        task.phase = phase;
        task.end_reason = end_reason.map(str::to_owned);
        let task = workspace.create_task(task).unwrap();
        // a new task always starts ready. the fixture sets how it stands.
        workspace.tasks.get_mut(&task).unwrap().phase = phase;
        workspace.tasks.get_mut(&task).unwrap().end_reason = end_reason.map(str::to_owned);
        let assets: Vec<Id> = ["a.test", "b.test", "c.test", "d.test", "e.test", "f.test"]
            .iter()
            .map(|value| {
                workspace
                    .insert_asset(Asset::new(company, AssetKind::Subdomain, *value, None))
                    .0
            })
            .collect();
        let mut record = |asset: usize, outcome: CoverageOutcome, reason: &str, evidence: &str| {
            let id = Id::new_v4();
            workspace.coverage.insert(
                id,
                CoverageEntry {
                    id,
                    task_id: task,
                    asset_id: assets[asset],
                    node_id: Id::new_v4(),
                    outcome,
                    reason: reason.to_owned(),
                    evidence: evidence.to_owned(),
                    at: 10,
                },
            );
        };
        // a positive verdict and a negative one with its evidence close.
        record(0, CoverageOutcome::Tested, "", "");
        record(
            1,
            CoverageOutcome::NoIssueFound,
            "",
            "the status route answered 404",
        );
        // a negative verdict without evidence and a ruled-out one without a
        // reason stay open.
        record(2, CoverageOutcome::NoIssueFound, "", "  ");
        record(3, CoverageOutcome::RuledOut, "", "");
        Fixture {
            workspace,
            task,
            assets,
        }
    }

    #[test]
    fn every_open_item_is_listed_and_an_unexamined_asset_comes_first() {
        let f = fixture(TaskPhase::Running, None);
        let ledger = CoverageLedger::build(&f.workspace, f.task).unwrap();
        // four assets have a verdict and two have none.
        assert_eq!(ledger.entries.len(), 4);
        assert_eq!(ledger.unexamined, [f.assets[4], f.assets[5]]);
        let kinds: Vec<(String, Id)> = ledger
            .gaps
            .iter()
            .map(|gap| (gap.kind.clone(), gap.asset_id))
            .collect();
        assert_eq!(
            kinds,
            [
                ("unrecorded_asset".to_owned(), f.assets[4]),
                ("unrecorded_asset".to_owned(), f.assets[5]),
                ("missing_evidence".to_owned(), f.assets[2]),
                ("missing_reason".to_owned(), f.assets[3]),
            ]
        );
        // a gap of a verdict names the entry that left it open.
        assert!(ledger.gaps[0].entry_id.is_none());
        assert!(ledger.gaps[2].entry_id.is_some());
        // the verdicts are counted by outcome.
        assert_eq!(
            ledger.by_outcome().into_iter().collect::<Vec<_>>(),
            [("no_issue_found", 2), ("ruled_out", 1), ("tested", 1)]
        );
        // the entries follow the value of the asset.
        assert_eq!(ledger.entries[0].asset_id, f.assets[0]);
        assert!(!ledger.covered);
        assert_eq!(
            ledger.summary(),
            "coverage: 4 of 6 assets examined, 4 open, run in_progress"
        );
        assert!(CoverageLedger::build(&f.workspace, Id::new_v4()).is_none());
    }

    #[test]
    fn a_follow_up_stays_open_until_a_later_verdict_closes_it() {
        let mut f = fixture(TaskPhase::Running, None);
        let follow = Id::new_v4();
        f.workspace.coverage.insert(
            follow,
            CoverageEntry {
                id: follow,
                task_id: f.task,
                asset_id: f.assets[4],
                node_id: Id::new_v4(),
                outcome: CoverageOutcome::FollowUp,
                reason: "the login form needs a session".to_owned(),
                evidence: String::new(),
                at: 20,
            },
        );
        let ledger = CoverageLedger::build(&f.workspace, f.task).unwrap();
        assert!(ledger.gaps.iter().any(|gap| {
            gap.kind == "needs_follow_up"
                && gap.asset_id == f.assets[4]
                && gap.entry_id == Some(follow)
        }));
        assert_eq!(ledger.unexamined, [f.assets[5]]);
        // a later verdict on the same asset replaces the follow-up.
        let closed = Id::new_v4();
        f.workspace.coverage.insert(
            closed,
            CoverageEntry {
                id: closed,
                task_id: f.task,
                asset_id: f.assets[4],
                node_id: Id::new_v4(),
                outcome: CoverageOutcome::Tested,
                reason: String::new(),
                evidence: String::new(),
                at: 30,
            },
        );
        let ledger = CoverageLedger::build(&f.workspace, f.task).unwrap();
        assert!(ledger.gaps.iter().all(|gap| gap.asset_id != f.assets[4]));
        assert_eq!(ledger.entries.len(), 5);
        // an entry of the same time does not replace the one already there.
        let same_time = Id::new_v4();
        f.workspace.coverage.insert(
            same_time,
            CoverageEntry {
                id: same_time,
                task_id: f.task,
                asset_id: f.assets[4],
                node_id: Id::new_v4(),
                outcome: CoverageOutcome::FollowUp,
                reason: String::new(),
                evidence: String::new(),
                at: 30,
            },
        );
        assert_eq!(
            CoverageLedger::build(&f.workspace, f.task)
                .unwrap()
                .entries
                .len(),
            5
        );
        // a verdict recorded by another task counts for nothing here.
        let other = f.workspace.tasks[&f.task].company_id;
        let mut task = Task::new(other, "another task", vec![ScopeRule::allow("127.0.0.1")]);
        task.authorized = true;
        let another = f.workspace.create_task(task).unwrap();
        let foreign = Id::new_v4();
        f.workspace.coverage.insert(
            foreign,
            CoverageEntry {
                id: foreign,
                task_id: another,
                asset_id: f.assets[5],
                node_id: Id::new_v4(),
                outcome: CoverageOutcome::Tested,
                reason: String::new(),
                evidence: String::new(),
                at: 40,
            },
        );
        let ledger = CoverageLedger::build(&f.workspace, f.task).unwrap();
        assert_eq!(ledger.unexamined, [f.assets[5]]);
    }

    /// a finding is what the application observed. it is counted with its
    /// asset and closes no gap.
    #[test]
    fn findings_are_counted_per_asset_and_close_nothing() {
        let mut f = fixture(TaskPhase::Running, None);
        let company = f.workspace.tasks[&f.task].company_id;
        let first = finding(f.task, vec![f.assets[0], f.assets[4]]);
        f.workspace.findings.insert(first.id, first);
        let asset = f
            .workspace
            .insert_asset(Asset::new(company, AssetKind::Ip, "10.0.0.1", None))
            .0;
        let other = finding(f.task, vec![f.assets[0], asset]);
        f.workspace.findings.insert(other.id, other);
        let ledger = CoverageLedger::build(&f.workspace, f.task).unwrap();
        assert_eq!(ledger.findings_by_asset[&f.assets[0]], 2);
        assert_eq!(ledger.findings_by_asset[&f.assets[4]], 1);
        assert_eq!(ledger.findings_by_asset[&asset], 1);
        assert_eq!(ledger.findings_by_asset[&f.assets[1]], 0);
        // the asset with a finding and no verdict is still unexamined, and
        // the new asset is too.
        // they follow the value of the asset: the address sorts first.
        assert_eq!(ledger.unexamined, [asset, f.assets[4], f.assets[5]]);
    }

    #[test]
    fn only_a_run_that_ended_on_its_own_can_be_complete() {
        let (complete, state, _) = {
            let f = fixture(TaskPhase::Done, Some("all 1 goals met"));
            let ledger = CoverageLedger::build(&f.workspace, f.task).unwrap();
            assert!(ledger.completeness.complete);
            assert_eq!(ledger.completeness.state, "complete");
            (
                ledger.completeness.complete,
                ledger.completeness.state,
                ledger.covered,
            )
        };
        assert!(complete);
        assert_eq!(state, "complete");
        for (phase, reason, state) in [
            (TaskPhase::Running, None, "in_progress"),
            (TaskPhase::Ready, None, "in_progress"),
            (TaskPhase::Settling, None, "in_progress"),
            (TaskPhase::Paused, None, "paused"),
            (TaskPhase::Failed, Some("three failed steps"), "aborted"),
            (
                TaskPhase::Timeout,
                Some("the wall clock ended the run"),
                "timeout",
            ),
            (
                TaskPhase::Timeout,
                Some("task budget entered forced wrap-up"),
                "budget",
            ),
        ] {
            let ledger = CoverageCompleteness::of(phase, reason);
            assert!(!ledger.complete, "{state}");
            assert_eq!(ledger.state, state);
            assert!(ledger.caveat.contains("incomplete scan"));
            assert!(ledger.caveat.contains("does not mean the target is clean"));
            let f = fixture(phase, reason);
            let built = CoverageLedger::build(&f.workspace, f.task).unwrap();
            assert!(!built.covered);
        }
        // a run that ended on its own is covered only when nothing is open.
        let mut f = fixture(TaskPhase::Done, Some("all 1 goals met"));
        assert!(!CoverageLedger::build(&f.workspace, f.task).unwrap().covered);
        for asset in [2, 3, 4, 5] {
            let id = Id::new_v4();
            f.workspace.coverage.insert(
                id,
                CoverageEntry {
                    id,
                    task_id: f.task,
                    asset_id: f.assets[asset],
                    node_id: Id::new_v4(),
                    outcome: CoverageOutcome::Tested,
                    reason: String::new(),
                    evidence: String::new(),
                    at: 50,
                },
            );
        }
        let ledger = CoverageLedger::build(&f.workspace, f.task).unwrap();
        assert!(ledger.gaps.is_empty() && ledger.unexamined.is_empty());
        assert!(ledger.covered);
        assert_eq!(
            ledger.summary(),
            "coverage: 6 of 6 assets examined, 0 open, run complete. covered"
        );
        // a task with no asset in its scope is covered once it ends.
        let company = f.workspace.add_company("empty", vec![]);
        let mut task = Task::new(
            company,
            "nothing to examine",
            vec![ScopeRule::allow("127.0.0.1")],
        );
        task.authorized = true;
        let empty = f.workspace.create_task(task).unwrap();
        f.workspace.tasks.get_mut(&empty).unwrap().phase = TaskPhase::Done;
        let ledger = CoverageLedger::build(&f.workspace, empty).unwrap();
        assert!(ledger.covered && ledger.entries.is_empty());
    }
}
