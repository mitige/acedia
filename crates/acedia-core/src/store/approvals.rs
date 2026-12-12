#![forbid(unsafe_code)]

use super::{Database, StoreError};
use crate::{Approval, ApprovalActor, ApprovalDecision, Id, Workspace};
use rusqlite::Connection;
use serde::Deserialize;
use serde_json::json;
use std::collections::BTreeMap;

/// only an explicit transition may change an already published request.
/// a desktop/cli scope decision includes the grant in the same revision.
#[derive(Clone, Copy, Debug)]
pub enum ApprovalChange {
    Decide(Id),
    DecideAndApply(Id),
    Apply(Id),
}

impl ApprovalChange {
    fn id(self) -> Id {
        match self {
            Self::Decide(id) | Self::DecideAndApply(id) | Self::Apply(id) => id,
        }
    }

    fn applies(self) -> bool {
        !matches!(self, Self::Decide(_))
    }
    fn decides(self) -> bool {
        !matches!(self, Self::Apply(_))
    }

    /// compare the immutable request to the last sealed copy, not just to
    /// the runtime cache. a new question can also be decided before the first
    /// workspace save. applying an earlier grant requires its persisted row.
    fn check(self, prior: Option<&Approval>, next: &Approval) -> Result<(), StoreError> {
        let mut original = next.clone();
        if next.actor_class != Some(ApprovalActor::Human)
            || next.decided_by.as_deref() != Some("operator")
            || next.decided_at.is_none()
            || !matches!(
                next.decision,
                ApprovalDecision::Allowed | ApprovalDecision::Denied
            )
            || self.applies() != next.scope_applied_at.is_some()
            || (next.decision == ApprovalDecision::Allowed && next.review_text().is_none())
            || (self.applies()
                && (next.decision != ApprovalDecision::Allowed || next.scope_host().is_none()))
        {
            return Err(StoreError::ApprovalConflict);
        }
        original.scope_applied_at = None;
        if self.decides() {
            original.decision = ApprovalDecision::Pending;
            original.decided_by = None;
            original.actor_class = None;
            original.decided_at = None;
        } else if prior.is_none() {
            return Err(StoreError::ApprovalConflict);
        }
        if prior.is_some_and(|p| p != &original) {
            return Err(StoreError::ApprovalConflict);
        }
        Ok(())
    }

    pub(super) fn audit(
        self,
        tx: &Connection,
        workspace_id: &str,
        workspace: &Workspace,
        revision: u64,
    ) -> Result<(), StoreError> {
        let approval = workspace
            .approvals
            .get(&self.id())
            .ok_or(StoreError::ApprovalConflict)?;
        // never include free-form subjects, questions, targets, commands or answers.
        let payload = json!({"workspace":workspace_id, "revision":revision, "task_id":approval.task_id,
            "approval_id":approval.id, "intent_id":approval.node_id, "decision":approval.decision,
            "actor_class":approval.actor_class,"decided_at":approval.decided_at, "scope_applied":self.applies()});
        if self.decides() {
            let event = if approval.decision == ApprovalDecision::Allowed {
                "approval_allowed"
            } else {
                "approval_denied"
            };
            Database::append_audit(tx, "operator", event, &payload)?;
        }
        if self.applies() {
            Database::append_audit(tx, "operator", "scope_approved", &payload)?;
        }
        Ok(())
    }
}

#[derive(Deserialize)]
struct History {
    approvals: BTreeMap<Id, Approval>,
}

pub(super) fn check_history(
    before: Option<&[u8]>,
    workspace: &Workspace,
    change: Option<ApprovalChange>,
) -> Result<(), StoreError> {
    let mut previous = before
        .map(serde_json::from_slice::<History>)
        .transpose()?
        .map(|h| h.approvals)
        .unwrap_or_default();
    if let Some(change) = change {
        let id = change.id();
        let next = workspace
            .approvals
            .get(&id)
            .ok_or(StoreError::ApprovalConflict)?;
        change.check(previous.get(&id), next)?;
    }
    for (id, request) in &workspace.approvals {
        if request.id != *id {
            return Err(StoreError::ApprovalConflict);
        }
        let existing = previous.remove(id);
        if change.is_some_and(|c| c.id() == *id) {
            continue;
        }
        match existing {
            Some(prior) if prior == *request => {}
            None if request.is_pending() => {}
            _ => return Err(StoreError::ApprovalConflict),
        }
    }
    if !previous.is_empty() {
        return Err(StoreError::ApprovalConflict);
    }
    Ok(())
}

impl Database {
    pub fn save_approval_at(
        &self,
        id: &str,
        workspace: &Workspace,
        expected: u64,
        change: ApprovalChange,
    ) -> Result<u64, StoreError> {
        let event = if change.decides() {
            "approval_decided"
        } else {
            "scope_approval_applied"
        };
        self.publish_workspace(
            id,
            workspace,
            Some((expected, "operator", event)),
            None,
            Some(change),
        )
    }
}
