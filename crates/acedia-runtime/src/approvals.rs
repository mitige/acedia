#![forbid(unsafe_code)]

use super::{AppRuntime, RuntimeError, WORKSPACE_ID};
use acedia_core::guard::{
    InterceptRule, RuleEffect, always_allow_prefix, check_argv_allow, check_argv_token,
};
use acedia_core::store::ApprovalChange;
use acedia_core::{
    Approval, ApprovalActor, ApprovalDecision, ApprovalReview, GateDecision, Id, NodeStatus,
    ScopeRule, TaskPhase, Workspace, evaluate_scope, now,
};

fn invalid(reason: &str) -> RuntimeError {
    RuntimeError::Message(reason.into())
}

fn scope_owner(workspace: &Workspace, approval: &Approval) -> Result<Id, RuntimeError> {
    let target = approval
        .scope_host()
        .ok_or_else(|| invalid("review requires one exact host and its original company"))?;
    let task = workspace
        .tasks
        .get(&approval.task_id)
        .ok_or_else(|| invalid("unknown task"))?;
    let company = workspace
        .companies
        .get(&task.company_id)
        .ok_or_else(|| invalid("unknown company"))?;
    if task.id != approval.task_id
        || Some(company.id) != approval.company_id
        || company.id != task.company_id
        || !task.authorized
        || !matches!(
            task.phase,
            TaskPhase::Ready | TaskPhase::Running | TaskPhase::Paused
        )
        || evaluate_scope(&task.scope, target, true) == GateDecision::Deny
        || evaluate_scope(&company.scope, target, true) == GateDecision::Deny
    {
        return Err(invalid(
            "task, company or explicit scope policy no longer permits this request",
        ));
    }
    Ok(company.id)
}

fn apply_scope(workspace: &mut Workspace, approval: &mut Approval) -> Result<(), RuntimeError> {
    if approval.decision != ApprovalDecision::Allowed
        || approval.actor_class != Some(ApprovalActor::Human)
        || approval.decided_by.as_deref() != Some("operator")
        || approval.scope_applied_at.is_some()
    {
        return Err(invalid(
            "a scope request must be allowed and may be applied only once",
        ));
    }
    let company = scope_owner(workspace, approval)?;
    let target = approval
        .scope_host()
        .ok_or_else(|| invalid("missing approved host"))?;
    let scope = if approval.subject == "company scope" {
        &mut workspace
            .companies
            .get_mut(&company)
            .ok_or_else(|| invalid("unknown company"))?
            .scope
    } else {
        &mut workspace
            .tasks
            .get_mut(&approval.task_id)
            .ok_or_else(|| invalid("unknown task"))?
            .scope
    };
    let rule = ScopeRule::allow(target);
    if !scope.contains(&rule) {
        scope.push(rule);
    }
    approval.scope_applied_at = Some(now());
    workspace.activity(
        Some(approval.task_id),
        "operator",
        "scope_approved",
        &approval.id.to_string(),
    );
    Ok(())
}

fn settle_question(
    workspace: &mut Workspace,
    approval: &Approval,
    answer: Option<&str>,
) -> Result<(), RuntimeError> {
    let node_id = approval
        .node_id
        .ok_or_else(|| invalid("operator question has no intent"))?;
    if workspace.waiting_questions().get(&node_id) != Some(&approval.id) {
        return Err(invalid(
            "the original intent is no longer waiting on this question or the hold is ambiguous",
        ));
    }
    let held = workspace
        .nodes
        .get_mut(&node_id)
        .ok_or_else(|| invalid("missing intent"))?;
    if approval.decision == ApprovalDecision::Allowed {
        if let Some(text) = answer.map(str::trim).filter(|s| !s.is_empty()) {
            held.body.push_str("\n\n[operator answer] ");
            held.body.push_str(text);
        }
        held.status = NodeStatus::Queued;
    } else {
        held.status = NodeStatus::Cancelled;
    }
    held.assignee = None;
    held.claim_deadline = 0;
    held.updated_at = now();
    Ok(())
}

impl AppRuntime {
    /// the two-step rust interface records a decision without granting scope.
    pub fn decide(
        &self,
        id: Id,
        allow: bool,
        answer: Option<&str>,
        actor: &str,
    ) -> Result<Approval, RuntimeError> {
        self.change_approval(id, actor, Some((allow, answer)), None)
    }

    /// desktop and cli decisions are tied to the exact reviewed request. if a
    /// scope change is requested, there must not be a half-applied decision.
    pub fn decide_reviewed(
        &self,
        review: ApprovalReview,
        allow: bool,
        answer: Option<&str>,
    ) -> Result<Approval, RuntimeError> {
        self.change_approval(review.id, "operator", Some((allow, answer)), Some(review))
    }

    /// "always allow" for one pending command. the rule is derived from the
    /// reviewed command: its program and subcommands, never a flag or an
    /// expansion. a program that may never be allowed is refused with the
    /// reason and nothing is stored. the rule is stored before this request
    /// is allowed, so the same command needs no new request afterwards.
    pub fn always_allow(&self, review: ApprovalReview) -> Result<Vec<String>, RuntimeError> {
        let approval = self
            .approval(review.id)
            .ok_or_else(|| invalid("unknown approval"))?;
        if approval.review() != review {
            return Err(invalid("approval changed; review the request again"));
        }
        if approval.subject != "bash" {
            return Err(invalid("always allow applies to pending commands only"));
        }
        let prefix = always_allow_prefix(&approval.detail).map_err(|reason| invalid(&reason))?;
        if let Some(reason) = check_argv_allow(&prefix) {
            return Err(invalid(&reason));
        }
        let mut rules = self.intercept_rules();
        let stored = rules.iter().any(|rule| {
            rule.effect == RuleEffect::Allow
                && rule.expression.as_array().is_some_and(|values| {
                    values
                        .iter()
                        .map(|value| value.as_str().unwrap_or_default())
                        .eq(prefix.iter().map(String::as_str))
                })
        });
        if !stored {
            let tokens: Vec<&str> = prefix.iter().map(String::as_str).collect();
            rules.push(InterceptRule::argv(RuleEffect::Allow, &tokens));
            self.set_intercept_rules(rules)?;
        }
        self.decide_reviewed(review, true, None)?;
        Ok(prefix)
    }

    /// stores an allow rule from words the operator typed. every word is
    /// checked, and a program that may never be allowed is refused.
    pub fn allow_words(&self, words: &[String]) -> Result<Vec<String>, RuntimeError> {
        if words.is_empty() || words.len() > acedia_core::guard::ARGV_MAX_TOKENS {
            return Err(invalid("an allow rule holds between 1 and 8 literal words"));
        }
        for word in words {
            check_argv_token(word).map_err(|reason| invalid(&reason))?;
        }
        if let Some(reason) = check_argv_allow(words) {
            return Err(invalid(&reason));
        }
        let mut rules = self.intercept_rules();
        let stored = rules.iter().any(|rule| {
            rule.effect == RuleEffect::Allow
                && rule.expression.as_array().is_some_and(|values| {
                    values
                        .iter()
                        .map(|value| value.as_str().unwrap_or_default())
                        .eq(words.iter().map(String::as_str))
                })
        });
        if !stored {
            let tokens: Vec<&str> = words.iter().map(String::as_str).collect();
            rules.push(InterceptRule::argv(RuleEffect::Allow, &tokens));
            self.set_intercept_rules(rules)?;
        }
        Ok(words.to_vec())
    }

    pub fn apply_scope_approval(&self, id: Id, actor: &str) -> Result<(), RuntimeError> {
        self.change_approval(id, actor, None, None).map(|_| ())
    }

    fn change_approval(
        &self,
        id: Id,
        actor: &str,
        decision: Option<(bool, Option<&str>)>,
        review: Option<ApprovalReview>,
    ) -> Result<Approval, RuntimeError> {
        if actor != "operator" {
            return Err(invalid("only the local operator can decide requests"));
        }
        let mut current = self.workspace.write();
        let mut approval = current
            .approvals
            .get(&id)
            .filter(|a| a.id == id)
            .ok_or_else(|| invalid("unknown approval"))?
            .clone();
        if review.is_some_and(|r| r != approval.review()) {
            return Err(invalid("approval changed; review the request again"));
        }
        if decision.is_some_and(|(allow, _)| allow) && approval.review_text().is_none() {
            return Err(invalid(
                "the full request is not available for review; no permission granted",
            ));
        }
        let task = current
            .tasks
            .get(&approval.task_id)
            .filter(|t| t.id == approval.task_id)
            .ok_or_else(|| invalid("unknown task"))?;
        let mut candidate = current.clone();
        let change = if let Some((allow, answer)) = decision {
            if !approval.decide(allow, actor) {
                return Err(invalid("this approval was already decided or is invalid"));
            }
            if allow
                && (!task.authorized
                    || !matches!(
                        task.phase,
                        TaskPhase::Ready | TaskPhase::Running | TaskPhase::Paused
                    ))
            {
                return Err(invalid("task is no longer eligible for approval"));
            }
            if answer.is_some() && (!allow || approval.node_id.is_none()) {
                return Err(invalid("an answer requires a pending operator question"));
            }
            if approval.node_id.is_some() || approval.subject == "operator question" {
                settle_question(&mut candidate, &approval, answer)?;
            }
            let event = if allow {
                "approval_allowed"
            } else {
                "approval_denied"
            };
            candidate.activity(Some(approval.task_id), actor, event, &id.to_string());
            if allow && approval.target.is_some() && review.is_some() {
                apply_scope(&mut candidate, &mut approval)?;
                ApprovalChange::DecideAndApply(id)
            } else {
                if allow && approval.target.is_some() {
                    scope_owner(&candidate, &approval)?;
                }
                ApprovalChange::Decide(id)
            }
        } else {
            apply_scope(&mut candidate, &mut approval)?;
            ApprovalChange::Apply(id)
        };
        candidate.approvals.insert(id, approval.clone());
        {
            let mut revision = self.revision.lock();
            *revision =
                self.database
                    .save_approval_at(WORKSPACE_ID, &candidate, *revision, change)?;
        }
        *current = candidate;
        drop(current);
        if approval.scope_applied_at.is_some() {
            self.refresh_proxy_scopes();
        }
        if approval.node_id.is_some() {
            self.engine.wake(approval.task_id);
        }
        Ok(approval)
    }
}
