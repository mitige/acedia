#![forbid(unsafe_code)]

use super::{AppRuntime, RuntimeError, WORKSPACE_ID};
use acedia_agent::engine::ChatTurn;
use acedia_core::model::{Asset, AssetKind, ConversationRole, ScopeDecision, TaskReview};
use acedia_core::{
    EdgeKind, ExplorationNode, Id, NodeKind, NodeStatus, ScopeRule, Task, TaskTarget, Workspace,
};

/// a rule that matches every host. a form does not grant it: widening a
/// task to everything is a decision that must not happen by one click.
fn matches_every_host(pattern: &str) -> bool {
    let pattern = pattern.trim().to_lowercase();
    pattern == "*" || pattern == "cidr:0.0.0.0/0"
}

/// the default budget of a task created from the desktop or the cli.
const DEFAULT_TASK_TOKENS: u64 = 2_000_000;
const DEFAULT_TASK_TURNS: u64 = 4_000;

impl AppRuntime {
    // panel state is a view, not a document to merge. construct each edit on
    // the live workspace under its writer lock and publish only after commit.
    fn edit<T>(
        &self,
        actor: &str,
        event: &str,
        op: impl FnOnce(&mut Workspace) -> Result<T, RuntimeError>,
    ) -> Result<T, RuntimeError> {
        let mut current = self.workspace.write();
        let mut candidate = current.clone();
        let result = op(&mut candidate)?;
        let mut revision = self.revision.lock();
        *revision =
            self.database
                .save_workspace_at(WORKSPACE_ID, &candidate, *revision, actor, event)?;
        *current = candidate;
        Ok(result)
    }

    pub fn create_draft(&self, company: Option<Id>) -> Result<Id, RuntimeError> {
        self.draft(company, None)
    }

    pub fn create_reviewed_draft(
        &self,
        target: acedia_core::DraftTarget,
    ) -> Result<Id, RuntimeError> {
        self.draft(target.company, Some(target))
    }

    fn draft(
        &self,
        company: Option<Id>,
        target: Option<acedia_core::DraftTarget>,
    ) -> Result<Id, RuntimeError> {
        self.edit("desktop", "draft_created", |ws| {
            if target.is_some_and(|t| ws.draft_target(t.task) != Some(t)) {
                return Err(RuntimeError::SelectionChanged);
            }
            let company = company
                .or_else(|| ws.companies.keys().next().copied())
                .unwrap_or_else(|| ws.add_company("untitled company", Vec::new()));
            let owner = ws
                .companies
                .get(&company)
                .filter(|owner| owner.id == company)
                .ok_or_else(|| RuntimeError::Message("unknown company".into()))?;
            Ok(ws.create_draft(Task::new(company, "new draft", owner.scope.clone())))
        })
    }

    pub fn queue_intent(&self, task: Id) -> Result<Id, RuntimeError> {
        self.queue(task, None, None, "", None)
    }

    pub fn queue_reviewed_intent(
        &self,
        target: acedia_core::TaskTarget,
    ) -> Result<Id, RuntimeError> {
        self.queue(target.id, Some(target), None, "", None)
    }

    /// an operator direction with real text. the worker receives both lines as
    /// its task, unlike scanner or target data, which stay framed as data.
    pub fn queue_directed_intent(
        &self,
        target: acedia_core::TaskTarget,
        summary: &str,
        body: &str,
    ) -> Result<Id, RuntimeError> {
        self.queue_directed_intent_with_target(target, summary, None, body)
    }

    /// an operator direction with an optional target host or url. when named,
    /// the target is checked against the task and company scopes, recorded in
    /// the direction text so the worker always receives it, and anchored to the
    /// matching company asset.
    pub fn queue_directed_intent_with_target(
        &self,
        target: acedia_core::TaskTarget,
        summary: &str,
        scope_target: Option<&str>,
        body: &str,
    ) -> Result<Id, RuntimeError> {
        let summary = summary.trim();
        if summary.is_empty() || summary.chars().count() > 500 {
            return Err(RuntimeError::Message(
                "an intent needs a summary of at most 500 characters".into(),
            ));
        }
        if body.chars().count() > 8 * 1024 {
            return Err(RuntimeError::Message(
                "intent details are limited to 8192 characters".into(),
            ));
        }
        if summary
            .chars()
            .chain(body.chars())
            .any(|character| character.is_control() && !matches!(character, '\n' | '\t'))
        {
            return Err(RuntimeError::Message(
                "intent text may not contain control characters".into(),
            ));
        }
        let scope_target = scope_target.map(str::trim).filter(|raw| !raw.is_empty());
        let normalized_target = if let Some(raw) = scope_target {
            if raw.chars().count() > 2048
                || raw
                    .chars()
                    .any(|character| character.is_control() || character.is_whitespace())
            {
                return Err(RuntimeError::Message(
                    "an intent target is one host or url of at most 2048 characters".into(),
                ));
            }
            if raw.contains('@') {
                return Err(RuntimeError::Message(
                    "intent targets may not carry credentials; seal them with save_task_credential"
                        .into(),
                ));
            }
            let normalized = raw.to_lowercase();
            let host = acedia_core::guard::scope_host(&normalized)
                .filter(|host| !host.is_empty())
                .ok_or_else(|| {
                    RuntimeError::Message("an intent target must name a host or url".into())
                })?;
            Some((normalized, host))
        } else {
            None
        };
        let detail = match (&normalized_target, body.trim()) {
            (Some((named, _)), "") => format!("target: {named}"),
            (Some((named, _)), rest) if rest.to_lowercase().contains(named.as_str()) => {
                rest.to_owned()
            }
            (Some((named, _)), rest) => format!("target: {named}\n{rest}"),
            (None, rest) => rest.to_owned(),
        };
        self.queue(
            target.id,
            Some(target),
            Some(summary),
            &detail,
            normalized_target
                .as_ref()
                .map(|(raw, host)| (raw.as_str(), host.as_str())),
        )
    }

    fn queue(
        &self,
        task: Id,
        target: Option<acedia_core::TaskTarget>,
        summary: Option<&str>,
        body: &str,
        scope_target: Option<(&str, &str)>,
    ) -> Result<Id, RuntimeError> {
        self.edit("desktop", "intent_queued", |ws| {
            if target.is_some() && ws.task_target(task) != target {
                return Err(RuntimeError::SelectionChanged);
            }
            use acedia_core::TaskPhase;
            let (company_id, task_scope, target_gate) = ws
                .tasks
                .get(&task)
                .filter(|t| {
                    t.id == task
                        && matches!(
                            t.phase,
                            TaskPhase::Draft
                                | TaskPhase::Ready
                                | TaskPhase::Paused
                                | TaskPhase::Running
                        )
                })
                .map(|t| (t.company_id, t.scope.clone(), t.target_gate))
                .ok_or_else(|| {
                    RuntimeError::Message("select a draft or active task to add an intent".into())
                })?;
            let anchor_asset = if let Some((raw_target, host)) = scope_target {
                let company_scope = ws
                    .companies
                    .get(&company_id)
                    .map(|company| company.scope.as_slice())
                    .unwrap_or(&[]);
                if acedia_core::guard::evaluate_scope(company_scope, host, true)
                    == acedia_core::GateDecision::Deny
                {
                    return Err(RuntimeError::Message(format!(
                        "{host} is denied by a company scope rule"
                    )));
                }
                match acedia_core::guard::evaluate_scope(&task_scope, raw_target, target_gate) {
                    acedia_core::GateDecision::Deny => {
                        return Err(RuntimeError::Message(format!(
                            "{host} is denied by a task scope rule"
                        )));
                    }
                    acedia_core::GateDecision::Ask => {
                        return Err(RuntimeError::Message(format!(
                            "{host} is outside the task scope; add an allow rule first"
                        )));
                    }
                    acedia_core::GateDecision::Allow => {}
                }
                let kind = if raw_target.contains("://") {
                    AssetKind::Endpoint
                } else if host.parse::<std::net::IpAddr>().is_ok() {
                    AssetKind::Ip
                } else {
                    AssetKind::RootDomain
                };
                let existing = ws
                    .assets
                    .values()
                    .find(|asset| asset.company_id == company_id && asset.value == raw_target)
                    .map(|asset| asset.id);
                Some(match existing {
                    Some(asset_id) => asset_id,
                    None => {
                        ws.insert_asset(Asset::new(company_id, kind, raw_target.to_owned(), None))
                            .0
                    }
                })
            } else {
                None
            };
            let number = ws.task_nodes(task, NodeKind::Intent).len() + 1;
            let (title, detail) = match summary {
                Some(summary) => {
                    // an open direction with the same words is already queued;
                    // a finished one may be queued again by hand.
                    let repeated = ws.nodes.values().any(|node| {
                        node.task_id == task
                            && node.kind == NodeKind::Intent
                            && node.status.is_open_direction()
                            && node.title.trim().eq_ignore_ascii_case(summary)
                    });
                    if repeated {
                        return Err(RuntimeError::Message(
                            "an open intent already has this summary".into(),
                        ));
                    }
                    (summary.to_owned(), body.to_owned())
                }
                None => (
                    format!("queued direction {number}"),
                    "define a bounded action before claiming this intent".into(),
                ),
            };
            let mut intent = ExplorationNode::new(task, NodeKind::Intent, title, detail);
            intent.status = NodeStatus::Queued;
            let id = ws
                .insert_node(intent)
                .map_err(|e| RuntimeError::Message(e.to_string()))?;
            if let Some(goal) = ws.task_nodes(task, NodeKind::Goal).first().map(|n| n.id) {
                ws.connect(goal, id, EdgeKind::Spawns)
                    .map_err(|e| RuntimeError::Message(e.to_string()))?;
            }
            if let Some(asset_id) = anchor_asset {
                let _ = ws.anchor(id, asset_id);
            }
            ws.activity(Some(task), "desktop", "intent_queued", &id.to_string());
            Ok(id)
        })
    }

    pub fn create_task(
        &self,
        title: &str,
        company: &str,
        allow: Vec<String>,
        authorized: bool,
    ) -> Result<Id, RuntimeError> {
        self.create_scoped_task(title, company, allow, authorized, None)
    }

    /// an authorized task with an operator objective. the objective becomes
    /// the task's first goal and every exact host rule becomes a company
    /// asset, so a fresh task has a goal and targets to work on.
    pub fn create_scoped_task(
        &self,
        title: &str,
        company: &str,
        allow: Vec<String>,
        authorized: bool,
        objective: Option<&str>,
    ) -> Result<Id, RuntimeError> {
        self.create_scoped_task_with_budget(title, company, allow, authorized, objective, None)
    }

    /// the same task with a budget the operator chose. `None` keeps the
    /// bounded default.
    pub fn create_scoped_task_with_budget(
        &self,
        title: &str,
        company: &str,
        allow: Vec<String>,
        authorized: bool,
        objective: Option<&str>,
        budget: Option<(u64, u64)>,
    ) -> Result<Id, RuntimeError> {
        if budget.is_some_and(|(tokens, turns)| !Self::budget_valid(tokens, turns)) {
            return Err(RuntimeError::Message(
                "a budget is 100000 to 2000000000 tokens and 100 to 2000000 turns".into(),
            ));
        }
        let objective = objective.map(str::trim).filter(|text| !text.is_empty());
        if objective.is_some_and(|text| {
            text.chars().count() > 500
                || text
                    .chars()
                    .any(|character| character.is_control() && !matches!(character, '\n' | '\t'))
        }) {
            return Err(RuntimeError::Message(
                "a task objective is limited to 500 characters without control characters".into(),
            ));
        }
        if !authorized
            || title.trim().is_empty()
            || title.chars().count() > 200
            || company.trim().is_empty()
            || company.chars().count() > 200
            || allow.is_empty()
            || allow.len() > 64
            || allow.iter().any(|rule| {
                acedia_core::guard::scope_pattern(rule).is_err() || matches_every_host(rule)
            })
        {
            return Err(RuntimeError::Message("task creation requires a title and company of at most 200 characters, explicit authorization and 1 to 64 host rules".into()));
        }
        let profiles: Vec<_> = self
            .pool
            .profiles()
            .first()
            .map(|profile| profile.id.clone())
            .into_iter()
            .collect();
        let id = self.edit("operator", "task_created", |ws| {
            let name = company.trim().to_lowercase();
            let company_id = ws
                .companies
                .values()
                .find(|c| c.name.to_lowercase() == name)
                .map(|c| c.id)
                .unwrap_or_else(|| ws.add_company(company.trim(), Vec::new()));
            let mut rules = Vec::new();
            for rule in allow {
                let pattern = rule.trim().to_lowercase();
                if !rules
                    .iter()
                    .any(|known: &ScopeRule| known.pattern == pattern)
                {
                    rules.push(ScopeRule::allow(pattern));
                }
            }
            let mut task = Task::new(company_id, title.trim(), rules);
            task.authorized = authorized;
            // a bounded default: an unattended task stops by itself instead
            // of planning without limit.
            task.budget = acedia_core::Budget {
                max_tokens: budget.map_or(DEFAULT_TASK_TOKENS, |(tokens, _)| tokens),
                max_turns: budget.map_or(DEFAULT_TASK_TURNS, |(_, turns)| turns),
                ..task.budget.clone()
            };
            task.llm_profile_ids.clone_from(&profiles);
            let id = ws
                .create_task(task)
                .map_err(|e| RuntimeError::Message(e.to_string()))?;
            if let Some(objective) = objective {
                ws.insert_node(ExplorationNode::new(
                    id,
                    NodeKind::Goal,
                    objective,
                    "objective set by the operator when the task was created",
                ))
                .map_err(|e| RuntimeError::Message(e.to_string()))?;
            }
            // an exact host rule is a declared target, not an observation:
            // wildcard and cidr rules name no single asset.
            let mut declared = 0;
            for rule in ws.tasks[&id].scope.clone() {
                if rule.decision != acedia_core::ScopeDecision::Allow
                    || rule.pattern.contains('*')
                    || rule.pattern.starts_with("cidr:")
                {
                    continue;
                }
                let kind = rule
                    .pattern
                    .parse::<std::net::IpAddr>()
                    .map_or(AssetKind::RootDomain, |_| AssetKind::Ip);
                let (_, fresh) =
                    ws.insert_asset(Asset::new(company_id, kind, rule.pattern.clone(), None));
                declared += usize::from(fresh);
            }
            ws.activity(
                Some(id),
                "operator",
                "targets_declared",
                &format!("{declared} exact host rules recorded as assets"),
            );
            Ok(id)
        })?;
        self.pool.set_chain(&id.to_string(), profiles, false);
        Ok(id)
    }

    /// an operator scope rule for one task. an allow rule that would match
    /// every host is refused: widening a task to everything is not a form
    /// action. a deny rule may match every host, which stops all work.
    pub fn add_scope_rule(
        &self,
        review: TaskReview,
        decision: ScopeDecision,
        pattern: &str,
    ) -> Result<bool, RuntimeError> {
        // a rule is stored in one form whatever its writing. a rule that
        // would never match is refused with its reason.
        let pattern = acedia_core::guard::scope_pattern(pattern).map_err(|reason| {
            RuntimeError::Message(format!("the scope rule was refused: {reason}"))
        })?;
        if decision == ScopeDecision::Allow && matches_every_host(&pattern) {
            return Err(RuntimeError::Message(
                "a rule matching every host cannot be added here".into(),
            ));
        }
        if decision == ScopeDecision::Ask {
            return Err(RuntimeError::Message(
                "an ask rule is proposed by an agent and decided by an operator".into(),
            ));
        }
        let fresh = self.edit("operator", "task_scope_changed", |ws| {
            let task = ws
                .tasks
                .get(&review.target.id)
                .ok_or(RuntimeError::SelectionChanged)?;
            let company_allowed = ws
                .companies
                .get(&task.company_id)
                .is_some_and(|company| company.id == task.company_id);
            if ws.task_review(review.target.id) != Some(review) || !company_allowed {
                return Err(RuntimeError::SelectionChanged);
            }
            let task = ws
                .tasks
                .get_mut(&review.target.id)
                .ok_or(RuntimeError::SelectionChanged)?;
            if decision == ScopeDecision::Allow
                && task
                    .scope
                    .iter()
                    .any(|rule| rule.decision == ScopeDecision::Deny && rule.pattern == pattern)
            {
                return Err(RuntimeError::Message(format!(
                    "{pattern} is denied by an existing rule; remove that rule first"
                )));
            }
            let fresh = !task
                .scope
                .iter()
                .any(|rule| rule.decision == decision && rule.pattern == pattern);
            if fresh {
                task.scope.push(ScopeRule {
                    pattern: pattern.clone(),
                    decision,
                });
                task.updated_at = acedia_core::now();
            }
            // the change is a workspace event too, so the logs panel shows it.
            if fresh {
                ws.activity(
                    Some(review.target.id),
                    "operator",
                    "task_scope_changed",
                    &format!("{} {pattern}", decision.label()),
                );
            }
            Ok(fresh)
        })?;
        // a running task's proxy keeps serving its previous scope until the
        // scopes are read again. apply the change to it at once.
        self.refresh_proxy_scopes();
        Ok(fresh)
    }

    /// removes one exact rule from a task. removing an allow rule narrows
    /// the task. removing a deny rule can widen it, so the desktop asks for
    /// a second click and the audit row records the change either way.
    pub fn remove_scope_rule(
        &self,
        review: TaskReview,
        rule: ScopeRule,
    ) -> Result<(), RuntimeError> {
        self.edit("operator", "task_scope_changed", |ws| {
            if ws.task_review(review.target.id) != Some(review) {
                return Err(RuntimeError::SelectionChanged);
            }
            let task = ws
                .tasks
                .get_mut(&review.target.id)
                .ok_or(RuntimeError::SelectionChanged)?;
            let position = task
                .scope
                .iter()
                .position(|known| known.decision == rule.decision && known.pattern == rule.pattern)
                .ok_or_else(|| RuntimeError::Message("the task has no such rule".into()))?;
            task.scope.remove(position);
            task.updated_at = acedia_core::now();
            ws.activity(
                Some(review.target.id),
                "operator",
                "task_scope_changed",
                &format!("removed {} {}", rule.decision.label(), rule.pattern),
            );
            Ok(())
        })?;
        self.refresh_proxy_scopes();
        Ok(())
    }

    /// holds back an open direction of a task. the review names the task;
    /// the intent must belong to it and nobody may be running it.
    pub fn pause_intent(&self, review: TaskReview, intent: Id) -> Result<bool, RuntimeError> {
        self.direction(review, intent, "intent_paused", |ws, task| {
            ws.pause_intent(task, intent)
        })
    }

    pub fn resume_intent(&self, review: TaskReview, intent: Id) -> Result<bool, RuntimeError> {
        self.direction(review, intent, "intent_resumed", |ws, task| {
            ws.resume_intent(task, intent)
        })
    }

    /// cancels a direction of a task. an open or paused direction is
    /// cancelled at once. a direction that waits for an answer is cancelled
    /// only when no request for it can be confirmed: it would otherwise hold
    /// its task open for good. a question that can be answered is not
    /// cancelled here.
    pub fn cancel_intent(&self, review: TaskReview, intent: Id) -> Result<bool, RuntimeError> {
        self.direction(review, intent, "intent_cancelled", |ws, task| {
            ws.cancel_direction(task, intent)
        })
    }

    /// the directions of a task that wait for an answer no request can
    /// confirm. they are listed for review so the operator can cancel them.
    pub fn unanswerable_waits(&self, task: Id) -> Vec<Id> {
        let workspace = self.workspace.read();
        let holds = workspace.waiting_questions();
        let mut waiting: Vec<Id> = workspace
            .nodes
            .values()
            .filter(|node| {
                node.task_id == task
                    && node.kind == NodeKind::Intent
                    && node.status == NodeStatus::Waiting
                    && !holds.contains_key(&node.id)
            })
            .map(|node| node.id)
            .collect();
        waiting.sort();
        waiting
    }

    fn direction(
        &self,
        review: TaskReview,
        intent: Id,
        event: &'static str,
        change: impl FnOnce(&mut Workspace, Id) -> Result<bool, acedia_core::ModelError>,
    ) -> Result<bool, RuntimeError> {
        self.edit("operator", event, |ws| {
            let task = ws
                .tasks
                .get(&review.target.id)
                .ok_or(RuntimeError::SelectionChanged)?;
            let company_allowed = ws
                .companies
                .get(&task.company_id)
                .is_some_and(|company| company.id == task.company_id);
            if ws.task_review(review.target.id) != Some(review) || !company_allowed {
                return Err(RuntimeError::SelectionChanged);
            }
            let changed = change(ws, review.target.id)
                .map_err(|error| RuntimeError::Message(error.to_string()))?;
            if changed {
                ws.activity(
                    Some(review.target.id),
                    "operator",
                    event,
                    &intent.to_string(),
                );
            }
            Ok(changed)
        })
    }

    /// one exchange between the operator and the main agent of a task. both
    /// sides are stored with the task. a failed answer leaves the operator's
    /// message stored and reports the failure.
    pub async fn chat(&self, target: TaskTarget, text: &str) -> Result<ChatTurn, RuntimeError> {
        let text = text.trim();
        if text.is_empty() || text.chars().count() > 8 * 1024 {
            return Err(RuntimeError::Message(
                "a message holds between 1 and 8192 characters".into(),
            ));
        }
        if text
            .chars()
            .any(|character| character.is_control() && !matches!(character, '\n' | '\t'))
        {
            return Err(RuntimeError::Message(
                "a message may not contain control characters".into(),
            ));
        }
        let task = target.id;
        self.prepare_round(task)?;
        {
            let mut workspace = self.workspace.write();
            if workspace.task_target(task) != Some(target) {
                return Err(RuntimeError::SelectionChanged);
            }
            workspace.push_conversation(task, ConversationRole::Operator, text);
        }
        let outcome = self.engine.converse(task, text).await;
        {
            let mut workspace = self.workspace.write();
            // the exchange is a workspace event without its text.
            match &outcome {
                Ok(turn) => {
                    workspace.push_conversation(task, ConversationRole::Assistant, &turn.text);
                    workspace.activity(
                        Some(task),
                        "operator",
                        "chat_turn",
                        &format!("answered, {} turns, {} tokens", turn.turns, turn.tokens),
                    );
                }
                Err(_) => workspace.activity(
                    Some(task),
                    "operator",
                    "chat_turn",
                    "no answer: the model call failed",
                ),
            }
        }
        match outcome {
            Ok(turn) => {
                self.finish_round(Ok::<(), acedia_agent::EngineError>(()), "chat_turn")?;
                Ok(turn)
            }
            // the operator's message stays stored; the failure is reported
            // and the spent budget is saved like any other round.
            Err(error) => self
                .finish_round(Err::<(), acedia_agent::EngineError>(error), "chat_turn")
                .map(|()| unreachable!("a failed exchange returns no turn")),
        }
    }

    /// an operator goal for an existing task. existing goals stay: a met
    /// one remains met, and a new open goal is what a settled task can be
    /// reopened to work on.
    pub fn add_task_goal(&self, review: TaskReview, text: &str) -> Result<Id, RuntimeError> {
        let text = text.trim();
        if text.is_empty() || text.chars().count() > 500 {
            return Err(RuntimeError::Message(
                "a goal is one statement of at most 500 characters".into(),
            ));
        }
        if text
            .chars()
            .any(|character| character.is_control() && !matches!(character, '\n' | '\t'))
        {
            return Err(RuntimeError::Message(
                "a goal may not contain control characters".into(),
            ));
        }
        self.edit("operator", "goal_added", |ws| {
            let task = ws
                .tasks
                .get(&review.target.id)
                .ok_or(RuntimeError::SelectionChanged)?;
            let company_allowed = ws
                .companies
                .get(&task.company_id)
                .is_some_and(|company| company.id == task.company_id);
            if ws.task_review(review.target.id) != Some(review) || !company_allowed {
                return Err(RuntimeError::SelectionChanged);
            }
            let goal = acedia_core::ExplorationNode::new(
                review.target.id,
                NodeKind::Goal,
                text,
                "goal added by the operator",
            );
            let id = goal.id;
            ws.insert_node(goal)
                .map_err(|error| RuntimeError::Message(error.to_string()))?;
            ws.activity(
                Some(review.target.id),
                "operator",
                "goal_added",
                &format!("open goal {id}"),
            );
            Ok(id)
        })
    }

    /// the ordered model chain of one task, as the operator set it. every
    /// name must be a saved profile. an empty chain leaves the task with no
    /// model, which the engine reports instead of guessing one.
    pub fn bind_task_models(
        &self,
        review: TaskReview,
        profile_ids: Vec<String>,
        rotate: bool,
    ) -> Result<(), RuntimeError> {
        if profile_ids.len() > 8 {
            return Err(RuntimeError::Message(
                "a chain holds at most 8 profiles".into(),
            ));
        }
        let saved = self.pool.profiles();
        let mut chain = Vec::new();
        for id in &profile_ids {
            let known = saved
                .iter()
                .find(|profile| profile.id.eq_ignore_ascii_case(id))
                .ok_or_else(|| RuntimeError::Message(format!("no saved profile is named {id}")))?;
            if !chain.contains(&known.id) {
                chain.push(known.id.clone());
            }
        }
        let task_id = review.target.id;
        self.edit("operator", "task_models_bound", |ws| {
            if ws.task_review(task_id) != Some(review) {
                return Err(RuntimeError::SelectionChanged);
            }
            let task = ws
                .tasks
                .get_mut(&task_id)
                .ok_or(RuntimeError::SelectionChanged)?;
            task.llm_profile_ids.clone_from(&chain);
            task.llm_rotate = rotate;
            task.updated_at = acedia_core::now();
            ws.activity(
                Some(task_id),
                "operator",
                "task_models_bound",
                &format!(
                    "{}, rotation {}",
                    if chain.is_empty() {
                        "no profile".to_owned()
                    } else {
                        chain.join(", ")
                    },
                    if rotate { "on" } else { "off" }
                ),
            );
            Ok(())
        })?;
        self.pool.set_chain(&task_id.to_string(), chain, rotate);
        Ok(())
    }

    /// the budget a task may spend. it is always bounded: zero would mean
    /// unlimited, and a figure below the reserve would end the task at once.
    pub fn set_task_budget(
        &self,
        review: TaskReview,
        max_tokens: u64,
        max_turns: u64,
    ) -> Result<(), RuntimeError> {
        if !Self::budget_valid(max_tokens, max_turns) {
            return Err(RuntimeError::Message(format!(
                "a budget is {} to {} tokens and {} to {} turns",
                Self::BUDGET_TOKENS.0,
                Self::BUDGET_TOKENS.1,
                Self::BUDGET_TURNS.0,
                Self::BUDGET_TURNS.1
            )));
        }
        self.edit("operator", "task_budget_changed", |ws| {
            if ws.task_review(review.target.id) != Some(review) {
                return Err(RuntimeError::SelectionChanged);
            }
            let task = ws
                .tasks
                .get_mut(&review.target.id)
                .ok_or(RuntimeError::SelectionChanged)?;
            task.budget.max_tokens = max_tokens;
            task.budget.max_turns = max_turns;
            task.updated_at = acedia_core::now();
            ws.activity(
                Some(review.target.id),
                "operator",
                "task_budget_changed",
                &format!("{max_tokens} tokens, {max_turns} turns"),
            );
            Ok(())
        })
    }

    /// turns the target gate of the selected task on or off. a task without
    /// a gate lets a request through to a host that no rule of its scope
    /// names, so the change is tied to the exact task the operator selected
    /// and it leaves an audit row. a gate that is turned off is recorded as
    /// the operator's choice.
    pub fn set_target_gate(&self, review: TaskReview, gate: bool) -> Result<(), RuntimeError> {
        let event = if gate {
            "target_gate_on"
        } else {
            "target_gate_off"
        };
        self.edit("operator", event, |ws| {
            if ws.task_review(review.target.id) != Some(review) {
                return Err(RuntimeError::SelectionChanged);
            }
            ws.set_target_gate(review.target.id, gate)
                .map_err(|error| RuntimeError::Message(error.to_string()))?;
            ws.activity(
                Some(review.target.id),
                "operator",
                event,
                if gate {
                    "a host that no scope rule names is no longer reached without a request"
                } else {
                    "a host that no scope rule names may now be reached without a request"
                },
            );
            Ok(())
        })?;
        // the proxy reads the gate of every task before it forwards.
        self.refresh_proxy_scopes();
        Ok(())
    }

    /// switches the turbo mode of the selected task. in that mode a request
    /// the task raises is accepted without an operator, except a request
    /// marked for an operator. the switch is tied to the exact task the
    /// operator selected, it leaves an audit row, and it is one change of
    /// the stored tasks: a request is never accepted after the mode is off.
    pub fn set_turbo(&self, review: TaskReview, turbo: bool) -> Result<(), RuntimeError> {
        let event = if turbo { "turbo_on" } else { "turbo_off" };
        self.edit("operator", event, |ws| {
            if ws.task_review(review.target.id) != Some(review) {
                return Err(RuntimeError::SelectionChanged);
            }
            ws.set_turbo(review.target.id, turbo)
                .map_err(|error| RuntimeError::Message(error.to_string()))?;
            ws.activity(
                Some(review.target.id),
                "operator",
                event,
                if turbo {
                    "requests of this task are accepted without an operator, except those marked for one"
                } else {
                    "requests of this task wait for an operator again"
                },
            );
            Ok(())
        })
    }

    /// how the unfinished tasks stand in regard to the target gate and to
    /// turbo mode. the count is read from the stored tasks. when the stored
    /// state was changed by another process, the read is an error: a panel
    /// then says that the count is unavailable and never shows a zero.
    pub fn target_gate_posture(&self) -> Result<acedia_core::TargetGatePosture, RuntimeError> {
        self.check_revision()?;
        Ok(self.workspace.read().target_gate_posture())
    }

    pub const BUDGET_TOKENS: (u64, u64) = (100_000, 2_000_000_000);
    pub const BUDGET_TURNS: (u64, u64) = (100, 2_000_000);

    pub fn budget_valid(max_tokens: u64, max_turns: u64) -> bool {
        (Self::BUDGET_TOKENS.0..=Self::BUDGET_TOKENS.1).contains(&max_tokens)
            && (Self::BUDGET_TURNS.0..=Self::BUDGET_TURNS.1).contains(&max_turns)
    }
}
