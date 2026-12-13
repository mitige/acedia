#![forbid(unsafe_code)]
//! operator forms. each one validates its fields before it queues an
//! operation, and the shared runtime validates again when it commits.

use crate::state::{AppState, IntentControl, TaskRequest, UiOp};
use crate::tokens::{FONT_LABEL, FONT_MONO, Theme};
use crate::view::{UiHostState, action, body_text, chip, hairline};
use acedia_core::guard::{GateDecision, evaluate_scope, scope_host, scope_pattern};
use acedia_core::{ScopeRule, TaskReview, TaskTarget};
use acedia_runtime::NucleiConfig;
use rune::{El, TextEdit, col, row, text, text_input};
use std::path::PathBuf;

/// an open form and its text fields. nothing here is saved with the layout.
#[derive(Clone, Default)]
pub(crate) struct Form {
    pub open: bool,
    pub fields: Vec<TextEdit>,
    pub notice: Option<String>,
}

// typed text stays out of debug output.
impl std::fmt::Debug for Form {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Form")
            .field("open", &self.open)
            .field("fields", &self.fields.len())
            .finish_non_exhaustive()
    }
}

impl Form {
    pub fn start(&mut self, slots: usize, values: &[&str]) {
        *self = Self {
            open: true,
            fields: (0..slots)
                .map(|index| TextEdit::new(values.get(index).copied().unwrap_or_default()))
                .collect(),
            notice: None,
        };
    }

    pub fn close(&mut self) {
        *self = Self::default();
    }

    pub fn editing(&self) -> bool {
        self.open && self.fields.iter().any(|edit| edit.focused)
    }

    fn text(&self, index: usize) -> &str {
        self.fields.get(index).map_or("", |edit| edit.text.as_str())
    }
}

impl AppState {
    /// a focused text field owns the keyboard: single-key shortcuts and
    /// workspace switching must not fire while the operator types.
    pub(crate) fn form_editing(&self) -> bool {
        self.profile_form.editing()
            || self.task_form.editing()
            || self.intent_form.form.editing()
            || self.scope_form.form.editing()
            || self.budget_form.form.editing()
            || self.goal_form.form.editing()
            || self.chat_form.editing()
            || self.nuclei_form.editing()
            // letters typed into the asset search or operator question replies are text, not shortcuts.
            || self.asset_query.focused
            || self.question_answers.values().any(|edit| edit.focused)
    }

    /// escape closes every open form and forgets what they queued.
    pub(crate) fn cancel_forms(&mut self) -> bool {
        let open = self.task_form.open
            || self.intent_form.form.open
            || self.scope_form.form.open
            || self.budget_form.form.open
            || self.goal_form.form.open
            || self.chat_form.open
            || self.nuclei_form.open;
        self.task_form.close();
        self.intent_form.close();
        self.scope_form.close();
        self.budget_form.close();
        self.goal_form.close();
        self.chat_form.close();
        self.nuclei_form.close();
        self.pending_ops.retain(|op| {
            !matches!(
                op,
                UiOp::CreateTask(_)
                    | UiOp::QueueDirectedIntent { .. }
                    | UiOp::AddScopeRule { .. }
                    | UiOp::SetBudget { .. }
                    | UiOp::AddGoal { .. }
                    | UiOp::Chat { .. }
                    | UiOp::SaveNuclei(_)
            )
        });
        open
    }

    pub(crate) fn open_task_form(&mut self) {
        // a new task starts from the selected task's company when there is
        // one: the operator confirms or replaces it.
        let company = self
            .selected_task
            .and_then(|id| self.project.tasks.get(&id))
            .and_then(|task| self.project.companies.get(&task.company_id))
            .map(|company| company.name.as_str());
        let values = [None, company, None, None, None].map(|value| value.unwrap_or(""));
        self.task_form.start(5, &values);
    }

    pub(crate) fn open_intent_form(&mut self, target: TaskTarget) {
        self.intent_form.target = Some(target);
        self.intent_form.form.start(3, &["", "", ""]);
    }

    pub(crate) fn open_scope_form(&mut self, review: TaskReview) {
        self.scope_form.review = Some(review);
        self.scope_form.decision = acedia_core::ScopeDecision::Allow;
        self.scope_form.form.start(1, &[""]);
    }

    pub(crate) fn open_goal_form(&mut self, review: TaskReview) {
        self.goal_form.review = Some(review);
        self.goal_form.form.start(1, &[""]);
    }

    /// queues an action on one open direction of the selected task, with the
    /// review it was listed under.
    pub(crate) fn queue_direction(
        &mut self,
        review: TaskReview,
        intent: uuid::Uuid,
        action: IntentControl,
    ) {
        let current = self
            .selected_task
            .and_then(|id| self.project.task_review(id));
        if current == Some(review)
            && self
                .project
                .nodes
                .get(&intent)
                .is_some_and(|node| node.task_id == review.target.id)
        {
            self.direction_notice = None;
            self.pending_ops.push(UiOp::IntentControl {
                review,
                intent,
                action,
            });
        }
    }

    pub(crate) fn queue_chat(&mut self) {
        let Some(target) = self
            .selected_task
            .and_then(|id| self.project.task_target(id))
        else {
            return;
        };
        if self
            .pending_ops
            .iter()
            .any(|op| matches!(op, UiOp::Chat { .. }))
        {
            return;
        }
        let text = self.chat_form.text(0).trim().to_owned();
        if text.is_empty() {
            self.chat_form.notice = Some("write a message first".into());
            return;
        }
        if text.chars().count() > 8 * 1024 {
            self.chat_form.notice = Some("a message holds at most 8192 characters".into());
            return;
        }
        self.chat_form.close();
        self.pending_ops.push(UiOp::Chat { target, text });
    }

    /// the goal form as the runtime will receive it. one statement only.
    pub(crate) fn queue_goal(&mut self) {
        let Some(review) = self.goal_form.review else {
            return;
        };
        if self
            .pending_ops
            .iter()
            .any(|op| matches!(op, UiOp::AddGoal { .. }))
        {
            return;
        }
        let text = self.goal_form.form.text(0).trim().to_owned();
        if text.is_empty() {
            self.goal_form.form.notice = Some("a goal is one statement".into());
            return;
        }
        if text.chars().count() > 500 {
            self.goal_form.form.notice = Some("a goal is limited to 500 characters".into());
            return;
        }
        self.goal_form.form.notice = None;
        self.pending_ops.push(UiOp::AddGoal { review, text });
    }

    pub(crate) fn open_budget_form(&mut self, review: TaskReview, max_tokens: u64, max_turns: u64) {
        self.budget_form.review = Some(review);
        self.budget_form
            .form
            .start(2, &[&max_tokens.to_string(), &max_turns.to_string()]);
    }

    pub(crate) fn open_nuclei_form(&mut self) {
        self.nuclei_form.start(4, &["", "", "30", "10"]);
    }

    /// the task form as a request. every rule is a host pattern the shared
    /// runtime will accept, and the authorization is an explicit yes.
    pub(crate) fn task_request(&self) -> Result<TaskRequest, String> {
        let form = &self.task_form;
        let title = form.text(0).trim();
        if title.is_empty() {
            return Err("a task needs a title".to_owned());
        }
        if title.chars().count() > 200 {
            return Err("the title is limited to 200 characters".to_owned());
        }
        let company = form.text(1).trim();
        if company.is_empty() {
            return Err("name the company or owner of these targets".to_owned());
        }
        if company.chars().count() > 200 {
            return Err("the company name is limited to 200 characters".to_owned());
        }
        let mut allow = Vec::new();
        for raw in form.text(2).split(['\n', ',', ';']) {
            let rule = raw.trim();
            if rule.is_empty() {
                continue;
            }
            let rule = scope_pattern(rule).map_err(|reason| {
                format!("the rule \"{}\" was refused: {reason}", rule.to_lowercase())
            })?;
            if rule == "*" || rule == "cidr:0.0.0.0/0" {
                return Err("a rule matching every host cannot be created here".to_owned());
            }
            if !allow.contains(&rule) {
                allow.push(rule);
            }
        }
        if allow.is_empty() {
            return Err("enter at least one authorized target, one per line".to_owned());
        }
        if allow.len() > 64 {
            return Err("a task holds at most 64 targets".to_owned());
        }
        if !self.task_authorized {
            return Err("confirm that these targets are authorized for this work".to_owned());
        }
        let objective = form.text(3).trim();
        if objective.chars().count() > 500 {
            return Err("the objective is limited to 500 characters".to_owned());
        }
        // a blank field keeps the bounded default.
        let budget_tokens = parse_budget(form.text(4))?;
        Ok(TaskRequest {
            title: title.to_owned(),
            company: company.to_owned(),
            allow,
            authorized: true,
            objective: (!objective.is_empty()).then(|| objective.to_owned()),
            budget_tokens,
        })
    }

    pub(crate) fn queue_task(&mut self) {
        // the form stays open with its text until the runtime has committed.
        if !self.task_form.open
            || self
                .pending_ops
                .iter()
                .any(|op| matches!(op, UiOp::CreateTask(_)))
        {
            return;
        }
        match self.task_request() {
            Ok(request) => {
                self.task_form.notice = None;
                self.pending_ops.push(UiOp::CreateTask(request));
            }
            Err(reason) => self.task_form.notice = Some(reason),
        }
    }

    pub(crate) fn queue_intent(&mut self) {
        let Some(target) = self.intent_form.target else {
            return;
        };
        if self
            .pending_ops
            .iter()
            .any(|op| matches!(op, UiOp::QueueDirectedIntent { .. }))
        {
            return;
        }
        let summary = self.intent_form.form.text(0).trim().to_owned();
        let raw_target = self.intent_form.form.text(1).trim().to_owned();
        let body = self.intent_form.form.text(2).trim().to_owned();
        if summary.is_empty() {
            self.intent_form.form.notice = Some("an intent needs a summary".into());
            return;
        }
        if summary.chars().count() > 500 {
            self.intent_form.form.notice = Some("the summary is limited to 500 characters".into());
            return;
        }
        let target_hint = if raw_target.is_empty() {
            None
        } else {
            if raw_target.chars().count() > 2048
                || raw_target
                    .chars()
                    .any(|character| character.is_control() || character.is_whitespace())
            {
                self.intent_form.form.notice =
                    Some("a target is one host or url of at most 2048 characters".into());
                return;
            }
            if raw_target.contains('@') {
                self.intent_form.form.notice = Some(
                    "targets may not carry credentials; store them with save_task_credential"
                        .into(),
                );
                return;
            }
            let normalized = raw_target.to_lowercase();
            let Some(host) = scope_host(&normalized).filter(|host| !host.is_empty()) else {
                self.intent_form.form.notice =
                    Some("enter a valid host or http/https url inside task scope".into());
                return;
            };
            if let Some(task) = self.project.tasks.get(&target.id) {
                let company_scope = self
                    .project
                    .companies
                    .get(&task.company_id)
                    .map(|company| company.scope.as_slice())
                    .unwrap_or(&[]);
                if evaluate_scope(company_scope, &host, true) == GateDecision::Deny {
                    self.intent_form.form.notice =
                        Some(format!("{host} is denied by a company scope rule"));
                    return;
                }
                match evaluate_scope(&task.scope, &normalized, task.target_gate) {
                    GateDecision::Deny => {
                        self.intent_form.form.notice =
                            Some(format!("{host} is denied by a task scope rule"));
                        return;
                    }
                    GateDecision::Ask => {
                        self.intent_form.form.notice = Some(format!(
                            "{host} is outside the task scope; add an allow rule first"
                        ));
                        return;
                    }
                    GateDecision::Allow => {}
                }
            }
            Some(normalized)
        };
        if body.chars().count() > 8 * 1024 {
            self.intent_form.form.notice =
                Some("the details are limited to 8192 characters".into());
            return;
        }
        self.intent_form.form.notice = None;
        self.pending_ops.push(UiOp::QueueDirectedIntent {
            target,
            summary,
            target_hint,
            body,
        });
    }

    pub(crate) fn queue_scope(&mut self) {
        let Some(review) = self.scope_form.review else {
            return;
        };
        if self
            .pending_ops
            .iter()
            .any(|op| matches!(op, UiOp::AddScopeRule { .. }))
        {
            return;
        }
        // a rule is stored in one form whatever its writing.
        let pattern = match scope_pattern(self.scope_form.form.text(0)) {
            Ok(pattern) => pattern,
            Err(reason) => {
                self.scope_form.form.notice = Some(format!(
                    "the rule \"{}\" was refused: {reason}",
                    self.scope_form.form.text(0).trim().to_lowercase()
                ));
                return;
            }
        };
        if pattern == "*" || pattern == "cidr:0.0.0.0/0" {
            self.scope_form.form.notice =
                Some("a rule matching every host cannot be added here".into());
            return;
        }
        self.scope_form.form.notice = None;
        let decision = self.scope_form.decision;
        self.pending_ops.push(UiOp::AddScopeRule {
            review,
            decision,
            pattern,
        });
    }

    pub(crate) fn queue_nuclei(&mut self) {
        if !self.nuclei_form.open
            || self
                .pending_ops
                .iter()
                .any(|op| matches!(op, UiOp::SaveNuclei(_)))
        {
            return;
        }
        let program = self.nuclei_form.text(0).trim().to_owned();
        let templates = self.nuclei_form.text(1).trim().to_owned();
        let rate_limit = match self.nuclei_form.text(2).trim() {
            "" => 30,
            raw => match raw.parse::<u32>() {
                Ok(value) => value,
                Err(_) => {
                    self.nuclei_form.notice =
                        Some("rate limit must be a whole number between 1 and 100".into());
                    return;
                }
            },
        };
        let concurrency = match self.nuclei_form.text(3).trim() {
            "" => 10,
            raw => match raw.parse::<u32>() {
                Ok(value) => value,
                Err(_) => {
                    self.nuclei_form.notice =
                        Some("concurrency must be a whole number between 1 and 25".into());
                    return;
                }
            },
        };
        let config = NucleiConfig {
            program: PathBuf::from(&program),
            templates: PathBuf::from(&templates),
            rate_limit,
            concurrency,
        };
        if let Err(reason) = config.validate() {
            self.nuclei_form.notice = Some(reason);
            return;
        }
        self.nuclei_form.notice = None;
        self.pending_ops.push(UiOp::SaveNuclei(Some(config)));
    }
}

/// one labelled text field bound to a form slot.
pub(crate) fn field<S: UiHostState>(
    key: &'static str,
    label: &'static str,
    hint: &'static str,
    edit: &TextEdit,
    single: bool,
    theme: Theme,
    access: impl Fn(&mut AppState) -> &mut TextEdit + 'static,
) -> El {
    let input = text_input(edit, FONT_MONO)
        .key(key)
        .label(label)
        .w_full()
        .px(8.0)
        .py(8.0)
        .radius(5.0)
        .fill(theme.alt)
        .border(
            1.0,
            if edit.focused {
                theme.focus
            } else {
                theme.border
            },
        )
        .color(theme.ink)
        .placeholder(hint, theme.secondary)
        .on_edit(move |state: &mut S| access(state.ui_mut()));
    let input = if single {
        input.single_line().h(30.0)
    } else {
        input.h(58.0)
    };
    col()
        .w_full()
        .gap(3.0)
        .child(text(label).font(FONT_LABEL).color(theme.secondary))
        .child(input)
}

fn buttons<S: UiHostState>(
    save_key: &'static str,
    save: &'static str,
    toggle: Option<El>,
    save_action: fn(&mut AppState),
    theme: Theme,
) -> El {
    let mut buttons = row().gap(5.0).flex_wrap();
    if let Some(toggle) = toggle {
        buttons = buttons.child(toggle);
    }
    buttons
        .child(action::<S>(chip(save_key, save, true, theme), save_action))
        .child(action::<S>(
            chip("form-cancel", "cancel", false, theme),
            |state| {
                state.cancel_forms();
            },
        ))
}

fn notice(form: &Form, theme: Theme) -> Option<El> {
    form.notice.as_ref().map(|notice| body_text(notice, theme))
}

/// the new task form: a title, the owning company, the authorized targets
/// and an optional objective that becomes the task's first goal.
pub(crate) fn task_form<S: UiHostState>(state: &AppState, theme: Theme) -> El {
    let form = &state.task_form;
    let company_hint = "the company or owner of the targets";
    let fields = [
        (
            "task-title",
            "title",
            "what this task should establish",
            true,
            0,
        ),
        ("task-company", "company", company_hint, true, 1),
        (
            "task-targets",
            "authorized targets",
            "example.com\n*.example.com\n10.0.0.5\ncidr:10.0.0.0/8\nfuzzy:name",
            false,
            2,
        ),
        (
            "task-objective",
            "objective (optional)",
            "the result the work is done for",
            false,
            3,
        ),
        (
            "task-budget",
            "token budget (optional)",
            "blank keeps the default of 2000000",
            true,
            4,
        ),
    ]
    .into_iter()
    .map(|(key, label, hint, single, index)| {
        field::<S>(
            key,
            label,
            hint,
            form.fields.get(index).unwrap_or(&TextEdit::default()),
            single,
            theme,
            move |state| &mut state.task_form.fields[index],
        )
    })
    .collect::<Vec<_>>();
    let mut content = col().w_full().gap(9.0);
    for item in fields {
        content = content.child(item);
    }
    let authorized = action::<S>(
        chip(
            "task-authorized",
            "targets are authorized",
            state.task_authorized,
            theme,
        ),
        |state| state.task_authorized = !state.task_authorized,
    );
    // the controls sit before the notice and the explanatory text: a long
    // notice must never push the buttons out of the window, or an operator
    // who corrects a refused rule could not save.
    content
        .child(buttons::<S>(
            "task-save",
            "create task",
            Some(authorized),
            AppState::queue_task,
            theme,
        ))
        .child(if let Some(notice) = notice(form, theme) {
            notice
        } else {
            col()
        })
        .child(body_text(
            "the task starts ready with a bounded budget. it makes no request until it is started and the engine runs.",
            theme,
        ))
        .child(hairline(theme))
}

/// candidate targets an operator can pick with one click in the intent form:
/// exact allow rules of the selected task and in-scope company assets.
fn intent_target_choices(state: &AppState) -> Vec<String> {
    let Some(task_id) = state
        .intent_form
        .target
        .map(|t| t.id)
        .or(state.selected_task)
    else {
        return Vec::new();
    };
    let Some(task) = state.project.tasks.get(&task_id) else {
        return Vec::new();
    };
    let mut choices = Vec::new();
    for rule in &task.scope {
        if rule.decision != acedia_core::ScopeDecision::Allow {
            continue;
        }
        let pattern = rule.pattern.trim();
        let candidate = if let Some(url) = pattern.strip_prefix("url:") {
            url.to_owned()
        } else if pattern.contains('*')
            || pattern.starts_with("cidr:")
            || pattern.starts_with("fuzzy")
        {
            continue;
        } else {
            pattern.to_owned()
        };
        if !candidate.is_empty() && !choices.contains(&candidate) {
            choices.push(candidate);
        }
    }
    let mut assets: Vec<_> = state
        .project
        .assets
        .values()
        .filter(|asset| asset.company_id == task.company_id)
        .map(|asset| asset.value.as_str())
        .collect();
    assets.sort();
    for value in assets {
        if value.contains('@') {
            continue;
        }
        let clean = value
            .split(['?', '#'])
            .next()
            .unwrap_or("")
            .trim()
            .to_lowercase();
        if clean.is_empty() || choices.contains(&clean) {
            continue;
        }
        if evaluate_scope(&task.scope, &clean, task.target_gate) == GateDecision::Allow {
            choices.push(clean);
        }
    }
    choices.truncate(6);
    choices
}

/// an operator direction: its summary, optional target and details the worker receives.
pub(crate) fn intent_form<S: UiHostState>(state: &AppState, theme: Theme) -> El {
    let form = &state.intent_form.form;
    let mut content = col().w_full().gap(8.0);
    content = content.child(field::<S>(
        "intent-summary",
        "summary",
        "one sentence direction",
        form.fields.first().unwrap_or(&TextEdit::default()),
        true,
        theme,
        |state| &mut state.intent_form.form.fields[0],
    ));
    content = content.child(field::<S>(
        "intent-target",
        "target (optional)",
        "host or url inside task scope",
        form.fields.get(1).unwrap_or(&TextEdit::default()),
        true,
        theme,
        |state| &mut state.intent_form.form.fields[1],
    ));
    let choices = intent_target_choices(state);
    if !choices.is_empty() {
        let current = form.text(1).trim().to_lowercase();
        let mut picks = row().gap(5.0).flex_wrap();
        for (index, target) in choices.into_iter().enumerate() {
            let active = current == target;
            let chosen = target.clone();
            picks = picks.child(action::<S>(
                chip(&format!("intent-pick-{index}"), &target, active, theme),
                move |state| {
                    if let Some(slot) = state.intent_form.form.fields.get_mut(1) {
                        slot.text.clone_from(&chosen);
                        state.intent_form.form.notice = None;
                    }
                },
            ));
        }
        content = content.child(picks);
    }
    content = content.child(field::<S>(
        "intent-details",
        "details",
        "bounded action to try on the target",
        form.fields.get(2).unwrap_or(&TextEdit::default()),
        false,
        theme,
        |state| &mut state.intent_form.form.fields[2],
    ));
    content = content.child(buttons::<S>(
        "intent-save",
        "add intent",
        None,
        AppState::queue_intent,
        theme,
    ));
    if let Some(notice) = notice(form, theme) {
        content = content.child(notice);
    }
    content.child(hairline(theme))
}

/// one allow or deny rule for the selected task.
pub(crate) fn scope_form<S: UiHostState>(state: &AppState, theme: Theme) -> El {
    let form = &state.scope_form.form;
    let mut content = col().w_full().gap(9.0);
    content = content.child(field::<S>(
        "scope-pattern",
        "host rule",
        "example.com",
        form.fields.first().unwrap_or(&TextEdit::default()),
        true,
        theme,
        |state| &mut state.scope_form.form.fields[0],
    ));
    // a deny rule stops a host. an allow rule that matches every host is
    // refused by the runtime; a deny rule that does stops all work.
    let decision = state.scope_form.decision;
    let mut choices = row().gap(5.0).flex_wrap();
    for (key, label, choice) in [
        ("scope-allow", "allow", acedia_core::ScopeDecision::Allow),
        ("scope-deny", "deny", acedia_core::ScopeDecision::Deny),
    ] {
        choices = choices.child(action::<S>(
            chip(key, label, decision == choice, theme),
            move |state| state.scope_form.decision = choice,
        ));
    }
    content = content.child(choices).child(buttons::<S>(
        "scope-save",
        "add rule",
        None,
        AppState::queue_scope,
        theme,
    ));
    if let Some(notice) = notice(form, theme) {
        content = content.child(notice);
    }
    content.child(hairline(theme))
}

/// where the operator installed nuclei and its templates.
pub(crate) fn nuclei_form<S: UiHostState>(state: &AppState, theme: Theme) -> El {
    let form = &state.nuclei_form;
    let mut content = col().w_full().gap(9.0).child(body_text(
        "acedia never downloads nuclei, its templates or an update. name an existing installation.",
        theme,
    ));
    for (key, label, hint, index) in [
        (
            "nuclei-program",
            "nuclei program",
            "/absolute/path/to/nuclei",
            0,
        ),
        (
            "nuclei-templates",
            "templates directory",
            "/absolute/path/to/nuclei-templates",
            1,
        ),
        ("nuclei-rate", "rate limit (req/s, 1-100)", "30", 2),
        ("nuclei-concurrency", "concurrency (1-25)", "10", 3),
    ] {
        content = content.child(field::<S>(
            key,
            label,
            hint,
            form.fields.get(index).unwrap_or(&TextEdit::default()),
            true,
            theme,
            move |state| &mut state.nuclei_form.fields[index],
        ));
    }
    content = content.child(buttons::<S>(
        "nuclei-save",
        "save",
        None,
        AppState::queue_nuclei,
        theme,
    ));
    if let Some(notice) = notice(form, theme) {
        content = content.child(notice);
    }
    content.child(hairline(theme))
}

/// a scope row of the selected task, labelled by what it does.
/// an optional token budget: blank keeps the default. one turn is allowed
/// per 500 chosen tokens, the same ratio as the default.
fn parse_budget(text: &str) -> Result<Option<u64>, &'static str> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    let tokens = text
        .parse::<u64>()
        .map_err(|_| "the budget is a whole number of tokens")?;
    if !acedia_runtime::AppRuntime::budget_valid(tokens, turns_for(tokens)) {
        return Err("a budget is 100000 to 2000000000 tokens");
    }
    Ok(Some(tokens))
}

/// one turn per 500 tokens, as in the default budget.
pub(crate) fn turns_for(tokens: u64) -> u64 {
    (tokens / 500).max(100)
}

impl AppState {
    /// the budget form as the runtime will receive it.
    pub(crate) fn queue_budget(&mut self) {
        let Some(review) = self.budget_form.review else {
            return;
        };
        if self
            .pending_ops
            .iter()
            .any(|op| matches!(op, UiOp::SetBudget { .. }))
        {
            return;
        }
        let parsed = |text: &str| {
            text.trim()
                .parse::<u64>()
                .map_err(|_| "the budget is whole numbers of tokens and turns")
        };
        let budget = parsed(self.budget_form.form.text(0))
            .and_then(|tokens| parsed(self.budget_form.form.text(1)).map(|turns| (tokens, turns)));
        match budget {
            Ok(budget) if acedia_runtime::AppRuntime::budget_valid(budget.0, budget.1) => {
                self.budget_form.form.notice = None;
                self.pending_ops.push(UiOp::SetBudget {
                    review,
                    max_tokens: budget.0,
                    max_turns: budget.1,
                });
            }
            Ok(_) => {
                self.budget_form.form.notice =
                    Some("a budget is 100000 to 2000000000 tokens and 100 to 2000000 turns".into())
            }
            Err(reason) => self.budget_form.form.notice = Some(reason.into()),
        }
    }
}

/// one message to the main agent of the selected task.
pub(crate) fn chat_form<S: UiHostState>(state: &AppState, theme: Theme) -> El {
    let form = &state.chat_form;
    let mut content = col()
        .w_full()
        .gap(8.0)
        .child(field::<S>(
            "chat-message",
            "message",
            "ask about the task, or name a direction to add, hold back or drop",
            form.fields.first().unwrap_or(&TextEdit::default()),
            false,
            theme,
            |state| &mut state.chat_form.fields[0],
        ))
        .child(buttons::<S>(
            "chat-send",
            "send",
            None,
            AppState::queue_chat,
            theme,
        ));
    if let Some(notice) = notice(form, theme) {
        content = content.child(notice);
    }
    content.child(hairline(theme))
}

/// one goal for the selected task. a settled task needs an open goal before
/// it can be reopened.
pub(crate) fn goal_form<S: UiHostState>(state: &AppState, theme: Theme) -> El {
    let form = &state.goal_form.form;
    let mut content = col()
        .w_full()
        .gap(8.0)
        .child(field::<S>(
            "goal-text",
            "goal",
            "what this task should still establish",
            form.fields.first().unwrap_or(&TextEdit::default()),
            false,
            theme,
            |state| &mut state.goal_form.form.fields[0],
        ))
        .child(buttons::<S>(
            "goal-save",
            "add goal",
            None,
            AppState::queue_goal,
            theme,
        ));
    if let Some(notice) = notice(form, theme) {
        content = content.child(notice);
    }
    content
        .child(body_text(
            "a goal is met only by a verified finding that proves it. a settled task can be reopened once it has an open goal and budget left.",
            theme,
        ))
        .child(hairline(theme))
}

/// the token and turn budget of the selected task.
pub(crate) fn budget_form<S: UiHostState>(state: &AppState, theme: Theme) -> El {
    let form = &state.budget_form.form;
    let mut content = col().w_full().gap(8.0);
    for (key, label, hint, index) in [
        ("budget-tokens", "token budget", "2000000", 0),
        ("budget-turns", "turn budget", "4000", 1),
    ] {
        content = content.child(field::<S>(
            key,
            label,
            hint,
            form.fields.get(index).unwrap_or(&TextEdit::default()),
            true,
            theme,
            move |state| &mut state.budget_form.form.fields[index],
        ));
    }
    content = content.child(buttons::<S>(
        "budget-save",
        "set budget",
        None,
        AppState::queue_budget,
        theme,
    ));
    if let Some(notice) = notice(form, theme) {
        content = content.child(notice);
    }
    content
        .child(body_text(
            "the spent part is kept. a spent budget ends the task after one closing round.",
            theme,
        ))
        .child(hairline(theme))
}

pub(crate) fn scope_label(rule: &ScopeRule) -> &'static str {
    match rule.decision {
        acedia_core::ScopeDecision::Allow => "allow",
        acedia_core::ScopeDecision::Deny => "deny",
        acedia_core::ScopeDecision::Ask => "ask",
    }
}
