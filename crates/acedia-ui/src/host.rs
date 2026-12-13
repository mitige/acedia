#![forbid(unsafe_code)]

use crate::state::{
    AppState, ApprovalView, IntentControl, PanelKind, ReceiptView, TaskRequest, UiLayout, UiOp,
};
use crate::tokens::{MIN_H, MIN_W, TOP_BAR_H, VIEWPORT_H, VIEWPORT_W};
use crate::view::{UiHostState, view_for_state};
use acedia_core::store::PageDirection;
use acedia_runtime::{AppRuntime, ChatRequest, EngineLoop, RuntimeError};
use anyhow::{Context, Result};
use parking_lot::Mutex;
use rune::{App, AppSpec, Cx, El, KeyEvent, Titlebar, Tx};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

struct PendingLaunch {
    state: AppState,
    layout_path: Option<PathBuf>,
    runtime: Option<AppRuntime>,
    suspended: bool,
}

static PENDING_LAUNCH: Mutex<Option<PendingLaunch>> = Mutex::new(None);

/// a replay that runs on its own thread. the window keeps drawing while the
/// request is out.
#[derive(Clone)]
struct ReplayJob {
    parent: acedia_core::Id,
    outcome: std::sync::Arc<Mutex<Option<Result<acedia_runtime::Exchange, String>>>>,
}

/// the reason of a failure without any address in it: a url can carry a
/// query or a path that must not reach the panel.
fn without_addresses(reason: &str) -> String {
    reason
        .split_whitespace()
        .map(|word| {
            if word.contains("://") {
                "[address]".to_owned()
            } else {
                word.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod selection_tests;

pub struct DesktopShell {
    pub ui: AppState,
    layout_path: Option<PathBuf>,
    runtime: Option<AppRuntime>,
    saved_layout: Option<UiLayout>,
    layout_changed_at: Option<Instant>,
    /// the background engine of this session. it exists only while the
    /// operator has it running; nothing is restored on a later open.
    engine: Option<EngineLoop>,
    engine_seen: u64,
    /// when the stored tasks were last read for the target gate posture.
    posture_synced_at: Option<Instant>,
    /// the operator's handle for each message the engine has not answered.
    chat_waiting: Vec<u64>,
    chat_nonce: u64,
    /// replays that have not answered yet.
    replays: Vec<ReplayJob>,
    /// an embedder drives steps itself. its shell reports the switch but
    /// starts no thread until it asks for an autonomous shell.
    engine_suspended: bool,
}

const RUNTIME_UNAVAILABLE: &str = "the runtime is unavailable; reopen the desktop";

impl UiHostState for DesktopShell {
    fn ui_mut(&mut self) -> &mut AppState {
        &mut self.ui
    }
}

impl DesktopShell {
    fn from_launch(launch: PendingLaunch) -> Self {
        let mut shell = Self {
            ui: launch.state,
            layout_path: launch.layout_path,
            runtime: launch.runtime,
            saved_layout: None,
            layout_changed_at: None,
            engine: None,
            engine_seen: 0,
            posture_synced_at: None,
            chat_waiting: Vec::new(),
            chat_nonce: 0,
            replays: Vec::new(),
            engine_suspended: launch.suspended,
        };
        if shell.runtime.is_some() {
            shell.ui.fixture_task = None;
            shell.ui.traffic = None;
            shell.ui.selected_traffic = None;
        }
        shell.load_layout();
        shell.saved_layout = Some(shell.ui.layout());
        shell
    }

    /// a shell bound to a live runtime without a saved layout; embedders and
    /// tests use it to drive the same handlers as the desktop.
    pub fn with_runtime(state: AppState, runtime: Option<AppRuntime>) -> Self {
        Self::from_launch(PendingLaunch {
            state,
            layout_path: None,
            runtime,
            suspended: true,
        })
    }

    /// a shell whose background engine really runs, as in the desktop. the
    /// operator still has to start a task or run the engine before any
    /// model is called.
    pub fn autonomous(state: AppState, runtime: Option<AppRuntime>) -> Self {
        Self::from_launch(PendingLaunch {
            state,
            layout_path: None,
            runtime,
            suspended: false,
        })
    }

    pub fn headless(state: AppState) -> Self {
        Self::from_launch(PendingLaunch {
            state,
            layout_path: None,
            runtime: None,
            suspended: true,
        })
    }

    fn load_layout(&mut self) {
        let Some(path) = self.layout_path.clone() else {
            return;
        };
        let Ok(bytes) = std::fs::read(path) else {
            return;
        };
        if let Ok(layout) = serde_json::from_slice::<UiLayout>(&bytes) {
            self.ui.apply_layout(&layout);
        }
    }

    pub fn flush_layout(&mut self) -> Result<()> {
        let Some(path) = self.layout_path.clone() else {
            return Ok(());
        };
        atomic_write(&path, &serde_json::to_vec_pretty(&self.ui.layout())?)
    }

    fn note(&mut self, event: &str, detail: &str) {
        self.ui.project.activity(None, "desktop", event, detail);
    }

    /// copies the runtime's workspace into the desktop state after a handler
    /// changed it, so the panels show what the engine and the operator did.
    fn sync_from_runtime(&mut self) {
        let Some(runtime) = &self.runtime else {
            return;
        };
        let (project, check) = {
            let workspace = runtime.workspace.read();
            (workspace.clone(), runtime.check_revision())
        };
        if self
            .ui
            .selected_task
            .is_some_and(|id| project.tasks.get(&id).is_none_or(|task| task.id != id))
        {
            self.ui.select_task(None);
        }
        self.ui.workspace_error = check.as_ref().err().map(|error| error.to_string());
        // the pace of requests follows what the runtime holds.
        self.ui.noise = runtime.noise();
        // the count of unfinished tasks without a gate follows what was read.
        self.ui.posture = check
            .map(|_| project.target_gate_posture())
            .map_err(|error| error.to_string());
        if let Some(error) = &self.ui.workspace_error {
            self.ui.approval_error = Some(error.clone());
            self.ui.approval_views.clear();
            runtime.refresh_proxy_scopes();
        } else {
            let selected = self.ui.selected_task;
            self.ui.approval_views = ApprovalView::list(&project, selected);
        }
        let (address, socks) = runtime.local_listeners();
        self.ui.capture_enabled = address.is_some();
        self.ui.capture_proxy = address;
        self.ui.socks5_proxy = socks;
        self.ui.execution = runtime.execution_choice();
        let stored = runtime.nuclei_config();
        self.ui.nuclei_configured = stored.is_some();
        self.ui.nuclei_stored = stored;
        // the panel shows the task's proxy url with its token masked.
        self.ui.proxy_hint = self
            .ui
            .selected_task
            .filter(|_| self.ui.workspace_error.is_none())
            .filter(|task_id| {
                project
                    .tasks
                    .get(task_id)
                    .is_some_and(|task| task.phase == acedia_core::TaskPhase::Running)
            })
            // refreshing a review must not provision credentials as a side effect.
            .and(address)
            .map(|address| format!("http://****@{address}"));
        self.ui.replace_project(project);
        self.ui.receipts = None;
        self.ui.traffic = None;
    }

    fn load_activity(&mut self, task: uuid::Uuid, direction: PageDirection) {
        let Some(runtime) = &self.runtime else { return };
        if self.selected_task() != Some(task) {
            return;
        }
        self.ui.receipts = Some(
            match runtime
                .database()
                .activity_page(task, None, None, direction, 20)
            {
                Ok(page) => ReceiptView::Page(page, direction),
                Err(_) => ReceiptView::Unavailable(task),
            },
        );
    }

    // fetch once when the panel opens or the selection changes. never load
    // detail, poll sqlite at the frame rate, or replace a page being reviewed.
    fn open_activity(&mut self) -> bool {
        if self.runtime.is_none() {
            return false;
        }
        let panel = self.ui.panel(PanelKind::Activity);
        let task = self
            .selected_task()
            .filter(|_| panel.workspace == self.ui.active_workspace && !panel.minimized);
        if self.ui.receipts.as_ref().map(ReceiptView::task) == task {
            return false;
        }
        self.ui.receipts = None;
        if let Some(task) = task {
            self.load_activity(task, PageDirection::Latest);
        }
        true
    }

    fn traffic_task(&self) -> Option<uuid::Uuid> {
        let panel = self.ui.panel(PanelKind::Traffic);
        self.selected_task().filter(|_| {
            self.ui.workspace_error.is_none()
                && panel.workspace == self.ui.active_workspace
                && !panel.minimized
        })
    }

    // Load only on opening, switching task or refresh. Never query bodies,
    // provision a listener or poll the capture book at the frame rate.
    fn open_traffic(&mut self) -> bool {
        let Some(runtime) = &self.runtime else {
            return false;
        };
        let Some(task) = self.traffic_task() else {
            self.ui.selected_traffic = None;
            return self.ui.traffic.take().is_some();
        };
        if self
            .ui
            .traffic
            .as_ref()
            .is_some_and(|page| page.target.id == task)
        {
            return false;
        }
        let Some(target) = self.ui.project.task_target(task) else {
            self.ui.selected_traffic = None;
            return self.ui.traffic.take().is_some();
        };
        let project = runtime.workspace.read();
        if runtime.check_revision().is_err() || project.task_target(task) != Some(target) {
            drop(project);
            self.ui.selected_traffic = None;
            self.sync_from_runtime();
            return true;
        }
        let rows = runtime
            .runtime()
            .traffic
            .as_ref()
            .map(|book| book.recent_summaries(task));
        self.ui.selected_traffic = self.ui.selected_traffic.filter(|id| {
            rows.as_ref()
                .is_some_and(|list| list.iter().any(|row| row.id == *id))
        });
        self.ui.traffic = Some(crate::state::TrafficView { target, rows });
        true
    }

    fn selected_task(&self) -> Option<uuid::Uuid> {
        self.ui
            .selected_task
            .filter(|id| self.ui.project.tasks.get(id).is_some_and(|t| t.id == *id))
    }

    fn task_op(
        &mut self,
        selected: bool,
        operation: impl FnOnce(&AppRuntime) -> Result<Option<uuid::Uuid>, RuntimeError>,
    ) {
        if !selected {
            self.ui.task_error = Some("selection changed; action cancelled".into());
            return;
        }
        let Some(runtime) = &self.runtime else {
            self.ui.task_error = Some("the runtime is unavailable".into());
            self.note("runtime_unavailable", "task control");
            return;
        };
        let result = operation(runtime);
        // Refresh on failure too: another writer may have changed the task,
        // or a local pause may have succeeded without a durable commit.
        self.sync_from_runtime();
        self.ui.task_error = None;
        match result {
            Ok(Some(id)) => {
                self.ui.select_task(Some(id));
                self.ui.show_panel(PanelKind::Tasks);
            }
            Ok(None) => self.ui.report_notice = None,
            Err(error) => self.ui.task_error = Some(error.to_string()),
        }
    }

    fn export_report(
        &mut self,
        target: acedia_core::TaskTarget,
        finding: Option<acedia_core::FindingTarget>,
    ) {
        if self.ui.workspace_error.is_some()
            || self
                .selected_task()
                .and_then(|id| self.ui.project.task_target(id))
                != Some(target)
            || finding.is_some_and(|row| self.ui.finding_target(row.id) != Some(row))
        {
            self.ui.report_notice = Some("selection changed; export cancelled".into());
            return;
        }
        let Some(runtime) = &self.runtime else {
            self.ui.report_notice = Some("the runtime is unavailable".into());
            self.note("runtime_unavailable", "report export");
            return;
        };
        let result = match finding {
            Some(row) => runtime.export_finding_report(row).map(|()| row.filename()),
            None => runtime
                .export_report(target)
                .map(|()| format!("{}.md", target.id)),
        };
        self.sync_from_runtime();
        self.ui.report_notice = Some(match result {
            Ok(name) => format!("exported reports/{name} in the application home"),
            Err(error) => error.to_string(),
        });
    }

    /// the engine changed the workspace: show what it did without
    /// discarding the page of tool receipts the operator is reading.
    fn sync_engine(&mut self) {
        let receipts = self.ui.receipts.take();
        self.sync_from_runtime();
        self.ui.receipts = receipts;
        self.ui.engine_note = self
            .engine
            .as_ref()
            .and_then(EngineLoop::note)
            .or_else(|| self.ui.engine_note.take());
        // the models panel follows the work the engine did in the background.
        if let Some(runtime) = self.runtime.clone() {
            self.ui.refresh_models(&runtime);
        }
    }

    fn create_task(&mut self, request: TaskRequest) {
        let Some(runtime) = self.runtime.clone() else {
            self.ui.task_form.notice = Some(RUNTIME_UNAVAILABLE.into());
            return;
        };
        let created = runtime.create_scoped_task_with_budget(
            &request.title,
            &request.company,
            request.allow.clone(),
            request.authorized,
            request.objective.as_deref(),
            request
                .budget_tokens
                .map(|tokens| (tokens, crate::forms::turns_for(tokens))),
        );
        self.sync_from_runtime();
        match created {
            Ok(id) => {
                self.ui.task_form.close();
                self.ui.task_authorized = false;
                self.ui.task_error = None;
                self.ui.select_task(Some(id));
                self.ui.show_panel(PanelKind::Tasks);
            }
            // the form stays open with its text, and shows the reason.
            Err(error) => self.ui.task_form.notice = Some(error.to_string()),
        }
    }

    /// runs the operation a form queued. the form closes only when the
    /// runtime accepted it; otherwise it stays open and shows the reason.
    fn form_op(
        &mut self,
        selected: bool,
        operation: impl FnOnce(&AppRuntime) -> Result<(), RuntimeError>,
        close: fn(&mut AppState),
        reason: fn(&mut AppState, String),
    ) {
        if !selected {
            self.ui.task_error = Some("selection changed; action cancelled".into());
            return;
        }
        let Some(runtime) = self.runtime.clone() else {
            reason(&mut self.ui, RUNTIME_UNAVAILABLE.into());
            return;
        };
        let result = operation(&runtime);
        self.sync_from_runtime();
        match result {
            Ok(()) => close(&mut self.ui),
            Err(error) => reason(&mut self.ui, error.to_string()),
        }
    }

    /// the session switch of the background engine. stopping never waits
    /// for a step that may be inside a model call.
    fn set_engine(&mut self, on: bool) {
        self.ui.engine_note = None;
        if !on {
            self.engine = None;
            self.ui.engine_on = false;
            // messages still waiting cannot be answered by a stopped engine.
            if !self.chat_waiting.is_empty() {
                self.ui.chat_error = Some(format!(
                    "the engine stopped before {} message{} were answered",
                    self.chat_waiting.len(),
                    if self.chat_waiting.len() == 1 {
                        ""
                    } else {
                        "s"
                    }
                ));
            }
            self.chat_waiting.clear();
            return;
        }
        let Some(runtime) = self.runtime.clone() else {
            self.ui.engine_on = false;
            self.ui.engine_note =
                Some("the engine is not running: the runtime is unavailable".into());
            return;
        };
        if self.engine_suspended {
            self.ui.engine_on = true;
            self.ui.engine_note =
                Some("the background engine is suspended for this embedder".into());
            return;
        }
        let previous = self.engine.take().and_then(EngineLoop::into_handoff);
        self.engine_seen = 0;
        self.engine = Some(EngineLoop::start(runtime, previous));
        self.ui.engine_on = true;
    }

    /// hands one message to the engine's thread. the interface never waits
    /// on a model call: the answer arrives through the loop.
    fn send_chat(&mut self, target: acedia_core::TaskTarget, text: String) {
        if self
            .selected_task()
            .and_then(|id| self.ui.project.task_target(id))
            != Some(target)
        {
            self.ui.chat_error = Some("selection changed; the message was not sent".into());
            return;
        }
        // a conversation runs on the engine. start it when it is off.
        if self.engine.is_none() {
            self.set_engine(true);
        }
        let Some(engine) = self.engine.as_ref() else {
            self.ui.chat_error =
                Some("the message was not sent: the background engine does not run here".into());
            return;
        };
        self.chat_nonce += 1;
        let nonce = self.chat_nonce;
        if engine.submit_chat(ChatRequest {
            nonce,
            target,
            text,
        }) {
            self.chat_waiting.push(nonce);
            self.ui.chat_error = None;
        } else {
            self.ui.chat_error = Some("the engine is stopping; send the message again".into());
        }
    }

    /// collects the answers the engine's thread finished.
    fn collect_chat(&mut self) {
        let Some(engine) = self.engine.as_ref() else {
            return;
        };
        for reply in engine.take_chat_replies() {
            self.chat_waiting.retain(|waiting| *waiting != reply.nonce);
            if let Err(reason) = reply.result {
                self.ui.chat_error = Some(reason);
            }
        }
    }

    fn refresh_approvals(&mut self) {
        self.ui.approval_error = None;
        self.sync_from_runtime();
    }

    fn decide(&mut self, review: acedia_core::ApprovalReview, allow: bool, answer: Option<&str>) {
        let Some(runtime) = &self.runtime else {
            self.note("runtime_unavailable", "review approval");
            return;
        };
        if self.selected_task() != Some(review.task_id)
            || self.ui.approval_history
            || !self
                .ui
                .approval_views
                .iter()
                .any(|a| a.review == review && !a.read_only && (!allow || a.text.is_some()))
        {
            self.ui.approval_error = Some("selection changed; review the request again".into());
            return;
        }
        let result = runtime.decide_reviewed(review, allow, answer);
        self.refresh_approvals();
        match result {
            Ok(_) => {
                self.ui.question_answers.remove(&review.id);
            }
            Err(error) => {
                self.ui.approval_error = Some(error.to_string());
                self.note("runtime_error", &format!("approval: {error}"));
            }
        }
    }

    /// "always allow" for the reviewed command. it is bound to the exact
    /// request the operator saw, like a decision.
    fn always_allow(&mut self, review: acedia_core::ApprovalReview) {
        let Some(runtime) = &self.runtime else {
            self.note("runtime_unavailable", "always allow");
            return;
        };
        if self.selected_task() != Some(review.task_id)
            || self.ui.approval_history
            || !self
                .ui
                .approval_views
                .iter()
                .any(|a| a.review == review && !a.read_only && a.text.is_some() && a.command)
        {
            self.ui.approval_error = Some("selection changed; review the request again".into());
            return;
        }
        let result = runtime.always_allow(review);
        self.refresh_approvals();
        match result {
            Ok(prefix) => {
                self.ui.approval_error = None;
                self.note(
                    "always_allowed",
                    &format!("{} stored as an allow rule", prefix.join(" ")),
                );
            }
            // the refusal is shown with the request: a program that may never
            // be allowed, or a command that yields no rule.
            Err(error) => {
                self.ui.approval_error = Some(error.to_string());
                self.note("runtime_error", &format!("always allow: {error}"));
            }
        }
    }

    /// re-sends a recorded exchange on its own thread, as it was recorded.
    /// the request passes the gate of any other request of the task.
    fn replay_traffic(&mut self, parent: acedia_core::Id) {
        let Some(runtime) = self.runtime.clone() else {
            self.note("runtime_unavailable", "replay traffic");
            return;
        };
        if self
            .replays
            .iter()
            .any(|job| job.parent == parent && job.outcome.lock().is_none())
        {
            self.ui.traffic_notice = Some("this exchange is being replayed already.".into());
            return;
        }
        let outcome = std::sync::Arc::new(Mutex::new(None));
        let slot = outcome.clone();
        std::thread::spawn(move || {
            let result = tokio::runtime::Runtime::new()
                .map_err(|error| error.to_string())
                .and_then(|reactor| {
                    reactor
                        .block_on(runtime.replay_traffic(parent, None))
                        .map_err(|error| error.to_string())
                });
            *slot.lock() = Some(result);
        });
        self.replays.push(ReplayJob { parent, outcome });
        self.ui.traffic_notice = Some("replaying the selected exchange.".into());
    }

    /// collects the replays that answered on their own threads. it reports
    /// whether anything changed.
    fn collect_replay(&mut self) -> bool {
        let mut finished = Vec::new();
        for job in &self.replays {
            if let Some(outcome) = job.outcome.lock().clone() {
                finished.push(outcome);
            }
        }
        if finished.is_empty() {
            return false;
        }
        self.replays.retain(|job| job.outcome.lock().is_none());
        for outcome in finished {
            self.ui.traffic_notice = Some(match outcome {
                Ok(exchange) => format!(
                    "replayed the exchange: the answer had status {} and {} bytes.",
                    exchange
                        .response_status
                        .map_or_else(|| "none".to_owned(), |status| status.to_string()),
                    exchange.response_body.bytes.len()
                ),
                Err(reason) => format!(
                    "the exchange was not replayed: {}",
                    without_addresses(&reason)
                ),
            });
        }
        // the list is read again so a new exchange appears at once.
        self.ui.traffic = None;
        self.open_traffic();
        true
    }

    /// closes the breaker of one profile at once.
    fn recover_profile(&mut self, profile_id: String) {
        let Some(runtime) = &self.runtime else {
            self.note("runtime_unavailable", "recover profile");
            return;
        };
        let result = runtime.recover_profile(&profile_id);
        self.ui.refresh_models(runtime);
        match result {
            Ok(()) => {
                self.ui.profile_form.notice =
                    Some("the profile is tried again on the next request.");
                self.note("profile_recovered", &profile_id);
            }
            Err(error) => {
                self.ui.profile_form.notice = Some("the profile could not be recovered.");
                self.note("runtime_error", &format!("recover profile: {error}"));
            }
        }
    }

    fn save_project(&mut self) {
        let Some(runtime) = &self.runtime else {
            self.note("runtime_unavailable", "save project");
            return;
        };
        let result = runtime.save("desktop", "project_saved");
        self.sync_from_runtime();
        self.ui.task_error = result.err().map(|error| error.to_string());
    }

    fn runtime_op(
        &mut self,
        operation: impl FnOnce(&AppRuntime) -> Result<(), acedia_runtime::RuntimeError>,
        label: &str,
    ) {
        let Some(runtime) = self.runtime.clone() else {
            self.note("runtime_unavailable", label);
            return;
        };
        let result = operation(&runtime);
        self.sync_from_runtime();
        if let Err(error) = result {
            self.note("runtime_error", &format!("{label}: {error}"));
        }
    }

    fn apply_ops(&mut self) {
        let ops = std::mem::take(&mut self.ui.pending_ops);
        for operation in ops {
            match operation {
                UiOp::LoadActivity { task, direction } => self.load_activity(task, direction),
                UiOp::Save => self.save_project(),
                UiOp::SelectionChanged => {
                    self.ui.task_error = Some("selection changed; action cancelled".into());
                }
                UiOp::NewTask(target) => self.task_op(
                    self.ui.project.draft_target(self.ui.selected_task) == Some(target),
                    |runtime| runtime.create_reviewed_draft(target).map(Some),
                ),
                UiOp::CreateTask(request) => self.create_task(request),
                UiOp::QueueDirectedIntent {
                    target,
                    summary,
                    target_hint,
                    body,
                } => self.form_op(
                    self.selected_task()
                        .and_then(|id| self.ui.project.task_target(id))
                        == Some(target),
                    |runtime| {
                        runtime
                            .queue_directed_intent_with_target(
                                target,
                                &summary,
                                target_hint.as_deref(),
                                &body,
                            )
                            .map(|_| ())
                    },
                    |ui| ui.intent_form.close(),
                    |ui, reason| ui.intent_form.form.notice = Some(reason),
                ),
                UiOp::AddScopeRule {
                    review,
                    decision,
                    pattern,
                } => self.form_op(
                    self.selected_task()
                        .and_then(|id| self.ui.project.task_review(id))
                        == Some(review),
                    |runtime| {
                        runtime
                            .add_scope_rule(review, decision, &pattern)
                            .map(|_| ())
                    },
                    |ui| ui.scope_form.close(),
                    |ui, reason| ui.scope_form.form.notice = Some(reason),
                ),
                UiOp::RemoveScopeRule { review, rule } => self.form_op(
                    self.selected_task()
                        .and_then(|id| self.ui.project.task_review(id))
                        == Some(review),
                    |runtime| runtime.remove_scope_rule(review, rule.clone()),
                    |_| {},
                    |ui, reason| ui.task_error = Some(reason),
                ),
                UiOp::SetNoise(profile) => {
                    if let Some(runtime) = self.runtime.clone() {
                        if let Err(reason) = runtime.set_noise(profile) {
                            self.note("noise_refused", &reason.to_string());
                        }
                        self.ui.noise = profile;
                        self.sync_from_runtime();
                    }
                }
                UiOp::SetTurbo { review, turbo } => self.form_op(
                    self.selected_task()
                        .and_then(|id| self.ui.project.task_review(id))
                        == Some(review),
                    |runtime| runtime.set_turbo(review, turbo),
                    |ui| ui.turbo_confirm = false,
                    |ui, reason| ui.task_error = Some(reason),
                ),
                UiOp::SetTargetGate { review, gate } => self.form_op(
                    self.selected_task()
                        .and_then(|id| self.ui.project.task_review(id))
                        == Some(review),
                    |runtime| runtime.set_target_gate(review, gate),
                    |ui| ui.gate_confirm = false,
                    |ui, reason| ui.task_error = Some(reason),
                ),
                UiOp::SetBudget {
                    review,
                    max_tokens,
                    max_turns,
                } => self.form_op(
                    self.selected_task()
                        .and_then(|id| self.ui.project.task_review(id))
                        == Some(review),
                    |runtime| runtime.set_task_budget(review, max_tokens, max_turns),
                    |ui| ui.budget_form.close(),
                    |ui, reason| ui.budget_form.form.notice = Some(reason),
                ),
                UiOp::SetExecution(choice) => self.form_op(
                    true,
                    |runtime| runtime.select_execution(choice),
                    |_| {},
                    |ui, reason| ui.task_error = Some(reason),
                ),
                UiOp::SaveNuclei(config) => self.form_op(
                    true,
                    |runtime| runtime.set_nuclei_config(config),
                    |ui| ui.nuclei_form.close(),
                    |ui, reason| ui.nuclei_form.notice = Some(reason),
                ),
                UiOp::DetectNuclei => self.form_op(
                    true,
                    |runtime| runtime.detect_nuclei().map(|_| ()),
                    |ui| {
                        ui.nuclei_form.open = false;
                        ui.nuclei_form.notice = Some("detected local nuclei installation".into());
                    },
                    |ui, reason| ui.nuclei_form.notice = Some(reason),
                ),
                UiOp::QueueIntent(target) => self.task_op(
                    self.selected_task()
                        .and_then(|id| self.ui.project.task_target(id))
                        == Some(target),
                    |runtime| runtime.queue_reviewed_intent(target).map(|_| None),
                ),
                UiOp::Control { review, action } => self.task_op(
                    self.selected_task()
                        .and_then(|id| self.ui.project.task_review(id))
                        == Some(review),
                    |runtime| runtime.control_reviewed(review, action).map(|_| None),
                ),
                UiOp::RefreshApprovals => self.refresh_approvals(),
                UiOp::Decide { review, allow } => self.decide(review, allow, None),
                UiOp::AnswerQuestion { review, answer } => self.decide(review, true, Some(&answer)),
                UiOp::AlwaysAllow(review) => self.always_allow(review),
                UiOp::RecoverProfile(id) => self.recover_profile(id),
                UiOp::SetJudge(profile) => self.ui.set_judge(self.runtime.as_ref(), profile),
                UiOp::ReplayTraffic(parent) => self.replay_traffic(parent),
                UiOp::RefreshTraffic(target) => {
                    if self.traffic_task() == Some(target.id)
                        && self.ui.project.task_target(target.id) == Some(target)
                    {
                        self.ui.traffic = None;
                    }
                }
                UiOp::CheckModels => self.ui.check_models(self.runtime.as_ref()),
                UiOp::SaveProfile => self.ui.save_profile(self.runtime.as_ref()),
                UiOp::RemoveProfile(id) => self.ui.remove_profile(self.runtime.as_ref(), &id),
                UiOp::IntentControl {
                    review,
                    intent,
                    action,
                } => self.form_op(
                    self.selected_task()
                        .and_then(|id| self.ui.project.task_review(id))
                        == Some(review),
                    |runtime| {
                        let changed = match action {
                            IntentControl::Pause => runtime.pause_intent(review, intent),
                            IntentControl::Resume => runtime.resume_intent(review, intent),
                            IntentControl::Cancel => runtime.cancel_intent(review, intent),
                        };
                        changed.map(|_| ())
                    },
                    |_| {},
                    |ui, reason| ui.direction_notice = Some(reason),
                ),
                UiOp::AddGoal { review, text } => self.form_op(
                    self.selected_task()
                        .and_then(|id| self.ui.project.task_review(id))
                        == Some(review),
                    |runtime| runtime.add_task_goal(review, &text).map(|_| ()),
                    |ui| ui.goal_form.close(),
                    |ui, reason| ui.goal_form.form.notice = Some(reason),
                ),
                UiOp::BindModels {
                    review,
                    profile_ids,
                    rotate,
                } => self.form_op(
                    self.selected_task()
                        .and_then(|id| self.ui.project.task_review(id))
                        == Some(review),
                    |runtime| runtime.bind_task_models(review, profile_ids, rotate),
                    |_| {},
                    |ui, reason| ui.task_error = Some(reason),
                ),
                UiOp::SwitchCapture(enabled) => {
                    if enabled {
                        self.runtime_op(
                            |runtime| {
                                runtime
                                    .start_capture(
                                        "127.0.0.1:0".parse().expect("loopback listener"),
                                        Some("127.0.0.1:0".parse().expect("loopback listener")),
                                    )
                                    .map(|_| ())
                            },
                            "capture_started",
                        );
                    } else {
                        self.runtime_op(|runtime| runtime.stop_capture(), "capture_stopped");
                    }
                }
                UiOp::ExportReport(target) => self.export_report(target, None),
                UiOp::ExportFinding(row) => self.export_report(row.task, Some(row)),
                UiOp::ResetLayout => {
                    self.ui.reset_layout();
                }
                UiOp::Engine(on) => self.set_engine(on),
                UiOp::Chat { target, text } => self.send_chat(target, text),
            }
        }
    }

    /// reads the stored tasks again for the target gate posture. it returns
    /// whether a count or the error of the last read changed. a failed read
    /// is reported as such: the panel never falls back to a count of zero.
    fn refresh_posture(&mut self) -> bool {
        if self.runtime.is_none() {
            return false;
        }
        if self
            .posture_synced_at
            .is_some_and(|at| at.elapsed() < Duration::from_secs(15))
        {
            return false;
        }
        self.posture_synced_at = Some(Instant::now());
        // only the count is read. the rest of the desktop keeps what the
        // last event brought it.
        let Some(runtime) = self.runtime.clone() else {
            return false;
        };
        let read = runtime
            .target_gate_posture()
            .map_err(|error| error.to_string());
        let counted = |posture: &acedia_core::TargetGatePosture| {
            (
                posture.ungated_unfinished_tasks,
                posture.explicit_opt_out_tasks,
                posture.turbo_unfinished_tasks,
            )
        };
        let changed = match (&read, &self.ui.posture) {
            (Ok(read), Ok(shown)) => counted(read) != counted(shown),
            (Err(_), Err(_)) => false,
            _ => true,
        };
        self.ui.posture = read;
        changed
    }

    pub fn poll_step(&mut self) -> bool {
        let dirty = !self.ui.pending_ops.is_empty();
        self.apply_ops();
        let dirty = self.open_activity() || dirty;
        let dirty = self.open_traffic() || dirty;
        let dirty = self.collect_replay() || dirty;
        self.collect_chat();
        // the engine steps tasks on its own thread: refresh when it did.
        let generation = self.engine.as_ref().map_or(0, EngineLoop::generation);
        let dirty = if generation != self.engine_seen {
            self.engine_seen = generation;
            self.sync_engine();
            true
        } else {
            dirty
        };
        // another process may change the tasks while the desktop is open. the
        // count of unfinished tasks without a gate is read again every
        // fifteen seconds, in addition to every update the events bring.
        let dirty = self.refresh_posture() || dirty;
        let layout = self.ui.layout();
        if self.saved_layout.as_ref() != Some(&layout) {
            self.layout_changed_at.get_or_insert_with(Instant::now);
            if self
                .layout_changed_at
                .is_some_and(|changed| changed.elapsed() >= Duration::from_millis(800))
            {
                if let Err(error) = self.flush_layout() {
                    self.note("layout_error", &error.to_string());
                } else {
                    self.saved_layout = Some(layout);
                }
                self.layout_changed_at = None;
            }
        } else {
            self.layout_changed_at = None;
        }
        dirty
    }
}

fn atomic_write(path: &Path, contents: &[u8]) -> Result<()> {
    use std::io::Write;
    let parent = path.parent().context("file has no parent")?;
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    std::fs::create_dir_all(parent)?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    temporary.write_all(contents)?;
    temporary.as_file().sync_all()?;
    temporary.persist(path).map_err(|error| error.error)?;
    #[cfg(unix)]
    std::fs::File::open(parent)?.sync_all()?;
    Ok(())
}

pub fn default_layout_path() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("ACEDIA_UI_LAYOUT").filter(|path| !path.is_empty()) {
        return Some(path.into());
    }
    let path = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))?;
    Some(path.join("acedia").join("ui_layout.json"))
}

pub fn default_data_dir() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("ACEDIA_HOME").filter(|path| !path.is_empty()) {
        return Some(path.into());
    }
    let base = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/share"))
        })?;
    Some(base.join("acedia"))
}

/// hides the credentials of a proxy url before it reaches a panel.
pub fn mask_proxy_url(url: &str) -> String {
    match (url.find("://"), url.rfind('@')) {
        (Some(scheme), Some(user)) if user > scheme => {
            format!("{}://****{}", &url[..scheme], &url[user..])
        }
        _ => url.to_owned(),
    }
}

/// opens the live application. no provider is contacted and no profile is
/// seeded: a missing provider leaves the engine idle until the operator adds one.
pub fn live_state(data_dir: &Path) -> (AppState, Option<AppRuntime>) {
    match AppRuntime::open(data_dir) {
        Ok(runtime) => {
            let project = runtime.workspace.read().clone();
            let posture = project.target_gate_posture();
            let mut state = AppState::basic(project);
            state.refresh_models(&runtime);
            state.noise = runtime.noise();
            state.posture = Ok(posture);
            let (address, socks) = runtime.local_listeners();
            state.capture_enabled = address.is_some();
            state.capture_proxy = address;
            state.socks5_proxy = socks;
            state.execution = runtime.execution_choice();
            let stored = runtime.nuclei_config();
            state.nuclei_configured = stored.is_some();
            state.nuclei_stored = stored;
            (state, Some(runtime))
        }
        Err(error) => {
            eprintln!("acedia: runtime is unavailable: {error}");
            (AppState::named_scene("empty"), None)
        }
    }
}

fn trace_step(stage: &str) {
    if std::env::var_os("ACEDIA_TRACE_UI").is_some_and(|value| value == "1") {
        eprintln!("ui: {stage}");
    }
}

fn init_desktop() -> DesktopShell {
    trace_step("init start");
    let shell = PENDING_LAUNCH
        .lock()
        .take()
        .map(DesktopShell::from_launch)
        .unwrap_or_else(|| DesktopShell::headless(AppState::named_scene("dark")));
    trace_step("init done");
    shell
}

fn render_shell(shell: &DesktopShell, _cx: &mut Cx<DesktopShell>) -> El {
    trace_step("view start");
    let result = view_for_state::<DesktopShell>(&shell.ui);
    trace_step("view done");
    result
}

fn poll_shell(shell: &mut DesktopShell, _now: f64, tx: &mut Tx) -> bool {
    static FIRST_POLL: std::sync::Once = std::sync::Once::new();
    FIRST_POLL.call_once(|| trace_step("poll start"));
    if shell.ui.quit_requested {
        let _ = shell.flush_layout();
        tx.close_window();
        return false;
    }
    let changed = shell.poll_step();
    static FIRST_STEP: std::sync::Once = std::sync::Once::new();
    FIRST_STEP.call_once(|| trace_step("state step done"));
    tx.wake_after(Duration::from_millis(100));
    changed
}

fn on_key_shell(shell: &mut DesktopShell, event: &KeyEvent, _tx: &mut Tx) -> bool {
    shell.ui.handle_key_event(event)
}

pub fn build_app(
    launch_state: AppState,
    layout_path: Option<PathBuf>,
    runtime: Option<AppRuntime>,
    // Kept for existing embedders. Only the runtime can choose an export root.
    _data_dir: PathBuf,
) -> App<DesktopShell> {
    *PENDING_LAUNCH.lock() = Some(PendingLaunch {
        state: launch_state,
        layout_path,
        runtime,
        suspended: false,
    });
    let spec = AppSpec {
        min_size: Some((MIN_W, MIN_H)),
        poll: Some(poll_shell),
        on_key: Some(on_key_shell),
        scenes: &[
            ("dark", |shell: &mut DesktopShell| {
                shell.ui = AppState::named_scene("dark")
            }),
            ("light", |shell: &mut DesktopShell| {
                shell.ui = AppState::named_scene("light")
            }),
            ("empty", |shell: &mut DesktopShell| {
                shell.ui = AppState::named_scene("empty")
            }),
            ("findings", |shell: &mut DesktopShell| {
                shell.ui = AppState::named_scene("findings")
            }),
            ("reports", |shell: &mut DesktopShell| {
                shell.ui = AppState::named_scene("reports")
            }),
            ("models", |shell: &mut DesktopShell| {
                shell.ui = AppState::named_scene("models")
            }),
            ("profile", |shell: &mut DesktopShell| {
                shell.ui = AppState::named_scene("profile")
            }),
            ("assets", |shell: &mut DesktopShell| {
                shell.ui = AppState::named_scene("assets")
            }),
            ("approvals", |shell: &mut DesktopShell| {
                shell.ui = AppState::named_scene("approvals")
            }),
            ("logs", |shell: &mut DesktopShell| {
                shell.ui = AppState::named_scene("logs")
            }),
            ("minimized", |shell: &mut DesktopShell| {
                shell.ui = AppState::named_scene("minimized")
            }),
            ("taskform", |shell: &mut DesktopShell| {
                shell.ui = AppState::named_scene("taskform")
            }),
            ("intentform", |shell: &mut DesktopShell| {
                shell.ui = AppState::named_scene("intentform")
            }),
        ],
        ..AppSpec::new(
            "acedia",
            (VIEWPORT_W, VIEWPORT_H),
            init_desktop,
            render_shell,
        )
    };
    trace_step("app spec built");
    App::new(spec).titlebar(Titlebar::new(TOP_BAR_H).controls(false))
}

pub fn run_desktop() {
    let snapshot = std::env::args().any(|argument| {
        matches!(
            argument.as_str(),
            "--snap" | "--frames" | "--tree" | "--motion"
        )
    });
    if snapshot {
        trace_step("snapshot run start");
        build_app(
            AppState::named_scene("dark"),
            None,
            None,
            PathBuf::from("results"),
        )
        .run();
        trace_step("snapshot run complete");
        return;
    }
    let data_dir = default_data_dir().unwrap_or_else(|| PathBuf::from(".acedia"));
    let (state, runtime) = live_state(&data_dir);
    build_app(state, default_layout_path(), runtime, data_dir).run();
}
