#![forbid(unsafe_code)]

use acedia_core::ScopeRule;
use acedia_core::store::{ActivityPage, PageDirection};
use acedia_core::{
    Approval, ApprovalDecision, ApprovalReview, DraftTarget, FindingTarget, TaskReview, TaskTarget,
    Workspace,
};
use acedia_runtime::TaskControl;
use rune::{Key, KeyEvent, TextEdit};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PanelKind {
    Tasks,
    Exploration,
    Chat,
    Findings,
    Traffic,
    Coverage,
    Agents,
    Tools,
    Models,
    Assets,
    Workspace,
    Integrations,
    Approvals,
    Browser,
    Reports,
    Settings,
    Logs,
    Activity,
}

impl PanelKind {
    pub const ALL: [Self; 18] = [
        Self::Tasks,
        Self::Exploration,
        Self::Chat,
        Self::Findings,
        Self::Traffic,
        Self::Coverage,
        Self::Agents,
        Self::Tools,
        Self::Models,
        Self::Assets,
        Self::Workspace,
        Self::Integrations,
        Self::Approvals,
        Self::Browser,
        Self::Reports,
        Self::Settings,
        Self::Logs,
        Self::Activity,
    ];

    pub fn title(self) -> &'static str {
        match self {
            Self::Tasks => "tasks",
            Self::Exploration => "exploration",
            Self::Chat => "chat",
            Self::Findings => "findings",
            Self::Traffic => "traffic",
            Self::Coverage => "coverage",
            Self::Agents => "agents",
            Self::Tools => "tools",
            Self::Models => "models",
            Self::Assets => "assets",
            Self::Workspace => "workspace",
            Self::Integrations => "integrations",
            Self::Approvals => "approvals",
            Self::Browser => "browser",
            Self::Reports => "reports",
            Self::Settings => "settings",
            Self::Logs => "logs",
            Self::Activity => "activity",
        }
    }

    pub fn key_id(self) -> &'static str {
        match self {
            Self::Tasks => "panel-tasks",
            Self::Exploration => "panel-exploration",
            Self::Chat => "panel-chat",
            Self::Findings => "panel-findings",
            Self::Traffic => "panel-traffic",
            Self::Coverage => "panel-coverage",
            Self::Agents => "panel-agents",
            Self::Tools => "panel-tools",
            Self::Models => "panel-models",
            Self::Assets => "panel-assets",
            Self::Workspace => "panel-workspace",
            Self::Integrations => "panel-integrations",
            Self::Approvals => "panel-approvals",
            Self::Browser => "panel-browser",
            Self::Reports => "panel-reports",
            Self::Settings => "panel-settings",
            Self::Logs => "panel-logs",
            Self::Activity => "panel-activity",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct FloatingPanel {
    pub kind: PanelKind,
    pub workspace: usize,
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
    pub minimized: bool,
    pub z_order: u64,
    pub drag_origin: Option<(f32, f32)>,
    pub resize_origin: Option<(f32, f32)>,
    pub restore_rect: Option<(f32, f32, f32, f32)>,
}

impl FloatingPanel {
    fn new(kind: PanelKind, workspace: usize, rect: (f32, f32, f32, f32), z_order: u64) -> Self {
        Self {
            kind,
            workspace,
            x: rect.0,
            y: rect.1,
            w: rect.2,
            h: rect.3,
            minimized: false,
            z_order,
            drag_origin: None,
            resize_origin: None,
            restore_rect: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SavedPanel {
    pub kind: PanelKind,
    pub workspace: usize,
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
    pub minimized: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct UiLayout {
    pub version: u32,
    pub dark: bool,
    #[serde(default = "locked_by_default")]
    pub panels_locked: bool,
    pub workspace_count: usize,
    pub active_workspace: usize,
    pub panels: Vec<SavedPanel>,
}

fn locked_by_default() -> bool {
    true
}

impl Default for UiLayout {
    fn default() -> Self {
        Self {
            version: 2,
            dark: true,
            panels_locked: true,
            workspace_count: 6,
            active_workspace: 0,
            panels: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ModelView {
    pub id: String,
    pub provider: String,
    pub model: String,
    pub health: String,
    /// milliseconds left in the cooling-off window of the profile's breaker.
    pub cooldown_ms: i64,
    pub priority: i32,
    pub context_window: Option<u64>,
    pub max_output_tokens: Option<u32>,
    pub reasoning_effort: Option<acedia_llm::ReasoningEffort>,
    /// how many calls to this profile were measured, and the mean size of
    /// one call in bytes.
    pub context_calls: u64,
    pub context_bytes: u64,
    /// the share of the prompt a provider read from its cache, in percent.
    pub cache_read_percent: u64,
    pub calls: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct TrafficView {
    pub target: acedia_core::TaskTarget,
    pub rows: Option<Vec<acedia_net::traffic::ExchangeSummary>>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ApprovalView {
    pub review: ApprovalReview,
    pub subject: &'static str,
    /// the request is a command, so a rule can be derived from it.
    pub command: bool,
    pub text: Option<String>,
    pub decision: ApprovalDecision,
    /// the risk line and its reasons, computed again when the request is read.
    pub risk: String,
    pub risk_reasons: Vec<String>,
    pub decided_by: &'static str,
    pub applied: bool,
    pub read_only: bool,
}

impl ApprovalView {
    /// the requests of the workspace for review. a command is held in full
    /// only while its own task is selected: the text of another task's
    /// command never enters the desktop state.
    pub(crate) fn list(project: &Workspace, selected: Option<Uuid>) -> Vec<Self> {
        let holds = project.waiting_questions();
        let mut requests: Vec<_> = project.approvals.values().collect();
        requests.sort_by_key(|a| std::cmp::Reverse((a.decided_at.unwrap_or(a.created_at), a.id)));
        requests
            .into_iter()
            .map(|a| {
                // scored again from what the request holds, not from the
                // number stored with it.
                let report = a.risk_report();
                Self {
                    review: a.review(),
                    subject: a.review_subject(),
                    command: a.subject == "bash",
                    read_only: !a.can_review(&holds),
                    text: if !a.can_review(&holds)
                        || (a.subject == "bash" && Some(a.task_id) != selected)
                    {
                        None
                    } else {
                        a.review_text().map(str::to_owned)
                    },
                    decision: a.decision,
                    risk: report.line(),
                    risk_reasons: report.reasons,
                    decided_by: a.review_actor(),
                    applied: a.scope_applied_at.is_some(),
                }
            })
            .collect()
    }
}

/// transient, task-tagged summary data only. never part of a saved layout.
#[derive(Clone, Debug)]
pub enum ReceiptView {
    Page(ActivityPage, PageDirection),
    Unavailable(Uuid),
}

impl ReceiptView {
    pub fn task(&self) -> Uuid {
        match self {
            Self::Page(page, _) => page.task_id,
            Self::Unavailable(id) => *id,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum UiOp {
    LoadActivity {
        task: Uuid,
        direction: PageDirection,
    },
    Save,
    SelectionChanged,
    NewTask(DraftTarget),
    QueueIntent(TaskTarget),
    Control {
        review: TaskReview,
        action: TaskControl,
    },
    RefreshApprovals,
    Decide {
        review: ApprovalReview,
        allow: bool,
    },
    /// releases an operator question with an explicit answer text.
    AnswerQuestion {
        review: ApprovalReview,
        answer: String,
    },
    /// stores an allow rule derived from the reviewed command and allows it.
    AlwaysAllow(ApprovalReview),
    /// closes the breaker of one profile at once.
    RecoverProfile(String),
    /// names the profile that judges a command no rule decides, or removes
    /// it.
    SetJudge(Option<String>),
    /// re-sends a recorded exchange of the selected task as it was recorded.
    ReplayTraffic(Uuid),
    RefreshTraffic(TaskTarget),
    CheckModels,
    SaveProfile,
    AddGoal {
        review: TaskReview,
        text: String,
    },
    IntentControl {
        review: TaskReview,
        intent: uuid::Uuid,
        action: IntentControl,
    },
    Chat {
        target: TaskTarget,
        text: String,
    },
    RemoveProfile(String),
    BindModels {
        review: TaskReview,
        profile_ids: Vec<String>,
        rotate: bool,
    },
    CreateTask(TaskRequest),
    QueueDirectedIntent {
        target: TaskTarget,
        summary: String,
        target_hint: Option<String>,
        body: String,
    },
    AddScopeRule {
        review: TaskReview,
        decision: acedia_core::ScopeDecision,
        pattern: String,
    },
    RemoveScopeRule {
        review: TaskReview,
        rule: ScopeRule,
    },
    /// switches the turbo mode of a task on or off.
    SetTurbo {
        review: TaskReview,
        turbo: bool,
    },
    /// sets how fast requests to one host are sent.
    SetNoise(acedia_net::NoiseProfile),
    /// turns the target gate of a task on or off.
    SetTargetGate {
        review: TaskReview,
        gate: bool,
    },
    SetBudget {
        review: TaskReview,
        max_tokens: u64,
        max_turns: u64,
    },
    SetExecution(acedia_runtime::ExecutionChoice),
    SaveNuclei(Option<acedia_runtime::NucleiConfig>),
    DetectNuclei,
    Engine(bool),
    SwitchCapture(bool),
    ExportReport(TaskTarget),
    ExportFinding(FindingTarget),
    ResetLayout,
}

/// what an operator does to one open direction of a task.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntentControl {
    Pause,
    Resume,
    Cancel,
}

/// a task the operator described in the desktop form.
#[derive(Clone, Debug, PartialEq)]
pub struct TaskRequest {
    pub title: String,
    pub company: String,
    pub allow: Vec<String>,
    pub authorized: bool,
    pub objective: Option<String>,
    /// a token budget the operator chose. the default is used when `None`.
    pub budget_tokens: Option<u64>,
}

/// an intent form bound to the task it was opened for.
#[derive(Clone, Default, Debug)]
pub(crate) struct IntentForm {
    pub form: crate::forms::Form,
    pub target: Option<TaskTarget>,
}

impl IntentForm {
    pub fn close(&mut self) {
        self.form.close();
        self.target = None;
    }
}

/// a scope form bound to the task review it was opened for.
#[derive(Clone, Debug)]
pub(crate) struct ScopeForm {
    pub form: crate::forms::Form,
    pub review: Option<TaskReview>,
    pub decision: acedia_core::ScopeDecision,
}

impl Default for ScopeForm {
    fn default() -> Self {
        Self {
            form: Default::default(),
            review: None,
            decision: acedia_core::ScopeDecision::Allow,
        }
    }
}

/// a goal form bound to the task review it was opened for.
#[derive(Clone, Default, Debug)]
pub(crate) struct GoalForm {
    pub form: crate::forms::Form,
    pub review: Option<TaskReview>,
}

impl GoalForm {
    pub fn close(&mut self) {
        *self = Self::default();
    }
}

/// a budget form bound to the task review it was opened for.
#[derive(Clone, Default, Debug)]
pub(crate) struct BudgetForm {
    pub form: crate::forms::Form,
    pub review: Option<TaskReview>,
}

impl BudgetForm {
    pub fn close(&mut self) {
        *self = Self::default();
    }
}

impl ScopeForm {
    pub fn close(&mut self) {
        self.form.close();
        self.review = None;
    }
}

#[derive(Clone, Copy, Debug)]
struct FindingView {
    target: Option<FindingTarget>,
    node: Uuid,
    freshness: &'static str,
}

fn report_label(finding: &acedia_core::Finding) -> &'static str {
    if finding.report.is_empty() {
        "not written"
    } else if finding.report_stale() {
        "stale"
    } else {
        "current"
    }
}

#[derive(Clone, Debug)]
pub struct AppState {
    pub dark: bool,
    pub panels_locked: bool,
    pub workspaces: Vec<usize>,
    pub active_workspace: usize,
    pub panels: Vec<FloatingPanel>,
    pub focused_panel: PanelKind,
    pub next_z: u64,
    pub viewport_w: f32,
    pub viewport_h: f32,
    pub project: Workspace,
    pub selected_task: Option<Uuid>,
    pub workspace_error: Option<String>,
    /// how the unfinished tasks stand in regard to the target gate. the
    /// count is read from the stored tasks. when they cannot be read, the
    /// reason is kept and no count is shown.
    pub posture: Result<acedia_core::TargetGatePosture, String>,
    /// how fast requests to one host are sent, as the runtime holds it.
    pub noise: acedia_net::NoiseProfile,
    pub task_error: Option<String>,
    /// why the last action on a direction was refused, shown where it was
    /// clicked.
    pub direction_notice: Option<String>,
    /// why the last message was not sent or not answered.
    pub chat_error: Option<String>,
    pub(crate) chat_form: crate::forms::Form,
    pub report_notice: Option<String>,
    finding_views: std::collections::BTreeMap<Uuid, FindingView>,
    pub receipts: Option<ReceiptView>,
    pub log_errors_only: bool,
    pub selected_node: Option<Uuid>,
    pub models: Vec<ModelView>,
    /// the saved profiles of this session. a key is stored as the name of
    /// an environment variable or vault entry, never as a key.
    pub(crate) saved_profiles: Vec<acedia_llm::Profile>,
    pub(crate) profile_form: crate::models::ProfileForm,
    pub(crate) task_form: crate::forms::Form,
    pub task_authorized: bool,
    pub(crate) intent_form: IntentForm,
    pub(crate) scope_form: ScopeForm,
    pub(crate) budget_form: BudgetForm,
    pub(crate) goal_form: GoalForm,
    /// removing a deny rule can widen a task, so it waits for a second click.
    pub scope_confirm: Option<ScopeRule>,
    /// turning the target gate off can widen a task, so it waits for a
    /// second click.
    pub gate_confirm: bool,
    /// naming a judge lets commands run without an operator, so it waits
    /// for a second click.
    pub judge_confirm: Option<String>,
    /// the profile named as the judge, as the runtime holds it.
    pub judge: Option<String>,
    /// turning turbo mode on lets a task act without an operator, so it
    /// waits for a second click.
    pub turbo_confirm: bool,

    pub(crate) nuclei_form: crate::forms::Form,
    /// the session switch of the background engine. it is never saved: a
    /// reopened desktop makes no model request until the operator runs it.
    pub engine_on: bool,
    pub engine_note: Option<String>,
    pub execution: acedia_runtime::ExecutionChoice,
    pub nuclei_configured: bool,
    pub(crate) nuclei_stored: Option<acedia_runtime::NucleiConfig>,
    pub(crate) fixture_task: Option<Uuid>,
    pub(crate) traffic: Option<TrafficView>,
    pub approval_views: Vec<ApprovalView>,
    pub approval_history: bool,
    /// whether the approvals panel shows the recent decisions on tool calls
    /// instead of the requests.
    pub approval_decisions: bool,
    /// the newest decisions on tool calls, as the runtime keeps them.
    pub decisions: Vec<acedia_core::guard::AuditEntry>,
    /// how many results of commands were refused by the target, failed or
    /// went well.
    pub attributions: std::collections::BTreeMap<&'static str, u64>,
    pub approval_error: Option<String>,
    /// transient answer text typed for pending operator questions, keyed by approval id.
    pub(crate) question_answers: std::collections::BTreeMap<Uuid, TextEdit>,
    pub selected_traffic: Option<Uuid>,
    /// the outcome of the last replay, shown in the traffic panel.
    pub traffic_notice: Option<String>,
    /// the search expression of the assets panel.
    pub asset_query: TextEdit,
    pub capture_enabled: bool,
    /// the loopback listener of the recording proxy, when it is running.
    pub capture_proxy: Option<std::net::SocketAddr>,
    /// the socks5 listener, when it is running.
    pub socks5_proxy: Option<std::net::SocketAddr>,
    /// the selected task's proxy url with its token masked.
    pub proxy_hint: Option<String>,
    pub scopesentry_configured: bool,
    pub ghidra_configured: bool,
    pub pending_ops: Vec<UiOp>,
    pub layout_reset_requested: bool,
    pub quit_requested: bool,
}

impl Default for AppState {
    fn default() -> Self {
        Self::named_scene("dark")
    }
}

impl AppState {
    pub fn select_task(&mut self, next: Option<Uuid>) {
        if self.selected_task == next {
            return;
        }
        self.selected_task = next;
        self.selected_node = None;
        self.receipts = None;
        self.approval_views = ApprovalView::list(&self.project, next);
        self.approval_error.clone_from(&self.workspace_error);
        self.task_error = None;
        self.direction_notice = None;
        self.chat_error = None;
        self.chat_form.close();
        self.report_notice = None;
        self.proxy_hint = None;
        self.traffic = None;
        self.selected_traffic = None;
        self.traffic_notice = None;
        // the search belongs to the company of the task it was written for.
        self.asset_query.text.clear();
        // the intent and scope forms belong to the task they were opened for.
        self.intent_form.close();
        self.scope_form.close();
        self.budget_form.close();
        self.goal_form.close();
        self.scope_confirm = None;
        self.gate_confirm = false;
        self.turbo_confirm = false;
        self.question_answers.clear();
        // Even switching back before the next poll must not revive a click.
        for op in &mut self.pending_ops {
            if matches!(
                op,
                UiOp::Control { .. }
                    | UiOp::NewTask(_)
                    | UiOp::QueueIntent(_)
                    | UiOp::QueueDirectedIntent { .. }
                    | UiOp::AddScopeRule { .. }
                    | UiOp::BindModels { .. }
                    | UiOp::AddGoal { .. }
                    | UiOp::IntentControl { .. }
                    | UiOp::Chat { .. }
                    | UiOp::RemoveScopeRule { .. }
                    | UiOp::SetTargetGate { .. }
                    | UiOp::SetTurbo { .. }
                    | UiOp::SetBudget { .. }
                    | UiOp::ExportReport(_)
                    | UiOp::ExportFinding(_)
                    | UiOp::Decide { .. }
                    | UiOp::AnswerQuestion { .. }
                    | UiOp::AlwaysAllow(_)
            ) {
                *op = UiOp::SelectionChanged;
            }
        }
    }

    pub fn default_panels() -> Vec<FloatingPanel> {
        vec![
            FloatingPanel::new(PanelKind::Tasks, 0, (16.0, 56.0, 272.0, 688.0), 1),
            FloatingPanel::new(PanelKind::Exploration, 0, (304.0, 56.0, 656.0, 688.0), 2),
            FloatingPanel::new(PanelKind::Chat, 0, (976.0, 56.0, 288.0, 688.0), 3),
            FloatingPanel::new(PanelKind::Findings, 1, (16.0, 56.0, 456.0, 688.0), 4),
            FloatingPanel::new(PanelKind::Traffic, 1, (488.0, 56.0, 776.0, 412.0), 5),
            FloatingPanel::new(PanelKind::Coverage, 1, (488.0, 484.0, 776.0, 260.0), 6),
            FloatingPanel::new(PanelKind::Agents, 2, (16.0, 56.0, 368.0, 688.0), 7),
            FloatingPanel::new(PanelKind::Tools, 2, (400.0, 56.0, 432.0, 688.0), 8),
            FloatingPanel::new(PanelKind::Models, 2, (848.0, 56.0, 416.0, 688.0), 9),
            FloatingPanel::new(PanelKind::Assets, 3, (16.0, 56.0, 480.0, 688.0), 10),
            FloatingPanel::new(PanelKind::Workspace, 3, (512.0, 56.0, 360.0, 332.0), 11),
            FloatingPanel::new(PanelKind::Integrations, 3, (512.0, 404.0, 752.0, 340.0), 12),
            FloatingPanel::new(PanelKind::Approvals, 4, (16.0, 56.0, 616.0, 688.0), 13),
            FloatingPanel::new(PanelKind::Browser, 4, (648.0, 56.0, 616.0, 332.0), 14),
            FloatingPanel::new(PanelKind::Reports, 4, (648.0, 404.0, 616.0, 340.0), 15),
            FloatingPanel::new(PanelKind::Settings, 5, (16.0, 56.0, 404.0, 688.0), 16),
            FloatingPanel::new(PanelKind::Logs, 5, (436.0, 56.0, 828.0, 332.0), 17),
            FloatingPanel::new(PanelKind::Activity, 5, (436.0, 404.0, 828.0, 340.0), 18),
        ]
    }

    // The desktop keeps freshness and an opaque review token, not a second
    // copy of the report or its evidence claims. The runtime alone exports.
    fn project_findings(project: &mut Workspace) -> std::collections::BTreeMap<Uuid, FindingView> {
        let views = project
            .findings
            .iter()
            .map(|(&id, row)| {
                (
                    id,
                    FindingView {
                        target: project.finding_target(row.task_id, id),
                        node: row.node_id,
                        freshness: report_label(row),
                    },
                )
            })
            .collect();
        for row in project.findings.values_mut() {
            row.report = String::new();
            row.report_quotes = None;
            row.quotes = Vec::new();
        }
        views
    }

    pub(crate) fn replace_project(&mut self, mut project: Workspace) {
        self.finding_views = Self::project_findings(&mut project);
        self.project = project;
    }

    pub(crate) fn report_label(&self, row: &acedia_core::Finding) -> &'static str {
        self.finding_views
            .get(&row.id)
            .filter(|view| view.node == row.node_id)
            .map_or_else(|| report_label(row), |view| view.freshness)
    }

    pub(crate) fn finding_target(&self, id: Uuid) -> Option<FindingTarget> {
        let task = self.selected_task?;
        let row = self.project.standalone_finding(task, id)?;
        let view = self.finding_views.get(&id)?;
        let target = view.target?;
        (self.workspace_error.is_none() && view.node == row.node_id && target.task.id == task)
            .then_some(target)
    }

    pub fn basic(mut project: Workspace) -> Self {
        let selected_task = project.tasks.keys().next().copied();
        let finding_views = Self::project_findings(&mut project);
        let panels = Self::default_panels();
        let next_z = panels.iter().map(|p| p.z_order).max().unwrap_or(0) + 1;
        let approval_views = ApprovalView::list(&project, selected_task);
        let mut state = Self {
            dark: true,
            panels_locked: true,
            workspaces: vec![1, 2, 3, 4, 5, 6],
            active_workspace: 0,
            panels,
            focused_panel: PanelKind::Exploration,
            next_z,
            viewport_w: 1280.0,
            viewport_h: 760.0,
            project,
            selected_task,
            workspace_error: None,
            posture: Ok(acedia_core::TargetGatePosture::default()),
            noise: acedia_net::NoiseProfile::Off,
            task_error: None,
            direction_notice: None,
            chat_error: None,
            chat_form: Default::default(),
            report_notice: None,
            finding_views,
            receipts: None,
            log_errors_only: false,
            selected_node: None,
            models: Vec::new(),
            saved_profiles: Vec::new(),
            profile_form: Default::default(),
            task_form: Default::default(),
            task_authorized: false,
            intent_form: Default::default(),
            scope_form: Default::default(),
            budget_form: Default::default(),
            goal_form: Default::default(),
            scope_confirm: None,
            gate_confirm: false,
            judge_confirm: None,
            judge: None,
            turbo_confirm: false,
            nuclei_form: Default::default(),
            engine_on: false,
            engine_note: None,
            execution: acedia_runtime::ExecutionChoice::Disabled,
            nuclei_configured: false,
            nuclei_stored: None,
            fixture_task: None,
            traffic: None,
            approval_views,
            approval_history: false,
            approval_decisions: false,
            decisions: Vec::new(),
            attributions: std::collections::BTreeMap::new(),
            approval_error: None,
            question_answers: std::collections::BTreeMap::new(),
            selected_traffic: None,
            traffic_notice: None,
            asset_query: TextEdit::default(),
            capture_enabled: false,
            capture_proxy: None,
            socks5_proxy: None,
            proxy_hint: None,
            scopesentry_configured: false,
            ghidra_configured: false,
            pending_ops: Vec::new(),
            layout_reset_requested: false,
            quit_requested: false,
        };
        crate::layout::reflow(&mut state);
        state
    }

    pub fn demo() -> Self {
        let mut state = Self::basic(Workspace::demo());
        state.models = vec![
            ModelView {
                id: "lore".into(),
                provider: "openai compatible".into(),
                model: "deepseek-v4.1-flash-1017".into(),
                health: "fixture".into(),
                cooldown_ms: 0,
                priority: 5,
                context_window: Some(128_000),
                max_output_tokens: Some(16_384),
                reasoning_effort: Some(acedia_llm::ReasoningEffort::High),
                context_calls: 2,
                context_bytes: 9_100,
                cache_read_percent: 40,
                calls: 3,
                input_tokens: 2814,
                output_tokens: 412,
            },
            ModelView {
                id: "local".into(),
                provider: "ollama".into(),
                model: "local model".into(),
                health: "fixture".into(),
                cooldown_ms: 0,
                priority: 0,
                context_window: None,
                max_output_tokens: None,
                reasoning_effort: None,
                context_calls: 0,
                context_bytes: 0,
                cache_read_percent: 0,
                calls: 0,
                input_tokens: 0,
                output_tokens: 0,
            },
        ];
        state.fixture_task = state.selected_task;
        let task = state.selected_task.expect("demo task");
        state.traffic = Some(TrafficView {
            target: state.project.task_target(task).expect("demo company"),
            rows: Some(vec![acedia_net::traffic::ExchangeSummary {
                id: Uuid::from_u128(0x24f7722a << 96),
                method: "get",
                status: Some(200),
                duration_ms: 12,
                response_bytes: 87,
                response_complete: true,
            }]),
        });
        state
    }

    fn demo_reports(state: &mut Self) {
        let task = state.fixture_task.expect("demo task");
        let mut ws = state.project.clone();
        for (index, label, version) in [(1, "fixture review", 0), (2, "fixture handoff", 1)] {
            let id = Uuid::from_u128(index << 96);
            let evidence = Uuid::from_u128(index << 64);
            let finding = acedia_core::Finding {
                id,
                task_id: task,
                node_id: Uuid::from_u128(index),
                title: label.into(),
                class: "stored example".into(),
                severity: acedia_core::Severity::Info,
                confidence: 0.0,
                poe: 0,
                status: acedia_core::FindingStatus::Draft,
                verification_status: acedia_core::VerificationStatus::NotAssessed,
                verification_note: String::new(),
                evidence_ids: vec![evidence],
                quotes: vec![],
                asset_ids: vec![],
                original_evidence_preserved: false,
                evidence_version: 1,
                traffic: vec![acedia_core::TrafficBinding {
                    exchange_id: Uuid::from_u128(0x24f7722a << 96),
                    evidence_id: Some(evidence),
                    role: acedia_core::TrafficRole::Supporting,
                    note: String::new(),
                    bound_by: "fixture".into(),
                    at: 0,
                }],
                report: "fixture text, not for display".into(),
                report_evidence_version: version,
                report_quotes: Some(vec![]),
            };
            ws.findings.insert(id, finding);
        }
        state.replace_project(ws);
        state.switch_workspace(1);
    }

    fn demo_approvals(state: &mut Self) {
        let task = state.selected_task.expect("demo task");
        let mut scope =
            Approval::pending(task, "task scope", "fixture.localhost: fixture request", 35);
        scope.id = Uuid::from_u128(0x20db48dc << 96);
        scope.created_at = 2;
        scope.company_id = Some(state.project.tasks[&task].company_id);
        scope.target = Some("fixture.localhost".into());
        let intent = state
            .project
            .insert_node(acedia_core::ExplorationNode::new(
                task,
                acedia_core::NodeKind::Intent,
                "review fixture",
                "wait for an answer",
            ))
            .expect("fixture intent");
        let pending = state
            .project
            .ask_operator(intent, "use the stored fixture for this review?");
        let mut question = state
            .project
            .approvals
            .remove(&pending)
            .expect("fixture question");
        question.id = Uuid::from_u128(0x91a734b2 << 96);
        question.created_at = 1;
        state.project.approvals.insert(scope.id, scope);
        state.project.approvals.insert(question.id, question);
        state.approval_views = ApprovalView::list(&state.project, state.selected_task);
    }

    pub fn named_scene(name: &str) -> Self {
        let mut state = match name {
            "empty" => Self::basic(Workspace::default()),
            _ => Self::demo(),
        };
        match name {
            "light" => state.dark = false,
            "findings" => state.switch_workspace(1),
            "reports" => Self::demo_reports(&mut state),
            "models" => state.switch_workspace(2),
            "profile" => {
                state.switch_workspace(2);
                state.profile_form.start();
            }
            "assets" => state.switch_workspace(3),
            "approvals" => {
                Self::demo_approvals(&mut state);
                state.switch_workspace(4);
            }
            "logs" => {
                state.switch_workspace(5);
                let task_id = state.selected_task.expect("demo task");
                let entries = ["list_goals", "record_fact", "list_worker_traces"]
                    .into_iter()
                    .enumerate()
                    .map(|(i, tool)| acedia_core::store::ActivitySummary {
                        cursor: i as u64 + 1,
                        id: Uuid::from_u128(i as u128 + 1),
                        intent_id: None,
                        worker: "fixture".into(),
                        sequence: i as u64 + 1,
                        tool: tool.into(),
                        success: true,
                        created_at: 0,
                    })
                    .collect();
                state.receipts = Some(ReceiptView::Page(
                    ActivityPage {
                        task_id,
                        entries,
                        has_more: false,
                        pending: 0,
                        quarantined: 0,
                        held: false,
                    },
                    PageDirection::Latest,
                ));
            }
            "minimized" => state.toggle_minimize(PanelKind::Chat),
            "taskform" => {
                state.open_task_form();
                state.task_form.fields[0].text = "review the loopback service".into();
                state.task_form.fields[1].text = "local laboratory".into();
                state.task_form.fields[2].text = "127.0.0.1\n*.example.test".into();
                state.task_form.fields[3].text = "prove what the service exposes".into();
                state.task_authorized = true;
            }
            "intentform" => {
                let target = state
                    .selected_task
                    .and_then(|task| state.project.task_target(task))
                    .expect("demo task target");
                state.open_intent_form(target);
                state.intent_form.form.fields[0].text = "probe the login form".into();
                state.intent_form.form.fields[1].text = "http://127.0.0.1/login".into();
                state.intent_form.form.fields[2].text =
                    "request the login form and record the status line".into();
            }
            _ => {}
        }
        state
    }

    pub fn panel(&self, kind: PanelKind) -> &FloatingPanel {
        self.panels
            .iter()
            .find(|panel| panel.kind == kind)
            .expect("every panel exists")
    }

    pub fn panel_mut(&mut self, kind: PanelKind) -> &mut FloatingPanel {
        self.panels
            .iter_mut()
            .find(|panel| panel.kind == kind)
            .expect("every panel exists")
    }

    pub fn focus_panel(&mut self, kind: PanelKind) {
        self.focused_panel = kind;
        let z = self.next_z;
        self.next_z = self.next_z.saturating_add(1);
        self.panel_mut(kind).z_order = z;
    }

    pub fn clamp_panel_position(&self, panel: &FloatingPanel, x: f32, y: f32) -> (f32, f32) {
        let max_x = (self.viewport_w - panel.w - 8.0).max(8.0);
        let max_y = (self.viewport_h - panel.h - 8.0).max(52.0);
        (x.clamp(8.0, max_x), y.clamp(52.0, max_y))
    }

    pub fn clamp_panel_size(&self, kind: PanelKind, width: f32, height: f32) -> (f32, f32) {
        let panel = self.panel(kind);
        let width = width.clamp(240.0, (self.viewport_w - panel.x - 8.0).max(240.0));
        let height = height.clamp(160.0, (self.viewport_h - panel.y - 8.0).max(160.0));
        (width, height)
    }

    pub fn toggle_minimize(&mut self, kind: PanelKind) {
        let minimized = self.panel(kind).minimized;
        self.panel_mut(kind).minimized = !minimized;
        if self.panels_locked {
            crate::layout::reflow(self);
        }
    }

    pub fn toggle_maximize(&mut self, kind: PanelKind) {
        if self.panels_locked {
            return;
        }
        let previous = self.panel(kind).restore_rect;
        if let Some(rect) = previous {
            let panel = self.panel_mut(kind);
            panel.x = rect.0;
            panel.y = rect.1;
            panel.w = rect.2;
            panel.h = rect.3;
            panel.restore_rect = None;
        } else {
            let rect = {
                let panel = self.panel(kind);
                (panel.x, panel.y, panel.w, panel.h)
            };
            let viewport_w = self.viewport_w;
            let viewport_h = self.viewport_h;
            let panel = self.panel_mut(kind);
            panel.restore_rect = Some(rect);
            panel.x = 8.0;
            panel.y = 52.0;
            panel.w = viewport_w - 16.0;
            panel.h = viewport_h - 60.0;
        }
        self.focus_panel(kind);
    }

    pub fn cancel_active_drag(&mut self) -> bool {
        let mut cancelled = false;
        for panel in &mut self.panels {
            if let Some((x, y)) = panel.drag_origin.take() {
                panel.x = x;
                panel.y = y;
                cancelled = true;
            }
            if let Some((w, h)) = panel.resize_origin.take() {
                panel.w = w;
                panel.h = h;
                cancelled = true;
            }
        }
        cancelled
    }

    pub fn toggle_panels_locked(&mut self) {
        self.panels_locked = !self.panels_locked;
        if self.panels_locked {
            let _ = self.cancel_active_drag();
            crate::layout::reflow(self);
        }
    }

    pub(crate) fn show_panel(&mut self, kind: PanelKind) {
        let destination = self.panel(kind).workspace;
        if self.panel(kind).minimized {
            self.toggle_minimize(kind);
        }
        self.switch_workspace(destination);
        self.focus_panel(kind);
    }

    pub fn switch_workspace(&mut self, index: usize) {
        if index >= self.workspaces.len() {
            return;
        }
        self.active_workspace = index;
        if let Some(panel) = self
            .panels
            .iter()
            .filter(|p| p.workspace == index && !p.minimized)
            .min_by_key(|p| p.z_order)
        {
            self.focused_panel = panel.kind;
        }
        if self.panels_locked {
            crate::layout::reflow(self);
        }
    }

    pub fn move_focused_to_workspace_delta(&mut self, delta: i32) {
        let target = if delta >= 0 {
            let next = self.active_workspace + 1;
            if next == self.workspaces.len() {
                self.workspaces.push(self.workspaces.len() + 1);
            }
            next
        } else if self.active_workspace == 0 {
            let number = self.workspaces.len() + 1;
            self.workspaces.insert(0, number);
            for panel in &mut self.panels {
                panel.workspace += 1;
            }
            self.active_workspace = 1;
            0
        } else {
            self.active_workspace - 1
        };
        let carried = self.focused_panel;
        self.panel_mut(carried).workspace = target;
        self.switch_workspace(target);
        self.focus_panel(carried);
        if self.panels_locked {
            crate::layout::reflow(self);
        }
    }

    pub fn focus_next_panel(&mut self) {
        let mut candidates: Vec<_> = self
            .panels
            .iter()
            .filter(|panel| panel.workspace == self.active_workspace && !panel.minimized)
            .map(|panel| panel.kind)
            .collect();
        let Some(current) = candidates
            .iter()
            .position(|kind| *kind == self.focused_panel)
        else {
            return;
        };
        if candidates.is_empty() {
            return;
        }
        let next = candidates.remove((current + 1) % candidates.len());
        self.focus_panel(next);
    }

    pub fn toggle_hide_workspace_panels(&mut self) {
        let any_open = self
            .panels
            .iter()
            .any(|p| p.workspace == self.active_workspace && !p.minimized);
        for panel in self
            .panels
            .iter_mut()
            .filter(|p| p.workspace == self.active_workspace)
        {
            panel.minimized = any_open;
        }
        if self.panels_locked {
            crate::layout::reflow(self);
        }
    }

    pub fn handle_viewport_resize(&mut self, width: f32, height: f32) {
        self.viewport_w = width;
        self.viewport_h = height;
        if self.panels_locked {
            crate::layout::reflow(self);
            return;
        }
        for panel in &mut self.panels {
            panel.w = panel.w.min((width - 16.0).max(240.0));
            panel.h = panel.h.min((height - 60.0).max(160.0));
        }
    }

    pub fn handle_key_event(&mut self, event: &KeyEvent) -> bool {
        if event.key == Key::Escape && self.cancel_active_drag() {
            return true;
        }
        if event.key == Key::Escape && self.cancel_forms() {
            return true;
        }
        if event.key == Key::Escape && self.asset_query.focused {
            self.asset_query.focused = false;
            return true;
        }
        if event.key == Key::Escape && self.question_answers.values().any(|edit| edit.focused) {
            for edit in self.question_answers.values_mut() {
                edit.focused = false;
            }
            return true;
        }
        if self.profile_form.open
            && self.panel(PanelKind::Models).workspace == self.active_workspace
            && !self.panel(PanelKind::Models).minimized
            && event.key == Key::Escape
        {
            self.cancel_profile();
            return true;
        }
        // a focused text field owns typing, tab and enter. the single-key
        // workspace shortcuts wait until no field is being edited.
        if self.form_editing()
            && matches!(
                event.key,
                Key::Text(_) | Key::Tab | Key::Enter | Key::Backspace
            )
        {
            return false;
        }
        if (event.mods.logo && event.mods.alt)
            || (event.mods.ctrl && event.mods.alt && event.mods.shift)
        {
            match event.key {
                Key::Right | Key::Down => self.move_focused_to_workspace_delta(1),
                Key::Left | Key::Up => self.move_focused_to_workspace_delta(-1),
                _ => return false,
            }
            return true;
        }
        if let Key::Command(c) = event.key
            && !event.mods.alt
            && let Some(digit) = c.to_digit(10)
            && digit > 0
            && (digit as usize) <= self.workspaces.len()
        {
            self.switch_workspace(digit as usize - 1);
            return true;
        }
        if event.key == Key::Tab && !event.mods.cmd && !event.mods.alt {
            self.focus_next_panel();
            return true;
        }
        if event.mods.cmd && matches!(event.key, Key::Text(ref key) if key == "s") {
            self.pending_ops.push(UiOp::Save);
            return true;
        }
        if event.mods.cmd || event.mods.alt || event.mods.logo {
            return false;
        }
        let Key::Text(ref key) = event.key else {
            return false;
        };
        match key.as_str() {
            "t" => self.dark = !self.dark,
            "h" => self.toggle_hide_workspace_panels(),
            "l" => self.toggle_panels_locked(),
            _ => return false,
        }
        true
    }

    pub fn layout(&self) -> UiLayout {
        UiLayout {
            version: 2,
            dark: self.dark,
            panels_locked: self.panels_locked,
            workspace_count: self.workspaces.len(),
            active_workspace: self.active_workspace,
            panels: self
                .panels
                .iter()
                .map(|panel| SavedPanel {
                    kind: panel.kind,
                    workspace: panel.workspace,
                    x: panel.x,
                    y: panel.y,
                    w: panel.w,
                    h: panel.h,
                    minimized: panel.minimized,
                })
                .collect(),
        }
    }

    pub fn apply_layout(&mut self, layout: &UiLayout) {
        self.dark = layout.dark;
        self.panels_locked = layout.panels_locked;
        let highest_membership = layout
            .panels
            .iter()
            .map(|panel| panel.workspace)
            .max()
            .unwrap_or(0);
        let count = layout
            .workspace_count
            .max(highest_membership + 1)
            .clamp(1, 64);
        self.workspaces = (1..=count).collect();
        for saved in &layout.panels {
            if let Some(panel) = self
                .panels
                .iter_mut()
                .find(|panel| panel.kind == saved.kind)
            {
                panel.workspace = saved.workspace.min(count - 1);
                panel.x = saved.x;
                panel.y = saved.y;
                panel.w = saved.w.max(240.0);
                panel.h = saved.h.max(160.0);
                panel.minimized = saved.minimized;
            }
        }
        self.handle_viewport_resize(self.viewport_w, self.viewport_h);
        self.switch_workspace(layout.active_workspace.min(count - 1));
    }

    pub fn reset_layout(&mut self) {
        self.panels_locked = true;
        self.panels = Self::default_panels();
        self.workspaces = vec![1, 2, 3, 4, 5, 6];
        self.switch_workspace(0);
        self.layout_reset_requested = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rune::Mods;

    #[test]
    fn all_panels_are_reachable_across_workspaces() {
        let state = AppState::demo();
        assert_eq!(state.panels.len(), PanelKind::ALL.len());
        for kind in PanelKind::ALL {
            assert!(state.panels.iter().any(|panel| panel.kind == kind));
        }
    }

    #[test]
    fn carry_right_creates_a_workspace_and_preserves_panel() {
        let mut state = AppState::demo();
        state.focus_panel(PanelKind::Chat);
        state.move_focused_to_workspace_delta(1);
        assert_eq!(state.active_workspace, 1);
        assert_eq!(state.panel(PanelKind::Chat).workspace, 1);
        for _ in 0..5 {
            state.move_focused_to_workspace_delta(1);
        }
        assert_eq!(state.workspaces.len(), 7);
        assert_eq!(state.active_workspace, 6);
        assert_eq!(state.panel(PanelKind::Chat).workspace, 6);
    }

    #[test]
    fn carry_left_from_first_wraps_to_a_new_leading_workspace() {
        let mut state = AppState::demo();
        state.focus_panel(PanelKind::Tasks);
        state.move_focused_to_workspace_delta(-1);
        assert_eq!(state.active_workspace, 0);
        assert_eq!(state.panel(PanelKind::Tasks).workspace, 0);
        assert_eq!(state.panel(PanelKind::Exploration).workspace, 1);
    }

    #[test]
    fn super_alt_arrows_and_escape_use_the_real_key_fields() {
        let mut state = AppState::demo();
        let event = |key| KeyEvent {
            key,
            mods: Mods {
                logo: true,
                alt: true,
                ..Default::default()
            },
        };
        assert!(state.handle_key_event(&event(Key::Right)));
        assert_eq!(state.active_workspace, 1);
        state.panel_mut(PanelKind::Tasks).drag_origin = Some((16.0, 56.0));
        state.panel_mut(PanelKind::Tasks).x = 300.0;
        assert!(state.handle_key_event(&event(Key::Escape)));
        assert_eq!(state.panel(PanelKind::Tasks).x, 16.0);
    }

    #[test]
    fn layout_round_trip_keeps_new_panels_reachable() {
        let mut original = AppState::demo();
        original.move_focused_to_workspace_delta(-1);
        original.panel_mut(PanelKind::Traffic).minimized = true;
        let layout = original.layout();
        let mut restored = AppState::demo();
        restored.apply_layout(&layout);
        assert!(restored.panel(PanelKind::Traffic).minimized);
        assert_eq!(restored.workspaces.len(), 7);
        for kind in PanelKind::ALL {
            assert!(restored.panel(kind).workspace < restored.workspaces.len());
        }
    }
}
