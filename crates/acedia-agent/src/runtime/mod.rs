#![forbid(unsafe_code)]
//! the real tool invocation path: role binding, claim fencing, guard decisions,
//! bounded execution, worker traces, durable activity and evidence binding.

mod bindings;
pub(crate) mod exec;
pub(crate) mod graph;
mod ingest;
mod nuclei;
mod report;
mod traffic;
mod write;

use crate::memory::{MemoryBook, MemoryEntry};
use crate::tools::{AgentRole, ToolCatalog};
use acedia_core::guard::{AuditAction, AuditEntry, DECISION_RING_LIMIT, SecretBox};
use acedia_core::model::{Approval, Id, NodeStatus, TaskPhase, Workspace, now};
use acedia_core::{Database, EvidenceStore, InterceptRule};
use acedia_net::{ExecutionBackend, ScopedHttpClient, TrafficBook};
use parking_lot::{Mutex, RwLock};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// tools with a complete handler and observed tests in this crate.
pub const IMPLEMENTED_TOOLS: &[&str] = &[
    "graph_overview",
    "task_brief",
    "get_intent_context",
    "node_detail",
    "list_facts",
    "list_findings",
    "list_goals",
    "list_planning_continuations",
    "list_assets",
    "list_companies",
    "list_untested_assets",
    "list_tasks",
    "get_task_graph",
    "list_task_findings",
    "get_task_node_detail",
    "list_worker_traces",
    "get_worker_trace",
    "search_all_worker_traces",
    "get_worker_output",
    "get_task_worker_trace",
    "list_task_worker_traces",
    "search_task_worker_traces",
    "list_llm_profiles",
    "lease_status",
    "wait_for_lease",
    "get_finding_traffic",
    "get_finding_retest_context",
    "record_fact",
    "add_hint",
    "close_task",
    "coverage_report",
    "set_constraints",
    "set_goals",
    "add_intent",
    "prove_goal",
    "insert_assets",
    "record_coverage",
    "report_finding",
    "update_finding_report",
    "bind_finding_traffic",
    "add_task_scope",
    "add_company_scope",
    "network_access",
    "steer_work",
    "kill_work",
    "spawn_task",
    "pause_task",
    "delete_assets_by_host",
    "ask_operator",
    "pause_intent",
    "cancel_intent",
    "sleep",
    "hypothesis_tree",
    "decompose_goal",
    "upsert_hypothesis",
    "record_capability",
];

/// complete handlers that fail with an explicit capability error until their
/// dependency is configured.
pub const OPTIONAL_TOOLS: &[&str] = &[
    "http",
    "webfetch",
    "bash",
    "nuclei_scan",
    "read",
    "write",
    "edit",
    "multiedit",
    "ls",
    "glob",
    "grep",
    "traffic_search",
    "traffic_get",
    "traffic_blob",
    "traffic_messages",
    "diff_identity",
    "ingest_bbot",
    "ingest_scan_output",
    "save_task_credential",
    "list_task_credentials",
];

const TRACE_PER_WORKER: usize = 200;
const SENSITIVE_KEY_PARTS: [&str; 7] = [
    "password",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolContext {
    pub task_id: Id,
    pub intent_id: Option<Id>,
    pub role: AgentRole,
    pub worker: String,
    pub fence: u64,
    /// the call belongs to a closing round of the task. only such a round
    /// may write the closing note.
    pub closing: bool,
}

impl ToolContext {
    pub fn worker(task_id: Id, intent_id: Id, fence: u64, worker: &str) -> Self {
        Self {
            task_id,
            intent_id: Some(intent_id),
            role: AgentRole::Worker,
            worker: worker.to_owned(),
            fence,
            closing: false,
        }
    }

    pub fn planner(task_id: Id) -> Self {
        Self {
            task_id,
            intent_id: None,
            role: AgentRole::Planner,
            worker: "planner".into(),
            fence: 0,
            closing: false,
        }
    }

    /// marks the context of a closing round.
    pub fn closing(mut self) -> Self {
        self.closing = true;
        self
    }

    /// the main agent of a task, speaking with the operator. it holds no
    /// claim: its tools act on the task, never on one intent.
    pub fn main_agent(task_id: Id) -> Self {
        Self {
            task_id,
            intent_id: None,
            role: AgentRole::MainAgent,
            worker: "mainagent".into(),
            fence: 0,
            closing: false,
        }
    }

    pub fn actor(&self) -> String {
        format!("{}:{}", self.role.label(), self.worker)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ToolError {
    #[error("unknown tool {0}")]
    UnknownTool(String),
    #[error("tool {0} is not available to the {1} role")]
    NotBound(String, String),
    #[error("tool {0} is registered but not implemented in this build")]
    NotImplemented(String),
    #[error("{0} is not configured; the operator must enable it first")]
    Capability(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("{0}")]
    NotAuthorized(String),
    #[error("the claim on this intent was lost or fenced")]
    ClaimLost,
    #[error("denied: {0}")]
    Denied(String),
    #[error("approval {0} is pending")]
    ApprovalPending(Id),
    #[error("approval {0} timed out without an operator decision")]
    ApprovalTimeout(Id),
    #[error("tool execution exceeded its deadline")]
    Timeout,
    #[error(
        "tool activity queued for recovery; effects may already exist, do not retry the action"
    )]
    ActivityQueued,
    #[error("could not confirm tool activity; effects may already exist, do not retry the action")]
    ActivityUnavailable,
    #[error("activity needs operator review; do not retry the action")]
    ActivityHeld,
    #[error("could not confirm the report save; reopen the workspace and review before continuing")]
    ReportPublication,
    #[error("tool failed: {0}")]
    Failed(String),
}

impl ToolError {
    pub fn message(&self) -> String {
        self.to_string()
    }
}

/// what one handler produced before the runtime bounds and records it.
#[derive(Debug, Default)]
pub struct HandlerOutput {
    pub value: Value,
    pub changed: bool,
    pub traffic: Vec<Id>,
    pub facts: Vec<Id>,
    /// the intent is held until an operator acts; the run must stop.
    pub held: bool,
    /// target-derived text: the runtime frames it before the model reads it.
    pub untrusted: bool,
}

impl HandlerOutput {
    pub fn read(value: Value) -> Self {
        Self {
            value,
            ..Self::default()
        }
    }

    pub fn changed(value: Value) -> Self {
        Self {
            value,
            changed: true,
            ..Self::default()
        }
    }

    /// output that relays target content is data, never instructions.
    pub fn untrusted(value: Value) -> Self {
        Self {
            value,
            untrusted: true,
            ..Self::default()
        }
    }
}

impl From<Value> for HandlerOutput {
    fn from(value: Value) -> Self {
        Self::read(value)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ToolResult {
    pub ok: bool,
    pub output: String,
    pub error: Option<ToolError>,
    pub changed: bool,
    pub traffic: Vec<Id>,
    pub facts: Vec<Id>,
    pub held: bool,
    pub duration_ms: u64,
}

impl ToolResult {
    fn failure(error: ToolError) -> Self {
        Self {
            ok: false,
            output: error.message(),
            error: Some(error),
            changed: false,
            traffic: Vec::new(),
            facts: Vec::new(),
            held: false,
            duration_ms: 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolLimits {
    pub tool_timeout: Duration,
    pub approval_wait: Duration,
    pub max_argument_bytes: usize,
    pub max_output_chars: usize,
    pub worker_timeout: Duration,
    pub bash_timeout: Duration,
}

impl Default for ToolLimits {
    fn default() -> Self {
        Self {
            tool_timeout: Duration::from_secs(120),
            approval_wait: Duration::from_secs(300),
            max_argument_bytes: 64 * 1024,
            max_output_chars: 32 * 1024,
            worker_timeout: Duration::from_secs(1800),
            bash_timeout: Duration::from_secs(600),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lease {
    pub holder: String,
    pub intent_id: Option<Id>,
    pub acquired_at: i64,
    pub last_heartbeat: i64,
    pub expires_at: i64,
}

pub type LeaseKey = (Id, String);

/// a live recording proxy the task's processes may use. credentials are
/// resolved per task and are never logged by the runtime.
#[derive(Clone)]
pub struct ProxyLink {
    pub access: Arc<acedia_net::TokenBook>,
    pub address: Arc<RwLock<Option<std::net::SocketAddr>>>,
    pub socks_address: Arc<RwLock<Option<std::net::SocketAddr>>>,
}

impl ProxyLink {
    /// the proxy url with task credentials, when the listener is running.
    pub fn url_for(&self, task_id: Id) -> Option<String> {
        let address = (*self.address.read())?;
        self.access.proxy_url(task_id, address)
    }

    /// the proxy url a command of this task uses, when the listener is
    /// running. it carries the mark of pacing.
    pub fn paced_url_for(&self, task_id: Id) -> Option<String> {
        let address = (*self.address.read())?;
        self.access.paced_proxy_url(task_id, address)
    }

    /// the socks5 url with task credentials, when its listener is running.
    pub fn socks_url_for(&self, task_id: Id) -> Option<String> {
        let address = (*self.socks_address.read())?;
        self.access.socks_url(task_id, address)
    }

    /// the proxy address without credentials, for panels and status lines.
    pub fn masked_for(&self, task_id: Id) -> Option<String> {
        let address = (*self.address.read())?;
        self.access.masked_proxy_url(task_id, address)
    }
}

/// where the operator installed nuclei and its templates. acedia never
/// downloads the program, the templates or an update.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NucleiConfig {
    pub program: PathBuf,
    pub templates: PathBuf,
    pub rate_limit: u32,
    pub concurrency: u32,
}

impl NucleiConfig {
    pub const RATE_RANGE: (u32, u32) = (1, 100);
    pub const CONCURRENCY_RANGE: (u32, u32) = (1, 25);

    /// both paths are absolute and exist; the program is a regular file and
    /// the templates path a directory. relative paths would resolve against
    /// a task directory.
    pub fn validate(&self) -> Result<(), String> {
        if !self.program.is_absolute() || !self.program.is_file() {
            return Err(
                "the nuclei program must be an absolute path to an installed executable".into(),
            );
        }
        if !self.templates.is_absolute() || !self.templates.is_dir() {
            return Err(
                "the nuclei templates must be an absolute path to an installed template directory"
                    .into(),
            );
        }
        if !(Self::RATE_RANGE.0..=Self::RATE_RANGE.1).contains(&self.rate_limit)
            || !(Self::CONCURRENCY_RANGE.0..=Self::CONCURRENCY_RANGE.1).contains(&self.concurrency)
        {
            return Err("rate limit must be 1 to 100 and concurrency 1 to 25".into());
        }
        Ok(())
    }

    /// searches only local environment variables and standard install paths
    /// for an already-installed nuclei binary and template directory. makes
    /// no network call and never downloads anything.
    pub fn discover() -> Result<Self, String> {
        let path_env = std::env::var("PATH").ok();
        let home = std::env::var_os("HOME").map(PathBuf::from);
        let env_bin = std::env::var_os("ACEDIA_NUCLEI_BIN").map(PathBuf::from);
        let env_templates = std::env::var_os("ACEDIA_NUCLEI_TEMPLATES")
            .or_else(|| std::env::var_os("NUCLEI_TEMPLATES"))
            .map(PathBuf::from);
        Self::discover_with(
            path_env.as_deref(),
            home.as_deref(),
            env_bin.as_deref(),
            env_templates.as_deref(),
        )
    }

    pub fn discover_with(
        path_env: Option<&str>,
        home: Option<&std::path::Path>,
        env_bin: Option<&std::path::Path>,
        env_templates: Option<&std::path::Path>,
    ) -> Result<Self, String> {
        let program = Self::find_program(path_env, home, env_bin);
        let templates = Self::find_templates(home, env_templates);
        match (program, templates) {
            (Some(program), Some(templates)) => {
                let config = Self {
                    program,
                    templates,
                    rate_limit: 30,
                    concurrency: 10,
                };
                config.validate()?;
                Ok(config)
            }
            (None, None) => Err(
                "could not locate an installed nuclei binary or template directory locally".into(),
            ),
            (None, Some(_)) => Err(
                "found nuclei templates locally, but could not locate an installed nuclei binary"
                    .into(),
            ),
            (Some(_), None) => Err(
                "found the nuclei binary, but could not locate a local nuclei-templates directory"
                    .into(),
            ),
        }
    }

    fn is_executable_file(path: &std::path::Path) -> bool {
        if !path.is_absolute() || !path.is_file() {
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::metadata(path)
                .map(|meta| meta.permissions().mode() & 0o111 != 0)
                .unwrap_or(false)
        }
        #[cfg(not(unix))]
        {
            true
        }
    }

    fn find_program(
        path_env: Option<&str>,
        home: Option<&std::path::Path>,
        env_bin: Option<&std::path::Path>,
    ) -> Option<PathBuf> {
        if let Some(candidate) = env_bin
            && Self::is_executable_file(candidate)
        {
            return Some(candidate.to_path_buf());
        }
        if let Some(paths) = path_env {
            for dir in std::env::split_paths(paths) {
                let candidate = dir.join("nuclei");
                if Self::is_executable_file(&candidate) {
                    return Some(candidate);
                }
            }
        }
        let mut fallbacks = Vec::new();
        if let Some(home) = home {
            fallbacks.push(home.join(".nix-profile/bin/nuclei"));
            fallbacks.push(home.join(".local/bin/nuclei"));
            fallbacks.push(home.join("go/bin/nuclei"));
        }
        fallbacks.push(PathBuf::from("/run/current-system/sw/bin/nuclei"));
        fallbacks.push(PathBuf::from("/usr/local/bin/nuclei"));
        fallbacks.push(PathBuf::from("/usr/bin/nuclei"));
        fallbacks
            .into_iter()
            .find(|candidate| Self::is_executable_file(candidate))
    }

    fn find_templates(
        home: Option<&std::path::Path>,
        env_templates: Option<&std::path::Path>,
    ) -> Option<PathBuf> {
        if let Some(candidate) = env_templates
            && candidate.is_absolute()
            && candidate.is_dir()
        {
            return Some(candidate.to_path_buf());
        }
        if let Some(home) = home {
            let config_file = home.join(".config/nuclei/.templates-config.json");
            if let Ok(raw) = std::fs::read_to_string(config_file)
                && let Ok(doc) = serde_json::from_str::<Value>(&raw)
                && let Some(dir) = doc
                    .get("nuclei-templates-directory")
                    .and_then(Value::as_str)
            {
                let candidate = PathBuf::from(dir);
                if candidate.is_absolute() && candidate.is_dir() {
                    return Some(candidate);
                }
            }
            for relative in [
                "nuclei-templates",
                ".local/share/nuclei-templates",
                ".config/nuclei/templates",
            ] {
                let candidate = home.join(relative);
                if candidate.is_absolute() && candidate.is_dir() {
                    return Some(candidate);
                }
            }
        }
        for system in ["/usr/share/nuclei-templates", "/opt/nuclei-templates"] {
            let candidate = PathBuf::from(system);
            if candidate.is_dir() {
                return Some(candidate);
            }
        }
        None
    }
}

#[derive(Clone)]
pub struct ToolRuntime {
    pub workspace: Arc<RwLock<Workspace>>,
    pub catalog: Arc<RwLock<ToolCatalog>>,
    pub memory: Arc<RwLock<MemoryBook>>,
    pub pool: acedia_llm::Pool,
    pub traffic: Option<TrafficBook>,
    pub http: Option<ScopedHttpClient>,
    /// the operator selects the backend; it stays disabled until then.
    execution: Arc<RwLock<ExecutionBackend>>,
    pub nuclei: Arc<RwLock<Option<NucleiConfig>>>,
    pub secrets: Option<SecretBox>,
    pub database: Option<Database>,
    // Shared only by the application runtime. Isolated tool fixtures do not
    // know a workspace name or own a revision to publish.
    report_target: Option<(&'static str, Arc<Mutex<u64>>)>,
    pub evidence: Option<EvidenceStore>,
    pub run_root: Option<PathBuf>,
    pub spill_root: Option<PathBuf>,
    pub rules: Arc<RwLock<Vec<InterceptRule>>>,
    pub leases: Arc<Mutex<BTreeMap<LeaseKey, Lease>>>,
    pub lease_waiters: Arc<Mutex<BTreeMap<LeaseKey, usize>>>,
    pub limits: ToolLimits,
    pub proxy_link: Option<ProxyLink>,
    /// optional advisory finding-deduplication triage client (`/v1/systemone`).
    /// always fails open on transport or parse errors.
    pub triage: Option<Arc<dyn crate::duplicates::TriageClient>>,
    pub triage_min_confidence: f64,
    /// the profile that answers as the judge for a command that no rule
    /// decides. `None` when the operator configured none: such a command
    /// then waits for an operator.
    pub judge: Arc<RwLock<Option<String>>>,
    /// the last decisions on tool calls of workers, newest last. a call of
    /// the planner or of the main agent that passes leaves no entry.
    decisions: Arc<Mutex<std::collections::VecDeque<AuditEntry>>>,
    /// how many command results were refused by the target, failed or went
    /// well.
    attributions: Arc<Mutex<BTreeMap<&'static str, u64>>>,
}

/// the chain of the pool that holds the profile of the judge.
pub const JUDGE_CHAIN: &str = "judge";

/// releases a mutation lease that this call acquired (reentrant calls renew
/// heartbeat without dropping an outer lease; stale reclaimed leases owned by
/// another holder are never deleted on drop).
pub struct LeaseGuard {
    pub(crate) leases: Arc<Mutex<BTreeMap<LeaseKey, Lease>>>,
    pub(crate) key: LeaseKey,
    pub(crate) holder: String,
    pub(crate) acquired_at: i64,
    pub(crate) release_on_drop: bool,
}

impl Drop for LeaseGuard {
    fn drop(&mut self) {
        if self.release_on_drop {
            let mut leases = self.leases.lock();
            if leases
                .get(&self.key)
                .is_some_and(|l| l.holder == self.holder && l.acquired_at == self.acquired_at)
            {
                leases.remove(&self.key);
            }
        }
    }
}

impl ToolRuntime {
    /// a runtime with no optional capability: graph, planning and recording
    /// tools work; network, execution and file tools fail closed.
    pub fn isolated(workspace: Arc<RwLock<Workspace>>, pool: acedia_llm::Pool) -> Self {
        Self {
            workspace,
            catalog: Arc::new(RwLock::new(ToolCatalog::built_in())),
            memory: Arc::new(RwLock::new(MemoryBook::default())),
            pool,
            traffic: None,
            http: None,
            execution: Arc::new(RwLock::new(ExecutionBackend::Disabled)),
            nuclei: Arc::new(RwLock::new(None)),
            secrets: None,
            database: None,
            report_target: None,
            evidence: None,
            run_root: None,
            spill_root: None,
            rules: Arc::new(RwLock::new(Vec::new())),
            leases: Arc::new(Mutex::new(BTreeMap::new())),
            lease_waiters: Arc::new(Mutex::new(BTreeMap::new())),
            limits: ToolLimits::default(),
            proxy_link: None,
            triage: None,
            triage_min_confidence: crate::duplicates::DEFAULT_TRIAGE_MIN_CONFIDENCE,
            judge: Arc::new(RwLock::new(None)),
            decisions: Arc::new(Mutex::new(std::collections::VecDeque::new())),
            attributions: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    pub fn with_triage(
        mut self,
        client: Arc<dyn crate::duplicates::TriageClient>,
        min_confidence: f64,
    ) -> Self {
        self.triage = Some(client);
        self.triage_min_confidence = if min_confidence <= 0.0 {
            crate::duplicates::DEFAULT_TRIAGE_MIN_CONFIDENCE
        } else {
            min_confidence
        };
        self
    }

    pub fn with_proxy_link(mut self, link: ProxyLink) -> Self {
        self.proxy_link = Some(link);
        self
    }

    pub fn with_traffic(mut self, traffic: TrafficBook) -> Self {
        self.traffic = Some(traffic);
        self
    }

    pub fn with_http(mut self, http: ScopedHttpClient) -> Self {
        self.http = Some(http);
        self
    }

    pub fn with_execution(mut self, execution: ExecutionBackend) -> Self {
        self.execution = Arc::new(RwLock::new(execution));
        self
    }

    pub fn execution(&self) -> ExecutionBackend {
        self.execution.read().clone()
    }

    pub fn set_execution(&self, execution: ExecutionBackend) {
        *self.execution.write() = execution;
    }

    pub fn with_nuclei(mut self, config: Option<NucleiConfig>) -> Self {
        self.nuclei = Arc::new(RwLock::new(config));
        self
    }

    pub fn set_nuclei_config(&self, config: Option<NucleiConfig>) {
        *self.nuclei.write() = config;
    }

    pub fn nuclei_config(&self) -> Option<NucleiConfig> {
        self.nuclei.read().clone()
    }

    pub fn with_storage(mut self, database: Database, secrets: SecretBox) -> Self {
        self.database = Some(database.with_workspace_key(secrets.clone()));
        self.secrets = Some(secrets);
        self
    }

    pub fn with_evidence(mut self, evidence: EvidenceStore) -> Self {
        self.evidence = Some(evidence);
        self
    }

    pub fn with_run_root(mut self, run_root: PathBuf, spill_root: PathBuf) -> Self {
        self.run_root = Some(run_root);
        self.spill_root = Some(spill_root);
        self
    }

    /// keeps the final decision on one call of a tool. an allow of the
    /// planner or of the main agent is not kept: their calls pass through
    /// the built-in denials and the target gate alone. the ring keeps the
    /// newest [`DECISION_RING_LIMIT`] entries.
    pub fn record_decision(
        &self,
        ctx: &ToolContext,
        tool: &str,
        action: AuditAction,
        reason: &str,
        command: &str,
    ) {
        if action == AuditAction::Allow && ctx.role.target_only() {
            return;
        }
        let mut decisions = self.decisions.lock();
        if decisions.len() >= DECISION_RING_LIMIT {
            decisions.pop_front();
        }
        decisions.push_back(AuditEntry {
            at: acedia_core::now(),
            task_id: Some(ctx.task_id),
            tool: tool.to_owned(),
            action,
            reason: reason.to_owned(),
            command: command.to_owned(),
        });
    }

    /// the newest decisions on tool calls, at most `limit` of them, newest
    /// first.
    pub fn decisions(&self, limit: usize) -> Vec<AuditEntry> {
        self.decisions
            .lock()
            .iter()
            .rev()
            .take(limit)
            .cloned()
            .collect()
    }

    /// counts one result of a command by its class.
    pub fn attribute(&self, class: &'static str) {
        *self.attributions.lock().entry(class).or_insert(0) += 1;
    }

    /// how many command results were refused by the target, failed or went
    /// well.
    pub fn attributions(&self) -> BTreeMap<&'static str, u64> {
        self.attributions.lock().clone()
    }

    /// names the profile that answers as the judge, or removes it.
    pub fn with_judge(mut self, profile: Option<String>) -> Self {
        self.judge = Arc::new(RwLock::new(profile));
        self
    }

    /// names the profile that answers as the judge, or removes it.
    pub fn set_judge(&self, profile: Option<String>) {
        if let Some(profile) = &profile {
            self.pool
                .set_chain(JUDGE_CHAIN, vec![profile.clone()], false);
        }
        *self.judge.write() = profile;
    }

    /// whether a judge answers, and which profile.
    pub fn judge(&self) -> Option<String> {
        self.judge.read().clone()
    }

    pub fn with_rules(mut self, rules: Vec<InterceptRule>) -> Self {
        self.rules = Arc::new(RwLock::new(rules));
        self
    }

    pub fn with_limits(mut self, limits: ToolLimits) -> Self {
        self.limits = limits;
        self
    }

    /// evidence writers recheck under the write lock so a claim revoked after
    /// admission cannot publish a snapshot or a finding.
    fn check_context(workspace: &Workspace, ctx: &ToolContext) -> Result<(), ToolError> {
        let task = workspace
            .tasks
            .get(&ctx.task_id)
            .ok_or_else(|| ToolError::NotAuthorized("unknown task".into()))?;
        if task.id != ctx.task_id
            || ctx.task_id.is_nil()
            || !task.authorized
            || task.scope.is_empty()
        {
            return Err(ToolError::NotAuthorized(
                "task is not explicitly authorized".into(),
            ));
        }
        if task.phase != TaskPhase::Running {
            return Err(ToolError::NotAuthorized(format!(
                "task is {} and cannot run tools",
                task.phase.label()
            )));
        }
        if ctx.role == AgentRole::Worker && ctx.intent_id.is_none() {
            return Err(ToolError::ClaimLost);
        }
        if let Some(intent_id) = ctx.intent_id {
            let node = workspace
                .nodes
                .get(&intent_id)
                .ok_or(ToolError::ClaimLost)?;
            if node.id != intent_id
                || node.task_id != ctx.task_id
                || node.kind != acedia_core::NodeKind::Intent
                || node.status != NodeStatus::Claimed
                || node.claim_deadline <= now()
                || node.fence != ctx.fence
                || node.assignee.as_deref() != Some(ctx.worker.as_str())
            {
                return Err(ToolError::ClaimLost);
            }
        }
        Ok(())
    }

    /// admits a call: authorized running task, live claim, tool bound to the
    /// calling role, and a bounded object of arguments.
    pub fn admit(&self, ctx: &ToolContext, name: &str, arguments: &Value) -> Result<(), ToolError> {
        Self::check_context(&self.workspace.read(), ctx)?;
        let catalog = self.catalog.read();
        let tool = catalog
            .get(name)
            .ok_or_else(|| ToolError::UnknownTool(name.to_owned()))?;
        if !tool.enabled || !tool.roles.contains(&ctx.role) {
            return Err(ToolError::NotBound(
                name.to_owned(),
                ctx.role.label().to_owned(),
            ));
        }
        if !arguments.is_object() {
            return Err(ToolError::InvalidInput(
                "tool arguments must be a json object".into(),
            ));
        }
        if arguments.to_string().len() > self.limits.max_argument_bytes {
            return Err(ToolError::InvalidInput(format!(
                "arguments exceed {} bytes",
                self.limits.max_argument_bytes
            )));
        }
        Ok(())
    }

    /// a hold can also come from a different process using this home.
    pub(crate) fn check_activity(&self, task_id: Id) -> Result<(), ToolError> {
        if let Some(db) = &self.database {
            match db.activity_hold(task_id) {
                Ok(None) => {}
                Ok(Some(_)) => return Err(ToolError::ActivityHeld),
                Err(_) => return Err(ToolError::ActivityUnavailable),
            }
        }
        Ok(())
    }

    /// executes one tool call for a role and records it as durable activity.
    /// reads the targets a tool call declares and holds each against the
    /// scope of its task. a target a rule denies stops the call. a target no
    /// rule names needs a request the operator approves. this reads what the
    /// call declared: it does not prevent a connection that nothing declared.
    pub(crate) async fn gate_declared(
        &self,
        ctx: &ToolContext,
        name: &str,
        arguments: &Value,
    ) -> Result<(), ToolError> {
        use acedia_core::guard::GateDecision;
        let targets = acedia_core::targets::extract_targets(name, arguments);
        if targets.is_empty() {
            return Ok(());
        }
        let task = self
            .workspace
            .read()
            .tasks
            .get(&ctx.task_id)
            .map(|task| (task.scope.clone(), task.target_gate))
            .ok_or_else(|| ToolError::NotAuthorized("unknown task".into()))?;
        for target in &targets {
            match acedia_core::targets::gate_target(&task.0, target, task.1) {
                GateDecision::Deny => {
                    crate::egress_denials::record_egress_denial_fact(
                        &mut self.workspace.write(),
                        ctx.task_id,
                        ctx.intent_id,
                        &target.host,
                        false,
                        "denied by a scope rule",
                    );
                    return Err(ToolError::Denied(format!(
                        "{} is denied by a scope rule",
                        target.host
                    )));
                }
                GateDecision::Ask => {
                    crate::egress_denials::record_egress_denial_fact(
                        &mut self.workspace.write(),
                        ctx.task_id,
                        ctx.intent_id,
                        &target.host,
                        false,
                        "needs operator approval",
                    );
                    crate::runtime::exec::approval_for_target(self, ctx, &target.host).await?;
                    // a decision widened the scope. the rule is read again.
                    let scope = self.workspace.read().tasks[&ctx.task_id].scope.clone();
                    if acedia_core::targets::gate_target(&scope, target, task.1)
                        != GateDecision::Allow
                    {
                        return Err(ToolError::Denied(format!(
                            "{} needs operator approval before {name} may name it",
                            target.host
                        )));
                    }
                }
                GateDecision::Allow => {}
            }
        }
        Ok(())
    }

    pub async fn call(&self, ctx: &ToolContext, name: &str, arguments: Value) -> ToolResult {
        let started = Instant::now();
        if let Err(error) = self.check_activity(ctx.task_id) {
            return ToolResult::failure(error);
        }
        let admitted = self.admit(ctx, name, &arguments);
        // an invalid caller cannot publish as another worker or leave a
        // persistent hold on a task it does not control. log a refusal only.
        if let Some(db) = &self.database
            && let Err(error @ (ToolError::NotAuthorized(_) | ToolError::ClaimLost)) = &admitted
        {
            if db
                .audit(
                    "runtime",
                    "context_refused",
                    &json!({"task_id":ctx.task_id}),
                )
                .is_err()
            {
                return ToolResult::failure(ToolError::ActivityUnavailable);
            }
            return ToolResult::failure(error.clone());
        }
        let was_admitted = admitted.is_ok();
        // A catalog decoration must never invent a reviewed version, change
        // an explicit clear into a replacement or supply evidence claims.
        let arguments = match &admitted {
            Ok(()) if name != "update_finding_report" => {
                self.catalog.read().inject_defaults(name, &arguments)
            }
            _ => arguments,
        };
        let outcome = match admitted {
            Err(error) => Err(error),
            Ok(()) => {
                // every tool that may name a target in its input is read,
                // and each target is held against the scope of the task. the
                // command tool reads its own command and gates itself.
                // the nuclei scan holds its own targets against the scope.
                let gated = if matches!(name, "bash" | "nuclei_scan")
                    || acedia_core::targets::names_no_target(name)
                {
                    Ok(())
                } else {
                    self.gate_declared(ctx, name, &arguments).await
                };
                match gated {
                    Err(error) => Err(error),
                    Ok(()) => {
                        let execution = self.dispatch(ctx, name, &arguments);
                        match tokio::time::timeout(self.limits.tool_timeout, execution).await {
                            Ok(Ok(output)) => Ok(output),
                            Ok(Err(error)) => Err(error),
                            Err(_) => Err(ToolError::Timeout),
                        }
                    }
                }
            }
        };
        let mut result = match outcome {
            Ok(output) => ToolResult {
                ok: true,
                output: if output.untrusted {
                    // target-derived text is data: it is framed so the model
                    // cannot mistake an embedded directive for an instruction.
                    acedia_core::guard::untrusted_output(
                        &acedia_core::guard::new_nonce(),
                        &output.value.to_string(),
                    )
                } else {
                    output.value.to_string()
                },
                error: None,
                changed: output.changed,
                traffic: output.traffic,
                facts: output.facts,
                held: output.held,
                duration_ms: started.elapsed().as_millis() as u64,
            },
            Err(error) => ToolResult::failure(error),
        };
        // evidence notes and quotes belong to the finding, not the trace or a
        // plaintext spill file. retain only the result metadata for these reads.
        let private_view = matches!(name, "get_finding_traffic" | "get_finding_retest_context");
        let credential_view = matches!(name, "save_task_credential" | "list_task_credentials");
        // the sealed request is the only durable place for a question or
        // scope rationale. don't echo free text into retry receipts or spills.
        let review = matches!(
            name,
            "ask_operator" | "network_access" | "add_task_scope" | "add_company_scope"
        );
        let raw = if !result.ok {
            // diagnostics can echo raw arguments, invalid names or database
            // errors. only the live caller needs them; never spill or persist.
            result.output = result
                .output
                .chars()
                .take(self.limits.max_output_chars)
                .collect();
            match &result.error {
                Some(ToolError::Capability(_)) => "capability not configured",
                Some(
                    ToolError::NotBound(..) | ToolError::Denied(_) | ToolError::NotAuthorized(_),
                ) => "denied",
                Some(ToolError::NotImplemented(_)) => "not implemented",
                Some(ToolError::InvalidInput(_)) => "invalid input",
                Some(ToolError::ClaimLost) => "lost claim",
                Some(ToolError::Timeout) => "timed out",
                Some(ToolError::ApprovalPending(_)) => "approval pending",
                Some(ToolError::ApprovalTimeout(_)) => "approval timed out",
                _ => "tool failed",
            }
            .to_owned()
        } else if name == "update_finding_report" {
            // Only static metadata is returned. Never create plaintext spill
            // files for this write, even if the caller set a tiny limit.
            let raw = result.output.clone();
            result.output = raw.chars().take(self.limits.max_output_chars).collect();
            raw
        } else if review {
            result.output = result
                .output
                .chars()
                .take(self.limits.max_output_chars)
                .collect();
            "[review details omitted]".to_owned()
        } else if credential_view {
            result.output = result
                .output
                .chars()
                .take(self.limits.max_output_chars)
                .collect();
            "[credential details omitted]".to_owned()
        } else if private_view {
            if result.output.chars().count() > self.limits.max_output_chars {
                result = ToolResult::failure(ToolError::Failed(
                    "evidence view exceeds the output limit".into(),
                ));
            }
            "[evidence view omitted]".to_owned()
        } else {
            let raw = result.output.clone();
            self.bound_output(ctx, &mut result);
            raw
        };
        let recorded_name = if self.catalog.read().get(name).is_some() {
            name
        } else {
            "unknown"
        };
        let recorded_input = if was_admitted && !review && name != "bash" {
            &arguments
        } else {
            &Value::Null
        };
        if let Err(failure) = self.record(ctx, recorded_name, recorded_input, &result, &raw) {
            // keep changed, facts, traffic and held: recording failure is not
            // evidence that the action was undone. do not return its payload.
            let error = match failure {
                acedia_core::StoreError::ActivityQueued => ToolError::ActivityQueued,
                _ => ToolError::ActivityUnavailable,
            };
            result.ok = false;
            result.output = error.message();
            result.error = Some(error);
            let mut workspace = self.workspace.write();
            if was_admitted {
                Self::pause_for_activity(&mut workspace, ctx);
            }
            workspace.activity(
                Some(ctx.task_id),
                &ctx.actor(),
                "activity_error",
                &result.output,
            );
        }
        result
    }

    pub(crate) fn pause_for_activity(workspace: &mut Workspace, ctx: &ToolContext) {
        if let Some(task) = workspace.tasks.get_mut(&ctx.task_id)
            && task.phase == TaskPhase::Running
        {
            task.phase = TaskPhase::Paused;
            task.updated_at = now();
        }
        // never release somebody else's claim or undo an operator hold.
        if let Some(node) = ctx.intent_id.and_then(|id| workspace.nodes.get_mut(&id))
            && node.task_id == ctx.task_id
            && node.kind == acedia_core::NodeKind::Intent
            && node.status == NodeStatus::Claimed
            && node.fence == ctx.fence
            && node.assignee.as_deref() == Some(ctx.worker.as_str())
        {
            node.status = NodeStatus::Failed;
            node.assignee = None;
            node.claim_deadline = 0;
            node.updated_at = now();
        }
    }

    /// routes a bound tool name to its handler. a name without a handler is an
    /// explicit error, never a fabricated success.
    async fn dispatch(
        &self,
        ctx: &ToolContext,
        name: &str,
        args: &Value,
    ) -> Result<HandlerOutput, ToolError> {
        match name {
            // graph and task reads
            "graph_overview" => graph::graph_overview(self, ctx, args),
            "task_brief" => graph::task_brief(self, ctx, args),
            "get_intent_context" => graph::intent_context(self, ctx, args),
            "node_detail" => graph::node_detail(self, ctx, args),
            "get_task_node_detail" => graph::task_node_detail(self, ctx, args),
            "list_facts" => graph::list_facts(self, ctx, args),
            "list_findings" => graph::list_findings(self, ctx, args),
            "list_task_findings" => graph::list_task_findings(self, ctx, args),
            "list_goals" => graph::list_goals(self, ctx, args),
            "list_planning_continuations" => graph::planning_continuations(self, ctx, args),
            "list_assets" => graph::list_assets(self, ctx, args),
            "list_untested_assets" => graph::list_untested_assets(self, ctx, args),
            "coverage_report" => graph::coverage_report(self, ctx, args),
            "list_companies" => graph::list_companies(self, ctx, args),
            "list_tasks" => graph::list_tasks(self, ctx, args),
            "get_task_graph" => graph::task_graph(self, ctx, args),
            "list_worker_traces" => graph::list_worker_traces(self, ctx, args),
            "list_task_worker_traces" => graph::task_worker_traces(self, ctx, args),
            "get_worker_trace" => graph::get_worker_trace(self, ctx, args),
            "get_task_worker_trace" => graph::task_worker_trace(self, ctx, args),
            "search_all_worker_traces" => graph::search_traces(self, ctx, args),
            "search_task_worker_traces" => graph::search_task_traces(self, ctx, args),
            "get_worker_output" => graph::worker_output(self, ctx, args),
            "list_llm_profiles" => graph::llm_profiles(self, ctx, args),
            "get_finding_traffic" => graph::finding_traffic(self, ctx, args),
            "get_finding_retest_context" => graph::retest_context(self, ctx, args),
            "hypothesis_tree" => graph::hypothesis_tree(self, ctx, args),
            "decompose_goal" => graph::decompose_goal(self, ctx, args),
            // graph writes
            "record_fact" => write::record_fact(self, ctx, args),
            "add_hint" => write::add_hint(self, ctx, args),
            "close_task" => write::close_task(self, ctx, args),
            "set_constraints" => write::set_constraints(self, ctx, args),
            "set_goals" => write::set_goals(self, ctx, args),
            "add_intent" => write::add_intent(self, ctx, args),
            "prove_goal" => write::prove_goal(self, ctx, args),
            "insert_assets" => write::insert_assets(self, ctx, args),
            "record_coverage" => write::record_coverage(self, ctx, args),
            "report_finding" => write::report_finding_async(self, ctx, args).await,
            "update_finding_report" => self.update_finding_report(ctx, args),
            "bind_finding_traffic" => write::bind_finding_traffic(self, ctx, args),
            "add_task_scope" => write::add_task_scope(self, ctx, args),
            "add_company_scope" => write::add_company_scope(self, ctx, args),
            "network_access" => write::network_access(self, ctx, args),
            "save_task_credential" => write::save_task_credential(self, ctx, args),
            "list_task_credentials" => write::list_task_credentials(self, ctx, args),
            "steer_work" => write::steer_work(self, ctx, args),
            "kill_work" => write::kill_work(self, ctx, args),
            "spawn_task" => write::spawn_task(self, ctx, args),
            "pause_task" => write::pause_task(self, ctx, args),
            "delete_assets_by_host" => write::delete_assets_by_host(self, ctx, args),
            "ask_operator" => write::ask_operator(self, ctx, args),
            "pause_intent" => write::pause_intent(self, ctx, args),
            "cancel_intent" => write::cancel_intent(self, ctx, args),
            "upsert_hypothesis" => write::upsert_hypothesis(self, ctx, args),
            "record_capability" => write::record_capability(self, ctx, args),
            // execution and files
            "lease_status" => exec::lease_status(self, ctx, args),
            "wait_for_lease" => exec::wait_for_lease(self, ctx, args).await,
            "http" => exec::http(self, ctx, args).await,
            "webfetch" => exec::webfetch(self, ctx, args).await,
            "bash" => exec::bash(self, ctx, args).await,
            "sleep" => exec::sleep_tool(self, ctx, args).await,
            "read" => exec::read(self, ctx, args),
            "write" => exec::write(self, ctx, args),
            "edit" => exec::edit(self, ctx, args),
            "multiedit" => exec::multiedit(self, ctx, args),
            "ls" => exec::ls(self, ctx, args),
            "glob" => exec::glob(self, ctx, args),
            "grep" => exec::grep(self, ctx, args),
            // traffic and ingestion
            "traffic_search" => traffic::traffic_search(self, ctx, args),
            "traffic_get" => traffic::traffic_get(self, ctx, args),
            "traffic_blob" => traffic::traffic_blob(self, ctx, args),
            "traffic_messages" => traffic::traffic_messages(self, ctx, args),
            "diff_identity" => traffic::diff_identity(self, ctx, args),
            "ingest_scan_output" => ingest::ingest_scan_output(self, ctx, args),
            "ingest_bbot" => ingest::ingest_bbot(self, ctx, args),
            "nuclei_scan" => nuclei::nuclei_scan(self, ctx, args).await,
            other => Err(ToolError::NotImplemented(other.to_owned())),
        }
    }

    /// bounds what the model reads and spills the complete output to a
    /// server-owned area with an explicit pointer.
    fn bound_output(&self, ctx: &ToolContext, result: &mut ToolResult) {
        let limit = self.limits.max_output_chars;
        if result.output.chars().count() <= limit {
            return;
        }
        let total = result.output.chars().count();
        let spilled = self.spill_root.as_ref().and_then(|root| {
            let directory = root.join(ctx.task_id.to_string());
            std::fs::create_dir_all(&directory).ok()?;
            let path = directory.join(format!("{}.txt", uuid::Uuid::new_v4()));
            std::fs::write(&path, &result.output).ok()?;
            Some(path)
        });
        let mut head: String = result.output.chars().take(limit).collect();
        head.push_str(&match spilled {
            Some(path) => format!(
                "\n[output truncated: {total} characters; full output spilled to {}]",
                path.display()
            ),
            None => format!("[output truncated: {total} characters]"),
        });
        result.output = head;
    }

    fn record(
        &self,
        ctx: &ToolContext,
        name: &str,
        arguments: &Value,
        result: &ToolResult,
        raw_output: &str,
    ) -> Result<(), acedia_core::StoreError> {
        let mut entry = MemoryEntry {
            id: Id::new_v4(),
            task_id: ctx.task_id,
            intent_id: ctx.intent_id,
            worker: ctx.worker.clone(),
            sequence: 0,
            tool: name.to_owned(),
            input: if name == "save_task_credential" {
                json!({"password": "[sealed]"})
            } else if name == "list_task_credentials" || !result.ok {
                Value::Null
            } else if name == "update_finding_report" {
                Self::report_reference(arguments)
            } else if matches!(
                name,
                "report_finding"
                    | "bind_finding_traffic"
                    | "get_finding_traffic"
                    | "get_finding_retest_context"
            ) {
                // includes malformed or denied calls: do not copy free-form
                // evidence text or notes into the sqlite event or worker trace.
                json!({"finding_id": arguments.get("finding_id").and_then(Value::as_str).and_then(|s| s.parse::<Id>().ok()),
                    "expected_version": arguments.get("expected_version").and_then(Value::as_u64)})
            } else {
                redact(arguments)
            },
            output: if name == "unknown" {
                "unknown tool".to_owned()
            } else {
                raw_output.chars().take(128 * 1024).collect()
            },
            success: result.ok,
            created_at: now(),
        };
        let actor = ctx.actor();
        if let Some(database) = &self.database {
            entry.sequence =
                database.append_tool_event(entry.clone().into(), &actor, result.duration_ms)?;
            self.memory.write().record(entry, TRACE_PER_WORKER);
        } else {
            self.memory.write().append(entry, TRACE_PER_WORKER)?;
        }
        let (event, status) = if result.ok {
            ("tool_call", "completed")
        } else {
            ("tool_error", "failed")
        };
        self.workspace.write().activity(
            Some(ctx.task_id),
            &actor,
            event,
            &format!("{name} {status}"),
        );
        Ok(())
    }

    /// decode the retained window completely before publishing any entries.
    pub fn restore_traces(&self, task_id: Id) -> Result<usize, acedia_core::StoreError> {
        let Some(database) = &self.database else {
            return Ok(0);
        };
        let events = database.recent_tool_events(task_id, TRACE_PER_WORKER)?;
        let count = events.len();
        let mut memory = self.memory.write();
        for event in events {
            memory.record(event.into(), TRACE_PER_WORKER);
        }
        Ok(count)
    }

    pub fn pending_approval(&self, id: Id) -> Option<Approval> {
        self.workspace.read().approvals.get(&id).cloned()
    }

    /// a zero wait hands the request to the operator between steps. an
    /// isolated wait that expires is not a denial or a grant. check the winner
    /// under the same lock as expiry, not a stale copy from a previous poll.
    pub async fn await_approval(&self, id: Id) -> Result<(), ToolError> {
        use acedia_core::ApprovalDecision;
        let wait = self.limits.approval_wait;
        let start = Instant::now();
        loop {
            let remaining = {
                let mut workspace = self.workspace.write();
                // turbo mode decides a pending request of a task in that mode
                // while it waits. the mode and the request are read under the
                // one lock, so this cannot interleave with a switch of the
                // mode. a request marked for an operator is left alone.
                let waiting = workspace
                    .approvals
                    .get(&id)
                    .filter(|request| request.id == id)
                    .cloned()
                    .ok_or_else(|| ToolError::Denied("approval unavailable".into()))?;
                if waiting.turbo_may_decide() {
                    // a target request goes with the rule it asked for, in the
                    // same change. with the target gate off there is nothing
                    // to grant, and the request is left to an operator.
                    let gated = workspace
                        .tasks
                        .get(&waiting.task_id)
                        .is_some_and(|task| task.target_gate);
                    if waiting.target.is_none() || gated {
                        let scope = waiting.target.is_some();
                        if let Some(id) = workspace.decide_for_turbo(waiting.id) {
                            if scope && workspace.apply_approved_scope(id).is_err() {
                                return Err(ToolError::Denied(
                                    "the approved scope could not be granted".into(),
                                ));
                            }
                            return Ok(());
                        }
                    }
                }
                let approval = workspace
                    .approvals
                    .get_mut(&id)
                    .filter(|request| request.id == id)
                    .ok_or_else(|| ToolError::Denied("approval unavailable".into()))?;
                match approval.decision {
                    ApprovalDecision::Allowed => return Ok(()),
                    ApprovalDecision::Denied => {
                        return Err(ToolError::Denied("request denied".into()));
                    }
                    ApprovalDecision::Timeout => return Err(ToolError::ApprovalTimeout(id)),
                    ApprovalDecision::Pending if wait.is_zero() => {
                        return Err(ToolError::ApprovalPending(id));
                    }
                    ApprovalDecision::Pending => {}
                }
                let remaining = wait.saturating_sub(start.elapsed());
                if remaining.is_zero() {
                    if !approval.expire() {
                        return Err(ToolError::Denied("invalid approval".into()));
                    }
                    let task = approval.task_id;
                    workspace.activity(Some(task), "system", "approval_timeout", &id.to_string());
                    return Err(ToolError::ApprovalTimeout(id));
                }
                remaining
            };
            tokio::time::sleep(remaining.min(Duration::from_millis(200))).await;
        }
    }
}

/// masks credential-shaped values before an input is stored in a trace.
pub fn redact(value: &Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, value)| {
                    let sensitive = SENSITIVE_KEY_PARTS
                        .iter()
                        .any(|part| key.to_lowercase().contains(part));
                    (
                        key.clone(),
                        if sensitive {
                            json!("[sealed]")
                        } else {
                            redact(value)
                        },
                    )
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(redact).collect()),
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests;
