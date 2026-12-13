#![forbid(unsafe_code)]
//! the application runtime shared by the desktop, the cli and direct rust
//! consumers. one object binds the model pool, the workspace, the engine, the
//! traffic and evidence stores and the sealed secrets; every surface calls the
//! same handlers.

pub use acedia_agent::runtime::NucleiConfig;
use acedia_agent::runtime::ProxyLink;
use acedia_agent::{AgentEngine, EngineEvent, ToolLimits, ToolRuntime};
use acedia_core::guard::SecretBox;
use acedia_core::model::{Approval, Task, TaskPhase};
use acedia_core::{Database, EvidenceError, EvidenceStore, Id, InterceptRule, Workspace};
use acedia_llm::{Pool, Profile, Transport};
pub use acedia_net::NoiseProfile;
use acedia_net::Socks5Config;
use acedia_net::access::{TaskScope, TokenBook};
use acedia_net::ca::CertificateAuthority;
pub use acedia_net::har::{
    Har, HarError, HarExportMeta, HarExportOptions, HarImportOptions, HarImportResult,
};
use acedia_net::noise::NoiseGovernor;
pub use acedia_net::rewrite::{
    Action as RewriteAction, ActionType as RewriteActionType, Matchers as RewriteMatchers,
    Phase as RewritePhase, Rule as RewriteRule, TraceLine,
};
use acedia_net::socks5::Socks5Server;
pub use acedia_net::traffic::CapturedBody;
use acedia_net::traffic::TrafficError;
pub use acedia_net::{Exchange, ReplayHeader, ReplayRequest};
use acedia_net::{
    ExecutionBackend, ProxySupervisor, RecordingProxy, ScopedHttpClient, TrafficBook,
};
use parking_lot::{Mutex, RwLock};
use serde_json::json;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use thiserror::Error;

mod approvals;
mod controls;
mod edits;
mod engine_loop;
pub mod profiles;
mod reports;

pub use controls::TaskControl;
pub use engine_loop::{ChatReply, ChatRequest, EngineLoop};

const WORKSPACE_ID: &str = "local";

/// how the agent may run programs. nothing runs until the operator selects
/// a backend, and the choice is recorded in the audit chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecutionChoice {
    Disabled,
    /// programs run on this machine without a sandbox. network commands
    /// reach targets only through the task's recording proxy.
    LocalDevelopment,
}

impl ExecutionChoice {
    pub const LOCAL_DEVELOPMENT: &'static str = "local_development";
    pub const DISABLED: &'static str = "disabled";

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            Self::DISABLED => Some(Self::Disabled),
            Self::LOCAL_DEVELOPMENT => Some(Self::LocalDevelopment),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Disabled => Self::DISABLED,
            Self::LocalDevelopment => Self::LOCAL_DEVELOPMENT,
        }
    }

    fn backend(self) -> ExecutionBackend {
        match self {
            Self::Disabled => ExecutionBackend::Disabled,
            Self::LocalDevelopment => ExecutionBackend::LocalDevelopmentOnly,
        }
    }
}

#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error("storage failed: {0}")]
    Store(#[from] acedia_core::StoreError),
    #[error("traffic store failed: {0}")]
    Traffic(#[from] TrafficError),
    #[error("evidence store failed: {0}")]
    Evidence(#[from] EvidenceError),
    #[error("secret storage failed: {0}")]
    Secrets(#[from] acedia_core::guard::GuardError),
    #[error("recording proxy failed: {0}")]
    Proxy(#[from] acedia_net::proxy::ProxyError),
    #[error("recording certificate authority failed: {0}")]
    Certificate(#[from] acedia_net::ca::CaError),
    #[error("har transfer failed: {0}")]
    Har(#[from] HarError),
    #[error("engine failed: {0}")]
    Engine(String),
    #[error("the task or company changed; review the selection again")]
    SelectionChanged,
    #[error("paused locally, but the pause was not saved: {0}")]
    PauseNotSaved(#[source] acedia_core::StoreError),
    #[error("could not publish the report; check the private reports directory")]
    ReportPublication,
    #[error("report replaced, but directory sync failed; check the file before relying on it")]
    ReportSync,
    #[error("{0}")]
    Message(String),
}

impl From<acedia_agent::EngineError> for RuntimeError {
    fn from(error: acedia_agent::EngineError) -> Self {
        Self::Engine(error.to_string())
    }
}

/// the stored policy of the profile breakers. `soft_trip` is the number of
/// transient failures in a row that open a breaker: zero selects the default
/// of three, and -1 means only deterministic failures open it.
/// how many measurements of model calls are kept.
const CONTEXT_HISTORY: usize = 2000;

/// `cooldown_secs` replaces the cooling-off ladder with one fixed window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BreakerSetting {
    pub soft_trip: i32,
    pub cooldown_secs: Option<u64>,
}

impl BreakerSetting {
    pub fn valid(self) -> bool {
        (-1..=100).contains(&self.soft_trip)
            && self
                .cooldown_secs
                .is_none_or(|secs| (1..=86_400).contains(&secs))
    }

    fn document(self) -> serde_json::Value {
        serde_json::json!({
            "soft_trip": self.soft_trip,
            "cooldown_secs": self.cooldown_secs,
        })
    }

    fn from_document(document: serde_json::Value) -> Option<Self> {
        let soft_trip = i32::try_from(document.get("soft_trip")?.as_i64()?).ok()?;
        let cooldown_secs = match document.get("cooldown_secs") {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::Number(secs)) => Some(secs.as_u64()?),
            Some(_) => return None,
        };
        Some(Self {
            soft_trip,
            cooldown_secs,
        })
    }
}

/// the live application. opening it performs no network request: profiles are
/// only loaded, and a missing provider leaves the engine idle.
#[derive(Clone)]
pub struct AppRuntime {
    database: Database,
    secrets: SecretBox,
    revision: Arc<Mutex<u64>>,
    observed_holds: Arc<Mutex<BTreeMap<Id, Id>>>,
    pub workspace: Arc<RwLock<Workspace>>,
    pool: Pool,
    engine: AgentEngine,
    home: PathBuf,
    #[cfg(unix)]
    report_home: Option<Arc<std::os::fd::OwnedFd>>,
    access: Arc<TokenBook>,
    proxy: Arc<RecordingProxy>,
    capture: Arc<Mutex<Option<ProxySupervisor>>>,
    listener: Arc<RwLock<Option<std::net::SocketAddr>>>,
    socks: Arc<Socks5Server>,
    socks_listener: Arc<RwLock<Option<std::net::SocketAddr>>>,
}

impl AppRuntime {
    pub fn open(home: impl Into<PathBuf>) -> Result<Self, RuntimeError> {
        Self::open_internal(home.into(), None)
    }

    /// the same runtime with an injected transport, used by tests and embedders.
    pub fn open_with(
        home: impl Into<PathBuf>,
        transport: Arc<dyn Transport>,
    ) -> Result<Self, RuntimeError> {
        Self::open_internal(home.into(), Some(transport))
    }

    fn open_internal(
        home: PathBuf,
        transport: Option<Arc<dyn Transport>>,
    ) -> Result<Self, RuntimeError> {
        let keys = home.join("keys");
        std::fs::create_dir_all(&home).map_err(|error| RuntimeError::Message(error.to_string()))?;
        #[cfg(unix)]
        let report_home = reports::open_home(&home).ok().map(Arc::new);
        let database = Database::open(home.join("acedia.db"))?;
        // never mint a replacement key for a protected workspace. authenticate
        // it before loading the traffic book, providers or capture authority.
        let secrets = if database.requires_existing_key()?
            || home
                .join("evidence/index.json")
                .try_exists()
                .map_err(acedia_core::guard::GuardError::from)?
        {
            SecretBox::load_existing(&keys)?
        } else {
            SecretBox::load_or_create(&keys)?
        };
        let database = database.with_workspace_key(secrets.clone());
        let transport = transport.unwrap_or_else(|| {
            Arc::new(acedia_llm::HttpTransport::new(Arc::new(
                profiles::VaultCredentials::new(database.clone(), secrets.clone()),
            )))
        });
        let (revision, mut workspace) = database
            .load_workspace_at(WORKSPACE_ID)?
            .unwrap_or_default();
        let task_ids: Vec<Id> = workspace.tasks.keys().copied().collect();
        let mut observed_holds = BTreeMap::new();
        for &task_id in &task_ids {
            let status = database.flush_activity(task_id)?;
            if let Some(token) = database.activity_hold(task_id)? {
                observed_holds.insert(task_id, token);
                if let Some(task) = workspace.tasks.get_mut(&task_id)
                    && task.phase == TaskPhase::Running
                {
                    task.phase = TaskPhase::Paused;
                }
                workspace.activity(Some(task_id), "storage", "activity_review", &format!(
                    "{} recovered, {} pending, {} quarantined. check effects before resuming; recovery never repeats an action",
                    status.recovered, status.pending, status.quarantined));
            }
        }
        let workspace = Arc::new(RwLock::new(workspace));
        let (traffic, _, _) = TrafficBook::open(home.join("captures"), secrets.clone())?;
        let evidence = EvidenceStore::with_secrets(home.join("evidence"), secrets.clone())?;
        let http = ScopedHttpClient::new(NoiseGovernor::new(NoiseProfile::Off))
            .map_err(|error| RuntimeError::Message(error.to_string()))?;
        // the breaker state of each profile is kept in the application
        // database, so a cooling-off window survives a restart. a profile
        // whose state was dropped is stored as null.
        let persist: acedia_llm::HealthSink = {
            let database = database.clone();
            Arc::new(move |id: &str, state: &acedia_llm::ProfileHealth| {
                let document = serde_json::to_value(state).unwrap_or(serde_json::Value::Null);
                let _ = database.put_json("llm_health", id, &document);
            })
        };
        let forget: acedia_llm::HealthForget = {
            let database = database.clone();
            Arc::new(move |id: &str| {
                let _ = database.put_json("llm_health", id, &serde_json::Value::Null);
            })
        };
        // every model call is measured by size alone: no prompt, tool or
        // message text is kept. the rows are stored with a bounded history.
        let measured: acedia_llm::ContextSink = {
            let database = database.clone();
            let since_prune = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            Arc::new(move |sample: &acedia_llm::ContextSample| {
                // a measurement never disrupts the call it measures.
                let key = format!("{:013}-{}", sample.at, Id::new_v4());
                if let Ok(document) = serde_json::to_value(sample) {
                    let _ = database.put_json("llm_context", &key, &document);
                }
                if since_prune
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                    .is_multiple_of(256)
                    && let Ok(rows) = database.list_json("llm_context")
                {
                    for (key, _) in rows.iter().take(rows.len().saturating_sub(CONTEXT_HISTORY)) {
                        let _ = database.remove_json("llm_context", key);
                    }
                }
            })
        };
        let pool = Pool::new(transport)
            .with_health_persistence(persist, forget)
            .with_context_sink(measured);
        for (id, document) in database.list_json("llm_health")? {
            if let Ok(state) = serde_json::from_value::<acedia_llm::ProfileHealth>(document) {
                pool.restore_health(&id, state);
            }
        }
        if database
            .get_json("settings", "context_telemetry")?
            .and_then(|value| value.as_bool())
            == Some(false)
        {
            pool.set_context_telemetry(false);
        }
        if let Some(document) = database.get_json("settings", "breaker_policy")?
            && let Some(setting) = BreakerSetting::from_document(document)
            && setting.valid()
        {
            pool.set_breaker_policy(
                setting.soft_trip,
                setting.cooldown_secs.map(std::time::Duration::from_secs),
            );
        }
        for (_, document) in database.list_json("llm_profiles")? {
            if let Ok(profile) = serde_json::from_value::<Profile>(document) {
                pool.upsert(profile);
            }
        }
        for task in workspace.read().tasks.values() {
            pool.set_chain(
                &task.id.to_string(),
                task.llm_profile_ids.clone(),
                task.llm_rotate,
            );
        }
        let authority = CertificateAuthority::load_or_create(&home.join("ca"))?;
        let access = Arc::new(TokenBook::new());
        for task_id in workspace.read().tasks.keys().copied().collect::<Vec<_>>() {
            let sealed = database.unseal("proxy_tokens", &task_id.to_string())?;
            if let Some(sealed) = sealed
                && let Ok(token) = secrets.open(&format!("proxy_token.{task_id}"), &sealed)
                && !access.register(task_id, &String::from_utf8_lossy(&token))
            {
                return Err(RuntimeError::Message(format!(
                    "the stored proxy token of task {task_id} is malformed"
                )));
            }
        }
        let proxy = Arc::new(RecordingProxy::new(
            authority,
            traffic.clone(),
            NoiseGovernor::new(NoiseProfile::Off),
            access.clone(),
        )?);
        // the noise profile paces the requests of commands through the proxy
        // and the requests of acedia's own http client. each of them paces
        // its own requests, so none is paced twice.
        let noise = database
            .get_json("settings", "noise")?
            .and_then(|document| document.as_str().map(str::to_owned))
            .and_then(|name| NoiseProfile::named(&name));
        if let Some(profile) = noise {
            proxy.set_noise(profile);
            http.set_noise(profile);
        }
        let socks = Arc::new(Socks5Server::new(
            traffic.clone(),
            NoiseGovernor::new(NoiseProfile::Off),
            Arc::clone(&access) as Arc<dyn acedia_net::ProxyAccess>,
            Socks5Config::default(),
        ));
        let socks_listener = Arc::new(RwLock::new(None));
        let listener = Arc::new(RwLock::new(None));
        let rules = Self::load_rules(&database)?;
        // both settings are operator decisions. an unknown or damaged value
        // leaves execution disabled rather than guessing a backend.
        let execution = database
            .get_json("settings", "execution_backend")?
            .and_then(|value| value.as_str().and_then(ExecutionChoice::parse))
            .unwrap_or(ExecutionChoice::Disabled);
        let nuclei = database
            .get_json("settings", "nuclei")?
            .and_then(|value| serde_json::from_value::<NucleiConfig>(value).ok());
        let rewrites: Vec<RewriteRule> = database
            .get_json("settings", "rewrite_rules")?
            .and_then(|value| serde_json::from_value(value).ok())
            .unwrap_or_default();
        proxy.set_rewrite_rules(&rewrites);
        let revision = Arc::new(Mutex::new(revision));
        let runtime = ToolRuntime::isolated(Arc::clone(&workspace), pool.clone())
            .with_traffic(traffic.clone())
            .with_http(http)
            // execution stays disabled until the operator selects a backend;
            // the tools then return their capability error.
            .with_execution(execution.backend())
            .with_nuclei(nuclei)
            .with_storage(database.clone(), secrets.clone())
            .with_report_target(WORKSPACE_ID, Arc::clone(&revision))
            .with_evidence(evidence)
            .with_run_root(home.join("tasks"), home.join("spill"))
            .with_proxy_link(ProxyLink {
                access: Arc::clone(&access),
                address: Arc::clone(&listener),
                socks_address: Arc::clone(&socks_listener),
            })
            .with_rules(rules)
            .with_limits(ToolLimits {
                // a stored approval is answered by an operator between steps;
                // a step never blocks the desktop waiting for one.
                approval_wait: std::time::Duration::ZERO,
                ..ToolLimits::default()
            });
        // the judge is a model of its own, named by the operator. it is
        // asked only about a command that no rule decides.
        let judge = database
            .get_json("settings", "judge")?
            .and_then(|document| document.get("profile").cloned())
            .and_then(|profile| {
                profile
                    .as_str()
                    .filter(|profile| !profile.is_empty())
                    .map(str::to_owned)
            });
        runtime.set_judge(judge);
        for task_id in task_ids {
            runtime.restore_traces(task_id)?;
        }
        let engine = AgentEngine::with_runtime(Arc::clone(&workspace), pool.clone(), Some(runtime));
        if database
            .get_json("settings", "socks5_udp")?
            .and_then(|value| value.as_bool())
            .is_some_and(|enabled| enabled)
        {
            socks.set_udp_enabled(true);
        }
        let runtime = Self {
            database,
            secrets,
            revision,
            observed_holds: Arc::new(Mutex::new(observed_holds)),
            workspace,
            pool,
            engine,
            home,
            #[cfg(unix)]
            report_home,
            access,
            proxy,
            capture: Arc::new(Mutex::new(None)),
            listener,
            socks,
            socks_listener,
        };
        runtime.refresh_proxy_scopes();
        Ok(runtime)
    }

    /// keep the read lock through publication: an older refresh cannot
    /// reinstate a scope after a competing pause. fail closed on stale state.
    pub fn refresh_proxy_scopes(&self) {
        let workspace = self.workspace.read();
        let current = self.check_revision().is_ok();
        for task in workspace.tasks.values() {
            if current
                && task.authorized
                && !task.scope.is_empty()
                && task.phase == TaskPhase::Running
                && matches!(self.database.activity_hold(task.id), Ok(None))
            {
                self.access.set_scope(
                    task.id,
                    TaskScope {
                        rules: task.scope.clone(),
                        target_gate: task.target_gate,
                    },
                );
            } else {
                self.access.clear_scope(task.id);
            }
        }
    }

    pub fn check_revision(&self) -> Result<(), RuntimeError> {
        self.database
            .check_workspace_revision(WORKSPACE_ID, *self.revision.lock())?;
        Ok(())
    }

    /// the proxy url with task credentials for tools of this task. the token
    /// is sealed in the database so the url survives a restart.
    pub fn proxy_url(&self, task_id: Id) -> Result<String, RuntimeError> {
        let address = self
            .capture_address()
            .ok_or_else(|| RuntimeError::Message("capture is not running".into()))?;
        self.ensure_token(task_id)?;
        self.access
            .proxy_url(task_id, address)
            .ok_or_else(|| RuntimeError::Message("the task has no proxy token".into()))
    }

    /// the socks5 url with task credentials, when the socks5 listener runs.
    pub fn socks_url(&self, task_id: Id) -> Result<String, RuntimeError> {
        let address = self
            .socks5_address()
            .ok_or_else(|| RuntimeError::Message("the socks5 listener is not running".into()))?;
        self.ensure_token(task_id)?;
        self.access
            .socks_url(task_id, address)
            .ok_or_else(|| RuntimeError::Message("the task has no proxy token".into()))
    }

    /// gives running tasks their proxy credentials while capture runs. a
    /// task that starts, or a proxy that starts while tasks run, then needs
    /// no further step before a tool may use the proxy. without this, a task
    /// that runs on its own would have no credentials until a person asked
    /// for the proxy address. a failure is left to the tool that needs the
    /// proxy to report.
    fn ensure_proxy_tokens(&self, tasks: impl IntoIterator<Item = Id>) {
        if self.capture_address().is_none() {
            return;
        }
        for task_id in tasks {
            let _ = self.ensure_token(task_id);
        }
    }

    fn ensure_token(&self, task_id: Id) -> Result<(), RuntimeError> {
        if let Err(error) = self.check_revision() {
            self.access.clear_scope(task_id);
            return Err(error);
        }
        let task = self
            .task(task_id)
            .ok_or_else(|| RuntimeError::Message(format!("unknown task {task_id}")))?;
        if !task.authorized || task.scope.is_empty() {
            return Err(RuntimeError::Message(
                "the task must be authorized and scoped before tools may use the proxy".into(),
            ));
        }
        if !self.access.has_task(task_id) {
            self.refresh_proxy_scopes();
        }
        if !self.access.has_token(task_id) {
            let token = self.access.issue(task_id);
            let sealed = self
                .runtime()
                .secrets
                .as_ref()
                .ok_or_else(|| RuntimeError::Message("secret storage is unavailable".into()))?
                .seal(&format!("proxy_token.{task_id}"), token.as_bytes())
                .map_err(RuntimeError::from)?;
            self.database
                .seal("proxy_tokens", &task_id.to_string(), &sealed)?;
        }
        Ok(())
    }

    /// only report listeners owned by this runtime. a desktop refresh must
    /// neither trust stale saved addresses nor open a test connection.
    pub fn local_listeners(&self) -> (Option<std::net::SocketAddr>, Option<std::net::SocketAddr>) {
        self.capture
            .lock()
            .as_ref()
            .map(|proxy| (Some(proxy.address()), proxy.socks_address()))
            .unwrap_or_default()
    }

    fn stored_listener(&self, name: &str) -> Option<std::net::SocketAddr> {
        let address: std::net::SocketAddr = self
            .database
            .get_json("settings", name)
            .ok()??
            .as_str()?
            .parse()
            .ok()?;
        if !address.ip().is_loopback() || address.port() == 0 {
            return None;
        }
        std::net::TcpStream::connect_timeout(&address, std::time::Duration::from_millis(300))
            .is_ok()
            .then_some(address)
    }

    /// the listener address when this process or another one serves capture.
    pub fn capture_address(&self) -> Option<std::net::SocketAddr> {
        self.local_listeners()
            .0
            .or_else(|| self.stored_listener("capture_listener"))
    }

    /// imports a har 1.2 document into the sealed traffic book. imported
    /// exchanges belong to no task and never pass through the rewrite rules.
    pub fn import_har(
        &self,
        path: &Path,
        options: HarImportOptions,
    ) -> Result<HarImportResult, RuntimeError> {
        let raw = std::fs::read(path)
            .map_err(|error| RuntimeError::Message(format!("{}: {error}", path.display())))?;
        let traffic = self
            .runtime()
            .traffic
            .as_ref()
            .ok_or_else(|| RuntimeError::Message("traffic capture is not configured".into()))?;
        let result = traffic
            .import_har(&raw, options)
            .map_err(RuntimeError::from)?;
        self.database.audit(
            "operator",
            "har_imported",
            &serde_json::json!({
                "imported": result.imported,
                "skipped": result.skipped,
                "failed": result.failed,
                "truncated": result.truncated,
            }),
        )?;
        Ok(result)
    }

    /// re-sends a stored exchange, as it was recorded or as an operator
    /// edited it. the target is checked against the scope of the task that
    /// owns the exchange before any connection is opened. an exchange that
    /// belongs to no task is not replayed: nothing then says what it may
    /// contact.
    /// one stored exchange, as the traffic book shows it: header values that
    /// could carry a credential are sealed.
    pub fn exchange(&self, id: Id) -> Option<acedia_net::Exchange> {
        self.runtime()
            .traffic
            .as_ref()
            .and_then(|traffic| traffic.get(id))
    }

    pub async fn replay_traffic(
        &self,
        parent: Id,
        edited: Option<acedia_net::ReplayRequest>,
    ) -> Result<acedia_net::Exchange, RuntimeError> {
        use acedia_net::http_client::HttpClientError;
        if edited.as_ref().is_some_and(|request| request.apply_rules) {
            return Err(RuntimeError::Message(
                "acedia does not apply the capture proxy's rewrite rules to a replay. send the request without them"
                    .into(),
            ));
        }
        let traffic = self
            .runtime()
            .traffic
            .clone()
            .ok_or_else(|| RuntimeError::Message("traffic capture is not configured".into()))?;
        let http = self.runtime().http.clone().ok_or_else(|| {
            RuntimeError::Message("the scoped http client is not configured".into())
        })?;
        let stored = traffic
            .get(parent)
            .ok_or_else(|| RuntimeError::Message("unknown exchange".into()))?;
        let task_id = stored.task_id.ok_or_else(|| {
            RuntimeError::Message(
                "the exchange belongs to no task, so no scope authorizes a replay".into(),
            )
        })?;
        let task = self
            .workspace
            .read()
            .tasks
            .get(&task_id)
            .cloned()
            .ok_or_else(|| RuntimeError::Message("unknown task".into()))?;
        let prepared = match edited {
            Some(request) => Some(
                acedia_net::replay::prepare(&request)
                    .map_err(|error| RuntimeError::Message(error.to_string()))?,
            ),
            None => None,
        };
        // the request passes the gate of every other request of the task
        // before any connection is opened.
        let replayed = http
            .replay(&task, parent, prepared.as_ref(), &traffic)
            .await
            .map_err(|error| match error {
                HttpClientError::UnassociatedTask => RuntimeError::Message(
                    "task is not explicitly authorized for outbound network requests".into(),
                ),
                HttpClientError::Egress(_) => {
                    RuntimeError::Message("target is not authorized for replay".into())
                }
                other => RuntimeError::Message(other.to_string()),
            })?;
        self.database.audit(
            "operator",
            "traffic_replayed",
            &serde_json::json!({
                "exchange": parent,
                "replay": replayed.id,
                "status": replayed.response_status,
            }),
        )?;
        Ok(replayed)
    }

    /// writes a portable archive of the recorded exchanges with exactly
    /// these hosts to a directory. an archive travels to another home: it is
    /// plain on disk, and it holds the raw values of sensitive headers and the
    /// labels that keep the trace of a rewritten request.
    pub fn export_traffic_archive(
        &self,
        hosts: &[String],
        task_id: Option<Id>,
        dir: &Path,
    ) -> Result<acedia_net::archive::ArchiveExport, RuntimeError> {
        let traffic = self
            .runtime()
            .traffic
            .as_ref()
            .ok_or_else(|| RuntimeError::Message("traffic capture is not configured".into()))?;
        let export = traffic
            .export_archive(
                hosts,
                task_id,
                dir,
                acedia_net::archive::ArchiveOptions::bounded(),
            )
            .map_err(|error| RuntimeError::Message(error.to_string()))?;
        self.database.audit(
            "operator",
            "traffic_archive_exported",
            &serde_json::json!({
                "hosts": hosts,
                "task_id": task_id,
                "exported": export.exported,
                "truncated": export.truncated,
            }),
        )?;
        Ok(export)
    }

    /// adds the exchanges of an archive the home does not hold yet. an
    /// exchange the home already holds is left as it is.
    pub fn import_traffic_archive(
        &self,
        dir: &Path,
    ) -> Result<acedia_net::archive::ArchiveImport, RuntimeError> {
        let traffic = self
            .runtime()
            .traffic
            .as_ref()
            .ok_or_else(|| RuntimeError::Message("traffic capture is not configured".into()))?;
        let imported = traffic
            .import_archive(dir)
            .map_err(|error| RuntimeError::Message(error.to_string()))?;
        self.database.audit(
            "operator",
            "traffic_archive_imported",
            &serde_json::json!({
                "imported": imported.imported,
                "skipped": imported.skipped,
                "failed": imported.failed,
            }),
        )?;
        Ok(imported)
    }

    /// exports the recorded exchanges of one task, or of every task, as har
    /// 1.2. header values are the masked ones of the traffic book.
    pub fn export_har(
        &self,
        path: &Path,
        task_id: Option<Id>,
        options: HarExportOptions,
    ) -> Result<HarExportMeta, RuntimeError> {
        let traffic = self
            .runtime()
            .traffic
            .as_ref()
            .ok_or_else(|| RuntimeError::Message("traffic capture is not configured".into()))?;
        let (document, meta) = traffic
            .export_har(task_id, env!("CARGO_PKG_VERSION"), options)
            .map_err(RuntimeError::from)?;
        let bytes = serde_json::to_vec_pretty(&document)
            .map_err(|error| RuntimeError::Message(error.to_string()))?;
        let temporary = path.with_extension("har.tmp");
        std::fs::write(&temporary, &bytes)
            .map_err(|error| RuntimeError::Message(format!("{}: {error}", path.display())))?;
        std::fs::rename(&temporary, path)
            .map_err(|error| RuntimeError::Message(format!("{}: {error}", path.display())))?;
        self.database.audit(
            "operator",
            "har_exported",
            &serde_json::json!({"exported": meta.exported, "truncated": meta.truncated}),
        )?;
        Ok(meta)
    }

    /// the stored rewrite rules of the recording proxy.
    pub fn rewrite_rules(&self) -> Vec<RewriteRule> {
        self.database
            .get_json("settings", "rewrite_rules")
            .ok()
            .flatten()
            .and_then(|value| serde_json::from_value(value).ok())
            .unwrap_or_default()
    }

    /// replaces the rewrite rules. every enabled rule must validate; otherwise
    /// nothing is stored. the rules apply to the proxy at once.
    pub fn set_rewrite_rules(&self, rules: Vec<RewriteRule>) -> Result<(), RuntimeError> {
        let mut invalid = BTreeMap::new();
        for rule in &rules {
            if rule.enabled
                && let Err(reason) = rule.validate()
            {
                invalid.insert(rule.id, reason);
            }
        }
        if !invalid.is_empty() {
            let reasons: Vec<String> = invalid
                .into_iter()
                .map(|(id, reason)| format!("rule {id}: {reason}"))
                .collect();
            return Err(RuntimeError::Message(format!(
                "invalid rewrite rules: {}",
                reasons.join("; ")
            )));
        }
        self.database.put_json(
            "settings",
            "rewrite_rules",
            &serde_json::to_value(&rules)
                .map_err(|error| RuntimeError::Message(error.to_string()))?,
        )?;
        let errors = self.proxy.set_rewrite_rules(&rules);
        debug_assert!(
            errors.is_empty(),
            "validated rules carry no load errors: {errors:?}"
        );
        self.database.audit(
            "operator",
            "rewrite_rules",
            &serde_json::json!({"rules": rules.len()}),
        )?;
        Ok(())
    }

    /// the ids of the rules the proxy currently runs.
    pub fn rewrite_rule_ids(&self) -> Vec<u64> {
        self.proxy.rewrite_rule_ids()
    }

    /// udp associate is opt-in. the choice persists and applies to the live
    /// listener.
    pub fn set_udp_enabled(&self, enabled: bool) -> Result<(), RuntimeError> {
        self.socks.set_udp_enabled(enabled);
        self.database
            .put_json("settings", "socks5_udp", &serde_json::json!(enabled))?;
        self.database.audit(
            "operator",
            "socks5_udp_changed",
            &serde_json::json!({"enabled": enabled}),
        )?;
        Ok(())
    }

    pub fn udp_enabled(&self) -> bool {
        self.socks.udp_enabled()
    }

    /// the socks5 listener address when this process or another one serves it.
    pub fn socks5_address(&self) -> Option<std::net::SocketAddr> {
        if let Some(supervisor) = self.capture.lock().as_ref() {
            return supervisor.socks_address();
        }
        self.stored_listener("capture_socks_listener")
    }

    /// starts the recording proxy, and the opt-in socks5 listener when one is
    /// given, on loopback listeners of this process.
    pub fn start_capture(
        &self,
        listener: std::net::SocketAddr,
        socks5: Option<std::net::SocketAddr>,
    ) -> Result<std::net::SocketAddr, RuntimeError> {
        self.refresh_proxy_scopes();
        self.stop_capture()?;
        let supervisor = ProxySupervisor::start(
            Arc::clone(&self.proxy),
            listener,
            socks5.map(|address| (Arc::clone(&self.socks), address)),
        )?;
        let address = supervisor.address();
        let socks_address = supervisor.socks_address();
        *self.listener.write() = Some(address);
        *self.socks_listener.write() = socks_address;
        *self.capture.lock() = Some(supervisor);
        self.database.put_json(
            "settings",
            "capture_socks_listener",
            &socks_address.map_or(serde_json::Value::Null, |address| {
                serde_json::json!(address.to_string())
            }),
        )?;
        self.database.put_json(
            "settings",
            "capture_listener",
            &serde_json::json!(address.to_string()),
        )?;
        self.workspace.write().activity(
            None,
            "operator",
            "capture_started",
            &format!("recording proxy listens on {address}"),
        );
        self.database.audit(
            "operator",
            "capture_started",
            &serde_json::json!({"address": address.to_string()}),
        )?;
        // tasks that already run can use the proxy from now on.
        let running: Vec<Id> = self
            .workspace
            .read()
            .tasks
            .values()
            .filter(|task| task.phase == TaskPhase::Running)
            .map(|task| task.id)
            .collect();
        self.ensure_proxy_tokens(running);
        Ok(address)
    }

    /// stops the proxy of this process and forgets the stored address.
    pub fn stop_capture(&self) -> Result<(), RuntimeError> {
        let stopped = self.capture.lock().take().is_some();
        *self.listener.write() = None;
        *self.socks_listener.write() = None;
        if stopped {
            self.database.put_json(
                "settings",
                "capture_socks_listener",
                &serde_json::Value::Null,
            )?;
            self.database
                .put_json("settings", "capture_listener", &serde_json::Value::Null)?;
            self.workspace.write().activity(
                None,
                "operator",
                "capture_stopped",
                "recording proxy stopped",
            );
            self.database
                .audit("operator", "capture_stopped", &serde_json::json!({}))?;
        }
        Ok(())
    }

    pub fn home(&self) -> &Path {
        &self.home
    }

    pub fn database(&self) -> &Database {
        &self.database
    }

    pub fn pool(&self) -> &Pool {
        &self.pool
    }

    pub fn engine(&self) -> &AgentEngine {
        &self.engine
    }

    pub fn runtime(&self) -> &ToolRuntime {
        self.engine.runtime()
    }

    pub fn task(&self, task_id: Id) -> Option<Task> {
        self.workspace.read().tasks.get(&task_id).cloned()
    }

    /// searches the assets of a task's company with an expression of the
    /// asset search language. the kind filters separately. an expression that
    /// breaks a rule is refused with its reason.
    pub fn search_assets(
        &self,
        task_id: Id,
        expression: &str,
        kind: Option<&str>,
    ) -> Result<(Vec<acedia_core::Asset>, usize), RuntimeError> {
        let filter = match kind {
            None | Some("") => None,
            Some(name) => Some(
                acedia_core::assets_query::kind_named(name)
                    .ok_or_else(|| RuntimeError::Message(format!("unknown asset type {name:?}")))?,
            ),
        };
        let workspace = self.workspace.read();
        let task = workspace
            .tasks
            .get(&task_id)
            .ok_or_else(|| RuntimeError::Message("unknown task".into()))?;
        acedia_core::assets_query::search(
            &workspace,
            acedia_core::assets_query::Scope::Company(task.company_id),
            expression,
            filter,
        )
        .map_err(|error| RuntimeError::Message(error.to_string()))
    }

    /// one asset as it is stored.
    pub fn asset(&self, id: Id) -> Option<acedia_core::model::Asset> {
        self.workspace.read().assets.get(&id).cloned()
    }

    /// the coverage ledger of a task: every verdict on an asset of its scope,
    /// the open items, and whether the run was complete.
    pub fn coverage_ledger(&self, task_id: Id) -> Option<acedia_core::coverage::CoverageLedger> {
        self.workspace.read().coverage_ledger(task_id)
    }

    /// the newest outcome a task settled with, when it settled.
    pub fn outcome(&self, task_id: Id) -> Option<acedia_core::TaskOutcome> {
        self.workspace.read().latest_outcome(task_id).cloned()
    }

    pub fn approval(&self, approval_id: Id) -> Option<Approval> {
        self.workspace.read().approvals.get(&approval_id).cloned()
    }

    /// saves the workspace and appends the hash-chained audit row.
    pub fn save(&self, actor: &str, event: &str) -> Result<u64, RuntimeError> {
        let workspace = self.workspace.read();
        let mut revision = self.revision.lock();
        *revision =
            self.database
                .save_workspace_at(WORKSPACE_ID, &workspace, *revision, actor, event)?;
        Ok(*revision)
    }

    fn prepare_round(&self, task_id: Id) -> Result<(), RuntimeError> {
        // reject a known-stale caller before it can request a completion. the
        // save still checks again; this is not a cross-process execution lease.
        if let Err(error) = self.check_revision() {
            self.access.clear_scope(task_id);
            return Err(error);
        }
        if self.database.activity_hold(task_id)?.is_some() {
            self.access.clear_scope(task_id);
            return Err(acedia_core::StoreError::ActivityHold.into());
        }
        self.refresh_proxy_scopes();
        Ok(())
    }

    fn finish_round<T>(
        &self,
        outcome: Result<T, acedia_agent::EngineError>,
        event: &str,
    ) -> Result<T, RuntimeError> {
        self.refresh_proxy_scopes();
        // save effects and budget even on failure. do not mask the warning
        // about possible side effects with a secondary database diagnostic.
        let saved = self.save("operator", event);
        if saved.is_err()
            && let Err(acedia_agent::EngineError::Activity(error)) = &outcome
        {
            return Err(RuntimeError::Engine(format!(
                "{error}; workspace save also failed, review before resuming"
            )));
        }
        saved?;
        outcome.map_err(RuntimeError::from)
    }

    /// one engine advance: stale claims are released, the planner runs when
    /// work is missing, and one intent is claimed and executed.
    pub async fn step(&self, task_id: Id) -> Result<Vec<EngineEvent>, RuntimeError> {
        self.prepare_round(task_id)?;
        let outcome = self.engine.advance(task_id).await;
        self.finish_round(outcome, "engine_step")
    }

    /// one planner round without executing an intent.
    pub async fn plan(&self, task_id: Id) -> Result<EngineEvent, RuntimeError> {
        self.prepare_round(task_id)?;
        let outcome = self.engine.run_planner_round(task_id).await;
        self.finish_round(outcome, "planner_step")
    }

    /// the execution backend the operator selected for this home.
    pub fn execution_choice(&self) -> ExecutionChoice {
        match self.runtime().execution() {
            ExecutionBackend::LocalDevelopmentOnly => ExecutionChoice::LocalDevelopment,
            _ => ExecutionChoice::Disabled,
        }
    }

    /// selects the execution backend for this home. the local development
    /// backend runs agent commands on this machine without a sandbox; it is
    /// the operator's explicit choice and is audited.
    pub fn select_execution(&self, choice: ExecutionChoice) -> Result<(), RuntimeError> {
        self.database.put_json(
            "settings",
            "execution_backend",
            &serde_json::json!(choice.label()),
        )?;
        self.runtime().set_execution(choice.backend());
        self.database.audit(
            "operator",
            "execution_backend_selected",
            &serde_json::json!({"backend": choice.label()}),
        )?;
        Ok(())
    }

    /// the newest decisions on the tool calls of workers, at most `limit` of
    /// them, newest first. only the final decision of a call is kept.
    pub fn decisions(&self, limit: usize) -> Vec<acedia_core::guard::AuditEntry> {
        self.runtime().decisions(limit)
    }

    /// how many results of commands were refused by the target, failed or
    /// went well, since the application started.
    pub fn attributions(&self) -> std::collections::BTreeMap<&'static str, u64> {
        self.runtime().attributions()
    }

    /// the noise profile requests are paced by.
    pub fn noise(&self) -> NoiseProfile {
        self.proxy.noise()
    }

    /// sets the noise profile. it paces the requests of commands through the
    /// recording proxy and the requests of acedia's own http client. with the
    // profile off no request waits. the choice is stored with an audit row
    // and applies after a restart.
    pub fn set_noise(&self, profile: NoiseProfile) -> Result<(), RuntimeError> {
        self.database
            .put_json("settings", "noise", &serde_json::json!(profile.label()))?;
        self.proxy.set_noise(profile);
        if let Some(http) = self.runtime().http.as_ref() {
            http.set_noise(profile);
        }
        self.database.audit(
            "operator",
            "noise_set",
            &serde_json::json!({"profile": profile.label()}),
        )?;
        Ok(())
    }

    /// the profile that answers as the judge, when the operator named one.
    pub fn judge(&self) -> Option<String> {
        self.runtime().judge()
    }

    /// names the profile that answers as the judge, or removes it. the judge
    /// is asked about a command that no rule decides. it shares no chain
    /// with the work. the choice is stored with an audit row and applies
    /// after a restart.
    pub fn set_judge(&self, profile: Option<String>) -> Result<(), RuntimeError> {
        if let Some(profile) = &profile
            && !self
                .pool
                .profiles()
                .iter()
                .any(|stored| stored.id == *profile)
        {
            return Err(RuntimeError::Message(format!(
                "no model profile {profile} was saved"
            )));
        }
        self.database.put_json(
            "settings",
            "judge",
            &serde_json::json!({"profile": profile}),
        )?;
        self.runtime().set_judge(profile.clone());
        self.database.audit(
            "operator",
            "judge_set",
            &serde_json::json!({"profile": profile}),
        )?;
        Ok(())
    }

    /// whether model calls are measured by size. the default is on.
    pub fn context_telemetry(&self) -> bool {
        self.pool.context_telemetry_enabled()
    }

    /// turns the measurement of model calls on or off. it is stored with an
    /// audit row and applies after a restart.
    pub fn set_context_telemetry(&self, enabled: bool) -> Result<(), RuntimeError> {
        self.database
            .put_json("settings", "context_telemetry", &serde_json::json!(enabled))?;
        self.pool.set_context_telemetry(enabled);
        self.database.audit(
            "operator",
            "context_telemetry_set",
            &serde_json::json!({"enabled": enabled}),
        )?;
        Ok(())
    }

    /// the newest measurements of model calls, at most `limit` of them. a
    /// measurement holds sizes and token counts only.
    pub fn context_samples(
        &self,
        limit: usize,
    ) -> Result<Vec<acedia_llm::ContextSample>, RuntimeError> {
        let mut rows = self.database.list_json("llm_context")?;
        rows.reverse();
        rows.into_iter()
            .take(limit)
            .map(|(_, document)| {
                serde_json::from_value(document)
                    .map_err(|error| RuntimeError::Message(error.to_string()))
            })
            .collect()
    }

    /// the stored policy of the profile breakers.
    pub fn breaker_policy(&self) -> BreakerSetting {
        let policy = self.pool.breaker_policy();
        BreakerSetting {
            soft_trip: policy.soft_trip,
            cooldown_secs: policy.cooldown.map(|window| window.as_secs()),
        }
    }

    /// stores the policy of the profile breakers. it applies to every profile
    /// at once.
    pub fn set_breaker_policy(&self, setting: BreakerSetting) -> Result<(), RuntimeError> {
        if !setting.valid() {
            return Err(RuntimeError::Message(
                "the soft trip must be between -1 and 100, and a fixed cooling-off window between 1 and 86400 seconds"
                    .into(),
            ));
        }
        let document = setting.document();
        self.database
            .put_json("settings", "breaker_policy", &document)?;
        self.pool.set_breaker_policy(
            setting.soft_trip,
            setting.cooldown_secs.map(std::time::Duration::from_secs),
        );
        self.database.audit(
            "operator",
            "breaker_policy_set",
            &serde_json::json!({"soft_trip": setting.soft_trip, "cooldown_secs": setting.cooldown_secs}),
        )?;
        Ok(())
    }

    /// closes the breaker of one profile at once, so it is tried again on the
    /// next request.
    pub fn recover_profile(&self, profile_id: &str) -> Result<(), RuntimeError> {
        if self
            .pool
            .profiles()
            .iter()
            .all(|profile| profile.id != profile_id)
        {
            return Err(RuntimeError::Message("unknown profile".into()));
        }
        self.pool.reset_health(profile_id);
        self.database.audit(
            "operator",
            "profile_recovered",
            &serde_json::json!({"profile": profile_id}),
        )?;
        Ok(())
    }

    /// the stored nuclei program and templates. acedia never downloads them.
    pub fn nuclei_config(&self) -> Option<NucleiConfig> {
        self.runtime().nuclei_config()
    }

    /// stores where the operator installed nuclei and its templates. both
    /// must exist before anything is stored.
    pub fn set_nuclei_config(&self, config: Option<NucleiConfig>) -> Result<(), RuntimeError> {
        if let Some(config) = &config {
            config.validate().map_err(RuntimeError::Message)?;
        }
        let document = config
            .as_ref()
            .map(serde_json::to_value)
            .transpose()
            .map_err(|error| RuntimeError::Message(error.to_string()))?
            .unwrap_or(serde_json::Value::Null);
        self.database.put_json("settings", "nuclei", &document)?;
        self.runtime().set_nuclei_config(config.clone());
        self.database.audit(
            "operator",
            "nuclei_configured",
            &serde_json::json!({"configured": config.is_some()}),
        )?;
        Ok(())
    }

    /// detects an already-installed local nuclei binary and template directory
    /// without any network request, validates them, and stores the configuration.
    pub fn detect_nuclei(&self) -> Result<NucleiConfig, RuntimeError> {
        let config = NucleiConfig::discover().map_err(RuntimeError::Message)?;
        self.set_nuclei_config(Some(config.clone()))?;
        Ok(config)
    }

    pub fn intercept_rules(&self) -> Vec<InterceptRule> {
        self.runtime().rules.read().clone()
    }

    /// intercept rules are operator-owned and persisted before they apply.
    pub fn set_intercept_rules(&self, rules: Vec<InterceptRule>) -> Result<(), RuntimeError> {
        let document = serde_json::to_value(&rules)
            .map_err(|error| RuntimeError::Message(error.to_string()))?;
        self.database
            .put_json("settings", "intercept_rules", &document)?;
        *self.runtime().rules.write() = rules;
        self.database.audit(
            "operator",
            "intercept_rules",
            &json!({"count": self.intercept_rules().len()}),
        )?;
        Ok(())
    }

    fn load_rules(database: &Database) -> Result<Vec<InterceptRule>, RuntimeError> {
        let rules = database
            .get_json("settings", "intercept_rules")?
            .and_then(|value| serde_json::from_value::<Vec<InterceptRule>>(value).ok())
            .unwrap_or_default();
        Ok(rules)
    }

    /// seed a fresh, empty runtime only. a detached document is never a safe
    /// replacement for a loaded or modified workspace.
    pub fn replace_workspace(&self, workspace: Workspace) -> Result<(), RuntimeError> {
        let mut current = self.workspace.write();
        if *self.revision.lock() != 0 || *current != Workspace::default() {
            return Err(acedia_core::StoreError::StaleWorkspace.into());
        }
        self.database.check_workspace_revision(WORKSPACE_ID, 0)?;
        for task in workspace.tasks.values() {
            self.pool.set_chain(
                &task.id.to_string(),
                task.llm_profile_ids.clone(),
                task.llm_rotate,
            );
        }
        *current = workspace;
        drop(current);
        self.refresh_proxy_scopes();
        Ok(())
    }

    /// binds or replaces the model chain of one task.
    pub fn set_task_models(
        &self,
        task_id: Id,
        profile_ids: Vec<String>,
        rotate: bool,
    ) -> Result<(), RuntimeError> {
        let mut workspace = self.workspace.write();
        let task = workspace
            .tasks
            .get_mut(&task_id)
            .ok_or_else(|| RuntimeError::Message(format!("unknown task {task_id}")))?;
        task.llm_profile_ids = profile_ids.clone();
        task.llm_rotate = rotate;
        task.updated_at = acedia_core::now();
        drop(workspace);
        self.pool
            .set_chain(&task_id.to_string(), profile_ids, rotate);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use acedia_core::model::{ApprovalDecision, ExplorationNode, NodeKind, NodeStatus, ScopeRule};
    use acedia_llm::{Completion, MockTransport, ToolCall, Usage};
    use serde_json::json;

    mod activity;
    mod approvals;
    mod controls;
    mod desk;
    mod finding_reports;
    #[cfg(unix)]
    mod reports;

    struct Home {
        directory: tempfile::TempDir,
        transport: Arc<MockTransport>,
    }

    fn home() -> Home {
        let transport = Arc::new(MockTransport::default());
        transport.succeed("mock", "the local fixture answered", usage(12, 4));
        Home {
            directory: tempfile::tempdir().unwrap(),
            transport,
        }
    }

    fn usage(input: u64, output: u64) -> Usage {
        Usage {
            input_tokens: input,
            output_tokens: output,
            cache_read_tokens: 0,
            cache_write_tokens: 0,
            turns: 1,
        }
    }

    fn seeded(home: &Home) -> AppRuntime {
        let runtime = AppRuntime::open_with(home.directory.path(), home.transport.clone()).unwrap();
        runtime
            .database()
            .put_json(
                "llm_profiles",
                "mock",
                &serde_json::to_value(Profile::openai(
                    "mock",
                    "local",
                    "http://127.0.0.1:9/v1",
                    "UNUSED",
                ))
                .unwrap(),
            )
            .unwrap();
        let mut workspace = Workspace::default();
        let company =
            workspace.add_company("local laboratory", vec![ScopeRule::allow("localhost")]);
        let mut task = Task::new(
            company,
            "runtime fixture",
            vec![ScopeRule::allow("127.0.0.1")],
        );
        task.authorized = true;
        task.llm_profile_ids = vec!["mock".into()];
        let task_id = workspace.create_task(task).unwrap();
        workspace
            .insert_node(ExplorationNode::new(
                task_id,
                NodeKind::Goal,
                "prove the chain",
                "bind claims",
            ))
            .unwrap();
        workspace
            .insert_node(ExplorationNode::new(
                task_id,
                NodeKind::Intent,
                "inspect the local fixture",
                "read it",
            ))
            .unwrap();
        runtime.replace_workspace(workspace).unwrap();
        runtime.pool().upsert(Profile::openai(
            "mock",
            "local",
            "http://127.0.0.1:9/v1",
            "UNUSED",
        ));
        runtime
            .pool()
            .set_chain(&task_id.to_string(), vec!["mock".into()], false);
        runtime
    }

    #[test]
    fn a_fresh_home_has_no_profiles_and_makes_no_request() {
        let home = home();
        let runtime = AppRuntime::open_with(home.directory.path(), home.transport.clone()).unwrap();
        assert!(runtime.pool().profiles().is_empty());
        assert!(runtime.intercept_rules().is_empty());
        let events = tokio::runtime::Runtime::new().unwrap().block_on(async {
            // no task exists, so nothing is claimed and no provider is called.
            runtime.step(Id::new_v4()).await
        });
        assert!(events.is_err());
        assert!(home.transport.requests("mock").is_empty());
    }

    #[tokio::test]
    async fn step_runs_planner_and_worker_then_persists_their_traces() {
        let home = home();
        let runtime = seeded(&home);
        let task_id = *runtime.workspace.read().tasks.keys().next().unwrap();
        // the planner adds one direction once the existing intent is done;
        // the worker then answers with plain text.
        runtime
            .workspace
            .write()
            .nodes
            .values_mut()
            .for_each(|node| {
                if node.kind == NodeKind::Intent {
                    node.status = NodeStatus::Done;
                }
            });
        home.transport.script(
            "mock",
            vec![
                Ok(Completion {
                    content: String::new(),
                    tool_calls: vec![ToolCall {
                        id: "p1".into(),
                        name: "add_intent".into(),
                        arguments: json!({"intents": [{"summary": "read the local fixture again"}]}),
                    }],
                    model: "mock model".into(),
                    usage: usage(9, 3),
                    provider_response: json!({"mock": true}),
                }),
                Ok(Completion {
                    content: "planning complete".into(),
                    tool_calls: vec![],
                    model: "mock model".into(),
                    usage: usage(9, 2),
                    provider_response: json!({"mock": true}),
                }),
            ],
        );
        runtime.start(task_id).unwrap();
        let events = runtime.step(task_id).await.unwrap();
        assert!(
            events
                .iter()
                .any(|event| matches!(event, EngineEvent::PlanningRound { .. }))
        );
        assert!(
            events
                .iter()
                .any(|event| matches!(event, EngineEvent::WorkerFinished { .. }))
        );
        assert_eq!(home.transport.requests("mock").len(), 3);
        let stored = runtime.database().load_workspace("local").unwrap().unwrap();
        assert_eq!(stored.tasks[&task_id].budget.used_tokens, 39);
        assert!(
            stored
                .activities
                .iter()
                .any(|activity| activity.event == "tool_call")
        );
        assert!(
            !runtime
                .database()
                .tool_events(task_id, None)
                .unwrap()
                .is_empty()
        );
        // a new process reloads the workspace and the durable worker traces.
        let reopened =
            AppRuntime::open_with(home.directory.path(), home.transport.clone()).unwrap();
        assert_eq!(
            reopened.workspace.read().tasks[&task_id].budget.used_tokens,
            39
        );
        assert_eq!(
            reopened
                .engine()
                .runtime()
                .memory
                .read()
                .list_worker_traces(task_id)
                .len(),
            1
        );
    }

    #[test]
    fn protected_home_never_creates_a_replacement_key() {
        let home = home();
        let app = seeded(&home);
        app.save("operator", "fixture").unwrap();
        drop(app);
        // a restored database without its corresponding key must not be opened
        // as a new project or be rewritten under a freshly generated key.
        let copy = tempfile::tempdir().unwrap();
        std::fs::copy(
            home.directory.path().join("acedia.db"),
            copy.path().join("acedia.db"),
        )
        .unwrap();
        let reopen = || AppRuntime::open_with(copy.path(), home.transport.clone());
        assert!(matches!(reopen(), Err(RuntimeError::Secrets(_))));
        let keys = copy.path().join("keys");
        assert!(!keys.exists());
        SecretBox::load_or_create(&keys).unwrap();
        assert!(matches!(
            reopen(),
            Err(RuntimeError::Store(
                acedia_core::StoreError::WorkspaceProtection
            ))
        ));
        assert!(!copy.path().join("captures").exists());
        assert!(home.transport.requests("mock").is_empty());
    }

    #[tokio::test]
    async fn worker_evidence_survives_restart_and_planner_checks_the_record() {
        use acedia_core::{Asset, AssetKind, VerificationStatus};
        use acedia_net::{Exchange, traffic::CapturedBody};
        let home = home();
        let app = seeded(&home);
        let task = *app.workspace.read().tasks.keys().next().unwrap();
        let company = app.task(task).unwrap().company_id;
        let goal = app.workspace.read().open_goals(task)[0];
        let (asset, _) = app.workspace.write().insert_asset(Asset::new(
            company,
            AssetKind::Ip,
            "127.0.0.1",
            None,
        ));
        let quote = "private receipt 297c";
        let note = "private note 43bb";
        let exchange = app
            .runtime()
            .traffic
            .as_ref()
            .unwrap()
            .insert(Exchange {
                id: Id::new_v4(),
                task_id: Some(task),
                session_id: None,
                source: "fixture".into(),
                created_at: 1700000000,
                method: "GET".into(),
                url: "http://127.0.0.1/offline".into(),
                request_headers: vec![("Cookie".into(), "opaque=private-69c6".into())],
                request_body: CapturedBody::new(vec![]),
                response_status: Some(200),
                response_headers: vec![("Content-Type".into(), "text/plain".into())],
                response_body: CapturedBody::new(quote.as_bytes().to_vec()),
                duration_ms: 0,
                parent_id: None,
                labels: Default::default(),
                sequence: 0,
            })
            .unwrap();
        let script = |id: &str, name: &str, arguments| {
            home.transport.script(
                "mock",
                vec![Ok(Completion {
                    content: String::new(),
                    model: "mock model".into(),
                    usage: usage(9, 3),
                    provider_response: json!({"mock":true}),
                    tool_calls: vec![ToolCall {
                        id: id.into(),
                        name: name.into(),
                        arguments,
                    }],
                })],
            );
        };
        script(
            "worker-record",
            "report_finding",
            json!({
                "title":"local fixture", "class":"test", "asset_ids":[asset], "goal_id":goal,
                "traffic_refs":[{"traffic_id":exchange, "role":"proof", "note":note}],
                "evidence":[quote], "poe":3
            }),
        );
        app.start(task).unwrap();
        app.step(task).await.unwrap();
        let requests = home.transport.requests("mock");
        assert_eq!(requests.len(), 2);
        let schema = &requests[0]
            .tools
            .iter()
            .find(|t| t.name == "report_finding")
            .unwrap()
            .parameters;
        assert_eq!(
            schema["properties"]["traffic_refs"]["items"]["required"],
            json!(["traffic_id"])
        );
        let response = requests[1].messages.last().unwrap();
        assert_eq!(response.tool_call_id.as_deref(), Some("worker-record"));
        let reply: serde_json::Value = serde_json::from_str(&response.content).unwrap();
        assert_eq!(reply["verification_status"], "verified");
        assert_eq!(reply["evidence_version"], 1);
        assert_ne!(reply["finding_id"], reply["finding_node_id"]);
        assert_eq!(reply["finding_node_id"], reply["node_id"]);
        let id: Id = serde_json::from_value(reply["finding_id"].clone()).unwrap();
        drop(app);
        let reopen =
            || AppRuntime::open_with(home.directory.path(), home.transport.clone()).unwrap();
        let app = reopen();
        let finding = app.workspace.read().findings[&id].clone();
        assert_eq!(finding.traffic[0].note, note);
        assert_eq!(finding.quotes, [quote]);
        assert_eq!(finding.verification_status, VerificationStatus::Verified);
        assert_eq!(app.workspace.read().open_goals(task), [goal]);
        script(
            "planner-check",
            "prove_goal",
            json!({"goal_id":goal,"finding_id":id}),
        );
        app.plan(task).await.unwrap();
        let requests = home.transport.requests("mock");
        assert_eq!(requests.len(), 4);
        let result = requests[3].messages.last().unwrap();
        assert_eq!(result.tool_call_id.as_deref(), Some("planner-check"));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&result.content).unwrap()["status"],
            "met"
        );
        drop(app);
        let app = reopen();
        assert_eq!(app.workspace.read().nodes[&goal].status, NodeStatus::Met);
        assert!(app.database.verify_audit().unwrap());
        let events = app.database.tool_events(task, None).unwrap();
        assert_eq!(events.len(), 2);
        assert!(events.iter().all(|e| e.success));
        for file in ["acedia.db", "acedia.db-wal"] {
            let path = home.directory.path().join(file);
            if path.exists() {
                let bytes = std::fs::read(path).unwrap();
                for private in [note, quote, "private-69c6"] {
                    assert!(
                        !bytes
                            .windows(private.len())
                            .any(|w| w == private.as_bytes())
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn without_a_provider_the_engine_idles_and_state_is_kept() {
        let home = home();
        let runtime = seeded(&home);
        let task_id = *runtime.workspace.read().tasks.keys().next().unwrap();
        runtime.start(task_id).unwrap();
        runtime.set_task_models(task_id, vec![], false).unwrap();
        let error = runtime.step(task_id).await.unwrap_err();
        assert!(
            error.to_string().contains("no configured llm profile"),
            "{error}"
        );
        assert!(home.transport.requests("mock").is_empty());
        assert!(
            runtime
                .database()
                .load_workspace("local")
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn pause_resume_and_decisions_follow_their_contracts() {
        let home = home();
        let runtime = seeded(&home);
        let task_id = *runtime.workspace.read().tasks.keys().next().unwrap();
        // a ready task must be started before the engine may act on it; a
        // ready or running task can always be paused.
        assert!(runtime.step(task_id).await.is_err());
        runtime.start(task_id).unwrap();
        assert_eq!(runtime.task(task_id).unwrap().phase, TaskPhase::Running);
        assert!(runtime.start(task_id).is_err());
        runtime.pause(task_id).unwrap();
        assert_eq!(runtime.task(task_id).unwrap().phase, TaskPhase::Paused);
        assert!(runtime.pause(task_id).is_err());
        runtime.resume(task_id).unwrap();
        assert_eq!(runtime.task(task_id).unwrap().phase, TaskPhase::Running);
        assert!(runtime.resume(task_id).is_err());
        // an operator question holds its intent; the answer releases it.
        let (intent_id, approval_id) = {
            let mut workspace = runtime.workspace.write();
            let intent = workspace
                .nodes
                .values()
                .find(|node| node.kind == NodeKind::Intent)
                .unwrap()
                .id;
            workspace.nodes.get_mut(&intent).unwrap().status = NodeStatus::Claimed;
            let approval = workspace.ask_operator(intent, "may the test create an account?");
            (intent, approval)
        };
        assert_eq!(
            runtime.workspace.read().nodes[&intent_id].status,
            NodeStatus::Waiting
        );
        runtime
            .decide(approval_id, true, Some("yes, one test account"), "operator")
            .unwrap();
        let node = runtime.workspace.read().nodes[&intent_id].clone();
        assert_eq!(node.status, NodeStatus::Queued);
        assert!(
            node.body
                .contains("[operator answer] yes, one test account")
        );
        // a decision is single use.
        assert!(
            runtime
                .decide(approval_id, false, None, "operator")
                .is_err()
        );
        // a scope request grants nothing until the operator applies it.
        let request = {
            let mut workspace = runtime.workspace.write();
            workspace.request_scope(task_id, "network access", "10.1.2.3", "agent asked")
        };
        assert!(runtime.apply_scope_approval(request, "operator").is_err());
        runtime.decide(request, true, None, "operator").unwrap();
        runtime.apply_scope_approval(request, "operator").unwrap();
        let task = runtime.task(task_id).unwrap();
        assert!(
            task.scope.iter().any(|rule| rule.pattern == "10.1.2.3"
                && rule.decision == acedia_core::ScopeDecision::Allow)
        );
        // a denied scope request never widens the task.
        let denied = runtime.workspace.write().request_scope(
            task_id,
            "network access",
            "10.9.9.9",
            "agent asked",
        );
        runtime.decide(denied, false, None, "operator").unwrap();
        assert!(runtime.apply_scope_approval(denied, "operator").is_err());
        assert!(
            !runtime
                .task(task_id)
                .unwrap()
                .scope
                .iter()
                .any(|rule| rule.pattern == "10.9.9.9")
        );
    }

    /// a loopback origin that answers one line of json.
    async fn origin() -> (u16, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut client, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut request = vec![0_u8; 4096];
                    let _ = client.read(&mut request).await;
                    let body = br#"{"origin":"local laboratory"}"#;
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = client.write_all(head.as_bytes()).await;
                    let _ = client.write_all(body).await;
                });
            }
        });
        (port, task)
    }

    async fn plain_request(
        proxy: std::net::SocketAddr,
        target: &str,
        credentials: Option<&str>,
    ) -> (u16, String) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(proxy).await.unwrap();
        let authorization = credentials
            .map(|credentials| format!("Proxy-Authorization: Basic {}\r\n", b64(credentials)))
            .unwrap_or_default();
        let request = format!(
            "GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n{authorization}Connection: close\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        let status = response["HTTP/1.1 ".len()..]
            .split_whitespace()
            .next()
            .and_then(|status| status.parse().ok())
            .unwrap_or_default();
        (status, response)
    }

    fn b64(value: &str) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut output = String::new();
        for chunk in value.as_bytes().chunks(3) {
            let bytes = [
                chunk[0],
                *chunk.get(1).unwrap_or(&0),
                *chunk.get(2).unwrap_or(&0),
            ];
            let packed =
                (u32::from(bytes[0]) << 16) | (u32::from(bytes[1]) << 8) | u32::from(bytes[2]);
            for index in 0..4 {
                if index <= chunk.len() {
                    output.push(ALPHABET[(packed >> (18 - 6 * index)) as usize & 63] as char);
                } else {
                    output.push('=');
                }
            }
        }
        output
    }

    #[tokio::test]
    async fn capture_serves_only_started_authorized_tasks() {
        let home = home();
        let runtime = seeded(&home);
        let task_id = *runtime.workspace.read().tasks.keys().next().unwrap();
        assert!(runtime.capture_address().is_none());
        assert!(
            runtime
                .proxy_url(task_id)
                .unwrap_err()
                .to_string()
                .contains("capture is not running")
        );
        let address = runtime
            .start_capture("127.0.0.1:0".parse().unwrap(), None)
            .unwrap();
        assert!(address.ip().is_loopback());
        assert_eq!(runtime.capture_address(), Some(address));

        // a ready task holds no proxy scope until it is started.
        assert!(runtime.proxy_url(task_id).is_ok());
        let (anonymous_status, _) = plain_request(address, "http://127.0.0.1:9/health", None).await;
        assert_eq!(anonymous_status, 407);
        let url = runtime.proxy_url(task_id).unwrap();
        let credentials = url
            .split_at("http://".len())
            .1
            .split('@')
            .next()
            .unwrap()
            .to_owned();
        let (refused, _) =
            plain_request(address, "http://127.0.0.1:9/health", Some(&credentials)).await;
        // the task is still ready: its scope is not served yet.
        assert_eq!(refused, 403);
        runtime.start(task_id).unwrap();
        let (origin_port, server) = origin().await;
        let target = format!("http://127.0.0.1:{origin_port}/health");
        let (status, response) = plain_request(address, &target, Some(&credentials)).await;
        let labels: Vec<_> = runtime
            .runtime()
            .traffic
            .as_ref()
            .unwrap()
            .list()
            .iter()
            .map(|exchange| {
                (
                    exchange.url.clone(),
                    exchange.labels.clone(),
                    exchange.response_status,
                )
            })
            .collect();
        assert_eq!(status, 200, "{response} {labels:?}");
        assert!(response.contains("local laboratory"));
        let recorded: Vec<_> = runtime
            .runtime()
            .traffic
            .as_ref()
            .unwrap()
            .list()
            .into_iter()
            .filter(|exchange| exchange.task_id == Some(task_id))
            .collect();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].url, target);
        assert_eq!(recorded[0].source, "recording proxy");
        // a denied target is recorded without any upstream request.
        let (denied, denied_body) =
            plain_request(address, "http://10.9.9.9/health", Some(&credentials)).await;
        assert_eq!(denied, 403, "{denied_body}");
        assert!(
            runtime
                .runtime()
                .traffic
                .as_ref()
                .unwrap()
                .list()
                .iter()
                .any(|exchange| exchange
                    .labels
                    .get("denied")
                    .is_some_and(|reason| reason == "approval_required"))
        );
        // the token is sealed and survives a restart of the application.
        assert_eq!(
            runtime
                .database()
                .sealed_names("proxy_tokens")
                .unwrap()
                .len(),
            1
        );
        let reopened =
            AppRuntime::open_with(home.directory.path(), home.transport.clone()).unwrap();
        reopened
            .start_capture("127.0.0.1:0".parse().unwrap(), None)
            .unwrap();
        assert_eq!(
            reopened.proxy_url(task_id).unwrap(),
            url.replace(
                &address.to_string(),
                &reopened.capture_address().unwrap().to_string()
            )
        );
        // a paused task loses its proxy scope; stopping closes the listener.
        runtime.pause(task_id).unwrap();
        runtime.refresh_proxy_scopes();
        let (paused, _) = plain_request(address, &target, Some(&credentials)).await;
        assert_eq!(paused, 403);
        runtime.stop_capture().unwrap();
        assert!(runtime.capture_address().is_none());
        assert!(tokio::net::TcpStream::connect(address).await.is_err());
        server.abort();
    }

    /// completes a socks5 connect with task credentials through the runtime.
    async fn socks_round_trip(runtime: &AppRuntime, task_id: Id, origin: u16) -> Option<String> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let url = runtime.socks_url(task_id).ok()?;
        let (credentials, authority) = url.strip_prefix("socks5h://")?.split_once('@')?;
        let (user, password) = credentials.split_once(':')?;
        let mut stream = tokio::net::TcpStream::connect(authority).await.ok()?;
        stream.write_all(&[5, 1, 2]).await.ok()?;
        let mut choice = [0_u8; 2];
        stream.read_exact(&mut choice).await.ok()?;
        if choice != [5, 2] {
            return None;
        }
        let mut authentication = vec![1, user.len() as u8];
        authentication.extend_from_slice(user.as_bytes());
        authentication.push(password.len() as u8);
        authentication.extend_from_slice(password.as_bytes());
        stream.write_all(&authentication).await.ok()?;
        let mut status = [0_u8; 2];
        stream.read_exact(&mut status).await.ok()?;
        if status != [1, 0] {
            return None;
        }
        let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
        request.extend_from_slice(&origin.to_be_bytes());
        stream.write_all(&request).await.ok()?;
        let mut reply = [0_u8; 10];
        stream.read_exact(&mut reply).await.ok()?;
        if reply[1] != 0 {
            return None;
        }
        stream.write_all(b"socks ping").await.ok()?;
        stream.shutdown().await.ok()?;
        let mut echoed = String::new();
        stream.read_to_string(&mut echoed).await.ok()?;
        Some(echoed)
    }

    #[tokio::test]
    async fn the_socks5_listener_serves_started_tasks_and_records_streams() {
        let home = home();
        let runtime = seeded(&home);
        let task_id = *runtime.workspace.read().tasks.keys().next().unwrap();
        runtime.start(task_id).unwrap();
        assert!(runtime.socks5_address().is_none());
        assert!(
            runtime
                .socks_url(task_id)
                .unwrap_err()
                .to_string()
                .contains("socks5 listener is not running")
        );
        let (origin_port, server) = origin().await;
        runtime
            .start_capture(
                "127.0.0.1:0".parse().unwrap(),
                Some("127.0.0.1:0".parse().unwrap()),
            )
            .unwrap();
        let socks = runtime.socks5_address().unwrap();
        assert!(socks.ip().is_loopback());
        assert_ne!(Some(socks), runtime.capture_address());
        let url = runtime.socks_url(task_id).unwrap();
        assert!(url.starts_with("socks5h://") && url.ends_with(&socks.to_string()));
        // the raw relay carries the origin's http response back unchanged.
        let answer = socks_round_trip(&runtime, task_id, origin_port).await;
        assert!(
            answer
                .as_deref()
                .is_some_and(|text| text.starts_with("HTTP/1.1 200 OK")),
            "{answer:?}"
        );
        // the record is written when both relay halves have ended.
        let mut streams = Vec::new();
        for _ in 0..40 {
            streams = runtime.runtime().traffic.as_ref().unwrap().streams();
            if !streams.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert_eq!(streams.len(), 1, "{streams:?}");
        assert_eq!(streams[0].task_id, Some(task_id));
        assert_eq!(streams[0].host, "127.0.0.1");
        assert_eq!(streams[0].client_to_server_bytes, 10);
        assert!(streams[0].denial.is_none());
        // the same sealed token serves both listeners.
        let proxy = runtime.proxy_url(task_id).unwrap();
        let token = url
            .strip_prefix("socks5h://")
            .and_then(|rest| rest.split('@').next())
            .and_then(|credentials| credentials.split_once(':'))
            .map(|(_, token)| token)
            .unwrap();
        assert!(proxy.contains(token));
        runtime.stop_capture().unwrap();
        assert!(runtime.socks5_address().is_none());
        server.abort();
    }

    async fn associate(
        runtime: &AppRuntime,
        task_id: Id,
    ) -> (u8, std::net::SocketAddr, tokio::net::TcpStream) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let url = runtime.socks_url(task_id).unwrap();
        let (credentials, authority) = url
            .strip_prefix("socks5h://")
            .unwrap()
            .split_once('@')
            .unwrap();
        let (user, password) = credentials.split_once(':').unwrap();
        let mut control = tokio::net::TcpStream::connect(authority).await.unwrap();
        control.write_all(&[5, 1, 2]).await.unwrap();
        let mut choice = [0_u8; 2];
        control.read_exact(&mut choice).await.unwrap();
        let mut authentication = vec![1, user.len() as u8];
        authentication.extend_from_slice(user.as_bytes());
        authentication.push(password.len() as u8);
        authentication.extend_from_slice(password.as_bytes());
        control.write_all(&authentication).await.unwrap();
        let mut status = [0_u8; 2];
        control.read_exact(&mut status).await.unwrap();
        control
            .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut reply = [0_u8; 10];
        control.read_exact(&mut reply).await.unwrap();
        let relay = std::net::SocketAddr::from((
            [reply[4], reply[5], reply[6], reply[7]],
            u16::from_be_bytes([reply[8], reply[9]]),
        ));
        (reply[1], relay, control)
    }

    #[tokio::test]
    async fn udp_associate_is_opt_in_persists_and_records_datagrams() {
        let home = home();
        let runtime = seeded(&home);
        let task_id = *runtime.workspace.read().tasks.keys().next().unwrap();
        runtime.start(task_id).unwrap();
        assert!(!runtime.udp_enabled());
        runtime
            .start_capture(
                "127.0.0.1:0".parse().unwrap(),
                Some("127.0.0.1:0".parse().unwrap()),
            )
            .unwrap();
        // a loopback udp echo origin.
        let origin = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let origin_port = origin.local_addr().unwrap().port();
        let echo = tokio::spawn(async move {
            let mut buffer = vec![0_u8; 1024];
            loop {
                let Ok((length, source)) = origin.recv_from(&mut buffer).await else {
                    return;
                };
                let _ = origin.send_to(&buffer[..length], source).await;
            }
        });
        // until the operator opts in, udp associate is refused.
        let (code, _relay, _control) = associate(&runtime, task_id).await;
        assert_eq!(code, 7);
        runtime.set_udp_enabled(true).unwrap();
        let (code, relay, _control) = associate(&runtime, task_id).await;
        assert_eq!(code, 0);
        let client = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let mut packet = vec![0, 0, 0, 1, 127, 0, 0, 1];
        packet.extend_from_slice(&origin_port.to_be_bytes());
        packet.extend_from_slice(b"runtime udp");
        client.send_to(&packet, relay).await.unwrap();
        let mut buffer = vec![0_u8; 1024];
        let (length, _) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.recv_from(&mut buffer),
        )
        .await
        .expect("the relay answers a scoped datagram")
        .unwrap();
        assert!(buffer[..length].ends_with(b"runtime udp"));
        let mut datagrams = Vec::new();
        for _ in 0..40 {
            datagrams = runtime.runtime().traffic.as_ref().unwrap().datagrams();
            if datagrams.len() >= 2 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert_eq!(datagrams.len(), 2, "{datagrams:?}");
        assert!(
            datagrams
                .iter()
                .all(|datagram| datagram.task_id == Some(task_id) && datagram.denial.is_none())
        );
        // the choice survives a restart of the application.
        let reopened =
            AppRuntime::open_with(home.directory.path(), home.transport.clone()).unwrap();
        assert!(reopened.udp_enabled());
        echo.abort();
    }

    fn rewrite_fixture(id: u64, enabled: bool) -> RewriteRule {
        RewriteRule {
            id,
            name: format!("fixture {id}"),
            enabled,
            phase: RewritePhase::Request,
            priority: 1,
            matchers: Default::default(),
            actions: vec![acedia_net::rewrite::Action {
                kind: RewriteActionType::SetHeader,
                name: "x-fixture".into(),
                regex: String::new(),
                value: "value".into(),
                sensitive: false,
            }],
            note: String::new(),
        }
    }

    #[test]
    fn har_import_and_export_go_through_the_sealed_traffic_book() {
        let home = home();
        let runtime = seeded(&home);
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("source.har");
        let document = serde_json::json!({
            "log": {"version": "1.2", "creator": {"name": "fixture", "version": "test"}, "entries": [
                {"startedDateTime": "2026-12-01T10:00:00Z", "time": 0,
                 "request": {"method": "GET", "url": "http://user:secret@a.test/one", "httpVersion": "HTTP/1.1", "headers": [], "queryString": [], "headersSize": -1, "bodySize": 0},
                 "response": {"status": 200, "statusText": "OK", "httpVersion": "HTTP/1.1", "headers": [], "content": {"size": 2, "mimeType": "text/plain", "text": "ok"}, "redirectURL": "", "headersSize": -1, "bodySize": 2},
                 "cache": {}, "timings": {"send": -1, "wait": -1, "receive": -1}},
                {"startedDateTime": "not a date", "request": {"method": "GET", "url": "http://b.test/"}, "response": {"status": 200}}
            ]}
        });
        std::fs::write(&source, serde_json::to_vec(&document).unwrap()).unwrap();
        let result = runtime
            .import_har(&source, HarImportOptions::default())
            .unwrap();
        assert_eq!((result.imported, result.failed), (1, 1));
        assert_eq!(result.errors[0].url, "http://b.test/");
        let traffic = runtime.runtime().traffic.as_ref().unwrap();
        let stored = traffic.list();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].url, "http://a.test/one");
        assert_eq!(stored[0].source, "har import");
        let target = directory.path().join("export.har");
        let meta = runtime
            .export_har(&target, None, HarExportOptions::default())
            .unwrap();
        assert_eq!(meta.exported, 1);
        let text = std::fs::read_to_string(&target).unwrap();
        assert!(text.contains("\"name\": \"acedia\""));
        assert!(text.contains("_acediaExchangeId"));
        let audit = runtime.database().audit_events(None).unwrap();
        // the reader returns the newest row first.
        let events: Vec<&str> = audit
            .iter()
            .map(|event| event.event.as_str())
            .filter(|event| event.starts_with("har_"))
            .collect();
        assert_eq!(events, ["har_exported", "har_imported"]);
    }

    #[test]
    fn rewrite_rules_are_validated_before_they_apply_and_survive_a_restart() {
        let home = home();
        let runtime = seeded(&home);
        assert!(runtime.rewrite_rule_ids().is_empty());
        let mut invalid = rewrite_fixture(7, true);
        invalid.actions[0].name = "Host".into();
        let error = runtime
            .set_rewrite_rules(vec![rewrite_fixture(1, true), invalid])
            .unwrap_err();
        assert!(error.to_string().contains("rule 7"), "{error}");
        assert!(runtime.rewrite_rule_ids().is_empty());
        runtime
            .set_rewrite_rules(vec![
                rewrite_fixture(1, true),
                rewrite_fixture(2, false),
                rewrite_fixture(3, true),
            ])
            .unwrap();
        assert_eq!(runtime.rewrite_rule_ids(), [1, 3]);
        assert_eq!(runtime.rewrite_rules().len(), 3);
        let reopened =
            AppRuntime::open_with(home.directory.path(), home.transport.clone()).unwrap();
        assert_eq!(reopened.rewrite_rule_ids(), [1, 3]);
    }

    #[test]
    fn intercept_rules_persist_and_reload() {
        let home = home();
        let runtime = seeded(&home);
        runtime
            .set_intercept_rules(vec![acedia_core::guard::InterceptRule::argv(
                acedia_core::guard::RuleEffect::Allow,
                &["true"],
            )])
            .unwrap();
        assert_eq!(runtime.intercept_rules().len(), 1);
        let reopened =
            AppRuntime::open_with(home.directory.path(), home.transport.clone()).unwrap();
        assert_eq!(reopened.intercept_rules().len(), 1);
    }
}
