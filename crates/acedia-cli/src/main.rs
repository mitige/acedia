#![forbid(unsafe_code)]

mod citations;

use acedia_core::ScopeRule;
use acedia_core::{Database, Id};
use acedia_llm::{
    CompletionRequest, EnvironmentCredentials, HttpTransport, Message, Pool, Profile, ProviderKind,
    ReasoningEffort, SecretRef,
};
use acedia_runtime::{AppRuntime, HarExportOptions, HarImportOptions, TaskControl};
use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser)]
#[command(
    name = "acedia",
    about = "autonomous security work with durable evidence",
    disable_version_flag = false
)]
struct Cli {
    #[arg(long, global = true, help = "local application data directory")]
    home: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand, Clone)]
enum Command {
    #[command(about = "open the native rune desktop")]
    Ui {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        rune_args: Vec<String>,
    },
    #[command(subcommand, about = "manage the standalone llm pool")]
    Llm(LlmCommand),
    #[command(subcommand, about = "manage authorized tasks")]
    Task(TaskCommand),
    #[command(
        subcommand,
        about = "manage the execution backend and the nuclei configuration"
    )]
    Settings(SettingsCommand),
    #[command(subcommand, about = "run the recording proxy for tool traffic")]
    Capture(CaptureCommand),
    #[command(subcommand, about = "list recorded traffic")]
    Traffic(TrafficCommand),
    #[command(subcommand, about = "search the assets of a task")]
    Assets(AssetsCommand),
    #[command(subcommand, about = "manage the rewrite rules of the recording proxy")]
    Rewrite(RewriteCommand),
    #[command(
        subcommand,
        about = "check received archives or local sealed evidence offline"
    )]
    Evidence(EvidenceCommand),
    #[command(
        about = "count unverified cve citations in local reports without opening a workspace"
    )]
    Citations(citations::Options),
    #[command(about = "read one local page of tool receipts without arguments or output")]
    Activity {
        #[arg(value_name = "task-id")]
        task: uuid::Uuid,
        #[arg(long)]
        worker: Option<String>,
        #[arg(long)]
        intent: Option<uuid::Uuid>,
        #[arg(
            long,
            conflicts_with = "after",
            help = "end before this publication cursor"
        )]
        before: Option<u64>,
        #[arg(long, help = "catch up after this publication cursor")]
        after: Option<u64>,
        #[arg(long, default_value_t = 40, help = "maximum entries, capped at 200")]
        limit: usize,
    },
}

#[derive(Subcommand, Clone)]
enum EvidenceCommand {
    #[command(about = "verify a received md-zip without opening the workspace or extracting it")]
    Verify(acedia_evidence_verify::VerifyArgs),
    #[command(about = "check the local index and sealed snapshots without modifying them")]
    Check,
    #[command(about = "remove only unindexed snapshots and staging files at least 24 hours old")]
    Collect,
}

#[derive(Subcommand, Clone)]
enum RewriteCommand {
    #[command(about = "list the stored rewrite rules")]
    List,
    #[command(about = "replace the stored rules with a json array of rules")]
    Import { path: PathBuf },
    #[command(about = "remove one rule by id")]
    Remove { id: u64 },
    #[command(about = "remove every rule")]
    Clear,
}

#[derive(Subcommand, Clone)]
enum AssetsCommand {
    #[command(about = "search the assets of a task's company with an expression")]
    Search {
        /// field=value contains, field==value is exact, field!=value excludes, port>8000 compares a number,
        /// a bare word matches any text. and binds tighter than or, and parentheses group.
        expression: String,
        #[arg(long)]
        task: Id,
        #[arg(long)]
        kind: Option<String>,
    },
}

#[derive(Subcommand, Clone)]
enum TrafficCommand {
    #[command(about = "list recorded exchanges in arrival order")]
    List {
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        task: Option<uuid::Uuid>,
    },
    #[command(about = "list recorded raw tcp streams and refusals in arrival order")]
    Streams {
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        task: Option<uuid::Uuid>,
    },
    #[command(about = "compare two recorded exchanges without sending anything")]
    Diff {
        baseline: uuid::Uuid,
        comparison: uuid::Uuid,
    },
    #[command(about = "list the recorded messages of a websocket or event stream")]
    Messages {
        id: uuid::Uuid,
        #[arg(long)]
        direction: Option<String>,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    #[command(about = "import a har 1.2 document into the sealed traffic book")]
    ImportHar {
        path: PathBuf,
        #[arg(long)]
        max_entries: Option<usize>,
        #[arg(long)]
        max_bytes: Option<u64>,
    },
    #[command(about = "export recorded exchanges as a har 1.2 document")]
    ExportHar {
        path: PathBuf,
        #[arg(long)]
        task: Option<uuid::Uuid>,
    },
    #[command(about = "write a portable archive of the exchanges with exactly these hosts")]
    ExportArchive {
        /// the directory the archive is written to
        dir: PathBuf,
        /// a host whose exchanges are exported. repeat for several hosts
        #[arg(long = "host")]
        hosts: Vec<String>,
        #[arg(long)]
        task: Option<uuid::Uuid>,
    },
    #[command(about = "add the exchanges of an archive the home does not hold yet")]
    ImportArchive {
        /// the directory the archive was written to
        dir: PathBuf,
    },
}

#[derive(Subcommand, Clone)]
enum CaptureCommand {
    #[command(about = "run the recording proxy in the foreground until enter is pressed")]
    Run {
        #[arg(long, default_value = "127.0.0.1:0")]
        listen: String,
        /// opt-in socks5 connect listener for tools that cannot use an http proxy
        #[arg(long)]
        socks5: Option<String>,
        /// opt-in udp associate on the socks5 listener
        #[arg(long)]
        udp: bool,
    },
    #[command(about = "show the running capture listener")]
    Status,
}

#[derive(Subcommand, Clone)]
enum LlmCommand {
    #[command(about = "list configured profiles without revealing credentials")]
    List,
    #[command(about = "remove a saved profile that no task names")]
    Remove { id: String },
    #[command(about = "close the breaker of one profile, so it is tried again")]
    Recover { id: String },
    #[command(about = "add or replace a provider profile")]
    Add {
        #[arg(long)]
        id: String,
        #[arg(long, default_value = "openai")]
        provider: String,
        #[arg(long)]
        model: String,
        #[arg(long)]
        base_url: String,
        /// api key stored sealed in the local aes-256-gcm vault (or pass --api-key-stdin / --api-key-ref)
        #[arg(long)]
        api_key: Option<String>,
        /// read the api key from stdin and seal it in the local aes-256-gcm vault
        #[arg(long)]
        api_key_stdin: bool,
        /// credential reference (env:NAME or vault:NAME)
        #[arg(long)]
        api_key_ref: Option<String>,
        /// profiles with a higher priority are tried first after the head of a chain
        #[arg(long, default_value_t = 0)]
        priority: i32,
        /// input context window of the model in tokens
        #[arg(long, alias = "input-tokens")]
        context_window: Option<u64>,
        /// maximum output tokens per completion reply
        #[arg(long, alias = "output-tokens")]
        max_output_tokens: Option<u32>,
        /// reasoning effort (low, medium, high, extra-high, max)
        #[arg(long, alias = "reasoning-effort")]
        effort: Option<ReasoningEffort>,
    },
    #[command(about = "show what each model call sent, by size only")]
    Context {
        /// the newest measurements to show
        #[arg(long, default_value_t = 20)]
        limit: u32,
    },
    #[command(about = "choose the default standalone provider")]
    Default { id: String },
    #[command(about = "send a completion through llm independently")]
    Test {
        id: Option<String>,
        #[arg(long, default_value = "reply with ok")]
        prompt: String,
        /// override reasoning effort for this test call (low, medium, high, extra-high, max)
        #[arg(long, alias = "reasoning-effort")]
        effort: Option<ReasoningEffort>,
    },
}

#[derive(Subcommand, Clone)]
enum SettingsCommand {
    #[command(about = "show the execution backend and the nuclei configuration")]
    Show,
    #[command(about = "select the execution backend; no agent command runs until it is selected")]
    Execution {
        #[arg(long)]
        local_development: bool,
    },
    #[command(about = "name or detect the installed nuclei program and its templates")]
    Nuclei {
        #[arg(long)]
        program: Option<PathBuf>,
        #[arg(long)]
        templates: Option<PathBuf>,
        #[arg(long, default_value_t = 30)]
        rate_limit: u32,
        #[arg(long, default_value_t = 10)]
        concurrency: u32,
        #[arg(long, conflicts_with_all = ["program", "templates", "clear"])]
        detect: bool,
        #[arg(long, conflicts_with_all = ["program", "templates", "detect"])]
        clear: bool,
    },
    #[command(
        about = "set how fast requests to one host are sent: off, quiet, balanced or aggressive"
    )]
    Noise {
        /// the profile: off, quiet, balanced or aggressive
        #[arg(long)]
        profile: String,
    },
    #[command(about = "name the model profile that judges a command no rule decides, or remove it")]
    Judge {
        /// the id of a saved model profile
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        off: bool,
    },
    #[command(about = "turn the measurement of model calls on or off")]
    Telemetry {
        #[arg(long)]
        on: bool,
        #[arg(long)]
        off: bool,
    },
    #[command(about = "show or set the policy of the profile breakers")]
    Breakers {
        /// transient failures in a row that open a breaker. 0 is the default of three, -1 never
        #[arg(long)]
        soft_trip: Option<i32>,
        /// a fixed cooling-off window in seconds instead of the ladder of 1, 5 and 30 minutes
        #[arg(long)]
        cooldown_secs: Option<u64>,
    },
}

#[derive(Subcommand, Clone)]
enum TaskCommand {
    #[command(about = "create an explicitly authorized bounded scope task")]
    New {
        #[arg(long)]
        title: String,
        #[arg(long)]
        company: String,
        /// host rules: example.com, *.example.com, an ip or cidr:network/prefix
        #[arg(long = "allow")]
        allow: Vec<String>,
        #[arg(long)]
        authorized: bool,
        /// the operator objective; it becomes the first goal of the task
        #[arg(long)]
        objective: Option<String>,
    },
    #[command(about = "queue an operator direction with its summary, optional target and details")]
    Intent {
        id: uuid::Uuid,
        #[arg(long)]
        summary: String,
        #[arg(long)]
        target: Option<String>,
        #[arg(long)]
        details: Option<String>,
    },
    #[command(about = "add one host rule to a task, or remove an exact rule")]
    Scope {
        id: uuid::Uuid,
        #[arg(long)]
        pattern: String,
        /// stop this host instead of allowing it
        #[arg(long)]
        deny: bool,
        /// remove the rule instead of adding it. removing a deny rule can widen the task
        #[arg(long)]
        remove: bool,
    },
    #[command(about = "set the ordered model chain of a task from saved profiles")]
    Models {
        id: uuid::Uuid,
        /// a saved profile id, repeated in the order the chain is tried
        #[arg(long = "profile")]
        profiles: Vec<String>,
        /// start each intent at the next profile of the chain
        #[arg(long)]
        rotate: bool,
    },
    #[command(about = "set the token and turn budget of a task")]
    Budget {
        id: uuid::Uuid,
        #[arg(long)]
        tokens: u64,
        #[arg(long)]
        turns: u64,
    },
    #[command(about = "list local task titles and phases")]
    List,
    #[command(about = "return a settled task to ready once it has an open goal and budget left")]
    Reopen { id: uuid::Uuid },
    #[command(about = "write to the main agent of a task and print its answer")]
    Chat {
        id: uuid::Uuid,
        #[arg(long)]
        text: String,
    },
    #[command(about = "pause, resume or cancel one open direction of a task")]
    Direction {
        id: uuid::Uuid,
        intent: uuid::Uuid,
        #[arg(long)]
        pause: bool,
        #[arg(long)]
        resume: bool,
        #[arg(long)]
        cancel: bool,
    },
    #[command(about = "add one goal to an existing task")]
    Goal {
        id: uuid::Uuid,
        #[arg(long)]
        text: String,
    },
    #[command(about = "run one planner round and one worker intent")]
    Step { id: uuid::Uuid },
    #[command(about = "run one planner round without executing an intent")]
    Plan { id: uuid::Uuid },
    #[command(about = "start a ready authorized task")]
    Start { id: uuid::Uuid },
    #[command(about = "print the proxy url with task credentials for tools")]
    ProxyUrl { id: uuid::Uuid },
    #[command(about = "print the socks5 url with task credentials for tools")]
    SocksUrl { id: uuid::Uuid },
    #[command(about = "pause a ready or running task")]
    Pause { id: uuid::Uuid },
    #[command(about = "resume a paused authorized task")]
    Resume { id: uuid::Uuid },
    #[command(about = "write saved markdown to the private reports directory in this home")]
    Report {
        id: uuid::Uuid,
        #[arg(
            long,
            help = "export one full finding by standalone id, not its graph node id"
        )]
        finding: Option<uuid::Uuid>,
    },
    #[command(about = "list local decisions and reviewable pending hosts or questions")]
    Approvals {
        #[arg(long)]
        task: Option<uuid::Uuid>,
        #[arg(long, conflicts_with = "history")]
        pending: bool,
        #[arg(long)]
        history: bool,
    },
    #[command(about = "decide a pending approval once")]
    Approve {
        id: uuid::Uuid,
        #[arg(long)]
        deny: bool,
        #[arg(long)]
        answer: Option<String>,
    },
    #[command(about = "list intercept rules")]
    Rules,
    #[command(about = "allow one simple command persistently")]
    Allow { argv: Vec<String> },
    #[command(
        about = "show which assets of a task were examined, what is open and whether the run was complete"
    )]
    Coverage { task_id: Id },
    #[command(
        about = "show how the unfinished tasks stand in regard to the target gate and to turbo mode"
    )]
    Posture,
    #[command(about = "switch the turbo mode of a task on or off")]
    Turbo {
        task_id: Id,
        #[arg(long)]
        on: bool,
        #[arg(long)]
        off: bool,
    },
    #[command(about = "turn the target gate of a task on or off")]
    Gate {
        task_id: Id,
        #[arg(long)]
        on: bool,
        #[arg(long)]
        off: bool,
    },
    #[command(about = "show why a task ended, what it produced and the lessons it kept")]
    Outcome { task_id: Id },
    #[command(about = "re-send a recorded exchange, as it was or with edits")]
    Replay {
        traffic_id: Id,
        #[arg(long)]
        method: Option<String>,
        #[arg(long)]
        url: Option<String>,
        /// a request header to send, written as `name: value`; repeatable
        #[arg(long = "header")]
        headers: Vec<String>,
        #[arg(long)]
        body: Option<String>,
        /// ask for the capture proxy's rewrite rules to be applied. acedia refuses this
        #[arg(long)]
        apply_rules: bool,
    },
}

fn data_home(cli: &Cli) -> PathBuf {
    cli.home
        .clone()
        .or_else(acedia_cli_ui::default_data_dir)
        .unwrap_or_else(|| PathBuf::from(".acedia"))
}

fn open_runtime(cli: &Cli) -> Result<AppRuntime> {
    let home = data_home(cli);
    std::fs::create_dir_all(&home).with_context(|| format!("cannot create {}", home.display()))?;
    AppRuntime::open(&home).map_err(anyhow::Error::from)
}

fn open_database(cli: &Cli) -> Result<Database> {
    let home = data_home(cli);
    std::fs::create_dir_all(&home).with_context(|| format!("cannot create {}", home.display()))?;
    Database::open(home.join("acedia.db")).map_err(anyhow::Error::from)
}

fn provider_kind(value: &str) -> Result<ProviderKind> {
    Ok(match value {
        "openai" | "openai_compatible" => ProviderKind::OpenAi,
        "responses" | "openai_responses" | "openai-responses" => ProviderKind::OpenAiResponses,
        "anthropic" => ProviderKind::Anthropic,
        "ollama" => ProviderKind::Ollama,
        "bedrock" | "bedrock_gateway" => ProviderKind::BedrockGateway,
        other => bail!(
            "unknown provider {other}; choose openai, responses, anthropic, ollama or bedrock_gateway"
        ),
    })
}

fn open_vault_secrets(
    home: &std::path::Path,
    database: &Database,
    create: bool,
) -> Result<Option<acedia_core::SecretBox>> {
    let keys = home.join("keys");
    let existing = database.requires_existing_key()?
        || home.join("evidence/index.json").try_exists()?
        || keys.join("master.key").try_exists()?;
    if existing {
        Ok(Some(acedia_core::SecretBox::load_existing(&keys)?))
    } else if create {
        Ok(Some(acedia_core::SecretBox::load_or_create(&keys)?))
    } else {
        Ok(None)
    }
}

fn load_profiles(database: &Database) -> Result<Vec<Profile>> {
    let mut profiles = Vec::new();
    for (_, document) in database.list_json("llm_profiles")? {
        profiles.push(serde_json::from_value(document)?);
    }
    Ok(profiles)
}

fn save_profile(database: &Database, profile: &Profile) -> Result<()> {
    database.put_json("llm_profiles", &profile.id, &serde_json::to_value(profile)?)?;
    Ok(())
}

fn run_llm(cli: Cli, database: Database, command: LlmCommand) -> Result<()> {
    match command {
        LlmCommand::Context { limit } => {
            // the measurements are stored by the application, so it opens.
            let runtime = open_runtime(&cli)?;
            let samples = runtime.context_samples(limit as usize)?;
            let mut totals = acedia_llm::ContextTotals::default();
            for sample in &samples {
                totals.add(sample);
            }
            println!(
                "calls {} ({} failed). system {} bytes static and {} bytes naming the task. tools {} bytes. messages {} bytes, of which tool results {} bytes. input {} tokens, output {} tokens. cache read {} tokens ({:.0}% of the prompt), cache written {} tokens",
                totals.calls,
                totals.failures,
                totals.system_static_bytes,
                totals.system_dynamic_bytes,
                totals.tools_bytes,
                totals.messages_bytes,
                totals.tool_result_bytes,
                totals.input_tokens,
                totals.output_tokens,
                totals.cache_read_tokens,
                totals.cache_read_ratio() * 100.0,
                totals.cache_write_tokens,
            );
            if !runtime.context_telemetry() {
                println!("measurement is off. no further call is measured.");
            }
            for sample in &samples {
                println!(
                    "at {}\t{}\t{}\t{}\tmessages {}\tsystem {}/{}\ttools {}\tlast {}\tin {}\tout {}\tcache {}\t{}",
                    sample.at,
                    sample.role,
                    sample.profile_id,
                    sample.model,
                    sample.sizes.message_count,
                    sample.sizes.system_static_bytes,
                    sample.sizes.system_dynamic_bytes,
                    sample.sizes.tools_bytes,
                    sample.sizes.last_message_bytes,
                    sample.input_tokens,
                    sample.output_tokens,
                    sample.cache_read_tokens,
                    if sample.success { "ok" } else { "failed" },
                );
            }
        }
        LlmCommand::List => {
            let profiles = load_profiles(&database)?;
            for profile in profiles {
                let credential = match &profile.api_key_ref {
                    Some(SecretRef::Vault(_)) => "vault",
                    Some(SecretRef::Environment(_)) => "reference",
                    None => "keyless",
                };
                let window = match (profile.context_window, profile.max_output_tokens) {
                    (Some(inp), Some(out)) => format!("{inp}/{out}"),
                    (Some(inp), None) => inp.to_string(),
                    (None, Some(out)) => format!("unknown/{out}"),
                    (None, None) => "unknown".to_owned(),
                };
                let effort = profile
                    .reasoning_effort
                    .map_or("default", ReasoningEffort::label);
                println!(
                    "{}\t{}\t{}\t{}\t{}\t{window}\t{credential}\t{effort}",
                    profile.id,
                    profile.provider.label(),
                    profile.model,
                    profile.base_url,
                    profile.priority,
                );
            }
            if let Some(default) = database.get_json("settings", "default_profile")? {
                println!("default\t{}", default.as_str().unwrap_or_default());
            }
        }
        LlmCommand::Add {
            id,
            provider,
            model,
            base_url,
            api_key,
            api_key_stdin,
            api_key_ref,
            priority,
            context_window,
            max_output_tokens,
            effort,
        } => {
            if id.trim().is_empty() || model.trim().is_empty() {
                bail!("profile id and model must not be empty");
            }
            let url = url::Url::parse(&base_url)?;
            if !matches!(url.scheme(), "http" | "https") {
                bail!("provider endpoint must use http or https");
            }
            if let Some(out) = max_output_tokens {
                if out == 0 {
                    bail!("max_output_tokens must be greater than zero");
                }
                if let Some(win) = context_window
                    && u64::from(out) > win
                {
                    bail!("max_output_tokens cannot exceed context_window");
                }
            }
            let key_modes = usize::from(api_key.is_some())
                + usize::from(api_key_stdin)
                + usize::from(api_key_ref.is_some());
            if key_modes > 1 {
                bail!("pass at most one of --api-key, --api-key-stdin, or --api-key-ref");
            }
            let raw_key = if api_key_stdin {
                use std::io::Read;
                let mut buf = String::new();
                std::io::stdin().read_to_string(&mut buf)?;
                let trimmed = buf.trim().to_owned();
                if trimmed.is_empty() {
                    bail!("no api key received on stdin");
                }
                Some(trimmed)
            } else {
                api_key
            };
            let resolved_ref = if let Some(secret) = &raw_key {
                let home = data_home(&cli);
                let secrets = open_vault_secrets(&home, &database, true)?
                    .ok_or_else(|| anyhow::anyhow!("could not open local vault key"))?;
                let vault =
                    acedia_runtime::profiles::VaultCredentials::new(database.clone(), secrets);
                let vault_name = acedia_runtime::profiles::profile_vault_name(&id);
                vault
                    .seal(&vault_name, secret)
                    .map_err(anyhow::Error::msg)?;
                Some(SecretRef::Vault(vault_name))
            } else {
                api_key_ref.as_deref().map(SecretRef::parse).transpose()?
            };
            let profile = Profile {
                name: id.clone(),
                id,
                provider: provider_kind(&provider)?,
                model,
                base_url: base_url.trim_end_matches('/').to_owned(),
                api_key_ref: resolved_ref,
                headers: Default::default(),
                pricing: Default::default(),
                timeout_ms: 120_000,
                priority,
                context_window,
                max_output_tokens,
                reasoning_effort: effort,
            };
            save_profile(&database, &profile)?;
            println!("saved llm profile {}", profile.id);
        }
        LlmCommand::Recover { id } => {
            // the breaker lives in the runtime, so the application opens.
            let runtime = open_runtime(&cli)?;
            runtime.recover_profile(&id)?;
            println!("profile {id} is tried again on the next request");
        }
        LlmCommand::Remove { id } => {
            drop(database);
            let runtime = open_runtime(&cli)?;
            let Some(profile) = runtime
                .pool()
                .profiles()
                .into_iter()
                .find(|profile| profile.id.eq_ignore_ascii_case(&id))
            else {
                bail!("unknown llm profile {id}");
            };
            runtime
                .remove_desktop_profile(&profile)
                .map_err(anyhow::Error::msg)?;
            println!("removed llm profile {}", profile.id);
        }
        LlmCommand::Default { id } => {
            let profile = database
                .get_json("llm_profiles", &id)?
                .ok_or_else(|| anyhow::anyhow!("unknown llm profile {id}"))?;
            let _: Profile = serde_json::from_value(profile)?;
            database.put_json("settings", "default_profile", &serde_json::json!(id))?;
            println!("default llm profile {id}");
        }
        LlmCommand::Test { id, prompt, effort } => {
            let id = match id {
                Some(id) => id,
                None => database
                    .get_json("settings", "default_profile")?
                    .and_then(|value| value.as_str().map(str::to_owned))
                    .unwrap_or_else(|| "lore".into()),
            };
            let document = database
                .get_json("llm_profiles", &id)?
                .ok_or_else(|| anyhow::anyhow!("unknown llm profile {id}"))?;
            let profile: Profile = serde_json::from_value(document)?;
            let mut request = CompletionRequest::text(vec![Message::user(prompt)]);
            request.reasoning_effort = effort;
            let home = data_home(&cli);
            let resolver: Arc<dyn acedia_llm::CredentialResolver> =
                match open_vault_secrets(&home, &database, false)? {
                    Some(secrets) => Arc::new(acedia_runtime::profiles::VaultCredentials::new(
                        database.clone(),
                        secrets,
                    )),
                    None => Arc::new(EnvironmentCredentials),
                };
            let pool = Pool::new(Arc::new(HttpTransport::new(resolver)));
            pool.upsert(profile);
            pool.set_chain("standalone", vec![id.clone()], false);
            let assignment = acedia_llm::Assignment {
                chain_id: "standalone".into(),
                task_id: None,
                intent_id: None,
                session_id: None,
                role: "standalone".into(),
                rotate: false,
            };
            let completion =
                tokio::runtime::Runtime::new()?.block_on(pool.complete(&assignment, &request))?;
            database.audit(
                "operator",
                "llm_test",
                &serde_json::json!({"profile": id, "usage": completion.usage}),
            )?;
            println!("{}", completion.content);
            println!(
                "input {}\toutput {}",
                completion.usage.input_tokens, completion.usage.output_tokens
            );
        }
    }
    let _ = cli;
    Ok(())
}

fn print_event(event: &acedia_agent::EngineEvent) {
    println!("{}", format!("{event:?}").to_lowercase());
}

fn run_assets(runtime: AppRuntime, command: AssetsCommand) -> Result<()> {
    let AssetsCommand::Search {
        expression,
        task,
        kind,
    } = command;
    let (found, total) = runtime.search_assets(task, &expression, kind.as_deref())?;
    for asset in &found {
        let attributes = asset
            .attributes
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join(" ");
        println!(
            "{}\t{}\t{}",
            format!("{:?}", asset.kind).to_lowercase(),
            asset.value,
            attributes
        );
    }
    if total > found.len() {
        println!("{} of {total} shown", found.len());
    }
    Ok(())
}

fn run_task(runtime: AppRuntime, command: TaskCommand) -> Result<()> {
    match command {
        TaskCommand::New {
            title,
            company,
            allow,
            authorized,
            objective,
        } => {
            if !authorized {
                bail!("task creation requires --authorized and explicit allow rules");
            }
            if title.trim().is_empty() || company.trim().is_empty() || allow.is_empty() {
                bail!("task title, company and at least one --allow rule must not be empty");
            }
            let id = runtime.create_scoped_task(
                &title,
                &company,
                allow,
                authorized,
                objective.as_deref(),
            )?;
            println!("created task {id}");
        }
        TaskCommand::Intent {
            id,
            summary,
            target: scope_target,
            details,
        } => {
            let target = runtime
                .workspace
                .read()
                .task_target(id)
                .context("select an existing task with a current company")?;
            let node = runtime.queue_directed_intent_with_target(
                target,
                &summary,
                scope_target.as_deref(),
                details.as_deref().unwrap_or(""),
            )?;
            println!("queued intent {node} on task {id}");
        }
        TaskCommand::Scope {
            id,
            pattern,
            deny,
            remove,
        } => {
            let review = runtime
                .workspace
                .read()
                .task_review(id)
                .context("select an existing task with a current company")?;
            let pattern = pattern.trim().to_lowercase();
            let decision = if deny {
                acedia_core::ScopeDecision::Deny
            } else {
                acedia_core::ScopeDecision::Allow
            };
            if remove {
                runtime.remove_scope_rule(
                    review,
                    ScopeRule {
                        pattern: pattern.clone(),
                        decision,
                    },
                )?;
                println!(
                    "task {id} no longer has the {} rule {pattern}",
                    decision.label()
                );
            } else {
                let added = runtime.add_scope_rule(review, decision, &pattern)?;
                println!(
                    "task {id} {}",
                    if added {
                        format!("{}s {pattern}", decision.label())
                    } else {
                        "already had this rule".to_owned()
                    }
                );
            }
        }
        TaskCommand::Models {
            id,
            profiles,
            rotate,
        } => {
            let review = runtime
                .workspace
                .read()
                .task_review(id)
                .context("select an existing task with a current company")?;
            runtime.bind_task_models(review, profiles.clone(), rotate)?;
            println!(
                "task {id} chain {}{}, rotation {}",
                profiles.join(", "),
                if profiles.is_empty() { "(none)" } else { "" },
                if rotate { "on" } else { "off" }
            );
        }
        TaskCommand::Budget { id, tokens, turns } => {
            let review = runtime
                .workspace
                .read()
                .task_review(id)
                .context("select an existing task with a current company")?;
            runtime.set_task_budget(review, tokens, turns)?;
            println!("task {id} budget {tokens} tokens, {turns} turns");
        }
        TaskCommand::List => {
            for task in runtime.workspace.read().tasks.values() {
                println!(
                    "{}\t{}\t{}",
                    task.id,
                    task.phase.label(),
                    task.title.to_lowercase()
                );
            }
        }
        TaskCommand::Step { id } => {
            let events = tokio::runtime::Runtime::new()?.block_on(runtime.step(id))?;
            for event in &events {
                print_event(event);
            }
        }
        TaskCommand::Reopen { id } => {
            let review = runtime
                .workspace
                .read()
                .task_review(id)
                .context("select an existing task with a current company")?;
            runtime.control_reviewed(review, TaskControl::Reopen)?;
            println!("task {id} ready again");
        }
        TaskCommand::Chat { id, text } => {
            let target = runtime
                .workspace
                .read()
                .task_target(id)
                .context("select an existing task with a current company")?;
            let turn = tokio::runtime::Runtime::new()?.block_on(runtime.chat(target, &text))?;
            println!("{}", turn.text);
        }
        TaskCommand::Direction {
            id,
            intent,
            pause,
            resume,
            cancel,
        } => {
            if [pause, resume, cancel].iter().filter(|flag| **flag).count() != 1 {
                bail!("pass exactly one of --pause, --resume or --cancel");
            }
            let review = runtime
                .workspace
                .read()
                .task_review(id)
                .context("select an existing task with a current company")?;
            let changed = if pause {
                runtime.pause_intent(review, intent)
            } else if resume {
                runtime.resume_intent(review, intent)
            } else {
                runtime.cancel_intent(review, intent)
            }?;
            println!(
                "direction {intent} {}",
                if changed {
                    "updated"
                } else {
                    "was already in that state"
                }
            );
        }
        TaskCommand::Goal { id, text } => {
            let review = runtime
                .workspace
                .read()
                .task_review(id)
                .context("select an existing task with a current company")?;
            let goal = runtime.add_task_goal(review, &text)?;
            println!("added goal {goal} to task {id}");
        }
        TaskCommand::Plan { id } => {
            let event = tokio::runtime::Runtime::new()?.block_on(runtime.plan(id))?;
            print_event(&event);
        }
        TaskCommand::ProxyUrl { id } => {
            let url = runtime.proxy_url(id)?;
            println!("{url}");
        }
        TaskCommand::SocksUrl { id } => {
            let url = runtime.socks_url(id)?;
            println!("{url}");
        }
        TaskCommand::Start { id } => {
            runtime.start(id)?;
            println!("task {id} started");
        }
        TaskCommand::Pause { id } => {
            runtime.pause(id)?;
            println!("task {id} paused");
        }
        TaskCommand::Resume { id } => {
            runtime.resume(id)?;
            println!("task {id} resumed");
        }
        TaskCommand::Report { id, finding } => {
            if let Some(finding) = finding {
                let target = runtime
                    .workspace
                    .read()
                    .finding_target(id, finding)
                    .context("select a standalone finding from this task")?;
                runtime.export_finding_report(target)?;
                println!("exported reports/{}", target.filename());
            } else {
                let target = runtime
                    .workspace
                    .read()
                    .task_target(id)
                    .context("select a task with a current company before exporting")?;
                runtime.export_report(target)?;
                println!("exported reports/{id}.md");
            }
        }
        TaskCommand::Approvals {
            task,
            pending,
            history,
        } => {
            let workspace = runtime.workspace.read();
            let holds = workspace.waiting_questions();
            for approval in workspace.approvals.values().filter(|a| {
                task.is_none_or(|id| id == a.task_id)
                    && (!pending || a.is_pending())
                    && (!history || !a.is_pending())
            }) {
                let content = if !approval.is_pending() {
                    "-"
                } else if !approval.can_review(&holds) {
                    "read only: unmatched hold"
                } else {
                    approval.review_text().unwrap_or("input withheld")
                };
                // the risk is scored again from what the request holds.
                println!(
                    "{}\t{}\t{}\t{}\t{}\t{}\t{}",
                    approval.id,
                    approval.decision.label(),
                    approval.review_subject(),
                    approval.risk_report().line(),
                    content,
                    approval.task_id,
                    approval.review_actor()
                );
            }
        }
        TaskCommand::Approve { id, deny, answer } => {
            let approval = runtime.approval(id).context("unknown approval")?;
            let decided = runtime
                .decide_reviewed(approval.review(), !deny, answer.as_deref())
                .map_err(|error| anyhow::anyhow!("{error}"))?;
            println!("approval {id} {}", decided.decision.label());
            if let Some(node_id) = decided.node_id
                && !deny
            {
                println!("intent {node_id} returned to the frontier");
            }
        }
        TaskCommand::Rules => {
            for (index, rule) in runtime.intercept_rules().iter().enumerate() {
                println!("{}\t{:?}\t{}", index, rule.effect, rule.expression);
            }
        }
        TaskCommand::Posture => {
            // an inconsistent read is an error, never a safe-looking zero.
            let posture = runtime.target_gate_posture()?;
            println!("{}", posture.summary());
            println!(
                "ungated unfinished {}\topt out by choice {}\tturbo unfinished {}",
                posture.ungated_unfinished_tasks,
                posture.explicit_opt_out_tasks,
                posture.turbo_unfinished_tasks
            );
        }
        TaskCommand::Turbo { task_id, on, off } => {
            if on == off {
                bail!("pass --on or --off");
            }
            let review = runtime
                .task(task_id)
                .and_then(|task| runtime.workspace.read().task_review(task.id))
                .ok_or_else(|| anyhow::anyhow!("unknown task"))?;
            runtime.set_turbo(review, on)?;
            println!(
                "turbo mode {} for task {task_id}{}",
                if on { "on" } else { "off" },
                if on {
                    ". requests of the task are accepted without an operator, except those marked for one"
                } else {
                    ". requests of the task wait for an operator again"
                }
            );
        }
        TaskCommand::Gate { task_id, on, off } => {
            if on == off {
                bail!("pass --on or --off");
            }
            let review = runtime
                .task(task_id)
                .and_then(|task| runtime.workspace.read().task_review(task.id))
                .ok_or_else(|| anyhow::anyhow!("unknown task"))?;
            runtime.set_target_gate(review, on)?;
            println!(
                "target gate {} for task {task_id}{}",
                if on { "on" } else { "off" },
                if on {
                    ""
                } else {
                    ". a host that no scope rule names may now be reached without a request"
                }
            );
        }
        TaskCommand::Coverage { task_id } => {
            let ledger = runtime
                .coverage_ledger(task_id)
                .ok_or_else(|| anyhow::anyhow!("unknown task"))?;
            println!("{}", ledger.summary());
            println!("{}", ledger.completeness.caveat);
            let mut counts: Vec<(&str, usize)> = Vec::new();
            for (outcome, count) in ledger.by_outcome() {
                counts.push((outcome, count));
            }
            if counts.is_empty() {
                println!("verdicts: none");
            } else {
                println!(
                    "verdicts: {}",
                    counts
                        .iter()
                        .map(|(outcome, count)| format!("{outcome} {count}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            println!(
                "findings: {}",
                ledger.findings_by_asset.values().sum::<usize>()
            );
            // each open item names its asset.
            for gap in &ledger.gaps {
                let value = runtime
                    .asset(gap.asset_id)
                    .map(|asset| asset.value)
                    .unwrap_or_default();
                println!("{}\t{}", gap.kind, value);
            }
        }
        TaskCommand::Outcome { task_id } => {
            let outcome = runtime
                .outcome(task_id)
                .ok_or_else(|| anyhow::anyhow!("this task has not settled"))?;
            println!("{}", outcome.summary());
            let summary = outcome.closing.summary.trim();
            if !summary.is_empty() {
                println!("closing summary: {summary}");
            }
            for lesson in &outcome.closing.lessons {
                println!("lesson: {}", lesson.trim());
            }
        }
        TaskCommand::Replay {
            traffic_id,
            method,
            url,
            headers,
            body,
            apply_rules,
        } => {
            // with no edit, the exchange is sent as it was recorded. the rewrite
            // flag counts as an edit: it is refused, never ignored.
            let edited = if method.is_none()
                && url.is_none()
                && headers.is_empty()
                && body.is_none()
                && !apply_rules
            {
                None
            } else {
                let mut parsed = Vec::new();
                for header in &headers {
                    let Some((name, value)) = header.split_once(':') else {
                        bail!("write a header as 'name: value'");
                    };
                    if name.trim().is_empty() {
                        bail!("a header needs a name");
                    }
                    parsed.push(acedia_runtime::ReplayHeader {
                        name: name.trim().to_owned(),
                        value: value.trim().to_owned(),
                    });
                }
                let runtime = runtime.clone();
                let stored = runtime
                    .exchange(traffic_id)
                    .ok_or_else(|| anyhow::anyhow!("unknown exchange"))?;
                Some(acedia_runtime::ReplayRequest {
                    method: method.unwrap_or(stored.method),
                    url: url.unwrap_or(stored.url),
                    headers: parsed,
                    body: body
                        .map(String::into_bytes)
                        .unwrap_or(stored.request_body.bytes),
                    apply_rules,
                })
            };
            let replayed = tokio::runtime::Runtime::new()?
                .block_on(runtime.replay_traffic(traffic_id, edited))?;
            println!(
                "replayed {}\tstatus {}\t{} bytes",
                replayed.id,
                replayed
                    .response_status
                    .map_or_else(|| "none".to_owned(), |s| s.to_string()),
                replayed.response_body.bytes.len()
            );
        }
        TaskCommand::Allow { argv } => {
            // every word is checked and a denylisted program is refused with
            // its reason. the words are stored as typed: a rule matches the
            // exact words of a command.
            let words = runtime.allow_words(&argv)?;
            println!("always allowed {}", words.join(" "));
        }
    }
    Ok(())
}

/// the execution backend and the nuclei configuration of this home.
fn run_settings(runtime: AppRuntime, command: SettingsCommand) -> Result<()> {
    match command {
        SettingsCommand::Show => {
            println!("execution\t{}", runtime.execution_choice().label());
            match runtime.nuclei_config() {
                Some(config) => println!(
                    "nuclei\t{}\t{}",
                    config.program.display(),
                    config.templates.display()
                ),
                None => println!("nuclei\tnot configured"),
            }
            println!("noise\t{}", runtime.noise().label());
            println!(
                "judge\t{}",
                runtime.judge().unwrap_or_else(|| {
                    "none. a command no rule decides waits for an operator".to_owned()
                })
            );
            println!(
                "telemetry\t{}",
                if runtime.context_telemetry() {
                    "on"
                } else {
                    "off"
                }
            );
            let policy = runtime.breaker_policy();
            println!(
                "breakers\tsoft trip {}\tcooldown {}",
                match policy.soft_trip {
                    0 => "3 (default)".to_owned(),
                    other => other.to_string(),
                },
                policy
                    .cooldown_secs
                    .map_or("1m, 5m, 30m".to_owned(), |secs| { format!("{secs}s") })
            );
        }
        SettingsCommand::Noise { profile } => {
            let named = acedia_runtime::NoiseProfile::named(&profile).ok_or_else(|| {
                anyhow::anyhow!("the profile is off, quiet, balanced or aggressive")
            })?;
            runtime.set_noise(named)?;
            println!(
                "noise\t{}",
                match named {
                    acedia_runtime::NoiseProfile::Off => "off. no request waits".to_owned(),
                    acedia_runtime::NoiseProfile::Quiet =>
                        "quiet. two requests a second to a host".to_owned(),
                    acedia_runtime::NoiseProfile::Balanced =>
                        "balanced. five requests a second to a host".to_owned(),
                    acedia_runtime::NoiseProfile::Aggressive =>
                        "aggressive. twenty requests a second to a host".to_owned(),
                }
            );
        }
        SettingsCommand::Judge { profile, off } => {
            let named = match (&profile, off) {
                (Some(profile), false) => Some(profile.clone()),
                (None, true) => None,
                _ => bail!("pass --profile <id> or --off"),
            };
            runtime.set_judge(named.clone())?;
            println!("judge\t{}", named.unwrap_or_else(|| "none".to_owned()));
        }
        SettingsCommand::Telemetry { on, off } => {
            if on == off {
                bail!("pass --on or --off");
            }
            runtime.set_context_telemetry(on)?;
            println!("telemetry\t{}", if on { "on" } else { "off" });
        }
        SettingsCommand::Breakers {
            soft_trip,
            cooldown_secs,
        } => {
            // an omitted option keeps its stored value.
            let current = runtime.breaker_policy();
            let setting = acedia_runtime::BreakerSetting {
                soft_trip: soft_trip.unwrap_or(current.soft_trip),
                cooldown_secs: if cooldown_secs.is_some() {
                    cooldown_secs
                } else {
                    current.cooldown_secs
                },
            };
            runtime.set_breaker_policy(setting)?;
            println!(
                "breakers\tsoft trip {}\tcooldown {}",
                match setting.soft_trip {
                    0 => "3 (default)".to_owned(),
                    other => other.to_string(),
                },
                setting
                    .cooldown_secs
                    .map_or("1m, 5m, 30m".to_owned(), |secs| { format!("{secs}s") })
            );
        }
        SettingsCommand::Execution { local_development } => {
            let choice = if local_development {
                acedia_runtime::ExecutionChoice::LocalDevelopment
            } else {
                acedia_runtime::ExecutionChoice::Disabled
            };
            runtime.select_execution(choice)?;
            println!("execution backend {}", choice.label());
        }
        SettingsCommand::Nuclei {
            program,
            templates,
            rate_limit,
            concurrency,
            detect,
            clear,
        } => {
            if detect {
                let mut config = runtime.detect_nuclei()?;
                if rate_limit != config.rate_limit || concurrency != config.concurrency {
                    config.rate_limit = rate_limit;
                    config.concurrency = concurrency;
                    runtime.set_nuclei_config(Some(config.clone()))?;
                }
                println!(
                    "nuclei detected\t{}\t{}\t{} req/s\t{} concurrent",
                    config.program.display(),
                    config.templates.display(),
                    config.rate_limit,
                    config.concurrency
                );
            } else {
                let config = if clear {
                    None
                } else {
                    let (Some(program), Some(templates)) = (program, templates) else {
                        bail!("pass both --program and --templates, --detect, or --clear");
                    };
                    Some(acedia_runtime::NucleiConfig {
                        program,
                        templates,
                        rate_limit,
                        concurrency,
                    })
                };
                runtime.set_nuclei_config(config.clone())?;
                println!(
                    "nuclei {}",
                    config.map_or("cleared".to_owned(), |config| {
                        config.program.display().to_string()
                    })
                );
            }
        }
    }
    Ok(())
}

/// the rewrite rules of the recording proxy. an enabled rule that fails
/// validation is refused as a whole.
fn run_rewrite(runtime: AppRuntime, command: RewriteCommand) -> Result<()> {
    match command {
        RewriteCommand::List => {
            for rule in runtime.rewrite_rules() {
                println!(
                    "{}\t{}\t{}\t{}\t{}",
                    rule.id,
                    if rule.enabled { "enabled" } else { "disabled" },
                    rule.phase.label(),
                    rule.priority,
                    rule.name
                );
            }
        }
        RewriteCommand::Import { path } => {
            let text = std::fs::read_to_string(&path)
                .with_context(|| format!("cannot read {}", path.display()))?;
            let rules: Vec<acedia_runtime::RewriteRule> = serde_json::from_str(&text)
                .with_context(|| format!("{} is not a json array of rules", path.display()))?;
            runtime.set_rewrite_rules(rules)?;
            println!("stored {} rewrite rules", runtime.rewrite_rules().len());
        }
        RewriteCommand::Remove { id } => {
            let rules: Vec<_> = runtime
                .rewrite_rules()
                .into_iter()
                .filter(|rule| rule.id != id)
                .collect();
            runtime.set_rewrite_rules(rules)?;
            println!("removed rewrite rule {id}");
        }
        RewriteCommand::Clear => {
            runtime.set_rewrite_rules(Vec::new())?;
            println!("removed every rewrite rule");
        }
    }
    Ok(())
}

/// recorded exchanges without sealed or masked header values.
fn run_traffic(runtime: AppRuntime, command: TrafficCommand) -> Result<()> {
    let Some(traffic) = runtime.runtime().traffic.as_ref() else {
        bail!("traffic capture is not configured");
    };
    if let TrafficCommand::Diff {
        baseline,
        comparison,
    } = &command
    {
        let diff = traffic.diff_identity(*baseline, *comparison)?;
        println!("{}", serde_json::to_string_pretty(&diff)?);
        return Ok(());
    }
    if let TrafficCommand::Messages {
        id,
        direction,
        offset,
        limit,
    } = &command
    {
        let Some((count, kind)) = traffic.stream_info(*id) else {
            anyhow::bail!("{id} is not a recorded stream");
        };
        let direction = direction
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty());
        if let Some(value) = direction
            && !matches!(value, "c2s" | "s2c")
        {
            anyhow::bail!("direction must be c2s or s2c");
        }
        let page = traffic.stream_messages(*id, direction, *offset, *limit);
        println!("{kind} stream {id}: {count} rows");
        for message in page.items {
            let label = match message.kind_label() {
                "event" => format!("event {}", message.event),
                other => other.to_owned(),
            };
            let blob = message
                .blob
                .as_ref()
                .map(|digest| format!(" @blob sha256:{digest}"))
                .unwrap_or_default();
            let cut = if message.truncated { ", truncated" } else { "" };
            println!(
                "{}\t{}\t{}\t{} bytes{}{}\t{}",
                message.seq,
                message.direction,
                label,
                message.size,
                cut,
                blob,
                message.tool_preview().replace('\n', " ")
            );
        }
        return Ok(());
    }
    if let TrafficCommand::ImportHar {
        path,
        max_entries,
        max_bytes,
    } = &command
    {
        let defaults = HarImportOptions::default();
        let result = runtime.import_har(
            path,
            HarImportOptions {
                max_entries: max_entries.unwrap_or(defaults.max_entries),
                max_total_bytes: max_bytes.unwrap_or(defaults.max_total_bytes),
            },
        )?;
        println!(
            "imported {}, skipped {}, failed {}{}",
            result.imported,
            result.skipped,
            result.failed,
            if result.truncated { ", truncated" } else { "" }
        );
        for error in result.errors {
            println!("entry {}: {}: {}", error.index, error.url, error.reason);
        }
        return Ok(());
    }
    if let TrafficCommand::ExportArchive { dir, hosts, task } = &command {
        let export = runtime.export_traffic_archive(hosts, *task, dir)?;
        println!(
            "archived {} of {} exchanges to {}{}",
            export.exported,
            export.total_matched,
            dir.display(),
            if export.truncated {
                format!(", truncated by {}", export.truncated_reason)
            } else {
                String::new()
            }
        );
        return Ok(());
    }
    if let TrafficCommand::ImportArchive { dir } = &command {
        let imported = runtime.import_traffic_archive(dir)?;
        println!(
            "restored {} exchanges, {} already held{}",
            imported.imported,
            imported.skipped,
            if imported.failed > 0 {
                format!(", {} failed", imported.failed)
            } else {
                String::new()
            }
        );
        for error in imported.errors {
            println!("failed: {error}");
        }
        return Ok(());
    }
    if let TrafficCommand::ExportHar { path, task } = &command {
        let meta = runtime.export_har(path, *task, HarExportOptions::default())?;
        println!(
            "exported {} of {} exchanges{}",
            meta.exported,
            meta.total_matched,
            if meta.truncated {
                format!(", truncated by {}", meta.truncated_reason)
            } else {
                String::new()
            }
        );
        return Ok(());
    }
    let (limit, task, streams_only) = match command {
        TrafficCommand::Streams { limit, task } => (limit, task, true),
        TrafficCommand::List { limit, task } => (limit, task, false),
        // the transfer and message commands returned above.
        TrafficCommand::ImportHar { .. }
        | TrafficCommand::ExportHar { .. }
        | TrafficCommand::ExportArchive { .. }
        | TrafficCommand::ImportArchive { .. }
        | TrafficCommand::Messages { .. }
        | TrafficCommand::Diff { .. } => return Ok(()),
    };
    let mut shown = 0;
    if streams_only {
        for stream in traffic.streams() {
            if task.is_some_and(|task| stream.task_id != Some(task)) {
                continue;
            }
            let outcome = stream
                .denial
                .clone()
                .map(|denial| format!("denied {denial}"))
                .unwrap_or_else(|| {
                    format!(
                        "{} bytes up, {} bytes down{}",
                        stream.client_to_server_bytes,
                        stream.server_to_client_bytes,
                        if stream.truncated { ", truncated" } else { "" }
                    )
                });
            println!(
                "{}\t{}\t{}:{}\t{}",
                stream.id,
                stream
                    .task_id
                    .map(|id| id.to_string())
                    .unwrap_or_else(|| "-".into()),
                stream.host,
                stream.port,
                outcome
            );
            shown += 1;
            if shown >= limit.max(1) {
                break;
            }
        }
        return Ok(());
    }
    for exchange in traffic.list() {
        if task.is_some_and(|task| exchange.task_id != Some(task)) {
            continue;
        }
        let denied = exchange
            .labels
            .get("denied")
            .map(|reason| format!("\tdenied {reason}"))
            .unwrap_or_default();
        println!(
            "{}\t{}\t{}\t{}\t{}\t{} bytes{}",
            exchange.id,
            exchange.created_at,
            exchange.method,
            exchange.url,
            exchange
                .response_status
                .map(|s| s.to_string())
                .unwrap_or_else(|| "-".into()),
            exchange.response_body.original_len,
            denied
        );
        shown += 1;
        if shown >= limit.max(1) {
            break;
        }
    }
    Ok(())
}

/// the recording proxy in the foreground. other processes reach it through
/// the stored listener address; enter stops it.
fn run_capture(runtime: AppRuntime, command: CaptureCommand) -> Result<()> {
    match command {
        CaptureCommand::Status => match runtime.capture_address() {
            Some(address) => {
                println!("capture proxy listens on {address}");
                if let Some(socks) = runtime.socks5_address() {
                    println!("socks5 listener listens on {socks}");
                    if runtime.udp_enabled() {
                        println!("udp associate is enabled");
                    }
                }
            }
            None => bail!("capture is not running"),
        },
        CaptureCommand::Run {
            listen,
            socks5,
            udp,
        } => {
            if udp {
                runtime.set_udp_enabled(true)?;
            }
            let listener: std::net::SocketAddr = listen
                .parse()
                .with_context(|| format!("{listen} is not a socket address"))?;
            let socks: Option<std::net::SocketAddr> = socks5
                .map(|address| address.parse())
                .transpose()
                .with_context(|| "the socks5 listener must be a socket address")?;
            let address = runtime.start_capture(listener, socks)?;
            println!("recording proxy listens on {address}; press enter to stop");
            if let Some(socks) = runtime.socks5_address() {
                println!("socks5 listener listens on {socks}");
                if runtime.udp_enabled() {
                    println!("udp associate is enabled");
                }
            }
            for task in runtime.workspace.read().tasks.values() {
                if task.phase == acedia_core::TaskPhase::Running
                    && let Ok(url) = runtime.proxy_url(task.id)
                {
                    println!("task {} proxy {url}", task.id);
                    if let Ok(socks) = runtime.socks_url(task.id) {
                        println!("task {} socks5 {socks}", task.id);
                    }
                }
            }
            let mut line = String::new();
            let _ = std::io::stdin().read_line(&mut line);
            runtime.stop_capture()?;
            println!("recording proxy stopped");
        }
    }
    Ok(())
}

fn main() -> Result<std::process::ExitCode> {
    use std::process::ExitCode;
    // Only the desktop accepts rune flags. A file named `--snap` after `--`
    // in a verification command is an archive path, not a render request.
    let first = std::env::args_os().nth(1);
    let first = first.as_deref().and_then(std::ffi::OsStr::to_str);
    if first == Some("ui")
        || (first.is_some_and(|s| s.starts_with('-') && !s.starts_with("--home"))
            && std::env::args_os()
                .skip(1)
                .take_while(|arg| arg != "--")
                .any(|arg| {
                    matches!(
                        arg.to_str(),
                        Some("--snap" | "--frames" | "--tree" | "--motion")
                    )
                }))
    {
        acedia_cli_ui::run_desktop();
        return Ok(ExitCode::SUCCESS);
    }
    let cli = Cli::parse();
    let Some(command) = cli.command.clone() else {
        acedia_cli_ui::run_desktop();
        return Ok(ExitCode::SUCCESS);
    };
    match command {
        Command::Ui { .. } => acedia_cli_ui::run_desktop(),
        Command::Citations(options) => options.run()?,
        Command::Llm(command) => {
            let database = open_database(&cli)?;
            run_llm(cli, database, command)?;
        }

        Command::Task(command) => run_task(open_runtime(&cli)?, command)?,
        Command::Capture(command) => run_capture(open_runtime(&cli)?, command)?,
        Command::Traffic(command) => run_traffic(open_runtime(&cli)?, command)?,
        Command::Assets(command) => run_assets(open_runtime(&cli)?, command)?,
        Command::Rewrite(command) => run_rewrite(open_runtime(&cli)?, command)?,
        Command::Settings(command) => run_settings(open_runtime(&cli)?, command)?,
        Command::Activity {
            task,
            worker,
            intent,
            before,
            after,
            limit,
        } => {
            use acedia_core::store::PageDirection;
            let direction = match (before, after) {
                (Some(cursor), _) => PageDirection::Before(cursor),
                (_, Some(cursor)) => PageDirection::After(cursor),
                _ => PageDirection::Latest,
            };
            let reader = Database::open_activity_reader(&data_home(&cli).join("acedia.db"))
                .map_err(|_| anyhow::anyhow!("cannot open current activity history read-only"))?;
            let page = reader
                .activity_page(task, intent, worker.as_deref(), direction, limit)
                .map_err(|_| {
                    anyhow::anyhow!("cannot read activity page; check the cursor and database")
                })?;
            println!("{}", serde_json::to_string(&page)?);
        }
        Command::Evidence(EvidenceCommand::Verify(options)) => {
            return Ok(options.run(std::io::stdout().lock())?);
        }
        Command::Evidence(command) => {
            // offline checks must not initialize a database, ca, runtime or provider.
            let home = data_home(&cli);
            let secrets = acedia_core::SecretBox::load_existing(&home.join("keys"))?;
            let store = acedia_core::EvidenceStore::open_existing(home.join("evidence"), secrets)?;
            let report = if matches!(command, EvidenceCommand::Collect) {
                store.collect_unindexed()?
            } else {
                store.check()?
            };
            println!("{}", serde_json::to_string(&report)?);
        }
    }
    Ok(ExitCode::SUCCESS)
}
