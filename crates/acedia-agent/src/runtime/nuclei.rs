#![forbid(unsafe_code)]
//! the nuclei stage of a task. one bounded scan covers every in-scope target
//! of a batch, its requests pass through the task's recording proxy, and the
//! matches enter the same scope-checked ingest as any other scanner output.
//!
//! what keeps a repeated scan cheap and focused:
//! - targets are normalized to lowercase, stripped of fragments and default
//!   ports (`:80` / `:443`), and deduplicated, so one process covers a batch
//!   instead of one process per target;
//! - severity and tag lists are sorted and deduplicated before building the
//!   memo key, so equivalent selections share the one-day scan memo;
//! - rate limit and concurrency are coupled to the active noise profile so
//!   nuclei stays within the proxy bucket instead of stalling behind it, and
//!   fast-fail flags (`-bs`, `-mhe`, `-timeout`, `-retries`) bound dead hosts;
//! - two-phase presets (`mode: "tech"` for fast fingerprinting, then
//!   `mode: "targeted"` or `auto_tags: true`) derive template tags from the
//!   task's recorded facts, assets and response headers instead of running the
//!   entire template corpus blindly;
//! - matches are deduplicated and ordered by severity, newly discovered
//!   in-scope endpoint paths feed back into the company asset graph, and a
//!   clean target gets a `no_issue_found` coverage entry.
//!
//! a scanner match is third-party intelligence. nothing here reports a
//! finding: the worker still has to prove a match with a recorded request.

use super::exec::task_of;
use super::graph::text;
use super::ingest;
use super::{HandlerOutput, NucleiConfig, ToolContext, ToolError, ToolRuntime};
use acedia_core::guard::{GateDecision, evaluate_scope, scope_host};
use acedia_core::model::{
    Asset, AssetKind, CoverageEntry, CoverageOutcome, EdgeKind, ExplorationNode, NodeKind,
    Workspace, now,
};
use acedia_core::{Id, Task};
use acedia_net::{ExecutionRequest, NoiseProfile, TrafficBook};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::Duration;

const MAX_TARGETS: usize = 64;
const MAX_TARGET_CHARS: usize = 2048;
const MAX_OUTPUT: u64 = 64 * 1024 * 1024;
/// a completed scan covers a target for one day.
const MEMO_SECS: i64 = 24 * 60 * 60;
const SCAN_TITLE: &str = "nuclei scan: ";
/// dos and fuzz templates have no place in an unattended scan.
const EXCLUDED_TAGS: &str = "dos,fuzz";
const MAX_DERIVED_TAGS: usize = 12;
const MAX_VERIFY_NEXT: usize = 8;
/// fast-fail nuclei flags to prevent dead or tarpit hosts from wasting the scan window.
const MAX_HOST_ERRORS: &str = "20";
const REQUEST_TIMEOUT_SECS: &str = "5";
const REQUEST_RETRIES: &str = "1";

/// curated lowercase stack/service indicators mapped to nuclei template tags.
/// matched on ascii token boundaries against observed task facts, assets and
/// recorded response headers.
const TECH_SIGNATURES: &[(&str, &str)] = &[
    ("nginx", "nginx"),
    ("apache", "apache"),
    ("httpd", "apache"),
    ("iis", "iis"),
    ("microsoft-iis", "iis"),
    ("tomcat", "tomcat"),
    ("jetty", "jetty"),
    ("caddy", "caddy"),
    ("envoy", "envoy"),
    ("haproxy", "haproxy"),
    ("openresty", "openresty"),
    ("wordpress", "wordpress"),
    ("wp-content", "wordpress"),
    ("wp-login", "wordpress"),
    ("drupal", "drupal"),
    ("joomla", "joomla"),
    ("jenkins", "jenkins"),
    ("gitlab", "gitlab"),
    ("grafana", "grafana"),
    ("kibana", "kibana"),
    ("prometheus", "prometheus"),
    ("spring", "springboot"),
    ("springboot", "springboot"),
    ("actuator", "springboot"),
    ("django", "django"),
    ("flask", "flask"),
    ("werkzeug", "flask"),
    ("rails", "rails"),
    ("laravel", "laravel"),
    ("symfony", "symfony"),
    ("php", "php"),
    ("express", "nodejs"),
    ("nodejs", "nodejs"),
    ("next.js", "nextjs"),
    ("nextjs", "nextjs"),
    ("graphql", "graphql"),
    ("swagger", "swagger"),
    ("openapi", "openapi"),
    ("jwt", "jwt"),
    ("oauth", "oauth"),
    ("cors", "cors"),
    ("redis", "redis"),
    ("postgres", "postgres"),
    ("postgresql", "postgres"),
    ("mysql", "mysql"),
    ("mongodb", "mongodb"),
    ("elasticsearch", "elasticsearch"),
    ("minio", "minio"),
    ("kubernetes", "kubernetes"),
    ("k8s", "kubernetes"),
    ("docker", "docker"),
    ("consul", "consul"),
    ("vault", "vault"),
    ("keycloak", "keycloak"),
    ("jira", "jira"),
    ("confluence", "confluence"),
    ("sonarqube", "sonarqube"),
    ("harbor", "harbor"),
    ("argocd", "argocd"),
    ("s3", "s3"),
];

const FINGERPRINT_HEADERS: &[&str] = &[
    "server",
    "x-powered-by",
    "x-generator",
    "via",
    "x-aspnet-version",
    "x-drupal-cache",
    "x-runtime",
    "x-jenkins",
];

/// the capabilities a network scanner needs, checked before any target is
/// read. each missing one is named; none is implied by the others.
fn prepared(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    noise: NoiseProfile,
) -> Result<(NucleiConfig, PathBuf, String), ToolError> {
    match runtime.execution() {
        acedia_net::ExecutionBackend::Disabled => {
            return Err(ToolError::Capability(
                "agent execution is disabled until the operator selects an execution backend"
                    .into(),
            ));
        }
        // the bubblewrap backend has no network namespace that reaches only
        // the recording proxy, so a scanner there could not reach any target.
        acedia_net::ExecutionBackend::Bubblewrap { .. } => {
            return Err(ToolError::Capability(
                "a network scanner needs the local development backend".into(),
            ));
        }
        acedia_net::ExecutionBackend::LocalDevelopmentOnly => {}
    }
    if runtime.traffic.is_none() {
        return Err(ToolError::Capability("traffic capture".into()));
    }
    let config = runtime.nuclei_config().ok_or_else(|| {
        ToolError::Capability(
            "nuclei is not configured; the operator must name the installed program and templates"
                .into(),
        )
    })?;
    config.validate().map_err(ToolError::Capability)?;
    let cwd = super::exec::task_dir(runtime, ctx)?;
    let proxy = runtime
        .proxy_link
        .as_ref()
        .and_then(|link| {
            if noise == NoiseProfile::Off {
                link.url_for(ctx.task_id)
            } else {
                link.paced_url_for(ctx.task_id)
                    .or_else(|| link.url_for(ctx.task_id))
            }
        })
        .ok_or_else(|| {
            ToolError::Capability(
                "capture is not running; start the recording proxy before a network scanner".into(),
            )
        })?;
    Ok((config, cwd, proxy))
}

/// strips default ports (`:80` on http, `:443` on https) so equivalent URLs
/// deduplicate cleanly and share the 24-hour memo.
fn strip_default_port(target: &str) -> String {
    let Some((scheme, rest)) = target.split_once("://") else {
        return target.to_owned();
    };
    let default_suffix = match scheme {
        "http" => ":80",
        "https" => ":443",
        _ => return target.to_owned(),
    };
    let split = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(split);
    if let Some(stripped) = authority.strip_suffix(default_suffix)
        && !stripped.is_empty()
    {
        return format!("{scheme}://{stripped}{tail}");
    }
    target.to_owned()
}

/// one scan target: an http or https url, or a bare host or host:port.
/// credentials, paths without a scheme, other schemes and whitespace are
/// refused rather than silently rewritten.
fn normalize_target(raw: &str) -> Result<String, ToolError> {
    let raw = raw.trim().to_lowercase();
    let target = raw
        .split_once('#')
        .map_or(raw.as_str(), |(before, _)| before);
    if target.is_empty() {
        return Err(ToolError::InvalidInput(
            "a scan target must not be empty".into(),
        ));
    }
    if target.len() > MAX_TARGET_CHARS
        || target
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
    {
        return Err(ToolError::InvalidInput(
            "each scan target is one url or host of at most 2048 characters".into(),
        ));
    }
    if target.contains('@') {
        return Err(ToolError::InvalidInput(
            "scan targets may not carry credentials; seal them with save_task_credential".into(),
        ));
    }
    match target.split_once("://") {
        Some(("http" | "https", _)) => {}
        Some(_) => {
            return Err(ToolError::InvalidInput(
                "scan targets use http or https".into(),
            ));
        }
        None if target.contains('/') => {
            return Err(ToolError::InvalidInput(
                "a scan target with a path needs its http or https scheme".into(),
            ));
        }
        None => {}
    }
    let normalized = strip_default_port(target);
    let host = scope_host(&normalized)
        .filter(|host| !host.is_empty())
        .ok_or_else(|| ToolError::InvalidInput("a scan target must name a host".into()))?;
    // management and metadata addresses are never contacted, whatever a
    // scope rule says. the proxy refuses them again at dial time.
    // loopback and private ranges stay allowed by an explicit scope rule.
    if host
        .parse::<std::net::IpAddr>()
        .is_ok_and(acedia_net::egress::forbidden_management_ip)
    {
        return Err(ToolError::Denied(
            "management and metadata addresses are never scanned".into(),
        ));
    }
    Ok(normalized)
}

/// targets the operator declared or an earlier observation recorded for
/// this task's company. they are candidates only: scope is checked next.
fn company_assets(workspace: &Workspace, task: &Task) -> Vec<String> {
    workspace
        .assets
        .values()
        .filter(|asset| asset.company_id == task.company_id)
        .map(|asset| asset.value.clone())
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScanMode {
    Custom,
    Tech,
    Targeted,
}

impl ScanMode {
    fn parse(args: &Value) -> Result<Self, ToolError> {
        match text(args, "mode") {
            None | Some("custom") => Ok(Self::Custom),
            Some("tech") => Ok(Self::Tech),
            Some("targeted") => Ok(Self::Targeted),
            Some(_) => Err(ToolError::InvalidInput(
                "mode must be tech, targeted or custom".into(),
            )),
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Custom => "custom",
            Self::Tech => "tech",
            Self::Targeted => "targeted",
        }
    }
}

struct Selection {
    severity: Option<String>,
    tags: Option<String>,
}

impl Selection {
    /// a comma list of lowercase words: it becomes one literal argument, so
    /// nothing but letters, digits, commas, dashes and underscores passes.
    /// tokens are sorted and deduplicated so equivalent lists share one memo.
    fn parse(args: &Value, key: &str, max_len: usize) -> Result<Option<Vec<String>>, ToolError> {
        let Some(value) = text(args, key) else {
            return Ok(None);
        };
        let valid = value.len() <= max_len
            && value
                .chars()
                .next()
                .is_some_and(|character| character.is_ascii_alphanumeric())
            && value.chars().all(|character| {
                character.is_ascii_lowercase()
                    || character.is_ascii_digit()
                    || matches!(character, ',' | '-' | '_')
            })
            && !value.starts_with(',')
            && !value.ends_with(',')
            && !value.contains(",,");
        if !valid {
            return Err(ToolError::InvalidInput(format!(
                "{key} is a comma list of lowercase template words"
            )));
        }
        let mut tokens: Vec<String> = value
            .split(',')
            .filter(|part| !part.is_empty())
            .map(str::to_owned)
            .collect();
        if tokens
            .iter()
            .any(|token| !token.starts_with(|c: char| c.is_ascii_alphanumeric()))
        {
            return Err(ToolError::InvalidInput(format!(
                "{key} is a comma list of lowercase template words"
            )));
        }
        tokens.sort();
        tokens.dedup();
        Ok(Some(tokens))
    }

    fn join(tokens: Option<Vec<String>>) -> Option<String> {
        tokens.filter(|list| !list.is_empty()).map(|mut list| {
            list.sort();
            list.dedup();
            list.join(",")
        })
    }

    /// the memo key: targets scanned with another selection are not covered
    /// by an earlier scan.
    fn label(&self) -> String {
        format!(
            "severity:{};tags:{}",
            self.severity.as_deref().unwrap_or("-"),
            self.tags.as_deref().unwrap_or("-")
        )
    }
}

fn is_token_present(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let nlen = needle.len();
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(needle) {
        let abs = start + pos;
        let before_ok = abs == 0 || !bytes[abs - 1].is_ascii_alphanumeric();
        let after = abs + nlen;
        let after_ok = after >= bytes.len() || !bytes[after].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

/// derives safe nuclei template tags from this task's observed facts,
/// company assets, and recorded response headers on the target hosts.
fn derive_tech_tags(
    workspace: &Workspace,
    traffic: Option<&TrafficBook>,
    task: &Task,
    targets: &[String],
) -> Vec<String> {
    let target_hosts: BTreeSet<String> = targets.iter().filter_map(|t| scope_host(t)).collect();
    let mut corpus = String::new();
    for node in workspace
        .nodes
        .values()
        .filter(|node| node.task_id == task.id && node.kind == NodeKind::Fact)
        .take(256)
    {
        corpus.push(' ');
        corpus.push_str(&node.title.to_lowercase());
        corpus.push(' ');
        let body_snippet: String = node.body.chars().take(1024).collect();
        corpus.push_str(&body_snippet.to_lowercase());
    }
    for asset in workspace
        .assets
        .values()
        .filter(|asset| asset.company_id == task.company_id)
        .take(256)
    {
        let host_matches = target_hosts.is_empty()
            || scope_host(&asset.value).is_some_and(|h| target_hosts.contains(&h));
        if host_matches {
            corpus.push(' ');
            corpus.push_str(&asset.value.to_lowercase());
            for (k, v) in &asset.attributes {
                corpus.push(' ');
                corpus.push_str(&k.to_lowercase());
                corpus.push(' ');
                corpus.push_str(&v.to_lowercase());
            }
        }
    }
    if let Some(book) = traffic {
        for summary in book.recent_summaries(task.id).into_iter().take(100) {
            if let Some(exchange) = book.get(summary.id) {
                if !target_hosts.is_empty()
                    && !scope_host(&exchange.url).is_some_and(|h| target_hosts.contains(&h))
                {
                    continue;
                }
                for (name, value) in &exchange.response_headers {
                    let lower_name = name.to_ascii_lowercase();
                    if FINGERPRINT_HEADERS.contains(&lower_name.as_str()) {
                        corpus.push(' ');
                        corpus.push_str(&value.to_lowercase());
                    }
                }
            }
        }
    }
    let mut derived = BTreeSet::new();
    for &(indicator, tag) in TECH_SIGNATURES {
        if derived.len() >= MAX_DERIVED_TAGS {
            break;
        }
        if is_token_present(&corpus, indicator) {
            derived.insert(tag.to_owned());
        }
    }
    derived.into_iter().collect()
}

/// targets of completed scans, with the time each was last covered.
fn scan_memo(workspace: &Workspace, task: Id) -> BTreeMap<(String, String), i64> {
    let mut memo = BTreeMap::new();
    for node in workspace
        .nodes
        .values()
        .filter(|node| node.task_id == task && node.kind == NodeKind::Fact)
        .filter(|node| node.title.starts_with(SCAN_TITLE) && node.body.len() <= 256 * 1024)
        .take(512)
    {
        let Ok(fields) = serde_json::from_str::<BTreeMap<String, Value>>(&node.body) else {
            continue;
        };
        if fields.get("complete").and_then(Value::as_bool) != Some(true) {
            continue;
        }
        let (Some(selection), Some(targets)) = (
            fields.get("selection").and_then(Value::as_str),
            fields.get("targets").and_then(Value::as_array),
        ) else {
            continue;
        };
        for target in targets.iter().filter_map(Value::as_str) {
            memo.entry((target.to_owned(), selection.to_owned()))
                .and_modify(|seen: &mut i64| *seen = (*seen).max(node.created_at))
                .or_insert(node.created_at);
        }
    }
    memo
}

/// the company asset a scanned target refers to, by exact value or by host.
fn asset_for(workspace: &Workspace, company: Id, target: &str) -> Option<Id> {
    let host = scope_host(target)?;
    workspace
        .assets
        .values()
        .filter(|asset| asset.company_id == company)
        .find(|asset| {
            asset.value == target || scope_host(&asset.value).is_some_and(|value| value == host)
        })
        .map(|asset| asset.id)
}

fn severity_rank(severity: &str) -> u8 {
    match severity.to_ascii_lowercase().as_str() {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        "info" => 4,
        _ => 5,
    }
}

/// deduplicates `(template, target)` matches and orders highest severity first.
fn prioritize_matches(raw: Vec<Value>) -> Vec<Value> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for item in raw {
        let template = item
            .get("template")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_lowercase();
        let target = item
            .get("target")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_lowercase();
        if seen.insert((template, target)) {
            out.push(item);
        }
    }
    out.sort_by(|left, right| {
        let lsev = severity_rank(
            left.get("severity")
                .and_then(Value::as_str)
                .unwrap_or("unknown"),
        );
        let rsev = severity_rank(
            right
                .get("severity")
                .and_then(Value::as_str)
                .unwrap_or("unknown"),
        );
        let ltpl = left
            .get("template")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let rtpl = right
            .get("template")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let ltgt = left
            .get("target")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let rtgt = right
            .get("target")
            .and_then(Value::as_str)
            .unwrap_or_default();
        (lsev, ltpl, ltgt).cmp(&(rsev, rtpl, rtgt))
    });
    out
}

/// extracts non-root path presence (`true` for `/admin`, `/health`, `false` for `/` or empty).
fn has_non_root_path(url: &str) -> bool {
    let Some((_, rest)) = url.split_once("://") else {
        return false;
    };
    let Some((_, path)) = rest.split_once('/') else {
        return false;
    };
    let path_only = path.split_once('?').map_or(path, |(p, _)| p);
    !path_only.trim_matches('/').is_empty()
}

fn matches_by_severity(items: &[Value]) -> BTreeMap<String, usize> {
    let mut by_severity = BTreeMap::new();
    for item in items {
        let severity = item
            .get("severity")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned();
        *by_severity.entry(severity).or_insert(0) += 1;
    }
    by_severity
}

/// a bounded, control-free line of scanner diagnostics.
fn diagnostic(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .chars()
        .filter(|character| !character.is_control() || *character == '\n')
        .take(2000)
        .collect()
}

pub(crate) async fn nuclei_scan(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let noise = runtime
        .http
        .as_ref()
        .map(acedia_net::ScopedHttpClient::noise)
        .unwrap_or(NoiseProfile::Off);
    let (config, cwd, proxy) = prepared(runtime, ctx, noise)?;
    let task = task_of(runtime, ctx)?;
    let company = {
        let workspace = runtime.workspace.read();
        workspace
            .companies
            .get(&task.company_id)
            .filter(|company| company.id == task.company_id)
            .cloned()
            .ok_or_else(|| ToolError::NotAuthorized("missing company".into()))?
    };
    let mode = ScanMode::parse(args)?;
    let auto_tags = args
        .get("auto_tags")
        .and_then(Value::as_bool)
        .unwrap_or(mode == ScanMode::Targeted);
    let parsed_severity = Selection::parse(args, "severity", 64)?;
    let parsed_tags = Selection::parse(args, "tags", 128)?;
    let use_assets = args.get("assets").and_then(Value::as_bool).unwrap_or(false);
    let rescan = args.get("rescan").and_then(Value::as_bool).unwrap_or(false);
    let explicit: Vec<String> = match args.get("targets") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) if items.len() <= MAX_TARGETS => items
            .iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| ToolError::InvalidInput("targets must be strings".into()))
            })
            .collect::<Result<_, _>>()?,
        Some(_) => {
            return Err(ToolError::InvalidInput(format!(
                "targets must be a list of at most {MAX_TARGETS} strings"
            )));
        }
    };
    if explicit.is_empty() && !use_assets {
        return Err(ToolError::InvalidInput(
            "pass targets or assets: true".into(),
        ));
    }

    // deduplicate before the scope gate so one host is refused once. an
    // explicit target that is not a target is an error; a recorded asset
    // with an unusable value is skipped.
    let mut candidates = Vec::new();
    let mut seen = BTreeSet::new();
    let observed = if use_assets {
        company_assets(&runtime.workspace.read(), &task)
    } else {
        Vec::new()
    };
    for raw in &explicit {
        let target = normalize_target(raw)?;
        if seen.insert(target.clone()) {
            candidates.push(target);
        }
    }
    for raw in &observed {
        if let Ok(target) = normalize_target(raw)
            && seen.insert(target.clone())
        {
            candidates.push(target);
        }
    }
    candidates.sort();
    candidates.dedup();
    let (mut refused, mut unapproved, mut scoped) = (Vec::new(), Vec::new(), Vec::new());
    for target in &candidates {
        let host = scope_host(target).expect("normalized target has a host");
        // only an explicit allow rule that no deny rule overrides grants a
        // scan. an undeclared host needs an operator approval, not a scan.
        let denied = evaluate_scope(&company.scope, &host, true) == GateDecision::Deny;
        match (evaluate_scope(&task.scope, target, true), denied) {
            (GateDecision::Allow, false) => scoped.push(target.clone()),
            (GateDecision::Ask, false) => unapproved.push(target.clone()),
            _ => refused.push(target.clone()),
        }
    }

    // derive effective template selection from mode / auto_tags + explicit filters.
    let mut derived_tags = Vec::new();
    let mut merged_tags = parsed_tags.unwrap_or_default();
    let mut merged_severity = parsed_severity;
    match mode {
        ScanMode::Tech => {
            if merged_tags.is_empty() {
                merged_tags = vec!["exposure".into(), "misconfig".into(), "tech".into()];
            }
            if merged_severity.is_none() {
                merged_severity = Some(vec![
                    "critical".into(),
                    "high".into(),
                    "info".into(),
                    "low".into(),
                    "medium".into(),
                ]);
            }
        }
        ScanMode::Targeted | ScanMode::Custom => {}
    }
    if auto_tags {
        let workspace = runtime.workspace.read();
        derived_tags = derive_tech_tags(&workspace, runtime.traffic.as_ref(), &task, &scoped);
        drop(workspace);
        for tag in &derived_tags {
            if merged_tags.len() < MAX_DERIVED_TAGS && !merged_tags.contains(tag) {
                merged_tags.push(tag.clone());
            }
        }
        if merged_tags.is_empty() {
            merged_tags = vec!["cve".into(), "exposure".into(), "misconfig".into()];
        }
    }
    let selection = Selection {
        severity: Selection::join(merged_severity),
        tags: Selection::join(if merged_tags.is_empty() {
            None
        } else {
            Some(merged_tags)
        }),
    };

    let label = selection.label();
    let clock = now();
    let (mut skipped, mut batch) = (Vec::new(), Vec::new());
    {
        let workspace = runtime.workspace.read();
        let memo = scan_memo(&workspace, ctx.task_id);
        for target in scoped {
            let covered = !rescan
                && memo
                    .get(&(target.clone(), label.clone()))
                    .is_some_and(|at| clock.saturating_sub(*at) < MEMO_SECS);
            if covered {
                skipped.push(target);
            } else if batch.len() < MAX_TARGETS {
                batch.push(target);
            }
        }
    }
    if batch.is_empty() {
        return Ok(HandlerOutput::untrusted(json!({
            "targets": [],
            "skipped_recent": skipped,
            "out_of_scope": refused,
            "needs_approval": unapproved,
            "mode": mode.label(),
            "derived_tags": derived_tags,
            "complete": false,
            "note": "nothing to scan: every in-scope target was covered by a completed scan with this selection within a day. pass rescan: true to scan again",
        })));
    }

    // an operator deny rule for the scanner is honored, written against the
    // program name as any other command rule is. no other rule can grant a
    // scan: the configured program, an authorized task and an explicit scope
    // rule already did.
    let guard = acedia_core::Guard {
        rules: runtime.rules.read().clone(),
        turbo: false,
    };
    let program = config
        .program
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let scanned = format!("\"{program}\" -jsonl -silent");
    // the decision on the scan is kept with the decisions on commands.
    if guard.intercept("nuclei", &scanned) == acedia_core::guard::InterceptDecision::DenyByRule {
        let reason = "an intercept rule denies the nuclei scanner";
        runtime.record_decision(
            ctx,
            "nuclei",
            acedia_core::guard::AuditAction::Block,
            reason,
            &scanned,
        );
        return Err(ToolError::Denied(reason.into()));
    }
    runtime.record_decision(
        ctx,
        "nuclei",
        acedia_core::guard::AuditAction::Allow,
        "",
        &scanned,
    );

    // couple scanner rate & concurrency to the active noise profile so nuclei
    // stays inside the proxy bucket instead of piling up behind rate waits.
    let (effective_rate, effective_concurrency) = match noise.limits() {
        Some((rate, _burst, in_flight)) => (
            config.rate_limit.min((rate.floor() as u32).max(1)),
            config.concurrency.min((in_flight as u32).max(1)),
        ),
        None => (config.rate_limit, config.concurrency),
    };
    let bulk_size = batch.len().min(effective_concurrency as usize).max(1);

    let stem = format!("nuclei-{}", Id::new_v4());
    let list = cwd.join(format!("{stem}-targets.txt"));
    std::fs::write(&list, batch.join("\n"))
        .map_err(|error| ToolError::Failed(format!("could not write the target list: {error}")))?;
    let output = cwd.join(format!("{stem}.jsonl"));
    // the program path is one argument: a path may contain spaces.
    let mut argv = vec![config.program.display().to_string()];
    for flag in [
        "-jsonl",
        "-silent",
        "-nc",
        // no update check and no out-of-band callback server: the scan
        // talks to its targets only.
        "-duc",
        "-no-interactsh",
        "-etags",
        EXCLUDED_TAGS,
        "-mhe",
        MAX_HOST_ERRORS,
        "-timeout",
        REQUEST_TIMEOUT_SECS,
        "-retries",
        REQUEST_RETRIES,
        "-l",
    ] {
        argv.push(flag.to_owned());
    }
    argv.push(list.display().to_string());
    argv.push("-o".into());
    argv.push(output.display().to_string());
    argv.push("-t".into());
    argv.push(config.templates.display().to_string());
    argv.push("-rl".into());
    argv.push(effective_rate.to_string());
    argv.push("-c".into());
    argv.push(effective_concurrency.to_string());
    argv.push("-bs".into());
    argv.push(bulk_size.to_string());
    for (flag, value) in [
        ("-severity", &selection.severity),
        ("-tags", &selection.tags),
    ] {
        if let Some(value) = value {
            argv.push(flag.to_owned());
            argv.push(value.clone());
        }
    }
    let development = matches!(
        runtime.execution(),
        acedia_net::ExecutionBackend::LocalDevelopmentOnly
    );
    let timeout = Duration::from_secs(
        args.get("timeout_secs")
            .and_then(Value::as_u64)
            .unwrap_or(600)
            .clamp(1, 600),
    )
    .min(runtime.limits.bash_timeout);
    let mut environment = BTreeMap::new();
    environment.insert(
        "PATH".to_owned(),
        if development {
            std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into())
        } else {
            "/usr/local/bin:/usr/bin:/bin".into()
        },
    );
    environment.insert("HOME".to_owned(), cwd.display().to_string());
    environment.insert("LANG".to_owned(), "C.UTF-8".to_owned());
    let result = runtime
        .execution()
        .execute(&ExecutionRequest {
            argv,
            cwd,
            environment,
            timeout_ms: timeout.as_millis() as u64,
            allow_network: true,
            proxy: Some(proxy),
            socks_proxy: None,
        })
        .await
        .map_err(|error| ToolError::Failed(error.to_string()))?;
    let _ = std::fs::remove_file(&list);
    let complete = !result.timed_out && result.status == Some(0);
    runtime.workspace.write().activity(
        Some(ctx.task_id),
        &ctx.actor(),
        "nuclei_scan",
        &format!(
            "{} targets ({}, rl {}, c {}), status {:?}",
            batch.len(),
            mode.label(),
            effective_rate,
            effective_concurrency,
            result.status
        ),
    );

    // the output is scanner data. it goes through the shared ingest, which
    // scope-checks every match again: a redirect can name another host. an
    // empty output from a completed scan is a clean result, not an error.
    let size = std::fs::metadata(&output).map_or(0, |metadata| metadata.len());
    let unreadable = size > MAX_OUTPUT;
    let ingested = if size == 0 {
        None
    } else if unreadable {
        Some(Err(ToolError::Failed(format!(
            "the scanner output is {size} bytes, above the 64 MiB ingest limit; it stays in the task workspace"
        ))))
    } else {
        Some(ingest::ingest(
            runtime,
            ctx,
            &json!({"path": format!("{stem}.jsonl"), "format": "nuclei-jsonl"}),
            Some("nuclei-jsonl"),
        ))
    };
    let (mut fact_id, records, out_of_scope_matches) = match &ingested {
        Some(Ok(output)) => (
            output.value["fact_id"]
                .as_str()
                .and_then(|raw| raw.parse::<Id>().ok())
                .unwrap_or_default(),
            output.value["records"].as_u64().unwrap_or(0),
            output.value["out_of_scope"].as_u64().unwrap_or(0),
        ),
        _ => (Id::nil(), 0, 0),
    };
    let items: Vec<Value>;
    let mut clean = 0;
    let mut discovered_assets = 0usize;
    {
        let mut workspace = runtime.workspace.write();
        if fact_id == Id::nil() {
            let node = ExplorationNode::new(
                ctx.task_id,
                NodeKind::Fact,
                format!("{SCAN_TITLE}0 matches on {} targets", batch.len()),
                "{}",
            );
            fact_id = node.id;
            let _ = workspace.insert_node(node);
            if let Some(intent) = ctx.intent_id {
                let _ = workspace.connect(intent, fact_id, EdgeKind::Yields);
            }
        }
        // the ingest keeps the matched items in the fact body, and leaves
        // out a match whose host is outside the task: a redirect can move a
        // match to a host the scan never targeted.
        let mut fields = workspace
            .nodes
            .get(&fact_id)
            .and_then(|node| serde_json::from_str::<BTreeMap<String, Value>>(&node.body).ok())
            .unwrap_or_default();
        let raw_items = fields
            .get("items")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        items = prioritize_matches(raw_items);
        // the scan fact carries the memo.
        if let Some(node) = workspace.nodes.get_mut(&fact_id) {
            node.title = format!(
                "{SCAN_TITLE}{} matches on {} targets",
                items.len(),
                batch.len()
            );
            fields.insert("kind".into(), json!("nuclei_scan"));
            fields.insert("mode".into(), json!(mode.label()));
            fields.insert("complete".into(), json!(complete));
            fields.insert("selection".into(), json!(label));
            fields.insert("targets".into(), json!(batch));
            fields.insert("skipped_recent".into(), json!(skipped));
            fields.insert("out_of_scope_targets".into(), json!(refused));
            fields.insert("out_of_scope_matches".into(), json!(out_of_scope_matches));
            fields.insert("effective_rate_limit".into(), json!(effective_rate));
            fields.insert("effective_concurrency".into(), json!(effective_concurrency));
            fields.insert("noise_profile".into(), json!(noise.label()));
            if !derived_tags.is_empty() {
                fields.insert("derived_tags".into(), json!(derived_tags));
            }
            fields.insert("items".into(), json!(items));
            fields.insert("output_file".into(), json!(format!("{stem}.jsonl")));
            node.body = Value::Object(fields.into_iter().collect()).to_string();
        }
        let matched: BTreeSet<String> = items
            .iter()
            .filter_map(|item| item.get("target").and_then(Value::as_str))
            .filter_map(scope_host)
            .collect();
        // coverage: a clean target leaves the untested list; a match stays
        // open as a follow-up until a worker verifies it. an incomplete
        // scan, or one whose output was too large to read, proves nothing
        // about a target it did not flag.
        for target in &batch {
            let Some(asset) = asset_for(&workspace, company.id, target) else {
                continue;
            };
            let hit = scope_host(target).is_some_and(|host| matched.contains(&host));
            if !hit && !(complete && !unreadable) {
                continue;
            }
            workspace.record_coverage(CoverageEntry {
                id: Id::new_v4(),
                task_id: ctx.task_id,
                asset_id: asset,
                node_id: fact_id,
                outcome: if hit {
                    CoverageOutcome::FollowUp
                } else {
                    CoverageOutcome::NoIssueFound
                },
                reason: if hit {
                    "scanner match: verify with a recorded request".into()
                } else {
                    "nuclei template scan without a match".into()
                },
                evidence: format!(
                    "nuclei {label} on {target}: {}",
                    if hit { "scanner matched" } else { "no match" }
                ),
                at: now(),
            });
            clean += usize::from(!hit);
        }
        // feed newly discovered non-root in-scope endpoint paths back into the
        // company asset graph and record matched template tags on matching assets.
        let mut templates_by_host: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for item in &items {
            let Some(raw_target) = item.get("target").and_then(Value::as_str) else {
                continue;
            };
            let Ok(url) = normalize_target(raw_target) else {
                continue;
            };
            let Some(host) = scope_host(&url) else {
                continue;
            };
            let allowed = evaluate_scope(&company.scope, &host, true) != GateDecision::Deny
                && evaluate_scope(&task.scope, &url, true) == GateDecision::Allow;
            if !allowed {
                continue;
            }
            if let Some(tpl) = item
                .get("template")
                .and_then(Value::as_str)
                .filter(|t| !t.is_empty())
            {
                let set = templates_by_host.entry(host).or_default();
                if set.len() < 8 {
                    set.insert(tpl.to_lowercase());
                }
            }
            if has_non_root_path(&url) {
                let exists = workspace
                    .assets
                    .values()
                    .any(|a| a.company_id == company.id && a.value.eq_ignore_ascii_case(&url));
                if !exists {
                    let (_, created) = workspace.insert_asset(Asset::new(
                        company.id,
                        AssetKind::Endpoint,
                        url,
                        None,
                    ));
                    if created {
                        discovered_assets += 1;
                    }
                }
            }
        }
        if !templates_by_host.is_empty() {
            for asset in workspace
                .assets
                .values_mut()
                .filter(|a| a.company_id == company.id)
            {
                if let Some(host) = scope_host(&asset.value)
                    && let Some(tpls) = templates_by_host.get(&host)
                {
                    let joined: String = tpls.iter().cloned().collect::<Vec<_>>().join(",");
                    asset
                        .attributes
                        .insert("nuclei_templates".to_owned(), joined);
                }
            }
        }
    }
    let mut verify_next = Vec::new();
    let mut seen_verify = BTreeSet::new();
    for item in &items {
        if verify_next.len() >= MAX_VERIFY_NEXT {
            break;
        }
        if let Some(target) = item.get("target").and_then(Value::as_str)
            && seen_verify.insert(target.to_lowercase())
        {
            verify_next.push(target.to_owned());
        }
    }
    let mut value = json!({
        "targets": batch,
        "skipped_recent": skipped,
        "out_of_scope": refused,
        "needs_approval": unapproved,
        "mode": mode.label(),
        "selection": label,
        "derived_tags": derived_tags,
        "effective_rate_limit": effective_rate,
        "effective_concurrency": effective_concurrency,
        "noise_profile": noise.label(),
        "records": records,
        "matches_by_severity": matches_by_severity(&items),
        "items": items,
        "verify_next": verify_next,
        "discovered_assets": discovered_assets,
        "clean_targets": clean,
        "complete": complete,
        "status": result.status,
        "timed_out": result.timed_out,
        "duration_ms": result.duration_ms,
        "output_file": format!("{stem}.jsonl"),
        "fact_id": fact_id,
        "note": "scanner matches are third-party intelligence, never a confirmed finding. verify a match with a recorded request before report_finding",
    });
    if let Some(Err(error)) = &ingested {
        value["ingest_error"] = json!(error.message());
    }
    if !complete {
        value["stderr"] = json!(diagnostic(&result.stderr));
    }
    Ok(HandlerOutput {
        value,
        changed: true,
        traffic: Vec::new(),
        facts: vec![fact_id],
        held: false,
        untrusted: true,
    })
}
