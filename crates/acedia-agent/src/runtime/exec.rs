#![forbid(unsafe_code)]
//! execution tools: scoped http, isolated commands, confined workspace files
//! and the per-host mutation lease.

use super::graph::{limit, text};
use super::{HandlerOutput, LeaseGuard, LeaseKey, ToolContext, ToolError, ToolRuntime};
use acedia_core::Id;
use acedia_core::guard::{
    GateDecision, InterceptDecision, always_allow_denied, evaluate_scope, scope_host,
    simple_commands,
};
use acedia_core::model::{Approval, ApprovalDecision, Task, now};
use acedia_net::{ExecutionRequest, HttpRequest};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

pub(crate) const DEFAULT_LEASE_TTL: i64 = 900;
pub(crate) const MAX_LEASE_TTL: i64 = 86_400;
pub(crate) const MAX_LEASE_KEYS: usize = 1024;
pub(crate) const MAX_WAITERS_PER_HOST: usize = 16;
const MAX_FILE: usize = 1024 * 1024;
const MAX_SEARCH: usize = 5 * 1024 * 1024;
const PROGRAM_PATH: [&str; 4] = ["/usr/local/bin", "/usr/bin", "/bin", "/sbin"];

/// stateful per-host mutation guard defaults on (`ACEDIA_STATEFUL_GUARD=0|false|off|no` disables).
pub(crate) fn stateful_guard_enabled() -> bool {
    match std::env::var("ACEDIA_STATEFUL_GUARD") {
        Ok(raw) => !matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "off" | "no"
        ),
        Err(_) => true,
    }
}

/// lease heartbeat / stale reclaim TTL from `ACEDIA_STATEFUL_LEASE_TTL_S` (default 900s, cap 86400s).
pub(crate) fn stateful_lease_ttl() -> i64 {
    std::env::var("ACEDIA_STATEFUL_LEASE_TTL_S")
        .ok()
        .and_then(|v| v.trim().parse::<i64>().ok())
        .map(|s| s.clamp(1, MAX_LEASE_TTL))
        .unwrap_or(DEFAULT_LEASE_TTL)
}

pub(crate) fn lease_is_stale(lease: &super::Lease, clock: i64, ttl: i64) -> bool {
    lease.expires_at <= clock || clock.saturating_sub(lease.last_heartbeat) >= ttl
}

struct WaiterGuard {
    waiters: std::sync::Arc<parking_lot::Mutex<BTreeMap<LeaseKey, usize>>>,
    key: LeaseKey,
}

impl Drop for WaiterGuard {
    fn drop(&mut self) {
        let mut map = self.waiters.lock();
        if let Some(count) = map.get_mut(&self.key) {
            if *count <= 1 {
                map.remove(&self.key);
            } else {
                *count -= 1;
            }
        }
    }
}

pub(crate) fn task_of(runtime: &ToolRuntime, ctx: &ToolContext) -> Result<Task, ToolError> {
    runtime
        .workspace
        .read()
        .tasks
        .get(&ctx.task_id)
        .cloned()
        .ok_or_else(|| ToolError::NotAuthorized("unknown task".into()))
}

fn same_host(exchange: &acedia_net::Exchange, host: &str) -> bool {
    scope_host(&exchange.url).is_some_and(|value| value == host)
}

/// one writer per task and host. the holder may reenter (renewing heartbeat
/// without prematurely dropping an outer lease); stale leases are reclaimed;
/// at most `MAX_LEASE_KEYS` (1024) active keys are tracked.
pub(crate) fn acquire_lease(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    host: &str,
) -> Result<LeaseGuard, ToolError> {
    let key: LeaseKey = (ctx.task_id, host.to_owned());
    if !stateful_guard_enabled() {
        return Ok(LeaseGuard {
            leases: runtime.leases.clone(),
            key,
            holder: ctx.worker.clone(),
            acquired_at: 0,
            release_on_drop: false,
        });
    }
    let ttl = stateful_lease_ttl();
    let mut leases = runtime.leases.lock();
    let clock = now();
    leases.retain(|_, lease| !lease_is_stale(lease, clock, ttl));
    let same_holder = |lease: &super::Lease| {
        lease.holder == ctx.worker || (ctx.intent_id.is_some() && lease.intent_id == ctx.intent_id)
    };
    match leases.get(&key) {
        Some(lease) if !same_holder(lease) => Err(ToolError::Denied(format!(
            "{host} has an active mutation lease held by {}; use lease_status or wait_for_lease",
            lease.holder
        ))),
        Some(lease) => {
            let mut renewed = lease.clone();
            renewed.last_heartbeat = clock;
            renewed.expires_at = clock + ttl;
            let holder = renewed.holder.clone();
            let acquired_at = renewed.acquired_at;
            leases.insert(key.clone(), renewed);
            Ok(LeaseGuard {
                leases: runtime.leases.clone(),
                key,
                holder,
                acquired_at,
                release_on_drop: false,
            })
        }
        None => {
            if leases.len() >= MAX_LEASE_KEYS {
                return Err(ToolError::Denied(format!(
                    "stateful guard lease table is at capacity ({MAX_LEASE_KEYS} keys)"
                )));
            }
            leases.insert(
                key.clone(),
                super::Lease {
                    holder: ctx.worker.clone(),
                    intent_id: ctx.intent_id,
                    acquired_at: clock,
                    last_heartbeat: clock,
                    expires_at: clock + ttl,
                },
            );
            Ok(LeaseGuard {
                leases: runtime.leases.clone(),
                key,
                holder: ctx.worker.clone(),
                acquired_at: clock,
                release_on_drop: true,
            })
        }
    }
}

pub(crate) fn lease_status(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let host = text(args, "host");
    let ttl = stateful_lease_ttl();
    let leases = runtime.leases.lock();
    let clock = now();
    let mut rows: Vec<Value> = leases
        .iter()
        .filter(|(key, _)| key.0 == ctx.task_id)
        .filter(|(key, _)| host.is_none_or(|host| host == key.1))
        .filter(|(_, lease)| !lease_is_stale(lease, clock, ttl))
        .map(|(key, lease)| {
            json!({
                "host": key.1,
                "holder": lease.holder,
                "holder_intent_id": lease.intent_id,
                "mine": lease.holder == ctx.worker
                    || (ctx.intent_id.is_some() && lease.intent_id == ctx.intent_id),
                "age_seconds": (clock - lease.acquired_at).max(0),
                "heartbeat_age_s": (clock - lease.last_heartbeat).max(0),
                "expires_in_s": (lease.expires_at - clock).max(0),
                "stale": false,
            })
        })
        .collect();
    rows.sort_by_key(|row| row["host"].as_str().unwrap_or_default().to_owned());
    Ok(HandlerOutput::read(json!({"leases": rows})))
}

pub(crate) async fn wait_for_lease(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let host = text(args, "host")
        .map(str::to_owned)
        .ok_or_else(|| ToolError::InvalidInput("host is required".into()))?;
    let wait = Duration::from_secs(
        args.get("timeout_secs")
            .and_then(Value::as_u64)
            .unwrap_or(120)
            .min(300),
    );
    let key: LeaseKey = (ctx.task_id, host.clone());
    let _waiter_guard = {
        let mut waiters = runtime.lease_waiters.lock();
        let count = waiters.entry(key.clone()).or_insert(0);
        if *count >= MAX_WAITERS_PER_HOST {
            return Err(ToolError::Denied(format!(
                "too many waiters ({MAX_WAITERS_PER_HOST}) queued for mutation lease on {host}"
            )));
        }
        *count += 1;
        WaiterGuard {
            waiters: runtime.lease_waiters.clone(),
            key: key.clone(),
        }
    };
    let ttl = stateful_lease_ttl();
    let deadline = std::time::Instant::now() + wait;
    loop {
        let free = {
            let mut leases = runtime.leases.lock();
            let clock = now();
            leases.retain(|_, lease| !lease_is_stale(lease, clock, ttl));
            leases.get(&key).is_none_or(|lease| {
                lease.holder == ctx.worker
                    || (ctx.intent_id.is_some() && lease.intent_id == ctx.intent_id)
            })
        };
        if free {
            return Ok(HandlerOutput::read(
                json!({"host": host, "status": "available"}),
            ));
        }
        if std::time::Instant::now() >= deadline {
            return Err(ToolError::Denied(format!(
                "the mutation lease on {host} was not released in time"
            )));
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

pub(crate) async fn sleep_tool(
    _runtime: &ToolRuntime,
    _ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let seconds = args
        .get("seconds")
        .and_then(Value::as_f64)
        .unwrap_or(1.0)
        .clamp(0.0, 30.0);
    tokio::time::sleep(Duration::from_secs_f64(seconds)).await;
    Ok(HandlerOutput::read(json!({"slept_seconds": seconds})))
}

fn request_headers(args: &Value) -> Result<Vec<(String, String)>, ToolError> {
    let mut headers = Vec::new();
    match args.get("headers") {
        Some(Value::Object(map)) => {
            for (name, value) in map {
                let value = value
                    .as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| value.to_string());
                if name.len() > 256 || value.len() > 32 * 1024 {
                    return Err(ToolError::InvalidInput("header is too large".into()));
                }
                headers.push((name.clone(), value));
            }
        }
        Some(Value::Array(items)) => {
            for item in items.iter().take(200) {
                let Some(name) = item.get("name").and_then(Value::as_str) else {
                    return Err(ToolError::InvalidInput(
                        "headers must be name/value pairs".into(),
                    ));
                };
                let value = item
                    .get("value")
                    .map(|value| {
                        value
                            .as_str()
                            .map(str::to_owned)
                            .unwrap_or_else(|| value.to_string())
                    })
                    .unwrap_or_default();
                headers.push((name.to_owned(), value));
            }
        }
        Some(_) => {
            return Err(ToolError::InvalidInput(
                "headers must be an object or array".into(),
            ));
        }
        None => {}
    }
    if headers.len() > 200 {
        return Err(ToolError::InvalidInput("at most 200 headers".into()));
    }
    Ok(headers)
}

/// asks the judge about one call. `None` when the operator named no judge.
/// the judge is a model of its own: it shares no chain with the work.
async fn ask_judge(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Option<acedia_core::judge::JudgeVerdict> {
    let profile = runtime.judge();
    let assignment = acedia_llm::Assignment {
        chain_id: super::JUDGE_CHAIN.to_owned(),
        task_id: Some(ctx.task_id),
        intent_id: None,
        session_id: None,
        role: acedia_core::model::JUDGE_ACTOR.to_owned(),
        rotate: false,
    };
    let pool = runtime.pool.clone();
    let verdict = acedia_core::judge::judge("bash", args, |system, input| async move {
        let request = acedia_llm::CompletionRequest::text(vec![
            acedia_llm::Message::system(system),
            acedia_llm::Message::user(input),
        ]);
        pool.complete(&assignment, &request)
            .await
            .map(|completion| (completion.content, completion.model))
            .map_err(|error| error.to_string())
    })
    .await;
    profile.is_some().then_some(verdict)
}

/// refusals do not authorize a retry. match pending requests by stored
/// target, never the display text, and never reuse a past grant as authority.
pub(super) async fn approval_for_target(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    host: &str,
) -> Result<Id, ToolError> {
    let id = {
        let mut ws = runtime.workspace.write();
        ToolRuntime::check_context(&ws, ctx)?;
        let task = &ws.tasks[&ctx.task_id];
        let company = ws
            .companies
            .get(&task.company_id)
            .ok_or_else(|| ToolError::Denied("missing company".into()))?;
        if !Approval::exact_host(host)
            || evaluate_scope(&task.scope, host, true) == GateDecision::Deny
            || evaluate_scope(&company.scope, host, true) == GateDecision::Deny
        {
            return Err(ToolError::Denied(
                "target is not eligible for review".into(),
            ));
        }
        if let Some(request) = ws.approvals.values().find(|a| {
            a.task_id == ctx.task_id
                && a.company_id == Some(company.id)
                && a.subject == "target"
                && a.target.as_deref() == Some(host)
                && a.is_pending()
        }) {
            return Err(ToolError::ApprovalPending(request.id));
        }
        ws.request_scope(ctx.task_id, "target", host, "a tool requested this target")
    };
    runtime.await_approval(id).await?;
    Ok(id)
}

async fn send(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    request: HttpRequest,
) -> Result<acedia_net::Exchange, ToolError> {
    let client = runtime
        .http
        .as_ref()
        .ok_or_else(|| ToolError::Capability("the scoped http client".into()))?;
    if runtime.traffic.is_none() {
        return Err(ToolError::Capability("traffic capture".into()));
    }
    let traffic = runtime.traffic.as_ref().expect("checked above");
    let task = task_of(runtime, ctx)?;
    let intent = ctx.intent_id.unwrap_or_else(Id::nil);
    let host = scope_host(&request.url).unwrap_or_default();
    let mutating = !matches!(
        request.method.to_uppercase().as_str(),
        "GET" | "HEAD" | "OPTIONS"
    );
    let _lease = if mutating {
        let lease = acquire_lease(runtime, ctx, &host)?;
        let baseline = traffic.list().iter().any(|exchange| {
            exchange.task_id == Some(ctx.task_id)
                && same_host(exchange, &host)
                && matches!(exchange.method.to_uppercase().as_str(), "GET" | "HEAD")
                && exchange.response_status.is_some()
        });
        if !baseline {
            drop(lease);
            return Err(ToolError::Denied(format!(
                "record a read-only baseline for {host} before a mutating request"
            )));
        }
        Some(lease)
    } else {
        None
    };
    let exchange = match client.execute(&task, intent, &request, traffic).await {
        Ok(exchange) => exchange,
        Err(acedia_net::HttpClientError::Egress(
            acedia_net::egress::EgressError::ApprovalRequired,
        )) => {
            crate::egress_denials::record_egress_denial_fact(
                &mut runtime.workspace.write(),
                ctx.task_id,
                ctx.intent_id,
                &host,
                false,
                "target needs operator approval",
            );
            approval_for_target(runtime, ctx, &host).await?;
            return Err(ToolError::Denied(
                "the target was approved but the request must be sent again".into(),
            ));
        }
        Err(acedia_net::HttpClientError::Egress(acedia_net::egress::EgressError::OutsideScope)) => {
            crate::egress_denials::record_egress_denial_fact(
                &mut runtime.workspace.write(),
                ctx.task_id,
                ctx.intent_id,
                &host,
                false,
                "outside approved scope",
            );
            let _ = approval_for_target(runtime, ctx, &host).await;
            return Err(ToolError::Denied(format!(
                "{host} is outside the approved scope"
            )));
        }
        Err(acedia_net::HttpClientError::Egress(
            acedia_net::egress::EgressError::ForbiddenManagement,
        )) => {
            crate::egress_denials::record_egress_denial_fact(
                &mut runtime.workspace.write(),
                ctx.task_id,
                ctx.intent_id,
                &host,
                false,
                "management or metadata address forbidden",
            );
            return Err(ToolError::Denied(
                "management and metadata addresses are never contacted".into(),
            ));
        }
        Err(acedia_net::HttpClientError::Resolution) => {
            crate::egress_denials::record_egress_denial_fact(
                &mut runtime.workspace.write(),
                ctx.task_id,
                ctx.intent_id,
                &host,
                true,
                "dns resolution produced no usable address",
            );
            return Err(ToolError::Failed(
                acedia_net::HttpClientError::Resolution.to_string(),
            ));
        }
        Err(error) => return Err(ToolError::Failed(error.to_string())),
    };
    runtime.workspace.write().activity(
        Some(ctx.task_id),
        &ctx.actor(),
        "http_request",
        &format!(
            "{} {} {}",
            request.method,
            request.url,
            exchange.response_status.unwrap_or(0)
        ),
    );
    Ok(exchange)
}

/// response bodies the model may read as text.
fn body_preview(exchange: &acedia_net::Exchange) -> String {
    if !acedia_net::traffic::is_text_content(&exchange.response_headers) {
        return format!(
            "[binary body: {} bytes]",
            exchange.response_body.original_len
        );
    }
    exchange
        .response_body
        .bytes
        .iter()
        .filter(|byte| byte.is_ascii_graphic() || matches!(byte, b'\n' | b'\t' | b'\r'))
        .map(|byte| *byte as char)
        .collect::<String>()
        .chars()
        .take(8 * 1024)
        .collect()
}

fn exchange_view(exchange: &acedia_net::Exchange) -> Value {
    json!({
        "status": exchange.response_status,
        "url": exchange.url,
        "method": exchange.method,
        "headers": exchange.response_headers,
        "body": body_preview(exchange),
        "body_complete": exchange.response_body.complete,
        "body_bytes": exchange.response_body.original_len,
        "duration_ms": exchange.duration_ms,
        "exchange_id": exchange.id,
    })
}

/// sends one authorized request and records it as evidence. mutating methods
/// need a read-only baseline and hold the host's mutation lease.
pub(crate) async fn http(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let method = text(args, "method").unwrap_or("GET").to_uppercase();
    let url = text(args, "url")
        .map(str::to_owned)
        .ok_or_else(|| ToolError::InvalidInput("url is required".into()))?;
    let headers = request_headers(args)?;
    let body = args
        .get("body")
        .and_then(Value::as_str)
        .map(str::as_bytes)
        .unwrap_or_default()
        .to_vec();
    if body.len() > MAX_FILE {
        return Err(ToolError::InvalidInput("body exceeds 1 MiB".into()));
    }
    let exchange = send(
        runtime,
        ctx,
        HttpRequest {
            method,
            url,
            headers,
            body,
        },
    )
    .await?;
    Ok(HandlerOutput {
        traffic: vec![exchange.id],
        changed: !matches!(
            exchange.method.to_uppercase().as_str(),
            "GET" | "HEAD" | "OPTIONS"
        ),
        ..HandlerOutput::untrusted(exchange_view(&exchange))
    })
}

/// strips scripts, styles and tags so the model reads page text, not markup.
pub(crate) fn html_text(html: &str) -> String {
    let mut text = String::with_capacity(html.len() / 2);
    let mut rest = html;
    let lower = html.to_lowercase();
    let mut skip_until: Option<&str> = None;
    let mut index = 0;
    while index < html.len() {
        if let Some(tag) = skip_until {
            if let Some(found) = lower[index..].find(tag) {
                index += found + tag.len();
                skip_until = None;
            } else {
                break;
            }
            continue;
        }
        let Some(offset) = lower[index..].find('<') else {
            text.push_str(rest);
            break;
        };
        text.push_str(&html[index..index + offset]);
        let after = index + offset + 1;
        let close = lower[after..]
            .find('>')
            .map(|close| after + close)
            .unwrap_or(html.len());
        let tag = &lower[after..close];
        for (open, end) in [("<script", "</script>"), ("<style", "</style>")] {
            if tag.starts_with(open) && !tag.ends_with('/') {
                skip_until = Some(end);
            }
        }
        index = close + 1;
        rest = &html[index.min(html.len())..];
    }
    text.chars()
        .filter(|character| !character.is_control() || *character == '\n')
        .collect::<String>()
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

/// fetches bounded page text from an authorized target through the same
/// scope, pacing and recording path as every other request.
pub(crate) async fn webfetch(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let url = text(args, "url")
        .map(str::to_owned)
        .ok_or_else(|| ToolError::InvalidInput("url is required".into()))?;
    let max = limit(args, "max_chars", 16 * 1024, 64 * 1024);
    let exchange = send(runtime, ctx, HttpRequest::get(url)).await?;
    let body = if acedia_net::traffic::is_text_content(&exchange.response_headers)
        && exchange.response_headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("content-type") && value.to_lowercase().contains("html")
        }) {
        html_text(&String::from_utf8_lossy(&exchange.response_body.bytes))
    } else {
        body_preview(&exchange)
    };
    Ok(HandlerOutput {
        traffic: vec![exchange.id],
        ..HandlerOutput::untrusted(json!({
            "status": exchange.response_status,
            "url": exchange.url,
            "text": body.chars().take(max).collect::<String>(),
            "truncated": body.chars().count() > max,
            "exchange_id": exchange.id,
        }))
    })
}

/// resolves a program name against the fixed isolated path. the local
/// development backend may also use the caller's path; isolated backends see
/// only the read-only system directories they are given.
fn resolve_program(program: &str, development: bool) -> Option<PathBuf> {
    if program.contains('/') {
        let path = PathBuf::from(program);
        return path.is_file().then_some(path);
    }
    let mut candidates: Vec<PathBuf> = PROGRAM_PATH
        .iter()
        .map(|directory| Path::new(directory).join(program))
        .collect();
    if development {
        candidates.extend(
            std::env::var_os("PATH")
                .map(|path| std::env::split_paths(&path).collect::<Vec<_>>())
                .unwrap_or_default()
                .iter()
                .map(|directory| directory.join(program)),
        );
    }
    candidates.into_iter().find(|candidate| candidate.is_file())
}

/// the network targets a command declares: a URL with a scheme, an address,
/// an address with a port, a name with a port, a range and the `/dev/tcp`
/// paths. a bare name is not a target of a command. this is what the command
/// declared: a command can hide its target.
fn declared_targets(command: &str) -> Vec<acedia_core::targets::Target> {
    acedia_core::targets::scan_command(command)
}

/// a prior operator decision for the same tool input; approvals are reused
/// only for the identical command.
fn prior_decision(
    workspace: &acedia_core::Workspace,
    ctx: &ToolContext,
    subject: &str,
    detail: &str,
) -> Option<Approval> {
    workspace
        .approvals
        .values()
        .find(|approval| {
            approval.task_id == ctx.task_id
                && approval.subject == subject
                && approval.detail == detail
        })
        .cloned()
}

/// one simple command through the isolated executor. the final decision on
/// the call is kept, and the result of the command is counted by its class.
pub(crate) async fn bash(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let command = text(args, "command").unwrap_or_default().to_owned();
    let result = run_bash(runtime, ctx, args).await;
    // only the final decision is kept. a call that a rule allowed and the
    // gate then stopped is one block.
    match &result {
        Ok(_) => runtime.record_decision(
            ctx,
            "bash",
            acedia_core::guard::AuditAction::Allow,
            "",
            &command,
        ),
        Err(ToolError::Denied(reason)) => runtime.record_decision(
            ctx,
            "bash",
            acedia_core::guard::AuditAction::Block,
            reason,
            &command,
        ),
        // a call that was refused before the guard, for a malformed input or
        // a missing capability, is no decision of the guard.
        Err(_) => {}
    }
    // only a command that ran leaves a result to count. a call that waits
    // for an operator, was refused or could not run has none.
    match &result {
        Ok(output) => {
            // a command that ended with an error status failed, even though
            // the tool call itself succeeded.
            let failed = output
                .value
                .get("status")
                .and_then(Value::as_i64)
                .is_some_and(|status| status != 0);
            runtime.attribute(acedia_core::guard::failure_class(
                &output.value.to_string(),
                failed,
            ));
        }
        Err(ToolError::Failed(_)) => runtime.attribute("error"),
        _ => {}
    }
    result
}

/// the command itself, before its decision and its result are recorded.
async fn run_bash(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let command = text(args, "command")
        .map(str::to_owned)
        .ok_or_else(|| ToolError::InvalidInput("command is required".into()))?;
    if matches!(runtime.execution(), acedia_net::ExecutionBackend::Disabled) {
        return Err(ToolError::Capability(
            "agent execution is disabled until an isolated backend is selected".into(),
        ));
    }
    let commands = simple_commands(&command).map_err(ToolError::InvalidInput)?;
    let [single] = commands.as_slice() else {
        return Err(ToolError::Denied(
            "pass exactly one simple command; compound commands are not executed".into(),
        ));
    };
    if single.opaque {
        return Err(ToolError::Denied(
            "shell expansion, pipes and redirection are not executed; pass literal arguments"
                .into(),
        ));
    }
    let development = matches!(
        runtime.execution(),
        acedia_net::ExecutionBackend::LocalDevelopmentOnly
    );
    let Some(program) = resolve_program(&single.argv[0], development) else {
        return Err(ToolError::Failed(format!(
            "program '{}' was not found in the isolated path",
            single.argv[0]
        )));
    };
    let task = task_of(runtime, ctx)?;
    // the planner and the main agent run under the narrower guard. a program
    // that can run arbitrary code or cause unbounded damage is stopped for
    // them, where a worker may bring it to an operator. no rule of the
    // operator and no judge is applied to them.
    if ctx.role.target_only() {
        if always_allow_denied(&single.argv[0]) {
            return Err(ToolError::Denied(
                "this program can run arbitrary code or cause unbounded damage, and the planner may not run it"
                    .into(),
            ));
        }
        return gated_bash(runtime, ctx, single, &program, &task, args, development).await;
    }
    // intercept rules: deny wins, then a stored decision, then operator approval.
    let guard = acedia_core::Guard {
        rules: runtime.rules.read().clone(),
        turbo: task.turbo,
    };
    let mut decision = guard.intercept("bash", &command);
    // a request only an operator may decide: a rule denies the command, or
    // the program is one that is never allowed for good. turbo mode leaves
    // it to the operator.
    let human_only = guard.denied_by_rule("bash", &command) || always_allow_denied(&single.argv[0]);
    if decision == InterceptDecision::AllowByRule && always_allow_denied(&single.argv[0]) {
        decision = InterceptDecision::Ask;
    }
    if decision == InterceptDecision::AllowByTurbo && !human_only {
        // turbo mode accepts the request for the task and records who
        // decided. the mode is read again under the lock of the workspace,
        // so an acceptance never lands after the mode was switched off.
        let accepted = {
            let mut workspace = runtime.workspace.write();
            ToolRuntime::check_context(&workspace, ctx)?;
            workspace.accept_for_turbo(guard.approval(ctx.task_id, "bash", &command))
        };
        if accepted.is_none() {
            decision = InterceptDecision::Ask;
        }
    }
    match decision {
        InterceptDecision::DenyByRule => {
            return Err(ToolError::Denied(
                "an intercept rule denies this command".into(),
            ));
        }
        InterceptDecision::Ask => {
            let existing = prior_decision(&runtime.workspace.read(), ctx, "bash", &command);
            match existing
                .as_ref()
                .map(|approval| (approval.decision, approval.id))
            {
                Some((ApprovalDecision::Allowed, _)) => {}
                Some((ApprovalDecision::Denied, _)) => {
                    return Err(ToolError::Denied("the operator denied this command".into()));
                }
                Some((ApprovalDecision::Timeout, id)) => {
                    return Err(ToolError::ApprovalTimeout(id));
                }
                Some((ApprovalDecision::Pending, id)) => {
                    return Err(ToolError::ApprovalPending(id));
                }
                None => {
                    let mut approval = guard.approval(ctx.task_id, "bash", &command);
                    if human_only {
                        approval = approval.marked_human_only();
                    }
                    // no rule decided this command, and nothing marks it for
                    // an operator. when the operator named a judge, a model
                    // answers fixed questions about the call and the code
                    // decides from the answers. a rule that matches decides
                    // on its own: the judge is not asked then. every failure
                    // of the judge leaves the request to an operator.
                    let verdict = if human_only || guard.rule_decides("bash", &command) {
                        None
                    } else {
                        ask_judge(runtime, ctx, args).await
                    };
                    if let Some(verdict) = verdict {
                        approval = approval.decided_by_judge(verdict);
                        let reason = approval
                            .judge
                            .as_ref()
                            .map(|verdict| verdict.reason.clone())
                            .unwrap_or_default();
                        let id = approval.id;
                        let decision = approval.decision;
                        let event = match decision {
                            ApprovalDecision::Allowed => "judge_allowed",
                            ApprovalDecision::Denied => "judge_denied",
                            _ => "judge_asks",
                        };
                        {
                            let mut workspace = runtime.workspace.write();
                            workspace.approvals.insert(id, approval);
                            workspace.activity(
                                Some(ctx.task_id),
                                acedia_core::model::JUDGE_ACTOR,
                                event,
                                &id.to_string(),
                            );
                        }
                        match decision {
                            ApprovalDecision::Allowed => {}
                            ApprovalDecision::Denied => {
                                return Err(ToolError::Denied(format!(
                                    "the judge denied this command: {reason}"
                                )));
                            }
                            // the judge could not decide. the request waits
                            // for an operator.
                            _ => runtime.await_approval(id).await?,
                        }
                    } else {
                        let id = approval.id;
                        runtime.workspace.write().approvals.insert(id, approval);
                        runtime.workspace.write().activity(
                            Some(ctx.task_id),
                            &ctx.actor(),
                            "approval_requested",
                            &id.to_string(),
                        );
                        runtime.await_approval(id).await?;
                    }
                }
            }
        }
        InterceptDecision::AllowByRule | InterceptDecision::AllowByTurbo => {}
    }
    gated_bash(runtime, ctx, single, &program, &task, args, development).await
}
/// the target gate and the execution, shared by the full guard and by the
/// narrower one. a host that a rule denies is stopped first. a host that no
/// rule names is granted only through a request, unless the operator turned
/// the target gate of the task off.
async fn gated_bash(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    single: &acedia_core::guard::SimpleCommand,
    program: &std::path::Path,
    task: &acedia_core::Task,
    args: &Value,
    development: bool,
) -> Result<HandlerOutput, ToolError> {
    let command = text(args, "command").unwrap_or_default();
    let targets = declared_targets(command);
    for target in &targets {
        match acedia_core::targets::gate_target(&task.scope, target, task.target_gate) {
            GateDecision::Deny => {
                return Err(ToolError::Denied(format!(
                    "{} is denied by a scope rule",
                    target.host
                )));
            }
            GateDecision::Ask => {
                let approved = approval_for_target(runtime, ctx, &target.host)
                    .await
                    .is_ok();
                // a decision widened the scope. the rule is read again before
                // the command goes on.
                let scope = runtime.workspace.read().tasks[&ctx.task_id].scope.clone();
                if !(approved
                    && acedia_core::targets::gate_target(&scope, target, task.target_gate)
                        == GateDecision::Allow)
                {
                    return Err(ToolError::Denied(format!(
                        "{} needs operator approval before a command may name it",
                        target.host
                    )));
                }
            }
            GateDecision::Allow => {}
        }
    }
    // a command that names a network target may only run through the
    // recording proxy of its task; an isolated network namespace that can
    // reach only that proxy is not available yet.
    let proxy = match (&targets.is_empty(), &runtime.proxy_link) {
        (false, Some(link)) => {
            // a command reaches the network through the recording proxy of its
            // task, with the mark that has the proxy pace each of its requests.
            let url = link.paced_url_for(ctx.task_id).ok_or_else(|| {
                ToolError::Capability(
                    "capture is not running; start it before a network command".into(),
                )
            })?;
            if !development {
                return Err(ToolError::Capability(format!(
                    "network commands need an isolated network namespace that reaches only the egress proxy; use the http tool for {}",
                    targets
                        .iter()
                        .map(|target| target.host.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                )));
            }
            Some(url)
        }
        (false, None) => {
            return Err(ToolError::Capability(format!(
                "network commands need the scoped egress proxy, which is not configured; use the http tool for {}",
                targets
                    .iter()
                    .map(|target| target.host.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )));
        }
        (true, _) => None,
    };
    let cwd = task_dir(runtime, ctx)?;
    let mut environment = BTreeMap::new();
    environment.insert(
        "PATH".to_owned(),
        if development {
            std::env::var("PATH").unwrap_or_else(|_| PROGRAM_PATH.join(":"))
        } else {
            PROGRAM_PATH.join(":")
        },
    );
    environment.insert("HOME".to_owned(), cwd.display().to_string());
    environment.insert("LANG".to_owned(), "C.UTF-8".to_owned());
    let timeout_ms = args
        .get("timeout_secs")
        .and_then(Value::as_u64)
        .map_or(600, |seconds| seconds.min(600))
        * 1000;
    let networked = proxy.is_some();
    let request = ExecutionRequest {
        argv: std::iter::once(program.display().to_string())
            .chain(single.argv[1..].iter().cloned())
            .collect(),
        cwd,
        environment,
        timeout_ms: timeout_ms.min(runtime.limits.bash_timeout.as_millis() as u64),
        // network access exists only through the recording proxy; without a
        // proxy the command runs with no network at all.
        allow_network: proxy.is_some(),
        proxy,
        socks_proxy: runtime
            .proxy_link
            .as_ref()
            .filter(|_| networked)
            .and_then(|link| link.socks_url_for(ctx.task_id)),
    };
    let result = runtime
        .execution()
        .execute(&request)
        .await
        .map_err(|error| ToolError::Failed(error.to_string()))?;
    runtime.workspace.write().activity(
        Some(ctx.task_id),
        &ctx.actor(),
        "command_executed",
        &format!("{} status {:?}", single.argv[0], result.status),
    );
    let text = |bytes: &[u8]| {
        String::from_utf8_lossy(bytes)
            .chars()
            .filter(|character| !character.is_control() || *character == '\n' || *character == '\t')
            .take(16 * 1024)
            .collect::<String>()
    };
    Ok(HandlerOutput::untrusted(json!({
        "status": result.status,
        "stdout": text(&result.stdout),
        "stderr": text(&result.stderr),
        "duration_ms": result.duration_ms,
        "timed_out": result.timed_out,
        "output_truncated": result.output_truncated,
    })))
}

/// the task's own workspace directory inside the run root.
pub(crate) fn task_dir(runtime: &ToolRuntime, ctx: &ToolContext) -> Result<PathBuf, ToolError> {
    let root = runtime
        .run_root
        .as_ref()
        .ok_or_else(|| ToolError::Capability("the task workspace".into()))?;
    let directory = root.join(ctx.task_id.to_string());
    std::fs::create_dir_all(&directory).map_err(|error| ToolError::Failed(error.to_string()))?;
    Ok(directory)
}

/// resolves a path inside the task workspace. parent references and symbolic
/// links are refused; the result never escapes the workspace root.
pub(crate) fn confined(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    path: &str,
) -> Result<PathBuf, ToolError> {
    let root = task_dir(runtime, ctx)?;
    let relative = path.trim().trim_start_matches('/');
    if relative.is_empty() {
        return Ok(root);
    }
    let candidate = Path::new(relative);
    if candidate
        .components()
        .any(|component| !matches!(component, Component::Normal(_)))
    {
        return Err(ToolError::Denied(
            "only plain relative paths inside the task workspace are allowed".into(),
        ));
    }
    let mut current = root.clone();
    for component in candidate.components() {
        current.push(component);
        match std::fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(ToolError::Denied(
                    "symbolic links are not followed in the task workspace".into(),
                ));
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    let target = root.join(candidate);
    if target.exists() {
        let (canonical, root) = (target.canonicalize(), root.canonicalize());
        if let (Ok(canonical), Ok(root)) = (canonical, root)
            && !canonical.starts_with(&root)
        {
            return Err(ToolError::Denied("path escapes the task workspace".into()));
        }
    }
    Ok(target)
}

pub(crate) fn regular_file(path: &Path) -> Result<std::fs::Metadata, ToolError> {
    let metadata = std::fs::metadata(path).map_err(|error| ToolError::Failed(error.to_string()))?;
    if !metadata.is_file() {
        return Err(ToolError::InvalidInput("path is not a regular file".into()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.nlink() > 1 {
            return Err(ToolError::Denied(
                "hard-linked files are not read from the task workspace".into(),
            ));
        }
    }
    Ok(metadata)
}

fn lossy(bytes: Vec<u8>) -> String {
    String::from_utf8_lossy(&bytes).into_owned()
}

pub(crate) fn read(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let path = confined(runtime, ctx, text(args, "path").unwrap_or_default())?;
    regular_file(&path)?;
    let metadata =
        std::fs::metadata(&path).map_err(|error| ToolError::Failed(error.to_string()))?;
    let max = (args.get("limit").and_then(Value::as_u64).unwrap_or(2000) as usize).clamp(1, 10_000);
    let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
    let bytes = std::fs::read(&path).map_err(|error| ToolError::Failed(error.to_string()))?;
    let text = lossy(bytes);
    let lines: Vec<&str> = text
        .lines()
        .skip(offset.saturating_sub(1))
        .take(max)
        .collect();
    Ok(HandlerOutput::untrusted(json!({
        "path": path.display().to_string(),
        "bytes": metadata.len(),
        "lines": lines.len(),
        "content": lines.join("\n"),
    })))
}

pub(crate) fn write(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let path = confined(runtime, ctx, text(args, "path").unwrap_or_default())?;
    let content = text(args, "content").unwrap_or_default();
    if content.len() > MAX_FILE {
        return Err(ToolError::InvalidInput("content exceeds 1 MiB".into()));
    }
    if let Some(parent) = path.parent()
        && std::fs::create_dir_all(parent).is_err()
    {
        return Err(ToolError::Failed(
            "the directory could not be created".into(),
        ));
    }
    std::fs::write(&path, content).map_err(|error| ToolError::Failed(error.to_string()))?;
    Ok(HandlerOutput::changed(
        json!({"path": path.display().to_string(), "bytes": content.len()}),
    ))
}

fn edit_text(source: &str, old: &str, new: &str, all: bool) -> Result<String, ToolError> {
    if old.is_empty() {
        return Err(ToolError::InvalidInput(
            "old_string must not be empty".into(),
        ));
    }
    let count = source.matches(old).count();
    if count == 0 {
        return Err(ToolError::Failed("old_string was not found".into()));
    }
    if count > 1 && !all {
        return Err(ToolError::Failed(format!(
            "old_string matches {count} times; make it unique"
        )));
    }
    Ok(if all {
        source.replace(old, new)
    } else {
        source.replacen(old, new, 1)
    })
}

pub(crate) fn edit(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let path = confined(runtime, ctx, text(args, "path").unwrap_or_default())?;
    regular_file(&path)?;
    let source = lossy(std::fs::read(&path).map_err(|error| ToolError::Failed(error.to_string()))?);
    let all = args
        .get("replace_all")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let updated = edit_text(
        &source,
        text(args, "old_string").unwrap_or_default(),
        args.get("new_string")
            .and_then(Value::as_str)
            .unwrap_or_default(),
        all,
    )?;
    std::fs::write(&path, updated).map_err(|error| ToolError::Failed(error.to_string()))?;
    Ok(HandlerOutput::changed(
        json!({"path": path.display().to_string()}),
    ))
}

pub(crate) fn multiedit(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let path = confined(runtime, ctx, text(args, "path").unwrap_or_default())?;
    regular_file(&path)?;
    let source = lossy(std::fs::read(&path).map_err(|error| ToolError::Failed(error.to_string()))?);
    let edits = match args.get("edits") {
        Some(Value::Array(items)) if !items.is_empty() => items.clone(),
        _ => {
            return Err(ToolError::InvalidInput(
                "edits must be a non-empty array".into(),
            ));
        }
    };
    let mut updated = source;
    for change in edits.iter().take(50) {
        updated = edit_text(
            &updated,
            change
                .get("old_string")
                .and_then(Value::as_str)
                .unwrap_or_default(),
            change
                .get("new_string")
                .and_then(Value::as_str)
                .unwrap_or_default(),
            false,
        )?;
    }
    std::fs::write(&path, updated).map_err(|error| ToolError::Failed(error.to_string()))?;
    Ok(HandlerOutput::changed(
        json!({"path": path.display().to_string(), "edits": edits.len()}),
    ))
}

pub(crate) fn ls(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let path = confined(runtime, ctx, text(args, "path").unwrap_or_default())?;
    let metadata =
        std::fs::metadata(&path).map_err(|error| ToolError::Failed(error.to_string()))?;
    if metadata.is_file() {
        return Ok(HandlerOutput::read(
            json!({"path": path.display().to_string(), "bytes": metadata.len()}),
        ));
    }
    let mut entries: Vec<Value> = std::fs::read_dir(&path)
        .map_err(|error| ToolError::Failed(error.to_string()))?
        .filter_map(|entry| entry.ok())
        .take(1000)
        .map(|entry| {
            let kind = entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false);
            json!({"name": entry.file_name().to_string_lossy(), "directory": kind})
        })
        .collect();
    entries.sort_by_key(|entry| entry["name"].as_str().unwrap_or_default().to_owned());
    Ok(HandlerOutput::read(
        json!({"path": path.display().to_string(), "entries": entries}),
    ))
}

/// shell-style wildcard match on one path component.
fn wildcard(pattern: &str, name: &str) -> bool {
    fn inner(pattern: &[char], name: &[char]) -> bool {
        match (pattern.first(), name.first()) {
            (None, None) => true,
            (Some('*'), _) => {
                inner(&pattern[1..], name) || (!name.is_empty() && inner(pattern, &name[1..]))
            }
            (Some('?'), Some(_)) => inner(&pattern[1..], &name[1..]),
            (Some(want), Some(have)) => want == have && inner(&pattern[1..], &name[1..]),
            _ => false,
        }
    }
    inner(
        &pattern.chars().collect::<Vec<_>>(),
        &name.chars().collect::<Vec<_>>(),
    )
}

fn walk(directory: &Path, visited: &mut usize, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        *visited += 1;
        if *visited > 4000 || out.len() >= 500 {
            return;
        }
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_symlink() {
            continue;
        }
        let path = entry.path();
        if kind.is_dir() {
            walk(&path, visited, out);
        } else if path.is_file() {
            out.push(path);
        }
    }
}

pub(crate) fn glob(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let pattern = text(args, "pattern").unwrap_or_default();
    if pattern.is_empty() {
        return Err(ToolError::InvalidInput("pattern is required".into()));
    }
    let directory = confined(runtime, ctx, text(args, "path").unwrap_or_default())?;
    if !directory.is_dir() {
        return Err(ToolError::InvalidInput("path is not a directory".into()));
    }
    let (anchor, name_pattern) = if let Some((head, tail)) = pattern.rsplit_once('/') {
        (PathBuf::from(head), tail)
    } else {
        (PathBuf::new(), pattern)
    };
    let mut files = Vec::new();
    let mut visited = 0;
    walk(&directory, &mut visited, &mut files);
    let matches: Vec<String> = files
        .into_iter()
        .filter(|path| {
            let parent_anchor = path.parent().unwrap_or(Path::new(""));
            let relative = parent_anchor
                .strip_prefix(&directory)
                .unwrap_or(parent_anchor);
            relative == anchor.as_path()
                || anchor == Path::new("**")
                    && wildcard(
                        name_pattern,
                        &path.file_name().unwrap_or_default().to_string_lossy(),
                    )
        })
        .take(200)
        .map(|path| path.display().to_string())
        .collect();
    Ok(HandlerOutput::read(
        json!({"matches": matches, "visited": visited}),
    ))
}

/// searches file text without invoking an external search program.
pub(crate) fn grep(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    let pattern = text(args, "pattern").unwrap_or_default().to_lowercase();
    if pattern.is_empty() {
        return Err(ToolError::InvalidInput("pattern is required".into()));
    }
    let directory = confined(runtime, ctx, text(args, "path").unwrap_or_default())?;
    if !directory.is_dir() {
        return Err(ToolError::InvalidInput("path is not a directory".into()));
    }
    let mut files = Vec::new();
    let mut visited = 0;
    walk(&directory, &mut visited, &mut files);
    let mut hits = Vec::new();
    let max_hits = limit(args, "limit", 100, 500);
    'files: for file in files {
        let Ok(metadata) = std::fs::metadata(&file) else {
            continue;
        };
        if metadata.len() as usize > MAX_SEARCH {
            continue;
        }
        let Ok(bytes) = std::fs::read(&file) else {
            continue;
        };
        for (index, line) in lossy(bytes).lines().enumerate() {
            if line.to_lowercase().contains(&pattern) {
                hits.push(json!({"path": file.display().to_string(), "line": index + 1, "text": line.chars().take(500).collect::<String>()}));
                if hits.len() >= max_hits {
                    break 'files;
                }
            }
        }
    }
    Ok(HandlerOutput::untrusted(
        json!({"matches": hits, "visited": visited}),
    ))
}
