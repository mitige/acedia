#![forbid(unsafe_code)]
//! operator-only tampering hooks. a hook is a small constrained script that
//! runs inside the recording proxy after the declarative rewrite rules of its
//! phase. hooks are off until the operator turns the kill switch on, are
//! created disabled, are sealed at rest because a source may hold a signing
//! key, never appear as an agent tool, and fail open: a hook that fails
//! changes nothing and leaves a trace line with the reason.

mod lang;

use crate::rewrite::{Matchers, Phase, RewriteRequest, RewriteResponse, TraceLine};
use acedia_core::guard::{GuardError, SecretBox};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub use lang::{
    FORBIDDEN_HEADERS, Fault, HOOK_ERROR, HOOK_TIMEOUT, MAX_BODY, MAX_DEPTH, MAX_MEMORY,
    MAX_PATTERN, MAX_STEPS, Message,
};

/// hooks that may be stored, and how many of them may run.
pub const MAX_HOOKS: usize = 50;
pub const MAX_ENABLED_HOOKS: usize = 20;
/// revisions kept per hook.
pub const MAX_REVISIONS: usize = 20;
/// longest hook source.
pub const MAX_SOURCE: usize = 64 << 10;
/// the environment variable that allows hooks to run at all.
pub const KILL_SWITCH: &str = "ACEDIA_TAMPER_HOOKS_ENABLED";

/// one tampering hook.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Hook {
    pub id: u64,
    pub name: String,
    pub enabled: bool,
    pub phase: Phase,
    pub priority: i64,
    #[serde(default)]
    pub matchers: Matchers,
    pub source: String,
    pub version: u64,
}

/// a hook as an operator submits it: the store assigns the id and the version.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct HookDraft {
    pub name: String,
    pub phase: Phase,
    #[serde(default)]
    pub priority: i64,
    #[serde(default)]
    pub matchers: Matchers,
    pub source: String,
}

impl Hook {
    /// the first reason a hook cannot be stored. the message never quotes the
    /// source beyond the name of what is unknown.
    pub fn validate(&self) -> Result<lang::Program, String> {
        if self.name.trim().is_empty() {
            return Err("name cannot be empty".into());
        }
        if self.source.len() > MAX_SOURCE {
            return Err(format!("source exceeds {MAX_SOURCE} bytes"));
        }
        lang::compile(&self.source, self.phase).map_err(|fault| fault.detail)
    }

    /// compact metadata for the trace; the source itself never reaches a trace.
    pub fn snapshot(&self) -> String {
        serde_json::json!({
            "kind": "hook",
            "id": self.id,
            "name": self.name,
            "version": self.version,
            "sha256": format!("{:x}", Sha256::digest(self.source.as_bytes())),
        })
        .to_string()
    }
}

struct CompiledHook {
    hook: Hook,
    program: lang::Program,
    matchers: Option<crate::rewrite::MatcherCheck>,
}

/// the hooks of one recording proxy, in execution order.
pub struct HookSet {
    request: Vec<CompiledHook>,
    response: Vec<CompiledHook>,
    load_errors: BTreeMap<u64, String>,
    trace_key: Option<[u8; 32]>,
}

/// what the hooks of a phase did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HookOutcome {
    pub request: RewriteRequest,
    pub response: RewriteResponse,
    pub lines: Vec<TraceLine>,
}

/// the result of a dry run against synthetic messages.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DryRun {
    pub hook_id: u64,
    pub version: u64,
    /// `applied`, `unchanged`, `skipped` or `error`.
    pub outcome: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub changed_fields: Vec<String>,
    /// the messages after the hook; present unless the hook was skipped.
    pub request: Option<lang::Message>,
    pub response: Option<lang::Message>,
}

/// the response phase of the virtual machine sees the request as sent.
fn message_of(request: &RewriteRequest) -> Message {
    Message {
        scheme: request.url.scheme().to_owned(),
        host: request.url.host_str().unwrap_or_default().to_owned(),
        port: request.url.port_or_known_default().unwrap_or(80),
        method: request.method.clone(),
        path: request.url.path().to_owned(),
        raw_query: request.url.query().unwrap_or_default().to_owned(),
        headers: request.headers.clone(),
        status: 0,
        body: request.body.clone(),
    }
}

/// writes a message back into the request it came from. only the method, the
/// path, the query, the headers and the body can differ.
fn request_from(request: &RewriteRequest, message: &Message) -> RewriteRequest {
    let mut next = request.clone();
    next.method = message.method.clone();
    if message.path != request.url.path() {
        next.url.set_path(&message.path);
    }
    let query = (!message.raw_query.is_empty()).then(|| message.raw_query.as_str());
    if query != request.url.query() {
        next.url.set_query(query);
    }
    next.headers = message.headers.clone();
    next.body = message.body.clone();
    next
}

/// the fields that differ between two messages.
fn changed_fields(before: &Message, after: &Message) -> Vec<String> {
    let mut fields = Vec::new();
    if before.method != after.method {
        fields.push("method".to_owned());
    }
    if before.path != after.path {
        fields.push("path".to_owned());
    }
    if before.raw_query != after.raw_query {
        fields.push("query".to_owned());
    }
    if before.status != after.status {
        fields.push("status".to_owned());
    }
    if before.body != after.body {
        fields.push("body".to_owned());
    }
    let header = |message: &Message, name: &str| -> Vec<String> {
        message
            .headers
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.clone())
            .collect()
    };
    let mut names: Vec<String> = before
        .headers
        .iter()
        .chain(after.headers.iter())
        .map(|(name, _)| name.clone())
        .collect();
    names.sort();
    names.dedup();
    for name in names {
        if header(before, &name) != header(after, &name) {
            fields.push(format!("header:{name}"));
        }
    }
    fields
}

impl HookSet {
    /// compiles the enabled hooks. one that fails validation is left out and
    /// reported by `load_errors`; it never runs.
    pub fn compile(hooks: &[Hook], trace_key: Option<[u8; 32]>) -> Self {
        let mut enabled: Vec<&Hook> = hooks.iter().filter(|hook| hook.enabled).collect();
        enabled.sort_by_key(|hook| (hook.priority, hook.id));
        enabled.truncate(MAX_ENABLED_HOOKS);
        let mut set = Self {
            request: Vec::new(),
            response: Vec::new(),
            load_errors: BTreeMap::new(),
            trace_key,
        };
        for hook in enabled {
            let compiled = hook.validate().and_then(|program| {
                let matchers = if hook.matchers == Matchers::default() {
                    Ok(None)
                } else {
                    crate::rewrite::MatcherCheck::compile(&hook.matchers, hook.phase).map(Some)
                };
                matchers.map(|matchers| CompiledHook {
                    hook: hook.clone(),
                    program,
                    matchers,
                })
            });
            match compiled {
                Ok(compiled) => {
                    if compiled.hook.phase == Phase::Request {
                        set.request.push(compiled);
                    } else {
                        set.response.push(compiled);
                    }
                }
                Err(error) => {
                    set.load_errors.insert(hook.id, error);
                }
            }
        }
        set
    }

    /// an empty set: no hook runs.
    pub fn none() -> Self {
        Self::compile(&[], None)
    }

    pub fn len(&self, phase: Phase) -> usize {
        match phase {
            Phase::Request => self.request.len(),
            Phase::Response => self.response.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.request.is_empty() && self.response.is_empty()
    }

    pub fn load_errors(&self) -> &BTreeMap<u64, String> {
        &self.load_errors
    }

    /// the ids of the running hooks, in execution order.
    pub fn hook_ids(&self) -> Vec<u64> {
        self.request
            .iter()
            .chain(self.response.iter())
            .map(|hook| hook.hook.id)
            .collect()
    }

    /// runs the hooks of a phase over the message as the rewrite rules left
    /// it. `tainted` names the fields a sensitive rule wrote: a hook line for
    /// such a field carries no value.
    pub fn apply(
        &self,
        phase: Phase,
        request: &RewriteRequest,
        response: &RewriteResponse,
        stream: bool,
        tainted: &[String],
    ) -> HookOutcome {
        let hooks = match phase {
            Phase::Request => &self.request,
            Phase::Response => &self.response,
        };
        let mut outcome = HookOutcome {
            request: request.clone(),
            response: response.clone(),
            lines: Vec::new(),
        };
        if hooks.is_empty() {
            return outcome;
        }
        let upgrade = !crate::rewrite::values_is_empty(&request.headers, "upgrade");
        for hook in hooks {
            let line = |field: &str, outcome: &str, reason: &str| TraceLine {
                phase,
                rule_id: hook.hook.id,
                rule_snapshot: hook.hook.snapshot(),
                action: "hook".into(),
                field: field.into(),
                outcome: outcome.into(),
                reason: reason.into(),
                before_hash: String::new(),
                after_hash: String::new(),
                after: None,
            };
            if let Some(matchers) = &hook.matchers
                && !matchers.matches(&outcome.request, &outcome.response)
            {
                continue;
            }
            // a hook never touches a stream, a binary, compressed or large body.
            let skipped = if upgrade || stream {
                Some("not rewritten: stream")
            } else if crate::rewrite::body_skip(&outcome.request.headers, &outcome.request.body)
                .is_some()
            {
                crate::rewrite::body_skip(&outcome.request.headers, &outcome.request.body)
            } else {
                crate::rewrite::body_skip(&outcome.response.headers, &outcome.response.body)
            };
            if let Some(reason) = skipped {
                outcome.lines.push(line("", "skipped", reason));
                continue;
            }
            let mut working_request = message_of(&outcome.request);
            let mut working_response = message_of(&outcome.response);
            working_response.status = outcome.response.status;
            working_response.headers = outcome.response.headers.clone();
            working_response.body = outcome.response.body.clone();
            let before_request = working_request.clone();
            let before_response = working_response.clone();
            match lang::run(
                &hook.program,
                phase,
                &mut working_request,
                &mut working_response,
            ) {
                lang::Outcome::Failed(fault) => {
                    outcome.lines.push(line("", "error", fault.class));
                }
                lang::Outcome::Done => {
                    let next_request = request_from(&outcome.request, &working_request);
                    let next_response = RewriteResponse {
                        status: working_response.status,
                        headers: working_response.headers.clone(),
                        body: working_response.body.clone(),
                    };
                    let mut fields = changed_fields(&before_request, &working_request);
                    fields.extend(
                        changed_fields(&before_response, &working_response)
                            .into_iter()
                            .map(|field| {
                                if field == "status" || field == "body" {
                                    field
                                } else {
                                    format!("response {field}")
                                }
                            }),
                    );
                    for field in fields {
                        let sensitive = tainted.contains(&field);
                        let mut trace = line(&field, "applied", "");
                        let (before, after) = field_values(
                            &before_request,
                            &before_response,
                            &working_request,
                            &working_response,
                            &field,
                        );
                        trace.before_hash = hash(&before, sensitive, self.trace_key);
                        trace.after_hash = hash(&after, sensitive, self.trace_key);
                        if !sensitive
                            && field != "body"
                            && field != "response body"
                            && after.len() <= 4096
                        {
                            trace.after = Some(String::from_utf8_lossy(&after).into_owned());
                        }
                        outcome.lines.push(trace);
                    }
                    outcome.request = next_request;
                    outcome.response = next_response;
                }
            }
        }
        outcome
    }

    /// runs one hook over synthetic messages without touching live traffic.
    pub fn dry_run(
        &self,
        hook_id: u64,
        request: Message,
        response: Message,
    ) -> Result<DryRun, String> {
        let compiled = self
            .request
            .iter()
            .chain(self.response.iter())
            .find(|hook| hook.hook.id == hook_id)
            .ok_or_else(|| format!("hook {hook_id} is not loaded"))?;
        let mut working_request = request;
        let mut working_response = response;
        let before_request = working_request.clone();
        let before_response = working_response.clone();
        let mut run = DryRun {
            hook_id,
            version: compiled.hook.version,
            outcome: "applied".into(),
            reason: String::new(),
            changed_fields: Vec::new(),
            request: Some(working_request.clone()),
            response: Some(working_response.clone()),
        };
        match lang::run(
            &compiled.program,
            compiled.hook.phase,
            &mut working_request,
            &mut working_response,
        ) {
            lang::Outcome::Failed(fault) => {
                run.outcome = "error".into();
                run.reason = format!("{}: {}", fault.class, fault.detail);
                run.request = Some(before_request);
                run.response = Some(before_response);
            }
            lang::Outcome::Done => {
                run.changed_fields = changed_fields(&before_request, &working_request);
                run.changed_fields.extend(
                    changed_fields(&before_response, &working_response)
                        .into_iter()
                        .map(|field| format!("response {field}")),
                );
                if run.changed_fields.is_empty() {
                    run.outcome = "unchanged".into();
                }
                run.request = Some(working_request);
                run.response = Some(working_response);
            }
        }
        Ok(run)
    }
}

fn field_values(
    before_request: &Message,
    before_response: &Message,
    after_request: &Message,
    after_response: &Message,
    field: &str,
) -> (Vec<u8>, Vec<u8>) {
    let response = field.starts_with("response ");
    let name = field.trim_start_matches("response ");
    let (before, after) = if response {
        (before_response, after_response)
    } else {
        (before_request, after_request)
    };
    if let Some(header) = name.strip_prefix("header:") {
        let values = |message: &Message| -> Vec<u8> {
            message
                .headers
                .iter()
                .filter(|(key, _)| key.eq_ignore_ascii_case(header))
                .map(|(_, value)| format!("{value}\n"))
                .collect::<String>()
                .into_bytes()
        };
        return (values(before), values(after));
    }
    let read = |message: &Message| -> Vec<u8> {
        match name {
            "method" => message.method.as_bytes().to_vec(),
            "path" => message.path.as_bytes().to_vec(),
            "query" => message.raw_query.as_bytes().to_vec(),
            "status" => message.status.to_string().into_bytes(),
            _ => message.body.clone(),
        }
    };
    (read(before), read(after))
}

fn hash(bytes: &[u8], secret: bool, key: Option<[u8; 32]>) -> String {
    if secret {
        return match key {
            Some(key) => crate::rewrite::sensitive_fingerprint(key, bytes),
            None => String::new(),
        };
    }
    format!("{:x}", Sha256::digest(bytes))
}

/// a failed read or write of the sealed hook store.
#[derive(Debug, thiserror::Error)]
pub enum HookStoreError {
    #[error("hook storage failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("hook storage is sealed with another key: {0}")]
    Crypto(#[from] GuardError),
    #[error("hook storage is malformed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("{0}")]
    Invalid(String),
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Document {
    #[serde(default)]
    hooks: Vec<Hook>,
    #[serde(default)]
    versions: BTreeMap<u64, Vec<Hook>>,
    #[serde(default)]
    next_id: u64,
}

/// the sealed hook configuration of one home.
pub struct HookStore {
    path: PathBuf,
    secrets: SecretBox,
    document: parking_lot::RwLock<Document>,
}

impl HookStore {
    /// opens the store in a directory, creating it on first use.
    pub fn open(directory: &Path, secrets: SecretBox) -> Result<Self, HookStoreError> {
        std::fs::create_dir_all(directory)?;
        let path = directory.join("hooks.sealed");
        let mut document = match std::fs::read_to_string(&path) {
            Ok(sealed) => serde_json::from_slice(
                &secrets
                    .open("tamper.hooks", &sealed)
                    .map_err(HookStoreError::Crypto)?,
            )?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Document::default(),
            Err(error) => return Err(error.into()),
        };
        if document.next_id == 0 {
            document.next_id = 1;
        }
        Ok(Self {
            path,
            secrets,
            document: parking_lot::RwLock::new(document),
        })
    }

    fn save(&self, document: &Document) -> Result<(), HookStoreError> {
        let plain = serde_json::to_vec(document)?;
        let sealed = self
            .secrets
            .seal("tamper.hooks", &plain)
            .map_err(HookStoreError::Crypto)?;
        let temporary = self.path.with_extension("tmp");
        std::fs::write(&temporary, sealed.as_bytes())?;
        std::fs::rename(&temporary, &self.path)?;
        Ok(())
    }

    /// the stored hooks in execution order.
    pub fn list(&self) -> Vec<Hook> {
        let mut hooks = self.document.read().hooks.clone();
        hooks.sort_by_key(|hook| (hook.priority, hook.id));
        hooks
    }

    pub fn get(&self, id: u64) -> Option<Hook> {
        self.document
            .read()
            .hooks
            .iter()
            .find(|hook| hook.id == id)
            .cloned()
    }

    /// whether the environment lets hooks run at all.
    pub fn kill_switch_on() -> bool {
        std::env::var(KILL_SWITCH)
            .is_ok_and(|value| value == "1" || value.eq_ignore_ascii_case("true"))
    }

    /// stores a new hook. it is always created disabled.
    pub fn create(&self, draft: &HookDraft) -> Result<Hook, HookStoreError> {
        let mut document = self.document.write();
        if document.hooks.len() >= MAX_HOOKS {
            return Err(HookStoreError::Invalid(format!(
                "at most {MAX_HOOKS} hooks can be stored"
            )));
        }
        let id = document.next_id;
        let hook = Hook {
            id,
            name: draft.name.clone(),
            enabled: false,
            phase: draft.phase,
            priority: draft.priority,
            matchers: draft.matchers.clone(),
            source: draft.source.clone(),
            version: 1,
        };
        hook.validate().map_err(HookStoreError::Invalid)?;
        document.next_id += 1;
        document.hooks.push(hook.clone());
        self.save(&document)?;
        Ok(hook)
    }

    /// replaces a hook with a new version; the previous one is kept as a
    /// revision, the newest `MAX_REVISIONS` of them.
    pub fn update(&self, id: u64, draft: &HookDraft) -> Result<Hook, HookStoreError> {
        let mut document = self.document.write();
        let at = document
            .hooks
            .iter()
            .position(|hook| hook.id == id)
            .ok_or_else(|| HookStoreError::Invalid(format!("hook {id} is not stored")))?;
        let mut next = document.hooks[at].clone();
        next.name = draft.name.clone();
        next.phase = draft.phase;
        next.priority = draft.priority;
        next.matchers = draft.matchers.clone();
        next.source = draft.source.clone();
        next.validate().map_err(HookStoreError::Invalid)?;
        let previous = document.hooks[at].clone();
        let revisions = document.versions.entry(id).or_default();
        revisions.push(previous);
        if revisions.len() > MAX_REVISIONS {
            let excess = revisions.len() - MAX_REVISIONS;
            revisions.drain(..excess);
        }
        next.version += 1;
        document.hooks[at] = next.clone();
        self.save(&document)?;
        Ok(next)
    }

    pub fn delete(&self, id: u64) -> Result<(), HookStoreError> {
        let mut document = self.document.write();
        let before = document.hooks.len();
        document.hooks.retain(|hook| hook.id != id);
        if document.hooks.len() == before {
            return Err(HookStoreError::Invalid(format!("hook {id} is not stored")));
        }
        document.versions.remove(&id);
        self.save(&document)?;
        Ok(())
    }

    /// turns a hook on or off. a hook that fails validation cannot be turned
    /// on, and at most `MAX_ENABLED_HOOKS` run.
    pub fn set_enabled(&self, id: u64, enabled: bool) -> Result<Hook, HookStoreError> {
        let mut document = self.document.write();
        let at = document
            .hooks
            .iter()
            .position(|hook| hook.id == id)
            .ok_or_else(|| HookStoreError::Invalid(format!("hook {id} is not stored")))?;
        if enabled {
            document.hooks[at]
                .validate()
                .map_err(HookStoreError::Invalid)?;
            let running = document
                .hooks
                .iter()
                .filter(|hook| hook.enabled && hook.id != id)
                .count();
            if running >= MAX_ENABLED_HOOKS {
                return Err(HookStoreError::Invalid(format!(
                    "at most {MAX_ENABLED_HOOKS} hooks can run"
                )));
            }
        }
        document.hooks[at].enabled = enabled;
        let hook = document.hooks[at].clone();
        self.save(&document)?;
        Ok(hook)
    }

    /// the revisions of a hook, newest first.
    pub fn versions(&self, id: u64) -> Vec<Hook> {
        let mut revisions = self
            .document
            .read()
            .versions
            .get(&id)
            .cloned()
            .unwrap_or_default();
        revisions.reverse();
        revisions
    }

    /// restores an earlier revision as a new version of the hook.
    pub fn rollback(&self, id: u64, version: u64) -> Result<Hook, HookStoreError> {
        let revision = self
            .versions(id)
            .into_iter()
            .find(|hook| hook.version == version)
            .ok_or_else(|| {
                HookStoreError::Invalid(format!("hook {id} has no version {version}"))
            })?;
        let draft = HookDraft {
            name: revision.name,
            phase: revision.phase,
            priority: revision.priority,
            matchers: revision.matchers,
            source: revision.source,
        };
        self.update(id, &draft)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOURCE: &str = r#"fn OnRequest(req) { req.SetHeader("X-Hook", "on"); }"#;

    fn draft(source: &str, phase: Phase) -> HookDraft {
        HookDraft {
            name: "fixture".into(),
            phase,
            priority: 1,
            matchers: Matchers::default(),
            source: source.into(),
        }
    }

    fn input(url: &str, body: &[u8]) -> (RewriteRequest, RewriteResponse) {
        let request = RewriteRequest {
            method: "GET".into(),
            url: url::Url::parse(url).unwrap(),
            headers: vec![("X-Old".into(), "1".into())],
            body: body.to_vec(),
        };
        let response = RewriteResponse {
            status: 200,
            headers: vec![],
            body: b"{}".to_vec(),
        };
        (request, response)
    }

    #[test]
    fn hooks_run_after_the_rules_and_fail_open() {
        let hooks = vec![
            Hook {
                id: 2,
                name: "second".into(),
                enabled: true,
                phase: Phase::Request,
                priority: 5,
                matchers: Matchers::default(),
                source: r#"fn OnRequest(req) { req.AddHeader("X-Order", "second"); req.SetHeader("X-Secret", "s3cret-value"); }"#.into(),
                version: 1,
            },
            Hook {
                id: 1,
                name: "first".into(),
                enabled: true,
                phase: Phase::Request,
                priority: 1,
                matchers: Matchers::default(),
                source: r#"fn OnRequest(req) { req.AddHeader("X-Order", "first"); req.Body = "{\"hooked\":true}"; }"#.into(),
                version: 3,
            },
            Hook {
                id: 3,
                name: "fails".into(),
                enabled: true,
                phase: Phase::Request,
                priority: 9,
                matchers: Matchers::default(),
                source: r#"fn OnRequest(req) { req.SetHeader("X-Never", "1"); req.Host = "evil.test"; }"#.into(),
                version: 1,
            },
            Hook {
                id: 4,
                name: "invalid".into(),
                enabled: true,
                phase: Phase::Request,
                priority: 1,
                matchers: Matchers::default(),
                source: "fn OnRequest(req) { os.Exit(1); }".into(),
                version: 1,
            },
            Hook {
                id: 5,
                name: "disabled".into(),
                enabled: false,
                phase: Phase::Request,
                priority: 1,
                matchers: Matchers::default(),
                source: SOURCE.into(),
                version: 1,
            },
        ];
        let set = HookSet::compile(&hooks, Some([9; 32]));
        assert_eq!(set.hook_ids(), [1, 2, 3]);
        assert_eq!(set.load_errors().len(), 1);
        assert!(set.load_errors()[&4].contains("unknown method"));
        let (request, response) = input("http://a.test/one", b"{}");
        let outcome = set.apply(Phase::Request, &request, &response, false, &[]);
        assert_eq!(
            outcome
                .request
                .headers
                .iter()
                .filter(|(name, _)| name == "X-Order")
                .map(|(_, value)| value.as_str())
                .collect::<Vec<_>>(),
            ["first", "second"]
        );
        assert_eq!(outcome.request.body, br#"{"hooked":true}"#);
        // the failed hook changed nothing and left its reason.
        assert!(
            outcome
                .request
                .headers
                .iter()
                .all(|(name, _)| name != "X-Never")
        );
        let failed = outcome.lines.iter().find(|line| line.rule_id == 3).unwrap();
        assert_eq!(
            (
                failed.outcome.as_str(),
                failed.reason.as_str(),
                failed.field.as_str()
            ),
            ("error", "forbidden_mutation", "")
        );
        assert!(failed.rule_snapshot.contains("\"kind\":\"hook\""));
        assert!(
            !outcome
                .lines
                .iter()
                .any(|line| line.rule_snapshot.contains("s3cret"))
        );
        // every applied field has a trace line with a value and a hash.
        let applied: Vec<&str> = outcome
            .lines
            .iter()
            .filter(|line| line.outcome == "applied")
            .map(|line| line.field.as_str())
            .collect();
        assert_eq!(
            applied,
            [
                "body",
                "header:X-Order",
                "header:X-Order",
                "header:X-Secret"
            ]
        );
        let secret = outcome
            .lines
            .iter()
            .find(|line| line.field == "header:X-Secret")
            .unwrap();
        assert_eq!(secret.after.as_deref(), Some("s3cret-value"));
        assert_eq!(secret.after_hash.len(), 64);
        // a field a sensitive rule wrote stays masked in the hook trace.
        let outcome = set.apply(
            Phase::Request,
            &request,
            &response,
            false,
            &["header:X-Secret".to_owned()],
        );
        let secret = outcome
            .lines
            .iter()
            .find(|line| line.field == "header:X-Secret")
            .unwrap();
        assert_eq!(secret.after, None);
        assert_eq!(secret.after_hash.len(), 64);
        assert_ne!(secret.before_hash, secret.after_hash);
        // a matchers filter keeps a hook away from the exchange.
        let mut selective = hooks[1].clone();
        selective.matchers.url_regex = "^/other$".into();
        let set = HookSet::compile(&[selective], None);
        let outcome = set.apply(Phase::Request, &request, &response, false, &[]);
        assert!(outcome.lines.is_empty());
        assert_eq!(outcome.request, request);
    }

    #[test]
    fn streams_binary_and_large_bodies_are_skipped() {
        let hooks = vec![Hook {
            id: 1,
            name: "fixture".into(),
            enabled: true,
            phase: Phase::Request,
            priority: 1,
            matchers: Matchers::default(),
            source: SOURCE.into(),
            version: 1,
        }];
        let set = HookSet::compile(&hooks, None);
        let (request, response) = input("http://a.test/", b"{}");
        let mut binary = request.clone();
        binary.body = vec![0, 1, 2];
        let outcome = set.apply(Phase::Request, &binary, &response, false, &[]);
        assert_eq!(outcome.lines[0].reason, "not rewritten: binary");
        let mut encoded = request.clone();
        encoded.headers = vec![("Content-Encoding".into(), "gzip".into())];
        let outcome = set.apply(Phase::Request, &encoded, &response, false, &[]);
        assert_eq!(outcome.lines[0].reason, "not rewritten: content-encoding");
        let outcome = set.apply(Phase::Request, &request, &response, true, &[]);
        assert_eq!(outcome.lines[0].reason, "not rewritten: stream");
        // the response phase runs the response hooks over the message as sent.
        let mut response_hook = hooks[0].clone();
        response_hook.phase = Phase::Response;
        response_hook.source = r#"fn OnResponse(req, resp) { resp.Status = 299; resp.SetHeader("X-Resp", "1"); req.Path = "/no"; }"#.into();
        let set = HookSet::compile(&[response_hook], None);
        let outcome = set.apply(Phase::Response, &request, &response, false, &[]);
        let failed = outcome
            .lines
            .iter()
            .find(|line| line.outcome == "error")
            .unwrap();
        assert_eq!(failed.reason, "forbidden_mutation");
        assert_eq!(outcome.response, response);
        response_hook.source =
            r#"fn OnResponse(req, resp) { resp.Status = 299; resp.SetHeader("X-Resp", "1"); }"#
                .into();
        let set = HookSet::compile(&[response_hook.clone()], None);
        let outcome = set.apply(Phase::Response, &request, &response, false, &[]);
        assert_eq!(outcome.response.status, 299);
        assert_eq!(outcome.response.headers[0].0, "X-Resp");
        assert_eq!(outcome.request, request);
        let fields: Vec<&str> = outcome
            .lines
            .iter()
            .map(|line| line.field.as_str())
            .collect();
        assert_eq!(fields, ["response status", "response header:X-Resp"]);
        // a dry run reports the changes of a hook without touching traffic.
        let run = set
            .dry_run(1, message_of(&request), message_of(&response))
            .unwrap();
        assert_eq!(run.outcome, "applied");
        assert_eq!(
            run.changed_fields,
            ["response status", "response header:X-Resp"]
        );
        let mut broken = response_hook;
        broken.source = "fn OnResponse(req, resp) { resp.Status = 999; }".into();
        let set = HookSet::compile(&[broken], None);
        let run = set
            .dry_run(1, message_of(&request), message_of(&response))
            .unwrap();
        assert_eq!(run.outcome, "error");
        assert!(run.reason.starts_with("invalid_status"));
        assert_eq!(run.response.as_ref().unwrap().status, 200);
    }

    #[test]
    fn hooks_are_sealed_disabled_and_versioned() {
        let directory = tempfile::tempdir().unwrap();
        let secrets = SecretBox::new([41; 32]);
        let store = HookStore::open(directory.path(), secrets.clone()).unwrap();
        assert!(!HookStore::kill_switch_on() || std::env::var(KILL_SWITCH).is_ok());
        let created = store.create(&draft(SOURCE, Phase::Request)).unwrap();
        assert!(!created.enabled);
        assert_eq!((created.id, created.version), (1, 1));
        // a source that does not compile is refused.
        assert!(
            store
                .create(&draft("fn Nope() { }", Phase::Request))
                .is_err()
        );
        assert_eq!(store.list().len(), 1);
        // the sealed file holds no readable source.
        let sealed = std::fs::read_to_string(directory.path().join("hooks.sealed")).unwrap();
        assert!(sealed.starts_with("enc:v1:"));
        assert!(!sealed.contains("X-Hook"));
        // another key cannot read it.
        assert!(HookStore::open(directory.path(), SecretBox::new([42; 32])).is_err());
        // a version is kept per update and the newest twenty survive.
        let enabled = store.set_enabled(1, true).unwrap();
        assert!(enabled.enabled);
        for version in 0..MAX_REVISIONS + 2 {
            let mut next = draft(SOURCE, Phase::Request);
            next.name = format!("revision {version}");
            let updated = store.update(1, &next).unwrap();
            assert_eq!(updated.version as usize, version + 2);
            assert!(updated.enabled);
        }
        assert_eq!(store.versions(1).len(), MAX_REVISIONS);
        assert_eq!(store.versions(1)[0].version, MAX_REVISIONS as u64 + 1);
        assert_eq!(
            store.versions(1)[0].name,
            format!("revision {}", MAX_REVISIONS)
        );
        let rolled = store.rollback(1, 5).unwrap();
        assert_eq!(
            (rolled.version, rolled.name.as_str()),
            (MAX_REVISIONS as u64 + 3, "revision 3")
        );
        assert!(store.rollback(1, 1).is_err());
        // a hook that cannot run cannot be turned on.
        let mut invalid = draft(SOURCE, Phase::Request);
        invalid.source = "fn OnResponse(req, resp) { }".into();
        let stuck = store.create(&invalid).unwrap();
        assert!(store.set_enabled(stuck.id, true).is_err());
        assert!(!store.get(stuck.id).unwrap().enabled);
        // at most twenty hooks run.
        for index in 0..MAX_ENABLED_HOOKS {
            let hook = store.create(&draft(SOURCE, Phase::Request)).unwrap();
            store.set_enabled(hook.id, true).unwrap();
            let _ = index;
        }
        let extra = store.create(&draft(SOURCE, Phase::Request)).unwrap();
        assert!(store.set_enabled(extra.id, true).is_err());
        // a reopen restores every hook and revision.
        let reopened = HookStore::open(directory.path(), secrets).unwrap();
        assert_eq!(reopened.list().len(), MAX_ENABLED_HOOKS + 3);
        assert_eq!(reopened.versions(1).len(), MAX_REVISIONS);
        store.delete(extra.id).unwrap();
        assert!(store.get(extra.id).is_none());
        assert!(store.versions(extra.id).is_empty());
    }
}
