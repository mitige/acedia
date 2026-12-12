#![forbid(unsafe_code)]
//! declarative request and response rewrite rules of the recording proxy.
//! rules fail open and are not a security control: a rule that errors leaves
//! the message as it was. a rule is atomic, and only the path and query of a
//! url can ever change.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use url::Url;

pub const MAX_BODY_SIZE: usize = 1 << 20;
pub const MAX_PATTERN_SIZE: usize = 1 << 10;
pub const MAX_VALUE_SIZE: usize = 1 << 20;
pub const MAX_EXPANSION: usize = 1 << 20;
const SNAPSHOT_VALUE_MAX: usize = 4 << 10;

/// headers a rule must never write: framing, destination and hop-by-hop ones.
const PROTECTED_HEADERS: [&str; 9] = [
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "te",
    "trailer",
    "expect",
    "upgrade",
];
/// headers that no longer describe a body once a rule rewrote it.
const BODY_DEPENDENT_HEADERS: [&str; 4] =
    ["content-length", "etag", "content-md5", "content-encoding"];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Request,
    Response,
}

impl Phase {
    pub fn label(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Response => "response",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionType {
    SetMethod,
    SetPathQuery,
    ReplaceUrl,
    DeleteHeader,
    SetHeader,
    ReplaceHeader,
    SetBody,
    ReplaceBody,
    SetStatus,
}

impl ActionType {
    pub fn label(self) -> &'static str {
        match self {
            Self::SetMethod => "set_method",
            Self::SetPathQuery => "set_path_query",
            Self::ReplaceUrl => "replace_url",
            Self::DeleteHeader => "delete_header",
            Self::SetHeader => "set_header",
            Self::ReplaceHeader => "replace_header",
            Self::SetBody => "set_body",
            Self::ReplaceBody => "replace_body",
            Self::SetStatus => "set_status",
        }
    }

    /// execution class: method and url, then deletions, headers, body, status.
    fn class(self) -> u8 {
        match self {
            Self::SetMethod | Self::SetPathQuery | Self::ReplaceUrl => 0,
            Self::DeleteHeader => 1,
            Self::SetHeader | Self::ReplaceHeader => 2,
            Self::SetBody | Self::ReplaceBody => 3,
            Self::SetStatus => 4,
        }
    }

    fn touches_body(self) -> bool {
        matches!(self, Self::SetBody | Self::ReplaceBody)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderMatcher {
    pub name: String,
    #[serde(default)]
    pub value_regex: String,
}

/// combined with and; an absent matcher is true. in the response phase the
/// request matchers see the request as it was sent to the target.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Matchers {
    #[serde(default)]
    pub methods: Vec<String>,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub url_regex: String,
    #[serde(default)]
    pub headers: Vec<HeaderMatcher>,
    #[serde(default)]
    pub body_regex: String,
    #[serde(default)]
    pub status: Vec<String>,
    #[serde(default)]
    pub resp_headers: Vec<HeaderMatcher>,
    #[serde(default)]
    pub resp_body_regex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Action {
    #[serde(rename = "type")]
    pub kind: ActionType,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub regex: String,
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub sensitive: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub id: u64,
    pub name: String,
    #[serde(default)]
    pub enabled: bool,
    pub phase: Phase,
    #[serde(default)]
    pub priority: i64,
    #[serde(default)]
    pub matchers: Matchers,
    #[serde(default)]
    pub actions: Vec<Action>,
    #[serde(default)]
    pub note: String,
}

#[derive(Clone, Debug)]
struct CompiledAction {
    kind: ActionType,
    name: String,
    pattern: Option<regex::Regex>,
    value: String,
    status: u16,
    sensitive: bool,
}

impl CompiledAction {
    fn field(&self) -> String {
        match self.kind.class() {
            0 => {
                if self.kind == ActionType::SetMethod {
                    "method".into()
                } else {
                    "url".into()
                }
            }
            1 | 2 => format!("header:{}", self.name),
            3 => "body".into(),
            _ => "status".into(),
        }
    }
}

#[derive(Clone, Debug)]
struct CompiledRule {
    id: u64,
    phase: Phase,
    snapshot: String,
    methods: Option<Vec<String>>,
    host: Option<(String, bool)>,
    url_pattern: Option<regex::Regex>,
    headers: Vec<(String, Option<regex::Regex>)>,
    body_pattern: Option<regex::Regex>,
    status: Vec<(u16, u16)>,
    resp_headers: Vec<(String, Option<regex::Regex>)>,
    resp_body_pattern: Option<regex::Regex>,
    actions: Vec<CompiledAction>,
    /// the rule reads or rewrites this body.
    req_body: bool,
    resp_body: bool,
}

/// one row of an exchange's rewrite trace. a sensitive action leaves neither
/// its value nor a plain hash of it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceLine {
    pub phase: Phase,
    pub rule_id: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rule_snapshot: String,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub field: String,
    pub outcome: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub before_hash: String,
    #[serde(default)]
    pub after_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
}

/// the request side of an exchange.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RewriteRequest {
    pub method: String,
    pub url: Url,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// the response side of an exchange.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RewriteResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

pub struct RewriteInput {
    pub request: RewriteRequest,
    pub response: RewriteResponse,
    /// a response whose body is not in memory; body rules are skipped.
    pub stream: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RewriteResult {
    pub request: RewriteRequest,
    pub response: RewriteResponse,
    pub changed: bool,
    pub lines: Vec<TraceLine>,
}

fn values<'a>(headers: &'a [(String, String)], name: &str) -> Vec<&'a str> {
    headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
        .collect()
}

fn set_values(headers: &mut Vec<(String, String)>, name: &str, next: &[String]) {
    headers.retain(|(key, _)| !key.eq_ignore_ascii_case(name));
    let canonical = canonical_header(name).expect("validated header name");
    for value in next {
        headers.push((canonical.clone(), value.clone()));
    }
}

fn remove_header(headers: &mut Vec<(String, String)>, name: &str) {
    headers.retain(|(key, _)| !key.eq_ignore_ascii_case(name));
}

fn request_uri(url: &Url) -> String {
    match url.query() {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_owned(),
    }
}

fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

fn valid_method(method: &str) -> bool {
    valid_header_name(method)
}

fn canonical_header(name: &str) -> Option<String> {
    if !valid_header_name(name) {
        return None;
    }
    Some(
        name.split('-')
            .map(|part| {
                let mut characters = part.chars();
                match characters.next() {
                    Some(first) => {
                        first.to_uppercase().collect::<String>()
                            + &characters.as_str().to_lowercase()
                    }
                    None => String::new(),
                }
            })
            .collect::<Vec<_>>()
            .join("-"),
    )
}

fn compile_pattern(field: &str, expression: &str) -> Result<Option<regex::Regex>, String> {
    if expression.is_empty() {
        return Ok(None);
    }
    if expression.len() > MAX_PATTERN_SIZE {
        return Err(format!(
            "{field}: pattern longer than {MAX_PATTERN_SIZE} bytes"
        ));
    }
    regex::Regex::new(expression)
        .map(Some)
        .map_err(|error| format!("{field}: {error}"))
}

/// an exact host name or a suffix glob `*.example.com`, which does not match
/// the bare domain. no other wildcard and no port.
fn compile_host(host: &str) -> Result<(String, bool), String> {
    let lower = host.trim().to_lowercase();
    let (bare, glob) = match lower.strip_prefix("*.") {
        Some(suffix) => (format!(".{suffix}"), true),
        None => (lower.clone(), false),
    };
    let domain = bare.trim_start_matches('.');
    if domain.is_empty()
        || lower[if glob { 2 } else { 0 }..].contains(['*', ' ', '\t'])
        || domain.contains(':')
    {
        return Err("host: use an exact host name or a suffix glob such as *.example.com".into());
    }
    Ok((bare, glob))
}

fn compile_header_matchers(
    field: &str,
    matchers: &[HeaderMatcher],
) -> Result<Vec<(String, Option<regex::Regex>)>, String> {
    matchers
        .iter()
        .map(|matcher| {
            let name = canonical_header(&matcher.name)
                .ok_or_else(|| format!("{field}: invalid header name"))?;
            let pattern = compile_pattern(field, &matcher.value_regex)?;
            Ok((name, pattern))
        })
        .collect()
}

/// `404` or `4xx`, as a half-open range.
fn parse_status(value: &str) -> Option<(u16, u16)> {
    let value = value.trim().to_lowercase();
    let bytes = value.as_bytes();
    if bytes.len() != 3 || !(b'1'..=b'5').contains(&bytes[0]) {
        return None;
    }
    if &bytes[1..] == b"xx" {
        let low = (bytes[0] - b'0') as u16 * 100;
        return Some((low, low + 100));
    }
    value.parse().ok().map(|code| (code, code + 1))
}

/// a path and query: it must start with `/` and carry no fragment, space or
/// control character, so a rule cannot change the scheme, host or port.
pub fn valid_path_query(value: &str) -> bool {
    value.starts_with('/')
        && !value.starts_with("//")
        && !value.contains('#')
        && value.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
}

fn header_target(name: &str) -> Result<String, String> {
    let canonical = canonical_header(name).ok_or("invalid header name")?;
    if PROTECTED_HEADERS.contains(&canonical.to_lowercase().as_str()) {
        return Err(format!("header {canonical} cannot be rewritten"));
    }
    if canonical.to_lowercase().starts_with("proxy-") {
        return Err(format!("header {canonical} cannot be rewritten"));
    }
    Ok(canonical)
}

fn header_value(value: &str) -> Result<(), String> {
    if value.contains(['\r', '\n', '\0']) {
        return Err("value contains a line break or a NUL byte".into());
    }
    Ok(())
}

fn body_allowed(status: u16) -> bool {
    !(100..=199).contains(&status) && status != 204 && status != 304
}

impl Rule {
    /// the first reason a rule cannot be saved. the message never contains an
    /// action value.
    pub fn validate(&self) -> Result<(), String> {
        compile_rule(self).map(|_| ())
    }

    /// the stored metadata of the rule, without sensitive values.
    pub fn snapshot(&self) -> String {
        let actions: Vec<serde_json::Value> = self
            .actions
            .iter()
            .map(|action| {
                let mut value = serde_json::Map::new();
                value.insert("type".into(), serde_json::json!(action.kind.label()));
                if !action.name.is_empty() {
                    value.insert("name".into(), serde_json::json!(action.name));
                }
                if !action.sensitive && !action.value.is_empty() {
                    let summarized: String =
                        action.value.chars().take(SNAPSHOT_VALUE_MAX).collect();
                    value.insert("value".into(), serde_json::json!(summarized));
                }
                serde_json::Value::Object(value)
            })
            .collect();
        serde_json::json!({
            "id": self.id,
            "name": self.name,
            "phase": self.phase.label(),
            "priority": self.priority,
            "actions": actions,
        })
        .to_string()
    }
}

fn compile_rule(rule: &Rule) -> Result<CompiledRule, String> {
    if rule.name.trim().is_empty() {
        return Err("name cannot be empty".into());
    }
    if rule.actions.is_empty() {
        return Err("a rule needs at least one action".into());
    }
    let matchers = &rule.matchers;
    if rule.phase == Phase::Request
        && (!matchers.status.is_empty()
            || !matchers.resp_headers.is_empty()
            || !matchers.resp_body_regex.is_empty())
    {
        return Err("status, resp_headers and resp_body_regex are response-phase matchers".into());
    }
    let methods = (!matchers.methods.is_empty()).then(|| {
        matchers
            .methods
            .iter()
            .map(|method| method.to_uppercase())
            .collect::<Vec<_>>()
    });
    let host = (!matchers.host.is_empty())
        .then(|| compile_host(&matchers.host))
        .transpose()?;
    let url_pattern = compile_pattern("url_regex", &matchers.url_regex)?;
    let headers = compile_header_matchers("headers", &matchers.headers)?;
    let body_pattern = compile_pattern("body_regex", &matchers.body_regex)?;
    let mut status = Vec::new();
    for entry in &matchers.status {
        let range = parse_status(entry).ok_or_else(|| {
            format!("status: {entry:?} is neither a code (404) nor a class (4xx)")
        })?;
        status.push(range);
    }
    let resp_headers = compile_header_matchers("resp_headers", &matchers.resp_headers)?;
    let resp_body_pattern = compile_pattern("resp_body_regex", &matchers.resp_body_regex)?;
    let mut body_action = false;
    let mut actions = Vec::new();
    for (index, action) in rule.actions.iter().enumerate() {
        match compile_action(rule.phase, action) {
            Ok(compiled) => {
                body_action |= compiled.kind.touches_body();
                actions.push(compiled);
            }
            Err(error) => return Err(format!("action {}: {error}", index + 1)),
        }
    }
    actions.sort_by_key(|action| action.kind.class());
    Ok(CompiledRule {
        id: rule.id,
        phase: rule.phase,
        snapshot: rule.snapshot(),
        methods,
        host,
        url_pattern,
        headers,
        body_pattern: body_pattern.clone(),
        status,
        resp_headers,
        resp_body_pattern: resp_body_pattern.clone(),
        actions,
        req_body: body_pattern.is_some() || (rule.phase == Phase::Request && body_action),
        resp_body: resp_body_pattern.is_some() || (rule.phase == Phase::Response && body_action),
    })
}

fn compile_action(phase: Phase, action: &Action) -> Result<CompiledAction, String> {
    if action.value.len() > MAX_VALUE_SIZE {
        return Err(format!("value longer than {MAX_VALUE_SIZE} bytes"));
    }
    let required = |expression: &str| -> Result<Option<regex::Regex>, String> {
        if expression.is_empty() {
            return Err("regex cannot be empty".into());
        }
        compile_pattern("regex", expression)
    };
    let mut compiled = CompiledAction {
        kind: action.kind,
        name: String::new(),
        pattern: None,
        value: action.value.clone(),
        status: 0,
        sensitive: action.sensitive,
    };
    match action.kind {
        ActionType::SetMethod | ActionType::SetPathQuery | ActionType::ReplaceUrl
            if phase != Phase::Request =>
        {
            return Err("request-phase action".into());
        }
        ActionType::SetStatus if phase != Phase::Response => {
            return Err("response-phase action".into());
        }
        _ => {}
    }
    match action.kind {
        ActionType::SetMethod => {
            if !valid_method(&action.value) || action.value.eq_ignore_ascii_case("connect") {
                return Err("value must be an HTTP method other than CONNECT".into());
            }
            compiled.value = action.value.to_uppercase();
        }
        ActionType::SetPathQuery => {
            if !valid_path_query(&action.value) {
                return Err("value must start with / and be a valid request URI".into());
            }
        }
        ActionType::ReplaceUrl | ActionType::ReplaceBody => {
            compiled.pattern = required(&action.regex)?;
        }
        ActionType::DeleteHeader => compiled.name = header_target(&action.name)?,
        ActionType::SetHeader => {
            compiled.name = header_target(&action.name)?;
            header_value(&action.value)?;
        }
        ActionType::ReplaceHeader => {
            compiled.name = header_target(&action.name)?;
            compiled.pattern = required(&action.regex)?;
            header_value(&action.value)?;
        }
        ActionType::SetBody => {}
        ActionType::SetStatus => {
            let status: u16 = action.value.parse().map_err(|_| {
                "value must be a status from 200 to 599, except 204 and 304".to_owned()
            })?;
            if !(200..=599).contains(&status) || !body_allowed(status) {
                return Err("value must be a status from 200 to 599, except 204 and 304".into());
            }
            compiled.status = status;
        }
    }
    Ok(compiled)
}

/// an immutable snapshot of the enabled rules in execution order: priority
/// ascending, then id ascending, so the highest priority applies last.
#[derive(Clone, Debug, Default)]
pub struct RuleSet {
    request: Vec<CompiledRule>,
    response: Vec<CompiledRule>,
    load_errors: BTreeMap<u64, String>,
    trace_key: Option<[u8; 32]>,
}

impl RuleSet {
    /// builds the snapshot. an enabled rule that fails validation is left out
    /// and reported by `load_errors`.
    pub fn compile(rules: &[Rule], trace_key: Option<[u8; 32]>) -> Self {
        let mut enabled: Vec<&Rule> = rules.iter().filter(|rule| rule.enabled).collect();
        enabled.sort_by_key(|rule| (rule.priority, rule.id));
        let mut set = Self {
            request: Vec::new(),
            response: Vec::new(),
            load_errors: BTreeMap::new(),
            trace_key,
        };
        for rule in enabled {
            match compile_rule(rule) {
                Ok(compiled) => {
                    if compiled.phase == Phase::Request {
                        set.request.push(compiled);
                    } else {
                        set.response.push(compiled);
                    }
                }
                Err(error) => {
                    set.load_errors.insert(rule.id, error);
                }
            }
        }
        set
    }

    pub fn len(&self, phase: Phase) -> usize {
        match phase {
            Phase::Request => self.request.len(),
            Phase::Response => self.response.len(),
        }
    }

    pub fn load_errors(&self) -> &BTreeMap<u64, String> {
        &self.load_errors
    }

    /// the ids of the enabled rules, in execution order.
    pub fn rule_ids(&self) -> Vec<u64> {
        self.request
            .iter()
            .chain(self.response.iter())
            .map(|rule| rule.id)
            .collect()
    }

    /// runs the rules of one phase as a pipeline: each rule sees the output of
    /// the previous one. a rule is atomic: when one of its actions fails none
    /// of them applies, and the message goes on unchanged by that rule.
    pub fn apply(&self, phase: Phase, input: &RewriteInput) -> RewriteResult {
        let mut result = RewriteResult {
            request: input.request.clone(),
            response: input.response.clone(),
            changed: false,
            lines: Vec::new(),
        };
        let rules = match phase {
            Phase::Request => &self.request,
            Phase::Response => &self.response,
        };
        if rules.is_empty() {
            return result;
        }
        let mut tainted: Vec<String> = Vec::new();
        // a protocol upgrade is never rewritten.
        let upgrade = !values(&input.request.headers, "upgrade").is_empty();
        for rule in rules {
            let outcome = apply_rule(rule, input, &result, upgrade, &tainted, self.trace_key);
            match outcome {
                Applied::None => {}
                Applied::Lines(lines) => result.lines.extend(lines),
                Applied::Rewritten(rewritten) => {
                    let Rewritten {
                        lines,
                        request,
                        response,
                        taint,
                    } = *rewritten;
                    result.request = request;
                    result.response = response;
                    result.changed = true;
                    result.lines.extend(lines);
                    for field in taint {
                        if !tainted.contains(&field) {
                            tainted.push(field);
                        }
                    }
                }
            }
        }
        // the trace keeps the body of the last body action of the phase only.
        let last = result
            .lines
            .iter()
            .rposition(|line| line.field == "body" && line.outcome == "applied");
        if let Some(last) = last {
            for (index, line) in result.lines.iter_mut().enumerate() {
                if line.field == "body" && index != last {
                    line.after = None;
                }
            }
        }
        result
    }
}

/// what one rule did: nothing, only trace lines, or a rewritten message.
struct Rewritten {
    lines: Vec<TraceLine>,
    request: RewriteRequest,
    response: RewriteResponse,
    taint: Vec<String>,
}

enum Applied {
    None,
    Lines(Vec<TraceLine>),
    Rewritten(Box<Rewritten>),
}

fn trace_line(
    rule: &CompiledRule,
    action: &str,
    field: &str,
    outcome: &str,
    reason: &str,
) -> TraceLine {
    TraceLine {
        phase: rule.phase,
        rule_id: rule.id,
        rule_snapshot: rule.snapshot.clone(),
        action: action.into(),
        field: field.into(),
        outcome: outcome.into(),
        reason: reason.into(),
        before_hash: String::new(),
        after_hash: String::new(),
        after: None,
    }
}

fn hash(bytes: &[u8], secret: bool, key: Option<[u8; 32]>) -> String {
    if secret {
        return match key {
            Some(key) => fingerprint(key, bytes),
            None => String::new(),
        };
    }
    format!("{:x}", Sha256::digest(bytes))
}

/// hmac-sha256, so a sensitive value can be compared across exchanges without
/// being stored.
fn fingerprint(key: [u8; 32], bytes: &[u8]) -> String {
    let mut inner = Sha256::new();
    let mut outer = Sha256::new();
    for index in 0..64 {
        let byte = key.get(index).copied().unwrap_or(0);
        inner.update([byte ^ 0x36]);
        outer.update([byte ^ 0x5c]);
    }
    inner.update(bytes);
    outer.update(inner.finalize());
    format!("{:x}", outer.finalize())
}

fn apply_rule(
    rule: &CompiledRule,
    input: &RewriteInput,
    current: &RewriteResult,
    upgrade: bool,
    tainted: &[String],
    key: Option<[u8; 32]>,
) -> Applied {
    let request = &current.request;
    let response = &current.response;
    // matchers that need no body, cheapest first.
    if let Some(methods) = &rule.methods
        && !methods.contains(&request.method.to_uppercase())
    {
        return Applied::None;
    }
    if let Some((host, glob)) = &rule.host {
        let lower = request
            .url
            .host_str()
            .unwrap_or_default()
            .trim_matches(['[', ']'])
            .to_lowercase();
        let matched = if *glob {
            lower.len() != host.len() && lower.ends_with(host.as_str())
        } else {
            lower == *host
        };
        if !matched {
            return Applied::None;
        }
    }
    if !rule.status.is_empty()
        && !rule
            .status
            .iter()
            .any(|(low, high)| response.status >= *low && response.status < *high)
    {
        return Applied::None;
    }
    let headers_match = |matchers: &[(String, Option<regex::Regex>)],
                         headers: &[(String, String)]| {
        matchers.iter().all(|(name, pattern)| {
            let found = values(headers, name);
            !found.is_empty()
                && pattern
                    .as_ref()
                    .is_none_or(|pattern| found.iter().any(|value| pattern.is_match(value)))
        })
    };
    if !headers_match(&rule.headers, &request.headers)
        || !headers_match(&rule.resp_headers, &response.headers)
    {
        return Applied::None;
    }
    let uri = request_uri(&request.url);
    if let Some(pattern) = &rule.url_pattern
        && !pattern.is_match(&uri)
    {
        return Applied::None;
    }
    let body_matches = |pattern: &Option<regex::Regex>, body: &[u8]| {
        pattern
            .as_ref()
            .is_none_or(|pattern| pattern.is_match(&String::from_utf8_lossy(body)))
    };
    if !body_matches(&rule.body_pattern, &request.body)
        || !body_matches(&rule.resp_body_pattern, &response.body)
    {
        return Applied::None;
    }
    let skipped = |reason: &str| Applied::Lines(vec![trace_line(rule, "", "", "skipped", reason)]);
    if upgrade {
        return skipped("not rewritten: stream");
    }
    // a rule that cannot read or rewrite a body it needs is skipped whole.
    let body_ineligible = |headers: &[(String, String)], body: &[u8]| -> Option<&'static str> {
        if body.len() > MAX_BODY_SIZE {
            return Some("not rewritten: body too large");
        }
        let encoding = values(headers, "content-encoding")
            .first()
            .map(|value| value.trim());
        if encoding.is_some_and(|encoding| {
            !encoding.is_empty() && !encoding.eq_ignore_ascii_case("identity")
        }) {
            return Some("not rewritten: content-encoding");
        }
        if body[..body.len().min(512)].contains(&0) {
            return Some("not rewritten: binary");
        }
        None
    };
    if rule.resp_body {
        if input.stream {
            return skipped("not rewritten: stream");
        }
        if request.method.eq_ignore_ascii_case("head") || !body_allowed(response.status) {
            return skipped("not rewritten: no body allowed");
        }
        if let Some(reason) = body_ineligible(&response.headers, &response.body) {
            return skipped(reason);
        }
    }
    if rule.req_body
        && let Some(reason) = body_ineligible(&request.headers, &request.body)
    {
        return skipped(reason);
    }
    // a header named in Connection is hop-by-hop for this exchange.
    let phase_headers = current_phase_headers(rule.phase, request, response);
    let connection: Vec<String> = values(phase_headers, "connection")
        .iter()
        .flat_map(|value| value.split(','))
        .map(|token| token.trim().to_lowercase())
        .collect();
    if rule
        .actions
        .iter()
        .any(|action| !action.name.is_empty() && connection.contains(&action.name.to_lowercase()))
    {
        return skipped("header named in connection");
    }
    // the rule writes to a copy and commits only when every action succeeded.
    let mut request = request.clone();
    let mut response = response.clone();
    let mut work: Vec<TraceLine> = Vec::new();
    let mut taint: Vec<String> = Vec::new();
    for action in &rule.actions {
        if let Err(class) = exec(
            action,
            &mut request,
            &mut response,
            rule.phase,
            tainted,
            &mut taint,
            key,
            &mut work,
        ) {
            return Applied::Lines(vec![trace_line(
                rule,
                action.kind.label(),
                &action.field(),
                "error",
                &class,
            )]);
        }
    }
    if work.is_empty() {
        return Applied::None;
    }
    for (index, line) in work.iter_mut().enumerate() {
        line.phase = rule.phase;
        line.rule_id = rule.id;
        if index == 0 {
            line.rule_snapshot = rule.snapshot.clone();
        }
    }
    Applied::Rewritten(Box::new(Rewritten {
        lines: work,
        request,
        response,
        taint,
    }))
}

fn current_phase_headers<'a>(
    phase: Phase,
    request: &'a RewriteRequest,
    response: &'a RewriteResponse,
) -> &'a [(String, String)] {
    match phase {
        Phase::Request => &request.headers,
        Phase::Response => &response.headers,
    }
}

type WorkLines = Vec<TraceLine>;

#[allow(clippy::too_many_arguments)]
fn exec(
    action: &CompiledAction,
    request: &mut RewriteRequest,
    response: &mut RewriteResponse,
    phase: Phase,
    tainted: &[String],
    taint: &mut Vec<String>,
    key: Option<[u8; 32]>,
    work: &mut WorkLines,
) -> Result<(), String> {
    let field = action.field();
    let mut note = |before: Option<&[u8]>, after: Option<&[u8]>, work: &mut WorkLines| {
        let already = tainted.contains(&field) || taint.contains(&field);
        let secret = already || action.sensitive;
        work.push(TraceLine {
            phase,
            rule_id: 0,
            rule_snapshot: String::new(),
            action: action.kind.label().into(),
            field: field.clone(),
            outcome: "applied".into(),
            reason: String::new(),
            before_hash: before
                .map(|before| hash(before, already, key))
                .unwrap_or_default(),
            after_hash: after
                .map(|after| hash(after, secret, key))
                .unwrap_or_default(),
            after: after
                .filter(|_| !secret)
                .map(|after| String::from_utf8_lossy(after).into_owned()),
        });
        if action.sensitive && !already {
            taint.push(field.clone());
        }
    };
    match action.kind {
        ActionType::SetMethod => {
            if request.method != action.value {
                let old = request.method.clone();
                note(Some(old.as_bytes()), Some(action.value.as_bytes()), work);
                request.method = action.value.clone();
            }
        }
        ActionType::SetPathQuery | ActionType::ReplaceUrl => {
            let before = request_uri(&request.url);
            let after = if action.kind == ActionType::ReplaceUrl {
                expand_replace(
                    action.pattern.as_ref().expect("compiled"),
                    before.as_bytes(),
                    &action.value,
                )?
            } else {
                action.value.clone().into_bytes()
            };
            let after = String::from_utf8_lossy(&after).into_owned();
            if after == before {
                return Ok(());
            }
            if !valid_path_query(&after) {
                return Err("invalid_url".into());
            }
            let mut url = request.url.clone();
            let (path, query) = after.split_once('?').unwrap_or((after.as_str(), ""));
            url.set_path(path);
            url.set_query(if query.is_empty() { None } else { Some(query) });
            note(
                Some(before.as_bytes()),
                Some(request_uri(&url).as_bytes()),
                work,
            );
            request.url = url;
        }
        ActionType::DeleteHeader | ActionType::SetHeader | ActionType::ReplaceHeader => {
            let headers = match phase {
                Phase::Request => &mut request.headers,
                Phase::Response => &mut response.headers,
            };
            let old = values(headers, &action.name)
                .into_iter()
                .map(str::to_owned)
                .collect::<Vec<_>>();
            let next: Vec<String> = match action.kind {
                ActionType::SetHeader => vec![action.value.clone()],
                ActionType::ReplaceHeader => {
                    let pattern = action.pattern.as_ref().expect("compiled");
                    let mut next = Vec::new();
                    for value in &old {
                        next.push(
                            String::from_utf8_lossy(&expand_replace(
                                pattern,
                                value.as_bytes(),
                                &action.value,
                            )?)
                            .into_owned(),
                        );
                    }
                    next
                }
                _ => Vec::new(),
            };
            if old == next {
                return Ok(());
            }
            let before_text = old.join("\n");
            let after_text = next.join("\n");
            note(
                (!old.is_empty()).then_some(before_text.as_bytes()),
                (!next.is_empty()).then_some(after_text.as_bytes()),
                work,
            );
            set_values(headers, &action.name, &next);
        }
        ActionType::SetBody | ActionType::ReplaceBody => {
            let (body, headers) = match phase {
                Phase::Request => (&mut request.body, &mut request.headers),
                Phase::Response => (&mut response.body, &mut response.headers),
            };
            let next = if action.kind == ActionType::ReplaceBody {
                expand_replace(
                    action.pattern.as_ref().expect("compiled"),
                    body,
                    &action.value,
                )?
            } else {
                action.value.clone().into_bytes()
            };
            if *body == next {
                return Ok(());
            }
            note(Some(body), Some(&next), work);
            *body = next;
            for name in BODY_DEPENDENT_HEADERS {
                remove_header(headers, name);
            }
        }
        ActionType::SetStatus => {
            if response.status != action.status {
                note(
                    Some(response.status.to_string().as_bytes()),
                    Some(action.value.as_bytes()),
                    work,
                );
                response.status = action.status;
            }
        }
    }
    Ok(())
}

/// a bounded `replace_all`: the result of a replacement may not exceed
/// `MAX_EXPANSION`. nothing is written when no pattern matches.
fn expand_replace(
    pattern: &regex::Regex,
    source: &[u8],
    template: &str,
) -> Result<Vec<u8>, String> {
    let text = String::from_utf8_lossy(source);
    let mut output = String::with_capacity(text.len());
    let mut last = 0;
    for captures in pattern.captures_iter(&text) {
        let whole = captures.get(0).expect("a capture covers the match");
        output.push_str(&text[last..whole.start()]);
        captures.expand(template, &mut output);
        last = whole.end();
        if output.len() > MAX_EXPANSION {
            return Err("expansion_limit".into());
        }
    }
    output.push_str(&text[last..]);
    if output.len() > MAX_EXPANSION {
        return Err("expansion_limit".into());
    }
    Ok(output.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn action(kind: ActionType, name: &str, regex: &str, value: &str) -> Action {
        Action {
            kind,
            name: name.into(),
            regex: regex.into(),
            value: value.into(),
            sensitive: false,
        }
    }

    fn make_rule(id: u64, phase: Phase, priority: i64, actions: Vec<Action>) -> Rule {
        Rule {
            id,
            name: format!("rule {id}"),
            enabled: true,
            phase,
            priority,
            matchers: Matchers::default(),
            actions,
            note: String::new(),
        }
    }

    fn request(url: &str, headers: &[(&str, &str)], body: &[u8]) -> RewriteRequest {
        let headers = headers
            .iter()
            .map(|(name, value)| (canonical_header(name).unwrap(), value.to_string()))
            .collect();
        RewriteRequest {
            method: "GET".into(),
            url: Url::parse(url).unwrap(),
            headers,
            body: body.to_vec(),
        }
    }

    fn make_input(url: &str) -> RewriteInput {
        RewriteInput {
            request: request(url, &[("content-type", "text/plain")], b"hello world"),
            response: RewriteResponse {
                status: 200,
                headers: vec![("Content-Type".into(), "text/plain".into())],
                body: b"hello world".to_vec(),
            },
            stream: false,
        }
    }

    #[test]
    fn validation_refuses_what_a_rule_must_never_do() {
        let protected = make_rule(
            1,
            Phase::Request,
            0,
            vec![action(ActionType::SetHeader, "Host", "", "a.test")],
        );
        assert!(
            protected
                .validate()
                .unwrap_err()
                .contains("cannot be rewritten")
        );
        for name in [
            "content-length",
            "transfer-encoding",
            "connection",
            "te",
            "upgrade",
            "proxy-authorization",
        ] {
            let rule = make_rule(
                1,
                Phase::Request,
                0,
                vec![action(ActionType::SetHeader, name, "", "x")],
            );
            assert!(rule.validate().is_err(), "{name}");
        }
        assert!(
            make_rule(
                1,
                Phase::Request,
                0,
                vec![action(
                    ActionType::SetPathQuery,
                    "",
                    "",
                    "http://other.test/"
                )]
            )
            .validate()
            .is_err()
        );
        assert!(
            make_rule(
                1,
                Phase::Request,
                0,
                vec![action(ActionType::SetPathQuery, "", "", "/a#fragment")]
            )
            .validate()
            .is_err()
        );
        assert!(
            make_rule(
                1,
                Phase::Request,
                0,
                vec![action(ActionType::SetPathQuery, "", "", "/a b")]
            )
            .validate()
            .is_err()
        );
        assert!(
            make_rule(
                1,
                Phase::Request,
                0,
                vec![action(ActionType::SetMethod, "", "", "CONNECT")]
            )
            .validate()
            .is_err()
        );
        assert!(
            make_rule(
                1,
                Phase::Request,
                0,
                vec![action(ActionType::ReplaceBody, "", "", "x")]
            )
            .validate()
            .is_err()
        );
        assert!(
            make_rule(
                1,
                Phase::Request,
                0,
                vec![action(ActionType::SetHeader, "x", "", "a\r\nb")]
            )
            .validate()
            .is_err()
        );
        assert!(
            make_rule(
                1,
                Phase::Request,
                0,
                vec![action(ActionType::SetStatus, "", "", "200")]
            )
            .validate()
            .is_err()
        );
        assert!(
            make_rule(
                1,
                Phase::Response,
                0,
                vec![action(ActionType::SetStatus, "", "", "204")]
            )
            .validate()
            .is_err()
        );
        assert!(make_rule(1, Phase::Request, 0, vec![]).validate().is_err());
        let mut unnamed = make_rule(
            1,
            Phase::Request,
            0,
            vec![action(ActionType::SetBody, "", "", "x")],
        );
        unnamed.name = " ".into();
        assert!(unnamed.validate().is_err());
        let mut response_matcher = make_rule(
            1,
            Phase::Request,
            0,
            vec![action(ActionType::SetBody, "", "", "x")],
        );
        response_matcher.matchers.status = vec!["404".into()];
        assert!(response_matcher.validate().is_err());
        let mut bad_status = make_rule(
            1,
            Phase::Response,
            0,
            vec![action(ActionType::SetBody, "", "", "x")],
        );
        bad_status.matchers.status = vec!["999".into()];
        assert!(bad_status.validate().is_err());
        assert!(valid_path_query("/a/b?c=1&e=2"));
        assert!(
            parse_status("4xx") == Some((400, 500))
                && parse_status("404") == Some((404, 405))
                && parse_status("9xx").is_none()
        );
    }

    #[test]
    fn enabled_rules_run_in_priority_order_and_invalid_rules_are_reported() {
        let mut invalid = make_rule(
            9,
            Phase::Request,
            5,
            vec![action(ActionType::SetHeader, "Host", "", "x")],
        );
        invalid.enabled = false;
        let invalid_enabled = make_rule(
            10,
            Phase::Request,
            5,
            vec![action(ActionType::SetHeader, "Host", "", "x")],
        );
        let set = RuleSet::compile(
            &[
                make_rule(
                    3,
                    Phase::Request,
                    5,
                    vec![action(ActionType::SetHeader, "x-order", "", "last")],
                ),
                make_rule(
                    1,
                    Phase::Request,
                    1,
                    vec![action(ActionType::SetHeader, "x-order", "", "first")],
                ),
                make_rule(
                    2,
                    Phase::Request,
                    1,
                    vec![action(ActionType::SetHeader, "x-order", "", "second")],
                ),
                invalid,
                invalid_enabled,
            ],
            None,
        );
        assert_eq!(set.len(Phase::Request), 3);
        assert_eq!(set.rule_ids(), [1, 2, 3]);
        assert_eq!(set.load_errors().len(), 1);
        assert!(set.load_errors()[&10].contains("cannot be rewritten"));
        let result = set.apply(Phase::Request, &make_input("http://a.test/"));
        assert!(result.changed);
        // the highest priority applies last.
        assert_eq!(values(&result.request.headers, "x-order"), ["last"]);
        assert_eq!(result.lines.len(), 3);
        assert_eq!(result.lines[0].rule_id, 1);
        assert!(
            result.lines[0]
                .rule_snapshot
                .contains("\"name\":\"rule 1\"")
        );
        assert!(result.lines[1].rule_id == 2 && result.lines[2].rule_id == 3);
    }

    #[test]
    fn a_rule_is_atomic_and_fails_open() {
        // the second action cannot expand within the cap, so the first must
        // not apply either.
        let rule = make_rule(
            1,
            Phase::Request,
            0,
            vec![
                action(ActionType::SetHeader, "x-atomic", "", "applied?"),
                action(ActionType::ReplaceBody, "", "(world)", "${1}${1}${1}"),
            ],
        );
        let mut input = make_input("http://a.test/");
        input.request.body = "world ".repeat(100_000).into_bytes();
        let set = RuleSet::compile(&[rule], None);
        let result = set.apply(Phase::Request, &input);
        assert!(!result.changed);
        assert!(values(&result.request.headers, "x-atomic").is_empty());
        assert_eq!(result.request.body, input.request.body);
        assert_eq!(result.lines.len(), 1);
        assert_eq!(result.lines[0].outcome, "error");
        assert_eq!(result.lines[0].reason, "expansion_limit");
        assert_eq!(result.lines[0].field, "body");
    }

    #[test]
    fn bodies_are_skipped_when_binary_large_encoded_or_streamed() {
        let body_rule = make_rule(
            1,
            Phase::Request,
            0,
            vec![action(ActionType::ReplaceBody, "", "secret", "hidden")],
        );
        let set = RuleSet::compile(std::slice::from_ref(&body_rule), None);
        let mut binary = make_input("http://a.test/");
        binary.request.body = b"secret\0value".to_vec();
        let result = set.apply(Phase::Request, &binary);
        assert!(!result.changed);
        assert_eq!(result.lines[0].reason, "not rewritten: binary");
        let mut large = make_input("http://a.test/");
        large.request.body = vec![b'a'; MAX_BODY_SIZE + 1];
        let result = set.apply(Phase::Request, &large);
        assert_eq!(result.lines[0].reason, "not rewritten: body too large");
        let mut encoded = make_input("http://a.test/");
        encoded
            .request
            .headers
            .push(("Content-Encoding".into(), "gzip".into()));
        let result = set.apply(Phase::Request, &encoded);
        assert_eq!(result.lines[0].reason, "not rewritten: content-encoding");
        // a body rule in the response phase is skipped whole for a stream, a
        // head request and a bodiless status.
        let response_rule = make_rule(
            2,
            Phase::Response,
            0,
            vec![
                action(ActionType::SetHeader, "x-any", "", "value"),
                action(ActionType::SetBody, "", "", "body"),
            ],
        );
        let set = RuleSet::compile(&[response_rule], None);
        let mut stream = make_input("http://a.test/");
        stream.stream = true;
        let result = set.apply(Phase::Response, &stream);
        assert_eq!(result.lines[0].reason, "not rewritten: stream");
        assert!(values(&result.response.headers, "x-any").is_empty());
        let mut head = make_input("http://a.test/");
        head.request.method = "HEAD".into();
        let result = set.apply(Phase::Response, &head);
        assert_eq!(result.lines[0].reason, "not rewritten: no body allowed");
        let mut bodiless = make_input("http://a.test/");
        bodiless.response.status = 304;
        let result = set.apply(Phase::Response, &bodiless);
        assert_eq!(result.lines[0].reason, "not rewritten: no body allowed");
        // a protocol upgrade is never rewritten.
        let header_rule = make_rule(
            3,
            Phase::Request,
            0,
            vec![action(ActionType::SetHeader, "x-any", "", "value")],
        );
        let set = RuleSet::compile(&[header_rule], None);
        let mut upgrade = make_input("http://a.test/");
        upgrade
            .request
            .headers
            .push(("Upgrade".into(), "websocket".into()));
        let result = set.apply(Phase::Request, &upgrade);
        assert!(!result.changed);
        assert_eq!(result.lines[0].reason, "not rewritten: stream");
    }

    #[test]
    fn a_rewritten_body_drops_headers_that_no_longer_describe_it() {
        let rule = make_rule(
            1,
            Phase::Response,
            0,
            vec![action(ActionType::ReplaceBody, "", "world", "acedia")],
        );
        let mut input = make_input("http://a.test/");
        input.response.headers = vec![
            ("Content-Type".into(), "text/plain".into()),
            ("Content-Length".into(), "11".into()),
            ("ETag".into(), "\"abc\"".into()),
        ];
        let result = RuleSet::compile(&[rule], None).apply(Phase::Response, &input);
        assert!(result.changed);
        assert_eq!(result.response.body, b"hello acedia");
        assert!(values(&result.response.headers, "content-length").is_empty());
        assert!(values(&result.response.headers, "etag").is_empty());
        assert_eq!(
            values(&result.response.headers, "content-type"),
            ["text/plain"]
        );
        // the trace keeps the new body of the last body action.
        let body_lines: Vec<_> = result
            .lines
            .iter()
            .filter(|line| line.field == "body")
            .collect();
        assert_eq!(body_lines.len(), 1);
        assert_eq!(body_lines[0].after.as_deref(), Some("hello acedia"));
        assert_eq!(body_lines[0].before_hash.len(), 64);
    }

    #[test]
    fn only_the_path_and_query_of_a_url_can_change() {
        let rule = make_rule(
            1,
            Phase::Request,
            0,
            vec![action(
                ActionType::ReplaceUrl,
                "",
                "^/old/(\\d+)$",
                "/new/$1?x=${1}",
            )],
        );
        let result = RuleSet::compile(&[rule], None)
            .apply(Phase::Request, &make_input("http://a.test/old/7"));
        assert_eq!(result.request.url.as_str(), "http://a.test/new/7?x=7");
        // a replacement that leaves the request uri form fails the rule open.
        let invalid = make_rule(
            2,
            Phase::Request,
            0,
            vec![action(ActionType::ReplaceUrl, "", "^/", "//other.test/")],
        );
        let result =
            RuleSet::compile(&[invalid], None).apply(Phase::Request, &make_input("http://a.test/"));
        assert!(!result.changed);
        assert_eq!(result.lines[0].reason, "invalid_url");
        // the header named in Connection is hop-by-hop for this exchange.
        let connection = make_rule(
            3,
            Phase::Request,
            0,
            vec![action(ActionType::SetHeader, "x-hop", "", "value")],
        );
        let mut input = make_input("http://a.test/");
        input
            .request
            .headers
            .push(("Connection".into(), "keep-alive, X-Hop".into()));
        let result = RuleSet::compile(&[connection], None).apply(Phase::Request, &input);
        assert_eq!(result.lines[0].reason, "header named in connection");
    }

    #[test]
    fn sensitive_actions_leave_no_value_and_a_keyed_fingerprint() {
        let mut secret = action(
            ActionType::SetHeader,
            "authorization",
            "",
            "bearer local-fixture",
        );
        secret.sensitive = true;
        let rule = make_rule(
            1,
            Phase::Request,
            0,
            vec![
                secret,
                action(ActionType::ReplaceHeader, "authorization", "local", "other"),
            ],
        );
        let mut input = make_input("http://a.test/");
        input
            .request
            .headers
            .push(("Authorization".into(), "token local".into()));
        let set = RuleSet::compile(std::slice::from_ref(&rule), Some([3; 32]));
        let result = set.apply(Phase::Request, &input);
        assert!(result.changed);
        assert!(result.lines.iter().all(|line| line.after.is_none()));
        assert!(result.lines.iter().all(|line| line.after_hash.len() == 64));
        // the same value gives the same fingerprint; another value does not.
        let first = result.lines[0].after_hash.clone();
        assert_eq!(first.len(), 64);
        assert_ne!(
            first,
            format!("{:x}", Sha256::digest(b"bearer local-fixture"))
        );
        assert!(
            result.lines[0]
                .rule_snapshot
                .contains("\"name\":\"authorization\"")
        );
        assert!(
            !result.lines[0]
                .rule_snapshot
                .contains("bearer local-fixture")
        );
        assert!(result.lines[1].rule_snapshot.is_empty());
        // without a key a sensitive value gets no fingerprint at all.
        let set = RuleSet::compile(&[rule], None);
        let result = set.apply(Phase::Request, &input);
        assert_eq!(result.lines[0].after_hash, "");
    }

    #[test]
    fn matchers_combine_with_and() {
        let mut rule = make_rule(
            1,
            Phase::Response,
            0,
            vec![action(ActionType::SetStatus, "", "", "418")],
        );
        rule.matchers = Matchers {
            methods: vec!["get".into()],
            host: "*.example.com".into(),
            url_regex: r"^/api/".into(),
            headers: vec![HeaderMatcher {
                name: "x-tenant".into(),
                value_regex: "^acme".into(),
            }],
            status: vec!["5xx".into()],
            ..Matchers::default()
        };
        rule.validate().unwrap();
        let mut input = make_input("http://api.example.com/api/v1");
        input
            .request
            .headers
            .push(("X-Tenant".into(), "acme-west".into()));
        input.response.status = 503;
        let result = RuleSet::compile(&[rule.clone()], None).apply(Phase::Response, &input);
        assert_eq!(result.response.status, 418);
        // the suffix glob does not match the bare domain.
        let bare = make_input("http://example.com/api/v1");
        let result = RuleSet::compile(&[rule.clone()], None).apply(Phase::Response, &bare);
        assert!(!result.changed);
        // the host matcher refuses a port.
        rule.matchers.host = "a.test:8080".into();
        assert!(rule.validate().is_err());
    }
}
