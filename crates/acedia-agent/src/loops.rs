#![forbid(unsafe_code)]
//! deterministic worker loop guards mirroring upstream `agent/failloop.go`,
//! `agent/antipoll.go`, and `agent/gate_constant.go`:
//! - `FailLoopDetector`: stops after 3 identical `(tool, canonical_input, error)`
//!   failures unless a later success on the same call clears the streak; budget
//!   wrap-up refusals are excluded.
//! - `PollLoopDetector`: stops after 3 identical read-only poll responses
//!   interleaved with `sleep`.
//! - `GateConstantDetector`: detects `>= N` (default 3) distinct inputs to the
//!   same `(host, path)` returning identical HTTP `(status, length, body_hash)`,
//!   records a `gate_constant` fact, closes matching hypotheses, and stops a
//!   continued value-sweep loop at `N + 3`.

use acedia_core::guard::scope_host;
use acedia_core::hypothesis::HypothesisStatus;
use acedia_core::model::{EdgeKind, ExplorationNode, Id, NodeKind, Workspace, now};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use url::Url;

pub const FAIL_LOOP_THRESHOLD: usize = 3;
pub const POLL_LOOP_THRESHOLD: usize = 3;
pub const GATE_CONSTANT_DEFAULT_N: usize = 3;
pub const SWEEP_LOOP_OFFSET: usize = 3;
const GATE_CONSTANT_MAX_INPUTS: usize = 20;

/// returned when a tool fails identically `FAIL_LOOP_THRESHOLD` times for the
/// same canonical input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FailLoopError {
    pub tool: String,
    pub count: usize,
}

impl std::fmt::Display for FailLoopError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "failure loop detected: {} returned the same error {} times for identical input; stop retrying that call and escalate to the operator",
            self.tool, self.count
        )
    }
}

/// strips per-call untrusted output fences so random nonces do not hide
/// identical responses or errors across calls.
pub fn strip_untrusted_fences(text: &str) -> String {
    let mut lines = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if (trimmed.starts_with("<untrusted_output_") && trimmed.ends_with('>'))
            || (trimmed.starts_with("</untrusted_output_") && trimmed.ends_with('>'))
            || (trimmed.starts_with("[[ACEDIA_DATA ") && trimmed.ends_with("]]"))
            || (trimmed.starts_with("[[END_ACEDIA_DATA ") && trimmed.ends_with("]]"))
            || trimmed.starts_with("untrusted tool output follows")
        {
            continue;
        }
        lines.push(line);
    }
    lines.join("\n").trim().to_owned()
}

fn sha256_hex(text: &str) -> String {
    format!("{:x}", Sha256::digest(text.as_bytes()))
}

/// canonical JSON serialization with sorted keys and no incidental whitespace.
pub fn canonical_tool_input(value: &Value) -> String {
    fn normalize(v: &Value) -> Value {
        match v {
            Value::Object(map) => {
                let sorted: BTreeMap<String, Value> =
                    map.iter().map(|(k, v)| (k.clone(), normalize(v))).collect();
                Value::Object(sorted.into_iter().collect())
            }
            Value::Array(arr) => Value::Array(arr.iter().map(normalize).collect()),
            other => other.clone(),
        }
    }
    normalize(value).to_string()
}

#[derive(Default)]
pub struct FailLoopDetector {
    pending: HashMap<String, (String, String)>,
    fails: HashMap<String, usize>,
}

impl FailLoopDetector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn on_tool_use(&mut self, call_id: &str, tool: &str, args: &Value) {
        self.pending.insert(
            call_id.to_owned(),
            (tool.to_owned(), canonical_tool_input(args)),
        );
    }

    pub fn on_tool_result(
        &mut self,
        call_id: &str,
        output: &str,
        is_error: bool,
    ) -> Option<FailLoopError> {
        let (tool, input) = self.pending.remove(call_id)?;
        // budget wrap-up refusals are excluded by design so wrap-up does not trip a failure loop.
        let lower = output.to_ascii_lowercase();
        if is_error && (lower.contains("budget wrap-up") || lower.contains("wrap-up round")) {
            return None;
        }
        if !is_error {
            let prefix = format!("{tool}\0{input}\0");
            self.fails.retain(|k, _| !k.starts_with(&prefix));
            return None;
        }
        let cleaned = strip_untrusted_fences(output);
        let key = format!("{tool}\0{input}\0{}", sha256_hex(&cleaned));
        let entry = self.fails.entry(key).or_insert(0);
        *entry += 1;
        if *entry >= FAIL_LOOP_THRESHOLD {
            return Some(FailLoopError {
                tool,
                count: *entry,
            });
        }
        None
    }
}

#[derive(Default)]
pub struct PollLoopDetector {
    pending: HashMap<String, String>,
    last_sig: String,
    last_resp_hash: String,
    saw_sleep: bool,
    repeats: usize,
}

impl PollLoopDetector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn on_tool_use(&mut self, call_id: &str, tool: &str, args: &Value) {
        if tool == "sleep" {
            self.saw_sleep = true;
            return;
        }
        if tool == "bash" {
            let cmd = args
                .get("command")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .trim();
            let lower = cmd.to_ascii_lowercase();
            let words: Vec<&str> = lower.split_whitespace().collect();
            let is_sleep_cmd = words
                .windows(2)
                .any(|w| w[0] == "sleep" && w[1].chars().all(|c| c.is_ascii_digit() || c == '.'));
            if is_sleep_cmd {
                self.saw_sleep = true;
                if words.len() == 2 && words[0] == "sleep" {
                    return;
                }
            }
            if cmd.is_empty() || bash_looks_mutating(&lower) {
                self.reset();
                return;
            }
            let normalized = cmd.split_whitespace().collect::<Vec<_>>().join(" ");
            self.pending
                .insert(call_id.to_owned(), format!("bash:{normalized}"));
            return;
        }
        if tool == "http" {
            let method = args
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or("GET")
                .trim()
                .to_ascii_uppercase();
            if !matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS") {
                self.reset();
                return;
            }
            let url = args
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .trim();
            self.pending
                .insert(call_id.to_owned(), format!("http:{method}:{url}"));
            return;
        }
        if tool == "webfetch" {
            let url = args
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .trim();
            self.pending
                .insert(call_id.to_owned(), format!("webfetch:{url}"));
            return;
        }
        // any non-read tool resets the polling streak.
        self.reset();
    }

    pub fn on_tool_result(&mut self, call_id: &str, output: &str, is_error: bool) -> bool {
        let Some(sig) = self.pending.remove(call_id) else {
            return false;
        };
        if is_error {
            return false;
        }
        let cleaned = strip_untrusted_fences(output);
        // strip per-request transport metadata (exchange_id, duration_ms) from JSON
        // HTTP/webfetch tool outputs so identical server replies hash identically.
        let normalized = match serde_json::from_str::<Value>(&cleaned) {
            Ok(Value::Object(mut map)) => {
                map.remove("exchange_id");
                map.remove("duration_ms");
                canonical_tool_input(&Value::Object(map))
            }
            _ => cleaned,
        };
        let hash = sha256_hex(&normalized);
        if sig == self.last_sig && hash == self.last_resp_hash {
            if self.saw_sleep {
                self.repeats += 1;
                self.saw_sleep = false;
                if self.repeats >= POLL_LOOP_THRESHOLD {
                    return true;
                }
            }
            return false;
        }
        self.last_sig = sig;
        self.last_resp_hash = hash;
        self.repeats = 1;
        self.saw_sleep = false;
        false
    }

    pub fn reset(&mut self) {
        self.last_sig.clear();
        self.last_resp_hash.clear();
        self.repeats = 0;
        self.saw_sleep = false;
    }
}

fn bash_looks_mutating(lower_cmd: &str) -> bool {
    let tokens: Vec<&str> = lower_cmd.split_whitespace().collect();
    for (idx, tok) in tokens.iter().enumerate() {
        if matches!(
            *tok,
            "-d" | "--data" | "--data-raw" | "--data-binary" | "-f" | "--form"
        ) {
            return true;
        }
        if (*tok == "-x" || *tok == "--request")
            && let Some(method) = tokens.get(idx + 1)
            && matches!(
                method.trim_matches(['\'', '"']),
                "post" | "put" | "patch" | "delete"
            )
        {
            return true;
        }
    }
    false
}

/// summarizes a detected constant-response gate on `(host, path)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateConstantRecord {
    pub host: String,
    pub path: String,
    pub status: u16,
    pub length: usize,
    pub body_hash: String,
    pub sample_count: usize,
    pub inputs_tried: Vec<String>,
}

struct PendingProbe {
    host: String,
    path: String,
    input_sig: String,
}

struct RouteGateState {
    status: u16,
    length: usize,
    body_hash: String,
    streak: usize,
    distinct_inputs: BTreeSet<String>,
    inputs_tried: Vec<String>,
}

pub struct GateConstantDetector {
    pending: HashMap<String, PendingProbe>,
    routes: HashMap<String, RouteGateState>,
    recorded: BTreeSet<String>,
    thresh: usize,
    sweep_thresh: usize,
}

impl Default for GateConstantDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl GateConstantDetector {
    pub fn new() -> Self {
        let thresh = std::env::var("ACEDIA_GATE_CONSTANT_N")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|n| (2..=100).contains(n))
            .unwrap_or(GATE_CONSTANT_DEFAULT_N);
        let sweep_thresh = std::env::var("ACEDIA_SWEEP_LOOP_N")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|n| (*n >= thresh) && (*n <= 200))
            .unwrap_or(thresh + SWEEP_LOOP_OFFSET);
        Self::with_thresholds(thresh, sweep_thresh)
    }

    pub fn with_thresholds(thresh: usize, sweep_thresh: usize) -> Self {
        Self {
            pending: HashMap::new(),
            routes: HashMap::new(),
            recorded: BTreeSet::new(),
            thresh: thresh.max(2),
            sweep_thresh: sweep_thresh.max(thresh.max(2)),
        }
    }

    pub fn on_tool_use(&mut self, call_id: &str, tool: &str, args: &Value) {
        if let Some(probe) = extract_probe(tool, args) {
            self.pending.insert(call_id.to_owned(), probe);
        }
    }

    pub fn on_tool_result(
        &mut self,
        call_id: &str,
        output: &str,
        is_error: bool,
    ) -> (Option<GateConstantRecord>, bool) {
        let Some(probe) = self.pending.remove(call_id) else {
            return (None, false);
        };
        let Some((status, length, body_hash)) = parse_http_response(output, is_error) else {
            self.routes
                .remove(&format!("{}\0{}", probe.host, probe.path));
            return (None, false);
        };
        let route_key = format!("{}\0{}", probe.host, probe.path);
        let reset = self.routes.get(&route_key).is_none_or(|st| {
            st.status != status || st.length != length || st.body_hash != body_hash
        });
        if reset {
            let mut distinct_inputs = BTreeSet::new();
            distinct_inputs.insert(probe.input_sig.clone());
            self.routes.insert(
                route_key,
                RouteGateState {
                    status,
                    length,
                    body_hash,
                    streak: 1,
                    distinct_inputs,
                    inputs_tried: vec![probe.input_sig.chars().take(160).collect()],
                },
            );
            return (None, false);
        }
        let st = self.routes.get_mut(&route_key).expect("checked above");
        if st.distinct_inputs.insert(probe.input_sig.clone())
            && st.inputs_tried.len() < GATE_CONSTANT_MAX_INPUTS
        {
            st.inputs_tried
                .push(probe.input_sig.chars().take(160).collect());
        }
        st.streak += 1;
        let distinct = st.distinct_inputs.len();
        let mut record = None;
        if distinct >= self.thresh && st.streak >= self.thresh {
            let sig_key = format!("{}\0{}\0{status}\0{body_hash}", probe.host, probe.path);
            if self.recorded.insert(sig_key) {
                record = Some(GateConstantRecord {
                    host: probe.host,
                    path: probe.path,
                    status,
                    length,
                    body_hash,
                    sample_count: distinct,
                    inputs_tried: st.inputs_tried.clone(),
                });
            }
        }
        let sweep_detected = distinct >= self.sweep_thresh && st.streak >= self.sweep_thresh;
        (record, sweep_detected)
    }
}

fn parse_url_host_path(raw: &str) -> Option<(String, String)> {
    let cleaned = raw.trim_end_matches(['.', ',', ';', ':', '\'', '"', ')']);
    let parsed = Url::parse(cleaned).ok()?;
    let host = scope_host(parsed.host_str()?)?;
    let path = if parsed.path().is_empty() {
        "/".to_owned()
    } else {
        parsed.path().to_owned()
    };
    Some((host, path))
}

fn extract_probe(tool: &str, args: &Value) -> Option<PendingProbe> {
    let input_sig = canonical_tool_input(args);
    match tool {
        "http" | "webfetch" => {
            let url = args.get("url").and_then(Value::as_str)?;
            let (host, path) = parse_url_host_path(url)?;
            Some(PendingProbe {
                host,
                path,
                input_sig,
            })
        }
        "bash" => {
            let cmd = args.get("command").and_then(Value::as_str)?;
            let url = cmd
                .split_whitespace()
                .map(|t| t.trim_matches(['\'', '"']))
                .find(|t| t.starts_with("http://") || t.starts_with("https://"))?;
            let (host, path) = parse_url_host_path(url)?;
            Some(PendingProbe {
                host,
                path,
                input_sig,
            })
        }
        _ => None,
    }
}

fn is_transient_status(status: u16) -> bool {
    status == 0 || status == 429 || status >= 500
}

fn parse_http_response(output: &str, is_error: bool) -> Option<(u16, usize, String)> {
    let cleaned = strip_untrusted_fences(output);
    let lower = cleaned.to_ascii_lowercase();
    for needle in [
        "timed out",
        "connection refused",
        "connection reset",
        "no such host",
        "too many requests",
        "rate limit",
    ] {
        if lower.contains(needle) {
            return None;
        }
    }
    if let Ok(val) = serde_json::from_str::<Value>(&cleaned)
        && let Some(status) = val
            .get("status")
            .or_else(|| val.get("status_code"))
            .and_then(Value::as_u64)
            .and_then(|n| u16::try_from(n).ok())
    {
        if is_transient_status(status) {
            return None;
        }
        let body = val
            .get("body")
            .or_else(|| val.get("preview"))
            .or_else(|| val.get("body_preview"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .trim();
        let len = val
            .get("length")
            .or_else(|| val.get("response_bytes"))
            .and_then(Value::as_u64)
            .map(|n| n as usize)
            .unwrap_or(body.len());
        return Some((status, len, sha256_hex(body)));
    }
    if is_error {
        return None;
    }
    // raw HTTP status line fallback (e.g. curl -i / -v).
    let mut last_status: Option<(u16, usize)> = None;
    let mut offset = 0;
    for line in cleaned.split_inclusive('\n') {
        let trimmed = line.trim_start_matches(['<', ' ']);
        if let Some(rest) = trimmed
            .strip_prefix("HTTP/")
            .and_then(|s| s.split_once(' '))
            .map(|(_, r)| r)
            && let Some(code_str) = rest.split_whitespace().next()
            && code_str.len() == 3
            && let Ok(code) = code_str.parse::<u16>()
        {
            last_status = Some((code, offset + line.len()));
        }
        offset += line.len();
    }
    let (status, rest_start) = last_status?;
    if is_transient_status(status) {
        return None;
    }
    let rest = &cleaned[rest_start..];
    let body = rest
        .split_once("\r\n\r\n")
        .or_else(|| rest.split_once("\n\n"))
        .map_or(rest, |(_, b)| b)
        .trim();
    Some((status, body.len(), sha256_hex(body)))
}

/// persists a deduplicated `gate_constant` fact node and closes matching open
/// hypotheses on the same `(host, path)`.
pub fn record_gate_constant_fact(
    workspace: &mut Workspace,
    task_id: Id,
    intent_id: Option<Id>,
    rec: &GateConstantRecord,
) -> Id {
    let existing = workspace
        .nodes
        .values()
        .find(|node| {
            node.task_id == task_id
                && node.kind == NodeKind::Fact
                && serde_json::from_str::<Value>(&node.body)
                    .ok()
                    .is_some_and(|v| {
                        v.get("kind").and_then(Value::as_str) == Some("gate_constant")
                            && v.get("host").and_then(Value::as_str) == Some(rec.host.as_str())
                            && v.get("path").and_then(Value::as_str) == Some(rec.path.as_str())
                            && v.get("status").and_then(Value::as_u64)
                                == Some(u64::from(rec.status))
                            && v.get("body_hash").and_then(Value::as_str)
                                == Some(rec.body_hash.as_str())
                    })
        })
        .map(|node| node.id);

    let fact_id = if let Some(id) = existing {
        id
    } else {
        let short_hash: String = rec.body_hash.chars().take(12).collect();
        let title = format!(
            "constant http {} gate on {}{} across {} inputs (len={}, sha256={})",
            rec.status, rec.host, rec.path, rec.sample_count, rec.length, short_hash
        );
        let body = json!({
            "kind": "gate_constant",
            "host": rec.host,
            "path": rec.path,
            "status": rec.status,
            "length": rec.length,
            "body_hash": rec.body_hash,
            "sample_count": rec.sample_count,
            "inputs_tried": rec.inputs_tried,
            "source": "tool_output",
            "confidence": "observed",
            "provenance": "recorded_activity",
        })
        .to_string();
        let fact = ExplorationNode::new(task_id, NodeKind::Fact, title, body);
        let id = fact.id;
        let _ = workspace.insert_node(fact);
        if let Some(intent) = intent_id {
            let _ = workspace.connect(intent, id, EdgeKind::Yields);
        }
        workspace.activity(
            Some(task_id),
            "guard",
            "gate_constant_detected",
            &format!(
                "http {} on {}{} ({} inputs)",
                rec.status, rec.host, rec.path, rec.sample_count
            ),
        );
        id
    };

    // close open hypotheses whose text/direction targets this exact (host, path).
    let reason = format!(
        "gate_constant fact {fact_id}: {} probes on {}{} returned identical http {}",
        rec.sample_count, rec.host, rec.path, rec.status
    );
    let host_l = rec.host.to_ascii_lowercase();
    let path_l = rec.path.to_ascii_lowercase();
    for h in workspace
        .hypotheses
        .values_mut()
        .filter(|h| h.task_id == task_id && h.status.active())
    {
        let hay = format!("{} {} {}", h.title, h.claim, h.direction).to_ascii_lowercase();
        let route_match = if path_l == "/" {
            hay.contains(&host_l)
        } else {
            hay.contains(&path_l) && (hay.contains(&host_l) || !hay.contains("://"))
        };
        if route_match {
            h.status = HypothesisStatus::Superseded;
            h.alternative_explanation = reason.clone();
            h.updated_at = now();
        }
    }
    fact_id
}

#[cfg(test)]
mod tests {
    use super::*;
    use acedia_core::hypothesis::{Approach, Author, EdgeOp};
    use acedia_core::model::{ScopeRule, Task};

    #[test]
    fn fail_loop_trips_on_three_identical_failures_clears_on_success_and_skips_wrapup() {
        let mut d = FailLoopDetector::new();
        // formatting differences canonicalize to the same input.
        for i in 0..2 {
            d.on_tool_use(
                &format!("c{i}"),
                "http",
                &json!({"url": "http://127.0.0.1/", "method": "GET"}),
            );
            let err = d.on_tool_result(
                &format!("c{i}"),
                "<untrusted_output_aaa>\n403 denied\n</untrusted_output_aaa>",
                true,
            );
            assert!(err.is_none());
        }
        // budget wrap-up refusal neither trips nor clears.
        d.on_tool_use(
            "wrap",
            "http",
            &json!({"method": "GET", "url": "http://127.0.0.1/"}),
        );
        assert!(
            d.on_tool_result("wrap", "blocked by budget wrap-up round", true)
                .is_none()
        );
        // third identical failure (different nonce!) trips the loop.
        d.on_tool_use(
            "c2",
            "http",
            &json!({"method": "GET", "url": "http://127.0.0.1/"}),
        );
        let tripped = d
            .on_tool_result(
                "c2",
                "<untrusted_output_bbb>\n403 denied\n</untrusted_output_bbb>",
                true,
            )
            .expect("third identical failure trips");
        assert_eq!(tripped.tool, "http");
        assert_eq!(tripped.count, 3);
        // a later success clears the count for that call.
        d.on_tool_use(
            "ok",
            "http",
            &json!({"method": "GET", "url": "http://127.0.0.1/"}),
        );
        assert!(d.on_tool_result("ok", "200 ok", false).is_none());
        d.on_tool_use(
            "after",
            "http",
            &json!({"method": "GET", "url": "http://127.0.0.1/"}),
        );
        assert!(d.on_tool_result("after", "403 denied", true).is_none());
    }

    #[test]
    fn poll_loop_trips_on_three_identical_read_only_polls_with_sleep() {
        let mut d = PollLoopDetector::new();
        let req = json!({"method": "GET", "url": "http://127.0.0.1/status"});
        // poll 1
        d.on_tool_use("p1", "http", &req);
        assert!(!d.on_tool_result(
            "p1",
            "<untrusted_output_1>\npending\n</untrusted_output_1>",
            false
        ));
        // sleep -> poll 2 (same output)
        d.on_tool_use("s1", "sleep", &json!({"seconds": 2}));
        d.on_tool_use("p2", "http", &req);
        assert!(!d.on_tool_result(
            "p2",
            "<untrusted_output_2>\npending\n</untrusted_output_2>",
            false
        ));
        // sleep -> poll 3 (same output) => trips!
        d.on_tool_use("s2", "sleep", &json!({"seconds": 2}));
        d.on_tool_use("p3", "http", &req);
        assert!(d.on_tool_result(
            "p3",
            "<untrusted_output_3>\npending\n</untrusted_output_3>",
            false
        ));
        // a mutating tool resets the streak.
        d.on_tool_use(
            "m",
            "http",
            &json!({"method": "POST", "url": "http://127.0.0.1/status"}),
        );
        d.on_tool_use("s3", "sleep", &json!({"seconds": 1}));
        d.on_tool_use("p4", "http", &req);
        assert!(!d.on_tool_result("p4", "pending", false));
    }

    #[test]
    fn gate_constant_records_fact_closes_hypothesis_and_trips_sweep_loop() {
        let mut d = GateConstantDetector::with_thresholds(3, 5);
        let resp = json!({"status": 403, "body": "access denied"}).to_string();
        let mut recorded = None;
        let mut swept = false;
        for i in 1..=5 {
            let cid = format!("g{i}");
            d.on_tool_use(
                &cid,
                "http",
                &json!({"method": "GET", "url": format!("http://127.0.0.1/admin?try={i}")}),
            );
            let (rec, sweep) = d.on_tool_result(&cid, &resp, false);
            if rec.is_some() {
                recorded = rec;
            }
            swept |= sweep;
        }
        let rec = recorded.expect("gate constant emitted at 3 distinct inputs");
        assert_eq!(rec.host, "127.0.0.1");
        assert_eq!(rec.path, "/admin");
        assert_eq!(rec.status, 403);
        assert_eq!(rec.sample_count, 3);
        assert!(swept, "sweep loop trips at 5 distinct inputs");

        // persisting the gate_constant fact closes matching open hypotheses.
        let mut ws = Workspace::default();
        let company = ws.add_company("lab", vec![]);
        let mut task = Task::new(company, "audit", vec![ScopeRule::allow("127.0.0.1")]);
        task.authorized = true;
        let task_id = ws.create_task(task).unwrap();
        let goal = ws
            .insert_node(ExplorationNode::new(
                task_id,
                NodeKind::Goal,
                "test admin",
                "",
            ))
            .unwrap();
        let hyp = ws
            .upsert_hypothesis(
                goal,
                vec![],
                "admin bypass",
                "try parameter bypass on http://127.0.0.1/admin",
                Approach::Access,
                EdgeOp::Root,
                Author::Ai,
                0.5,
                "200 response",
            )
            .unwrap();
        let fid = record_gate_constant_fact(&mut ws, task_id, None, &rec);
        assert!(ws.nodes.contains_key(&fid));
        assert!(!ws.hypotheses[&hyp].status.active());
        assert!(
            ws.hypotheses[&hyp]
                .alternative_explanation
                .contains("gate_constant")
        );
    }
}
