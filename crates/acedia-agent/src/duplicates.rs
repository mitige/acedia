#![forbid(unsafe_code)]
//! deterministic and optional decision-model finding deduplication
//! (mirrors upstream `agent/finding_fingerprint.go`, `agent/triage.go`, and
//! `db/finding_dedup_pool.go`).

use acedia_core::model::{Finding, Id, Workspace};
use async_trait::async_trait;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;
use std::time::Duration;
use url::Url;

pub const DEFAULT_TRIAGE_MIN_CONFIDENCE: f64 = 0.5;
pub const TRIAGE_MAX_EXISTING: usize = 10;
pub const TRIAGE_MAX_SUMMARY_CHARS: usize = 400;
pub const TRIAGE_MAX_STATE_CHARS: usize = 6000;
pub const TRIAGE_HTTP_TIMEOUT: Duration = Duration::from_secs(20);

/// inputs used to compute a deterministic finding fingerprint or rank candidates.
#[derive(Clone, Debug, Default)]
pub struct CandidateFinding {
    pub title: String,
    pub vuln_class: String,
    pub severity: String,
    pub summary: String,
    pub evidence: String,
    pub asset_ids: Vec<Id>,
}

/// a deterministic fingerprint hit against an active registered finding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FingerprintMatch {
    pub finding_id: Id,
    pub node_id: Id,
    pub fingerprint: String,
    pub same_task: bool,
}

fn url_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)\bhttps?://[^\s"'<>\]\)]+"#).expect("valid regex"))
}

fn method_path_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(/[^\s"'<>\]\)]+)"#)
            .expect("valid regex")
    })
}

fn bare_path_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?:^|[\s(\["'])(/[a-zA-Z0-9._~/%{}:-]+(?:\?[a-zA-Z0-9._~=&%-]+)?)"#)
            .expect("valid regex")
    })
}

fn param_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)\b(?:param(?:eter)?|field|query\s+param(?:eter)?)\s*(?:=|:|\s+)\s*["'`]?([a-zA-Z_][a-zA-Z0-9_.-]{0,63})["'`]?"#)
            .expect("valid regex")
    })
}

fn endpoint_token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"/(?:rest|api|v[0-9])/[a-z0-9_{}./-]+").expect("valid regex"))
}

pub fn normalize_fingerprint_token(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_sep = true;
    for ch in raw.trim().to_ascii_lowercase().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            prev_sep = false;
        } else if !prev_sep {
            out.push('_');
            prev_sep = true;
        }
    }
    out.trim_matches('_').to_owned()
}

fn canonical_asset_key(asset_ids: &[Id], corpus: &str) -> Option<String> {
    if !asset_ids.is_empty() {
        let mut sorted: Vec<String> = asset_ids
            .iter()
            .filter(|id| !id.is_nil())
            .map(ToString::to_string)
            .collect();
        sorted.sort();
        sorted.dedup();
        if !sorted.is_empty() {
            return Some(format!("ids:{}", sorted.join(",")));
        }
    }
    for mat in url_re().find_iter(corpus).take(4) {
        let raw = mat
            .as_str()
            .trim_end_matches(['.', ',', ';', ':', '!', '?', ')']);
        if let Ok(parsed) = Url::parse(raw)
            && let Some(host) = parsed.host_str()
        {
            let h = host.trim_end_matches('.').to_ascii_lowercase();
            if !h.is_empty() {
                let port = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
                return Some(format!("host:{h}{port}"));
            }
        }
    }
    None
}

fn normalize_endpoint_path(path: &str) -> String {
    let mut p = path.trim().to_ascii_lowercase();
    if p.is_empty() || p == "/" {
        return String::new();
    }
    while p.contains("//") {
        p = p.replace("//", "/");
    }
    p.trim_end_matches('/').to_owned()
}

fn sorted_query_params(raw_query: &str) -> Vec<String> {
    let mut set = BTreeSet::new();
    for pair in raw_query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let key = pair
            .split('=')
            .next()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        if !key.is_empty() {
            set.insert(key);
        }
    }
    set.into_iter().collect()
}

fn split_path_and_query(raw: &str) -> (String, Vec<String>) {
    let cleaned = raw
        .trim()
        .trim_end_matches(['.', ',', ';', ':', '!', '?', ')']);
    let (path, query) = cleaned.split_once('?').unwrap_or((cleaned, ""));
    (normalize_endpoint_path(path), sorted_query_params(query))
}

fn canonical_endpoint_key(corpus: &str) -> Option<String> {
    let mut path_sig = String::new();
    let mut params = BTreeSet::new();

    for mat in url_re().find_iter(corpus).take(4) {
        let raw = mat
            .as_str()
            .trim_end_matches(['.', ',', ';', ':', '!', '?', ')']);
        if let Ok(parsed) = Url::parse(raw) {
            let p = normalize_endpoint_path(parsed.path());
            if !p.is_empty() {
                path_sig = p;
                if let Some(q) = parsed.query() {
                    for name in sorted_query_params(q) {
                        params.insert(name);
                    }
                }
                break;
            }
        }
    }
    if path_sig.is_empty()
        && let Some(cap) = method_path_re().captures(corpus)
        && let Some(m) = cap.get(1)
    {
        let (p, qs) = split_path_and_query(m.as_str());
        path_sig = p;
        params.extend(qs);
    }
    if path_sig.is_empty() {
        for cap in bare_path_re().captures_iter(corpus).take(8) {
            if let Some(m) = cap.get(1) {
                let cand = m
                    .as_str()
                    .trim_end_matches(['.', ',', ';', ':', '!', '?', ')']);
                if cand.len() <= 1 || cand.starts_with("//") {
                    continue;
                }
                let (p, qs) = split_path_and_query(cand);
                if !p.is_empty() {
                    path_sig = p;
                    params.extend(qs);
                    break;
                }
            }
        }
    }
    for cap in param_re().captures_iter(corpus).take(4) {
        if let Some(m) = cap.get(1) {
            let name = m.as_str().trim().to_ascii_lowercase();
            if !name.is_empty() {
                params.insert(name);
            }
        }
    }
    if path_sig.is_empty() && params.is_empty() {
        return None;
    }
    if params.is_empty() {
        Some(format!("path:{path_sig}"))
    } else {
        let joined = params.into_iter().collect::<Vec<_>>().join(",");
        Some(format!("path:{path_sig}|params:{joined}"))
    }
}

/// computes a deterministic SHA-256 fingerprint across three required axes:
/// 1. normalized vulnerability class,
/// 2. sorted/deduplicated asset IDs or URL host,
/// 3. normalized endpoint path and/or parameter names.
///
/// returns `None` when any axis is ambiguous so callers skip deterministic matching.
pub fn finding_fingerprint(candidate: &CandidateFinding) -> Option<String> {
    let vuln_class = normalize_fingerprint_token(&candidate.vuln_class);
    if vuln_class.is_empty() {
        return None;
    }
    let corpus = format!(
        "{}\n{}\n{}",
        candidate.title, candidate.summary, candidate.evidence
    );
    let asset_key = canonical_asset_key(&candidate.asset_ids, &corpus)?;
    let endpoint_key = canonical_endpoint_key(&corpus)?;
    let mut hasher = Sha256::new();
    hasher.update(vuln_class.as_bytes());
    hasher.update(b"\0");
    hasher.update(asset_key.as_bytes());
    hasher.update(b"\0");
    hasher.update(endpoint_key.as_bytes());
    let digest = hasher.finalize();
    let hex_prefix: String = digest[..16].iter().map(|b| format!("{b:02x}")).collect();
    Some(format!("fp:{hex_prefix}"))
}

fn finding_corpus_summary(workspace: &Workspace, finding: &Finding) -> String {
    workspace
        .nodes
        .get(&finding.node_id)
        .and_then(|node| serde_json::from_str::<Value>(&node.body).ok())
        .and_then(|v| v.get("summary").and_then(Value::as_str).map(str::to_owned))
        .unwrap_or_default()
}

/// active findings in this task plus findings from other tasks in the same
/// company that share at least one asset ID. dismissed findings are excluded.
pub fn dedup_pool<'a>(
    workspace: &'a Workspace,
    task_id: Id,
    candidate_assets: &[Id],
) -> Vec<&'a Finding> {
    let company_id = workspace.tasks.get(&task_id).map(|t| t.company_id);
    let asset_set: BTreeSet<Id> = candidate_assets.iter().copied().collect();
    let mut rows: Vec<&Finding> = workspace
        .findings
        .values()
        .filter(|f| !f.status.is_dismissed())
        .filter(|f| {
            if f.task_id == task_id {
                return true;
            }
            let same_company = company_id.is_some()
                && workspace.tasks.get(&f.task_id).map(|t| t.company_id) == company_id;
            same_company && f.asset_ids.iter().any(|a| asset_set.contains(a))
        })
        .collect();
    // deterministic order: same-task findings first, then newest node creation time.
    rows.sort_by_key(|f| {
        let created = workspace
            .nodes
            .get(&f.node_id)
            .map(|n| n.created_at)
            .unwrap_or(0);
        (f.task_id != task_id, std::cmp::Reverse(created), f.id)
    });
    rows
}

/// checks active registered findings in the dedup pool for an exact 3-axis
/// deterministic fingerprint match.
pub fn find_fingerprint_duplicate(
    workspace: &Workspace,
    task_id: Id,
    candidate: &CandidateFinding,
) -> Option<FingerprintMatch> {
    let target_fp = finding_fingerprint(candidate)?;
    for existing in dedup_pool(workspace, task_id, &candidate.asset_ids) {
        let summary = finding_corpus_summary(workspace, existing);
        let existing_cand = CandidateFinding {
            title: existing.title.clone(),
            vuln_class: existing.class.clone(),
            severity: format!("{:?}", existing.severity).to_ascii_lowercase(),
            summary,
            evidence: existing.quotes.join("\n"),
            asset_ids: existing.asset_ids.clone(),
        };
        if finding_fingerprint(&existing_cand).as_deref() == Some(target_fp.as_str()) {
            return Some(FingerprintMatch {
                finding_id: existing.id,
                node_id: existing.node_id,
                fingerprint: target_fp,
                same_task: existing.task_id == task_id,
            });
        }
    }
    None
}

/// reduced finding sent to an optional `/v1/systemone` advisory triage model.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriageCandidate {
    pub finding_id: Id,
    pub node_id: Id,
    pub name: String,
    pub vuln_class: String,
    pub severity: String,
    pub summary: String,
    pub related_task: Option<Id>,
}

/// parsed advisory decision verdict with disambiguated `finding_id` and `node_id`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DuplicateAnswer {
    pub duplicate_of_finding_id: Option<Id>,
    pub duplicate_of_node_id: Option<Id>,
    pub confidence: f64,
}

impl DuplicateAnswer {
    pub fn suppresses(&self, threshold: f64) -> bool {
        let min_conf = if threshold <= 0.0 {
            DEFAULT_TRIAGE_MIN_CONFIDENCE
        } else {
            threshold
        };
        self.duplicate_of_finding_id.is_some() && self.confidence >= min_conf
    }
}

#[async_trait]
pub trait TriageClient: Send + Sync {
    async fn duplicate(
        &self,
        candidate: &TriageCandidate,
        existing: &[TriageCandidate],
    ) -> Result<DuplicateAnswer, String>;
}

/// advisory decision-model client over `/v1/systemone` (OpenAI-style base URL).
#[derive(Clone)]
pub struct SystemOneClient {
    pub base_url: String,
    pub api_key: Option<String>,
    pub model: String,
    pub min_confidence: f64,
    http: reqwest::Client,
}

impl SystemOneClient {
    pub fn new(
        base_url: impl Into<String>,
        model: impl Into<String>,
        api_key: Option<String>,
    ) -> Self {
        let http = reqwest::Client::builder()
            .timeout(TRIAGE_HTTP_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("reqwest client builds");
        Self {
            base_url: base_url.into(),
            api_key,
            model: model.into(),
            min_confidence: DEFAULT_TRIAGE_MIN_CONFIDENCE,
            http,
        }
    }

    pub fn with_min_confidence(mut self, threshold: f64) -> Self {
        self.min_confidence = if threshold <= 0.0 {
            DEFAULT_TRIAGE_MIN_CONFIDENCE
        } else {
            threshold
        };
        self
    }
}

const DUPLICATE_INSTRUCTIONS: &str = "the candidate finding is new. decide whether it is the same defect as one of the registered findings (same endpoint, same parameter, same root cause) or a genuinely distinct finding. answer 'none' when distinct even if sharing the vulnerability class.";

fn cap_bytes_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

pub fn build_duplicate_state(candidate: &TriageCandidate, existing: &[TriageCandidate]) -> String {
    let mut out = format!(
        "CANDIDATE FINDING\nclass: {}\nseverity: {}\nname: {}\nsummary: {}\n\nREGISTERED FINDINGS\n",
        candidate.vuln_class,
        candidate.severity,
        candidate.name,
        cap_bytes_utf8(&candidate.summary, TRIAGE_MAX_SUMMARY_CHARS)
    );
    for e in existing {
        let rel = e
            .related_task
            .map(|id| format!(" (related task {id})"))
            .unwrap_or_default();
        out.push_str(&format!(
            "[{}]{rel} class={} severity={} name={} | {}\n",
            e.finding_id,
            e.vuln_class,
            e.severity,
            e.name,
            cap_bytes_utf8(&e.summary, TRIAGE_MAX_SUMMARY_CHARS)
        ));
    }
    if out.len() > TRIAGE_MAX_STATE_CHARS {
        cap_bytes_utf8(&out, TRIAGE_MAX_STATE_CHARS)
    } else {
        out
    }
}

fn duplicate_criteria(existing: &[TriageCandidate]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    map.insert(
        "none".into(),
        "a genuinely distinct finding (different endpoint, parameter or root cause)".into(),
    );
    for e in existing {
        let desc = match (e.name.trim(), e.summary.trim()) {
            ("", "") => "registered finding".to_owned(),
            (n, "") => n.to_owned(),
            ("", s) => cap_bytes_utf8(s, TRIAGE_MAX_SUMMARY_CHARS),
            (n, s) => format!("{n} | {}", cap_bytes_utf8(s, TRIAGE_MAX_SUMMARY_CHARS)),
        };
        map.insert(e.finding_id.to_string(), desc);
    }
    map
}

pub fn parse_duplicate_answer(
    raw: &[u8],
    existing: &[TriageCandidate],
) -> Result<DuplicateAnswer, String> {
    #[derive(Deserialize)]
    struct AnswerEntry {
        #[serde(default)]
        choice: String,
        #[serde(default)]
        confidence: f64,
        #[serde(default)]
        probabilities: BTreeMap<String, f64>,
    }
    #[derive(Deserialize)]
    struct ResponseDoc {
        #[serde(default)]
        answers: BTreeMap<String, AnswerEntry>,
    }
    let doc: ResponseDoc =
        serde_json::from_slice(raw).map_err(|e| format!("triage: bad answer json: {e}"))?;
    let entry = doc
        .answers
        .get("duplicate_of")
        .ok_or_else(|| "triage: answer has no duplicate_of".to_owned())?;
    let conf = if entry.confidence == 0.0 {
        entry
            .probabilities
            .get(&entry.choice)
            .copied()
            .unwrap_or(0.0)
    } else {
        entry.confidence
    };
    let choice = entry.choice.trim();
    if choice.is_empty() || choice.eq_ignore_ascii_case("none") {
        return Ok(DuplicateAnswer {
            duplicate_of_finding_id: None,
            duplicate_of_node_id: None,
            confidence: conf,
        });
    }
    // unknown id never suppresses a finding.
    let matched = existing.iter().find(|e| e.finding_id.to_string() == choice);
    Ok(match matched {
        Some(found) => DuplicateAnswer {
            duplicate_of_finding_id: Some(found.finding_id),
            duplicate_of_node_id: Some(found.node_id),
            confidence: conf,
        },
        None => DuplicateAnswer {
            duplicate_of_finding_id: None,
            duplicate_of_node_id: None,
            confidence: conf,
        },
    })
}

fn endpoint_tokens(text: &str) -> BTreeSet<String> {
    let lower = text.to_ascii_lowercase();
    endpoint_token_re()
        .find_iter(&lower)
        .map(|m| m.as_str().trim_end_matches(['.', ',', ';']).to_owned())
        .collect()
}

/// selects at most `TRIAGE_MAX_EXISTING` (10) most relevant active findings
/// for the advisory triage model, prioritizing same vuln class, overlapping
/// endpoint token, shared-asset cross-task match, and recency.
pub fn select_triage_candidates(
    workspace: &Workspace,
    task_id: Id,
    candidate: &CandidateFinding,
) -> Vec<TriageCandidate> {
    let pool = dedup_pool(workspace, task_id, &candidate.asset_ids);
    let cand_ep = endpoint_tokens(&candidate.summary);
    let cand_class = normalize_fingerprint_token(&candidate.vuln_class);
    let mut scored: Vec<(usize, i64, TriageCandidate)> = pool
        .into_iter()
        .map(|f| {
            let summary = finding_corpus_summary(workspace, f);
            let mut score = 0usize;
            if !cand_class.is_empty() && normalize_fingerprint_token(&f.class) == cand_class {
                score += 2;
            }
            if !cand_ep.is_empty()
                && endpoint_tokens(&summary)
                    .iter()
                    .any(|ep| cand_ep.contains(ep))
            {
                score += 2;
            }
            if f.task_id != task_id {
                score += 1;
            }
            let created = workspace
                .nodes
                .get(&f.node_id)
                .map(|n| n.created_at)
                .unwrap_or(0);
            (
                score,
                created,
                TriageCandidate {
                    finding_id: f.id,
                    node_id: f.node_id,
                    name: f.title.clone(),
                    vuln_class: f.class.clone(),
                    severity: format!("{:?}", f.severity).to_ascii_lowercase(),
                    summary,
                    related_task: (f.task_id != task_id).then_some(f.task_id),
                },
            )
        })
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    scored
        .into_iter()
        .take(TRIAGE_MAX_EXISTING)
        .map(|(_, _, c)| c)
        .collect()
}

#[async_trait]
impl TriageClient for SystemOneClient {
    async fn duplicate(
        &self,
        candidate: &TriageCandidate,
        existing: &[TriageCandidate],
    ) -> Result<DuplicateAnswer, String> {
        if self.base_url.trim().is_empty() || self.model.trim().is_empty() {
            return Err("triage: base_url and model are required".into());
        }
        if existing.is_empty() || candidate.summary.trim().is_empty() {
            return Ok(DuplicateAnswer::default());
        }
        let body = json!({
            "model": self.model,
            "state": build_duplicate_state(candidate, existing),
            "questions": {
                "duplicate_of": {
                    "type": "choice",
                    "instructions": DUPLICATE_INSTRUCTIONS,
                    "criteria": duplicate_criteria(existing),
                }
            }
        });
        let url = format!("{}/systemone", self.base_url.trim_end_matches('/'));
        let mut req = self.http.post(&url).json(&body);
        if let Some(key) = &self.api_key
            && !key.is_empty()
        {
            req = req.bearer_auth(key);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| format!("triage: transport error: {e}"))?;
        let status = resp.status();
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("triage: read error: {e}"))?;
        if !status.is_success() {
            return Err(format!("triage: status {}", status.as_u16()));
        }
        parse_duplicate_answer(&bytes, existing)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use acedia_core::model::{
        Asset, AssetKind, ExplorationNode, FindingStatus, NodeKind, ScopeRule, Severity, Task,
        VerificationStatus,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn three_axis_fingerprint_matches_equivalent_findings_and_skips_ambiguous_axes() {
        let a1 = Id::new_v4();
        let a2 = Id::new_v4();
        let first = CandidateFinding {
            title: "SQL injection on login".into(),
            vuln_class: "SQL-Injection".into(),
            severity: "high".into(),
            summary: "POST https://app.example.test/api/v1/login/?b=2&a=1".into(),
            evidence: "param: username".into(),
            asset_ids: vec![a2, a1],
        };
        let second = CandidateFinding {
            title: "Another title".into(),
            vuln_class: "sql injection".into(),
            severity: "high".into(),
            summary: "GET /API/v1/login?a=9&b=8 parameter=username".into(),
            evidence: String::new(),
            asset_ids: vec![a1, a2, a1],
        };
        let fp1 = finding_fingerprint(&first).expect("valid 3-axis fingerprint");
        let fp2 = finding_fingerprint(&second).expect("valid 3-axis fingerprint");
        assert!(fp1.starts_with("fp:"));
        assert_eq!(fp1, fp2);
        // missing endpoint path & params -> ambiguous axis returns None.
        let ambiguous = CandidateFinding {
            title: "generic issue".into(),
            vuln_class: "xss".into(),
            severity: "medium".into(),
            summary: "something happened on host".into(),
            evidence: String::new(),
            asset_ids: vec![a1],
        };
        assert!(finding_fingerprint(&ambiguous).is_none());
    }

    #[test]
    fn dedup_ignores_dismissed_findings_and_matches_across_shared_asset_tasks() {
        let mut ws = Workspace::default();
        let company = ws.add_company("lab", vec![]);
        let asset_id = ws
            .insert_asset(Asset::new(company, AssetKind::Ip, "127.0.0.1", None))
            .0;
        let mut t1 = Task::new(company, "t1", vec![ScopeRule::allow("127.0.0.1")]);
        t1.authorized = true;
        let task1 = ws.create_task(t1).unwrap();
        let mut t2 = Task::new(company, "t2", vec![ScopeRule::allow("127.0.0.1")]);
        t2.authorized = true;
        let task2 = ws.create_task(t2).unwrap();

        let add_finding = |ws: &mut Workspace, task_id: Id, status: FindingStatus| -> (Id, Id) {
            let node = ExplorationNode::new(
                task_id,
                NodeKind::Finding,
                "idor on orders",
                json!({"summary": "GET http://127.0.0.1/api/v1/orders?id=42"}).to_string(),
            );
            let nid = node.id;
            ws.insert_node(node).unwrap();
            let fid = Id::new_v4();
            ws.findings.insert(
                fid,
                Finding {
                    id: fid,
                    task_id,
                    node_id: nid,
                    title: "idor on orders".into(),
                    class: "idor".into(),
                    severity: Severity::High,
                    confidence: 0.9,
                    poe: 3,
                    status,
                    verification_status: VerificationStatus::Verified,
                    verification_note: String::new(),
                    evidence_ids: Vec::new(),
                    quotes: Vec::new(),
                    asset_ids: vec![asset_id],
                    original_evidence_preserved: true,
                    evidence_version: 0,
                    traffic: Vec::new(),
                    report: String::new(),
                    report_evidence_version: 0,
                    report_quotes: None,
                },
            );
            (fid, nid)
        };

        let cand = CandidateFinding {
            title: "order idor".into(),
            vuln_class: "IDOR".into(),
            severity: "high".into(),
            summary: "GET http://127.0.0.1/api/v1/orders?id=99".into(),
            evidence: String::new(),
            asset_ids: vec![asset_id],
        };
        // dismissed findings (false_positive, ignored, duplicate) do not block registration.
        add_finding(&mut ws, task1, FindingStatus::FalsePositive);
        add_finding(&mut ws, task1, FindingStatus::Ignored);
        add_finding(&mut ws, task1, FindingStatus::Duplicate);
        assert!(find_fingerprint_duplicate(&ws, task2, &cand).is_none());

        // an active finding in task1 sharing asset_id matches task2's candidate!
        let (fid, nid) = add_finding(&mut ws, task1, FindingStatus::Verified);
        let hit = find_fingerprint_duplicate(&ws, task2, &cand).expect("cross-task duplicate");
        assert_eq!(hit.finding_id, fid);
        assert_eq!(hit.node_id, nid);
        assert!(!hit.same_task);
    }

    #[tokio::test]
    async fn systemone_client_disambiguates_ids_honors_threshold_and_fails_open() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let existing_fid = Id::new_v4();
        let existing_nid = Id::new_v4();
        let reply_fid = existing_fid.to_string();
        tokio::spawn(async move {
            // request 1: confident duplicate match; request 2: HTTP 500 fail-open.
            for idx in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 8192];
                let _ = stream.read(&mut buf).await;
                let resp = if idx == 0 {
                    let body = json!({
                        "answers": {
                            "duplicate_of": {
                                "type": "choice",
                                "choice": reply_fid,
                                "confidence": 0.84
                            }
                        }
                    })
                    .to_string();
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else {
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nConnection: close\r\n\r\nfail".to_owned()
                };
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let client = SystemOneClient::new(format!("http://{addr}/v1"), "decision-27b", None);
        let cand = TriageCandidate {
            finding_id: Id::nil(),
            node_id: Id::nil(),
            name: "sql injection".into(),
            vuln_class: "sqli".into(),
            severity: "high".into(),
            summary: "GET /api/v1/users?id=1".into(),
            related_task: None,
        };
        let existing = vec![TriageCandidate {
            finding_id: existing_fid,
            node_id: existing_nid,
            name: "existing sqli".into(),
            vuln_class: "sqli".into(),
            severity: "high".into(),
            summary: "GET /api/v1/users?id=2".into(),
            related_task: None,
        }];
        let ans = client.duplicate(&cand, &existing).await.unwrap();
        assert_eq!(ans.duplicate_of_finding_id, Some(existing_fid));
        assert_eq!(ans.duplicate_of_node_id, Some(existing_nid));
        assert!(ans.suppresses(DEFAULT_TRIAGE_MIN_CONFIDENCE));
        assert!(!ans.suppresses(0.95));
        // second call returns HTTP 500 -> returns Err so caller fails open.
        assert!(client.duplicate(&cand, &existing).await.is_err());
    }
}
