#![forbid(unsafe_code)]

mod storage;

use crate::model::{Finding, FindingStatus, Id, TrafficRole, VerificationStatus};
use flate2::read::MultiGzDecoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Read;
pub use storage::{EvidenceAudit, EvidenceStore};
use thiserror::Error;
use uuid::Uuid;

pub const MAX_INLINE_EVIDENCE: usize = 256 * 1024;
pub const MAX_BATCH_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_BATCH_RECORDS: usize = 64;

/// captured request identity. this stays in the sealed snapshot, never in the
/// editor's ordinary view or in tool events. provenance is not part of the id.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceSource {
    pub task_id: Id,
    pub exchange_id: Id,
    pub method: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub rewritten: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rewrite_rule_ids: Vec<u64>,
}

impl std::fmt::Debug for EvidenceSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EvidenceSource")
            .field("task_id", &self.task_id)
            .field("exchange_id", &self.exchange_id)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Evidence {
    pub id: Id,
    pub sha256: String,
    pub content_type: String,
    pub encoding: Option<String>,
    pub request_headers: Vec<(String, String)>,
    pub request_body: Vec<u8>,
    pub response_status: u16,
    pub response_headers: Vec<(String, String)>,
    pub response_body: Vec<u8>,
    pub captured_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<EvidenceSource>,
}

impl std::fmt::Debug for Evidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Evidence")
            .field("id", &self.id)
            .field("sha256", &self.sha256)
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}

impl Evidence {
    /// charge each materialized alias separately, including metadata and header
    /// slots. compressed bodies are decoded one at a time under a separate cap.
    pub fn capture_size(&self) -> usize {
        self.request_body.len()
            + self.response_body.len()
            + self.content_type.len()
            + self.encoding.as_ref().map_or(0, String::len)
            + self
                .request_headers
                .iter()
                .chain(&self.response_headers)
                .map(|pair| std::mem::size_of_val(pair) + pair.0.len() + pair.1.len())
                .sum::<usize>()
            + self.source.as_ref().map_or(0, |source| {
                source.url.len()
                    + source.method.len()
                    + std::mem::size_of_val(source.rewrite_rule_ids.as_slice())
            })
    }

    pub fn decoded_response_body(&self) -> Result<Vec<u8>, EvidenceError> {
        decode_body(self.encoding.as_deref(), &self.response_body)
    }
}

pub fn decode_body(encoding: Option<&str>, bytes: &[u8]) -> Result<Vec<u8>, EvidenceError> {
    let mut coding = None;
    for value in encoding.unwrap_or_default().split(',').map(str::trim) {
        if value.is_empty() || value.eq_ignore_ascii_case("identity") {
            continue;
        }
        if coding.is_some() || !matches!(value.to_ascii_lowercase().as_str(), "gzip" | "deflate") {
            return Err(EvidenceError::UnsupportedEncoding);
        }
        coding = Some(value);
    }
    if bytes.len() > MAX_INLINE_EVIDENCE * 16 {
        return Err(EvidenceError::TooLarge);
    }
    match coding {
        None => Ok(bytes.to_vec()),
        Some(_) if bytes.is_empty() => Ok(Vec::new()),
        Some(value) if value.eq_ignore_ascii_case("gzip") => {
            read_compressed(MultiGzDecoder::new(bytes))
        }
        Some(_) => inflate(bytes),
    }
}

/// http deflate can have a zlib wrapper. insist on a complete stream; a
/// truncated input can otherwise yield apparently valid plaintext at eof.
fn inflate(bytes: &[u8]) -> Result<Vec<u8>, EvidenceError> {
    use flate2::{Decompress, FlushDecompress, Status};
    let wrapped = bytes.len() >= 2
        && bytes[0] & 15 == 8
        && bytes[0] >> 4 <= 7
        && u16::from_be_bytes([bytes[0], bytes[1]]).is_multiple_of(31);
    let mut decoder = Decompress::new(wrapped);
    let mut plain = Vec::new();
    let mut chunk = [0; 8192];
    loop {
        let (start, offset) = (decoder.total_in() as usize, decoder.total_out() as usize);
        let status = decoder
            .decompress(&bytes[start..], &mut chunk, FlushDecompress::None)
            .map_err(|_| EvidenceError::InvalidEncoding)?;
        let n = decoder.total_out() as usize - offset;
        if offset + n > MAX_INLINE_EVIDENCE * 16 {
            return Err(EvidenceError::TooLarge);
        }
        plain.extend_from_slice(&chunk[..n]);
        if status == Status::StreamEnd {
            return if decoder.total_in() as usize == bytes.len() {
                Ok(plain)
            } else {
                Err(EvidenceError::InvalidEncoding)
            };
        }
        if n == 0 && decoder.total_in() as usize == start {
            return Err(EvidenceError::InvalidEncoding);
        }
    }
}

fn read_compressed(mut reader: impl Read) -> Result<Vec<u8>, EvidenceError> {
    let mut plain = Vec::new();
    reader
        .by_ref()
        .take((MAX_INLINE_EVIDENCE * 16 + 1) as u64)
        .read_to_end(&mut plain)?;
    if plain.len() > MAX_INLINE_EVIDENCE * 16 {
        return Err(EvidenceError::TooLarge);
    }
    Ok(plain)
}

fn normalized(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for word in text.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(word);
    }
    out
}

/// verify each substantial quote against at least one eligible response. do
/// not join bodies, search a baseline or put a failed quote into activity.
pub fn assess_quotes(
    finding: &Finding,
    evidence: &[Evidence],
) -> (VerificationStatus, &'static str) {
    use VerificationStatus::{Blocked, NotAssessed, Unverified, Verified};
    let bound = !finding.traffic.is_empty();
    if finding.evidence_ids.len() != evidence.len()
        || (bound && finding.traffic.len() != evidence.len())
    {
        return (NotAssessed, "inconsistent evidence binding count");
    }
    if evidence.is_empty()
        || (bound
            && !finding
                .traffic
                .iter()
                .any(|b| matches!(b.role, TrafficRole::Proof | TrafficRole::Verification)))
    {
        return (Unverified, "no proof traffic bound");
    }
    // a cors claim is proven by the stored headers of each proof exchange,
    // never by a quote matched against a body. one failed exchange fails the
    // claim, and the reason names the rule it broke.
    if crate::cors::is_cors_finding(&finding.class) {
        for (n, &id) in finding.evidence_ids.iter().enumerate() {
            let Some(item) = evidence.iter().find(|e| e.id == id) else {
                return (NotAssessed, "missing evidence record");
            };
            if finding.traffic.get(n).is_some_and(|binding| {
                !matches!(binding.role, TrafficRole::Proof | TrafficRole::Verification)
            }) {
                continue;
            }
            if let Err(error) =
                crate::cors::validate_cors_proof(&item.request_headers, &item.response_headers)
            {
                return (Unverified, error.reason());
            }
        }
    }
    if !(3..=4).contains(&finding.poe) {
        return (Unverified, "proof level 3 or 4 is required");
    }
    // an asset is a condition for goal settlement, not for matching quotes.
    let claims = finding.verification_quotes();
    if claims.is_empty() {
        return (Unverified, "no evidence quotes provided");
    }
    let mut missing: Vec<_> = claims
        .iter()
        .map(|q| normalized(q))
        .filter(|q| q.chars().take(8).count() == 8)
        .collect();
    if missing.is_empty() {
        return (Unverified, "evidence quote too short");
    }
    let mut nontext = false;
    let mut seen = std::collections::BTreeSet::new();
    for (n, &id) in finding.evidence_ids.iter().enumerate() {
        let Some(item) = evidence.iter().find(|e| e.id == id) else {
            return (NotAssessed, "missing evidence record");
        };
        if !seen.insert(id) || evidence_digest(item) != item.sha256 {
            return (NotAssessed, "evidence integrity check failed");
        }
        if let Some(binding) = finding.traffic.get(n) {
            let Some(source) = item.source.as_ref() else {
                return (NotAssessed, "unattributed evidence");
            };
            if binding.evidence_id != Some(id)
                || finding.task_id != source.task_id
                || binding.exchange_id != source.exchange_id
            {
                return (NotAssessed, "evidence binding mismatch");
            }
            if !matches!(binding.role, TrafficRole::Proof | TrafficRole::Verification) {
                continue;
            }
            if source.rewritten || !source.rewrite_rule_ids.is_empty() {
                return (Blocked, "rewritten evidence cannot verify a claim");
            }
        } else if item.source.is_some() {
            return (NotAssessed, "missing evidence binding");
        }
        let Ok(body) = item.decoded_response_body() else {
            return (NotAssessed, "evidence body unreadable or over the read cap");
        };
        let Ok(text) = std::str::from_utf8(&body) else {
            nontext = true;
            continue;
        };
        if text.contains('\0') {
            nontext = true;
            continue;
        }
        let text = normalized(text);
        missing.retain(|quote| memchr::memmem::find(text.as_bytes(), quote.as_bytes()).is_none());
    }
    if missing.is_empty() {
        (Verified, "")
    } else if nontext {
        (NotAssessed, "non-text evidence")
    } else {
        (Unverified, "quote not found in bound evidence")
    }
}

pub fn evidence_quotes_verified(finding: &Finding, evidence: &[Evidence]) -> bool {
    assess_quotes(finding, evidence).0 == VerificationStatus::Verified
}

pub fn apply_verification(finding: &mut Finding, evidence: &[Evidence]) -> bool {
    let (assessment, note) = assess_quotes(finding, evidence);
    finding.verification_status = assessment;
    finding.verification_note = note.to_owned();
    let verified = assessment == VerificationStatus::Verified;
    // A reporter's claims belong to the machine assessment. Do not let a
    // later append apply those claims as a disposition change either.
    if finding.report_quotes.is_none()
        && finding.report.is_empty()
        && matches!(
            finding.status,
            FindingStatus::Draft | FindingStatus::Verified | FindingStatus::Suspected
        )
    {
        finding.status = if verified {
            FindingStatus::Verified
        } else {
            FindingStatus::Suspected
        };
    }
    verified
}

#[derive(Debug, Error)]
pub enum EvidenceError {
    #[error("evidence io failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("evidence exceeds its size cap")]
    TooLarge,
    #[error("unsupported response encoding")]
    UnsupportedEncoding,
    #[error("invalid compressed response")]
    InvalidEncoding,
    #[error("evidence digest does not match its content")]
    DigestMismatch,
    #[error("invalid or missing evidence index")]
    InvalidIndex,
    #[error("evidence id or metadata conflicts with the original snapshot")]
    Conflict,
    #[error("unknown evidence id")]
    Missing,
    #[error("unsafe evidence path")]
    UnsafePath,
    #[error("captured evidence requires sealed storage")]
    SealingRequired,
}

pub fn evidence_digest(evidence: &Evidence) -> String {
    let mut canonical = evidence.clone();
    canonical.sha256.clear();
    canonical.id = Uuid::nil();
    if let Some(source) = &mut canonical.source {
        // provenance can arrive after capture. it is sealed, but does not
        // redefine the original request, response or their identity.
        source.rewritten = false;
        source.rewrite_rule_ids.clear();
    } else {
        // the v1 digest ignored timestamps. retain existing blob addresses.
        canonical.captured_at = 0;
    }
    let bytes = serde_json::to_vec(&canonical).expect("evidence serialization is infallible");
    format!("{:x}", Sha256::digest(bytes))
}

pub fn new_evidence(
    status: u16,
    content_type: &str,
    encoding: Option<&str>,
    body: Vec<u8>,
) -> Evidence {
    let mut evidence = Evidence {
        id: Uuid::new_v4(),
        sha256: String::new(),
        content_type: content_type.into(),
        encoding: encoding.map(str::to_owned),
        request_headers: Vec::new(),
        request_body: Vec::new(),
        response_status: status,
        response_headers: Vec::new(),
        response_body: body,
        captured_at: crate::model::now(),
        source: None,
    };
    evidence.sha256 = evidence_digest(&evidence);
    evidence
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::SecretBox;
    use crate::model::Severity;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;

    fn finding(evidence_id: Id, asset_id: Id) -> Finding {
        Finding {
            id: Uuid::new_v4(),
            task_id: Uuid::new_v4(),
            node_id: Uuid::new_v4(),
            title: "local evidence".into(),
            class: "validation".into(),
            severity: Severity::Info,
            confidence: 1.0,
            poe: 4,
            status: FindingStatus::Draft,
            verification_status: VerificationStatus::NotAssessed,
            verification_note: String::new(),
            evidence_ids: vec![evidence_id],
            quotes: vec!["exact proof".into()],
            asset_ids: vec![asset_id],
            original_evidence_preserved: true,
            evidence_version: 0,
            traffic: Vec::new(),
            report: String::new(),
            report_evidence_version: 0,
            report_quotes: None,
        }
    }

    #[test]
    fn server_side_verbatim_quote_verifies_po_e() {
        let evidence = new_evidence(
            200,
            "text/plain",
            None,
            b"prefix exact proof suffix".to_vec(),
        );
        let mut finding = finding(evidence.id, Uuid::new_v4());
        assert!(apply_verification(&mut finding, &[evidence]));
        assert_eq!(finding.status, FindingStatus::Verified);
        finding.quotes = vec!["paraphrased".into()];
        assert!(!apply_verification(&mut finding, &[]));
    }

    #[test]
    fn a_cors_claim_is_proven_from_the_stored_headers() {
        let header = |name: &str, value: &str| (name.to_owned(), value.to_owned());
        // one captured exchange: a browser origin that the response echoes.
        let origin = "https://app.example.com";
        let mut item = new_evidence(
            200,
            "text/plain",
            None,
            b"access-control-allow-origin: https://app.example.com".to_vec(),
        );
        item.request_headers = vec![header("Origin", origin)];
        item.response_headers = vec![header("Access-Control-Allow-Origin", origin)];
        item.sha256 = evidence_digest(&item);
        let cors = || {
            let mut f = finding(item.id, Uuid::new_v4());
            f.class = "header_CORS".into();
            f.quotes = vec!["access-control-allow-origin: https://app.example.com".into()];
            f
        };
        let mut f = cors();
        assert!(apply_verification(&mut f, std::slice::from_ref(&item)));
        assert_eq!(f.status, FindingStatus::Verified);
        // a stored exchange that breaks one rule fails the claim and names
        // the rule, although the quote still matches the body.
        let mut stored = item.clone();
        for (request, response, note) in [
            (
                vec![header("Origin", origin)],
                vec![header(
                    "Access-Control-Allow-Origin",
                    "https://other.example.com",
                )],
                "cors proof invalid: the allowed origin differs from the requesting origin",
            ),
            (
                vec![header("Origin", "https://app.example.com:443")],
                vec![header(
                    "Access-Control-Allow-Origin",
                    "https://app.example.com:443",
                )],
                "cors proof invalid: the request origin is not a browser origin",
            ),
            (
                vec![header("Origin", origin)],
                vec![
                    header("Access-Control-Allow-Origin", "*"),
                    header("Access-Control-Allow-Credentials", "true"),
                ],
                "cors proof invalid: a wildcard allows no credentials",
            ),
            (
                vec![],
                vec![header("Access-Control-Allow-Origin", origin)],
                "cors proof invalid: the request has no single origin header",
            ),
            (
                vec![header("Origin", origin)],
                vec![],
                "cors proof invalid: the response has no single allow-origin header",
            ),
            (
                vec![header("Origin", origin)],
                vec![
                    header("Access-Control-Allow-Origin", origin),
                    header("Access-Control-Allow-Origin", "https://other.example.com"),
                ],
                "cors proof invalid: the response has no single allow-origin header",
            ),
        ] {
            stored.request_headers = request;
            stored.response_headers = response;
            stored.sha256 = evidence_digest(&stored);
            let mut f = cors();
            assert!(!apply_verification(&mut f, std::slice::from_ref(&stored)));
            assert_eq!(f.verification_status, VerificationStatus::Unverified);
            assert_eq!(f.verification_note, note);
            assert_ne!(f.status, FindingStatus::Verified);
        }
        // another class is judged by its quotes alone: the same headers
        // without an origin verify a quote that matches the body.
        let mut plain = new_evidence(200, "text/plain", None, b"exact proof".to_vec());
        plain.request_headers.clear();
        plain.response_headers = vec![header("Access-Control-Allow-Origin", "*")];
        plain.sha256 = evidence_digest(&plain);
        let mut f = finding(plain.id, Uuid::new_v4());
        assert!(apply_verification(&mut f, std::slice::from_ref(&plain)));
        // a wildcard without credentials is a valid proof, as is the opaque origin.
        stored.request_headers = vec![header("Origin", origin)];
        stored.response_headers = vec![
            header("Access-Control-Allow-Origin", "*"),
            header("Access-Control-Allow-Credentials", "false"),
        ];
        stored.sha256 = evidence_digest(&stored);
        let mut f = cors();
        assert!(apply_verification(&mut f, std::slice::from_ref(&stored)));
    }

    #[test]
    fn normalized_unicode_quotes_are_case_sensitive_and_keep_disposition() {
        let item = new_evidence(
            200,
            "text/plain",
            None,
            "àéîöù旅火雨\tNote".as_bytes().to_vec(),
        );
        let mut f = finding(item.id, Uuid::new_v4());
        f.status = FindingStatus::Fixed;
        f.asset_ids.clear();
        let records = [item];
        f.quotes = vec!["àéîöù旅火".into()];
        assert!(!apply_verification(&mut f, &records));
        assert_eq!(f.verification_note, "evidence quote too short");
        f.quotes = vec!["àéîöù旅火雨\u{2003}note".into()];
        assert!(!apply_verification(&mut f, &records));
        assert_eq!(f.verification_status, VerificationStatus::Unverified);
        f.quotes = vec!["àéîöù旅火雨\u{2003}Note".into()];
        assert!(apply_verification(&mut f, &records));
        assert_eq!(f.verification_status, VerificationStatus::Verified);
        assert_eq!(f.status, FindingStatus::Fixed);
        // a cors claim is judged by the stored headers. this evidence holds
        // no request origin, so the claim is not proven.
        f.class = "header_CORS".into();
        assert!(!apply_verification(&mut f, &records));
        assert_eq!(f.verification_status, VerificationStatus::Unverified);
        assert_eq!(
            f.verification_note,
            "cors proof invalid: the request has no single origin header"
        );
        assert_eq!(f.poe, 4);
        let mut old = serde_json::to_value(&f).unwrap();
        old.as_object_mut().unwrap().remove("verification_status");
        old.as_object_mut().unwrap().remove("evidence_version");
        let restored: Finding = serde_json::from_value(old).unwrap();
        assert_eq!(
            restored.verification_status,
            VerificationStatus::NotAssessed
        );
        assert_eq!(restored.evidence_version, 0);
    }

    #[test]
    fn legacy_findings_have_no_report_and_never_promote_the_original_quotes_to_report_claims() {
        let evidence = new_evidence(200, "text/plain", None, b"exact proof".to_vec());
        let mut serialized = serde_json::to_value(finding(evidence.id, Id::new_v4())).unwrap();
        for field in ["report", "report_evidence_version", "report_quotes"] {
            serialized.as_object_mut().unwrap().remove(field);
        }
        let mut item: Finding = serde_json::from_value(serialized).unwrap();
        assert!(item.report.is_empty() && !item.report_stale() && item.report_quotes.is_none());
        let records = [evidence];
        assert!(apply_verification(&mut item, &records));
        item.report = "exact proof".into();
        assert!(!apply_verification(&mut item, &records));
        assert_eq!(item.status, FindingStatus::Verified);
        item.report_quotes = Some(vec![]);
        assert!(!apply_verification(&mut item, &records));
        item.evidence_version = u64::MAX;
        item.report_evidence_version = -1;
        assert!(item.report_stale());
    }

    #[test]
    fn gzip_is_decoded_before_quote_check() {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(b"exact proof").unwrap();
        let evidence = new_evidence(200, "text/plain", Some("gzip"), encoder.finish().unwrap());
        assert_eq!(evidence.decoded_response_body().unwrap(), b"exact proof");
    }

    #[test]
    fn quote_matching_rejects_lossy_text_unknown_encodings_and_stale_bytes() {
        let mut evidence = new_evidence(200, "text/plain", None, b"\xffexact proof".to_vec());
        let mut finding = finding(evidence.id, Uuid::new_v4());
        let check = |finding: &Finding, evidence: &Evidence| {
            evidence_quotes_verified(finding, std::slice::from_ref(evidence))
        };
        assert!(!check(&finding, &evidence));
        assert_eq!(
            assess_quotes(&finding, std::slice::from_ref(&evidence)).0,
            VerificationStatus::NotAssessed
        );
        finding.quotes = vec!["\u{fffd}exact proof".into()];
        assert!(!check(&finding, &evidence));
        finding.quotes = vec!["exact proof".into()];
        evidence.response_body = b"exact proof\0".to_vec();
        evidence.sha256 = evidence_digest(&evidence);
        assert!(!check(&finding, &evidence));
        evidence.response_body = b"exact proof!".to_vec();
        assert!(!check(&finding, &evidence));
        evidence.encoding = Some("unsupported".into());
        evidence.sha256 = evidence_digest(&evidence);
        assert!(!check(&finding, &evidence));
        evidence.encoding = Some("identity".into());
        evidence.sha256 = evidence_digest(&evidence);
        assert!(check(&finding, &evidence));
        finding.poe = 5;
        assert!(!check(&finding, &evidence));
    }

    #[test]
    fn compressed_response_requires_one_complete_supported_layer() {
        use flate2::write::{DeflateEncoder, ZlibEncoder};
        let text = b"enough fixture text for receipt checks";
        let mut bare = DeflateEncoder::new(Vec::new(), Compression::default());
        let mut wrapped = ZlibEncoder::new(Vec::new(), Compression::default());
        bare.write_all(text).unwrap();
        wrapped.write_all(text).unwrap();
        for encoded in [bare.finish().unwrap(), wrapped.finish().unwrap()] {
            assert_eq!(
                decode_body(Some("identity, Deflate"), &encoded).unwrap(),
                text
            );
            assert!(decode_body(Some("deflate"), &encoded[..encoded.len() - 1]).is_err());
            assert!(decode_body(Some("deflate, gzip"), &encoded).is_err());
        }
        let mut member = GzEncoder::new(Vec::new(), Compression::default());
        member.write_all(text).unwrap();
        let member = member.finish().unwrap();
        assert_eq!(
            decode_body(Some("gzip"), &member.repeat(2)).unwrap(),
            text.repeat(2)
        );
        assert!(decode_body(Some("gzip"), &member[..member.len() - 1]).is_err());
        let mut large = GzEncoder::new(Vec::new(), Compression::fast());
        large
            .write_all(&vec![0; MAX_INLINE_EVIDENCE * 16 + 1])
            .unwrap();
        assert!(matches!(
            decode_body(Some("gzip"), &large.finish().unwrap()),
            Err(EvidenceError::TooLarge)
        ));
    }

    #[test]
    fn blob_storage_is_addressed_by_content() {
        let directory = tempfile::tempdir().unwrap();
        let store = EvidenceStore::new(directory.path()).unwrap();
        let evidence = new_evidence(200, "text/plain", None, b"proof".to_vec());
        let path = store.put(&evidence).unwrap();
        assert!(path.exists());
        assert_eq!(store.get(&evidence.sha256).unwrap(), evidence);
        let duplicate = new_evidence(200, "text/plain", None, b"proof".to_vec());
        assert_eq!(duplicate.sha256, evidence.sha256);
        assert_eq!(store.put(&duplicate).unwrap(), path);
        let mut altered = evidence;
        altered.response_body = b"changed".to_vec();
        assert!(store.put(&altered).is_err());
    }

    #[test]
    fn encrypted_evidence_round_trip_keeps_plaintext_off_disk() {
        let directory = tempfile::tempdir().unwrap();
        let secrets = SecretBox::new([9; 32]);
        let store = EvidenceStore::with_secrets(directory.path(), secrets).unwrap();
        let evidence = new_evidence(
            200,
            "text/plain",
            None,
            b"proof has a bounded local marker".to_vec(),
        );
        let path = store.put(&evidence).unwrap();
        let raw = std::fs::read(&path).unwrap();
        let marker = b"bounded local marker";
        assert!(!raw.windows(marker.len()).any(|window| window == marker));
        assert_eq!(store.get(&evidence.sha256).unwrap(), evidence);
        let by_id = store.get_by_id(evidence.id).unwrap();
        assert_eq!(by_id.sha256, evidence.sha256);
        assert!(store.get_by_id(Uuid::new_v4()).is_err());
        let stolen = directory
            .path()
            .join("blobs")
            .join(format!("{}.json", "0".repeat(64)));
        std::fs::write(stolen, raw).unwrap();
        let fake = "0".repeat(64);
        assert!(store.get(&fake).is_err());
    }
}
