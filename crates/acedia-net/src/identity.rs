#![forbid(unsafe_code)]
//! identity diff of two recorded exchanges. it describes captured evidence
//! and is not an authorization verdict: different credentials do not
//! establish different users, resource ownership or permissions. no request
//! is sent and no credential or body value is ever returned.

use crate::traffic::{Exchange, TrafficBook, TrafficError};
use acedia_core::Id;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::Read;

/// bodies larger than this are not compared.
pub const IDENTITY_BODY_LIMIT: usize = 1 << 20;
/// changed top-level json fields kept in a result.
pub const IDENTITY_FIELD_LIMIT: usize = 20;
/// longest changed field name kept.
const FIELD_NAME_LIMIT: usize = 128;
const CREDENTIAL_HEADERS: [&str; 3] = ["authorization", "cookie", "x-api-key"];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityDiff {
    pub baseline_id: Id,
    pub comparison_id: Id,
    pub baseline_status: u16,
    pub comparison_status: u16,
    /// method, url, non-credential headers and request body are equal.
    pub request_matches: bool,
    /// `same`, `different` or `not_observed`.
    pub credentials: String,
    /// absent when the evidence is incomplete or rewritten.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_equal: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changed_json_fields: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fields_truncated: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub limitations: Vec<String>,
}

struct Capture {
    method: String,
    url: String,
    status: u16,
    headers: Vec<String>,
    request: Vec<u8>,
    credentials: Vec<String>,
    body: Option<Vec<u8>>,
    limitations: Vec<String>,
}

impl TrafficBook {
    /// compares two stored exchanges. it reads only the sealed book.
    pub fn diff_identity(
        &self,
        baseline_id: Id,
        comparison_id: Id,
    ) -> Result<IdentityDiff, TrafficError> {
        if baseline_id == comparison_id {
            return Err(TrafficError::Replay(
                "baseline_id and comparison_id must name two different exchanges".into(),
            ));
        }
        let baseline = self.identity_capture(baseline_id)?;
        let comparison = self.identity_capture(comparison_id)?;
        let mut result = IdentityDiff {
            baseline_id,
            comparison_id,
            baseline_status: baseline.status,
            comparison_status: comparison.status,
            request_matches: baseline.method == comparison.method
                && baseline.url == comparison.url
                && baseline.headers == comparison.headers
                && baseline.request.len() <= IDENTITY_BODY_LIMIT
                && comparison.request.len() <= IDENTITY_BODY_LIMIT
                && baseline.request == comparison.request,
            credentials: "different".into(),
            body_equal: None,
            changed_json_fields: Vec::new(),
            fields_truncated: false,
            limitations: Vec::new(),
        };
        if baseline.credentials == comparison.credentials {
            result.credentials = if baseline.credentials.is_empty() {
                "not_observed".into()
            } else {
                "same".into()
            };
        }
        for (id, capture) in [(baseline_id, &baseline), (comparison_id, &comparison)] {
            for limitation in &capture.limitations {
                result.limitations.push(format!("{id}: {limitation}"));
            }
        }
        if !result.request_matches {
            result.limitations.push(
                "method, url, non-credential headers or request body differs or is incomplete; these may be different operations or resources".into(),
            );
        }
        if baseline.status == 401 || comparison.status == 401 {
            result
                .limitations
                .push("a 401 response may indicate an expired or missing session".into());
        }
        if !baseline.limitations.is_empty() || !comparison.limitations.is_empty() {
            return Ok(result);
        }
        let left = baseline.body.unwrap_or_default();
        let right = comparison.body.unwrap_or_default();
        let mut equal = left == right;
        // json of both sides compares structurally: key order and
        // whitespace do not count.
        if let (Ok(left), Ok(right)) = (
            serde_json::from_slice::<Value>(&left),
            serde_json::from_slice::<Value>(&right),
        ) {
            equal = left == right;
            if let (Some(left), Some(right)) = (left.as_object(), right.as_object()) {
                let mut names: Vec<&String> = left.keys().chain(right.keys()).collect();
                names.sort();
                names.dedup();
                for name in names {
                    let changed = match (left.get(name), right.get(name)) {
                        (Some(a), Some(b)) => a != b,
                        (None, None) => false,
                        _ => true,
                    };
                    if changed {
                        result.changed_json_fields.push(name.clone());
                    }
                }
                result.changed_json_fields.sort();
                if result.changed_json_fields.len() > IDENTITY_FIELD_LIMIT {
                    result.changed_json_fields.truncate(IDENTITY_FIELD_LIMIT);
                    result.fields_truncated = true;
                }
                for field in &mut result.changed_json_fields {
                    if field.len() > FIELD_NAME_LIMIT {
                        let cut: String = field.chars().take(FIELD_NAME_LIMIT).collect();
                        *field = cut;
                        result.fields_truncated = true;
                    }
                }
            }
        }
        result.body_equal = Some(equal);
        Ok(result)
    }

    fn identity_capture(&self, id: Id) -> Result<Capture, TrafficError> {
        let exchange: Exchange = self
            .get(id)
            .ok_or_else(|| TrafficError::Replay(format!("unknown traffic record {id}")))?;
        let mut capture = Capture {
            method: exchange.method.clone(),
            url: exchange.url.clone(),
            status: exchange.response_status.unwrap_or(0),
            headers: Vec::new(),
            request: exchange.request_body.bytes.clone(),
            credentials: Vec::new(),
            body: None,
            limitations: Vec::new(),
        };
        // the comparison reads the original headers; the values stay inside
        // this function.
        for (name, value) in self.sealed_headers(id, "request")? {
            let line = format!("{}:{}", name.to_lowercase(), value);
            if CREDENTIAL_HEADERS.contains(&name.to_lowercase().as_str()) {
                if !value.is_empty() {
                    capture.credentials.push(line);
                }
            } else {
                capture.headers.push(line);
            }
        }
        capture.credentials.sort();
        capture.headers.sort();
        if exchange.request_body.original_len > IDENTITY_BODY_LIMIT
            || !exchange.request_body.complete
        {
            capture
                .limitations
                .push("request body exceeds the 1 MiB comparison limit or is incomplete".into());
        } else {
            capture.request.truncate(IDENTITY_BODY_LIMIT);
        }
        if exchange.response_status == Some(101)
            || exchange
                .labels
                .get("stream")
                .is_some_and(|stream| stream == "websocket" || stream == "sse")
        {
            capture
                .limitations
                .push("stream handshakes do not represent the full response".into());
        }
        if exchange.labels.contains_key("rewritten") {
            capture.limitations.push(
                "proxy rewrites changed this exchange; stored originals may not reflect what the target received".into(),
            );
        }
        let encoding = exchange
            .response_headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("content-encoding"))
            .map(|(_, value)| value.trim().to_lowercase())
            .unwrap_or_default();
        match decode_response(
            &exchange.response_body.bytes,
            exchange.response_body.complete,
            exchange.response_body.original_len,
            &encoding,
        ) {
            Ok(body) => capture.body = Some(body),
            Err(reason) => capture.limitations.push(reason),
        }
        Ok(capture)
    }
}

/// a comparison needs a complete stream: a corrupt, unsupported or
/// oversized body is never reported as equal.
fn decode_response(
    body: &[u8],
    complete: bool,
    original_len: usize,
    encoding: &str,
) -> Result<Vec<u8>, String> {
    if !complete || original_len > IDENTITY_BODY_LIMIT {
        return Err("response body exceeds the 1 MiB comparison limit or is incomplete".into());
    }
    match encoding {
        "" | "identity" => Ok(body.to_vec()),
        "gzip" | "x-gzip" => inflate(flate2::read::GzDecoder::new(body), body.len()),
        "deflate" => inflate(flate2::read::ZlibDecoder::new(body), body.len()),
        _ => Err("unsupported or stacked response Content-Encoding".into()),
    }
}

fn inflate(reader: impl Read, bound: usize) -> Result<Vec<u8>, String> {
    let mut decoded = Vec::new();
    reader
        .take(bound as u64 + IDENTITY_BODY_LIMIT as u64 + 1)
        .read_to_end(&mut decoded)
        .map_err(|_| "response Content-Encoding could not be decoded completely".to_string())?;
    if decoded.len() > IDENTITY_BODY_LIMIT {
        return Err("decoded response exceeds the 1 MiB comparison limit".into());
    }
    Ok(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traffic::CapturedBody;
    use acedia_core::SecretBox;
    use std::collections::BTreeMap;
    use std::io::Write;

    fn book() -> (tempfile::TempDir, TrafficBook) {
        let directory = tempfile::tempdir().unwrap();
        let traffic = TrafficBook::new(directory.path(), SecretBox::new([31; 32])).unwrap();
        (directory, traffic)
    }

    #[allow(clippy::too_many_arguments)]
    fn exchange(
        url: &str,
        status: u16,
        request_headers: &[(&str, &str)],
        request_body: &[u8],
        response_headers: &[(&str, &str)],
        response_body: &[u8],
        labels: &[(&str, &str)],
    ) -> Exchange {
        Exchange {
            id: Id::new_v4(),
            task_id: None,
            session_id: None,
            source: "test".into(),
            created_at: 0,
            method: "POST".into(),
            url: url.into(),
            request_headers: request_headers
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect(),
            request_body: CapturedBody::new(request_body.to_vec()),
            response_status: Some(status),
            response_headers: response_headers
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect(),
            response_body: CapturedBody::new(response_body.to_vec()),
            duration_ms: 0,
            parent_id: None,
            labels: labels
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect(),
            sequence: 0,
        }
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }

    fn store(traffic: &TrafficBook, exchange: Exchange) -> Id {
        let id = exchange.id;
        traffic.insert(exchange).unwrap();
        id
    }

    #[test]
    fn equal_evidence_matches_and_json_order_does_not_count() {
        let (_directory, traffic) = book();
        let body = br#"{"id": 18446744073709551615, "name": "fixture"}"#;
        let baseline = store(
            &traffic,
            exchange(
                "http://a.test/me",
                200,
                &[
                    ("Authorization", "Bearer local-fixture-baseline"),
                    ("Accept", "application/json"),
                ],
                b"{}",
                &[("Content-Type", "application/json")],
                body,
                &[],
            ),
        );
        let comparison = store(
            &traffic,
            exchange(
                "http://a.test/me",
                200,
                &[
                    ("Accept", "application/json"),
                    ("Authorization", "Bearer local-fixture-baseline"),
                ],
                b"{}",
                &[("Content-Type", "application/json")],
                br#"{"name": "fixture", "id": 18446744073709551615}"#,
                &[],
            ),
        );
        let diff = traffic.diff_identity(baseline, comparison).unwrap();
        assert!(diff.request_matches);
        assert_eq!(diff.credentials, "same");
        assert_eq!(diff.body_equal, Some(true));
        assert!(diff.changed_json_fields.is_empty());
        assert!(diff.limitations.is_empty(), "{:?}", diff.limitations);
        // the same record twice is refused.
        assert!(traffic.diff_identity(baseline, baseline).is_err());
    }

    #[test]
    fn credential_and_field_differences_are_named_without_their_values() {
        let (_directory, traffic) = book();
        let baseline = store(
            &traffic,
            exchange(
                "http://a.test/me",
                200,
                &[("Cookie", "session=local-fixture-baseline")],
                b"",
                &[],
                br#"{"name": "baseline", "role": "user", "untouched": 1}"#,
                &[],
            ),
        );
        let comparison = store(
            &traffic,
            exchange(
                "http://a.test/other",
                200,
                &[("Cookie", "session=local-fixture-comparison")],
                b"",
                &[],
                br#"{"role": "admin", "untouched": 1, "extra": true}"#,
                &[],
            ),
        );
        let diff = traffic.diff_identity(baseline, comparison).unwrap();
        assert!(!diff.request_matches);
        assert_eq!(diff.credentials, "different");
        assert_eq!(diff.body_equal, Some(false));
        assert_eq!(diff.changed_json_fields, ["extra", "name", "role"]);
        assert!(
            diff.limitations
                .iter()
                .any(|limitation| limitation.contains("different operations"))
        );
        let rendered = serde_json::to_string(&diff).unwrap();
        assert!(!rendered.contains("local-fixture-baseline"));
        assert!(!rendered.contains("local-fixture-comparison"));
        // without a credential header nothing was observed.
        let plain = store(
            &traffic,
            exchange("http://a.test/plain", 200, &[], b"", &[], b"same", &[]),
        );
        let other = store(
            &traffic,
            exchange("http://a.test/plain", 200, &[], b"", &[], b"same", &[]),
        );
        let diff = traffic.diff_identity(plain, other).unwrap();
        assert_eq!(diff.credentials, "not_observed");
        assert_eq!(diff.body_equal, Some(true));
    }

    #[test]
    fn changed_fields_are_bounded() {
        let (_directory, traffic) = book();
        let long = "x".repeat(200);
        let mut left = BTreeMap::new();
        let mut right = BTreeMap::new();
        for index in 0..30 {
            left.insert(format!("field{index:02}"), Value::from(index));
            right.insert(format!("field{index:02}"), Value::from(index + 1));
        }
        left.insert(long.clone(), Value::from(1));
        right.insert(long.clone(), Value::from(2));
        let baseline = store(
            &traffic,
            exchange(
                "http://a.test/",
                200,
                &[],
                b"",
                &[],
                &serde_json::to_vec(&left).unwrap(),
                &[],
            ),
        );
        let comparison = store(
            &traffic,
            exchange(
                "http://a.test/",
                200,
                &[],
                b"",
                &[],
                &serde_json::to_vec(&right).unwrap(),
                &[],
            ),
        );
        let diff = traffic.diff_identity(baseline, comparison).unwrap();
        assert_eq!(diff.changed_json_fields.len(), IDENTITY_FIELD_LIMIT);
        assert!(diff.fields_truncated);
        assert!(
            diff.changed_json_fields
                .iter()
                .all(|field| field.len() <= FIELD_NAME_LIMIT)
        );
    }

    #[test]
    fn incomplete_encoded_rewritten_and_streamed_evidence_blocks_the_body_comparison() {
        let (_directory, traffic) = book();
        // gzip bodies that decode to the same text compare equal.
        let plain = store(
            &traffic,
            exchange(
                "http://a.test/gzip",
                200,
                &[],
                b"",
                &[("Content-Encoding", "gzip")],
                &gzip(b"same text"),
                &[],
            ),
        );
        let also_plain = store(
            &traffic,
            exchange(
                "http://a.test/gzip",
                200,
                &[],
                b"",
                &[("Content-Encoding", "gzip")],
                &gzip(b"same text"),
                &[],
            ),
        );
        let diff = traffic.diff_identity(plain, also_plain).unwrap();
        assert_eq!(diff.body_equal, Some(true));
        // a corrupt stream, an unsupported encoding and an oversized body are
        // never reported as equal.
        let corrupt = store(
            &traffic,
            exchange(
                "http://a.test/corrupt",
                200,
                &[],
                b"",
                &[("Content-Encoding", "gzip")],
                b"not gzip at all",
                &[],
            ),
        );
        let diff = traffic.diff_identity(plain, corrupt).unwrap();
        assert_eq!(diff.body_equal, None);
        assert!(
            diff.limitations
                .iter()
                .any(|limitation| limitation.contains("could not be decoded"))
        );
        let brotli = store(
            &traffic,
            exchange(
                "http://a.test/br",
                200,
                &[],
                b"",
                &[("Content-Encoding", "br")],
                b"\x8b\x03",
                &[],
            ),
        );
        let diff = traffic.diff_identity(plain, brotli).unwrap();
        assert_eq!(diff.body_equal, None);
        assert!(
            diff.limitations
                .iter()
                .any(|limitation| limitation.contains("unsupported"))
        );
        let rewritten = store(
            &traffic,
            exchange(
                "http://a.test/gzip",
                200,
                &[],
                b"",
                &[("Content-Encoding", "gzip")],
                &gzip(b"same text"),
                &[("rewritten", "true")],
            ),
        );
        let diff = traffic.diff_identity(plain, rewritten).unwrap();
        assert_eq!(diff.body_equal, None);
        assert!(
            diff.limitations
                .iter()
                .any(|limitation| limitation.contains("proxy rewrites changed"))
        );
        let unauthorized = store(
            &traffic,
            exchange("http://a.test/gzip", 401, &[], b"", &[], b"denied", &[]),
        );
        let diff = traffic.diff_identity(plain, unauthorized).unwrap();
        assert!(
            diff.limitations
                .iter()
                .any(|limitation| limitation.contains("401"))
        );
        let stream = store(
            &traffic,
            exchange(
                "http://a.test/socket",
                101,
                &[],
                b"",
                &[],
                b"",
                &[("stream", "websocket")],
            ),
        );
        let diff = traffic.diff_identity(plain, stream).unwrap();
        assert!(
            diff.limitations
                .iter()
                .any(|limitation| limitation.contains("stream handshakes"))
        );
        let mut large = exchange(
            "http://a.test/gzip",
            200,
            &[],
            &vec![b'x'; IDENTITY_BODY_LIMIT + 1],
            &[],
            b"ok",
            &[],
        );
        large.request_body.complete = false;
        large.request_body.original_len = IDENTITY_BODY_LIMIT + 1;
        let large = store(&traffic, large);
        let diff = traffic.diff_identity(plain, large).unwrap();
        assert!(!diff.request_matches);
        assert!(
            diff.limitations
                .iter()
                .any(|limitation| limitation.contains("1 MiB"))
        );
        // an unknown record is an error, never a match.
        assert!(traffic.diff_identity(plain, Id::new_v4()).is_err());
    }
}
