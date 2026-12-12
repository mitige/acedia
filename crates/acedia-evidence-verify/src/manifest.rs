#![forbid(unsafe_code)]
//! The md-zip snapshot is a separate wire format, not a local evidence id.
//! Field order, omitempty and the zero time affect the digest.

use crate::valid_hash;
use serde::{Deserialize, Deserializer, Serialize, de::IgnoredAny};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

const INVALID: &str = "invalid manifest or field type";
const DEPTH: usize = 10_000;
const TOP: &[&str] = &[
    "id",
    "finding_id",
    "snapshot_id",
    "role",
    "note",
    "position",
    "created_at",
    "snapshot",
];
const SNAPSHOT: &[&str] = &[
    "id",
    "source_traffic_id",
    "captured_at",
    "url",
    "method",
    "status",
    "content_type",
    "req_head",
    "resp_head",
    "req_hash",
    "resp_hash",
    "req_len",
    "resp_len",
    "rewritten",
    "rewrite_rule_ids",
    "created_at",
];

#[derive(Deserialize)]
pub(super) struct Manifest {
    pub id: String,
    pub finding_id: String,
    pub snapshot_id: String,
    pub snapshot: Snapshot,
}

fn null_default<'de, D, T>(de: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(de)?.unwrap_or_default())
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default)]
pub(super) struct Snapshot {
    pub id: String,
    #[serde(deserialize_with = "null_default")]
    source_traffic_id: String,
    #[serde(deserialize_with = "null_default")]
    captured_at: i64,
    #[serde(deserialize_with = "null_default")]
    url: String,
    #[serde(deserialize_with = "null_default")]
    method: String,
    #[serde(deserialize_with = "null_default")]
    status: i64,
    #[serde(deserialize_with = "null_default")]
    content_type: String,
    #[serde(
        deserialize_with = "null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub req_head: String,
    #[serde(
        deserialize_with = "null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub resp_head: String,
    pub req_hash: String,
    pub resp_hash: String,
    pub req_len: i64,
    pub resp_len: i64,
    // Validate the type of the provenance even though it isn't hashed.
    #[serde(rename = "rewritten", skip_serializing)]
    _rewritten: Option<bool>,
    #[serde(rename = "rewrite_rule_ids", skip_serializing)]
    _rewrite_rule_ids: Option<Vec<i64>>,
    created_at: Option<String>,
}

impl Snapshot {
    fn validate_time(&self) -> Result<(), &'static str> {
        if let Some(time) = &self.created_at {
            OffsetDateTime::parse(time, &Rfc3339).map_err(|_| INVALID)?;
        }
        Ok(())
    }

    pub fn matches_identity(&self) -> bool {
        self.identity().as_deref() == Ok(self.id.as_str())
    }

    fn identity(&self) -> Result<String, &'static str> {
        // Keep the original heads intact for checking the .http members.
        let normalized = Self {
            source_traffic_id: self.source_traffic_id.replace('\0', ""),
            captured_at: self.captured_at,
            url: self.url.replace('\0', ""),
            method: self.method.replace('\0', ""),
            status: self.status,
            content_type: self.content_type.replace('\0', ""),
            req_head: self.req_head.replace('\0', ""),
            resp_head: self.resp_head.replace('\0', ""),
            req_hash: self.req_hash.clone(),
            resp_hash: self.resp_hash.clone(),
            req_len: self.req_len,
            resp_len: self.resp_len,
            created_at: Some("0001-01-01T00:00:00Z".to_owned()),
            ..Self::default()
        };
        // Match encoding/json's HTML-safe compact string encoding. Never
        // hash the pretty-printed manifest or the source's JSON key order.
        let compact = serde_json::to_string(&normalized).map_err(|_| INVALID)?;
        let mut digest = Sha256::new();
        let mut start = 0;
        for (i, c) in compact.char_indices() {
            let escape = match c {
                '<' => br"\u003c",
                '>' => br"\u003e",
                '&' => br"\u0026",
                '\u{2028}' => br"\u2028",
                '\u{2029}' => br"\u2029",
                _ => continue,
            };
            digest.update(&compact.as_bytes()[start..i]);
            digest.update(escape);
            start = i + c.len_utf8();
        }
        digest.update(&compact.as_bytes()[start..]);
        Ok(format!("{:x}", digest.finalize()))
    }
}

/// Recompute a snapshot's identity and state whether its fields are all known.
/// A digest for an unrecognized format must not be used to verify a binding.
pub fn snapshot_identity(raw: &[u8]) -> Result<(String, bool), &'static str> {
    let recognized = inspect_keys(raw, true)?;
    let snapshot: Snapshot = serde_json::from_slice(raw).map_err(|_| INVALID)?;
    snapshot.validate_time()?;
    Ok((snapshot.identity()?, recognized))
}

pub(super) fn parse(raw: &[u8]) -> Result<(Manifest, bool), &'static str> {
    let recognized = inspect_keys(raw, false)?;
    let manifest: Manifest = serde_json::from_slice(raw).map_err(|_| INVALID)?;
    let snap = &manifest.snapshot;
    snap.validate_time()?;
    if ![
        &manifest.snapshot_id,
        &snap.id,
        &snap.req_hash,
        &snap.resp_hash,
    ]
    .into_iter()
    .all(|v| valid_hash(v))
    {
        return Err("snapshot ids and body hashes must be 64 lowercase hexadecimal digits");
    }
    if snap.req_len < 0 || snap.resp_len < 0 {
        return Err("body lengths cannot be negative");
    }
    Ok((manifest, recognized))
}

fn classify(key: &str, known: &[&str]) -> Result<bool, &'static str> {
    if known.contains(&key) {
        return Ok(true);
    }
    // The pinned reader folds case, including long s and the kelvin sign.
    let folded = key.replace('ſ', "s").replace('K', "k");
    if known.iter().any(|k| folded.eq_ignore_ascii_case(k)) {
        return Err("ambiguous case of a known field");
    }
    Ok(false)
}

fn skip_space(raw: &[u8], mut i: usize) -> usize {
    while raw.get(i).is_some_and(u8::is_ascii_whitespace) {
        i += 1;
    }
    i
}

/// `IgnoredAny` checks the complete JSON grammar iteratively. Inspect just
/// strings followed by ':' and container boundaries in that validated JSON.
/// Unlike a generic Value, this preserves escaped duplicate keys, doesn't
/// instantiate extension values, and doesn't recurse on the native stack.
fn inspect_keys(raw: &[u8], bare: bool) -> Result<bool, &'static str> {
    let text = std::str::from_utf8(raw).map_err(|_| INVALID)?;
    if raw.get(skip_space(raw, 0)) != Some(&b'{') {
        return Err(INVALID);
    }
    serde_json::from_str::<IgnoredAny>(text).map_err(|_| INVALID)?;
    let mut stack: Vec<HashSet<String>> = Vec::new();
    let mut snap_start = bare.then_some(skip_space(raw, 0));
    let mut snap_depth = None;
    let mut recognized = true;
    let mut i = 0;
    while i < raw.len() {
        match raw[i] {
            b'{' | b'[' => {
                if stack.len() == DEPTH {
                    return Err("manifest exceeds the json nesting limit of 10000");
                }
                stack.push(HashSet::new());
                if snap_start == Some(i) {
                    snap_depth = Some(stack.len());
                }
            }
            b'}' | b']' => {
                if snap_depth == Some(stack.len()) {
                    let keys = stack.last().ok_or(INVALID)?;
                    if !bare
                        && ["id", "req_hash", "resp_hash", "req_len", "resp_len"]
                            .iter()
                            .any(|k| !keys.contains(*k))
                    {
                        return Err("missing required snapshot field");
                    }
                    snap_depth = None;
                }
                stack.pop().ok_or(INVALID)?;
            }
            b'"' => {
                let begin = i;
                i += 1;
                loop {
                    match raw.get(i).ok_or(INVALID)? {
                        b'\\' => i += 2,
                        b'"' => break,
                        _ => i += 1,
                    }
                }
                let colon = skip_space(raw, i + 1);
                if raw.get(colon) == Some(&b':') {
                    let key: String =
                        serde_json::from_slice(&raw[begin..=i]).map_err(|_| INVALID)?;
                    if snap_depth == Some(stack.len()) {
                        recognized &= classify(&key, SNAPSHOT)?;
                    } else if !bare && stack.len() == 1 {
                        classify(&key, TOP)?;
                        if key == "snapshot" {
                            let pos = skip_space(raw, colon + 1);
                            if raw.get(pos) != Some(&b'{') {
                                return Err(INVALID);
                            }
                            snap_start = Some(pos);
                        }
                    }
                    if !stack.last_mut().ok_or(INVALID)?.insert(key) {
                        return Err("duplicate json key in manifest");
                    }
                }
            }
            _ => (),
        }
        i += 1;
    }
    Ok(recognized)
}
