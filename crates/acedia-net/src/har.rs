#![forbid(unsafe_code)]
//! har 1.2 import and export of the sealed traffic book. an imported exchange
//! never passes through the rewrite rules; an exported exchange carries the
//! masked header values, never the sealed originals.

use crate::traffic::{CapturedBody, Exchange, TrafficBook, TrafficError};
use acedia_core::model::Id;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

pub const HAR_VERSION: &str = "1.2";
/// entries one import accepts.
pub const MAX_IMPORT_ENTRIES: usize = 2000;
/// decoded request and response body bytes one import accepts.
pub const MAX_IMPORT_BYTES: u64 = 32 << 20;
/// exchanges one export emits.
pub const MAX_EXPORT_ENTRIES: usize = 1000;
/// raw header and body bytes one export emits.
pub const MAX_EXPORT_BYTES: u64 = 20 << 20;
/// marshaled json size one export may reach.
pub const MAX_EXPORT_JSON_BYTES: u64 = 31 << 20;
const MAX_IMPORT_ERRORS: usize = 50;
const HAR_ENVELOPE_MARGIN: u64 = 512;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Har {
    pub log: HarLog,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HarLog {
    pub version: String,
    pub creator: HarCreator,
    pub entries: Vec<HarEntry>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truncated_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_matched: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarCreator {
    pub name: String,
    pub version: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct HarEntry {
    #[serde(rename = "startedDateTime")]
    pub started_date_time: String,
    #[serde(default)]
    pub time: f64,
    pub request: HarRequest,
    pub response: HarResponse,
    #[serde(default)]
    pub cache: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    pub timings: HarTimings,
    /// the acedia exchange id, so distinct exchanges within one second round
    /// trip cleanly.
    #[serde(
        default,
        rename = "_acediaExchangeId",
        skip_serializing_if = "Option::is_none"
    )]
    pub exchange_id: Option<String>,
    /// an exchange exported by artex keeps its id as well.
    #[serde(default, rename = "_artexExchangeId", skip_serializing)]
    pub artex_exchange_id: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarTimings {
    pub send: i64,
    pub wait: i64,
    pub receive: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarRequest {
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub url: String,
    #[serde(rename = "httpVersion", default)]
    pub http_version: String,
    #[serde(default)]
    pub cookies: Vec<HarCookie>,
    #[serde(default)]
    pub headers: Vec<HarHeader>,
    #[serde(rename = "queryString", default)]
    pub query_string: Vec<HarParam>,
    #[serde(rename = "headersSize", default)]
    pub headers_size: i64,
    #[serde(rename = "bodySize", default)]
    pub body_size: i64,
    #[serde(rename = "postData", default, skip_serializing_if = "Option::is_none")]
    pub post_data: Option<HarPostData>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarPostData {
    #[serde(rename = "mimeType", default)]
    pub mime_type: String,
    #[serde(default)]
    pub params: Vec<HarParam>,
    #[serde(default)]
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoding: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarResponse {
    #[serde(default)]
    pub status: u16,
    #[serde(rename = "statusText", default)]
    pub status_text: String,
    #[serde(rename = "httpVersion", default)]
    pub http_version: String,
    #[serde(default)]
    pub cookies: Vec<HarCookie>,
    #[serde(default)]
    pub headers: Vec<HarHeader>,
    #[serde(default)]
    pub content: HarContent,
    #[serde(rename = "redirectURL", default)]
    pub redirect_url: String,
    #[serde(rename = "headersSize", default)]
    pub headers_size: i64,
    #[serde(rename = "bodySize", default)]
    pub body_size: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarContent {
    #[serde(default)]
    pub size: i64,
    #[serde(rename = "mimeType", default)]
    pub mime_type: String,
    #[serde(default)]
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoding: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarHeader {
    pub name: String,
    pub value: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarParam {
    pub name: String,
    pub value: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarCookie {
    pub name: String,
    pub value: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HarImportOptions {
    pub max_entries: usize,
    pub max_total_bytes: u64,
}

impl Default for HarImportOptions {
    fn default() -> Self {
        Self {
            max_entries: MAX_IMPORT_ENTRIES,
            max_total_bytes: MAX_IMPORT_BYTES,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HarExportOptions {
    pub max_entries: usize,
    pub max_total_bytes: u64,
    pub max_json_bytes: u64,
}

impl Default for HarExportOptions {
    fn default() -> Self {
        Self {
            max_entries: MAX_EXPORT_ENTRIES,
            max_total_bytes: MAX_EXPORT_BYTES,
            max_json_bytes: MAX_EXPORT_JSON_BYTES,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarImportResult {
    pub imported: usize,
    pub skipped: usize,
    pub failed: usize,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<HarImportError>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarImportError {
    pub index: usize,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub url: String,
    pub reason: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarExportMeta {
    pub exported: usize,
    pub total_matched: usize,
    pub total_bytes: u64,
    pub truncated: bool,
    #[serde(default)]
    pub truncated_reason: String,
}

#[derive(Debug, thiserror::Error)]
pub enum HarError {
    #[error("invalid har: {0}")]
    Invalid(String),
    #[error("traffic storage failed: {0}")]
    Traffic(#[from] TrafficError),
}

#[derive(Debug)]
struct ParsedEntry {
    exchange: Exchange,
}

/// strips `user:pass@` from a url so credentials never reach a stored url or
/// an import error.
fn redact_userinfo(raw: &str) -> String {
    let trimmed = raw.trim();
    match url::Url::parse(trimmed) {
        Ok(mut url) if !url.username().is_empty() || url.password().is_some() => {
            let _ = url.set_username("");
            let _ = url.set_password(None);
            url.to_string()
        }
        Ok(url) => url.to_string(),
        Err(_) => {
            let Some((scheme, rest)) = trimmed.split_once("://") else {
                return trimmed.to_owned();
            };
            let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            let authority = &rest[..end];
            if let Some((_, host)) = authority.rsplit_once('@') {
                format!("{scheme}://{host}{}", &rest[end..])
            } else {
                trimmed.to_owned()
            }
        }
    }
}

fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

fn valid_header_value(value: &str) -> bool {
    !value.contains(['\r', '\n', '\0'])
}

fn format_headers(
    headers: &[HarHeader],
    cookie_header: &str,
    cookies: &[HarCookie],
) -> Result<Vec<(String, String)>, String> {
    let mut formatted = Vec::new();
    for header in headers {
        if !valid_header_name(&header.name) || !valid_header_value(&header.value) {
            return Err("invalid header".into());
        }
        formatted.push((header.name.clone(), header.value.clone()));
    }
    let has_cookie = headers
        .iter()
        .any(|header| header.name.eq_ignore_ascii_case(cookie_header));
    if !has_cookie && !cookies.is_empty() {
        let joined = cookies
            .iter()
            .map(|cookie| format!("{}={}", cookie.name, cookie.value))
            .collect::<Vec<_>>()
            .join("; ");
        if valid_header_value(&joined) {
            formatted.push((cookie_header.to_owned(), joined));
        }
    }
    Ok(formatted)
}

fn decode_body(text: &str, encoding: Option<&str>) -> Result<Vec<u8>, String> {
    match encoding.map(str::trim).map(str::to_lowercase).as_deref() {
        None | Some("") => Ok(text.as_bytes().to_vec()),
        Some("base64") if text.is_empty() => Ok(Vec::new()),
        Some("base64") => BASE64
            .decode(text)
            .map_err(|error| format!("invalid base64 body: {error}")),
        Some(other) => Err(format!("unsupported body encoding {other:?}")),
    }
}

fn encode_body(body: &[u8]) -> (String, Option<&'static str>) {
    match std::str::from_utf8(body) {
        Ok(text) if !body.contains(&0) => (text.to_owned(), None),
        _ => (BASE64.encode(body), Some("base64")),
    }
}

/// `name=value` pairs, url encoded.
fn encode_form_params(params: &[HarParam]) -> Vec<u8> {
    let mut encoded = String::new();
    for (index, param) in params.iter().enumerate() {
        if index > 0 {
            encoded.push('&');
        }
        encoded.push_str(&form_escape(&param.name));
        encoded.push('=');
        encoded.push_str(&form_escape(&param.value));
    }
    encoded.into_bytes()
}

/// `application/x-www-form-urlencoded` escaping of one value.
fn form_escape(value: &str) -> String {
    let mut escaped = String::new();
    for byte in value.bytes() {
        match byte {
            b' ' => escaped.push('+'),
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'*' | b'-' | b'.' | b'_' => {
                escaped.push(byte as char)
            }
            other => escaped.push_str(&format!("%{other:02X}")),
        }
    }
    escaped
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> &'a str {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
        .unwrap_or_default()
}

/// the deterministic id of an imported exchange: unix seconds, method, the
/// canonical url, the status and the digests of both bodies.
fn har_exchange_id(
    seconds: i64,
    method: &str,
    url: &str,
    status: u16,
    request_body: &[u8],
    response_body: &[u8],
) -> Id {
    let mut hasher = Sha256::new();
    hasher.update(format!(
        "{seconds}\0{method}\0{url}\0{status}\0{:x}\0{:x}",
        Sha256::digest(request_body),
        Sha256::digest(response_body)
    ));
    let digest = hasher.finalize();
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    // a deterministic uuid: version 8 (custom) and the reserved variant.
    bytes[6] = (bytes[6] & 0x0f) | 0x80;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes)
}

fn parse_timestamp(value: &str) -> Result<i64, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err("missing startedDateTime".into());
    }
    OffsetDateTime::parse(trimmed, &Rfc3339)
        .map(|time| time.unix_timestamp())
        .map_err(|_| format!("invalid startedDateTime {value:?}"))
}

fn parse_entry(entry: &HarEntry) -> Result<ParsedEntry, String> {
    let seconds = parse_timestamp(&entry.started_date_time)?;
    let raw_url = entry.request.url.trim();
    let mut url = url::Url::parse(raw_url)
        .ok()
        .filter(|url| !url.host_str().unwrap_or_default().is_empty())
        .ok_or_else(|| format!("invalid request url {:?}", redact_userinfo(raw_url)))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(format!(
            "invalid request url {:?}",
            redact_userinfo(raw_url)
        ));
    }
    let _ = url.set_username("");
    let _ = url.set_password(None);
    let method = entry.request.method.trim().to_uppercase();
    if method.is_empty() || !valid_header_name(&method) {
        return Err(format!("invalid request method {:?}", entry.request.method));
    }
    let mut request_headers =
        format_headers(&entry.request.headers, "Cookie", &entry.request.cookies)
            .map_err(|error| format!("invalid request headers: {error}"))?;
    let mut response_headers = format_headers(
        &entry.response.headers,
        "Set-Cookie",
        &entry.response.cookies,
    )
    .map_err(|error| format!("invalid response headers: {error}"))?;
    let mut request_body = Vec::new();
    if let Some(post_data) = &entry.request.post_data {
        if !post_data.text.is_empty() || post_data.params.is_empty() {
            request_body = decode_body(&post_data.text, post_data.encoding.as_deref())
                .map_err(|error| format!("invalid request postData: {error}"))?;
        } else {
            // a form carries its parameters as an url encoded body.
            request_body = encode_form_params(&post_data.params);
            if !request_headers
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("content-type"))
            {
                request_headers.push((
                    "Content-Type".into(),
                    if post_data.mime_type.trim().is_empty() {
                        "application/x-www-form-urlencoded".into()
                    } else {
                        post_data.mime_type.trim().to_owned()
                    },
                ));
            }
        }
    }
    let response_body = decode_body(
        &entry.response.content.text,
        entry.response.content.encoding.as_deref(),
    )
    .map_err(|error| format!("invalid response content: {error}"))?;
    // the content type of a har response is carried by its headers when the
    // entry names one, and by the content mime type otherwise.
    if !response_headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        && !entry.response.content.mime_type.trim().is_empty()
    {
        response_headers.push((
            "Content-Type".into(),
            entry.response.content.mime_type.trim().to_owned(),
        ));
    }
    let status_text = entry.response.status_text.trim();
    if status_text.contains(['\r', '\n', '\0']) {
        return Err("response statusText contains control characters".into());
    }
    let canonical = url.to_string();
    let id = har_exchange_id(
        seconds,
        &method,
        &canonical,
        entry.response.status,
        &request_body,
        &response_body,
    );
    let preserved = entry
        .exchange_id
        .as_deref()
        .or(entry.artex_exchange_id.as_deref())
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .and_then(|id| id.parse::<Id>().ok())
        .unwrap_or(id);
    let mut labels = BTreeMap::new();
    labels.insert("imported".to_owned(), "har".to_owned());
    let exchange = Exchange {
        id: preserved,
        task_id: None,
        session_id: None,
        source: "har import".into(),
        created_at: seconds,
        method,
        url: canonical,
        request_headers,
        request_body: CapturedBody::new(request_body),
        response_status: Some(entry.response.status),
        response_headers,
        response_body: CapturedBody::new(response_body),
        duration_ms: 0,
        parent_id: None,
        labels,
        sequence: 0,
    };
    Ok(ParsedEntry { exchange })
}

impl TrafficBook {
    /// parses a har 1.2 document and inserts every valid entry. an entry
    /// already present is skipped, so importing the same document twice is
    /// idempotent. valid entries survive the errors of others.
    pub fn import_har(
        &self,
        raw: &[u8],
        options: HarImportOptions,
    ) -> Result<HarImportResult, HarError> {
        let document: Har = serde_json::from_slice(raw).map_err(|error| {
            HarError::Invalid(format!("the document is not har 1.2 json: {error}"))
        })?;
        if document.log.entries.len() > options.max_entries {
            return Err(HarError::Invalid(format!(
                "har contains {} entries, exceeding the limit of {}",
                document.log.entries.len(),
                options.max_entries
            )));
        }
        let mut result = HarImportResult::default();
        let mut total_bytes = 0_u64;
        for (index, entry) in document.log.entries.iter().enumerate() {
            let parsed = match parse_entry(entry) {
                Ok(parsed) => parsed,
                Err(reason) => {
                    result.failed += 1;
                    push_error(&mut result, index, &entry.request.url, reason);
                    continue;
                }
            };
            let exchange = parsed.exchange;
            let entry_bytes =
                (exchange.request_body.original_len + exchange.response_body.original_len) as u64;
            if total_bytes + entry_bytes > options.max_total_bytes {
                let remaining = document.log.entries.len() - index;
                result.truncated = true;
                result.skipped += remaining;
                push_error(
                    &mut result,
                    index,
                    &entry.request.url,
                    format!(
                        "decoded body byte cap ({} bytes) reached; {remaining} remaining entries skipped",
                        options.max_total_bytes
                    ),
                );
                break;
            }
            if self.contains(exchange.id) {
                result.skipped += 1;
                continue;
            }
            match self.insert(exchange) {
                Ok(_) => {
                    total_bytes += entry_bytes;
                    result.imported += 1;
                }
                Err(error) => {
                    result.failed += 1;
                    push_error(&mut result, index, &entry.request.url, error.to_string());
                }
            }
        }
        Ok(result)
    }

    /// exports the recorded exchanges of one task, or of every task, in
    /// arrival order. each cap stops the export and is reported.
    pub fn export_har(
        &self,
        task_id: Option<Id>,
        creator_version: &str,
        options: HarExportOptions,
    ) -> Result<(Har, HarExportMeta), HarError> {
        let matched: Vec<Exchange> = self
            .list()
            .into_iter()
            .filter(|exchange| task_id.is_none_or(|task| exchange.task_id == Some(task)))
            .collect();
        let mut meta = HarExportMeta {
            total_matched: matched.len(),
            ..HarExportMeta::default()
        };
        let over_entry_cap = matched.len() > options.max_entries;
        let mut entries = Vec::new();
        let mut json_bytes = HAR_ENVELOPE_MARGIN;
        for exchange in matched.iter().take(options.max_entries) {
            let raw_bytes = raw_size(exchange);
            if meta.total_bytes + raw_bytes > options.max_total_bytes {
                meta.truncated = true;
                meta.truncated_reason = "max_bytes".into();
                break;
            }
            let entry = export_entry(exchange);
            let encoded =
                serde_json::to_vec(&entry).map_err(|error| HarError::Invalid(error.to_string()))?;
            if json_bytes + encoded.len() as u64 + 1 > options.max_json_bytes {
                meta.truncated = true;
                meta.truncated_reason = "max_bytes".into();
                break;
            }
            json_bytes += encoded.len() as u64 + 1;
            meta.total_bytes += raw_bytes;
            entries.push(entry);
        }
        meta.exported = entries.len();
        if !meta.truncated && over_entry_cap {
            meta.truncated = true;
            meta.truncated_reason = "max_entries".into();
        }
        Ok((
            Har {
                log: HarLog {
                    version: HAR_VERSION.into(),
                    creator: HarCreator {
                        name: "acedia".into(),
                        version: creator_version.into(),
                    },
                    entries,
                    truncated: meta.truncated,
                    truncated_reason: (!meta.truncated_reason.is_empty())
                        .then(|| meta.truncated_reason.clone()),
                    total_matched: meta.truncated.then_some(meta.total_matched),
                },
            },
            meta,
        ))
    }
}

fn push_error(result: &mut HarImportResult, index: usize, raw_url: &str, reason: String) {
    if result.errors.len() < MAX_IMPORT_ERRORS {
        result.errors.push(HarImportError {
            index,
            url: redact_userinfo(raw_url),
            reason,
        });
    }
}

/// raw header and body bytes of one stored exchange.
fn raw_size(exchange: &Exchange) -> u64 {
    exchange
        .request_headers
        .iter()
        .chain(exchange.response_headers.iter())
        .map(|(name, value)| (name.len() + value.len()) as u64)
        .sum::<u64>()
        + exchange.request_body.original_len as u64
        + exchange.response_body.original_len as u64
}

fn export_entry(exchange: &Exchange) -> HarEntry {
    let started = OffsetDateTime::from_unix_timestamp(exchange.created_at)
        .unwrap_or(OffsetDateTime::UNIX_EPOCH)
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into());
    let (request_text, request_encoding) = encode_body(&exchange.request_body.bytes);
    let (response_text, response_encoding) = encode_body(&exchange.response_body.bytes);
    let post_data = (!exchange.request_body.bytes.is_empty()).then(|| HarPostData {
        mime_type: header_value(&exchange.request_headers, "content-type").to_owned(),
        params: Vec::new(),
        text: request_text,
        encoding: request_encoding.map(str::to_owned),
    });
    HarEntry {
        started_date_time: started,
        time: exchange.duration_ms as f64,
        request: HarRequest {
            method: exchange.method.clone(),
            url: redact_userinfo(&exchange.url),
            http_version: "HTTP/1.1".into(),
            cookies: Vec::new(),
            headers: exchange
                .request_headers
                .iter()
                .map(|(name, value)| HarHeader {
                    name: name.clone(),
                    value: value.clone(),
                })
                .collect(),
            query_string: Vec::new(),
            headers_size: -1,
            body_size: exchange.request_body.original_len as i64,
            post_data,
        },
        response: HarResponse {
            status: exchange.response_status.unwrap_or(0),
            status_text: String::new(),
            http_version: "HTTP/1.1".into(),
            cookies: Vec::new(),
            headers: exchange
                .response_headers
                .iter()
                .map(|(name, value)| HarHeader {
                    name: name.clone(),
                    value: value.clone(),
                })
                .collect(),
            content: HarContent {
                size: exchange.response_body.original_len as i64,
                mime_type: header_value(&exchange.response_headers, "content-type").to_owned(),
                text: response_text,
                encoding: response_encoding.map(str::to_owned),
            },
            redirect_url: String::new(),
            headers_size: -1,
            body_size: exchange.response_body.original_len as i64,
        },
        cache: BTreeMap::new(),
        timings: HarTimings {
            send: -1,
            wait: -1,
            receive: -1,
        },
        exchange_id: Some(exchange.id.to_string()),
        artex_exchange_id: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use acedia_core::SecretBox;

    fn make_book(tag: u8) -> (tempfile::TempDir, TrafficBook) {
        let directory = tempfile::tempdir().unwrap();
        let book = TrafficBook::new(directory.path(), SecretBox::new([tag; 32])).unwrap();
        (directory, book)
    }

    fn make_entry(url: &str, status: u16, body: &str) -> HarEntry {
        HarEntry {
            started_date_time: "2026-12-01T10:00:00Z".into(),
            time: 0.0,
            request: HarRequest {
                method: "get".into(),
                url: url.into(),
                http_version: "HTTP/2".into(),
                ..HarRequest::default()
            },
            response: HarResponse {
                status,
                content: HarContent {
                    size: body.len() as i64,
                    mime_type: "text/plain".into(),
                    text: body.into(),
                    encoding: None,
                },
                ..HarResponse::default()
            },
            ..HarEntry::default()
        }
    }

    fn document(entries: Vec<HarEntry>) -> Har {
        Har {
            log: HarLog {
                version: HAR_VERSION.into(),
                creator: HarCreator {
                    name: "fixture".into(),
                    version: "test".into(),
                },
                entries,
                truncated: false,
                truncated_reason: None,
                total_matched: None,
            },
        }
    }

    #[test]
    fn an_entry_is_parsed_or_refused_with_its_reason() {
        let ok = parse_entry(&make_entry("http://user:pass@a.test/x?y=1", 200, "body")).unwrap();
        assert_eq!(ok.exchange.method, "GET");
        assert_eq!(ok.exchange.url, "http://a.test/x?y=1");
        assert_eq!(ok.exchange.created_at, 1_796_119_200);
        assert_eq!(ok.exchange.source, "har import");
        let missing_time = parse_entry(&HarEntry::default()).unwrap_err();
        assert_eq!(missing_time, "missing startedDateTime");
        assert!(
            parse_entry(&make_entry("ftp://a.test/", 200, ""))
                .unwrap_err()
                .contains("invalid request url")
        );
        assert!(parse_entry(&make_entry("http://a.test/", 200, "")).is_ok());
        let mut bad_method = make_entry("http://a.test/", 200, "");
        bad_method.request.method = "bad method".into();
        assert!(
            parse_entry(&bad_method)
                .unwrap_err()
                .contains("invalid request method")
        );
        let mut bad_encoding = make_entry("http://a.test/", 200, "");
        bad_encoding.response.content.encoding = Some("gzip".into());
        assert!(
            parse_entry(&bad_encoding)
                .unwrap_err()
                .contains("unsupported body encoding")
        );
        let mut bad_base64 = make_entry("http://a.test/", 200, "");
        bad_base64.response.content.encoding = Some("base64".into());
        bad_base64.response.content.text = "not base64!".into();
        assert!(
            parse_entry(&bad_base64)
                .unwrap_err()
                .contains("invalid base64 body")
        );
        let mut status_text = make_entry("http://a.test/", 200, "");
        status_text.response.status_text = "ok\r\ninjected: header".into();
        assert!(
            parse_entry(&status_text)
                .unwrap_err()
                .contains("control characters")
        );
        let mut bad_header = make_entry("http://a.test/", 200, "");
        bad_header.request.headers = vec![HarHeader {
            name: "x-bad".into(),
            value: "value\r\ninjected".into(),
        }];
        assert!(
            parse_entry(&bad_header)
                .unwrap_err()
                .contains("invalid request headers")
        );
        assert_eq!(
            redact_userinfo("http://user:secret@a.test/"),
            "http://a.test/"
        );
        assert_eq!(
            redact_userinfo("http://user:secret@not a url"),
            "http://not a url"
        );
    }

    #[test]
    fn bodies_cookies_forms_and_protocols_follow_the_specification() {
        let mut binary = make_entry("http://a.test/", 200, "");
        binary.response.content.encoding = Some("base64".into());
        binary.response.content.text = BASE64.encode([0xff, 0x00, 0x10]);
        let parsed = parse_entry(&binary).unwrap();
        assert_eq!(parsed.exchange.response_body.bytes, [0xff, 0x00, 0x10]);
        let mut cookies = make_entry("http://a.test/", 200, "");
        cookies.request.cookies = vec![HarCookie {
            name: "session".into(),
            value: "abc".into(),
        }];
        cookies.response.cookies = vec![HarCookie {
            name: "session".into(),
            value: "def".into(),
        }];
        let parsed = parse_entry(&cookies).unwrap();
        assert!(
            parsed
                .exchange
                .request_headers
                .contains(&("Cookie".into(), "session=abc".into()))
        );
        assert!(
            parsed
                .exchange
                .response_headers
                .contains(&("Set-Cookie".into(), "session=def".into()))
        );
        let mut form = make_entry("http://a.test/", 200, "");
        form.request.post_data = Some(HarPostData {
            mime_type: String::new(),
            params: vec![
                HarParam {
                    name: "a b".into(),
                    value: "1&2".into(),
                },
                HarParam {
                    name: "c".into(),
                    value: "é".into(),
                },
            ],
            text: String::new(),
            encoding: None,
        });
        let parsed = parse_entry(&form).unwrap();
        assert_eq!(parsed.exchange.request_body.bytes, b"a+b=1%262&c=%C3%A9");
        let (text, encoding) = encode_body(b"plain");
        assert_eq!((text.as_str(), encoding), ("plain", None));
        let (text, encoding) = encode_body(&[0xff]);
        assert_eq!((text.as_str(), encoding), ("/w==", Some("base64")));
    }

    #[test]
    fn an_imported_id_is_deterministic_and_a_preserved_one_wins() {
        let first = har_exchange_id(1_798_352_800, "GET", "http://a.test/", 200, b"", b"body");
        let again = har_exchange_id(1_798_352_800, "GET", "http://a.test/", 200, b"", b"body");
        let other = har_exchange_id(1_798_352_800, "GET", "http://a.test/", 201, b"", b"body");
        assert_eq!(first, again);
        assert_ne!(first, other);
        let preserved = Id::new_v4();
        let mut entry = make_entry("http://a.test/", 200, "body");
        entry.exchange_id = Some(preserved.to_string());
        assert_eq!(parse_entry(&entry).unwrap().exchange.id, preserved);
        // an id of another tool is kept when it is a valid id, otherwise the
        // deterministic one applies.
        let mut artex = make_entry("http://a.test/", 200, "body");
        artex.artex_exchange_id = Some("har-0123456789abcdef".into());
        assert_ne!(parse_entry(&artex).unwrap().exchange.id, preserved);
        let mut artex = make_entry("http://a.test/", 200, "body");
        artex.artex_exchange_id = Some(preserved.to_string());
        assert_eq!(parse_entry(&artex).unwrap().exchange.id, preserved);
    }

    #[test]
    fn import_is_idempotent_bounded_and_survives_bad_entries() {
        let (_directory, book) = make_book(21);
        let mut bad = make_entry("http://b.test/", 200, "");
        bad.started_date_time = "yesterday".into();
        let har = document(vec![
            make_entry("http://a.test/one", 200, "first"),
            bad,
            make_entry("http://a.test/two", 404, "second"),
        ]);
        let raw = serde_json::to_vec(&har).unwrap();
        let result = book.import_har(&raw, HarImportOptions::default()).unwrap();
        assert_eq!((result.imported, result.failed, result.skipped), (2, 1, 0));
        assert_eq!(result.errors.len(), 1);
        assert_eq!(result.errors[0].index, 1);
        assert_eq!(book.list().len(), 2);
        assert!(
            book.list()
                .iter()
                .all(|exchange| exchange.labels["imported"] == "har" && exchange.task_id.is_none())
        );
        // the same document imports nothing a second time.
        let result = book.import_har(&raw, HarImportOptions::default()).unwrap();
        assert_eq!((result.imported, result.skipped), (0, 2));
        // the byte cap truncates the rest of the document.
        let result = book
            .import_har(
                &raw,
                HarImportOptions {
                    max_entries: 10,
                    max_total_bytes: 1,
                },
            )
            .unwrap();
        assert!(result.truncated);
        assert!(result.errors[0].reason.contains("byte cap"));
        // the entry cap refuses the whole document.
        let error = book
            .import_har(
                &raw,
                HarImportOptions {
                    max_entries: 1,
                    max_total_bytes: u64::MAX,
                },
            )
            .unwrap_err();
        assert!(error.to_string().contains("exceeding the limit of 1"));
        assert!(matches!(
            book.import_har(b"[]", HarImportOptions::default()),
            Err(HarError::Invalid(_))
        ));
    }

    #[test]
    fn export_respects_its_caps_and_round_trips_through_import() {
        let (_directory, book) = make_book(22);
        let task = Id::new_v4();
        let mut exchanges = Vec::new();
        for index in 0..5 {
            let mut exchange = Exchange {
                id: Id::new_v4(),
                task_id: Some(task),
                session_id: None,
                source: "test".into(),
                created_at: 1_798_352_800,
                method: "GET".into(),
                url: format!("http://a.test/{index}"),
                request_headers: vec![("authorization".into(), "bearer local-fixture".into())],
                request_body: CapturedBody::new(Vec::new()),
                response_status: Some(200),
                response_headers: vec![("content-type".into(), "application/octet-stream".into())],
                response_body: CapturedBody::new(vec![0xff, index, 0x00]),
                duration_ms: index as u64,
                parent_id: None,
                labels: BTreeMap::new(),
                sequence: 0,
            };
            book.insert(exchange.clone()).unwrap();
            exchange.id = Id::new_v4();
            exchange.task_id = None;
            exchanges.push(exchange);
        }
        // the entry cap reports how many matched.
        let (har, meta) = book
            .export_har(
                Some(task),
                "test",
                HarExportOptions {
                    max_entries: 2,
                    ..HarExportOptions::default()
                },
            )
            .unwrap();
        assert_eq!((meta.exported, meta.total_matched), (2, 5));
        assert!(meta.truncated);
        assert_eq!(meta.truncated_reason, "max_entries");
        assert_eq!(har.log.truncated_reason.as_deref(), Some("max_entries"));
        assert_eq!(har.log.total_matched, Some(5));
        assert_eq!(har.log.entries.len(), 2);
        // the byte cap stops the export before the first entry.
        let (_, meta) = book
            .export_har(
                Some(task),
                "test",
                HarExportOptions {
                    max_total_bytes: 1,
                    ..HarExportOptions::default()
                },
            )
            .unwrap();
        assert_eq!(
            (meta.exported, meta.truncated_reason.as_str()),
            (0, "max_bytes")
        );
        // a full export round trips: bodies survive bit for bit and the
        // preserved ids keep same-second exchanges distinct.
        let (har, meta) = book
            .export_har(None, "test", HarExportOptions::default())
            .unwrap();
        assert_eq!(meta.exported, 5);
        assert!(!meta.truncated);
        assert_eq!(har.log.creator.name, "acedia");
        assert_eq!(har.log.version, "1.2");
        let raw = serde_json::to_vec(&har).unwrap();
        let (_other, fresh) = make_book(23);
        let result = fresh.import_har(&raw, HarImportOptions::default()).unwrap();
        assert_eq!((result.imported, result.failed), (5, 0));
        let restored = fresh.list();
        assert_eq!(restored.len(), 5);
        for original in book.list() {
            let back = restored
                .iter()
                .find(|exchange| exchange.id == original.id)
                .expect("the preserved id");
            assert_eq!(back.response_body.bytes, original.response_body.bytes);
            assert_eq!(back.url, original.url);
        }
        // the sealed credential is exported masked, never in clear.
        let text = String::from_utf8_lossy(&raw);
        assert!(!text.contains("bearer local-fixture"));
        assert!(text.contains("[sealed]"));
        assert!(text.contains("_acediaExchangeId"));
    }
}
