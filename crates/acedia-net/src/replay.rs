#![forbid(unsafe_code)]
//! the preparation of an operator-edited replay. every rule here runs before
//! anything is sent, so a request that breaks one opens no connection.
//!
//! a replay goes out as it was edited. headers that describe one hop, or
//! framing that the transport computes again, are not sent. a `host` header
//! may only repeat what the url already says.

use std::collections::BTreeSet;
use url::Url;

/// the longest request body a replay may send.
pub const MAX_REPLAY_BODY: usize = 8 * 1024 * 1024;
/// the longest response body returned to the caller. the recorded exchange
/// keeps the same limit.
pub const MAX_REPLAY_RESPONSE: usize = 2 * 1024 * 1024;
/// the most header lines a replay may carry.
pub const MAX_REPLAY_HEADERS: usize = 200;

/// one header line. a list keeps repeated headers and their order.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ReplayHeader {
    pub name: String,
    pub value: String,
}

/// the edited request to send.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ReplayRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<ReplayHeader>,
    pub body: Vec<u8>,
    /// asks for the capture proxy's rewrite rules to be applied to the
    /// replay. the rules are bypassed only when this is false.
    #[serde(default)]
    pub apply_rules: bool,
}

/// a request that passed every rule, ready to be sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedReplay {
    pub method: String,
    pub url: String,
    /// the `host` header when the operator wrote one. it equals the host of
    /// the url.
    pub host: Option<String>,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// why an edited request is refused. nothing is sent in any of these cases.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReplayError {
    /// the method is missing, is `connect`, or is not a valid token.
    Method(String),
    /// the url is not an absolute http or https address, has no host, or
    /// carries user information.
    Url(&'static str),
    /// the body is over the limit.
    BodyTooLarge(usize),
    /// there are more header lines than allowed.
    TooManyHeaders(usize),
    /// a header name is not a valid token.
    HeaderName(String),
    /// a header value contains a line break.
    HeaderValue(String),
    /// a protocol upgrade cannot be replayed as one request.
    Upgrade,
    /// the `host` header differs from the host of the url.
    HostDiffers { host: String, url: String },
}

impl std::fmt::Display for ReplayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Method(method) if method.is_empty() => {
                write!(f, "method must be set")
            }
            Self::Method(method) if method.eq_ignore_ascii_case("connect") => {
                write!(f, "method connect cannot be replayed")
            }
            Self::Method(method) => write!(f, "method {method:?} is not a valid token"),
            Self::Url(reason) => write!(f, "{reason}"),
            Self::BodyTooLarge(size) => write!(
                f,
                "replay body is {size} bytes, over the {MAX_REPLAY_BODY}-byte limit"
            ),
            Self::TooManyHeaders(count) => {
                write!(f, "{count} headers, over the limit of {MAX_REPLAY_HEADERS}")
            }
            Self::HeaderName(name) => write!(f, "invalid header name {name:?}"),
            Self::HeaderValue(name) => write!(f, "header {name} contains a line break"),
            Self::Upgrade => write!(f, "upgrade requests cannot be replayed"),
            Self::HostDiffers { host, url } => write!(
                f,
                "host {host:?} differs from the url host {url:?}; the replay would contact or record a different host than the url says, so edit the url instead"
            ),
        }
    }
}

impl std::error::Error for ReplayError {}

/// headers that must not be sent as given: hop-by-hop fields and framing the
/// transport computes again.
const DROPPED: [&str; 9] = [
    "content-length",
    "transfer-encoding",
    "connection",
    "proxy-connection",
    "proxy-authorization",
    "keep-alive",
    "te",
    "trailer",
    "expect",
];

/// whether `name` is a valid header field name: visible ascii without
/// separators.
pub fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

/// whether `method` is a valid token.
pub fn valid_method(method: &str) -> bool {
    valid_header_name(method)
}

/// the canonical spelling of a header name: the first letter of each word is
/// upper case and the rest is kept as written.
pub fn canonical_header_name(name: &str) -> String {
    let mut canonical = String::with_capacity(name.len());
    for (index, word) in name.split('-').enumerate() {
        if index > 0 {
            canonical.push('-');
        }
        let mut characters = word.chars();
        if let Some(first) = characters.next() {
            canonical.extend(first.to_uppercase());
            canonical.push_str(characters.as_str());
        }
    }
    canonical
}

/// checks an edited request and removes what must not be sent.
pub fn prepare(request: &ReplayRequest) -> Result<PreparedReplay, ReplayError> {
    let method = request.method.trim();
    // a tunnel is not one request and cannot be replayed as one.
    if method.is_empty() || method.eq_ignore_ascii_case("connect") || !valid_method(method) {
        return Err(ReplayError::Method(method.to_owned()));
    }
    let address = request.url.trim();
    // an address without a scheme is reported as not absolute, not as broken.
    let target = Url::parse(address).map_err(|_| {
        ReplayError::Url(if address.contains("://") {
            // a scheme with nothing after it names no host.
            let rest = address.split_once("://").map_or("", |(_, rest)| rest);
            if rest.is_empty() || rest.starts_with(['/', '?', '#']) {
                "url has no host"
            } else {
                "url does not parse"
            }
        } else {
            "url must be absolute http or https"
        })
    })?;
    if !matches!(target.scheme(), "http" | "https") {
        return Err(ReplayError::Url("url must be absolute http or https"));
    }
    if target.host_str().is_none_or(str::is_empty) {
        return Err(ReplayError::Url("url has no host"));
    }
    if !target.username().is_empty() || target.password().is_some() {
        return Err(ReplayError::Url(
            "url must not carry user info; send an authorization header instead",
        ));
    }
    if request.body.len() > MAX_REPLAY_BODY {
        return Err(ReplayError::BodyTooLarge(request.body.len()));
    }
    if request.headers.len() > MAX_REPLAY_HEADERS {
        return Err(ReplayError::TooManyHeaders(request.headers.len()));
    }
    // a header named in `connection` is hop-by-hop as well.
    let mut connection_named = BTreeSet::new();
    for header in &request.headers {
        if !header.name.trim().eq_ignore_ascii_case("connection") {
            continue;
        }
        for token in header.value.split(',') {
            let token = token.trim();
            if !token.is_empty() {
                connection_named.insert(canonical_header_name(token));
            }
        }
    }
    let authority = &target[url::Position::BeforeHost..url::Position::AfterPort];
    let mut headers = Vec::new();
    let mut host = None;
    for header in &request.headers {
        let name = header.name.trim();
        if !valid_header_name(name) {
            return Err(ReplayError::HeaderName(header.name.clone()));
        }
        if header.value.contains(['\r', '\n', '\0']) {
            return Err(ReplayError::HeaderValue(name.to_owned()));
        }
        let canonical = canonical_header_name(name);
        let lower = canonical.to_ascii_lowercase();
        if lower == "upgrade" {
            return Err(ReplayError::Upgrade);
        }
        if lower == "host" {
            // the url and the destination must agree. a different host would
            // contact or record another machine than the url names.
            let given = header.value.trim();
            if !given.eq_ignore_ascii_case(authority) {
                return Err(ReplayError::HostDiffers {
                    host: given.to_owned(),
                    url: authority.to_owned(),
                });
            }
            host = Some(given.to_owned());
        } else if !DROPPED.contains(&lower.as_str()) && !connection_named.contains(&canonical) {
            headers.push((canonical, header.value.clone()));
        }
    }
    if !headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
    {
        // a header the operator removed stays removed.
        headers.push(("User-Agent".to_owned(), String::new()));
    }
    Ok(PreparedReplay {
        method: method.to_owned(),
        url: request.url.trim().to_owned(),
        host,
        headers,
        body: request.body.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(name: &str, value: &str) -> ReplayHeader {
        ReplayHeader {
            name: name.into(),
            value: value.into(),
        }
    }

    fn request(headers: Vec<ReplayHeader>) -> ReplayRequest {
        ReplayRequest {
            method: "POST".into(),
            url: "https://fixture.invalid/api/echo?q=1".into(),
            headers,
            body: b"{}".to_vec(),
            apply_rules: false,
        }
    }

    #[test]
    fn an_edited_request_keeps_its_headers_order_and_repeats() {
        let prepared = prepare(&request(vec![
            header("accept", "text/plain"),
            header("X-Custom", "one"),
            header("x-custom", "two"),
            header("host", "FIXTURE.invalid"),
        ]))
        .unwrap();
        assert_eq!(prepared.method, "POST");
        assert_eq!(prepared.url, "https://fixture.invalid/api/echo?q=1");
        // names take their canonical spelling, repeated headers stay in order.
        assert_eq!(
            prepared.headers,
            [
                ("Accept".to_owned(), "text/plain".to_owned()),
                ("X-Custom".to_owned(), "one".to_owned()),
                ("X-Custom".to_owned(), "two".to_owned()),
                ("User-Agent".to_owned(), String::new()),
            ]
        );
        // a host header that repeats the url host in another case is kept.
        assert_eq!(prepared.host.as_deref(), Some("FIXTURE.invalid"));
        assert_eq!(prepared.body, b"{}");
    }

    #[test]
    fn hop_by_hop_and_reframed_headers_are_not_sent() {
        let prepared = prepare(&request(vec![
            header("Content-Length", "9999"),
            header("Transfer-Encoding", "chunked"),
            header("Connection", "keep-alive, X-Session-Hop"),
            header("Proxy-Connection", "keep-alive"),
            header("Proxy-Authorization", "Basic fixture"),
            header("Keep-Alive", "timeout=5"),
            header("TE", "trailers"),
            header("Trailer", "X-Checksum"),
            header("Expect", "100-continue"),
            header("X-Session-Hop", "drop me"),
            header("X-Keep", "yes"),
            header("User-Agent", ""),
        ]))
        .unwrap();
        assert_eq!(
            prepared.headers,
            [
                ("X-Keep".to_owned(), "yes".to_owned()),
                ("User-Agent".to_owned(), String::new())
            ]
        );
    }

    #[test]
    fn a_request_that_breaks_a_rule_is_refused_with_its_reason() {
        // the method
        for method in ["", "  ", "CONNECT", "connect", "PO ST", "(GET)"] {
            let mut edited = request(vec![]);
            edited.method = method.into();
            assert!(
                matches!(prepare(&edited), Err(ReplayError::Method(_))),
                "{method:?}"
            );
        }
        let mut edited = request(vec![]);
        edited.method = "connect".into();
        assert_eq!(
            prepare(&edited).unwrap_err().to_string(),
            "method connect cannot be replayed"
        );
        // the url
        for (url, reason) in [
            ("/api/echo", "absolute http or https"),
            ("ftp://fixture.invalid/", "absolute http or https"),
            ("https://", "has no host"),
            ("https://user:pass@fixture.invalid/", "user info"),
            ("not a url", "absolute http or https"),
        ] {
            let mut edited = request(vec![]);
            edited.url = url.into();
            let refusal = prepare(&edited).unwrap_err();
            assert!(refusal.to_string().contains(reason), "{url}: {refusal}");
        }
        // the body
        let mut edited = request(vec![]);
        edited.body = vec![0; MAX_REPLAY_BODY];
        assert!(prepare(&edited).is_ok());
        edited.body.push(0);
        assert_eq!(
            prepare(&edited),
            Err(ReplayError::BodyTooLarge(MAX_REPLAY_BODY + 1))
        );
        // the header count
        let mut edited = request(vec![header("X-Many", "1"); MAX_REPLAY_HEADERS]);
        assert!(prepare(&edited).is_ok());
        edited.headers.push(header("X-Many", "1"));
        assert_eq!(
            prepare(&edited),
            Err(ReplayError::TooManyHeaders(MAX_REPLAY_HEADERS + 1))
        );
        // header names and values
        let mut edited = request(vec![]);
        edited.headers = vec![header("X Bad", "1")];
        assert_eq!(
            prepare(&edited),
            Err(ReplayError::HeaderName("X Bad".into()))
        );
        for value in ["a\r\nb", "a\nb", "a\0b"] {
            edited.headers = vec![header("X-Value", value)];
            assert_eq!(
                prepare(&edited),
                Err(ReplayError::HeaderValue("X-Value".into())),
                "{value:?}"
            );
        }
        // an upgrade
        edited.headers = vec![header("Upgrade", "websocket")];
        assert_eq!(prepare(&edited), Err(ReplayError::Upgrade));
    }

    #[test]
    fn a_host_header_may_only_repeat_the_host_of_the_url() {
        for same in ["fixture.invalid", "FIXTURE.INVALID", " fixture.invalid "] {
            let edited = request(vec![header("Host", same)]);
            assert!(prepare(&edited).is_ok(), "{same}");
        }
        let edited = request(vec![header("Host", "other.invalid")]);
        let refusal = prepare(&edited).unwrap_err();
        assert!(
            refusal.to_string().contains("edit the url instead"),
            "{refusal}"
        );
        assert_eq!(
            refusal,
            ReplayError::HostDiffers {
                host: "other.invalid".into(),
                url: "fixture.invalid".into()
            }
        );
        // a port is part of the host.
        let mut edited = request(vec![header("Host", "fixture.invalid:8080")]);
        edited.url = "https://fixture.invalid/api".into();
        assert!(matches!(
            prepare(&edited),
            Err(ReplayError::HostDiffers { .. })
        ));
        edited.url = "https://fixture.invalid:8080/api".into();
        assert!(prepare(&edited).is_ok());
    }

    #[test]
    fn names_are_canonicalized_and_checked_as_tokens() {
        assert_eq!(canonical_header_name("x-session-id"), "X-Session-Id");
        assert_eq!(canonical_header_name("CONTENT-type"), "CONTENT-Type");
        assert_eq!(canonical_header_name(""), "");
        assert_eq!(canonical_header_name("-a"), "-A");
        assert!(valid_header_name("X-Case-Test_1"));
        for name in ["", " a", "a b", "a:b", "a\tb", "(a)"] {
            assert!(!valid_header_name(name), "{name:?}");
        }
        let _ = Url::parse("https://fixture.invalid").unwrap();
    }
}
