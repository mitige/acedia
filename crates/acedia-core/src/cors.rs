#![forbid(unsafe_code)]
//! the machine proof of a cors weakness from one captured exchange. a claim
//! is verified from the stored request and response headers alone, never from
//! a model's verdict or from a quote matched against a body.
//!
//! a request origin counts only when it is written as a browser writes it:
//! lowercase, with a canonical address and without a default port. anything
//! else is refused, so a hand-written header cannot stand in for a browser's.

use std::net::{Ipv4Addr, Ipv6Addr};

/// why a cors proof does not hold. each kind names one rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CorsError {
    /// the request has no origin header, or more than one.
    OriginMissing,
    /// the origin header is not a serialized browser origin.
    OriginInvalid,
    /// the response has no allow-origin header, an empty one, or more than one.
    AllowOriginMissing,
    /// the allow-credentials header is repeated.
    CredentialsRepeated,
    /// a wildcard allows no credentials.
    WildcardWithCredentials,
    /// the allowed origin differs from the requesting origin.
    OriginMismatch,
}

impl CorsError {
    /// the reason stored with a finding.
    pub fn reason(self) -> &'static str {
        match self {
            Self::OriginMissing => "cors proof invalid: the request has no single origin header",
            Self::OriginInvalid => "cors proof invalid: the request origin is not a browser origin",
            Self::AllowOriginMissing => {
                "cors proof invalid: the response has no single allow-origin header"
            }
            Self::CredentialsRepeated => {
                "cors proof invalid: the allow-credentials header is repeated"
            }
            Self::WildcardWithCredentials => "cors proof invalid: a wildcard allows no credentials",
            Self::OriginMismatch => {
                "cors proof invalid: the allowed origin differs from the requesting origin"
            }
        }
    }
}

impl std::fmt::Display for CorsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.reason())
    }
}

/// whether a vulnerability class names a cors finding. task categories play
/// no part in this decision.
pub fn is_cors_finding(class: &str) -> bool {
    class
        .split(|c: char| !c.is_ascii_alphabetic())
        .any(|token| token.eq_ignore_ascii_case("cors"))
}

fn valid_scheme(scheme: &str) -> bool {
    let Some(first) = scheme.bytes().next() else {
        return false;
    };
    first.is_ascii_lowercase()
        && scheme.bytes().skip(1).all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'+' | b'-' | b'.')
        })
}

/// splits an authority into its host and its port, when it has one.
fn split_authority(authority: &str) -> Result<(&str, Option<&str>), CorsError> {
    if let Some(rest) = authority.strip_prefix('[') {
        let Some(close) = rest.find(']') else {
            return Err(CorsError::OriginInvalid);
        };
        let after = &rest[close + 1..];
        if !after.is_empty() && !after.starts_with(':') {
            return Err(CorsError::OriginInvalid);
        }
        return Ok((&rest[..close], after.strip_prefix(':')));
    }
    if authority.contains(['[', ']', '/', '@', '\\', '?', '#']) {
        return Err(CorsError::OriginInvalid);
    }
    Ok(match authority.find(':') {
        Some(colon) => (&authority[..colon], Some(&authority[colon + 1..])),
        None => (authority, None),
    })
}

fn numeric(label: &str) -> bool {
    !label.is_empty() && label.bytes().all(|byte| byte.is_ascii_digit())
}

/// whether the host is written as a browser writes it. an address must be
/// canonical: a browser rewrites a legacy spelling such as `0x7f.1` or
/// `2130706433` into a dotted quad, so such a spelling never appears as an
/// origin.
fn host_is_serialized(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    if host.contains(':') {
        return host
            .parse::<Ipv6Addr>()
            .is_ok_and(|address| address.to_string() == host);
    }
    let last = host.rsplit('.').next().unwrap_or_default();
    if numeric(last) {
        return host
            .parse::<Ipv4Addr>()
            .is_ok_and(|address| address.to_string() == host);
    }
    host.split('.').all(|label| {
        let bytes = label.as_bytes();
        let inner = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
        !bytes.is_empty()
            && inner(bytes[0])
            && inner(bytes[bytes.len() - 1])
            && bytes[1..bytes.len() - 1]
                .iter()
                .all(|byte| inner(*byte) || *byte == b'-')
    })
}

fn default_port(scheme: &str) -> &str {
    match scheme {
        "http" | "ws" => "80",
        "https" | "wss" => "443",
        "ftp" => "21",
        _ => "",
    }
}

/// validates an origin header value as a browser serializes it. the opaque
/// origin `null` is valid. the result names the first rule the value breaks.
pub fn browser_origin_problem(raw: &str) -> Option<&'static str> {
    if raw.is_empty() {
        return Some("origin is empty");
    }
    if raw == "null" {
        return None;
    }
    if raw.bytes().any(|byte| !(0x21..=0x7e).contains(&byte)) {
        return Some("origin contains a non-ascii or whitespace byte");
    }
    let Some(separator) = raw.find("://").filter(|index| *index > 0) else {
        return Some("origin must be a serialized origin");
    };
    let scheme = &raw[..separator];
    if !valid_scheme(scheme) {
        return Some("origin scheme is not a lowercase serialized scheme");
    }
    let authority = &raw[separator + 3..];
    if authority.is_empty() {
        return Some("origin host is empty");
    }
    if authority.starts_with('[') && !authority.contains(']') {
        return Some("origin ipv6 host is not bracketed");
    }
    let Ok((host, port)) = split_authority(authority) else {
        return Some("origin has an invalid authority");
    };
    if !host_is_serialized(host) {
        return Some("origin host is not a canonical address or a serialized domain");
    }
    if let Some(port) = port {
        let valid = !port.is_empty()
            && port.len() <= 5
            && port.bytes().all(|byte| byte.is_ascii_digit())
            && !(port.len() > 1 && port.starts_with('0'));
        if !valid {
            return Some("origin port is not a serialized port");
        }
        if port.parse::<u16>().is_err() {
            return Some("origin port is out of range");
        }
        if port == default_port(scheme) {
            return Some("origin must omit the default port");
        }
    }
    None
}

/// validates an origin header value.
pub fn validate_browser_origin(raw: &str) -> Result<(), CorsError> {
    browser_origin_problem(raw).map_or(Ok(()), |_| Err(CorsError::OriginInvalid))
}

fn values<'a>(headers: &'a [(String, String)], name: &str) -> Vec<&'a str> {
    headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
        .collect()
}

/// the one value of a header, or an error when it is missing or repeated.
fn single<'a>(
    headers: &'a [(String, String)],
    name: &str,
    missing: CorsError,
) -> Result<&'a str, CorsError> {
    match values(headers, name).as_slice() {
        [value] => Ok(*value),
        _ => Err(missing),
    }
}

/// validates the request origin and the response headers that claim to
/// authorize it. a header that is repeated fails closed. a wildcard may not
/// be combined with credentials. any other allowed origin must equal the
/// requesting origin exactly.
pub fn validate_cors_proof(
    request_headers: &[(String, String)],
    response_headers: &[(String, String)],
) -> Result<(), CorsError> {
    let origin = single(request_headers, "origin", CorsError::OriginMissing)?;
    validate_browser_origin(origin)?;
    let allowed = single(
        response_headers,
        "access-control-allow-origin",
        CorsError::AllowOriginMissing,
    )?
    .trim();
    if allowed.is_empty() {
        return Err(CorsError::AllowOriginMissing);
    }
    let credentials = values(response_headers, "access-control-allow-credentials");
    if credentials.len() > 1 {
        return Err(CorsError::CredentialsRepeated);
    }
    let credentials = credentials.first().map(|value| value.trim());
    if allowed == "*" && credentials.is_some_and(|value| value.eq_ignore_ascii_case("true")) {
        return Err(CorsError::WildcardWithCredentials);
    }
    if allowed != "*" && allowed != origin {
        return Err(CorsError::OriginMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(name: &str, value: &str) -> (String, String) {
        (name.to_owned(), value.to_owned())
    }

    #[test]
    fn a_browser_origin_is_lowercase_canonical_and_has_no_default_port() {
        for valid in [
            "null",
            "https://example.com",
            "http://127.0.0.1:8080",
            "http://[::1]:8080",
            "https://[2001:db8::1]",
            "custom-scheme://host.example",
            "chrome-extension://aabcdefghij",
            "http://localhost:3000",
        ] {
            assert_eq!(browser_origin_problem(valid), None, "{valid}");
            assert!(validate_browser_origin(valid).is_ok());
        }
        for (invalid, problem) in [
            ("", "origin is empty"),
            ("https://example.com ", "non-ascii or whitespace"),
            ("HTTPS://example.com", "lowercase serialized scheme"),
            ("Https://example.com", "lowercase serialized scheme"),
            ("example.com", "must be a serialized origin"),
            ("://example.com", "must be a serialized origin"),
            ("https://", "origin host is empty"),
            ("https://example.com/", "invalid authority"),
            ("https://user@example.com", "invalid authority"),
            ("https://example.com?x=1", "invalid authority"),
            ("https://example.com:443", "omit the default port"),
            ("http://example.com:80", "omit the default port"),
            ("https://example.com:080", "serialized port"),
            ("https://example.com:65536", "out of range"),
            ("https://example.com:abc", "serialized port"),
            ("https://example.com:", "serialized port"),
            // a browser rewrites these spellings, so they never appear.
            ("http://0x7f.1", "not a canonical address"),
            ("http://2130706433", "not a canonical address"),
            ("http://1.2.3.4.5", "not a canonical address"),
            ("http://127.0.0.01", "not a canonical address"),
            ("http://[0:0:0:0:0:0:0:1]", "not a canonical address"),
            ("https://-example.com", "not a canonical address"),
            ("https://example_.com", "not a canonical address"),
            ("https://Example.com", "not a canonical address"),
            ("https://exa mple.com", "non-ascii or whitespace"),
            ("https://[::1", "not bracketed"),
        ] {
            let found =
                browser_origin_problem(invalid).unwrap_or_else(|| panic!("{invalid} was accepted"));
            assert!(found.contains(problem), "{invalid}: {found}");
            assert_eq!(
                validate_browser_origin(invalid),
                Err(CorsError::OriginInvalid)
            );
        }
        // the mapped form of an address is written as a browser writes it.
        assert_eq!(
            browser_origin_problem("http://[::ffff:127.0.0.1]:8080"),
            None
        );
        assert_eq!(
            browser_origin_problem("https://[::ffff:127.0.0.1]:443"),
            Some("origin must omit the default port")
        );
    }

    #[test]
    fn the_allowed_origin_must_equal_the_requesting_origin() {
        let request = [header("Origin", "https://app.example.com")];
        let allowed = |value: &str| [header("Access-Control-Allow-Origin", value)];
        assert!(validate_cors_proof(&request, &allowed("https://app.example.com")).is_ok());
        // surrounding whitespace is not part of the header's value.
        assert!(validate_cors_proof(&request, &allowed(" https://app.example.com ")).is_ok());
        // a wildcard is valid without credentials, and names are matched
        // without regard to case.
        assert!(
            validate_cors_proof(&request, &[header("access-control-allow-origin", "*")]).is_ok()
        );
        // the opaque origin is matched like any other.
        let null = [header("Origin", "null")];
        assert!(validate_cors_proof(&null, &allowed("null")).is_ok());
        assert!(validate_cors_proof(&null, &allowed("*")).is_ok());
        assert_eq!(
            validate_cors_proof(&request, &allowed("https://other.example.com")),
            Err(CorsError::OriginMismatch)
        );
        // a suffix or a prefix of the origin is not the origin.
        for wrong in [
            "app.example.com",
            "https://app.example.com/",
            "https://*.example.com",
        ] {
            assert_eq!(
                validate_cors_proof(&request, &allowed(wrong)),
                Err(CorsError::OriginMismatch),
                "{wrong}"
            );
        }
    }

    #[test]
    fn repeated_empty_and_missing_headers_fail_closed() {
        let request = [header("Origin", "https://app.example.com")];
        let allowed = [header(
            "Access-Control-Allow-Origin",
            "https://app.example.com",
        )];
        assert_eq!(
            validate_cors_proof(&[], &allowed),
            Err(CorsError::OriginMissing)
        );
        assert_eq!(
            validate_cors_proof(
                &[
                    header("Origin", "https://a.example"),
                    header("origin", "https://b.example")
                ],
                &allowed
            ),
            Err(CorsError::OriginMissing)
        );
        assert_eq!(
            validate_cors_proof(&request, &[]),
            Err(CorsError::AllowOriginMissing)
        );
        assert_eq!(
            validate_cors_proof(&request, &[header("Access-Control-Allow-Origin", "  ")]),
            Err(CorsError::AllowOriginMissing)
        );
        // two allowed origins in separate headers or in one comma-separated
        // value are both refused.
        assert_eq!(
            validate_cors_proof(
                &request,
                &[
                    header("Access-Control-Allow-Origin", "https://app.example.com"),
                    header("Access-Control-Allow-Origin", "https://other.example.com")
                ]
            ),
            Err(CorsError::AllowOriginMissing)
        );
        assert_eq!(
            validate_cors_proof(
                &request,
                &[header(
                    "Access-Control-Allow-Origin",
                    "https://app.example.com, https://other.example.com"
                )]
            ),
            Err(CorsError::OriginMismatch)
        );
        // a request whose origin is not a browser's proves nothing.
        assert_eq!(
            validate_cors_proof(&[header("Origin", "https://app.example.com:443")], &allowed),
            Err(CorsError::OriginInvalid)
        );
    }

    #[test]
    fn a_wildcard_may_not_be_combined_with_credentials() {
        let request = [header("Origin", "https://app.example.com")];
        let with_credentials = |value: &str| {
            [
                header("Access-Control-Allow-Origin", "*"),
                header("Access-Control-Allow-Credentials", value),
            ]
        };
        for value in ["true", "TRUE", " True "] {
            assert_eq!(
                validate_cors_proof(&request, &with_credentials(value)),
                Err(CorsError::WildcardWithCredentials),
                "{value}"
            );
        }
        // a value a browser does not honour is not combined with the wildcard.
        assert!(validate_cors_proof(&request, &with_credentials("false")).is_ok());
        assert!(validate_cors_proof(&request, &with_credentials("1")).is_ok());
        // an explicit origin with credentials is a valid proof.
        assert!(
            validate_cors_proof(
                &request,
                &[
                    header("Access-Control-Allow-Origin", "https://app.example.com"),
                    header("Access-Control-Allow-Credentials", "true")
                ]
            )
            .is_ok()
        );
        // a repeated credentials header is refused whatever its values.
        assert_eq!(
            validate_cors_proof(
                &request,
                &[
                    header("Access-Control-Allow-Origin", "*"),
                    header("Access-Control-Allow-Credentials", "false"),
                    header("Access-Control-Allow-Credentials", "false")
                ]
            ),
            Err(CorsError::CredentialsRepeated)
        );
        assert_eq!(validate_cors_proof(&[], &[]), Err(CorsError::OriginMissing));
        for error in [
            CorsError::OriginMissing,
            CorsError::OriginInvalid,
            CorsError::AllowOriginMissing,
            CorsError::CredentialsRepeated,
            CorsError::WildcardWithCredentials,
            CorsError::OriginMismatch,
        ] {
            assert!(
                error.reason().starts_with("cors proof invalid: "),
                "{error}"
            );
        }
    }

    #[test]
    fn a_class_names_a_cors_finding_by_its_token() {
        for class in [
            "cors",
            "CORS",
            "header_CORS",
            "cors-misconfiguration",
            "broken cors",
        ] {
            assert!(is_cors_finding(class), "{class}");
        }
        for class in ["", "scorsese", "record", "xss", "header"] {
            assert!(!is_cors_finding(class), "{class}");
        }
    }
}
