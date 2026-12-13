#![forbid(unsafe_code)]
//! the network targets a tool call declares.
//!
//! a web tool names its target exactly. a command is read with the rules for
//! commands: a URL with a scheme, an address, an address with a port, a name
//! with a port, a range of addresses and the `/dev/tcp` paths. a bare name is
//! not a target of a command, because a file name such as `x.py` is a valid
//! name. every other tool that is not known to name no target has each string
//! of its input read with the same rules, so a tool added later is gated by
//! default.
//!
//! this is what the model declared. a command can hide its target, and a
//! process resolves names on its own. the gate reads a declared target. it
//! does not prevent a connection that nothing declared.
//!
//! several forms that look like a target are left out on purpose: a version
//! number, a file name, a time, a slice bound in code and an identifier with
//! a subscript.

use regex::bytes::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TargetKind {
    Domain,
    Ip,
    Cidr,
}

/// one network target a call declares, in normal form. the host is a name in
/// lower case, a canonical address or a masked range. the port is zero when
/// the call declared none. a path, a query and a scheme are never part of it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Target {
    pub kind: TargetKind,
    pub host: String,
    pub port: u16,
    /// every URL the target was read from, as each was written. a rule about
    /// a URL is held against each of them. readings of one host and port are
    /// one target, whatever URLs they came from.
    #[serde(default)]
    pub urls: Vec<String>,
}

impl Target {
    fn new(kind: TargetKind, host: impl Into<String>, port: u16) -> Self {
        Self {
            kind,
            host: host.into(),
            port,
            urls: Vec::new(),
        }
    }

    fn key(&self) -> (TargetKind, &str, u16) {
        (self.kind, self.host.as_str(), self.port)
    }
}

impl PartialEq for Target {
    fn eq(&self, other: &Self) -> bool {
        self.key() == other.key()
    }
}

impl Eq for Target {}

impl PartialOrd for Target {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Target {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.key().cmp(&other.key())
    }
}

impl std::hash::Hash for Target {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.key().hash(state);
    }
}

/// the default ports of the schemes a target is usually written with. a URL
/// of another scheme without a port has none.
fn scheme_port(scheme: &str) -> u16 {
    match scheme.to_ascii_lowercase().as_str() {
        "http" | "ws" => 80,
        "https" | "wss" => 443,
        "ftp" => 21,
        _ => 0,
    }
}

/// the tools whose input names no network target. they read and write files,
/// search, wait, or change the records of the application itself. every other
/// name is read, so a tool added later is gated by default.
pub const NO_TARGET_TOOLS: &[&str] = &[
    "dnslog",
    "websearch",
    "network_access",
    "read",
    "write",
    "edit",
    "multiedit",
    "ls",
    "glob",
    "grep",
    "sleep",
    "report_planning_wait",
    "list_planning_continuations",
    "get_intent_context",
    "get_task_graph",
    "graph_overview",
    "lease_status",
    "wait_for_lease",
    "task_brief",
    "list_findings",
    "list_facts",
    "node_detail",
    "expand_digest",
    "get_worker_output",
    "get_worker_trace",
    "search_all_worker_traces",
    "get_task_worker_trace",
    "search_task_worker_traces",
    "add_hint",
    "add_task_hint",
    "queue_intent",
    "upsert_hypothesis",
    "steer_work",
    "kill_work",
    "decompose_goal",
    "add_goal",
    "list_goals",
    "prove_goal",
    // the values of the assets are each held against the scope by the tool.
    "insert_assets",
    "hypothesis_tree",
    "list_assets",
    "add_company_scope",
    "add_task_scope",
    "delete_assets_by_host",
    "list_untested_assets",
    "list_companies",
    "report_finding",
    "record_fact",
    "record_coverage",
    "coverage_report",
    "ingest_bbot",
    "ingest_scan_output",
    "knowledge_lookup",
    "search_knowledge",
    "create_skill",
    "update_skill_file",
    "create_mcp",
    "update_mcp",
    "create_custom_tool",
    "update_custom_tool",
    "mcp_status",
    "list_tasks",
    "list_llm_profiles",
    "spawn_task",
    "pause_task",
    "update_finding_report",
    "get_finding_traffic",
    "bind_finding_traffic",
    "get_finding_retest_context",
    "record_finding_retest_result",
    "get_task_node_detail",
    "list_task_findings",
    "ask_operator",
    "close_task",
    "shell_list",
    "shell_close",
    "shell_read",
    "traffic_search",
    "traffic_get",
    "traffic_blob",
    "traffic_messages",
    "diff_identity",
];

/// whether a tool is known to name no target in its input.
pub fn names_no_target(tool: &str) -> bool {
    NO_TARGET_TOOLS.contains(&tool)
}

/// the network targets a tool call declares in its input, in normal form and
/// without duplicates, in order of appearance.
pub fn extract_targets(tool: &str, input: &serde_json::Value) -> Vec<Target> {
    let mut list = List::default();
    if names_no_target(tool) {
        return list.targets;
    }
    match tool {
        // a web tool names its target exactly. nothing else in its input is
        // read, so a mention in a prompt is not a target.
        "http" | "webfetch" => {
            if let Some(url) = field(input, "url").and_then(serde_json::Value::as_str)
                && let Some(mut target) = normalize_target(url)
            {
                target.urls.push(url.trim().to_owned());
                list.add(target);
            }
        }
        // a command is read by the rules for commands.
        "bash" | "shell_open" => {
            if let Some(command) = field(input, "command").and_then(serde_json::Value::as_str) {
                list.scan(command);
            }
        }
        // what is sent to a shell session may hold a command.
        "shell_send" => {
            if let Some(text) = field(input, "text").and_then(serde_json::Value::as_str) {
                list.scan(text);
            }
        }
        // any other tool has each string of its input read.
        _ => list.scan_strings(input),
    }
    list.targets
}

/// the targets a command declares, read by the rules for commands.
pub fn scan_command(command: &str) -> Vec<Target> {
    let mut list = List::default();
    list.scan(command);
    list.targets
}

/// a field of an input, whatever the case of its key. the value the tool
/// itself reads is the one the gate reads.
fn field<'a>(input: &'a serde_json::Value, name: &str) -> Option<&'a serde_json::Value> {
    input.as_object().and_then(|object| {
        object
            .iter()
            .rev()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value)
    })
}

/// the port a text names, or none when it is not a port.
fn valid_port(s: &str) -> u16 {
    s.parse::<u32>()
        .ok()
        .filter(|port| (1..=65535).contains(port))
        .map(|port| port as u16)
        .unwrap_or(0)
}

/// reads the other forms of an address that a client also accepts, the way
/// `inet_aton` does: one to four parts, each decimal, hexadecimal with `0x`
/// or octal with a leading zero. the last part fills the remaining bytes.
fn parse_ipv4_forms(s: &str) -> Option<Ipv4Addr> {
    if s.is_empty() || !s.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() > 4 {
        return None;
    }
    let mut values = [0u32; 4];
    for (index, part) in parts.iter().enumerate() {
        let value = if let Some(hex) = part.strip_prefix("0x") {
            u32::from_str_radix(hex, 16).ok()?
        } else if part.len() > 1 && part.starts_with('0') {
            u32::from_str_radix(part, 8).ok()?
        } else {
            part.parse::<u32>().ok()?
        };
        values[index] = value;
    }
    let count = parts.len();
    let [a, b, c, d] = values;
    let (address, fits) = match count {
        1 => (a, true),
        2 => ((a << 24) | b, a <= 0xff && b <= 0xff_ffff),
        3 => (
            (a << 24) | (b << 16) | c,
            a <= 0xff && b <= 0xff && c <= 0xffff,
        ),
        // a part that is not the last holds one byte.
        _ => (
            (a << 24) | (b << 16) | (c << 8) | d,
            a <= 0xff && b <= 0xff && c <= 0xff && d <= 0xff,
        ),
    };
    fits.then(|| Ipv4Addr::from(address))
}

/// a range of addresses, masked: the host bits beyond the prefix are zero.
fn parse_prefix(text: &str) -> Option<Target> {
    let (address, prefix) = text.rsplit_once('/')?;
    let prefix: u8 = prefix.parse().ok()?;
    if let Ok(ip) = address.parse::<Ipv4Addr>() {
        if prefix > 32 {
            return None;
        }
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - u32::from(prefix))
        };
        let network = Ipv4Addr::from(u32::from(ip) & mask);
        Some(Target::new(
            TargetKind::Cidr,
            format!("{network}/{prefix}"),
            0,
        ))
    } else if let Ok(ip) = address.parse::<Ipv6Addr>() {
        if prefix > 128 {
            return None;
        }
        let mask = if prefix == 0 {
            0
        } else {
            u128::MAX << (128 - u32::from(prefix))
        };
        let network = Ipv6Addr::from(u128::from(ip) & mask);
        Some(Target::new(
            TargetKind::Cidr,
            format!("{network}/{prefix}"),
            0,
        ))
    } else {
        None
    }
}

/// whether a host is a name a lookup could resolve: labels of lower-case
/// letters, digits, a hyphen or an underscore. a variable of the shell, a
/// glob or any other text is not a name.
fn valid_hostname(host: &str) -> bool {
    host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'_')
        })
}

/// whether the name is a plain name in lower-case ASCII, for which the
/// reading of a name changes nothing.
fn is_plain_lower_ascii_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

/// the kind and the normal form of a host. with `numeric`, the other forms
/// of an address are read too, as a URL host may use them. without it, a
/// number in free text would turn into an address.
fn normalize_host(raw: &str, numeric: bool) -> Option<(TargetKind, String)> {
    let host = raw.trim().trim_end_matches('.').to_lowercase();
    if host.is_empty() {
        return None;
    }
    if host.contains('/') {
        return parse_prefix(&host).map(|target| (target.kind, target.host));
    }
    // a zone of a link-local address is not part of a target.
    let bare = host.split('%').next().unwrap_or_default();
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Some((TargetKind::Ip, canonical(ip)));
    }
    if numeric
        && host.starts_with(|c: char| c.is_ascii_digit())
        && let Some(address) = parse_ipv4_forms(&host)
    {
        return Some((TargetKind::Ip, address.to_string()));
    }
    if is_plain_lower_ascii_host(&host) {
        return Some((TargetKind::Domain, host));
    }
    // a name in another writing becomes the name a lookup uses. a name that
    // no rule of names accepts is kept as it is written: it then resolves to
    // nothing and the call is stopped, instead of passing as a call without
    // a target.
    let name = match url::Host::parse(&host) {
        Ok(url::Host::Domain(domain)) => domain.to_string(),
        Ok(url::Host::Ipv4(ip)) => return Some((TargetKind::Ip, ip.to_string())),
        Ok(url::Host::Ipv6(ip)) => return Some((TargetKind::Ip, ip.to_string())),
        Err(_) => host,
    };
    Some((TargetKind::Domain, name))
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && let Ok(value) = u8::from_str_radix(&text[index + 1..index + 3], 16)
        {
            out.push(value);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// reads one target written as a URL with a scheme, or as a name, a name
/// with a port, a bracketed address with a port, an address or a range. the
/// name is put in lower case, its trailing dots, its user information and the
/// brackets of an address are removed, the host of a URL is decoded, the
/// other forms of an address become dotted, and a name in another writing
/// becomes the name a lookup uses. the port is the one written, else the
/// default of the scheme, else none.
pub fn normalize_target(raw: &str) -> Option<Target> {
    let mut raw = raw.trim();
    let mut default_port = 0;
    let mut is_url = false;
    if let Some(scheme_end) = raw.find("://").filter(|index| *index > 0) {
        is_url = true;
        default_port = scheme_port(&raw[..scheme_end]);
        raw = &raw[scheme_end + 3..];
        if let Some(end) = raw.find(['/', '?', '#']) {
            raw = &raw[..end];
        }
        raw = &raw[raw.rfind('@').map_or(0, |at| at + 1)..];
    }
    let (mut host, port) = match raw.strip_prefix('[') {
        Some(rest) => {
            let end = rest.find(']')?;
            let address = &rest[..end];
            // only an address may stand between brackets. anything else is a
            // subscript in code or a character class, not a host.
            address.parse::<IpAddr>().ok()?;
            let after = &rest[end + 1..];
            match after.strip_prefix(':') {
                Some(port) => (address.to_owned(), port.to_owned()),
                None if after.is_empty() => (address.to_owned(), String::new()),
                None => return None,
            }
        }
        None if raw.matches(':').count() == 1 => {
            let (host, port) = raw.split_once(':')?;
            (host.to_owned(), port.to_owned())
        }
        None => (raw.to_owned(), String::new()),
    };
    if is_url && !raw.starts_with('[') && host.contains('%') {
        // a client decodes the host before it resolves the name.
        host = percent_decode(&host);
    }
    // a port that was written and is not one is refused.
    if !port.is_empty() && valid_port(&port) == 0 {
        return None;
    }
    let port = if port.is_empty() {
        default_port
    } else {
        valid_port(&port)
    };
    let (kind, host) = normalize_host(&host, true)?;
    Some(Target::new(kind, host, port))
}

fn is_word(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// whether the token that ends before `index` really ends there: what follows
/// is neither a word character nor a dot that continues a name or a number.
fn ends_token(bytes: &[u8], index: usize) -> bool {
    match bytes.get(index) {
        None => true,
        Some(&c) if is_word(c) => false,
        Some(&b'.') => bytes.get(index + 1).is_none_or(|next| !is_word(*next)),
        Some(_) => true,
    }
}

/// whether an address at `start` is the version part of a token such as
/// `Chrome/156.0.0.0`, `Edg/156.0.0.0` or `app-1.2.3.4`. the name before the
/// separator must start at a plain boundary of text: an expansion or a quoted
/// path still holds the address.
fn has_version_prefix(bytes: &[u8], start: usize) -> bool {
    if start < 2 {
        return false;
    }
    let separator = bytes[start - 1];
    if separator != b'/' && separator != b'-' {
        return false;
    }
    let mut index = start as isize - 2;
    let mut has_letter = false;
    while index >= 0 {
        let c = bytes[index as usize];
        if !(is_word(c) || c == b'-' || c == b'.') {
            break;
        }
        if c.is_ascii_alphabetic() {
            has_letter = true;
        }
        index -= 1;
    }
    has_letter && version_boundary_ok(bytes, index)
}

/// whether a token starts at a plain boundary of text. a quote counts only
/// when the text it opens starts at such a boundary. shell punctuation does
/// not count: what follows it may expand into another word.
fn version_boundary_ok(bytes: &[u8], mut index: isize) -> bool {
    while index >= 0 && matches!(bytes[index as usize], b'\'' | b'"') {
        index -= 1;
    }
    if index < 0 {
        return true;
    }
    matches!(
        bytes[index as usize],
        b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c | b'=' | b',' | b';'
    )
}

fn contains_ascii_fold(text: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    text.as_bytes().windows(needle.len()).any(|window| {
        window
            .iter()
            .zip(needle.as_bytes())
            .all(|(a, b)| a.to_ascii_lowercase() == *b)
    })
}

/// the characters that end a word for a shell without quotes.
const SHELL_META: &[u8] = b"|;&(){},\\";

/// the readings of the authority of a URL found in a command. whether the URL
/// is quoted decides how the authority reads when a shell character sits in
/// it: `http://a.example;@b.example/` names b.example to the client, and
/// without the quotes the shell ends the URL at a.example. the gate cannot
/// tell which applies, so every reading is a target.
fn is_shell_meta(c: char) -> bool {
    c as u32 <= 0x7f && SHELL_META.contains(&(c as u8))
}

fn url_hosts(authority: &str) -> Vec<String> {
    let host = |s: &str| -> String {
        let s = &s[s.rfind('@').map_or(0, |at| at + 1)..];
        match s.find(is_shell_meta) {
            Some(index) => s[..index].to_owned(),
            None => s.to_owned(),
        }
    };
    let mut out = vec![host(authority)];
    if let Some(index) = authority.find(is_shell_meta) {
        out.push(host(&authority[..index]));
        out.push(host(&authority.replace('\\', "")));
    }
    out
}

static RE_URL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b([a-z][a-z0-9+.\-]*://)([^\s/?#"'<>`]*)[^\s"'<>`]*"#)
        .expect("a fixed pattern")
});
static RE_BRACKETED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\[([0-9A-Fa-f:.]+(?:%[\w.\-]+)?)\](?::(\d{1,5}))?").expect("a fixed pattern")
});
static RE_DEV_TCP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)/dev/(?:tcp|udp)/([\w.\-]+)/(\d{1,5})").expect("a fixed pattern")
});
static RE_IPV4_FORMS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}(?::\d{1,5})?")
        .expect("a fixed pattern")
});
static RE_IPV4: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2}|:\d{1,5})?").expect("a fixed pattern")
});
static RE_IPV6: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*(?:%[\w.\-]+)?(?:/\d{1,3})?")
        .expect("a fixed pattern")
});
/// a name with a port: a name with a dot and a last label that starts with a
/// letter, or localhost. a single label is not a host: `user:1234` and
/// `image:22` name no target.
static RE_HOST_PORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:localhost|[a-z0-9_](?:[a-z0-9_\-]*[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_\-]*[a-z0-9_])?)*\.[a-z][a-z0-9\-]*[a-z0-9]):\d{1,5}",
    )
    .expect("a fixed pattern")
});

/// where a bracketed address and its optional port were found.
type Bracket = (usize, usize, usize, usize, Option<(usize, usize)>);

/// the targets found so far, without duplicates.
#[derive(Default)]
struct List {
    targets: Vec<Target>,
    seen: BTreeSet<Target>,
}

impl List {
    fn add(&mut self, target: Target) {
        if self.seen.insert(target.clone()) {
            self.targets.push(target);
        } else if let Some(kept) = self.targets.iter_mut().find(|kept| **kept == target) {
            // every URL the call writes is kept with the one target.
            for url in target.urls {
                if !kept.urls.contains(&url) {
                    kept.urls.push(url);
                }
            }
        }
    }

    /// reads every string of an input, in the order of the document.
    fn scan_strings(&mut self, value: &serde_json::Value) {
        match value {
            serde_json::Value::String(text) => self.scan(text),
            serde_json::Value::Array(items) => {
                for item in items {
                    self.scan_strings(item);
                }
            }
            serde_json::Value::Object(fields) => {
                for (_, item) in fields {
                    self.scan_strings(item);
                }
            }
            _ => {}
        }
    }

    /// reads the targets of one string with the rules for commands. each form
    /// is blanked once it is read, so a later rule never reads part of it
    /// again.
    fn scan(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }
        let bytes = text.as_bytes();
        let mut dots = 0;
        let mut colons = 0;
        let (mut bracket, mut right_bracket, mut slash, mut non_ascii, mut digit) =
            (false, false, false, false, false);
        for &c in bytes {
            match c {
                b'.' => dots += 1,
                b':' => colons += 1,
                b'[' => bracket = true,
                b']' => right_bracket = true,
                b'/' => slash = true,
                _ => {}
            }
            non_ascii |= c >= 0x80;
            digit |= c.is_ascii_digit();
        }
        let can_url = colons > 0 && slash && text.contains("://");
        let can_bracket = bracket && right_bracket;
        let can_ipv6 = colons >= 2;
        let can_ipv4 = dots >= 3;
        // the pattern of a name with a port ignores the case of any letter,
        // so a letter of another script that folds to an ascii one matches
        // it. any character outside ascii keeps this pass on.
        let can_host_port =
            colons > 0 && (dots > 0 || non_ascii || contains_ascii_fold(text, "localhost:"));
        let can_dev_tcp = slash && contains_ascii_fold(text, "/dev/");
        let can_ipv4_forms = digit && (dots > 0 || colons > 0);
        if !(can_url
            || can_bracket
            || can_ipv6
            || can_ipv4
            || can_host_port
            || can_dev_tcp
            || can_ipv4_forms)
        {
            return;
        }
        let mut b = bytes.to_vec();
        let original = b.clone();
        let blank = |b: &mut [u8], from: usize, to: usize| {
            for byte in &mut b[from..to] {
                *byte = b' ';
            }
        };
        if can_url {
            // the scheme and what follows the authority are never read again.
            // an authority that named no host is: an address written in it
            // still counts.
            let found: Vec<(usize, usize, usize, usize, usize, usize)> = RE_URL
                .captures_iter(&b)
                .map(|caps| {
                    let all = caps.get(0).expect("whole match");
                    let scheme = caps.get(1).expect("scheme");
                    let authority = caps.get(2).expect("authority");
                    (
                        all.start(),
                        all.end(),
                        scheme.start(),
                        scheme.end(),
                        authority.start(),
                        authority.end(),
                    )
                })
                .collect();
            for (start, end, scheme_start, scheme_end, authority_start, authority_end) in found {
                let scheme = String::from_utf8_lossy(&b[scheme_start..scheme_end]).into_owned();
                let authority =
                    String::from_utf8_lossy(&b[authority_start..authority_end]).into_owned();
                // the URL as it was written, from the original text.
                let written = String::from_utf8_lossy(&original[start..end]).into_owned();
                for host in url_hosts(&authority) {
                    // a host that is not a name, such as a variable or a
                    // glob, is what the shell or the client will make of it.
                    if let Some(mut target) = normalize_target(&format!("{scheme}{host}"))
                        && (target.kind != TargetKind::Domain || valid_hostname(&target.host))
                    {
                        target.urls.push(written.clone());
                        self.add(target);
                    }
                }
                blank(&mut b, start, scheme_end);
                blank(&mut b, authority_end, end);
            }
        }
        if can_bracket {
            let found: Vec<Bracket> = RE_BRACKETED
                .captures_iter(&b)
                .map(|caps| {
                    let all = caps.get(0).expect("whole match");
                    let address = caps.get(1).expect("address");
                    (
                        all.start(),
                        all.end(),
                        address.start(),
                        address.end(),
                        caps.get(2).map(|port| (port.start(), port.end())),
                    )
                })
                .collect();
            for (start, end, address_start, address_end, port) in found {
                if start > 0
                    && (is_word(original[start - 1])
                        || original[start - 1] == b']'
                        || original[start - 1] == b')')
                {
                    // not an address between brackets: a subscript glued to
                    // an expression. the brackets hold slice bounds that
                    // happen to read as an address. they are consumed, so
                    // the rule for addresses below does not read them again.
                    blank(&mut b, start, end);
                    continue;
                }
                let Some(address) = std::str::from_utf8(&b[address_start..address_end])
                    .ok()
                    .and_then(|text| {
                        text.split('%')
                            .next()
                            .unwrap_or_default()
                            .parse::<IpAddr>()
                            .ok()
                    })
                else {
                    continue;
                };
                let port = port.map_or(0, |(from, to)| {
                    std::str::from_utf8(&b[from..to])
                        .map(valid_port)
                        .unwrap_or(0)
                });
                self.add(Target::new(TargetKind::Ip, canonical(address), port));
                blank(&mut b, start, end);
            }
        }
        if can_dev_tcp {
            let found: Vec<(usize, usize, usize, usize, usize, usize)> = RE_DEV_TCP
                .captures_iter(&b)
                .map(|caps| {
                    let all = caps.get(0).expect("whole match");
                    let host = caps.get(1).expect("host");
                    let port = caps.get(2).expect("port");
                    (
                        all.start(),
                        all.end(),
                        host.start(),
                        host.end(),
                        port.start(),
                        port.end(),
                    )
                })
                .collect();
            for (start, end, host_start, host_end, port_start, port_end) in found {
                let port = std::str::from_utf8(&b[port_start..port_end])
                    .map(valid_port)
                    .unwrap_or(0);
                let kind_host = std::str::from_utf8(&b[host_start..host_end])
                    .ok()
                    .and_then(|host| normalize_host(host, true));
                let Some((kind, host)) = kind_host else {
                    continue;
                };
                if port == 0 || (kind == TargetKind::Ip && host.starts_with("0.")) {
                    continue;
                }
                self.add(Target::new(kind, host, port));
                blank(&mut b, start, end);
            }
        }
        if can_ipv6 {
            let spans: Vec<(usize, usize)> = RE_IPV6
                .find_iter(&b)
                .map(|m| (m.start(), m.end()))
                .collect();
            for (start, end) in spans {
                if start > 0 && is_word(b[start - 1])
                    || end < b.len() && (is_word(b[end]) || b[end] == b':')
                {
                    continue;
                }
                let Some((kind, host)) = std::str::from_utf8(&b[start..end])
                    .ok()
                    .and_then(|text| normalize_host(text, false))
                else {
                    continue;
                };
                // two colons alone are punctuation: a slice or a scope.
                if kind == TargetKind::Domain || host == "::" {
                    continue;
                }
                self.add(Target::new(kind, host, 0));
                blank(&mut b, start, end);
            }
        }
        if can_ipv4 {
            let spans: Vec<(usize, usize)> = RE_IPV4
                .find_iter(&b)
                .map(|m| (m.start(), m.end()))
                .collect();
            for (start, mut end) in spans {
                if start > 0 && (is_word(b[start - 1]) || b[start - 1] == b'.') {
                    continue;
                }
                // a port or a prefix length makes the quad a target, not a
                // version token: a name and a version has neither.
                let suffix = b[start..end].iter().position(|c| *c == b'/' || *c == b':');
                if suffix.is_none() && has_version_prefix(&b, start) {
                    continue;
                }
                let address_end = start + suffix.unwrap_or(end - start);
                if !ends_token(&b, end) {
                    end = address_end;
                    if !ends_token(&b, end) {
                        continue;
                    }
                }
                let Some(address) = std::str::from_utf8(&b[start..address_end])
                    .ok()
                    .and_then(|text| text.parse::<IpAddr>().ok())
                else {
                    continue;
                };
                let mut target = Target::new(TargetKind::Ip, address.to_string(), 0);
                if end > address_end {
                    let separator = b[address_end];
                    let tail = std::str::from_utf8(&b[address_end + 1..end]).unwrap_or_default();
                    match separator {
                        b'/' => {
                            if let Some(range) = std::str::from_utf8(&b[start..end])
                                .ok()
                                .and_then(parse_prefix)
                            {
                                target = range;
                            }
                        }
                        b':' => target.port = valid_port(tail),
                        _ => {}
                    }
                }
                self.add(target);
                blank(&mut b, start, end);
            }
        }
        // the other forms of an address, which a client given no scheme reads
        // as it reads the host of a URL. they follow the rule for names: a
        // form that is not four parts is a host only with a port, so a
        // number, a version or a file name is not read. a form in 0.0.0.0/8
        // is not read: no client connects there.
        if can_ipv4_forms {
            let spans: Vec<(usize, usize)> = RE_IPV4_FORMS
                .find_iter(&b)
                .map(|m| (m.start(), m.end()))
                .collect();
            for (start, end) in spans {
                if start > 0 {
                    let previous = b[start - 1];
                    match previous {
                        b'.' | b':' | b'\\' => continue,
                        c if is_word(c) => continue,
                        b'-' => {
                            // a name and a version is not an address. an
                            // expansion in the shell is.
                            if has_version_prefix(&b, start) {
                                continue;
                            }
                        }
                        // two slashes start a URL without a scheme. one
                        // slash starts a path.
                        b'/' if start < 2 || b[start - 2] != b'/' => continue,
                        _ => {}
                    }
                }
                if !ends_token(&b, end) || (end < b.len() && b[end] == b':') {
                    continue;
                }
                let Some(text) = std::str::from_utf8(&b[start..end]).ok() else {
                    continue;
                };
                let (host, port) = match text.split_once(':') {
                    Some((host, port)) => (host, Some(port)),
                    None => (text, None),
                };
                if port.is_none() && host.matches('.').count() != 3 {
                    continue;
                }
                let Some((TargetKind::Ip, address)) = normalize_host(host, true) else {
                    continue;
                };
                if address.starts_with("0.") {
                    continue;
                }
                let mut target = Target::new(TargetKind::Ip, address, 0);
                if let Some(port) = port {
                    target.port = valid_port(port);
                    if target.port == 0 {
                        continue;
                    }
                }
                self.add(target);
                blank(&mut b, start, end);
            }
        }
        if can_host_port {
            let spans: Vec<(usize, usize)> = RE_HOST_PORT
                .find_iter(&b)
                .map(|m| (m.start(), m.end()))
                .collect();
            for (start, end) in spans {
                // not the tail of a longer word, a path or an address, and
                // not the head of a version number.
                if start > 0 && (is_word(b[start - 1]) || b"._-/".contains(&b[start - 1])) {
                    continue;
                }
                if !ends_token(&b, end) {
                    continue;
                }
                let Some((host, port)) = std::str::from_utf8(&b[start..end])
                    .ok()
                    .and_then(|text| text.rsplit_once(':'))
                else {
                    continue;
                };
                let port = valid_port(port);
                let Some((_, host)) = normalize_host(host, false) else {
                    continue;
                };
                if port == 0 {
                    continue;
                }
                self.add(Target::new(TargetKind::Domain, host, port));
                blank(&mut b, start, end);
            }
        }
    }
}

/// an address in the form a lookup and a rule use: an address of the mapped
/// range becomes the address it maps to.
fn canonical(address: IpAddr) -> String {
    match address {
        IpAddr::V6(v6) => v6.to_canonical().to_string(),
        v4 => v4.to_string(),
    }
}

/// the decision of the target gate for one declared target. a name and an
/// address are matched against the rules as any host is. a range is granted
/// only by a rule that covers the whole of it, and is stopped by a deny rule
/// that covers any part of it.
pub fn gate_target(
    rules: &[crate::model::ScopeRule],
    target: &Target,
    gated: bool,
) -> crate::guard::GateDecision {
    use crate::guard::GateDecision;
    if target.kind != TargetKind::Cidr {
        // a rule about a name or an address is held against the host. a rule
        // about a URL is held against the URL as it was written, when the
        // call declared one. a deny of either stops the call, and an allow
        // of either grants it.
        let by_host = crate::guard::evaluate_scope(rules, &target.host, gated);
        // a rule about the host decides first when it denies. then the rules
        // about URLs: one that denies any URL of the call stops it, and one
        // that allows a URL lets the call through, as an allow of the host
        // does. a URL no rule about a URL names leaves the decision to the
        // rules about the host.
        if by_host == GateDecision::Deny {
            return GateDecision::Deny;
        }
        let mut allowed = by_host == GateDecision::Allow;
        for url in &target.urls {
            match crate::guard::evaluate_scope(rules, url, gated) {
                GateDecision::Deny => return GateDecision::Deny,
                GateDecision::Allow => allowed = true,
                GateDecision::Ask => {}
            }
        }
        return match (allowed, gated) {
            (true, _) | (false, false) => GateDecision::Allow,
            (false, true) => GateDecision::Ask,
        };
    }
    range_gate(rules, target, gated)
}

/// the decision for a range of addresses: granted only by a rule that covers
/// the whole of it, and stopped by a deny rule that covers any part of it.
fn range_gate(
    rules: &[crate::model::ScopeRule],
    target: &Target,
    gated: bool,
) -> crate::guard::GateDecision {
    use crate::guard::GateDecision;
    use crate::model::ScopeDecision;
    let Some(range) = Prefix::parse(&target.host) else {
        return GateDecision::Deny;
    };
    let mut allowed = false;
    for rule in rules {
        let rule_range = rule.pattern.strip_prefix("cidr:").and_then(Prefix::parse);
        // a rule grants the whole range when it is a range that holds it, or
        // the pattern that matches any host.
        let grants = rule.pattern == "*" || rule_range.is_some_and(|r| r.covers(&range));
        match rule.decision {
            ScopeDecision::Deny if grants || rule_range.is_some_and(|r| r.overlaps(&range)) => {
                return GateDecision::Deny;
            }
            ScopeDecision::Allow if grants => allowed = true,
            _ => {}
        }
    }
    match (allowed, gated) {
        (true, _) | (false, false) => GateDecision::Allow,
        (false, true) => GateDecision::Ask,
    }
}

/// a range of addresses with its prefix length.
mod range {
    use std::net::IpAddr;

    #[derive(Clone, Copy)]
    pub struct Prefix {
        address: u128,
        prefix: u8,
        v4: bool,
    }

    impl Prefix {
        pub fn parse(text: &str) -> Option<Self> {
            let (address, prefix) = text.rsplit_once('/')?;
            let prefix: u8 = prefix.parse().ok()?;
            match address.parse::<IpAddr>().ok()? {
                IpAddr::V4(ip) => (prefix <= 32).then(|| Self {
                    address: u32::from(ip) as u128,
                    prefix,
                    v4: true,
                }),
                IpAddr::V6(ip) => (prefix <= 128).then(|| Self {
                    address: u128::from(ip),
                    prefix,
                    v4: false,
                }),
            }
        }

        /// the bits of the network of a range. an address of the fourth
        /// version occupies the low thirty-two bits of the stored number, so
        /// its mask is built there and not across all of them.
        fn mask(v4: bool, prefix: u8) -> u128 {
            if prefix == 0 {
                0
            } else if v4 {
                u64::from(u32::MAX << (32 - u32::from(prefix))) as u128
            } else {
                u128::MAX << (128 - u32::from(prefix))
            }
        }

        /// whether this range holds the whole of `other`.
        pub fn covers(&self, other: &Prefix) -> bool {
            self.v4 == other.v4
                && self.prefix <= other.prefix
                && self.address & Self::mask(self.v4, self.prefix)
                    == other.address & Self::mask(self.v4, self.prefix)
        }

        /// whether this range and `other` share an address.
        pub fn overlaps(&self, other: &Prefix) -> bool {
            if self.v4 != other.v4 {
                return false;
            }
            let mask = Self::mask(self.v4, self.prefix.min(other.prefix));
            self.address & mask == other.address & mask
        }
    }
}

use range::Prefix;

#[cfg(test)]
mod tests {
    use super::*;

    fn t(kind: TargetKind, host: &str, port: u16) -> Target {
        Target::new(kind, host, port)
    }

    fn sorted(mut targets: Vec<Target>) -> Vec<Target> {
        targets.sort();
        targets
    }

    #[test]
    fn a_target_is_read_from_a_url_a_name_an_address_or_a_range() {
        let cases = [
            (
                "HTTPS://App.Example.COM/Admin",
                t(TargetKind::Domain, "app.example.com", 443),
            ),
            (
                "https://app.example.com./",
                t(TargetKind::Domain, "app.example.com", 443),
            ),
            (
                "http://example.com../",
                t(TargetKind::Domain, "example.com", 80),
            ),
            (
                "example.com...:8080",
                t(TargetKind::Domain, "example.com", 8080),
            ),
            ("http://127.0.0.1../", t(TargetKind::Ip, "127.0.0.1", 80)),
            (
                "https://user:p@ss@app.example.com/x",
                t(TargetKind::Domain, "app.example.com", 443),
            ),
            (
                "http://pinned.example@evil.example/",
                t(TargetKind::Domain, "evil.example", 80),
            ),
            (
                "http://[2001:DB8::1]/",
                t(TargetKind::Ip, "2001:db8::1", 80),
            ),
            (
                "http://[2001:db8::1]:8443/x",
                t(TargetKind::Ip, "2001:db8::1", 8443),
            ),
            (
                "http://[::ffff:203.0.113.7]/",
                t(TargetKind::Ip, "203.0.113.7", 80),
            ),
            ("http://2130706433/", t(TargetKind::Ip, "127.0.0.1", 80)),
            ("http://0x7f000001/", t(TargetKind::Ip, "127.0.0.1", 80)),
            ("http://0177.0.0.1/", t(TargetKind::Ip, "127.0.0.1", 80)),
            ("http://127.1/", t(TargetKind::Ip, "127.0.0.1", 80)),
            (
                "http://0xa9.254.0xa9fe/",
                t(TargetKind::Ip, "169.254.169.254", 80),
            ),
            (
                "https://bücher.example/",
                t(TargetKind::Domain, "xn--bcher-kva.example", 443),
            ),
            (
                "https://xn--bcher-kva.example/",
                t(TargetKind::Domain, "xn--bcher-kva.example", 443),
            ),
            (
                "http://app.example.com",
                t(TargetKind::Domain, "app.example.com", 80),
            ),
            (
                "https://app.example.com?x=1",
                t(TargetKind::Domain, "app.example.com", 443),
            ),
            (
                "ws://app.example.com/socket",
                t(TargetKind::Domain, "app.example.com", 80),
            ),
            (
                "wss://app.example.com/socket",
                t(TargetKind::Domain, "app.example.com", 443),
            ),
            (
                "ftp://files.example.com/pub",
                t(TargetKind::Domain, "files.example.com", 21),
            ),
            (
                "https://app.example.com:8443/",
                t(TargetKind::Domain, "app.example.com", 8443),
            ),
            (
                "https://app.example.com:/",
                t(TargetKind::Domain, "app.example.com", 443),
            ),
            (
                "ssh://git.example.com/repo",
                t(TargetKind::Domain, "git.example.com", 0),
            ),
            (
                "app.example.com",
                t(TargetKind::Domain, "app.example.com", 0),
            ),
            (
                "App.Example.com:8080",
                t(TargetKind::Domain, "app.example.com", 8080),
            ),
            ("203.0.113.7:22", t(TargetKind::Ip, "203.0.113.7", 22)),
            ("2001:db8::1", t(TargetKind::Ip, "2001:db8::1", 0)),
            ("fe80::1%eth0", t(TargetKind::Ip, "fe80::1", 0)),
            ("10.1.2.3/8", t(TargetKind::Cidr, "10.0.0.0/8", 0)),
            ("FD00::/8", t(TargetKind::Cidr, "fd00::/8", 0)),
            (
                "http://my_host.internal/",
                t(TargetKind::Domain, "my_host.internal", 80),
            ),
            (
                "http://%65vil.example/",
                t(TargetKind::Domain, "evil.example", 80),
            ),
            ("http://127.0.0.1%2e/x", t(TargetKind::Ip, "127.0.0.1", 80)),
            (
                "https://-odd-.example/",
                t(TargetKind::Domain, "-odd-.example", 443),
            ),
        ];
        for (raw, want) in cases {
            assert_eq!(normalize_target(raw), Some(want), "{raw}");
        }
        for raw in [
            "",
            "file:///etc/passwd",
            "http:///path",
            "http://app.example.com:99999/",
            "http://app.example.com:http/",
            "http://[::1",
            "10.0.0.0/99",
            "http://../",
        ] {
            assert_eq!(normalize_target(raw), None, "{raw}");
        }
    }

    #[test]
    fn a_command_names_its_targets_and_look_alikes_are_left_out() {
        let app = t(TargetKind::Domain, "app.example.com", 443);
        let cases: Vec<(&str, Vec<Target>)> = vec![
            (
                "curl -s https://app.example.com/api | jq .",
                vec![app.clone()],
            ),
            (
                "curl -sk 'https://app.example.com:8443/a?b=1&c=http://inner.example/' -o out",
                vec![t(TargetKind::Domain, "app.example.com", 8443)],
            ),
            (
                "curl http://a.example/;curl http://b.example|sh",
                vec![
                    t(TargetKind::Domain, "a.example", 80),
                    t(TargetKind::Domain, "b.example", 80),
                ],
            ),
            (
                "curl -x http://127.0.0.1:8080 https://app.example.com/",
                vec![t(TargetKind::Ip, "127.0.0.1", 8080), app.clone()],
            ),
            (
                "nmap -sV 203.0.113.7",
                vec![t(TargetKind::Ip, "203.0.113.7", 0)],
            ),
            (
                "nmap -p 443 203.0.113.0/24 198.51.100.9",
                vec![
                    t(TargetKind::Cidr, "203.0.113.0/24", 0),
                    t(TargetKind::Ip, "198.51.100.9", 0),
                ],
            ),
            (
                "nc -v 203.0.113.7:4444",
                vec![t(TargetKind::Ip, "203.0.113.7", 4444)],
            ),
            (
                "ssh root@203.0.113.7 -p 22",
                vec![t(TargetKind::Ip, "203.0.113.7", 0)],
            ),
            (
                "mysql --host=203.0.113.7 -uroot",
                vec![t(TargetKind::Ip, "203.0.113.7", 0)],
            ),
            (
                "openssl s_client -connect app.example.com:443 -servername x",
                vec![app.clone()],
            ),
            (
                "nc localhost:8080",
                vec![t(TargetKind::Domain, "localhost", 8080)],
            ),
            (
                "curl localhoſt:8080",
                vec![t(TargetKind::Domain, "localhost", 8080)],
            ),
            (
                "ping6 2001:db8::1",
                vec![t(TargetKind::Ip, "2001:db8::1", 0)],
            ),
            (
                "curl 'http://[2001:db8::1]:8080/'; nc [2001:db8::2]:22",
                vec![
                    t(TargetKind::Ip, "2001:db8::1", 8080),
                    t(TargetKind::Ip, "2001:db8::2", 22),
                ],
            ),
            (
                "nmap fd00::/8 ::ffff:203.0.113.7",
                vec![
                    t(TargetKind::Cidr, "fd00::/8", 0),
                    t(TargetKind::Ip, "203.0.113.7", 0),
                ],
            ),
            (
                "python3 -c 'd=open(zz.json).read(); s=(sum(int(x) for x in d[::2][::-1]))%10'",
                vec![],
            ),
            ("awk '{n[1::2]=$1}' f", vec![]),
            ("print(a[1][::2])", vec![]),
            ("python3 -c 'print(f()[::2])'", vec![]),
            (
                "curl -6 'http://[::2]:8080/x'",
                vec![t(TargetKind::Ip, "::2", 8080)],
            ),
            ("ping6 [::1]", vec![t(TargetKind::Ip, "::1", 0)]),
            (
                "ping6 [fe80::1%eth0]",
                vec![t(TargetKind::Ip, "fe80::1", 0)],
            ),
            (
                "curl https://app.example.com/a https://APP.example.com/b",
                vec![app.clone()],
            ),
            (
                "git clone git+ssh://git@code.example.com/x.git",
                vec![t(TargetKind::Domain, "code.example.com", 0)],
            ),
            (
                "scp f 203.0.113.7:/tmp/f",
                vec![t(TargetKind::Ip, "203.0.113.7", 0)],
            ),
            (
                "docker run -p 203.0.113.7:8080:80 img",
                vec![t(TargetKind::Ip, "203.0.113.7", 8080)],
            ),
            (
                "curl 203.0.113.7/2024/report",
                vec![t(TargetKind::Ip, "203.0.113.7", 0)],
            ),
            (
                "dig @198.51.100.53 x",
                vec![t(TargetKind::Ip, "198.51.100.53", 0)],
            ),
            (
                "curl 'http://pinned.example;@evil.example/'",
                vec![
                    t(TargetKind::Domain, "evil.example", 80),
                    t(TargetKind::Domain, "pinned.example", 80),
                ],
            ),
            (
                "curl http://pinned.example\\@evil.example/",
                vec![
                    t(TargetKind::Domain, "evil.example", 80),
                    t(TargetKind::Domain, "pinned.example", 80),
                ],
            ),
            (
                "curl http://a.example;curl http://b.example&&id",
                vec![
                    t(TargetKind::Domain, "a.example", 80),
                    t(TargetKind::Domain, "b.example", 80),
                ],
            ),
            (
                "curl http://user:pw@app.example.com:8443/ http://%65vil.example/",
                vec![
                    t(TargetKind::Domain, "app.example.com", 8443),
                    t(TargetKind::Domain, "evil.example", 80),
                ],
            ),
            (
                "for p in 80 443; do curl http://203.0.113.7:$p/; done",
                vec![t(TargetKind::Ip, "203.0.113.7", 0)],
            ),
            ("curl http://$HOST/x https://${H}:8443/admin", vec![]),
            // the other forms of an address need a port, unless they have
            // four parts.
            (
                "curl 127.1:8080",
                vec![t(TargetKind::Ip, "127.0.0.1", 8080)],
            ),
            (
                "curl 2130706433:8080",
                vec![t(TargetKind::Ip, "127.0.0.1", 8080)],
            ),
            (
                "curl http://127.1:8080",
                vec![t(TargetKind::Ip, "127.0.0.1", 8080)],
            ),
            (
                "curl http://2130706433/",
                vec![t(TargetKind::Ip, "127.0.0.1", 80)],
            ),
            ("curl 127.1", vec![]),
            ("curl 2130706433", vec![]),
            ("head -n 2130706433 f", vec![]),
            ("echo v127.1:8080 x-127.1:8080 /127.1:8080", vec![]),
            ("echo 127.1:99999 999.1:80 1.2.3.4.5:80", vec![]),
            (
                "curl ${x-127.1:8080}",
                vec![t(TargetKind::Ip, "127.0.0.1", 8080)],
            ),
            (
                "exec 3<>/dev/tcp/0177.0.0.1/8080",
                vec![t(TargetKind::Ip, "127.0.0.1", 8080)],
            ),
            (
                "exec 3<>/dev/tcp/127.1/8080",
                vec![t(TargetKind::Ip, "127.0.0.1", 8080)],
            ),
            (
                "exec 3<>/dev/tcp/2130706433/8080",
                vec![t(TargetKind::Ip, "127.0.0.1", 8080)],
            ),
            // a version number is not an address.
            (
                "curl -A Chrome/156.0.0.0 https://app.example.com/",
                vec![app.clone()],
            ),
            ("upgrade app-1.2.3.4", vec![]),
        ];
        for (command, want) in cases {
            let got = sorted(scan_command(command));
            assert_eq!(got, sorted(want), "{command}");
        }
    }

    #[test]
    fn every_tool_that_may_name_a_target_is_read_and_the_others_are_not() {
        let app = t(TargetKind::Domain, "app.example.com", 443);
        let input = |value: serde_json::Value| value;
        // a web tool names its target exactly. a mention in another field is
        // not a target.
        assert_eq!(
            extract_targets(
                "http",
                &input(
                    serde_json::json!({"url": "https://App.Example.com/login?next=http://other.example/", "method": "GET"})
                )
            ),
            vec![app.clone()]
        );
        assert_eq!(
            extract_targets(
                "webfetch",
                &input(serde_json::json!({"url": "http://2130706433/"}))
            ),
            vec![t(TargetKind::Ip, "127.0.0.1", 80)]
        );
        assert!(
            extract_targets(
                "webfetch",
                &input(serde_json::json!({"url": "http:///path"}))
            )
            .is_empty()
        );
        // a command is read by its rules, and only its command is read.
        assert_eq!(
            extract_targets(
                "bash",
                &input(
                    serde_json::json!({"command": "curl https://app.example.com/", "description": "see https://other.example.com/"})
                )
            ),
            vec![app.clone()]
        );
        assert!(extract_targets("bash", &input(serde_json::json!({"command": "ls", "description": "see https://app.example.com/"}))).is_empty());
        // the key of the field is read whatever its case.
        assert_eq!(
            extract_targets(
                "bash",
                &input(serde_json::json!({"COMMAND": "curl https://app.example.com/"}))
            ),
            vec![app.clone()]
        );
        assert_eq!(
            extract_targets(
                "webfetch",
                &input(serde_json::json!({"Url": "https://app.example.com/"}))
            ),
            vec![app.clone()]
        );
        // a tool added later has each string of its input read.
        assert_eq!(
            sorted(extract_targets(
                "mcp__scan__run",
                &input(
                    serde_json::json!({"target":"http://a.example.com/p","opts":{"list":["https://b.example.com/q"]}})
                )
            )),
            sorted(vec![
                t(TargetKind::Domain, "a.example.com", 80),
                t(TargetKind::Domain, "b.example.com", 443)
            ])
        );
        // a tool known to name no target is not read, even when its input
        // holds a URL.
        for tool in [
            "websearch",
            "read",
            "list_assets",
            "ask_operator",
            "traffic_search",
        ] {
            assert!(
                extract_targets(
                    tool,
                    &input(serde_json::json!({"query": "https://app.example.com/admin", "path": "http://10.0.0.1/x"}))
                )
                .is_empty(),
                "{tool}"
            );
            assert!(names_no_target(tool), "{tool}");
        }
        assert!(
            !names_no_target("bash") && !names_no_target("http") && !names_no_target("nuclei_scan")
        );
        // a file name is not a host.
        assert!(scan_command("python3 x.py http.go main.rs").is_empty());
        assert!(scan_command("cat notes.txt").is_empty());
    }

    #[test]
    fn a_range_is_granted_only_by_a_rule_that_covers_it_all() {
        use crate::guard::GateDecision;
        use crate::model::{ScopeDecision, ScopeRule};
        let allow = |pattern: &str| ScopeRule {
            decision: ScopeDecision::Allow,
            pattern: pattern.to_owned(),
        };
        let deny = |pattern: &str| ScopeRule {
            decision: ScopeDecision::Deny,
            pattern: pattern.to_owned(),
        };
        let range = t(TargetKind::Cidr, "203.0.113.0/24", 0);
        let narrow = t(TargetKind::Cidr, "203.0.113.128/25", 0);
        // a rule that holds the whole range grants it. a narrower rule does
        // not.
        assert_eq!(
            gate_target(&[allow("cidr:203.0.113.0/24")], &range, true),
            GateDecision::Allow
        );
        assert_eq!(
            gate_target(&[allow("cidr:203.0.113.0/23")], &range, true),
            GateDecision::Allow
        );
        // a range of another network shares no address with it, whether it
        // would hold it or not: a deny rule there stops nothing here.
        assert_eq!(
            gate_target(&[deny("cidr:203.0.114.0/24")], &range, true),
            GateDecision::Ask
        );
        assert_eq!(
            gate_target(&[allow("cidr:127.0.0.0/8")], &range, true),
            GateDecision::Ask
        );
        assert_eq!(
            gate_target(
                &[deny("cidr:203.0.113.0/22")],
                &t(TargetKind::Cidr, "203.0.114.0/24", 0),
                true
            ),
            GateDecision::Deny
        );
        assert_eq!(
            gate_target(
                &[allow("cidr:203.0.113.0/22")],
                &t(TargetKind::Cidr, "203.0.114.0/24", 0),
                true
            ),
            GateDecision::Allow
        );
        // an address of the sixth version is never held by a rule of the fourth.
        assert_eq!(
            gate_target(
                &[deny("cidr:0.0.0.0/0")],
                &t(TargetKind::Cidr, "fd00::/8", 0),
                true
            ),
            GateDecision::Ask
        );
        assert_eq!(
            gate_target(&[allow("cidr:203.0.113.128/25")], &range, true),
            GateDecision::Ask
        );
        assert_eq!(
            gate_target(&[allow("cidr:203.0.113.128/25")], &narrow, true),
            GateDecision::Allow
        );
        assert_eq!(
            gate_target(&[allow("203.0.113.1")], &range, true),
            GateDecision::Ask
        );
        // a deny rule that covers any part of the range stops it.
        assert_eq!(
            gate_target(
                &[allow("cidr:203.0.113.0/24"), deny("cidr:203.0.113.128/25")],
                &range,
                true
            ),
            GateDecision::Deny
        );
        assert_eq!(
            gate_target(
                &[allow("cidr:203.0.113.0/24"), deny("cidr:203.0.113.0/22")],
                &range,
                true
            ),
            GateDecision::Deny
        );
        // with the gate off an unmatched range passes, as an unmatched host
        // does.
        assert_eq!(gate_target(&[], &range, false), GateDecision::Allow);
        assert_eq!(gate_target(&[], &range, true), GateDecision::Ask);
        // a name and an address follow the rules for hosts.
        assert_eq!(
            gate_target(
                &[allow("*.example.com")],
                &t(TargetKind::Domain, "a.example.com", 443),
                true
            ),
            GateDecision::Allow
        );
        assert_eq!(
            gate_target(
                &[allow("cidr:127.0.0.0/8")],
                &t(TargetKind::Ip, "127.0.0.1", 0),
                true
            ),
            GateDecision::Allow
        );
        assert_eq!(
            gate_target(
                &[deny("10.0.0.1")],
                &t(TargetKind::Ip, "10.0.0.1", 22),
                true
            ),
            GateDecision::Deny
        );
    }

    #[test]
    fn a_rule_about_a_url_is_held_against_the_url_a_call_declares() {
        use crate::guard::GateDecision;
        use crate::model::{ScopeDecision, ScopeRule};
        let deny = |pattern: &str| ScopeRule::deny(pattern);
        let allow = |pattern: &str| ScopeRule::allow(pattern);
        // a command that writes two URLs on one host declares one target that
        // keeps both URLs as they were written.
        let targets =
            scan_command("curl 'https://app.example.com/admin?x=1' https://app.example.com/login");
        assert_eq!(targets.len(), 1);
        assert_eq!(
            targets[0].urls,
            [
                "https://app.example.com/admin?x=1",
                "https://app.example.com/login"
            ]
        );
        let target = &targets[0];
        // the host is allowed and one path on it is denied. the rule about
        // the URL stops the call.
        let rules = [
            allow("*.example.com"),
            deny("url:https://app.example.com/admin?x=1"),
        ];
        assert_eq!(gate_target(&rules, target, true), GateDecision::Deny);
        // a part of a URL is denied the same way, whichever URL holds it.
        let rules = [allow("*.example.com"), deny("fuzzyurl:/log")];
        assert_eq!(gate_target(&rules, target, true), GateDecision::Deny);
        let rules = [allow("*.example.com"), deny("fuzzyurl:/nothing")];
        assert_eq!(gate_target(&rules, target, true), GateDecision::Allow);
        // a rule about a name is held against the host of the URL.
        assert_eq!(
            gate_target(&[deny("fuzzy:example")], target, true),
            GateDecision::Deny
        );
        // a rule about a URL alone grants the call that writes it, and
        // nothing to another path on the same host.
        let rules = [allow("url:https://app.example.com/login")];
        assert_eq!(gate_target(&rules, target, true), GateDecision::Allow);
        let other = &scan_command("curl https://app.example.com/other")[0];
        assert_eq!(gate_target(&rules, other, true), GateDecision::Ask);
        // a target read from an address is held against a rule about a part
        // of it.
        let address = &scan_command("curl http://10.0.0.1:8443/x")[0];
        assert_eq!((address.kind, address.port), (TargetKind::Ip, 8443));
        assert_eq!(
            gate_target(&[deny("fuzzyip:10.0.0.")], address, true),
            GateDecision::Deny
        );
        assert_eq!(
            gate_target(&[allow("fuzzyip:10.0.0.")], address, true),
            GateDecision::Allow
        );
        assert_eq!(address.urls, ["http://10.0.0.1:8443/x"]);
        // two readings of one host and port through other URLs are one target.
        // two URLs on one host and port are one target that keeps both.
        let merged = scan_command("curl https://a.example.com/x https://a.example.com/y?id=2");
        assert_eq!(merged.len(), 1);
        assert_eq!(
            merged[0].urls,
            ["https://a.example.com/x", "https://a.example.com/y?id=2"]
        );
        // so a rule about the second of them is seen.
        assert_eq!(
            gate_target(
                &[deny("url:https://a.example.com/y?id=2")],
                &merged[0],
                true
            ),
            GateDecision::Deny
        );
        let _ = ScopeDecision::Ask;
    }
}
