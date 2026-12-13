#![forbid(unsafe_code)]

use crate::model::{Approval, Id, ScopeDecision, ScopeRule, Task};
use rand::RngCore;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use thiserror::Error;
use url::Url;
use uuid::Uuid;

pub fn scope_host(target: &str) -> Option<String> {
    let trimmed = target.trim().trim_end_matches('.').to_lowercase();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(url) = Url::parse(&trimmed) {
        if let Some(host) = url.host_str() {
            return Some(host.trim_matches(['[', ']']).to_lowercase());
        }
        // a URL without a host names no host. an address of the sixth version
        // written without brackets reads as a scheme and is read below.
        if trimmed.parse::<IpAddr>().is_err() {
            return None;
        }
    }
    let authority = trimmed
        .split('/')
        .next()
        .unwrap_or_default()
        .rsplit('@')
        .next()
        .unwrap_or_default();
    if authority.parse::<IpAddr>().is_ok() {
        return Some(authority.to_owned());
    }
    if let Some(host) = authority
        .strip_prefix('[')
        .and_then(|h| h.split(']').next())
    {
        return Some(host.to_owned());
    }
    Some(authority.split(':').next().unwrap_or(authority).to_owned())
}

fn ipv4_in_cidr(ip: Ipv4Addr, network: Ipv4Addr, prefix: u8) -> bool {
    let prefix = prefix.min(32);
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    (u32::from(ip) & mask) == (u32::from(network) & mask)
}

/// the kind of a scope pattern.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PatternKind {
    /// `*`: any host.
    Any,
    /// a host or an address, exactly.
    Host,
    /// `*.example.com`: the host and its subdomains, on a label boundary.
    Suffix,
    /// `cidr:network/prefix`: a range of addresses.
    Cidr,
    /// `fuzzy:text`: a part of a name.
    FuzzyDomain,
    /// `fuzzyip:text`: a part of an address.
    FuzzyIp,
    /// `url:https://host/path`: a URL, exactly as written.
    Url,
    /// `fuzzyurl:text`: a part of a URL.
    FuzzyUrl,
}

impl PatternKind {
    /// how specific the kind is. when several rules match, the most specific
    /// one names the reason.
    pub fn rank(self) -> u8 {
        match self {
            Self::Any => 0,
            Self::FuzzyDomain | Self::FuzzyIp | Self::FuzzyUrl => 1,
            Self::Cidr => 2,
            Self::Suffix => 3,
            Self::Host | Self::Url => 4,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Any => "any host",
            Self::Host => "host",
            Self::Suffix => "domain suffix",
            Self::Cidr => "address range",
            Self::FuzzyDomain => "part of a name",
            Self::FuzzyIp => "part of an address",
            Self::Url => "url",
            Self::FuzzyUrl => "part of a url",
        }
    }
}

/// the kind of a pattern, read from its writing.
pub fn pattern_kind(pattern: &str) -> PatternKind {
    let pattern = pattern.trim();
    if pattern == "*" {
        PatternKind::Any
    } else if pattern.starts_with("*.") {
        PatternKind::Suffix
    } else if pattern.starts_with("cidr:") {
        PatternKind::Cidr
    } else if pattern.starts_with("fuzzyip:") {
        PatternKind::FuzzyIp
    } else if pattern.starts_with("fuzzy:") {
        PatternKind::FuzzyDomain
    } else if pattern.starts_with("fuzzyurl:") {
        PatternKind::FuzzyUrl
    } else if pattern.starts_with("url:") {
        PatternKind::Url
    } else {
        PatternKind::Host
    }
}

fn is_shell_free(text: &str) -> bool {
    text.chars().all(|c| !c.is_whitespace() && !c.is_control())
}

/// the name in the form a lookup uses: trimmed, in lower case, without its
/// trailing dot, and in ASCII where it has another writing. `None` when
/// nothing is left.
fn canonical_name(text: &str) -> String {
    let name = text.trim().trim_end_matches('.').to_lowercase();
    match url::Host::parse(&name) {
        Ok(url::Host::Domain(domain)) => domain.to_string(),
        _ => name,
    }
}

/// reads a name a rule is about: it must be a name with at least two labels.
/// it refuses an address, a single label, a wildcard or a URL character, an
/// empty label, whitespace, and a name in another writing that has no single
/// form.
fn valid_rule_name(text: &str) -> Result<String, String> {
    if !is_shell_free(text) {
        return Err("contains whitespace or a control character".to_owned());
    }
    let name = canonical_name(text);
    if name.is_empty() {
        return Err("is empty".to_owned());
    }
    if name.parse::<IpAddr>().is_ok() {
        return Err("is an address: write the address itself or cidr:network/prefix".to_owned());
    }
    let labels: Vec<&str> = name.split('.').collect();
    if labels.iter().any(|label| label.is_empty()) {
        return Err("has an empty label".to_owned());
    }
    // a single label would match nothing as a name. localhost is the one
    // name of a single label that a host really has.
    if labels.len() < 2 && name != "localhost" {
        return Err("is a single label, not a name such as example.com".to_owned());
    }
    if labels
        .last()
        .is_some_and(|label| label.chars().all(|c| c.is_ascii_digit()))
    {
        return Err(
            "looks like an address: write the address itself or cidr:network/prefix".to_owned(),
        );
    }
    if name.contains(['*', '/', ':']) {
        return Err(
            "contains a wildcard or a URL character (*, / or :). write a host such as example.com, or url:https://host/path for a URL"
                .to_owned(),
        );
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_' | '.'))
    {
        return Err("holds a character that is no part of a name".to_owned());
    }
    // a name in another writing that could not be mapped has no single form.
    if url::Host::parse(&name).is_err() && !name.is_ascii() {
        return Err("is not a valid internationalized name".to_owned());
    }
    Ok(name)
}

fn canonical_address(text: &str) -> Option<String> {
    let bare = text.trim().split('%').next().unwrap_or_default();
    bare.parse::<IpAddr>().ok().map(|ip| match ip {
        IpAddr::V6(v6) => v6.to_canonical().to_string(),
        v4 => v4.to_string(),
    })
}

/// reads a range `network/prefix`. the host bits beyond the prefix are zero.
fn canonical_range(text: &str) -> Option<String> {
    let (network, prefix) = text.rsplit_once('/')?;
    let prefix: u8 = prefix.parse().ok()?;
    match network.parse::<IpAddr>().ok()? {
        IpAddr::V4(ip) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(prefix))
            };
            Some(format!(
                "{}/{}",
                Ipv4Addr::from(u32::from(ip) & mask),
                prefix
            ))
        }
        IpAddr::V6(ip) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(prefix))
            };
            Some(format!(
                "{}/{}",
                Ipv6Addr::from(u128::from(ip) & mask),
                prefix
            ))
        }
        _ => None,
    }
}

fn range_holds(range: &str, address: &IpAddr) -> bool {
    let Some((network, prefix)) = range.rsplit_once('/') else {
        return false;
    };
    let Ok(prefix) = prefix.parse::<u8>() else {
        return false;
    };
    match (network.parse::<IpAddr>(), address) {
        (Ok(IpAddr::V4(net)), IpAddr::V4(ip)) => ipv4_in_cidr(*ip, net, prefix),
        (Ok(IpAddr::V6(net)), IpAddr::V6(ip)) => {
            let prefix = prefix.min(128);
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(prefix))
            };
            u128::from(*ip) & mask == u128::from(net) & mask
        }
        _ => false,
    }
}

/// reads a scope rule about to be stored. it returns the pattern in its
/// canonical form, or the reason it is refused. a rule is one of:
///
/// - `*`, any host;
/// - a host or an address, exactly;
/// - `*.example.com`, the host and its subdomains on a label boundary;
/// - `cidr:network/prefix`, a range of addresses;
/// - `fuzzy:text`, a part of a name;
/// - `fuzzyip:text`, a part of an address;
/// - `url:https://host/path`, a URL exactly as written;
/// - `fuzzyurl:text`, a part of a URL.
///
/// a rule that would be stored and never match is refused, with its reason:
/// an empty label, a single label, an address written where a name belongs, a
/// malformed range, or a URL without a host.
pub fn scope_pattern(pattern: &str) -> Result<String, String> {
    let pattern = pattern.trim();
    if pattern.is_empty() || pattern.len() > 1024 {
        return Err("is empty or too long".to_owned());
    }
    if !is_shell_free(pattern) {
        return Err("contains whitespace or a control character".to_owned());
    }
    let lower = pattern.to_lowercase();
    Ok(match pattern_kind(&lower) {
        PatternKind::Any => "*".to_owned(),
        PatternKind::Suffix => {
            let suffix = valid_rule_name(&lower["*.".len()..])?;
            format!("*.{suffix}")
        }
        PatternKind::Cidr => {
            let range = canonical_range(&lower["cidr:".len()..])
                .ok_or_else(|| "is not a range such as cidr:10.0.0.0/8".to_owned())?;
            format!("cidr:{range}")
        }
        PatternKind::FuzzyDomain => {
            let text = &lower["fuzzy:".len()..];
            let text = canonical_name(text);
            if text.is_empty() || text.contains("..") {
                return Err("is empty or has an empty label".to_owned());
            }
            format!("fuzzy:{text}")
        }
        PatternKind::FuzzyIp => {
            let text = &lower["fuzzyip:".len()..];
            if text.is_empty()
                || !text
                    .chars()
                    .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.')
            {
                return Err(
                    "is empty or holds a character that is no part of an address".to_owned(),
                );
            }
            // a whole address is kept in the form a comparison uses.
            match canonical_address(text) {
                Some(address) => format!("fuzzyip:{address}"),
                None => format!("fuzzyip:{text}"),
            }
        }
        PatternKind::Url => {
            let url = &lower["url:".len()..];
            let parsed = url::Url::parse(url)
                .map_err(|_| "is not a URL such as url:https://example.com/login".to_owned())?;
            if parsed.host_str().is_none_or(str::is_empty) {
                return Err("is a URL without a host".to_owned());
            }
            format!("url:{url}")
        }
        PatternKind::FuzzyUrl => {
            let text = &lower["fuzzyurl:".len()..];
            if text.is_empty() {
                return Err("is empty".to_owned());
            }
            format!("fuzzyurl:{text}")
        }
        PatternKind::Host => match canonical_address(&lower) {
            Some(address) => address,
            None => valid_rule_name(&lower)?,
        },
    })
}

/// whether a scope rule may be stored. [`scope_pattern`] gives the reason when
/// it may not.
pub fn scope_pattern_valid(pattern: &str) -> bool {
    scope_pattern(pattern).is_ok()
}

/// the reason a scope rule may not be stored, when it may not.
pub fn scope_pattern_error(pattern: &str) -> Option<String> {
    scope_pattern(pattern).err()
}

/// the most specific rule of a list that matches a target, if any.
pub fn matching_rule<'a>(rules: &'a [ScopeRule], target: &str) -> Option<&'a ScopeRule> {
    rules
        .iter()
        .filter(|rule| pattern_matches(&rule.pattern, target))
        .max_by_key(|rule| {
            (
                pattern_kind(&rule.pattern).rank(),
                std::cmp::Reverse(rule.pattern.len()),
            )
        })
}

pub fn pattern_matches(pattern: &str, target: &str) -> bool {
    let pattern = pattern.trim().to_lowercase();
    let raw = target.trim();
    let host = scope_host(raw);
    // a name is read in its canonical form on both sides of a comparison, so
    // a rule stored as Example.COM. still matches example.com.
    let name = host.as_deref().map(canonical_name);
    match pattern_kind(&pattern) {
        PatternKind::Any => host.is_some(),
        PatternKind::Host => {
            if let Some(address) = canonical_address(&pattern) {
                return host
                    .as_deref()
                    .and_then(canonical_address)
                    .is_some_and(|got| got == address);
            }
            name.as_deref() == Some(pattern.as_str())
        }
        PatternKind::Suffix => {
            let suffix = &pattern["*.".len()..];
            name.as_deref().is_some_and(|name| {
                name == suffix
                    || name.ends_with(&format!(".{suffix}")) && name.len() > suffix.len() + 1
            })
        }
        PatternKind::Cidr => {
            let range = &pattern["cidr:".len()..];
            let Some(address) = host.as_deref().and_then(|host| host.parse::<IpAddr>().ok()) else {
                return false;
            };
            let canonical = match address {
                IpAddr::V6(v6) => v6.to_canonical(),
                v4 => v4,
            };
            range_holds(range, &canonical)
        }
        PatternKind::FuzzyDomain => {
            let text = &pattern["fuzzy:".len()..];
            name.as_deref()
                .is_some_and(|name| name.parse::<IpAddr>().is_err() && name.contains(text))
        }
        PatternKind::FuzzyIp => {
            let text = &pattern["fuzzyip:".len()..];
            host.as_deref().is_some_and(|host| {
                let written = host.to_ascii_lowercase();
                let canonical = host.parse::<IpAddr>().ok().map(|ip| match ip {
                    IpAddr::V6(v6) => v6.to_canonical().to_string(),
                    v4 => v4.to_string(),
                });
                written.contains(text)
                    || canonical.is_some_and(|canonical| canonical.contains(text))
            })
        }
        // a URL is compared as it is written. this reads a URL only where one
        // is: a host alone names no path.
        PatternKind::Url => raw.to_lowercase() == pattern["url:".len()..],
        PatternKind::FuzzyUrl => raw
            .to_ascii_lowercase()
            .contains(&pattern["fuzzyurl:".len()..]),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateDecision {
    Allow,
    Ask,
    Deny,
}

/// how many decisions on tool calls are kept. the oldest go first.
pub const DECISION_RING_LIMIT: usize = 2000;

/// what a guard decided about one call of a tool.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuditAction {
    /// the call passed every check and went on.
    Allow,
    /// the guard stopped the call.
    Block,
}

/// one entry of the ring of decisions. only the final decision of a call is
/// kept: a call that was allowed by a rule and then stopped by the gate is
/// one block, never an allow.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub at: i64,
    pub task_id: Option<Id>,
    pub tool: String,
    pub action: AuditAction,
    /// empty for an allow.
    pub reason: String,
    /// the command the decision was about, when the tool has one.
    pub command: String,
}

impl AuditAction {
    pub fn label(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Block => "block",
        }
    }
}

/// classifies the result of a command so that a planner can change its
/// strategy instead of giving up at a filter: `blocked` when the target
/// answered with a refusal, `error` when the command failed, and `ok`.
pub fn failure_class(result: &str, is_error: bool) -> &'static str {
    let lower = result.to_ascii_lowercase();
    let blocked = [
        "403",
        "forbidden",
        "waf",
        "blocked",
        "rate limit",
        "rate-limit",
        "rate_limit",
        "429",
        "captcha",
        "denied",
    ]
    .iter()
    .any(|word| lower.contains(word));
    if blocked {
        "blocked"
    } else if is_error {
        "error"
    } else {
        "ok"
    }
}

pub fn evaluate_scope(rules: &[ScopeRule], target: &str, has_declaration: bool) -> GateDecision {
    if scope_host(target).is_none() {
        return GateDecision::Deny;
    }
    if rules
        .iter()
        .any(|rule| rule.decision == ScopeDecision::Deny && pattern_matches(&rule.pattern, target))
    {
        return GateDecision::Deny;
    }
    if rules
        .iter()
        .any(|rule| rule.decision == ScopeDecision::Allow && pattern_matches(&rule.pattern, target))
    {
        return GateDecision::Allow;
    }
    if has_declaration {
        GateDecision::Ask
    } else {
        GateDecision::Allow
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleKind {
    String,
    Regex,
    ArgvPrefix,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleEffect {
    Allow,
    Ask,
    Deny,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct InterceptRule {
    pub id: Id,
    pub kind: RuleKind,
    pub expression: serde_json::Value,
    pub effect: RuleEffect,
    pub enabled: bool,
}

impl InterceptRule {
    pub fn argv(effect: RuleEffect, prefix: &[&str]) -> Self {
        Self {
            id: Uuid::new_v4(),
            kind: RuleKind::ArgvPrefix,
            expression: serde_json::json!(prefix),
            effect,
            enabled: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SimpleCommand {
    pub argv: Vec<String>,
    pub opaque: bool,
}

pub fn simple_commands(command: &str) -> Result<Vec<SimpleCommand>, String> {
    let mut commands = Vec::new();
    let mut tokens: Vec<String> = Vec::new();
    let mut token = String::new();
    let mut opaque = false;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut chars = command.chars().peekable();
    let flush_token = |tokens: &mut Vec<String>, token: &mut String| {
        if !token.is_empty() {
            tokens.push(std::mem::take(token));
        }
    };
    while let Some(c) = chars.next() {
        if escaped {
            token.push(c);
            escaped = false;
            continue;
        }
        if c == '\\' && quote != Some('\'') {
            escaped = true;
            continue;
        }
        if let Some(q) = quote {
            if c == q {
                quote = None;
            } else {
                token.push(c);
            }
            continue;
        }
        if matches!(c, '\'' | '"') {
            quote = Some(c);
            continue;
        }
        match c {
            ' ' | '\t' | '\n' | '\r' => flush_token(&mut tokens, &mut token),
            '$' | '`' | '<' | '>' => {
                opaque = true;
                token.push(c);
            }
            '&' => {
                flush_token(&mut tokens, &mut token);
                opaque = true;
                if chars.peek() == Some(&'&') {
                    chars.next();
                }
                commands.push(SimpleCommand {
                    argv: std::mem::take(&mut tokens),
                    opaque,
                });
                opaque = false;
            }
            '|' | ';' => {
                flush_token(&mut tokens, &mut token);
                if c == '|' {
                    opaque = true;
                }
                commands.push(SimpleCommand {
                    argv: std::mem::take(&mut tokens),
                    opaque,
                });
                opaque = false;
            }
            '(' | ')' => {
                opaque = true;
                token.push(c);
            }
            _ => token.push(c),
        }
    }
    if quote.is_some() || escaped {
        return Err("unterminated shell token".into());
    }
    flush_token(&mut tokens, &mut token);
    if !tokens.is_empty() || opaque {
        commands.push(SimpleCommand {
            argv: std::mem::take(&mut tokens),
            opaque,
        });
    }
    Ok(commands
        .into_iter()
        .filter(|command| !command.argv.is_empty())
        .collect())
}

fn is_wrapper(argv: &[String]) -> bool {
    let Some(program) = argv.first().and_then(|arg| arg.rsplit('/').next()) else {
        return false;
    };
    matches!(
        program,
        "env" | "sudo" | "doas" | "xargs" | "nice" | "timeout" | "sh" | "bash" | "zsh" | "fish"
    ) || argv.first().is_some_and(|arg| arg.contains('='))
}

pub fn argv_prefix_matches(rule: &[String], command: &str) -> bool {
    if rule.is_empty() || rule.len() > 8 {
        return false;
    }
    let Ok(commands) = simple_commands(command) else {
        return false;
    };
    if commands.len() != 1 || commands[0].opaque || is_wrapper(&commands[0].argv) {
        return false;
    }
    commands[0].argv.len() >= rule.len() && commands[0].argv[..rule.len()] == *rule
}

fn rule_matches(rule: &InterceptRule, tool: &str, command: &str) -> bool {
    if !rule.enabled {
        return false;
    }
    match rule.kind {
        RuleKind::String => rule
            .expression
            .as_str()
            .is_some_and(|needle| format!("{tool}\n{command}").contains(needle)),
        RuleKind::Regex => rule
            .expression
            .as_str()
            .and_then(|pattern| Regex::new(pattern).ok())
            .is_some_and(|re| re.is_match(command)),
        RuleKind::ArgvPrefix => rule
            .expression
            .as_array()
            .map(|values| {
                values
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect::<Vec<_>>()
            })
            .is_some_and(|prefix| argv_prefix_matches(&prefix, command)),
    }
}

/// programs an argv allow rule may never name: with flags unconstrained an
/// allow rule for one of them runs arbitrary code or does unbounded damage.
/// this list is code-owned on purpose; no stored rule can extend it.
const ALWAYS_ALLOW_DENYLIST: &str = concat!(
    "sh bash zsh dash ksh fish csh tcsh ash mksh rbash pwsh powershell python pypy ipython perl ruby irb ",
    "node deno bun php lua luajit rscript tclsh wish expect awk gawk mawk nawk sed jshell osascript ",
    "env command builtin exec eval source . mapfile trap nohup timeout nice ionice stdbuf setsid chroot unshare nsenter ",
    "systemd-run su sudo doas pkexec runuser setpriv sg watch busybox toybox xargs parallel make gmake ",
    "find ssh scp sftp rsync socat ncat nc netcat flock strace ltrace gdb ",
    "taskset chrt unbuffer rlwrap firejail bwrap proot proxychains torsocks script tar zip vim vi nvim emacs less more man tmux ",
    "npm npx pnpm yarn bunx corepack pip pipx uv uvx poetry conda composer gem bundle bundler rake cargo go ",
    "mvn gradle dotnet apt apt-get dpkg dnf yum rpm pacman apk brew snap flatpak ",
    "git cmake ctest cpack ",
    "sqlmap sqlmapapi sqlite nmap ffuf ",
    "docker docker-compose podman nerdctl kubectl helm ansible ansible-playbook terraform pulumi vagrant ",
    "rm dd mkfs mkswap wipefs fdisk sfdisk parted shred truncate chmod chown kill pkill killall systemctl service ",
    "iptables ip6tables nft ufw mount umount swapoff shutdown reboot poweroff halt init telinit crontab ",
    "insmod rmmod modprobe"
);

/// normalizes a program token: basename, lower case, without a launcher
/// extension and without a trailing version (`python3.11` -> `python`).
pub fn argv_program_name(token: &str) -> String {
    let mut name = token
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or_default()
        .to_lowercase();
    if name.starts_with("mkfs.") {
        return "mkfs".into();
    }
    for extension in [
        ".exe", ".cmd", ".bat", ".ps1", ".py", ".pl", ".rb", ".sh", ".bash", ".lua", ".php", ".js",
    ] {
        if let Some(stripped) = name.strip_suffix(extension) {
            name = stripped.to_owned();
            break;
        }
    }
    let letters = name
        .char_indices()
        .filter(|(_, character)| character.is_ascii_alphabetic())
        .map(|(index, _)| index)
        .next_back();
    match letters {
        Some(end) if end + 1 < name.len() => name[..=end].to_owned(),
        _ => name,
    }
}

/// whether an argv allow rule whose first token is `program` is refused.
pub fn always_allow_denied(program: &str) -> bool {
    ALWAYS_ALLOW_DENYLIST
        .split_whitespace()
        .any(|denied| denied == argv_program_name(program))
}

/// the reason shown when an allow rule names a program that may never be
/// allowed. `None` when the rule may be stored.
pub fn check_argv_allow(tokens: &[String]) -> Option<String> {
    tokens.first().filter(|program| always_allow_denied(program)).map(|program| {
        format!(
            "program {program:?} cannot be always allowed: it can run arbitrary code or cause unbounded damage whatever its arguments"
        )
    })
}

/// how many leading tokens of a command form its prefix: the program and its
/// subcommands. the longest entry that matches the start of the command wins;
/// a program that is not listed takes one token. the table is code-owned. it
/// derives a prefix and nothing else: the checks are in `always_allow_prefix`.
const ARGV_ARITY: [(&str, usize); 25] = [
    ("cat", 1),
    ("cd", 1),
    ("ls", 1),
    ("rm", 1),
    ("grep", 1),
    ("head", 1),
    ("tail", 1),
    ("echo", 1),
    ("pwd", 1),
    ("find", 1),
    ("curl", 1),
    ("wget", 1),
    ("nmap", 1),
    ("git", 2),
    ("npm", 2),
    ("docker", 2),
    ("kubectl", 2),
    ("terraform", 2),
    ("npm run", 3),
    ("docker compose", 3),
    ("kubectl rollout", 3),
    ("git config", 3),
    ("gcloud", 3),
    ("gh", 3),
    ("aws", 3),
];

/// the longest an allow rule may be.
pub const ARGV_MAX_TOKENS: usize = 8;

/// the number of leading tokens that form the prefix of a command. the table
/// is keyed by program name, so a path-qualified program uses the arity of its
/// bare name.
pub fn argv_prefix_len(tokens: &[String]) -> usize {
    let Some(first) = tokens.first() else {
        return 0;
    };
    let program = argv_program_name(first);
    for length in (1..=tokens.len()).rev() {
        let mut key = program.clone();
        for token in &tokens[1..length] {
            key.push(' ');
            key.push_str(token);
        }
        if let Some((_, arity)) = ARGV_ARITY.iter().find(|(name, _)| *name == key) {
            return (*arity).min(tokens.len());
        }
    }
    1
}

/// the rule for one token of an allow rule: not empty, not a flag, and free
/// of shell metacharacters and whitespace.
pub fn check_argv_token(token: &str) -> Result<(), String> {
    if token.is_empty() {
        return Err("a token is empty".into());
    }
    if token.starts_with('-') {
        return Err(format!(
            "token {token:?} is a flag; a prefix holds the program and its subcommands only"
        ));
    }
    if token
        .contains(|character: char| ";&|><`$()".contains(character) || character.is_whitespace())
    {
        return Err(format!(
            "token {token:?} contains a shell metacharacter or a space"
        ));
    }
    Ok(())
}

/// derives the allow rule an "always allow" of one command would create: one
/// simple command, with a prefix of literal words. anything else yields no
/// rule rather than an invented one: a compound command, a wrapper program,
/// an expansion, or a flag before a subcommand.
pub fn always_allow_prefix(command: &str) -> Result<Vec<String>, String> {
    let commands = simple_commands(command)
        .map_err(|_| "the command does not parse as one simple command".to_owned())?;
    let [single] = commands.as_slice() else {
        return Err("always allow applies to one simple command".into());
    };
    if single.opaque {
        return Err("a token of the command is not literal text".into());
    }
    if is_wrapper(&single.argv) {
        return Err("the program is a wrapper that runs its arguments as a command".into());
    }
    let tokens = &single.argv;
    let prefix = &tokens[..argv_prefix_len(tokens).min(ARGV_MAX_TOKENS)];
    for token in prefix {
        check_argv_token(token)?;
    }
    if prefix.is_empty() {
        return Err("no prefix can be derived from this command".into());
    }
    Ok(prefix.to_vec())
}

#[derive(Clone, Debug)]
pub struct Guard {
    pub rules: Vec<InterceptRule>,
    pub turbo: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterceptDecision {
    AllowByRule,
    AllowByTurbo,
    DenyByRule,
    Ask,
}

impl Guard {
    pub fn authorize(&self, task: &Task, target: &str, declarations: usize) -> GateDecision {
        if !task.authorized {
            return GateDecision::Deny;
        }
        let declared = evaluate_scope(&task.scope, target, declarations > 0 || task.target_gate);
        if declared == GateDecision::Ask && task.turbo {
            GateDecision::Allow
        } else {
            declared
        }
    }

    pub fn intercept(&self, tool: &str, command: &str) -> InterceptDecision {
        for rule in &self.rules {
            if rule.effect == RuleEffect::Deny && rule_matches(rule, tool, command) {
                return if self.turbo {
                    InterceptDecision::Ask
                } else {
                    InterceptDecision::DenyByRule
                };
            }
        }
        for effect in [RuleEffect::Ask, RuleEffect::Allow] {
            for rule in &self.rules {
                if rule.effect == effect && rule_matches(rule, tool, command) {
                    return match effect {
                        RuleEffect::Deny => unreachable!(),
                        RuleEffect::Ask if self.turbo => InterceptDecision::AllowByTurbo,
                        RuleEffect::Ask => InterceptDecision::Ask,
                        RuleEffect::Allow => InterceptDecision::AllowByRule,
                    };
                }
            }
        }
        if self.turbo {
            InterceptDecision::AllowByTurbo
        } else {
            InterceptDecision::Ask
        }
    }

    /// whether one of the stored rules matches this command. a rule that
    /// matches decides, and no judge is asked about the command.
    pub fn rule_decides(&self, tool: &str, command: &str) -> bool {
        self.rules
            .iter()
            .any(|rule| rule_matches(rule, tool, command))
    }

    /// whether one of the stored rules denies this command. in turbo mode
    /// such a command waits for an operator, and it is marked as one only an
    /// operator may decide.
    pub fn denied_by_rule(&self, tool: &str, command: &str) -> bool {
        self.rules
            .iter()
            .any(|rule| rule.effect == RuleEffect::Deny && rule_matches(rule, tool, command))
    }

    pub fn approval(&self, task_id: Id, subject: &str, detail: &str) -> Approval {
        // reaching the ask path is itself a requirement for human review.
        // never turn a mandatory question into an implicit turbo approval.
        // the score kept with the request is the one computed here. a reader
        // computes the report again instead of trusting a stored number.
        let risk = match subject {
            "bash" => crate::risk::score_command(detail).score,
            other => crate::risk::score_request(other, detail).score,
        };
        Approval::pending(task_id, subject, detail, risk)
    }
}

#[derive(Clone, Debug, Default)]
pub struct ApprovalBook {
    entries: BTreeMap<Id, Approval>,
    denied_identifiers: BTreeSet<String>,
}

impl ApprovalBook {
    pub fn insert(&mut self, approval: Approval) -> Id {
        let id = approval.id;
        self.entries.entry(id).or_insert(approval);
        id
    }

    pub fn decide(&mut self, id: Id, allow: bool, actor: &str) -> Option<&Approval> {
        let approval = self.entries.get_mut(&id)?;
        approval.decide(allow, actor).then_some(approval)
    }

    pub fn pending(&self) -> impl Iterator<Item = &Approval> {
        self.entries.values().filter(|a| a.is_pending())
    }

    pub fn deny_identifier(&mut self, identifier: impl Into<String>) {
        self.denied_identifiers.insert(identifier.into());
    }

    pub fn history(&self) -> impl Iterator<Item = &Approval> {
        self.entries.values()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetPin {
    pub host: String,
    pub addresses: BTreeSet<IpAddr>,
    pub approved_at: i64,
}

impl TargetPin {
    pub fn permits(&self, host: &str, current: &[IpAddr]) -> bool {
        scope_host(host).as_deref() == Some(self.host.as_str())
            && !current.is_empty()
            && current.iter().all(|ip| self.addresses.contains(ip))
    }
}

pub fn untrusted_output(nonce: &str, output: &str) -> String {
    let clean_nonce: String = nonce
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(64)
        .collect();
    format!(
        "<untrusted_output_{clean_nonce}>\n{}\n</untrusted_output_{clean_nonce}>",
        output.replace(&format!("</untrusted_output_{clean_nonce}>"), "<blocked>")
    )
}

pub fn new_nonce() -> String {
    let mut bytes = [0_u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    format!("{:x}", Sha256::digest(bytes))
}

#[derive(Debug, Error)]
pub enum GuardError {
    #[error("secret storage is unavailable: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid sealed value")]
    InvalidCiphertext,
    #[error("sealed value does not match its key or aad")]
    Authentication,
}

use aes_gcm::aead::{Aead, AeadCore, KeyInit, OsRng as AeadOsRng};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;

#[derive(Clone)]
pub struct SecretBox {
    cipher: Aes256Gcm,
}

/// reads a stored key. another process may still be writing it, so an
/// incomplete file is retried briefly before it is refused.
fn read_key(path: &std::path::Path, private_mode: bool) -> Result<SecretBox, GuardError> {
    for attempt in 0..100 {
        if attempt > 0 {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        use std::io::Read;
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use rustix::fs::OFlags;
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32);
        }
        let file = options.open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(GuardError::InvalidCiphertext);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            if metadata.nlink() != 1 {
                return Err(GuardError::InvalidCiphertext);
            }
            // only the creating runtime may tighten permissions. change the
            // checked descriptor rather than following the pathname again.
            if private_mode && metadata.mode() & 0o777 != 0o600 {
                file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            }
        }
        #[cfg(not(unix))]
        let _ = private_mode;
        let mut encoded = String::new();
        file.take(257).read_to_string(&mut encoded)?;
        if encoded.len() > 256 {
            return Err(GuardError::InvalidCiphertext);
        }
        let encoded = encoded.trim();
        if encoded.len() != 64 {
            continue;
        }
        let mut key = [0_u8; 32];
        let (pairs, _remainder) = encoded.as_bytes().as_chunks::<2>();
        for (offset, pair) in pairs.iter().enumerate() {
            let value = std::str::from_utf8(pair).map_err(|_| GuardError::InvalidCiphertext)?;
            key[offset] =
                u8::from_str_radix(value, 16).map_err(|_| GuardError::InvalidCiphertext)?;
        }
        return Ok(SecretBox::new(key));
    }
    Err(GuardError::InvalidCiphertext)
}

impl SecretBox {
    /// read an existing key without creating, changing permissions or replacing it.
    pub fn load_existing(directory: &std::path::Path) -> Result<Self, GuardError> {
        let path = directory.join("secret.key");
        if !directory.symlink_metadata()?.is_dir() || !path.symlink_metadata()?.is_file() {
            return Err(GuardError::InvalidCiphertext);
        }
        read_key(&path, false)
    }

    pub fn load_or_create(directory: &std::path::Path) -> Result<Self, GuardError> {
        std::fs::create_dir_all(directory)?;
        if !directory.symlink_metadata()?.is_dir() {
            return Err(GuardError::InvalidCiphertext);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))?;
        }
        let path = directory.join("secret.key");
        if let Ok(metadata) = std::fs::symlink_metadata(&path) {
            if !metadata.file_type().is_file() {
                return Err(GuardError::InvalidCiphertext);
            }
            return read_key(&path, true);
        }
        let mut key = [0_u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut key);
        let encoded = key
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let mut options = std::fs::OpenOptions::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.create_new(true).write(true);
        let mut file = match options.open(&path) {
            Ok(file) => file,
            // a concurrent process created the key first: load that one.
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                return read_key(&path, true);
            }
            Err(error) => return Err(error.into()),
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        std::io::Write::write_all(&mut file, encoded.as_bytes())?;
        std::io::Write::flush(&mut file)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        file.sync_all()?;
        drop(file);
        if let Some(parent) = path.parent() {
            std::fs::File::open(parent)?.sync_all()?;
        }
        Ok(Self::new(key))
    }

    pub fn new(key: [u8; 32]) -> Self {
        Self {
            cipher: Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key)),
        }
    }

    pub fn generate() -> Self {
        Self::new(Aes256Gcm::generate_key(&mut AeadOsRng).into())
    }

    pub fn seal(&self, aad: &str, plaintext: &[u8]) -> Result<String, GuardError> {
        let nonce = Aes256Gcm::generate_nonce(&mut AeadOsRng);
        let ciphertext = self
            .cipher
            .encrypt(
                &nonce,
                aes_gcm::aead::Payload {
                    msg: plaintext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| GuardError::Authentication)?;
        Ok(format!(
            "enc:v1:{}:{}",
            BASE64.encode(nonce),
            BASE64.encode(ciphertext)
        ))
    }

    pub fn open(&self, aad: &str, sealed: &str) -> Result<Vec<u8>, GuardError> {
        let Some(encoded) = sealed.strip_prefix("enc:v1:") else {
            return Err(GuardError::InvalidCiphertext);
        };
        let Some((nonce, body)) = encoded.split_once(':') else {
            return Err(GuardError::InvalidCiphertext);
        };
        let nonce = BASE64
            .decode(nonce)
            .map_err(|_| GuardError::InvalidCiphertext)?;
        let nonce: [u8; 12] = nonce
            .try_into()
            .map_err(|_| GuardError::InvalidCiphertext)?;
        let body = BASE64
            .decode(body)
            .map_err(|_| GuardError::InvalidCiphertext)?;
        self.cipher
            .decrypt(
                &Nonce::from(nonce),
                aes_gcm::aead::Payload {
                    msg: &body,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| GuardError::Authentication)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_scope_supports_urls_wildcards_and_cidr() {
        assert!(pattern_matches(
            "*.example.test",
            "https://a.example.test/path"
        ));
        assert!(!pattern_matches(
            "*.example.test",
            "https://example.test.evil/path"
        ));
        assert!(pattern_matches("cidr:127.0.0.0/8", "http://127.0.0.1:80"));
        assert!(!pattern_matches("example.test", "not a url with spaces"));
    }

    #[test]
    fn deny_wins_and_empty_declaration_asks() {
        let rules = vec![
            ScopeRule::allow("example.test"),
            ScopeRule::deny("private.example.test"),
        ];
        assert_eq!(
            evaluate_scope(&rules, "private.example.test", true),
            GateDecision::Deny
        );
        assert_eq!(
            evaluate_scope(&rules, "other.test", true),
            GateDecision::Ask
        );
        assert_eq!(
            evaluate_scope(&rules, "other.test", false),
            GateDecision::Allow
        );
    }

    #[test]
    fn argv_allow_is_exactly_one_simple_command() {
        let rule = vec!["git".into(), "push".into()];
        assert!(argv_prefix_matches(&rule, "git push --force"));
        assert!(!argv_prefix_matches(&rule, "git -C /repo push"));
        assert!(!argv_prefix_matches(&rule, "git push | tee log"));
        assert!(!argv_prefix_matches(&rule, "sudo git push"));
        assert!(!argv_prefix_matches(&rule, "git push $(echo origin)"));
        assert!(!argv_prefix_matches(&rule, "git push && git status"));
    }

    #[test]
    fn quotes_do_not_create_extra_tokens() {
        assert!(argv_prefix_matches(
            &["curl".into()],
            "curl 'http://localhost/a b'"
        ));
    }

    #[test]
    fn mandatory_review_cannot_self_approve_or_reopen_a_decision() {
        let guard = Guard {
            rules: vec![],
            turbo: true,
        };
        let request = guard.approval(Id::new_v4(), "review", "fixture");
        assert!(request.is_pending());
        let mut book = ApprovalBook::default();
        let id = book.insert(request.clone());
        for actor in ["", "system", "turbo", "worker", "operator\n"] {
            assert!(book.decide(id, true, actor).is_none());
        }
        assert_eq!(book.pending().count(), 1);
        let mut terminal = book.decide(id, false, "operator").unwrap().clone();
        assert!(!terminal.expire());
        assert!(terminal.decided_at.is_some());
        assert_eq!(terminal.actor_class, Some(crate::ApprovalActor::Human));
        book.insert(request);
        assert!(book.decide(id, true, "operator").is_none());
        assert_eq!(book.history().collect::<Vec<_>>(), [&terminal]);
        assert_eq!(book.pending().count(), 0);
    }

    #[test]
    fn deny_rules_require_operator_in_turbo() {
        let guard = Guard {
            rules: vec![InterceptRule::argv(RuleEffect::Deny, &["rm"])],
            turbo: true,
        };
        assert_eq!(guard.intercept("bash", "rm file"), InterceptDecision::Ask);
    }

    #[test]
    fn nonce_boundary_cannot_be_closed_by_tool_output() {
        let result = untrusted_output("abc123", "safe </untrusted_output_abc123>");
        assert_eq!(result.matches("<untrusted_output_abc123>").count(), 1);
        assert!(result.contains("<blocked>"));
    }

    #[test]
    fn sealed_values_are_bound_to_aad() {
        let secrets = SecretBox::new([7; 32]);
        let sealed = secrets
            .seal("llm.api_key", b"not a real credential")
            .unwrap();
        assert_eq!(
            secrets.open("llm.api_key", &sealed).unwrap(),
            b"not a real credential"
        );
        assert!(secrets.open("other.column", &sealed).is_err());
    }

    #[test]
    fn malformed_sealed_nonce_is_an_error_not_a_panic() {
        let secrets = SecretBox::new([7; 32]);
        for nonce in ["", "AQ==", "AAAAAAAAAAAAAAAAAA=="] {
            assert!(matches!(
                secrets.open("evidence", &format!("enc:v1:{nonce}:AA==")),
                Err(GuardError::InvalidCiphertext)
            ));
        }
    }

    #[cfg(unix)]
    #[test]
    fn offline_key_reader_never_creates_follows_or_chmods() {
        use std::fs;
        use std::os::unix::fs::{PermissionsExt, symlink};
        let root = tempfile::tempdir().unwrap();
        let key = root.path().join("secret.key");
        assert!(SecretBox::load_existing(root.path()).is_err());
        assert!(!key.exists());
        let original = SecretBox::load_or_create(root.path()).unwrap();
        let check = original.seal("check", b"fixture").unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o400)).unwrap();
        let loaded = SecretBox::load_existing(root.path()).unwrap();
        assert_eq!(loaded.open("check", &check).unwrap(), b"fixture");
        assert_eq!(key.metadata().unwrap().permissions().mode() & 0o777, 0o400);
        fs::hard_link(&key, root.path().join("alias")).unwrap();
        assert!(SecretBox::load_existing(root.path()).is_err());
        assert!(SecretBox::load_or_create(root.path()).is_err());
        assert_eq!(key.metadata().unwrap().permissions().mode() & 0o777, 0o400);
        let linked = root.path().join("linked");
        fs::create_dir(&linked).unwrap();
        symlink(&key, linked.join("secret.key")).unwrap();
        assert!(SecretBox::load_existing(&linked).is_err());
        let oversized = root.path().join("oversized");
        fs::create_dir(&oversized).unwrap();
        fs::write(oversized.join("secret.key"), "0".repeat(257)).unwrap();
        assert!(SecretBox::load_existing(&oversized).is_err());
    }

    #[test]
    fn pins_follow_fresh_addresses() {
        let pin = TargetPin {
            host: "localhost".into(),
            addresses: BTreeSet::from(["127.0.0.1".parse().unwrap()]),
            approved_at: 0,
        };
        assert!(pin.permits("http://localhost", &["127.0.0.1".parse().unwrap()]));
        assert!(!pin.permits("http://localhost", &["127.0.0.2".parse().unwrap()]));
        assert!(!pin.permits("http://localhost", &[]));
    }

    #[test]
    fn concurrent_processes_share_one_created_key() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().to_path_buf();
        let boxes: Vec<SecretBox> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    let path = path.clone();
                    scope.spawn(move || SecretBox::load_or_create(&path).unwrap())
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect()
        });
        let sealed = boxes[0].seal("test", b"shared").unwrap();
        assert!(
            boxes
                .iter()
                .all(|secrets| secrets.open("test", &sealed).unwrap() == b"shared")
        );
    }

    #[test]
    fn persistent_allow_never_names_a_code_denied_program() {
        for program in [
            "python3.11",
            "/usr/bin/NMAP",
            "sqlite3.exe",
            "sqlmap.py",
            "mkfs.ext4",
            "docker",
            "sh",
        ] {
            assert!(always_allow_denied(program), "{program}");
        }
        for program in ["curl", "httpx", "whoami", "dig", "true"] {
            assert!(!always_allow_denied(program), "{program}");
        }
        assert_eq!(argv_program_name("pip3"), "pip");
    }

    #[test]
    fn a_rule_is_stored_in_one_form_whatever_its_writing() {
        // a name in upper case, with a trailing dot or in another writing is
        // the same rule as its canonical form.
        for (written, canonical) in [
            ("EXAMPLE.TEST", "example.test"),
            ("*.Example.test", "*.example.test"),
            ("example.test.", "example.test"),
            ("0:0:0:0:0:0:0:1", "::1"),
            ("cidr:10.1.2.3/8", "cidr:10.0.0.0/8"),
            ("cidr:FD00::/8", "cidr:fd00::/8"),
            ("bücher.example", "xn--bcher-kva.example"),
            ("Fuzzy:Example", "fuzzy:example"),
            ("fuzzyip:0:0:0:0:0:0:0:1", "fuzzyip:::1"),
            (
                "URL:HTTPS://Example.test/Login",
                "url:https://example.test/login",
            ),
        ] {
            assert_eq!(
                scope_pattern(written),
                Ok(canonical.to_owned()),
                "{written}"
            );
        }
        // both sides of a comparison are read in that form.
        assert!(pattern_matches(
            "example.test",
            "https://EXAMPLE.test.:8443/x"
        ));
        assert!(pattern_matches("::1", "http://[0:0:0:0:0:0:0:1]/"));
        assert!(pattern_matches("cidr:10.0.0.0/8", "10.9.8.7"));
        assert!(pattern_matches("cidr:fd00::/8", "fd12::1"));
        // a refused rule names its reason.
        for (pattern, reason) in [
            ("com", "a single label"),
            ("127.1", "an address"),
            ("cidr:10.0.0.0", "not a range"),
            ("cidr:10.0.0.0/33", "not a range"),
            ("fuzzy:..", "empty label"),
            ("fuzzy:", "empty"),
            ("fuzzyip:zz", "no part of an address"),
            ("url:/login", "not a URL"),
            ("url:mailto:x@example.test", "without a host"),
            ("fuzzyurl:", "empty"),
            ("*.com", "a single label"),
        ] {
            let error = scope_pattern_error(pattern).unwrap_or_default();
            assert!(error.contains(reason), "{pattern}: {error}");
        }
    }

    #[test]
    fn each_kind_of_rule_matches_what_it_names_and_nothing_else() {
        use super::PatternKind;
        // a part of a name, on no boundary.
        assert!(pattern_matches("fuzzy:example", "a.example.test"));
        assert!(pattern_matches("fuzzy:ample", "example.test"));
        assert!(!pattern_matches("fuzzy:example", "10.0.0.1"));
        // a suffix stays on a label boundary: it does not let
        // badexample.test or example.test.evil.net through.
        assert!(pattern_matches("*.example.test", "a.example.test"));
        assert!(!pattern_matches("*.example.test", "badexample.test"));
        assert!(!pattern_matches("*.example.test", "example.test.evil.net"));
        assert!(pattern_matches("example.test", "example.test"));
        assert!(!pattern_matches("example.test", "a.example.test"));
        // a part of an address, as written or in its canonical form.
        assert!(pattern_matches("fuzzyip:10.0.", "10.0.0.1"));
        assert!(!pattern_matches("fuzzyip:10.0.", "10.1.0.1"));
        assert!(pattern_matches("fuzzyip:::1", "http://[0:0:0:0:0:0:0:1]/"));
        assert!(pattern_matches("fuzzyip:::1", "::1"));
        // a URL exactly as written, and a part of a URL. a host alone is no
        // URL, so such a rule matches nothing where only a host is known.
        assert!(pattern_matches(
            "url:https://example.test/login",
            "https://example.test/login"
        ));
        assert!(!pattern_matches(
            "url:https://example.test/login",
            "https://example.test/login/"
        ));
        assert!(!pattern_matches(
            "url:https://example.test/login",
            "example.test"
        ));
        assert!(pattern_matches(
            "fuzzyurl:/admin",
            "https://example.test/admin/users"
        ));
        assert!(!pattern_matches(
            "fuzzyurl:/admin",
            "https://example.test/login"
        ));
        assert!(!pattern_matches("fuzzyurl:/admin", "example.test"));
        // any host.
        assert!(pattern_matches("*", "example.test"));
        assert!(!pattern_matches("*", ""));
        for (pattern, kind) in [
            ("*", PatternKind::Any),
            ("example.test", PatternKind::Host),
            ("*.example.test", PatternKind::Suffix),
            ("cidr:10.0.0.0/8", PatternKind::Cidr),
            ("fuzzy:example", PatternKind::FuzzyDomain),
            ("fuzzyip:10.0.", PatternKind::FuzzyIp),
            ("url:https://example.test/", PatternKind::Url),
            ("fuzzyurl:/admin", PatternKind::FuzzyUrl),
        ] {
            assert_eq!(pattern_kind(pattern), kind, "{pattern}");
        }
        // the most specific rule that matches names the reason.
        let rules = [
            ScopeRule::deny("*.example.test"),
            ScopeRule::deny("fuzzy:example"),
            ScopeRule::deny("a.example.test"),
        ];
        assert_eq!(
            matching_rule(&rules, "a.example.test").unwrap().pattern,
            "a.example.test"
        );
        assert_eq!(
            matching_rule(&rules, "b.example.test").unwrap().pattern,
            "*.example.test"
        );
        assert!(matching_rule(&rules, "other.test").is_none());
    }

    #[test]
    fn operator_scope_patterns_are_hosts_only() {
        for pattern in [
            "example.test",
            "*.example.test",
            "127.0.0.1",
            "cidr:10.0.0.0/8",
            "cidr:0.0.0.0/32",
            "a-b.example.test",
        ] {
            assert!(scope_pattern_valid(pattern), "{pattern}");
        }
        // every accepted pattern still has to match the host it names.
        assert!(pattern_matches("cidr:10.0.0.0/8", "10.1.2.3"));
        for pattern in [
            "",
            "  ",
            "https://example.test",
            "example.test/path",
            "user:pass@example.test",
            "example.test:8443",
            "*.example.test/path",
            "example .test",
            "a.*.test",
            "*example.test",
            ".example.test",
            "example..test",
            "cidr:10.0.0.0",
            "cidr:10.0.0.0/33",
            "cidr:example.test/8",
            "cidr:10.0.0.0/x",
            "exa<mple.test",
            "*.*",
        ] {
            assert!(!scope_pattern_valid(pattern), "{pattern:?}");
        }
        // surrounding space is tolerated here; case is not. the runtime
        // handlers trim and lowercase an operator's rule before this check.
        assert!(scope_pattern_valid(" example.test "));
        // a rule written with spaces around it is trimmed, as a name is.
        assert_eq!(
            scope_pattern(" EXAMPLE.test "),
            Ok("example.test".to_owned())
        );
    }

    #[test]
    fn an_always_allow_prefix_holds_the_program_and_its_subcommands() {
        // the table gives each program an arity: git takes two tokens, so a
        // subcommand is part of its rule.
        assert_eq!(
            always_allow_prefix("git log --oneline").unwrap(),
            ["git", "log"]
        );
        // a longer entry wins: "git config" takes three.
        assert_eq!(
            always_allow_prefix("git config user.name").unwrap(),
            ["git", "config", "user.name"]
        );
        // a path-qualified program has the arity of its bare name. the rule
        // keeps the token as written, as the reference does.
        assert_eq!(
            always_allow_prefix("/usr/bin/git push origin main").unwrap(),
            ["/usr/bin/git", "push"]
        );
        assert_eq!(
            always_allow_prefix("npm run build").unwrap(),
            ["npm", "run", "build"]
        );
        assert_eq!(
            always_allow_prefix("docker compose up -d").unwrap(),
            ["docker", "compose", "up"]
        );
        assert_eq!(
            always_allow_prefix("kubectl rollout undo deploy/web").unwrap(),
            ["kubectl", "rollout", "undo"]
        );
        assert_eq!(always_allow_prefix("ls -la /tmp").unwrap(), ["ls"]);
        // a program that is not listed takes one token.
        assert_eq!(always_allow_prefix("whoami --version").unwrap(), ["whoami"]);
        assert_eq!(argv_prefix_len(&[]), 0);
        assert_eq!(argv_prefix_len(&["/usr/bin/GIT".into(), "log".into()]), 2);
    }

    #[test]
    fn no_prefix_is_invented_for_a_command_that_is_not_one_literal_command() {
        for (command, reason) in [
            ("ls; whoami", "one simple command"),
            ("ls | tee out.txt", "one simple command"),
            ("echo $HOME", "not literal"),
            ("env whoami", "wrapper"),
            ("sudo whoami", "wrapper"),
            ("git -C /repo push", "is a flag"),
            ("", "one simple command"),
        ] {
            let refusal = always_allow_prefix(command).unwrap_err();
            assert!(refusal.contains(reason), "{command}: {refusal}");
        }
        // a redirection never becomes a rule.
        assert!(always_allow_prefix("echo done > out.txt").is_err());
    }

    #[test]
    fn a_denylisted_program_is_refused_with_its_reason() {
        let reason = check_argv_allow(&["sh".into(), "-c".into()]).unwrap();
        assert!(
            reason.starts_with("program \"sh\" cannot be always allowed"),
            "{reason}"
        );
        assert!(reason.contains("whatever its arguments"));
        // the name is normalised before it is compared.
        for program in [
            "python3.11",
            "sqlmap.py",
            "nmap.exe",
            "mkfs.ext4",
            "/usr/bin/sudo",
            "PIP3",
            // the four names the first port of the list had left out.
            ".",
            "mapfile",
            "trap",
            "script",
        ] {
            assert!(check_argv_allow(&[program.into()]).is_some(), "{program}");
        }
        assert!(check_argv_allow(&["whoami".into()]).is_none());
        assert!(check_argv_allow(&[]).is_none());
        for token in ["", "-x", "a;b", "a b", "a|b", "`x`", "$(x)"] {
            assert!(check_argv_token(token).is_err(), "{token:?}");
        }
        assert!(check_argv_token("whoami").is_ok());
        assert!(check_argv_token("config").is_ok());
    }

    #[test]
    fn local_master_key_is_reused_and_permissions_are_private() {
        let directory = tempfile::tempdir().unwrap();
        let first = SecretBox::load_or_create(directory.path()).unwrap();
        let second = SecretBox::load_or_create(directory.path()).unwrap();
        let sealed = first.seal("test", b"opaque fixture").unwrap();
        assert_eq!(second.open("test", &sealed).unwrap(), b"opaque fixture");
        let contents = std::fs::read_to_string(directory.path().join("secret.key")).unwrap();
        assert_eq!(contents.trim().len(), 64);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(directory.path().join("secret.key"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn a_result_is_refused_failed_or_well() {
        use super::failure_class;
        // a refusal of the target is told from a failure of the command.
        for refused in [
            "HTTP/1.1 403 Forbidden",
            "404 page blocked by a waf",
            "Rate limit exceeded",
            "HTTP 429",
            "captcha required",
            "Access Denied",
        ] {
            assert_eq!(failure_class(refused, false), "blocked", "{refused}");
            assert_eq!(failure_class(refused, true), "blocked", "{refused}");
        }
        // a command that ended with an error failed.
        assert_eq!(failure_class("no such file", true), "error");
        assert_eq!(failure_class("", true), "error");
        // anything else went well.
        assert_eq!(failure_class("hello", false), "ok");
        assert_eq!(failure_class("", false), "ok");
    }
}
