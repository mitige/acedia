#![forbid(unsafe_code)]
//! access control of the recording proxy: every connection carries task
//! credentials, and the task's scope at that moment governs the target.

use acedia_core::model::{Id, ScopeRule};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use parking_lot::RwLock;
use rand::RngCore;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

/// the scope that governs one task's proxy connections at this moment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskScope {
    pub rules: Vec<ScopeRule>,
    pub target_gate: bool,
}

/// who may use the recording proxy.
pub trait ProxyAccess: Send + Sync {
    /// resolves proxy credentials (`task_id:token`) to the task whose scope
    /// governs the connection.
    fn task_for(&self, credentials: Option<&str>) -> Option<Id>;
    /// the current scope of a task.
    fn scope_of(&self, task_id: Id) -> Option<TaskScope>;
}

/// why the recording proxy refused a connection. each reason is recorded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    Unauthenticated,
    UnknownTask,
    OutsideScope,
    ApprovalRequired,
    ForbiddenTarget,
}

impl Denial {
    pub fn status(self) -> u16 {
        match self {
            Self::Unauthenticated => 407,
            Self::UnknownTask
            | Self::OutsideScope
            | Self::ApprovalRequired
            | Self::ForbiddenTarget => 403,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Unauthenticated => "unauthenticated",
            Self::UnknownTask => "unknown_task",
            Self::OutsideScope => "outside_scope",
            Self::ApprovalRequired => "approval_required",
            Self::ForbiddenTarget => "forbidden_target",
        }
    }

    pub fn message(self) -> &'static str {
        match self {
            Self::Unauthenticated => "proxy authentication with task credentials is required",
            Self::UnknownTask => "the task credentials are not recognized",
            Self::OutsideScope => "target is outside authorized scope",
            Self::ApprovalRequired => "target needs explicit operator approval",
            Self::ForbiddenTarget => "target is a forbidden management or special-purpose address",
        }
    }
}

/// decodes `basic base64(task_id:token)` proxy credentials.
pub fn parse_proxy_credentials(value: &str) -> Option<String> {
    let value = value.trim();
    let encoded = value
        .get(..5)
        .filter(|scheme| scheme.eq_ignore_ascii_case("basic"))
        .map_or(value, |_| value[5..].trim());
    if encoded.is_empty() || encoded.len() > 512 {
        return None;
    }
    let decoded = BASE64.decode(encoded).ok()?;
    let text = String::from_utf8(decoded).ok()?;
    (text.len() <= 256).then_some(text)
}

/// the suffix that marks the proxy address of a command. the proxy paces
/// each request of a marked connection before it goes upstream. a connection
/// of acedia's own http client carries no mark: that client paces its
/// requests itself, so no request is paced twice. this is a best effort and
/// no boundary: a command that ignores the proxy, or drops the mark, is not
/// paced.
pub const PACE_MARK: &str = "+paced";

/// splits `task_id:token` credentials and tells whether the address was
/// marked for pacing. the mark is a fixed suffix on the name of the task; the
/// token is never touched.
pub fn split_credentials_marked(credentials: &str) -> Option<(Id, String, bool)> {
    let (task, token) = credentials.trim().split_once(':')?;
    let task = task.trim();
    let paced = task.ends_with(PACE_MARK);
    let task = task
        .strip_suffix(PACE_MARK)
        .unwrap_or(task)
        .parse::<Id>()
        .ok()?;
    let token = token.trim().to_owned();
    (!token.is_empty() && token.len() <= 128).then_some((task, token, paced))
}

/// whether credentials carry the mark of pacing.
pub fn is_pace_marked(credentials: Option<&str>) -> bool {
    credentials
        .and_then(split_credentials_marked)
        .is_some_and(|(_, _, paced)| paced)
}

/// splits `task_id:token` credentials.
pub fn split_credentials(credentials: &str) -> Option<(Id, String)> {
    split_credentials_marked(credentials).map(|(task, token, _)| (task, token))
}

/// compares two byte strings without leaking where they differ.
pub fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0_u8;
    for (a, b) in left.iter().zip(right) {
        difference |= a ^ b;
    }
    difference == 0
}

/// task tokens of the recording proxy. a token is random, compared in
/// constant time and never written to a log.
#[derive(Clone, Default)]
pub struct TokenBook {
    tokens: Arc<RwLock<BTreeMap<Id, String>>>,
    scopes: Arc<RwLock<BTreeMap<Id, TaskScope>>>,
}

impl TokenBook {
    pub fn new() -> Self {
        Self::default()
    }

    /// issues a new random token for a task, replacing any previous one.
    pub fn issue(&self, task_id: Id) -> String {
        let mut bytes = [0_u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        let token: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        self.tokens.write().insert(task_id, token.clone());
        token
    }

    /// registers a token that was issued by an earlier process.
    pub fn register(&self, task_id: Id, token: &str) -> bool {
        let valid = !token.is_empty()
            && token.len() <= 128
            && token.bytes().all(|byte| byte.is_ascii_alphanumeric());
        if valid {
            self.tokens.write().insert(task_id, token.to_owned());
        }
        valid
    }

    pub fn revoke(&self, task_id: Id) {
        self.tokens.write().remove(&task_id);
        self.scopes.write().remove(&task_id);
    }

    pub fn set_scope(&self, task_id: Id, scope: TaskScope) {
        self.scopes.write().insert(task_id, scope);
    }

    pub fn has_task(&self, task_id: Id) -> bool {
        self.scopes.read().contains_key(&task_id)
    }

    /// the scope a task's connections are checked against right now.
    pub fn scope_of(&self, task_id: Id) -> Option<TaskScope> {
        self.scopes.read().get(&task_id).cloned()
    }

    pub fn has_token(&self, task_id: Id) -> bool {
        self.tokens.read().contains_key(&task_id)
    }

    /// withdraws a task's scope without forgetting its token.
    pub fn clear_scope(&self, task_id: Id) {
        self.scopes.write().remove(&task_id);
    }

    pub fn tasks(&self) -> Vec<Id> {
        self.scopes.read().keys().copied().collect()
    }

    /// the proxy url a tool of this task uses. credentials are included; the
    /// caller must not log the result.
    pub fn proxy_url(&self, task_id: Id, listener: SocketAddr) -> Option<String> {
        let token = self.tokens.read().get(&task_id).cloned()?;
        Some(format!(
            "http://{task_id}:{token}@{}:{}",
            listener.ip(),
            listener.port()
        ))
    }

    /// the proxy url a command of this task uses. it carries the mark of
    /// pacing, so the proxy paces each request the command sends.
    pub fn paced_proxy_url(&self, task_id: Id, listener: SocketAddr) -> Option<String> {
        let token = self.tokens.read().get(&task_id).cloned()?;
        Some(format!(
            "http://{task_id}{}:{token}@{}:{}",
            PACE_MARK,
            listener.ip(),
            listener.port()
        ))
    }

    /// the socks5 url a tool of this task uses, with credentials.
    pub fn socks_url(&self, task_id: Id, listener: SocketAddr) -> Option<String> {
        let token = self.tokens.read().get(&task_id).cloned()?;
        Some(format!(
            "socks5h://{task_id}:{token}@{}:{}",
            listener.ip(),
            listener.port()
        ))
    }

    /// the same url with the token masked, for panels and status output.
    pub fn masked_proxy_url(&self, task_id: Id, listener: SocketAddr) -> Option<String> {
        self.tokens.read().contains_key(&task_id).then(|| {
            format!(
                "http://{task_id}:****@{}:{}",
                listener.ip(),
                listener.port()
            )
        })
    }
}

impl ProxyAccess for TokenBook {
    fn task_for(&self, credentials: Option<&str>) -> Option<Id> {
        let (task_id, token) = split_credentials(credentials?)?;
        let known = self.tokens.read().get(&task_id).cloned()?;
        constant_time_equal(known.as_bytes(), token.as_bytes()).then_some(task_id)
    }

    fn scope_of(&self, task_id: Id) -> Option<TaskScope> {
        self.scopes.read().get(&task_id).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use acedia_core::ScopeDecision;

    #[test]
    fn credentials_are_parsed_and_compared_without_leaking() {
        let credentials = format!("{}:token-value", Id::new_v4());
        let encoded = format!("Basic {}", BASE64.encode(&credentials));
        assert_eq!(
            parse_proxy_credentials(&encoded).as_deref(),
            Some(credentials.as_str())
        );
        assert_eq!(
            split_credentials(&credentials).map(|(task, _)| task),
            Some(credentials.split(':').next().unwrap().parse().unwrap())
        );
        assert!(parse_proxy_credentials("Basic !!!").is_none());
        assert!(constant_time_equal(b"abc", b"abc"));
        assert!(!constant_time_equal(b"abc", b"abd"));
        assert!(!constant_time_equal(b"abc", b"ab"));
    }

    #[test]
    fn a_task_token_governs_access_and_scope() {
        let book = TokenBook::new();
        let task = Id::new_v4();
        assert_eq!(book.task_for(None), None);
        let token = book.issue(task);
        assert_eq!(
            book.task_for(Some(&format!("{}:{token}", Id::new_v4()))),
            None
        );
        book.set_scope(
            task,
            TaskScope {
                rules: vec![ScopeRule::allow("localhost")],
                target_gate: true,
            },
        );
        assert_eq!(book.task_for(Some(&format!("{task}:{token}"))), Some(task));
        assert_eq!(
            book.scope_of(task).map(|scope| scope.target_gate),
            Some(true)
        );
        let listener: SocketAddr = "127.0.0.1:8788".parse().unwrap();
        assert_eq!(
            book.proxy_url(task, listener),
            Some(format!("http://{task}:{token}@127.0.0.1:8788"))
        );
        assert_eq!(
            book.masked_proxy_url(task, listener),
            Some(format!("http://{task}:****@127.0.0.1:8788"))
        );
        book.revoke(task);
        assert_eq!(book.task_for(Some(&format!("{task}:{token}"))), None);
        assert!(!book.register(task, "with space"));
        assert!(book.register(task, "abc123"));
        let _ = ScopeDecision::Allow;
    }

    #[test]
    fn the_mark_of_pacing_rides_on_the_name_of_the_task_and_never_on_its_token() {
        let task = Id::new_v4();
        let (marked, token, paced) =
            split_credentials_marked(&format!("{task}{PACE_MARK}:secret-token")).unwrap();
        assert_eq!(
            (marked, token.as_str(), paced),
            (task, "secret-token", true)
        );
        let (plain, token, paced) =
            split_credentials_marked(&format!("{task}:secret-token")).unwrap();
        assert_eq!(
            (plain, token.as_str(), paced),
            (task, "secret-token", false)
        );
        // an unknown task with the mark is still no task, and a token is still required.
        assert!(split_credentials_marked("not-a-task+paced:token").is_none());
        assert!(split_credentials_marked(&format!("{task}{PACE_MARK}:")).is_none());
        // the credentials of a marked address still name the task for admission.
        assert_eq!(
            split_credentials(&format!("{task}{PACE_MARK}:secret-token")),
            Some((task, "secret-token".to_owned()))
        );
        assert!(is_pace_marked(Some(&format!(
            "{task}{PACE_MARK}:secret-token"
        ))));
        assert!(!is_pace_marked(Some(&format!("{task}:secret-token"))));
        assert!(!is_pace_marked(None));
        // the address of a command carries the mark. the address of a tool does not.
        let book = TokenBook::new();
        book.issue(task);
        let listener: std::net::SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let paced_url = book.paced_proxy_url(task, listener).unwrap();
        let plain_url = book.proxy_url(task, listener).unwrap();
        assert!(paced_url.starts_with(&format!("http://{task}{PACE_MARK}:")));
        assert!(plain_url.starts_with(&format!("http://{task}:")));
        assert!(paced_url.ends_with("@127.0.0.1:8080"));
        assert_ne!(paced_url, plain_url);
    }
}
