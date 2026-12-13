#![forbid(unsafe_code)]

use crate::egress::{
    EgressError, authorize_initial_target, authorize_scoped_address, normalized_ip, verify_pin,
};
use crate::noise::NoiseGovernor;
use crate::traffic::{CapturedBody, Exchange, TrafficBook, TrafficError};
use acedia_core::model::{Id, Task};
use async_trait::async_trait;
use futures_util::StreamExt;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;
use url::Url;
use uuid::Uuid;

const MAX_TOOL_BODY: usize = 2 * 1024 * 1024;
const MAX_HEADER_COUNT: usize = 200;
const MAX_HEADER_BYTES: usize = 32 * 1024;

#[derive(Debug, Error)]
pub enum HttpClientError {
    #[error("http request must use a valid url or https url without userinfo")]
    InvalidTarget,
    #[error("http egress policy rejected the target: {0}")]
    Egress(#[from] EgressError),
    #[error("task is not explicitly authorized for outbound network requests")]
    UnassociatedTask,
    #[error("http request headers or body are invalid or oversized")]
    RequestTooLarge,
    #[error("dns resolution timed out or produced no usable addresses")]
    Resolution,
    #[error("http transport failed: {0}")]
    Transport(#[from] reqwest::Error),
    #[error("http capture failed: {0}")]
    Capture(#[from] TrafficError),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    #[serde(default)]
    pub body: Vec<u8>,
}

impl HttpRequest {
    pub fn get(url: impl Into<String>) -> Self {
        Self {
            method: "GET".into(),
            url: url.into(),
            headers: Vec::new(),
            body: Vec::new(),
        }
    }
}

#[async_trait]
pub trait TargetResolver: Send + Sync {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, HttpClientError>;
}

#[derive(Clone, Debug, Default)]
pub struct SystemResolver;

#[async_trait]
impl TargetResolver for SystemResolver {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, HttpClientError> {
        let host = host.trim_end_matches('.');
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        match tokio::time::timeout(
            Duration::from_secs(10),
            tokio::net::lookup_host((host, port)),
        )
        .await
        {
            Ok(Ok(addresses)) => Ok(addresses.collect()),
            _ => Err(HttpClientError::Resolution),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinnedTarget {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub addresses: Vec<SocketAddr>,
}

type TargetPins = Arc<RwLock<BTreeMap<(Id, String), BTreeSet<IpAddr>>>>;

#[derive(Clone)]
pub struct ScopedHttpClient {
    resolver: Arc<dyn TargetResolver>,
    governor: NoiseGovernor,
    pins: TargetPins,
}

impl ScopedHttpClient {
    /// changes the noise profile this client paces its requests by.
    pub fn set_noise(&self, profile: crate::NoiseProfile) {
        self.governor.set_profile(profile);
    }
    /// the noise profile this client paces its requests by.
    pub fn noise(&self) -> crate::NoiseProfile {
        self.governor.profile()
    }

    pub fn new(governor: NoiseGovernor) -> Result<Self, HttpClientError> {
        Self::with_resolver(governor, Arc::new(SystemResolver))
    }

    pub fn with_resolver(
        governor: NoiseGovernor,
        resolver: Arc<dyn TargetResolver>,
    ) -> Result<Self, HttpClientError> {
        let _client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(600))
            .connect_timeout(Duration::from_secs(15))
            .user_agent("acedia/0.1")
            .no_proxy()
            .build()?;
        Ok(Self {
            resolver,
            governor,
            pins: Arc::new(RwLock::new(BTreeMap::new())),
        })
    }

    pub async fn resolve_target(
        &self,
        task: &Task,
        url: &str,
    ) -> Result<PinnedTarget, HttpClientError> {
        if !task.authorized {
            return Err(HttpClientError::UnassociatedTask);
        }
        let url = Url::parse(url).map_err(|_| HttpClientError::InvalidTarget)?;
        if !matches!(url.scheme(), "http" | "https")
            || !url.username().is_empty()
            || url.password().is_some()
            || url.host_str().is_none()
        {
            return Err(HttpClientError::InvalidTarget);
        }
        authorize_initial_target(url.as_str(), &task.scope, usize::from(task.target_gate))?;
        let host = url
            .host_str()
            .expect("checked above")
            .trim_end_matches('.')
            .to_lowercase();
        if host.is_empty() || host.len() > 253 {
            return Err(HttpClientError::InvalidTarget);
        }
        let port = url
            .port_or_known_default()
            .ok_or(HttpClientError::InvalidTarget)?;
        let addresses = self.resolver.resolve(&host, port).await?;
        if addresses.is_empty() {
            return Err(HttpClientError::Resolution);
        }
        let mut normalized = Vec::new();
        for address in addresses {
            let ip = normalized_ip(address.ip());
            authorize_scoped_address(ip, &task.scope, task.target_gate)?;
            normalized.push(SocketAddr::new(ip, address.port()));
        }
        normalized.sort_unstable();
        normalized.dedup();
        let key = (task.id, host.clone());
        let addresses_set: BTreeSet<_> = normalized.iter().map(|address| address.ip()).collect();
        if let Some(original) = self.pins.read().get(&key).cloned() {
            verify_pin(
                &host,
                &original,
                &normalized
                    .iter()
                    .map(|address| address.ip())
                    .collect::<Vec<_>>(),
            )?;
        } else {
            self.pins.write().insert(key, addresses_set);
        }
        Ok(PinnedTarget {
            scheme: url.scheme().into(),
            host,
            port,
            addresses: normalized,
        })
    }

    pub async fn execute(
        &self,
        task: &Task,
        intent_id: Id,
        request: &HttpRequest,
        traffic: &TrafficBook,
    ) -> Result<Exchange, HttpClientError> {
        let pinned = self.resolve_target(task, &request.url).await?;
        let _noise = self.governor.acquire(&pinned.host).await;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(600))
            .connect_timeout(Duration::from_secs(15))
            .user_agent("acedia/0.1")
            .no_proxy()
            .resolve_to_addrs(&pinned.host, &pinned.addresses)
            .build()?;
        if request.headers.len() > MAX_HEADER_COUNT
            || request.body.len() > MAX_TOOL_BODY
            || request
                .headers
                .iter()
                .any(|(name, value)| name.len() > 256 || value.len() > MAX_HEADER_BYTES)
        {
            return Err(HttpClientError::RequestTooLarge);
        }
        let method = reqwest::Method::from_bytes(request.method.as_bytes())
            .map_err(|_| HttpClientError::InvalidTarget)?;
        let mut outgoing = client
            .request(method.clone(), &request.url)
            .body(request.body.clone());
        for (name, value) in &request.headers {
            outgoing = outgoing.header(
                http::HeaderName::from_bytes(name.as_bytes())
                    .map_err(|_| HttpClientError::RequestTooLarge)?,
                http::HeaderValue::from_str(value).map_err(|_| HttpClientError::RequestTooLarge)?,
            );
        }
        let started = Instant::now();
        let response = outgoing.send().await?;
        let status = response.status().as_u16();
        self.governor.observe(&pinned.host, status);
        let headers: Vec<(String, String)> = response
            .headers()
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_owned(),
                    String::from_utf8_lossy(value.as_bytes()).into_owned(),
                )
            })
            .collect();
        let body = bounded_body(response, MAX_TOOL_BODY).await?;
        let exchange_id = Uuid::new_v4();
        let exchange = Exchange {
            id: exchange_id,
            task_id: Some(task.id),
            session_id: Some(intent_id.to_string()),
            source: "tool/http".into(),
            created_at: acedia_core::now(),
            method: method.as_str().into(),
            url: request.url.clone(),
            request_headers: request.headers.clone(),
            request_body: CapturedBody::new(request.body.clone()),
            response_status: Some(status),
            response_headers: headers,
            response_body: CapturedBody::new(body),
            duration_ms: started.elapsed().as_millis() as u64,
            parent_id: None,
            labels: BTreeMap::new(),
            sequence: 0,
        };
        traffic.insert(exchange)?;
        // the caller and the model only ever see the masked stored copy; the
        // raw headers stay sealed inside the traffic book.
        traffic
            .get(exchange_id)
            .ok_or(HttpClientError::Capture(TrafficError::IncompleteBody))
    }
}

impl ScopedHttpClient {
    /// re-sends a stored exchange, as it was recorded or as an operator
    /// edited it. the request passes the same gate as any other request of
    /// the task before any connection is opened: authorization, scope, the
    /// target gate, the resolved addresses and the pin of the host. redirects
    /// are not followed, no cookie is kept and compression is not negotiated,
    /// so the request goes out as it was edited. the answer is cut at two
    /// mebibytes and marked as cut. the exchange is recorded under the one it
    /// was taken from.
    pub async fn replay(
        &self,
        task: &Task,
        parent: Id,
        edited: Option<&crate::replay::PreparedReplay>,
        traffic: &TrafficBook,
    ) -> Result<Exchange, HttpClientError> {
        use crate::replay::{MAX_REPLAY_RESPONSE, ReplayHeader, ReplayRequest, prepare};
        let stored = traffic.get(parent).ok_or_else(|| {
            HttpClientError::Capture(TrafficError::Replay("unknown exchange".into()))
        })?;
        let prepared = match edited {
            Some(prepared) => prepared.clone(),
            None => {
                if !stored.can_replay() {
                    return Err(HttpClientError::Capture(TrafficError::IncompleteBody));
                }
                let raw = traffic
                    .raw_request_headers(parent)
                    .unwrap_or_else(|| stored.request_headers.clone());
                prepare(&ReplayRequest {
                    method: stored.method.clone(),
                    url: stored.url.clone(),
                    headers: raw
                        .into_iter()
                        .map(|(name, value)| ReplayHeader { name, value })
                        .collect(),
                    body: stored.request_body.bytes.clone(),
                    apply_rules: false,
                })
                .map_err(|reason| {
                    HttpClientError::Capture(TrafficError::Replay(reason.to_string()))
                })?
            }
        };
        let pinned = self.resolve_target(task, &prepared.url).await?;
        let _noise = self.governor.acquire(&pinned.host).await;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(60))
            .connect_timeout(Duration::from_secs(15))
            .no_proxy()
            .no_gzip()
            .no_deflate()
            .resolve_to_addrs(&pinned.host, &pinned.addresses)
            .build()?;
        let method = reqwest::Method::from_bytes(prepared.method.as_bytes())
            .map_err(|_| HttpClientError::InvalidTarget)?;
        let mut outgoing = client
            .request(method.clone(), &prepared.url)
            .body(prepared.body.clone());
        for (name, value) in &prepared.headers {
            outgoing = outgoing.header(
                http::HeaderName::from_bytes(name.as_bytes())
                    .map_err(|_| HttpClientError::RequestTooLarge)?,
                http::HeaderValue::from_str(value).map_err(|_| HttpClientError::RequestTooLarge)?,
            );
        }
        if let Some(host) = &prepared.host {
            outgoing = outgoing.header(http::header::HOST, host.as_str());
        }
        let started = Instant::now();
        let mut response = outgoing.send().await?;
        let status = response.status().as_u16();
        self.governor.observe(&pinned.host, status);
        let headers: Vec<(String, String)> = response
            .headers()
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_owned(),
                    String::from_utf8_lossy(value.as_bytes()).into_owned(),
                )
            })
            .collect();
        // the answer is read in pieces and cut at the limit.
        let mut body = Vec::new();
        let mut cut = false;
        while let Some(chunk) = response.chunk().await? {
            let room = MAX_REPLAY_RESPONSE.saturating_sub(body.len());
            if chunk.len() > room {
                body.extend_from_slice(&chunk[..room]);
                cut = true;
                break;
            }
            body.extend_from_slice(&chunk);
        }
        let mut replay = stored;
        replay.id = Uuid::new_v4();
        replay.parent_id = Some(parent);
        replay.created_at = acedia_core::now();
        replay.method = prepared.method.clone();
        replay.url = prepared.url.clone();
        replay.request_headers = prepared.headers.clone();
        replay.request_body = CapturedBody {
            bytes: prepared.body.clone(),
            complete: true,
            original_len: prepared.body.len(),
        };
        replay.response_status = Some(status);
        replay.response_headers = headers;
        // the length of a cut answer is not known. the stored length is the
        // part that was kept.
        replay.response_body = CapturedBody {
            original_len: body.len(),
            bytes: body,
            complete: !cut,
        };
        replay.duration_ms = started.elapsed().as_millis() as u64;
        replay.source = "replay".into();
        traffic.insert(replay.clone())?;
        traffic
            .get(replay.id)
            .ok_or(HttpClientError::Capture(TrafficError::Replay(
                "the replayed exchange was not stored".into(),
            )))
    }
}

async fn bounded_body(
    response: reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>, HttpClientError> {
    let mut stream = response.bytes_stream();
    let mut body = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if body.len().saturating_add(chunk.len()) > limit {
            return Err(HttpClientError::RequestTooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::noise::NoiseProfile;
    use crate::traffic::TrafficBook;
    use acedia_core::guard::GateDecision;
    use acedia_core::{ScopeRule, SecretBox, Task, TaskPhase};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn fixture_task() -> Task {
        let mut task = Task::new(
            uuid::Uuid::new_v4(),
            "local http fixture",
            vec![ScopeRule::allow("localhost"), ScopeRule::allow("127.0.0.1")],
        );
        task.authorized = true;
        task.phase = TaskPhase::Running;
        task.intent_budget.max_turns = 10;
        task
    }

    #[tokio::test]
    async fn local_http_is_captured_after_dns_and_scope_checks() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut client, _) = listener.accept().await.unwrap();
            let mut request = vec![0_u8; 1024];
            let size = client.read(&mut request).await.unwrap();
            assert!(String::from_utf8_lossy(&request[..size]).contains("GET /health"));
            let body = br#"{"proven":"exact body quote"}"#;
            let headers = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            client.write_all(headers.as_bytes()).await.unwrap();
            client.write_all(body).await.unwrap();
        });
        let directory = tempfile::tempdir().unwrap();
        let traffic =
            TrafficBook::new(directory.path().join("captures"), SecretBox::new([3; 32])).unwrap();
        let task = fixture_task();
        let client = ScopedHttpClient::new(NoiseGovernor::new(NoiseProfile::Off)).unwrap();
        let exchange = client
            .execute(
                &task,
                uuid::Uuid::new_v4(),
                &HttpRequest::get(format!("http://localhost:{port}/health")),
                &traffic,
            )
            .await
            .unwrap();
        assert_eq!(exchange.response_status, Some(200));
        assert!(
            String::from_utf8_lossy(&exchange.response_body.bytes).contains("exact body quote")
        );
        assert_eq!(traffic.list().len(), 1);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn denied_scope_does_not_open_a_connection() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut task = fixture_task();
        task.scope = vec![ScopeRule::allow("public.test")];
        let client = ScopedHttpClient::new(NoiseGovernor::new(NoiseProfile::Off)).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let traffic =
            TrafficBook::new(directory.path().join("captures"), SecretBox::new([3; 32])).unwrap();
        let result = client
            .execute(
                &task,
                uuid::Uuid::new_v4(),
                &HttpRequest::get(format!("http://localhost:{port}/blocked")),
                &traffic,
            )
            .await;
        assert!(matches!(
            result,
            Err(HttpClientError::Egress(EgressError::ApprovalRequired))
        ));
        drop(listener);
    }

    #[test]
    fn initial_target_refuses_credentials() {
        let task = fixture_task();
        let client = ScopedHttpClient::new(NoiseGovernor::new(NoiseProfile::Off)).unwrap();
        let decision: GateDecision = GateDecision::Allow;
        assert_eq!(decision, GateDecision::Allow);
        let result = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(client.resolve_target(&task, "http://user:pass@localhost/health"));
        assert!(matches!(result, Err(HttpClientError::InvalidTarget)));
    }
}
