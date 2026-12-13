#![forbid(unsafe_code)]

use crate::NoiseProfile;
use crate::access::{Denial, ProxyAccess, TaskScope, is_pace_marked, parse_proxy_credentials};
use crate::ca::CertificateAuthority;
use crate::egress::{EgressError, authorize_initial_target};
use crate::http_client::SystemResolver;
use crate::noise::NoiseGovernor;
use crate::proxy_stream::{StreamSink, relay_sse, relay_websocket};
use crate::resolver::ScopedResolver;
use crate::rewrite::{
    Phase, RewriteInput, RewriteRequest, RewriteResponse, Rule as RewriteRule,
    RuleSet as RewriteRuleSet,
};
use crate::traffic::{CapturedBody, Exchange, TrafficBook};
use acedia_core::{Id, now};
use futures_util::StreamExt;
use http::{HeaderValue, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use parking_lot::{Mutex, RwLock};
use reqwest::dns::Resolve;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use uuid::Uuid;

const MAX_PROXY_HEAD: usize = 32 * 1024;
const MAX_CAPTURE_BODY: usize = 2 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("proxy io failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("proxy certificate could not be issued: {0}")]
    Certificate(String),
    #[error("proxy listener must bind to loopback")]
    NonLoopback,
    #[error("malformed proxy request")]
    Malformed,
    #[error("http connection failed: {0}")]
    Connection(String),
    #[error("request or response exceeds the evidence size cap")]
    BodyTooLarge,
    #[error("traffic could not be recorded: {0}")]
    Recording(String),
    #[error("the recording proxy thread stopped")]
    Stopped,
}

/// the recording mitm proxy. every connection carries task credentials, the
/// task's scope decides the target, and each upstream connection is dialed on
/// a scoped, pinned address.
#[derive(Clone)]
pub struct RecordingProxy {
    ca: CertificateAuthority,
    traffic: TrafficBook,
    governor: NoiseGovernor,
    access: Arc<dyn ProxyAccess>,
    clients: Arc<Mutex<BTreeMap<(Id, u64), reqwest::Client>>>,
    rewrites: Arc<RwLock<Arc<RewriteRuleSet>>>,
}

/// the instance key of the sensitive-value fingerprints of the rewrite trace.
/// it lives only in this process, so a fingerprint cannot be checked elsewhere.
fn rewrite_trace_key() -> [u8; 32] {
    static KEY: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();
    *KEY.get_or_init(|| {
        use rand::RngCore;
        let mut key = [0_u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut key);
        key
    })
}

impl RecordingProxy {
    pub fn new(
        ca: CertificateAuthority,
        traffic: TrafficBook,
        governor: NoiseGovernor,
        access: Arc<dyn ProxyAccess>,
    ) -> Result<Self, ProxyError> {
        Ok(Self {
            ca,
            traffic,
            governor,
            access,
            clients: Arc::new(Mutex::new(BTreeMap::new())),
            rewrites: Arc::new(RwLock::new(Arc::new(RewriteRuleSet::default()))),
        })
    }

    /// replaces the rewrite rules of the proxy. an enabled rule that fails
    /// validation is left out and reported; the others apply at once.
    /// the longest wait of one paced request. past it the request is sent
    /// as it is: pacing never stops a command for good.
    pub const PACE_WAIT_MAX: Duration = Duration::from_secs(30);

    /// changes the noise profile the proxy paces marked requests by.
    pub fn set_noise(&self, profile: NoiseProfile) {
        self.governor.set_profile(profile);
    }

    /// the noise profile the proxy paces marked requests by.
    pub fn noise(&self) -> NoiseProfile {
        self.governor.profile()
    }

    pub fn set_rewrite_rules(&self, rules: &[RewriteRule]) -> BTreeMap<u64, String> {
        let set = Arc::new(RewriteRuleSet::compile(rules, Some(rewrite_trace_key())));
        let errors = set.load_errors().clone();
        *self.rewrites.write() = set;
        errors
    }

    pub fn rewrite_rule_ids(&self) -> Vec<u64> {
        self.rewrites.read().rule_ids()
    }

    pub fn ca(&self) -> &CertificateAuthority {
        &self.ca
    }

    /// accepts connections until the stop signal arrives.
    pub async fn serve(
        self: Arc<Self>,
        listener: TcpListener,
        mut stop: tokio::sync::watch::Receiver<bool>,
    ) {
        loop {
            tokio::select! {
                _ = stop.changed() => break,
                accepted = listener.accept() => {
                    let Ok((socket, _)) = accepted else { break };
                    let proxy = Arc::clone(&self);
                    tokio::spawn(async move {
                        if let Err(error) = proxy.accept(socket).await {
                            eprintln!("acedia proxy: {error}");
                        }
                    });
                }
            }
        }
    }

    /// binds a loopback listener inside an existing tokio runtime.
    pub async fn bind(self: &Arc<Self>, address: SocketAddr) -> Result<ProxyHandle, ProxyError> {
        if !address.ip().is_loopback() {
            return Err(ProxyError::NonLoopback);
        }
        let listener = TcpListener::bind(address).await?;
        let local_addr = listener.local_addr()?;
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(Arc::clone(self).serve(listener, stop_rx));
        Ok(ProxyHandle {
            address: local_addr,
            stop: stop_tx,
            task,
        })
    }

    /// one upstream client per task and scope snapshot: its resolver returns
    /// only scoped addresses and pins each host.
    fn upstream_client(
        &self,
        task_id: Id,
        scope: &TaskScope,
    ) -> Result<reqwest::Client, ProxyError> {
        let fingerprint = scope_fingerprint(scope);
        let mut clients = self.clients.lock();
        if let Some(client) = clients.get(&(task_id, fingerprint)) {
            return Ok(client.clone());
        }
        clients.retain(|(task, _), _| *task != task_id);
        let root = reqwest::Certificate::from_pem(self.ca.certificate_pem().as_bytes())
            .map_err(|error| ProxyError::Certificate(error.to_string()))?;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(300))
            .user_agent("acedia-recording-proxy/0.1")
            .no_proxy()
            .dns_resolver(Arc::new(ScopedResolver::new(
                Arc::new(SystemResolver),
                scope.rules.clone(),
                scope.target_gate,
            )))
            .add_root_certificate(root)
            .build()
            .map_err(|error| ProxyError::Recording(error.to_string()))?;
        clients.insert((task_id, fingerprint), client.clone());
        Ok(client)
    }

    /// resolves credentials to a task and checks the target against its scope.
    fn admit(&self, credentials: Option<&str>, url: &str) -> Result<(Id, TaskScope), Denial> {
        let task_id = self
            .access
            .task_for(credentials)
            .ok_or(Denial::Unauthenticated)?;
        let scope = self.access.scope_of(task_id).ok_or(Denial::UnknownTask)?;
        match authorize_initial_target(url, &scope.rules, usize::from(scope.target_gate)) {
            Ok(()) => Ok((task_id, scope)),
            Err(EgressError::OutsideScope) => Err(Denial::OutsideScope),
            Err(EgressError::ApprovalRequired) => Err(Denial::ApprovalRequired),
            Err(_) => Err(Denial::ForbiddenTarget),
        }
    }

    /// a refusal is evidence too: it is recorded without any upstream request.
    fn record_denial(&self, task_id: Option<Id>, method: &str, url: &str, denial: Denial) {
        let mut labels = BTreeMap::new();
        labels.insert("denied".to_owned(), denial.label().to_owned());
        labels.insert("phase".to_owned(), "egress".to_owned());
        let exchange = Exchange {
            id: Uuid::new_v4(),
            task_id,
            session_id: None,
            source: "recording proxy".into(),
            created_at: now(),
            method: method.to_owned(),
            url: url.to_owned(),
            request_headers: Vec::new(),
            request_body: CapturedBody::new(Vec::new()),
            response_status: Some(denial.status()),
            response_headers: Vec::new(),
            response_body: CapturedBody::new(denial.message().as_bytes().to_vec()),
            duration_ms: 0,
            parent_id: None,
            labels,
            sequence: 0,
        };
        if let Err(error) = self.traffic.insert(exchange) {
            eprintln!("acedia traffic: recording failed: {error}");
        }
    }

    pub async fn accept(&self, socket: TcpStream) -> Result<(), ProxyError> {
        let mut stream = BufReader::new(socket);
        // a liveness probe closes without sending anything; it is not a request.
        let Some(head) = read_head::<_, MAX_PROXY_HEAD>(&mut stream).await? else {
            return Ok(());
        };
        let first = head.split(|b| *b == b'\n').next().unwrap_or_default();
        let first = std::str::from_utf8(first)
            .map_err(|_| ProxyError::Malformed)?
            .trim();
        let method = first
            .split_ascii_whitespace()
            .next()
            .ok_or(ProxyError::Malformed)?;
        if method.eq_ignore_ascii_case("connect") {
            let Some(target) = first.split_ascii_whitespace().nth(1) else {
                return Err(ProxyError::Malformed);
            };
            let base = format!("https://{target}/");
            let url = url::Url::parse(&base).map_err(|_| ProxyError::Malformed)?;
            if url.username() != ""
                || url.password().is_some()
                || url.port_or_known_default().is_none()
            {
                return Err(ProxyError::Malformed);
            }
            let credentials = header_value(&head, "proxy-authorization")
                .and_then(|value| parse_proxy_credentials(&value));
            // a command marked its address: every request in its tunnel is
            // paced before it goes upstream.
            let paced = is_pace_marked(credentials.as_deref());
            let (task_id, scope) = match self.admit(credentials.as_deref(), &base) {
                Ok(admitted) => admitted,
                Err(denial) => {
                    self.record_denial(None, "CONNECT", &base, denial);
                    write_denial(&mut stream, denial).await?;
                    return Ok(());
                }
            };
            let host = url.host_str().ok_or(ProxyError::Malformed)?;
            let leaf = self
                .ca
                .leaf(host)
                .map_err(|error| ProxyError::Certificate(error.to_string()))?;
            stream
                .write_all(b"HTTP/1.1 200 connection established\r\ncontent-length: 0\r\n\r\n")
                .await?;
            stream.flush().await?;
            let provider = rustls::crypto::aws_lc_rs::default_provider();
            let config = rustls::ServerConfig::builder_with_provider(provider.into())
                .with_safe_default_protocol_versions()
                .map_err(|error| ProxyError::Certificate(error.to_string()))?
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(leaf.certificate_der)],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf.private_key_der)),
                )
                .map_err(|error| ProxyError::Certificate(error.to_string()))?;
            let stream = TlsAcceptor::from(Arc::new(config))
                .accept(stream)
                .await
                .map_err(ProxyError::Io)?;
            let _ = scope;
            let mut stream = BufReader::new(stream);
            let inner = read_head::<_, MAX_PROXY_HEAD>(&mut stream).await?;
            let Some(inner) = inner else {
                return Ok(());
            };
            if is_websocket_handshake(&inner) {
                return self
                    .websocket(&mut stream, &inner, Some(task_id), "https", paced)
                    .await;
            }
            let stream = PrefixedStream {
                prefix: inner.into(),
                cursor: 0,
                inner: stream,
            };
            self.serve_http_marked(stream, "https", Some(task_id), paced)
                .await
        } else if is_websocket_handshake(&head) {
            let mut stream = BufReader::new(stream);
            // the head is consumed; any buffered frame bytes stay in the reader.
            self.websocket(&mut stream, &head, None, "http", false)
                .await
        } else {
            let stream = PrefixedStream {
                prefix: head.into(),
                cursor: 0,
                inner: stream,
            };
            self.serve_http(stream, "http", None).await
        }
    }

    /// a websocket handshake is answered on the raw connection: the head goes
    /// to the target with its upgrade headers, the target's answer returns to
    /// the client, and both directions are then relayed and recorded.
    /// paces a request of a marked connection before it goes upstream. the
    /// wait is bounded, so that pacing never stops a command for good: past
    /// the bound the request is sent as it is. a request of a connection
    /// without the mark is not paced here. acedia's own http client paces
    /// its requests itself, so no request is paced twice.
    async fn pace(&self, host: &str, paced: bool) {
        if !paced {
            return;
        }
        if tokio::time::timeout(Self::PACE_WAIT_MAX, self.governor.wait(host))
            .await
            .is_err()
        {
            eprintln!("acedia proxy: pacing stopped waiting and sends the request as it is");
        }
    }

    async fn websocket<S>(
        &self,
        client: &mut BufReader<S>,
        head: &[u8],
        authenticated_task: Option<Id>,
        scheme: &str,
        paced: bool,
    ) -> Result<(), ProxyError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let text = String::from_utf8_lossy(head).into_owned();
        let mut lines = text.lines();
        let request_line = lines.next().unwrap_or_default();
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or("GET").to_owned();
        let target = parts.next().unwrap_or("/").to_owned();
        let mut headers: Vec<(String, String)> = Vec::new();
        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                headers.push((name.trim().to_lowercase(), value.trim().to_owned()));
            }
        }
        let header = |name: &str| -> Option<String> {
            headers
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.clone())
        };
        let authority = header("host").unwrap_or_default();
        let default_port = if scheme == "https" { 443 } else { 80 };
        let (host, port, path) = match url::Url::parse(&target) {
            // an absolute target names its own host
            Ok(url) if url.host_str().is_some() => (
                url.host_str().unwrap_or_default().to_owned(),
                url.port_or_known_default().unwrap_or(default_port),
                url.path().to_owned()
                    + &url
                        .query()
                        .map(|query| format!("?{query}"))
                        .unwrap_or_default(),
            ),
            _ => {
                let (host, port) = authority
                    .rsplit_once(':')
                    .and_then(|(host, port)| {
                        port.parse::<u16>().ok().map(|port| (host.to_owned(), port))
                    })
                    .unwrap_or((authority.clone(), default_port));
                (host, port, target.clone())
            }
        };
        if host.is_empty() {
            return Ok(());
        }
        let credentials =
            header("proxy-authorization").and_then(|value| parse_proxy_credentials(&value));
        let stream_url = format!("{scheme}://{host}:{port}{path}");
        let admitted = match authenticated_task {
            Some(task_id) => self
                .access
                .scope_of(task_id)
                .map(|scope| (task_id, scope))
                .ok_or(Denial::UnknownTask),
            None => self.admit(credentials.as_deref(), &stream_url),
        };
        let (task_id, scope) = match admitted {
            Ok(admitted) => admitted,
            Err(denial) => {
                self.record_denial(authenticated_task, &method, &stream_url, denial);
                write_denial(client.get_mut(), denial).await?;
                return Ok(());
            }
        };
        self.pace(&host, paced).await;
        let resolver = ScopedResolver::new(
            Arc::new(SystemResolver),
            scope.rules.clone(),
            scope.target_gate,
        );
        let Ok(name) = host.parse::<reqwest::dns::Name>() else {
            return Ok(());
        };
        let addresses: Vec<std::net::SocketAddr> = match resolver.resolve(name).await {
            Ok(addresses) => addresses.collect(),
            Err(_) => {
                write_denial(client.get_mut(), Denial::ForbiddenTarget).await?;
                return Ok(());
            }
        };
        let mut upstream: Option<Pin<Box<dyn AsyncStream>>> = None;
        for address in addresses {
            let stream = match tokio::time::timeout(
                Duration::from_secs(30),
                TcpStream::connect(SocketAddr::new(address.ip(), port)),
            )
            .await
            {
                Ok(Ok(stream)) => stream,
                _ => continue,
            };
            if scheme == "https" {
                let Ok(tls) = tls_client(stream, &host).await else {
                    continue;
                };
                upstream = Some(Box::pin(BufReader::new(tls)));
            } else {
                upstream = Some(Box::pin(BufReader::new(stream)));
            }
            break;
        }
        let Some(mut upstream) = upstream else {
            write_denial(client.get_mut(), Denial::ForbiddenTarget).await?;
            return Ok(());
        };
        // the request reaches the target with its upgrade headers.
        let mut request = format!(
            "{method} {path} HTTP/1.1\r\nhost: {host}:{port}\r\nconnection: Upgrade\r\nupgrade: websocket\r\n"
        );
        for (name, value) in &headers {
            if name.starts_with("proxy-")
                || matches!(
                    name.as_str(),
                    "host" | "connection" | "upgrade" | "keep-alive"
                )
            {
                continue;
            }
            request.push_str(&format!("{name}: {value}\r\n"));
        }
        request.push_str("\r\n");
        upstream.write_all(request.as_bytes()).await?;
        let (response, early) = match read_head_raw::<MAX_PROXY_HEAD>(&mut upstream).await {
            Ok(Some(response)) => response,
            _ => {
                write_denial(client.get_mut(), Denial::ForbiddenTarget).await?;
                return Ok(());
            }
        };
        let status = std::str::from_utf8(&response)
            .ok()
            .and_then(|text| text.split_whitespace().nth(1))
            .and_then(|status| status.parse::<u16>().ok())
            .unwrap_or(0);
        client.write_all(&response).await?;
        client.flush().await?;
        let response_headers = std::str::from_utf8(&response)
            .unwrap_or_default()
            .lines()
            .skip(1)
            .filter_map(|line| line.trim_end().split_once(':'))
            .map(|(name, value)| (name.trim().to_owned(), value.trim().to_owned()))
            .collect::<Vec<_>>();
        let exchange_id = Uuid::new_v4();
        let mut exchange = Exchange {
            id: exchange_id,
            task_id: Some(task_id),
            session_id: None,
            source: "recording proxy".into(),
            created_at: now(),
            method,
            url: websocket_url(&stream_url),
            request_headers: headers
                .iter()
                .filter(|(name, _)| !name.starts_with("proxy-"))
                .cloned()
                .collect(),
            request_body: CapturedBody::new(Vec::new()),
            response_status: Some(status),
            response_headers,
            response_body: CapturedBody::new(Vec::new()),
            duration_ms: 0,
            parent_id: None,
            labels: BTreeMap::new(),
            sequence: 0,
        };
        if status == 101 {
            exchange
                .labels
                .insert("stream".to_owned(), "websocket".into());
        }
        if let Err(error) = self.traffic.insert(exchange) {
            eprintln!("acedia traffic: recording failed: {error}");
        }
        if status != 101 {
            // a refusal is forwarded and the connection ends with it.
            let mut upstream = BufReader::new(&mut upstream);
            let _ = tokio::io::copy(&mut upstream, client).await;
            return Ok(());
        }
        let sink = Arc::new(StreamSink::new(self.traffic.clone(), exchange_id));
        // frame bytes that arrived with the answer are kept in front of it.
        let upstream = PrefixedStream {
            prefix: early.into(),
            cursor: 0,
            inner: upstream,
        };
        relay_websocket(client, upstream, sink).await;
        Ok(())
    }

    pub async fn serve_http<S>(
        &self,
        stream: S,
        scheme: &'static str,
        task_id: Option<Id>,
    ) -> Result<(), ProxyError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.serve_http_marked(stream, scheme, task_id, false).await
    }

    /// serves the requests of one client connection. `paced` tells whether a
    /// tunnel was opened by a command that marked its address.
    pub async fn serve_http_marked<S>(
        &self,
        stream: S,
        scheme: &'static str,
        task_id: Option<Id>,
        paced: bool,
    ) -> Result<(), ProxyError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let proxy = self.clone();
        let service = service_fn(move |request| {
            let proxy = proxy.clone();
            async move {
                Ok::<_, Infallible>(
                    proxy
                        .handle_http_paced(request, scheme, task_id, paced)
                        .await,
                )
            }
        });
        hyper::server::conn::http1::Builder::new()
            .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
            .await
            .map_err(|error| ProxyError::Connection(error.to_string()))?;
        Ok(())
    }

    pub async fn handle_http(
        &self,
        request: Request<Incoming>,
        scheme: &str,
        authenticated_task: Option<Id>,
    ) -> Response<ProxyBody> {
        self.handle_http_paced(request, scheme, authenticated_task, false)
            .await
    }

    /// handles one request. `paced` tells whether the connection it came on
    /// was marked for pacing, by the command that opened its tunnel.
    pub async fn handle_http_paced(
        &self,
        request: Request<Incoming>,
        scheme: &str,
        authenticated_task: Option<Id>,
        paced: bool,
    ) -> Response<ProxyBody> {
        match self
            .handle_http_inner(request, scheme, authenticated_task, paced)
            .await
        {
            Ok(response) => response,
            Err(response) => buffered(response),
        }
    }

    async fn handle_http_inner(
        &self,
        request: Request<Incoming>,
        scheme: &str,
        authenticated_task: Option<Id>,
        tunnel_paced: bool,
    ) -> Result<Response<ProxyBody>, Response<Full<Bytes>>> {
        let started = Instant::now();
        let mut exchange = Exchange {
            id: Uuid::new_v4(),
            task_id: authenticated_task,
            session_id: None,
            source: "recording proxy".into(),
            created_at: now(),
            method: request.method().to_string(),
            url: String::new(),
            request_headers: Vec::new(),
            request_body: CapturedBody::new(Vec::new()),
            response_status: None,
            response_headers: Vec::new(),
            response_body: CapturedBody::new(Vec::new()),
            duration_ms: 0,
            parent_id: None,
            labels: BTreeMap::new(),
            sequence: 0,
        };
        let Some(url) = absolute_url(&request, scheme) else {
            return Err(text_response(
                StatusCode::BAD_REQUEST,
                "absolute target and host are required",
            ));
        };
        let credentials = request
            .headers()
            .get("proxy-authorization")
            .and_then(|value| value.to_str().ok())
            .and_then(parse_proxy_credentials);
        // a plain request carries the mark of its own, in the credentials
        // the command sends with each request.
        let paced = tunnel_paced || is_pace_marked(credentials.as_deref());
        let admitted = match authenticated_task {
            // a tunnel was admitted at connect time; its task still needs a scope.
            Some(task_id) => self
                .access
                .scope_of(task_id)
                .map(|scope| (task_id, scope))
                .ok_or(Denial::UnknownTask),
            None => self.admit(credentials.as_deref(), &url),
        };
        let (task_id, scope) = match admitted {
            Ok(admitted) => admitted,
            Err(denial) => {
                self.record_denial(authenticated_task, request.method().as_str(), &url, denial);
                return Err(text_response(
                    StatusCode::from_u16(denial.status()).unwrap_or(StatusCode::FORBIDDEN),
                    denial.message(),
                ));
            }
        };
        exchange.task_id = Some(task_id);
        let Ok(client) = self.upstream_client(task_id, &scope) else {
            return Err(text_response(
                StatusCode::BAD_GATEWAY,
                "upstream client is unavailable",
            ));
        };
        let (parts, body) = request.into_parts();
        let method = parts.method.clone();
        let mut outgoing_headers = Vec::new();
        for (name, value) in &parts.headers {
            if matches!(
                name.as_str(),
                "connection"
                    | "proxy-connection"
                    | "proxy-authorization"
                    | "content-length"
                    | "transfer-encoding"
                    | "te"
                    | "trailer"
                    | "upgrade"
            ) {
                continue;
            }
            outgoing_headers.push((name.as_str().to_owned(), value.as_bytes().to_vec()));
        }
        exchange.url = url.clone();
        exchange.request_headers = parts
            .headers
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_owned(),
                    String::from_utf8_lossy(value.as_bytes()).into_owned(),
                )
            })
            .collect();
        let body = match Limited::new(body, MAX_CAPTURE_BODY).collect().await {
            Ok(body) => body.to_bytes().to_vec(),
            Err(_) => {
                return Err(text_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "request body exceeds the capture cap",
                ));
            }
        };
        exchange.request_body = CapturedBody::new(body.clone());
        let url_value = match url::Url::parse(&url) {
            Ok(url) => url,
            Err(_) => {
                return Err(text_response(
                    StatusCode::BAD_REQUEST,
                    "target url is malformed",
                ));
            }
        };
        let Some(host) = url_value.host_str() else {
            return Err(text_response(
                StatusCode::BAD_REQUEST,
                "target host is missing",
            ));
        };
        self.pace(host, paced).await;
        // the request phase runs before the target sees the request. the
        // exchange keeps what the client sent; the trace keeps the changes.
        let rules = Arc::clone(&self.rewrites.read());
        let mut trace: Vec<crate::rewrite::TraceLine> = Vec::new();
        let request_headers = exchange
            .request_headers
            .iter()
            .filter(|(name, _)| !is_hop_by_hop(name))
            .cloned()
            .collect::<Vec<_>>();
        let mut rewritten = RewriteRequest {
            method: method.as_str().to_owned(),
            url: url_value.clone(),
            headers: request_headers,
            body: body.clone(),
        };
        if rules.len(Phase::Request) > 0 {
            let result = rules.apply(
                Phase::Request,
                &RewriteInput {
                    request: rewritten.clone(),
                    response: RewriteResponse {
                        status: 200,
                        headers: Vec::new(),
                        body: Vec::new(),
                    },
                    stream: false,
                },
            );
            trace.extend(result.lines);
            if result.changed {
                rewritten = result.request;
            }
        }
        let (method, send_url, send_body) = (
            http::Method::from_bytes(rewritten.method.as_bytes()).unwrap_or(http::Method::GET),
            rewritten.url.clone(),
            rewritten.body.clone(),
        );
        let mut outgoing = client
            .request(method.clone(), send_url.as_str())
            .body(send_body);
        for (name, value) in &rewritten.headers {
            if let (Ok(name), Ok(value)) = (
                http::HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_str(value),
            ) {
                outgoing = outgoing.header(name, value);
            }
        }
        let _ = &outgoing_headers;
        match outgoing.send().await {
            Ok(response) => {
                let status = response.status();
                self.governor.observe(host, status.as_u16());
                exchange.response_status = Some(status.as_u16());
                exchange.response_headers = response
                    .headers()
                    .iter()
                    .map(|(name, value)| {
                        (
                            name.as_str().to_owned(),
                            String::from_utf8_lossy(value.as_bytes()).into_owned(),
                        )
                    })
                    .collect();
                if is_event_stream(&exchange.response_headers) {
                    return Ok(self.stream_events(response, exchange).await);
                }
                match bounded_response_body(response).await {
                    Ok(body) => {
                        let bytes = body;
                        exchange.response_body = CapturedBody::new(bytes.to_vec());
                        // the response phase sees the request as it was sent and
                        // the response the target gave.
                        let mut sent = RewriteResponse {
                            status: status.as_u16(),
                            headers: exchange.response_headers.clone(),
                            body: bytes.to_vec(),
                        };
                        if rules.len(Phase::Response) > 0 {
                            let result = rules.apply(
                                Phase::Response,
                                &RewriteInput {
                                    request: rewritten.clone(),
                                    response: sent.clone(),
                                    stream: is_event_stream(&sent.headers),
                                },
                            );
                            trace.extend(result.lines);
                            if result.changed {
                                sent = result.response;
                            }
                        }
                        let rewritten_any = trace.iter().any(|line| line.outcome == "applied");
                        if rewritten_any {
                            exchange
                                .labels
                                .insert("rewritten".to_owned(), "true".to_owned());
                            let mut ids: Vec<String> = Vec::new();
                            for line in &trace {
                                if line.outcome == "applied"
                                    && !ids.contains(&line.rule_id.to_string())
                                {
                                    ids.push(line.rule_id.to_string());
                                }
                            }
                            exchange
                                .labels
                                .insert("rewrite_rules".to_owned(), ids.join(","));
                            let mut rendered = serde_json::to_string(&trace).unwrap_or_default();
                            if rendered.len() > 64 * 1024 {
                                rendered = format!(
                                    "{}...[trace truncated: {} lines]",
                                    &rendered[..64 * 1024],
                                    trace.len()
                                );
                            }
                            exchange.labels.insert("rewrite_trace".to_owned(), rendered);
                        }
                        exchange.duration_ms = started.elapsed().as_millis() as u64;
                        let response_headers = response_headers_without_framing(&sent.headers);
                        let bytes = Bytes::from(sent.body);
                        self.record(exchange);
                        let mut outgoing = Response::builder()
                            .status(StatusCode::from_u16(sent.status).unwrap_or(status));
                        if let Some(headers) = outgoing.headers_mut() {
                            *headers = response_headers;
                        }
                        let response =
                            outgoing.body(Full::new(bytes).boxed()).unwrap_or_else(|_| {
                                text_response(
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    "response encoding failed",
                                )
                                .map(|body| body.map_err(|never| match never {}).boxed())
                            });
                        Ok(response)
                    }
                    Err(_) => Err(text_response(
                        StatusCode::BAD_GATEWAY,
                        "response body exceeds the capture cap",
                    )),
                }
            }
            Err(error) => {
                exchange.duration_ms = started.elapsed().as_millis() as u64;
                exchange.labels.insert(
                    "error".to_owned(),
                    if error.is_connect() {
                        "upstream_connection_failed".to_owned()
                    } else {
                        "upstream_request_failed".to_owned()
                    },
                );
                self.record(exchange);
                Err(text_response(
                    StatusCode::BAD_GATEWAY,
                    "upstream request failed: the target did not answer, its certificate was not trusted or its address was refused",
                ))
            }
        }
    }

    /// streams a server-sent event response to the client and records every
    /// event as it arrives.
    async fn stream_events(
        &self,
        response: reqwest::Response,
        mut exchange: Exchange,
    ) -> Response<ProxyBody> {
        let status = response.status();
        exchange.labels.insert("stream".to_owned(), "sse".into());
        let exchange_id = exchange.id;
        if let Err(error) = self.traffic.insert(exchange.clone()) {
            eprintln!("acedia traffic: recording failed: {error}");
            return buffered(text_response(
                StatusCode::BAD_GATEWAY,
                "the stream could not be recorded",
            ));
        }
        let sink = Arc::new(StreamSink::new(self.traffic.clone(), exchange_id));
        let headers = response_headers_without_framing(&exchange.response_headers);
        let (sender, receiver) = tokio::sync::mpsc::channel(4);
        tokio::spawn(relay_sse(response.bytes_stream(), sink, sender));
        let mut streamed = Response::builder().status(status);
        if let Some(target) = streamed.headers_mut() {
            *target = headers;
        }
        let streamed_body: ProxyBody =
            http_body_util::combinators::BoxBody::new(http_body_util::StreamBody::new(
                futures_util::stream::unfold(receiver, |mut receiver| async move {
                    receiver
                        .recv()
                        .await
                        .map(|chunk| (Ok(hyper::body::Frame::data(chunk)), receiver))
                }),
            ));
        streamed.body(streamed_body).unwrap_or_else(|_| {
            buffered(text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "response encoding failed",
            ))
        })
    }

    fn record(&self, exchange: Exchange) {
        if let Err(error) = self.traffic.insert(exchange) {
            eprintln!("acedia traffic: recording failed: {error}");
        }
    }
}

async fn bounded_response_body(response: reqwest::Response) -> Result<Bytes, ProxyError> {
    let mut stream = response.bytes_stream();
    let mut output = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|error| ProxyError::Recording(error.to_string()))?;
        if output.len().saturating_add(chunk.len()) > MAX_CAPTURE_BODY {
            return Err(ProxyError::BodyTooLarge);
        }
        output.extend_from_slice(&chunk);
    }
    Ok(Bytes::from(output))
}

fn absolute_url(request: &Request<Incoming>, scheme: &str) -> Option<String> {
    url_from_parts(request.uri(), request.headers(), scheme)
}

fn url_from_parts(uri: &http::Uri, headers: &http::HeaderMap, scheme: &str) -> Option<String> {
    if uri.scheme().is_some() {
        return Some(uri.to_string());
    }
    let host = headers.get(http::header::HOST)?.to_str().ok()?;
    if host.contains([' ', '\t', '\r', '\n', '@']) {
        return None;
    }
    Some(format!(
        "{scheme}://{host}{}",
        uri.path_and_query()?.as_str()
    ))
}

fn is_hop_by_hop(name: &str) -> bool {
    matches!(
        name.to_lowercase().as_str(),
        "connection"
            | "proxy-connection"
            | "proxy-authorization"
            | "content-length"
            | "transfer-encoding"
            | "te"
            | "trailer"
            | "upgrade"
    )
}

/// every response of the proxy: buffered bodies and event streams share it.
type ProxyBody = http_body_util::combinators::BoxBody<Bytes, std::convert::Infallible>;

fn buffered(response: Response<Full<Bytes>>) -> Response<ProxyBody> {
    response.map(|body| body.map_err(|never| match never {}).boxed())
}

/// an upgraded connection of either side of a relay.
trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

/// whether a request head asks for a websocket handshake.
fn is_websocket_handshake(head: &[u8]) -> bool {
    let text = String::from_utf8_lossy(head).to_lowercase();
    let mut upgrade = false;
    let mut connection = false;
    for line in text.lines().skip(1) {
        if let Some((name, value)) = line.trim_end().split_once(':') {
            if name.trim() == "upgrade" && value.contains("websocket") {
                upgrade = true;
            }
            if name.trim() == "connection" && value.contains("upgrade") {
                connection = true;
            }
        }
    }
    upgrade && connection
}

async fn tls_client(
    stream: TcpStream,
    host: &str,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, ProxyError> {
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let config = rustls::ClientConfig::builder_with_provider(provider.into())
        .with_safe_default_protocol_versions()
        .map_err(|error| ProxyError::Certificate(error.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(host.to_owned())
        .map_err(|_| ProxyError::Certificate("invalid target host".into()))?;
    tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(name, stream)
        .await
        .map_err(|error| ProxyError::Certificate(error.to_string()))
}

/// `http` becomes `ws` and `https` becomes `wss` on a recorded stream.
fn websocket_url(url: &str) -> String {
    url.replacen("https://", "wss://", 1)
        .replacen("http://", "ws://", 1)
}

/// a server-sent event stream is not held in memory upstream, so its body is
/// not rewritten here either.
fn is_event_stream(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("content-type")
            && value.to_lowercase().contains("text/event-stream")
    })
}

fn response_headers_without_framing(headers: &[(String, String)]) -> http::HeaderMap {
    let mut map = http::HeaderMap::new();
    for (name, value) in headers {
        if matches!(
            name.as_str(),
            "connection"
                | "keep-alive"
                | "proxy-authenticate"
                | "transfer-encoding"
                | "content-length"
                | "upgrade"
        ) {
            continue;
        }
        if let (Ok(name), Ok(value)) = (
            http::HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            map.append(name, value);
        }
    }
    map
}

/// a stable fingerprint of a scope snapshot; a change builds a new client.
pub(crate) fn scope_fingerprint(scope: &TaskScope) -> u64 {
    let mut hasher = Sha256::new();
    hasher.update((scope.target_gate as u8).to_le_bytes());
    for rule in &scope.rules {
        hasher.update(rule.pattern.as_bytes());
        hasher.update([0]);
        hasher.update(format!("{:?}", rule.decision).as_bytes());
        hasher.update([0]);
    }
    let digest = hasher.finalize();
    u64::from_le_bytes(digest[..8].try_into().expect("eight bytes"))
}

fn header_value(head: &[u8], name: &str) -> Option<String> {
    let text = String::from_utf8_lossy(head);
    text.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim()
            .eq_ignore_ascii_case(name)
            .then(|| value.trim().to_owned())
    })
}

async fn write_denial<W: AsyncWrite + Unpin>(
    stream: &mut W,
    denial: Denial,
) -> Result<(), ProxyError> {
    let body = denial.message();
    let response = format!(
        "HTTP/1.1 {} {}\r\ncontent-type: text/plain; charset=utf-8\r\ncontent-length: {}\r\nconnection: close{}\r\n\r\n{body}",
        denial.status(),
        reason(denial.status()),
        body.len(),
        if denial == Denial::Unauthenticated {
            "\r\nproxy-authenticate: basic realm=\"acedia\""
        } else {
            ""
        }
    );
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

fn reason(status: u16) -> &'static str {
    match status {
        403 => "forbidden",
        407 => "proxy authentication required",
        _ => "",
    }
}

fn text_response(status: StatusCode, message: &str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .header("connection", "close")
        .body(Full::new(Bytes::copy_from_slice(message.as_bytes())))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

struct PrefixedStream<S> {
    prefix: Box<[u8]>,
    cursor: usize,
    inner: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.cursor < self.prefix.len() {
            let remaining = &self.prefix[self.cursor..];
            let count = remaining.len().min(buffer.remaining());
            buffer.put_slice(&remaining[..count]);
            self.cursor += count;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buffer)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// reads one head from a plain reader and returns the bytes that followed it
/// in the same read.
async fn read_head_raw<const LIMIT: usize>(
    reader: &mut (impl AsyncRead + Unpin),
) -> Result<Option<(Vec<u8>, Vec<u8>)>, ProxyError> {
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let count = reader.read(&mut chunk).await?;
        if count == 0 {
            if buffer.is_empty() {
                return Ok(None);
            }
            return Err(ProxyError::Io(std::io::Error::other("truncated head")));
        }
        buffer.extend_from_slice(&chunk[..count]);
        if let Some(at) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            let rest = buffer.split_off(at + 4);
            return Ok(Some((buffer, rest)));
        }
        if buffer.len() > LIMIT {
            return Err(ProxyError::Io(std::io::Error::other("head too large")));
        }
    }
}

async fn read_head<S, const LIMIT: usize>(
    stream: &mut BufReader<S>,
) -> Result<Option<Vec<u8>>, ProxyError>
where
    S: AsyncRead + Unpin,
{
    let mut response = Vec::new();
    loop {
        let read = stream.read_until(b'\n', &mut response).await?;
        if read == 0 {
            if response.is_empty() {
                return Ok(None);
            }
            return Err(ProxyError::Malformed);
        }
        if response.ends_with(b"\r\n\r\n") {
            return Ok(Some(response));
        }
        if response.len() > LIMIT {
            return Err(ProxyError::Malformed);
        }
    }
}

pub struct ProxyHandle {
    pub address: SocketAddr,
    stop: tokio::sync::watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl ProxyHandle {
    pub async fn stop(self) {
        self.stop.send(true).ok();
        self.task.await.ok();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use acedia_core::ScopeRule;

    #[test]
    fn origin_form_uses_host_and_absolute_form_wins() {
        let request = Request::builder()
            .uri("http://localhost/health")
            .body(())
            .unwrap();
        assert_eq!(
            url_from_parts(request.uri(), request.headers(), "http").as_deref(),
            Some("http://localhost/health")
        );
    }

    fn proxy(access: Arc<dyn ProxyAccess>, root: &std::path::Path) -> Arc<RecordingProxy> {
        Arc::new(
            RecordingProxy::new(
                CertificateAuthority::ephemeral().unwrap(),
                TrafficBook::new(root, acedia_core::SecretBox::new([5; 32])).unwrap(),
                NoiseGovernor::new(crate::noise::NoiseProfile::Off),
                access,
            )
            .unwrap(),
        )
    }

    #[tokio::test]
    async fn an_unauthenticated_connect_is_refused_and_recorded() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let access = Arc::new(crate::access::TokenBook::new());
        let directory = tempfile::tempdir().unwrap();
        let proxy = proxy(
            Arc::clone(&access) as Arc<dyn ProxyAccess>,
            directory.path(),
        );
        let book = proxy.clone();
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            proxy.accept(stream).await.unwrap();
        });
        let mut client = TcpStream::connect(address).await.unwrap();
        client
            .write_all(b"CONNECT 127.0.0.1:1 HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n")
            .await
            .unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 407"));
        assert!(
            response
                .to_lowercase()
                .contains("proxy-authenticate: basic realm=")
        );
        task.await.unwrap();
        let denied = book.traffic.list();
        assert_eq!(denied.len(), 1);
        assert_eq!(denied[0].labels["denied"], "unauthenticated");
        assert_eq!(denied[0].response_status, Some(407));
    }

    #[test]
    fn scope_fingerprints_change_with_rules_and_gate() {
        let rules = vec![ScopeRule::allow("localhost")];
        let first = scope_fingerprint(&TaskScope {
            rules: rules.clone(),
            target_gate: true,
        });
        assert_eq!(
            first,
            scope_fingerprint(&TaskScope {
                rules: rules.clone(),
                target_gate: true
            })
        );
        assert_ne!(
            first,
            scope_fingerprint(&TaskScope {
                rules: rules.clone(),
                target_gate: false
            })
        );
        assert_ne!(
            first,
            scope_fingerprint(&TaskScope {
                rules: vec![ScopeRule::allow("localhost"), ScopeRule::deny("a.test")],
                target_gate: true
            })
        );
        let head = b"GET http://a.test/ HTTP/1.1\r\nProxy-Authorization: Basic abc\r\n\r\n";
        assert_eq!(
            header_value(head, "proxy-authorization").as_deref(),
            Some("Basic abc")
        );
    }
}
