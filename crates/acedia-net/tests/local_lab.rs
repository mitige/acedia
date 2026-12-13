#![forbid(unsafe_code)]
//! the local laboratory: loopback-only fixtures for traffic tests. nothing in
//! this file resolves or contacts a third-party target.

use acedia_core::{ScopeRule, SecretBox, Task, TaskPhase};
use acedia_net::Socks5Config;
use acedia_net::StreamDirection;
use acedia_net::access::TokenBook;
use acedia_net::ca::CertificateAuthority;
use acedia_net::http_client::HttpClientError;
use acedia_net::noise::{NoiseGovernor, NoiseProfile};
use acedia_net::socks5::Socks5Server;
use acedia_net::traffic::BODY_PREVIEW_LIMIT;
use acedia_net::{HttpRequest, RecordingProxy, ScopedHttpClient, TrafficBook};
use base64::Engine as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

/// a loopback http fixture with fixed routes. it answers every connection
/// until dropped.
struct LabServer {
    port: u16,
    requests: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl LabServer {
    async fn start() -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&requests);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut client, _)) = listener.accept().await else {
                    return;
                };
                counter.fetch_add(1, Ordering::SeqCst);
                let mut request = vec![0_u8; 8192];
                let size = client.read(&mut request).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&request[..size]).to_lowercase();
                let path = head
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or_default()
                    .to_owned();
                let proof = head
                    .lines()
                    .find_map(|line| line.strip_prefix("x-rewrite-proof:"))
                    .map(|value| value.trim().to_owned())
                    .unwrap_or_else(|| "missing".into());
                let (status, extra, body): (&str, String, Vec<u8>) = match path.as_str() {
                    "/echo-headers" => (
                        "200 OK",
                        "Content-Type: text/plain\r\n".to_owned(),
                        format!("x-rewrite-proof: {proof}").into_bytes(),
                    ),
                    "/redirect" => (
                        "302 Found",
                        format!("Location: http://127.0.0.1:{port}/health\r\n"),
                        b"moved".to_vec(),
                    ),
                    "/large" => (
                        "200 OK",
                        "Content-Type: text/plain\r\n".to_owned(),
                        vec![b'x'; BODY_PREVIEW_LIMIT + 4096],
                    ),
                    "/huge" => (
                        "200 OK",
                        "Content-Type: text/plain\r\n".to_owned(),
                        // longer than a replay may return, to exercise the cut.
                        vec![b'h'; acedia_net::MAX_REPLAY_RESPONSE + 4096],
                    ),
                    _ => (
                        "200 OK",
                        "Content-Type: application/json\r\n".to_owned(),
                        br#"{"service":"local laboratory","version":"fixture"}"#.to_vec(),
                    ),
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\n{extra}Content-Length: {}\r\nSet-Cookie: session=fixture\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = client.write_all(response.as_bytes()).await;
                let _ = client.write_all(&body).await;
            }
        });
        Self {
            port,
            requests,
            task,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }

    fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }
}

/// a loopback https origin whose certificate is issued by the recording ca.
struct TlsLabServer {
    port: u16,
    requests: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl TlsLabServer {
    async fn start(ca: &CertificateAuthority) -> Self {
        let requests = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&requests);
        let leaf = ca.leaf("localhost").unwrap();
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let config = rustls::ServerConfig::builder_with_provider(provider.into())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![rustls::pki_types::CertificateDer::from(
                    leaf.certificate_der.clone(),
                )],
                rustls::pki_types::PrivateKeyDer::Pkcs8(
                    rustls::pki_types::PrivatePkcs8KeyDer::from(leaf.private_key_der.clone()),
                ),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            loop {
                let Ok((client, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                counter.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let Ok(mut stream) = acceptor.accept(client).await else {
                        return;
                    };
                    let mut request = vec![0_u8; 4096];
                    if stream.read(&mut request).await.is_err() {
                        return;
                    }
                    let body = br#"{"service":"local tls laboratory"}"#;
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.write_all(body).await;
                });
            }
        });
        Self {
            port,
            requests,
            task,
        }
    }
}

impl TlsLabServer {
    fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }
}

impl Drop for TlsLabServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Drop for LabServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn task() -> Task {
    let mut task = Task::new(
        uuid::Uuid::new_v4(),
        "local laboratory recording",
        vec![ScopeRule::allow("localhost"), ScopeRule::allow("127.0.0.1")],
    );
    task.authorized = true;
    task.phase = TaskPhase::Running;
    task
}

/// the same task without authorization: nothing may be sent in its name.
fn unauthorized() -> Task {
    let mut task = task();
    task.authorized = false;
    task
}

#[tokio::test]
async fn complete_http_recording_round_trip() {
    let lab = LabServer::start().await;
    let directory = tempfile::tempdir().unwrap();
    let traffic =
        TrafficBook::new(directory.path().join("captures"), SecretBox::new([11; 32])).unwrap();
    let client = ScopedHttpClient::new(NoiseGovernor::new(NoiseProfile::Off)).unwrap();
    let intent = uuid::Uuid::new_v4();

    let health = client
        .execute(
            &task(),
            intent,
            &HttpRequest::get(lab.url("/health")),
            &traffic,
        )
        .await
        .unwrap();
    assert_eq!(health.response_status, Some(200));
    assert_eq!(health.method, "GET");
    assert_eq!(health.source, "tool/http");
    assert_eq!(health.task_id.map(|_| ()), Some(()));
    assert!(health.can_replay());
    // a sensitive response header is masked in the ordinary view and kept sealed.
    let cookie = health
        .response_headers
        .iter()
        .find(|(name, _)| name == "set-cookie")
        .map(|(_, value)| value.clone())
        .expect("the fixture sets a cookie");
    assert_eq!(cookie, "[sealed]");
    assert!(traffic.raw_request_headers(health.id).is_some());

    // redirects are recorded, never followed.
    let redirect = client
        .execute(
            &task(),
            intent,
            &HttpRequest::get(lab.url("/redirect")),
            &traffic,
        )
        .await
        .unwrap();
    assert_eq!(redirect.response_status, Some(302));
    assert_eq!(traffic.list().len(), 2);

    // a body above the preview limit is stored as an incomplete capture.
    let large = client
        .execute(
            &task(),
            intent,
            &HttpRequest::get(lab.url("/large")),
            &traffic,
        )
        .await
        .unwrap();
    assert!(!large.response_body.complete);
    assert_eq!(large.response_body.bytes.len(), BODY_PREVIEW_LIMIT);
    assert_eq!(large.response_body.original_len, BODY_PREVIEW_LIMIT + 4096);

    // replay is operator-gated: a refused decision opens no connection.
    let denied = client
        .replay(&unauthorized(), health.id, None, &traffic)
        .await;
    assert!(matches!(denied, Err(HttpClientError::UnassociatedTask)));
    assert_eq!(traffic.list().len(), 3);

    // an operator-edited replay goes out as edited. framing and hop-by-hop
    // headers are not sent. the exchange is recorded under the one it was
    // edited from.
    let edited = acedia_net::ReplayRequest {
        method: "POST".into(),
        url: lab.url("/health"),
        headers: vec![
            acedia_net::ReplayHeader {
                name: "X-Replay".into(),
                value: "edited".into(),
            },
            acedia_net::ReplayHeader {
                name: "Content-Length".into(),
                value: "9999".into(),
            },
            acedia_net::ReplayHeader {
                name: "Connection".into(),
                value: "close, X-Hop".into(),
            },
            acedia_net::ReplayHeader {
                name: "X-Hop".into(),
                value: "drop".into(),
            },
        ],
        body: b"{}".to_vec(),
        apply_rules: false,
    };
    let prepared = acedia_net::replay::prepare(&edited).unwrap();
    let before = lab.requests();
    let replayed = client
        .replay(&task(), health.id, Some(&prepared), &traffic)
        .await
        .unwrap();
    assert!(lab.requests() > before);
    assert_eq!(replayed.source, "replay");
    assert_eq!(replayed.parent_id, Some(health.id));
    assert_eq!(replayed.method, "POST");
    assert_eq!(replayed.response_status, Some(200));
    assert_eq!(replayed.request_body.bytes, b"{}");
    let sent: Vec<&str> = replayed
        .request_headers
        .iter()
        .map(|(name, _)| name.as_str())
        .collect();
    assert!(
        sent.iter()
            .any(|name| name.eq_ignore_ascii_case("x-replay"))
    );
    assert!(
        !sent
            .iter()
            .any(|name| name.eq_ignore_ascii_case("content-length"))
    );
    assert!(!sent.iter().any(|name| name.eq_ignore_ascii_case("x-hop")));
    assert_eq!(traffic.list().len(), 4);
    // a redirect is not followed.
    let redirect = acedia_net::replay::prepare(&acedia_net::ReplayRequest {
        method: "GET".into(),
        url: lab.url("/redirect"),
        headers: Vec::new(),
        body: Vec::new(),
        apply_rules: false,
    })
    .unwrap();
    let replayed = client
        .replay(&task(), large.id, Some(&redirect), &traffic)
        .await
        .unwrap();
    assert_eq!(replayed.response_status, Some(302));
    assert_eq!(traffic.list().len(), 5);
    // an answer over the limit is cut and marked as cut.
    let huge = acedia_net::replay::prepare(&acedia_net::ReplayRequest {
        method: "GET".into(),
        url: lab.url("/huge"),
        headers: Vec::new(),
        body: Vec::new(),
        apply_rules: false,
    })
    .unwrap();
    let replayed = client
        .replay(&task(), large.id, Some(&huge), &traffic)
        .await
        .unwrap();
    assert!(!replayed.response_body.complete);
    assert_eq!(
        replayed.response_body.bytes.len(),
        acedia_net::MAX_REPLAY_RESPONSE
    );
    assert_eq!(traffic.list().len(), 6);

    // the sealed archive reloads with the same bytes.
    let root = directory.path().join("captures");
    let (reloaded, loaded, rejected) = TrafficBook::open(&root, SecretBox::new([11; 32])).unwrap();
    assert_eq!((loaded, rejected), (6, 0));
    let restored = reloaded.get(health.id).unwrap();
    assert_eq!(restored.response_body.bytes, health.response_body.bytes);
    assert!(
        restored
            .response_body
            .bytes
            .windows(7)
            .any(|window| window == b"fixture")
    );
}

fn recording_proxy(
    directory: &std::path::Path,
    ca: CertificateAuthority,
    access: Arc<TokenBook>,
) -> (Arc<RecordingProxy>, TrafficBook) {
    let traffic =
        TrafficBook::new(directory.join("proxy-captures"), SecretBox::new([12; 32])).unwrap();
    let proxy = Arc::new(
        RecordingProxy::new(
            ca,
            traffic.clone(),
            NoiseGovernor::new(NoiseProfile::Off),
            access,
        )
        .unwrap(),
    );
    (proxy, traffic)
}

async fn proxied_client(ca: &CertificateAuthority, proxy_url: &str) -> reqwest::Client {
    reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(proxy_url).unwrap())
        .add_root_certificate(
            reqwest::Certificate::from_pem(ca.certificate_pem().as_bytes()).unwrap(),
        )
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

#[tokio::test]
async fn https_is_intercepted_recorded_and_governed_by_the_task_token() {
    let directory = tempfile::tempdir().unwrap();
    let ca = CertificateAuthority::ephemeral().unwrap();
    let access = Arc::new(TokenBook::new());
    let task_id = uuid::Uuid::new_v4();
    access.set_scope(
        task_id,
        acedia_net::TaskScope {
            rules: vec![ScopeRule::allow("localhost"), ScopeRule::allow("127.0.0.1")],
            target_gate: true,
        },
    );
    let token = access.issue(task_id);
    let (proxy, traffic) = recording_proxy(directory.path(), ca.clone(), access.clone());
    let handle = proxy.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let proxy_url = access.proxy_url(task_id, handle.address).unwrap();
    assert!(proxy_url.contains(&token));
    let origin = TlsLabServer::start(&ca).await;

    // a client that trusts the recording ca sends https through the proxy.
    let client = proxied_client(&ca, &proxy_url).await;
    let response = client
        .get(format!("https://localhost:{}/tls", origin.port))
        .header("Authorization", "Bearer local-fixture-token")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let body = response.text().await.unwrap();
    assert!(body.contains("local tls laboratory"));
    let recorded = traffic.list();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].task_id, Some(task_id));
    assert_eq!(recorded[0].source, "recording proxy");
    assert_eq!(
        recorded[0].url,
        format!("https://localhost:{}/tls", origin.port)
    );
    assert_eq!(recorded[0].response_status, Some(200));
    assert!(
        String::from_utf8_lossy(&recorded[0].response_body.bytes).contains("local tls laboratory")
    );
    // the intercepted credential is masked in the ordinary view and sealed for replay.
    let authorization = recorded[0]
        .request_headers
        .iter()
        .find(|(name, _)| name == "authorization")
        .map(|(_, value)| value.clone())
        .expect("the client sent an authorization header");
    assert_eq!(authorization, "[sealed]");
    let raw = traffic.raw_request_headers(recorded[0].id).unwrap();
    assert!(
        raw.iter()
            .any(|(_, value)| value == "Bearer local-fixture-token")
    );

    // plain http through the proxy is recorded under the same task.
    let lab = LabServer::start().await;
    let plain = client.get(lab.url("/health")).send().await.unwrap();
    assert_eq!(plain.status().as_u16(), 200);
    let recorded = traffic.list();
    let plain = recorded
        .iter()
        .find(|exchange| exchange.url.starts_with("http://127.0.0.1"))
        .expect("plain http exchange");
    assert_eq!(plain.task_id, Some(task_id));
    assert_eq!(plain.method, "GET");
    assert!(lab.requests() >= 1);

    // without task credentials the proxy refuses before any upstream request.
    let anonymous = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{}", handle.address.port())).unwrap())
        .add_root_certificate(
            reqwest::Certificate::from_pem(ca.certificate_pem().as_bytes()).unwrap(),
        )
        .build()
        .unwrap();
    let before = origin.requests();
    let error = anonymous
        .get(format!("https://localhost:{}/tls", origin.port))
        .send()
        .await
        .expect_err("an anonymous client is refused");
    // a refused tunnel is a connection error with its own proxy-auth kind.
    assert!(error.is_connect(), "{error}");
    assert!(
        format!("{error:?}").contains("ProxyAuthRequired"),
        "{error:?}"
    );
    assert_eq!(origin.requests(), before);
    // a wrong token is treated like no credentials, for tunnels and for
    // plain requests alike.
    let wrong = proxied_client(
        &ca,
        &format!(
            "http://{task_id}:wrong-token@127.0.0.1:{}",
            handle.address.port()
        ),
    )
    .await;
    let error = wrong
        .get(format!("https://localhost:{}/tls", origin.port))
        .send()
        .await
        .expect_err("a wrong token is refused");
    // a refused tunnel is a connection error with its own proxy-auth kind.
    assert!(error.is_connect(), "{error}");
    assert!(
        format!("{error:?}").contains("ProxyAuthRequired"),
        "{error:?}"
    );
    let plain = wrong.get(lab.url("/health")).send().await.unwrap();
    assert_eq!(plain.status().as_u16(), 407);

    // an authenticated task cannot reach a target outside its scope.
    let error = client
        .get("https://outside.test/health")
        .send()
        .await
        .expect_err("an out-of-scope target is refused");
    // a refused tunnel is a connection error; the denial record holds the reason.
    assert!(error.is_connect(), "{error}");
    assert!(
        !format!("{error:?}").contains("ProxyAuthRequired"),
        "{error:?}"
    );
    let denials: Vec<_> = traffic
        .list()
        .into_iter()
        .filter(|exchange| exchange.labels.contains_key("denied"))
        .collect();
    // two tunnels without valid credentials, one plain request with a wrong
    // token and one out-of-scope tunnel.
    assert_eq!(denials.len(), 4);
    assert_eq!(denials[0].labels["denied"], "unauthenticated");
    assert_eq!(denials[0].response_status, Some(407));
    // an undeclared host is not denied by a rule: it waits for operator approval.
    let undeclared = denials
        .iter()
        .find(|exchange| exchange.url.contains("outside.test"))
        .expect("the undeclared tunnel is recorded");
    assert_eq!(undeclared.labels["denied"], "approval_required");
    assert_eq!(undeclared.response_status, Some(403));
    // the denied exchange names the target but never carries credentials.
    assert!(
        denials
            .iter()
            .all(|exchange| exchange.request_headers.is_empty())
    );

    handle.stop().await;
    drop(client);
}

/// a loopback tcp echo server: every byte returns until the peer closes.
async fn echo_origin() -> (u16, JoinHandle<()>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.into_split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });
    (port, task)
}

/// completes rfc 1928 greeting, rfc 1929 authentication and a connect
/// request; returns the reply code and the stream.
async fn socks_connect(
    server: SocketAddr,
    credentials: Option<(&str, &str)>,
    command: u8,
    host: &str,
    port: u16,
) -> (u8, Option<tokio::net::TcpStream>) {
    let mut stream = TcpStream::connect(server).await.unwrap();
    let credentials = credentials.map(|(user, password)| (user.to_owned(), password.to_owned()));
    stream
        .write_all(&[5, 1, if credentials.is_some() { 2 } else { 0 }])
        .await
        .unwrap();
    let mut choice = [0_u8; 2];
    stream.read_exact(&mut choice).await.unwrap();
    if choice != [5, 2] {
        return (choice[1], None);
    }
    let (user, password) = credentials.unwrap();
    let mut authentication = vec![1, user.len() as u8];
    authentication.extend_from_slice(user.as_bytes());
    authentication.push(password.len() as u8);
    authentication.extend_from_slice(password.as_bytes());
    stream.write_all(&authentication).await.unwrap();
    let mut status = [0_u8; 2];
    stream.read_exact(&mut status).await.unwrap();
    if status != [1, 0] {
        return (status[1], None);
    }
    let mut request = vec![5, command, 0];
    match host.parse::<std::net::Ipv4Addr>() {
        Ok(address) => {
            request.push(1);
            request.extend_from_slice(&address.octets());
        }
        Err(_) => {
            request.push(3);
            request.push(host.len() as u8);
            request.extend_from_slice(host.as_bytes());
        }
    }
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request).await.unwrap();
    let mut reply = [0_u8; 10];
    stream.read_exact(&mut reply).await.unwrap();
    (reply[1], Some(stream))
}

#[tokio::test]
async fn socks5_connect_records_raw_tcp_streams_and_refusals() {
    let directory = tempfile::tempdir().unwrap();
    let traffic =
        TrafficBook::new(directory.path().join("socks"), SecretBox::new([13; 32])).unwrap();
    let access = Arc::new(TokenBook::new());
    let task_id = uuid::Uuid::new_v4();
    access.set_scope(
        task_id,
        acedia_net::TaskScope {
            rules: vec![ScopeRule::allow("localhost"), ScopeRule::allow("127.0.0.1")],
            target_gate: true,
        },
    );
    let token = access.issue(task_id);
    let server = Arc::new(Socks5Server::new(
        traffic.clone(),
        NoiseGovernor::new(NoiseProfile::Off),
        access,
        Socks5Config::default(),
    ));
    let handle = server.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let (origin_port, origin) = echo_origin().await;
    let user = task_id.to_string();

    // a relayed stream is captured in both directions with exact totals.
    let (code, Some(mut stream)) = socks_connect(
        handle.address,
        Some((&user, &token)),
        1,
        "127.0.0.1",
        origin_port,
    )
    .await
    else {
        panic!("connect was refused");
    };
    assert_eq!(code, 0);
    let payload: Vec<u8> = (0..20_000_u32)
        .map(|value| b'a' + (value % 26) as u8)
        .collect();
    stream.write_all(&payload).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut echoed = Vec::new();
    stream.read_to_end(&mut echoed).await.unwrap();
    assert_eq!(echoed.len(), payload.len());
    assert_eq!(echoed, payload);
    let streams = traffic.streams();
    assert_eq!(streams.len(), 1, "{streams:?}");
    let recorded = &streams[0];
    assert_eq!(recorded.task_id, Some(task_id));
    assert_eq!(recorded.host, "127.0.0.1");
    assert_eq!(recorded.port, origin_port);
    assert_eq!(recorded.client_to_server_bytes, 20_000);
    assert_eq!(recorded.server_to_client_bytes, 20_000);
    assert!(!recorded.truncated);
    assert!(recorded.denial.is_none());
    // the record keeps a bounded preview; the complete payload is sealed.
    assert_eq!(
        recorded.client_to_server.len(),
        acedia_net::traffic::STREAM_PREVIEW
    );
    assert_eq!(
        traffic
            .stream_payload(recorded.id, StreamDirection::ServerToClient)
            .unwrap(),
        payload
    );
    let raw = std::fs::read_to_string(
        directory
            .path()
            .join("socks")
            .join(format!("{}.stream", recorded.id)),
    )
    .unwrap();
    assert!(raw.starts_with("enc:v1:"));

    // a domain-name request resolves through the same scoped pins.
    let (code, Some(mut stream)) = socks_connect(
        handle.address,
        Some((&user, &token)),
        1,
        "localhost",
        origin_port,
    )
    .await
    else {
        panic!("connect was refused");
    };
    assert_eq!(code, 0, "a domain name inside the scope is relayed");
    stream.write_all(b"hello").await.unwrap();
    let mut hello = [0_u8; 5];
    stream.read_exact(&mut hello).await.unwrap();
    assert_eq!(&hello, b"hello");
    // the record is written when the stream ends.
    stream.shutdown().await.unwrap();
    let mut rest = Vec::new();
    stream.read_to_end(&mut rest).await.unwrap();
    assert!(rest.is_empty());

    // no authentication offered, a wrong token, an unsupported command and an
    // undeclared target are each refused and recorded.
    let (code, none) = socks_connect(handle.address, None, 1, "127.0.0.1", origin_port).await;
    assert_eq!(code, 0xff);
    assert!(none.is_none(), "authentication ends the conversation");
    let (code, none) = socks_connect(
        handle.address,
        Some((&user, "wrong-token")),
        1,
        "127.0.0.1",
        origin_port,
    )
    .await;
    assert_eq!(code, 1);
    assert!(none.is_none(), "authentication ends the conversation");
    let (code, none) = socks_connect(
        handle.address,
        Some((&user, &token)),
        3,
        "127.0.0.1",
        origin_port,
    )
    .await;
    assert_eq!(code, 7);
    assert!(none.is_some(), "a refusal is a reply on an open stream");
    let (code, none) =
        socks_connect(handle.address, Some((&user, &token)), 1, "10.9.9.9", 80).await;
    assert_eq!(code, 2);
    assert!(none.is_some(), "a refusal is a reply on an open stream");

    let streams = traffic.streams();
    let denials: Vec<Option<&str>> = streams
        .iter()
        .map(|stream| stream.denial.as_deref())
        .collect();
    assert_eq!(
        denials,
        [
            None,
            None,
            Some("unauthenticated"),
            Some("unauthenticated"),
            Some("command_not_supported"),
            Some("approval_required"),
        ],
        "{streams:?}"
    );
    assert!(
        streams
            .iter()
            .filter(|stream| stream.denial.is_some())
            .all(|stream| {
                stream.client_to_server_bytes == 0 && stream.server_to_client_bytes == 0
            })
    );
    handle.stop().await;
    origin.abort();
}

/// a loopback udp echo server: every datagram returns to its sender.
async fn udp_echo_origin() -> (u16, Arc<AtomicUsize>) {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let answered = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&answered);
    tokio::spawn(async move {
        let mut buffer = vec![0_u8; 65_535];
        loop {
            let Ok((length, source)) = socket.recv_from(&mut buffer).await else {
                return;
            };
            counter.fetch_add(1, Ordering::SeqCst);
            let _ = socket.send_to(&buffer[..length], source).await;
        }
    });
    (port, answered)
}

/// wraps a payload for an ipv4 destination.
fn udp_packet(port: u16, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0, 0, 0, 1, 127, 0, 0, 1];
    packet.extend_from_slice(&port.to_be_bytes());
    packet.extend_from_slice(payload);
    packet
}

/// authenticates and requests udp associate; returns the relay address and
/// the tcp control connection.
async fn socks_associate(
    server: SocketAddr,
    credentials: (&str, &str),
) -> Option<(SocketAddr, TcpStream)> {
    let mut control = TcpStream::connect(server).await.unwrap();
    control.write_all(&[5, 1, 2]).await.unwrap();
    let mut choice = [0_u8; 2];
    control.read_exact(&mut choice).await.unwrap();
    assert_eq!(choice, [5, 2]);
    let mut authentication = vec![1, credentials.0.len() as u8];
    authentication.extend_from_slice(credentials.0.as_bytes());
    authentication.push(credentials.1.len() as u8);
    authentication.extend_from_slice(credentials.1.as_bytes());
    control.write_all(&authentication).await.unwrap();
    let mut status = [0_u8; 2];
    control.read_exact(&mut status).await.unwrap();
    assert_eq!(status, [1, 0]);
    // command 3 with an unspecified ipv4 address lets the relay take the
    // client's source from its first datagram.
    control
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut reply = [0_u8; 10];
    control.read_exact(&mut reply).await.unwrap();
    if reply[1] != 0 {
        eprintln!("associate refused with {}", reply[1]);
        return None;
    }
    let relay = SocketAddr::from((
        [reply[4], reply[5], reply[6], reply[7]],
        u16::from_be_bytes([reply[8], reply[9]]),
    ));
    Some((relay, control))
}

async fn datagrams_of(traffic: &TrafficBook) -> Vec<acedia_net::RawDatagram> {
    for _ in 0..40 {
        if !traffic.datagrams().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    traffic.datagrams()
}

async fn socks_server(
    directory: &std::path::Path,
    access: Arc<TokenBook>,
    enable_udp: bool,
) -> (Arc<Socks5Server>, TrafficBook) {
    let traffic = TrafficBook::new(directory.join("udp"), SecretBox::new([14; 32])).unwrap();
    let server = Arc::new(Socks5Server::new(
        traffic.clone(),
        NoiseGovernor::new(NoiseProfile::Off),
        access,
        Socks5Config {
            enable_udp,
            ..Socks5Config::default()
        },
    ));
    (server, traffic)
}

#[tokio::test]
async fn udp_associate_relays_scoped_datagrams_and_records_each_one() {
    let directory = tempfile::tempdir().unwrap();
    let access = Arc::new(TokenBook::new());
    let task_id = uuid::Uuid::new_v4();
    access.set_scope(
        task_id,
        acedia_net::TaskScope {
            rules: vec![ScopeRule::allow("localhost"), ScopeRule::allow("127.0.0.1")],
            target_gate: true,
        },
    );
    let token = access.issue(task_id);
    let user = task_id.to_string();
    let (server, traffic) = socks_server(directory.path(), access, true).await;
    let handle = server.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let (origin_port, answered) = udp_echo_origin().await;
    let Some((relay, _control)) = socks_associate(handle.address, (&user, &token)).await else {
        panic!("udp associate was refused");
    };
    assert!(relay.ip().is_loopback());

    // a datagram is forwarded, answered and recorded in both directions.
    let client = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    client
        .send_to(&udp_packet(origin_port, b"udp ping"), relay)
        .await
        .unwrap();
    let mut buffer = vec![0_u8; 65_535];
    let (length, source) = client.recv_from(&mut buffer).await.unwrap();
    assert_eq!(source, relay);
    let (_, payload) = acedia_net::udp::parse_reply_packet(&buffer[..length]).unwrap();
    assert_eq!(payload, b"udp ping");
    assert_eq!(answered.load(Ordering::SeqCst), 1);
    let records = datagrams_of(&traffic).await;
    assert_eq!(records.len(), 2, "{records:?}");
    assert!(records.iter().all(|record| {
        record.task_id == Some(task_id)
            && record.association == records[0].association
            && record.denial.is_none()
            && record.port == origin_port
    }));
    assert_eq!(records[0].direction, "c2s");
    assert_eq!(records[1].direction, "s2c");
    assert_eq!(records[0].payload, b"udp ping");
    assert_eq!(records[1].payload, b"udp ping");

    // an undeclared target is recorded and never reaches the network.
    let mut undeclared = vec![0, 0, 0, 1, 10, 9, 9, 9];
    undeclared.extend_from_slice(&origin_port.to_be_bytes());
    undeclared.extend_from_slice(b"must not leave");
    client.send_to(&undeclared, relay).await.unwrap();
    // a fragmented datagram and an ipv6 destination are dropped.
    client
        .send_to(&[0, 0, 1, 1, 127, 0, 0, 1, 0, 80, b'x'], relay)
        .await
        .unwrap();
    client
        .send_to(
            &[
                0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 80, b'y',
            ],
            relay,
        )
        .await
        .unwrap();
    // a second client socket is not the association's pinned source.
    let stranger = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    stranger
        .send_to(&udp_packet(origin_port, b"stranger"), relay)
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(answered.load(Ordering::SeqCst), 1);
    let records = traffic.datagrams();
    let denials: Vec<&str> = records
        .iter()
        .filter_map(|record| record.denial.as_deref())
        .collect();
    assert_eq!(
        denials,
        ["approval_required", "fragmented", "unsupported_address"],
        "{records:?}"
    );
    assert!(records.iter().all(|record| record.payload != b"stranger"));
    handle.stop().await;
}

#[tokio::test]
async fn udp_associate_is_refused_unless_it_is_enabled() {
    let directory = tempfile::tempdir().unwrap();
    let access = Arc::new(TokenBook::new());
    let task_id = uuid::Uuid::new_v4();
    access.set_scope(
        task_id,
        acedia_net::TaskScope {
            rules: vec![ScopeRule::allow("127.0.0.1")],
            target_gate: false,
        },
    );
    let token = access.issue(task_id);
    let user = task_id.to_string();
    let (server, traffic) = socks_server(directory.path(), access, false).await;
    let handle = server.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    // the relay answers command not supported and records the refusal.
    let mut control = TcpStream::connect(handle.address).await.unwrap();
    control.write_all(&[5, 1, 2]).await.unwrap();
    let mut choice = [0_u8; 2];
    control.read_exact(&mut choice).await.unwrap();
    let mut authentication = vec![1, user.len() as u8];
    authentication.extend_from_slice(user.as_bytes());
    authentication.push(token.len() as u8);
    authentication.extend_from_slice(token.as_bytes());
    control.write_all(&authentication).await.unwrap();
    let mut status = [0_u8; 2];
    control.read_exact(&mut status).await.unwrap();
    control
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut reply = [0_u8; 10];
    control.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 7);
    let streams = traffic.streams();
    assert_eq!(streams.len(), 1);
    assert_eq!(streams[0].denial.as_deref(), Some("command_not_supported"));
    handle.stop().await;
}

#[tokio::test]
async fn a_marked_command_is_paced_by_the_proxy_and_an_unmarked_client_is_not() {
    let directory = tempfile::tempdir().unwrap();
    let ca = CertificateAuthority::ephemeral().unwrap();
    let access = Arc::new(TokenBook::new());
    let task_id = uuid::Uuid::new_v4();
    access.set_scope(
        task_id,
        acedia_net::TaskScope {
            rules: vec![ScopeRule::allow("localhost"), ScopeRule::allow("127.0.0.1")],
            target_gate: true,
        },
    );
    access.issue(task_id);
    let (proxy, traffic) = recording_proxy(directory.path(), ca, access.clone());
    proxy.set_noise(NoiseProfile::Quiet);
    assert_eq!(proxy.noise(), NoiseProfile::Quiet);
    let handle = proxy.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let lab = LabServer::start().await;

    // the address of a tool of acedia carries no mark. its requests are paced
    // by the client that sends them, not by the proxy.
    let plain = proxied_client_plain(&access.proxy_url(task_id, handle.address).unwrap()).await;
    let started = std::time::Instant::now();
    for _ in 0..6 {
        assert_eq!(
            plain
                .get(lab.url("/health"))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            200
        );
    }
    let unmarked = started.elapsed();
    assert_eq!(traffic.list().len(), 6);

    // the address of a command carries the mark. the proxy paces each of its
    // requests: a burst of four goes through, then the bucket of the host
    // lets one request through every half second.
    let marked =
        proxied_client_plain(&access.paced_proxy_url(task_id, handle.address).unwrap()).await;
    let started = std::time::Instant::now();
    for _ in 0..6 {
        assert_eq!(
            marked
                .get(lab.url("/health"))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            200
        );
    }
    let paced = started.elapsed();
    assert!(paced >= std::time::Duration::from_millis(750), "{paced:?}");
    assert!(
        unmarked * 3 < paced,
        "unmarked {unmarked:?}, paced {paced:?}"
    );
    // the mark changed neither the admission nor the recording: every
    // request is recorded under the task of the address, and the mark never
    // reached the target.
    let recorded = traffic.list();
    assert_eq!(recorded.len(), 12);
    assert!(
        recorded
            .iter()
            .all(|exchange| exchange.task_id == Some(task_id))
    );
    // the header that carried the credentials is kept sealed in the ordinary
    // view, and the mark never reached the target.
    assert!(recorded.iter().all(|exchange| {
        exchange
            .request_headers
            .iter()
            .filter(|(name, _)| name == "proxy-authorization")
            .all(|(_, value)| value == "[sealed]")
    }));

    // with the profile off nothing waits.
    proxy.set_noise(NoiseProfile::Off);
    let started = std::time::Instant::now();
    for _ in 0..6 {
        marked.get(lab.url("/health")).send().await.unwrap();
    }
    assert!(started.elapsed() < paced / 2, "{:?}", started.elapsed());
}

/// a client for plain http only, which needs no certificate.
async fn proxied_client_plain(proxy_url: &str) -> reqwest::Client {
    reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(proxy_url).unwrap())
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

#[tokio::test]
async fn rewrite_rules_change_what_flows_and_leave_a_trace() {
    let directory = tempfile::tempdir().unwrap();
    let ca = CertificateAuthority::ephemeral().unwrap();
    let access = Arc::new(TokenBook::new());
    let task_id = uuid::Uuid::new_v4();
    access.set_scope(
        task_id,
        acedia_net::TaskScope {
            rules: vec![ScopeRule::allow("localhost"), ScopeRule::allow("127.0.0.1")],
            target_gate: true,
        },
    );
    let token = access.issue(task_id);
    let proxy_url = access
        .proxy_url(task_id, "127.0.0.1:9".parse().unwrap())
        .unwrap();
    assert!(proxy_url.contains(&token));
    let (proxy, traffic) = recording_proxy(directory.path(), ca.clone(), access.clone());
    let header_rule = acedia_net::RewriteRule {
        id: 1,
        name: "add a proof header".into(),
        enabled: true,
        phase: acedia_net::RewritePhase::Request,
        priority: 1,
        matchers: Default::default(),
        actions: vec![acedia_net::rewrite::Action {
            kind: acedia_net::rewrite::ActionType::SetHeader,
            name: "x-rewrite-proof".into(),
            regex: String::new(),
            value: "applied".into(),
            sensitive: false,
        }],
        note: String::new(),
    };
    let mut disabled = header_rule.clone();
    disabled.id = 4;
    disabled.enabled = false;
    disabled.actions[0].value = "disabled".into();
    let body_rule = acedia_net::RewriteRule {
        id: 2,
        name: "rewrite the version".into(),
        enabled: true,
        phase: acedia_net::RewritePhase::Response,
        priority: 1,
        matchers: Default::default(),
        actions: vec![acedia_net::rewrite::Action {
            kind: acedia_net::rewrite::ActionType::ReplaceBody,
            name: String::new(),
            regex: "fixture".into(),
            value: "rewritten".into(),
            sensitive: false,
        }],
        note: String::new(),
    };
    let invalid = acedia_net::RewriteRule {
        id: 3,
        name: "change the host".into(),
        enabled: true,
        phase: acedia_net::RewritePhase::Request,
        priority: 1,
        matchers: Default::default(),
        actions: vec![acedia_net::rewrite::Action {
            kind: acedia_net::rewrite::ActionType::SetHeader,
            name: "Host".into(),
            regex: String::new(),
            value: "other.test".into(),
            sensitive: false,
        }],
        note: String::new(),
    };
    let errors = proxy.set_rewrite_rules(&[header_rule, disabled, body_rule, invalid]);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[&3].contains("cannot be rewritten"));
    assert_eq!(proxy.rewrite_rule_ids(), [1, 2]);
    let handle = proxy.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let client = proxied_client(&ca, &access.proxy_url(task_id, handle.address).unwrap()).await;
    let lab = LabServer::start().await;

    // the request header reached the target and the response body was rewritten
    // on its way back.
    let response = client.get(lab.url("/echo-headers")).send().await.unwrap();
    assert_eq!(response.status().as_u16(), 200);
    assert_eq!(response.text().await.unwrap(), "x-rewrite-proof: applied");
    let response = client.get(lab.url("/health")).send().await.unwrap();
    let body = response.text().await.unwrap();
    assert!(body.contains("\"version\":\"rewritten\""), "{body}");

    // the exchange keeps what the client sent and what the target answered;
    // the trace holds every change.
    let exchanges = traffic.list();
    let echo = exchanges
        .iter()
        .find(|exchange| exchange.url.ends_with("/echo-headers"))
        .expect("the echoed exchange");
    assert_eq!(echo.labels["rewritten"], "true");
    assert_eq!(echo.labels["rewrite_rules"], "1");
    let trace: Vec<acedia_net::TraceLine> =
        serde_json::from_str(&echo.labels["rewrite_trace"]).unwrap();
    assert_eq!(trace.len(), 1);
    assert_eq!(trace[0].field, "header:X-Rewrite-Proof");
    assert_eq!(trace[0].after.as_deref(), Some("applied"));
    assert_eq!(trace[0].before_hash, "");
    assert!(
        echo.request_headers
            .iter()
            .all(|(name, _)| name != "x-rewrite-proof")
    );
    let health = exchanges
        .iter()
        .find(|exchange| exchange.url.ends_with("/health"))
        .expect("the health exchange");
    assert_eq!(health.labels["rewrite_rules"], "1,2");
    assert!(
        String::from_utf8_lossy(&health.response_body.bytes).contains("\"version\":\"fixture\""),
        "the exchange keeps the target's response"
    );
    let trace: Vec<acedia_net::TraceLine> =
        serde_json::from_str(&health.labels["rewrite_trace"]).unwrap();
    assert_eq!(trace[1].field, "body");
    assert_eq!(
        trace[1].after.as_deref(),
        Some(health_labels_body().as_str())
    );
    assert_eq!(trace[1].before_hash.len(), 64);
    handle.stop().await;
}

fn health_labels_body() -> String {
    String::from_utf8_lossy(br#"{"service":"local laboratory","version":"rewritten"}"#).into_owned()
}

fn masked_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mask = [5_u8, 6, 7, 8];
    let mut frame = vec![
        0x80 | opcode,
        0x80 | payload.len() as u8,
        mask[0],
        mask[1],
        mask[2],
        mask[3],
    ];
    frame.extend(
        payload
            .iter()
            .enumerate()
            .map(|(index, byte)| byte ^ mask[index % 4]),
    );
    frame
}

/// a loopback server that answers a websocket handshake and echoes every
/// data frame back as an unmasked text frame.
async fn websocket_origin() -> (u16, JoinHandle<()>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut request = vec![0_u8; 4096];
                if stream.read(&mut request).await.is_err() {
                    return;
                }
                if stream
                    .write_all(
                        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: fixture\r\n\r\n",
                    )
                    .await
                    .is_err()
                {
                    return;
                }
                loop {
                    let mut head = [0_u8; 2];
                    if stream.read_exact(&mut head).await.is_err() {
                        return;
                    }
                    let opcode = head[0] & 0x0f;
                    let length = (head[1] & 0x7f) as usize;
                    let mut mask = [0_u8; 4];
                    if head[1] & 0x80 != 0 && stream.read_exact(&mut mask).await.is_err() {
                        return;
                    }
                    let mut payload = vec![0_u8; length];
                    if stream.read_exact(&mut payload).await.is_err() {
                        return;
                    }
                    if opcode == 0x8 {
                        return;
                    }
                    if head[1] & 0x80 != 0 {
                        payload = payload
                            .iter()
                            .enumerate()
                            .map(|(index, byte)| byte ^ mask[index % 4])
                            .collect();
                    }
                    let mut frame = vec![0x81, payload.len() as u8];
                    frame.extend_from_slice(&payload);
                    if stream.write_all(&frame).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (port, task)
}

/// a loopback server that sends two server-sent events and closes.
async fn sse_origin() -> (u16, JoinHandle<()>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut request = vec![0_u8; 4096];
                if stream.read(&mut request).await.is_err() {
                    return;
                }
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\nevent: first\ndata: one\n\ndata: two\n\n")
                    .await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (port, task)
}

async fn read_http_head_and_body(stream: &mut TcpStream) -> (u16, String) {
    let mut raw = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let count = stream.read(&mut chunk).await.unwrap();
        if count == 0 {
            break;
        }
        raw.extend_from_slice(&chunk[..count]);
        if raw.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text["HTTP/1.1 ".len()..]
        .split_whitespace()
        .next()
        .and_then(|status| status.parse().ok())
        .unwrap_or_default();
    (status, text)
}

#[tokio::test]
async fn websocket_and_sse_streams_are_recorded_through_the_proxy() {
    let directory = tempfile::tempdir().unwrap();
    let ca = CertificateAuthority::ephemeral().unwrap();
    let access = Arc::new(TokenBook::new());
    let task_id = uuid::Uuid::new_v4();
    access.set_scope(
        task_id,
        acedia_net::TaskScope {
            rules: vec![ScopeRule::allow("localhost"), ScopeRule::allow("127.0.0.1")],
            target_gate: true,
        },
    );
    access.issue(task_id);
    let (proxy, traffic) = recording_proxy(directory.path(), ca.clone(), access.clone());
    let handle = proxy.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let proxy_url = access.proxy_url(task_id, handle.address).unwrap();
    let (socket_port, socket_origin) = websocket_origin().await;
    let (events_port, events_origin) = sse_origin().await;

    // a websocket handshake through the proxy, then one echoed frame.
    let mut stream = TcpStream::connect(handle.address).await.unwrap();
    let authority = format!("127.0.0.1:{socket_port}");
    let credentials = proxy_url
        .strip_prefix("http://")
        .unwrap()
        .split('@')
        .next()
        .unwrap();
    let encoded = base64::engine::general_purpose::STANDARD.encode(credentials);
    stream
        .write_all(
            format!(
                "GET http://{authority}/socket HTTP/1.1\r\nHost: {authority}\r\nProxy-Authorization: Basic {encoded}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let (status, handshake) = read_http_head_and_body(&mut stream).await;
    assert_eq!(status, 101, "{handshake}");
    assert!(handshake.to_lowercase().contains("upgrade: websocket"));
    stream.write_all(&masked_frame(0x1, b"ping")).await.unwrap();
    let mut echoed = [0_u8; 6];
    stream.read_exact(&mut echoed).await.unwrap();
    assert_eq!(
        (echoed[0], echoed[1], &echoed[2..]),
        (0x81, 4, &b"ping"[..])
    );
    stream.write_all(&masked_frame(0x8, b"")).await.unwrap();
    drop(stream);

    // an event stream through the proxy reaches the client and is recorded.
    let mut stream = TcpStream::connect(handle.address).await.unwrap();
    let authority = format!("127.0.0.1:{events_port}");
    stream
        .write_all(
            format!(
                "GET http://{authority}/events HTTP/1.1\r\nHost: {authority}\r\nProxy-Authorization: Basic {encoded}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let (status, response) = read_http_head_and_body(&mut stream).await;
    assert_eq!(status, 200, "{response}");
    let mut rest = String::new();
    stream.read_to_string(&mut rest).await.unwrap();
    let body = response
        .split("\r\n\r\n")
        .nth(1)
        .unwrap_or_default()
        .to_owned()
        + &rest;
    assert!(
        body.contains("event: first") && body.contains("data: two"),
        "{body}"
    );

    // both streams are exchanges with sealed messages.
    let exchanges = traffic.list();
    let socket = exchanges
        .iter()
        .find(|exchange| exchange.url.starts_with("ws://"))
        .expect("the websocket exchange");
    assert_eq!(socket.response_status, Some(101));
    assert_eq!(socket.url, format!("ws://127.0.0.1:{socket_port}/socket"));
    assert_eq!(socket.labels["stream"], "websocket");
    assert_eq!(socket.task_id, Some(task_id));
    let events = exchanges
        .iter()
        .find(|exchange| exchange.url.ends_with("/events"))
        .expect("the event stream exchange");
    assert_eq!(events.labels["stream"], "sse");
    assert_eq!(events.response_status, Some(200));
    let page = traffic.stream_messages(socket.id, None, 0, 50);
    assert_eq!(page.message_total, 2, "{:?}", page.items);
    assert_eq!(
        (
            page.items[0].direction.as_str(),
            page.items[0].payload.clone()
        ),
        ("c2s", b"ping".to_vec())
    );
    assert_eq!(
        (
            page.items[1].direction.as_str(),
            page.items[1].payload.clone()
        ),
        ("s2c", b"ping".to_vec())
    );
    assert_eq!(page.items[0].tool_preview(), "ping");
    let page = traffic.stream_messages(events.id, None, 0, 50);
    assert_eq!(page.message_total, 2, "{:?}", page.items);
    assert_eq!(
        (page.items[0].event.as_str(), page.items[0].payload.clone()),
        ("first", b"one".to_vec())
    );
    assert_eq!(page.items[1].payload, b"two");
    assert_eq!(traffic.stream_info(socket.id), Some((2, "websocket")));
    assert_eq!(traffic.stream_info(events.id), Some((2, "sse")));
    let (reloaded, _, _) = TrafficBook::open(
        directory.path().join("proxy-captures"),
        SecretBox::new([12; 32]),
    )
    .unwrap();
    assert_eq!(
        reloaded
            .stream_messages(socket.id, None, 0, 50)
            .message_total,
        2
    );
    handle.stop().await;
    socket_origin.abort();
    events_origin.abort();
}
