#![forbid(unsafe_code)]
//! opt-in loopback socks5 connect listener with raw tcp recording. only
//! connect is served; every stream carries task credentials, the target gate
//! and a pinned dial precede the relay, and both directions are captured with
//! exact byte counts.

use crate::access::{Denial, ProxyAccess, TaskScope};
use crate::egress::EgressError;
use crate::egress::authorize_initial_target;
use crate::http_client::SystemResolver;
use crate::noise::NoiseGovernor;
use crate::resolver::ScopedResolver;
use crate::traffic::{RawDatagram, RawStream, TrafficBook};
use crate::udp::{self, MAX_DATAGRAM};
use acedia_core::Id;
use parking_lot::Mutex;
use reqwest::dns::Resolve as _;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use uuid::Uuid;

pub const MAX_CONCURRENT: usize = 64;
pub const MAX_BYTES_PER_DIRECTION: usize = 4 * 1024 * 1024;
/// inline preview kept in the sealed stream record; the full capture spills.
pub const STREAM_PREVIEW: usize = 8 * 1024;
/// datagrams and payload bytes one udp association may forward in total.
pub const MAX_DATAGRAMS: usize = 1000;
pub const MAX_DATAGRAM_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Socks5Config {
    pub max_concurrent: usize,
    pub max_bytes_per_direction: usize,
    pub idle_timeout: Duration,
    pub handshake_timeout: Duration,
    pub dial_timeout: Duration,
    /// how long a stream may wait for a pacing slot before it is refused.
    pub pace_timeout: Duration,
    /// udp associate is opt-in; when off the command is refused.
    pub enable_udp: bool,
    pub udp_idle_timeout: Duration,
}

impl Default for Socks5Config {
    fn default() -> Self {
        Self {
            max_concurrent: MAX_CONCURRENT,
            max_bytes_per_direction: MAX_BYTES_PER_DIRECTION,
            idle_timeout: Duration::from_secs(120),
            handshake_timeout: Duration::from_secs(10),
            dial_timeout: Duration::from_secs(30),
            pace_timeout: Duration::from_secs(30),
            enable_udp: false,
            udp_idle_timeout: Duration::from_secs(120),
        }
    }
}

#[derive(Debug, Error)]
pub enum Socks5Error {
    #[error("socks5 listener must bind to loopback")]
    NonLoopback,
    #[error("socks5 io failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("the socks5 listener thread stopped")]
    Stopped,
}

/// rfc 1929 reply codes.
const AUTH_VERSION: u8 = 0x01;
const AUTH_OK: u8 = 0x00;
const AUTH_FAILED: u8 = 0x01;

const VERSION: u8 = 0x05;
const METHOD_NO_AUTH: u8 = 0x00;
const METHOD_USERNAME: u8 = 0x02;
const METHOD_NONE_ACCEPTABLE: u8 = 0xff;
const COMMAND_CONNECT: u8 = 0x01;
const COMMAND_UDP_ASSOCIATE: u8 = 0x03;
const ADDRESS_IPV4: u8 = 0x01;
const ADDRESS_DOMAIN: u8 = 0x03;
const ADDRESS_IPV6: u8 = 0x04;

const REPLY_SUCCESS: u8 = 0x00;
const REPLY_GENERAL_FAILURE: u8 = 0x01;
const REPLY_NOT_ALLOWED: u8 = 0x02;
const REPLY_COMMAND_NOT_SUPPORTED: u8 = 0x07;
const REPLY_ADDRESS_NOT_SUPPORTED: u8 = 0x08;

/// which authentication methods a client offered.
#[derive(Debug, PartialEq, Eq)]
struct Greeting {
    no_auth: bool,
    username: bool,
}

fn parse_greeting(bytes: &[u8]) -> Option<Greeting> {
    let [version, count, methods @ ..] = bytes else {
        return None;
    };
    if *version != VERSION || *count == 0 || methods.len() != *count as usize {
        return None;
    }
    Some(Greeting {
        no_auth: methods.contains(&METHOD_NO_AUTH),
        username: methods.contains(&METHOD_USERNAME),
    })
}

/// rfc 1929 username and password. the username names the task and the
/// password is its proxy token.
fn parse_username_password(bytes: &[u8]) -> Option<(String, String)> {
    let [version, user_length, rest @ ..] = bytes else {
        return None;
    };
    if *version != AUTH_VERSION {
        return None;
    }
    let user_end = *user_length as usize;
    if rest.len() <= user_end {
        return None;
    }
    let username = String::from_utf8_lossy(&rest[..user_end]).into_owned();
    let password_length = rest[user_end] as usize;
    let password = rest.get(user_end + 1..user_end + 1 + password_length)?;
    Some((username, String::from_utf8_lossy(password).into_owned()))
}

/// a decoded rfc 1928 request.
#[derive(Debug, PartialEq, Eq)]
struct Request {
    command: u8,
    address_type: u8,
    host: String,
    port: u16,
}

fn parse_request(bytes: &[u8]) -> Result<Request, u8> {
    let [version, command, reserved, address_type, rest @ ..] = bytes else {
        return Err(REPLY_GENERAL_FAILURE);
    };
    if *version != VERSION || *reserved != 0 {
        return Err(REPLY_GENERAL_FAILURE);
    }
    let (host, rest): (String, &[u8]) = match *address_type {
        ADDRESS_IPV4 => {
            let Some(octets) = rest.get(..4) else {
                return Err(REPLY_GENERAL_FAILURE);
            };
            let octets: [u8; 4] = octets.try_into().expect("four octets");
            (Ipv4Addr::from(octets).to_string(), &rest[4..])
        }
        ADDRESS_DOMAIN => {
            let Some(length) = rest.first() else {
                return Err(REPLY_GENERAL_FAILURE);
            };
            if *length == 0 {
                return Err(REPLY_GENERAL_FAILURE);
            }
            let Some(domain) = rest.get(1..1 + *length as usize) else {
                return Err(REPLY_GENERAL_FAILURE);
            };
            let host = String::from_utf8_lossy(domain).trim().to_owned();
            if host.is_empty() {
                return Err(REPLY_GENERAL_FAILURE);
            }
            (host, &rest[1 + *length as usize..])
        }
        ADDRESS_IPV6 => {
            let Some(octets) = rest.get(..16) else {
                return Err(REPLY_GENERAL_FAILURE);
            };
            let octets: [u8; 16] = octets.try_into().expect("sixteen octets");
            (Ipv6Addr::from(octets).to_string(), &rest[16..])
        }
        _ => return Err(REPLY_ADDRESS_NOT_SUPPORTED),
    };
    let Some(port) = rest.get(..2) else {
        return Err(REPLY_GENERAL_FAILURE);
    };
    let port = u16::from_be_bytes([port[0], port[1]]);
    match *command {
        COMMAND_CONNECT | COMMAND_UDP_ASSOCIATE => Ok(Request {
            command: *command,
            address_type: *address_type,
            host,
            port,
        }),
        _ => Err(REPLY_COMMAND_NOT_SUPPORTED),
    }
}

/// the reply a client reads after its request.
fn reply(code: u8, bind: SocketAddr) -> Vec<u8> {
    let mut out = vec![VERSION, code, 0];
    match bind.ip() {
        IpAddr::V4(v4) => {
            out.push(ADDRESS_IPV4);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(ADDRESS_IPV6);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&bind.port().to_be_bytes());
    out
}

/// one scoped, pinned resolver per task and scope snapshot.
type ResolverCache = Arc<Mutex<BTreeMap<(Id, u64), Arc<ScopedResolver>>>>;

#[derive(Clone)]
pub struct Socks5Server {
    traffic: TrafficBook,
    governor: NoiseGovernor,
    access: Arc<dyn ProxyAccess>,
    config: Socks5Config,
    resolvers: ResolverCache,
    udp_enabled: Arc<std::sync::atomic::AtomicBool>,
    streams: Arc<tokio::sync::Semaphore>,
}

impl Socks5Server {
    pub fn new(
        traffic: TrafficBook,
        governor: NoiseGovernor,
        access: Arc<dyn ProxyAccess>,
        config: Socks5Config,
    ) -> Self {
        let streams = Arc::new(tokio::sync::Semaphore::new(config.max_concurrent.max(1)));
        let udp_enabled = Arc::new(std::sync::atomic::AtomicBool::new(config.enable_udp));
        Self {
            traffic,
            governor,
            access,
            config,
            resolvers: Arc::new(Mutex::new(BTreeMap::new())),
            udp_enabled,
            streams,
        }
    }

    /// udp associate stays refused until an operator opts in.
    pub fn set_udp_enabled(&self, enabled: bool) {
        self.udp_enabled
            .store(enabled, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn udp_enabled(&self) -> bool {
        self.udp_enabled.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// the resolver pins each host of one task and one scope snapshot.
    fn resolver(&self, task_id: Id, scope: &TaskScope) -> Arc<ScopedResolver> {
        let fingerprint = crate::proxy::scope_fingerprint(scope);
        let mut resolvers = self.resolvers.lock();
        if let Some(resolver) = resolvers.get(&(task_id, fingerprint)) {
            return Arc::clone(resolver);
        }
        resolvers.retain(|(task, _), _| *task != task_id);
        let resolver = Arc::new(ScopedResolver::new(
            Arc::new(SystemResolver),
            scope.rules.clone(),
            scope.target_gate,
        ));
        resolvers.insert((task_id, fingerprint), Arc::clone(&resolver));
        resolver
    }

    fn record(&self, stream: RawStream) {
        if let Err(error) = self.traffic.record_stream(stream) {
            eprintln!("acedia traffic: stream recording failed: {error}");
        }
    }

    fn record_denial(&self, task_id: Option<Id>, host: &str, port: u16, denial: &str) {
        let now = acedia_core::now();
        self.record(RawStream {
            id: Uuid::new_v4(),
            task_id,
            host: host.to_owned(),
            port,
            started_at: now,
            ended_at: now,
            client_to_server_bytes: 0,
            server_to_client_bytes: 0,
            client_to_server: Vec::new(),
            server_to_client: Vec::new(),
            truncated: false,
            denial: Some(denial.to_owned()),
            sequence: 0,
        });
    }

    pub async fn serve(self: Arc<Self>, listener: TcpListener, mut stop: watch::Receiver<bool>) {
        loop {
            tokio::select! {
                _ = stop.changed() => break,
                accepted = listener.accept() => {
                    let Ok((client, _)) = accepted else { break };
                    let server = Arc::clone(&self);
                    tokio::spawn(async move {
                        if let Err(error) = server.handle(client).await {
                            eprintln!("acedia socks5: {error}");
                        }
                    });
                }
            }
        }
    }

    pub async fn handle(&self, mut client: TcpStream) -> std::io::Result<()> {
        let handshake =
            tokio::time::timeout(self.config.handshake_timeout, self.negotiate(&mut client));
        let task_id = match handshake.await {
            Ok(Ok(task_id)) => task_id,
            Ok(Err(Negotiation::Denied(denial))) => {
                self.record_denial(None, "", 0, denial.label());
                return Ok(());
            }
            // a liveness probe closes without a greeting; nothing is recorded.
            Ok(Err(Negotiation::Closed)) | Err(_) => return Ok(()),
        };
        let request =
            tokio::time::timeout(self.config.handshake_timeout, read_request(&mut client)).await;
        let request = match request {
            Ok(Ok(request)) => request,
            Ok(Err(code)) => {
                let _ = client.write_all(&reply(code, unspecified())).await;
                self.record_denial(Some(task_id), "", 0, "malformed_request");
                return Ok(());
            }
            Err(_) => return Ok(()),
        };
        let Request {
            command,
            address_type,
            host,
            port,
        } = request;
        if command == COMMAND_UDP_ASSOCIATE {
            if !self.udp_enabled.load(std::sync::atomic::Ordering::Relaxed) {
                let _ = client
                    .write_all(&reply(REPLY_COMMAND_NOT_SUPPORTED, unspecified()))
                    .await;
                self.record_denial(Some(task_id), &host, port, "command_not_supported");
                return Ok(());
            }
            if address_type == ADDRESS_IPV6 {
                let _ = client
                    .write_all(&reply(REPLY_ADDRESS_NOT_SUPPORTED, unspecified()))
                    .await;
                self.record_denial(Some(task_id), &host, port, "address_not_supported");
                return Ok(());
            }
            return self.handle_udp_associate(client, task_id, host, port).await;
        }
        if command != COMMAND_CONNECT {
            let _ = client
                .write_all(&reply(REPLY_COMMAND_NOT_SUPPORTED, unspecified()))
                .await;
            self.record_denial(Some(task_id), &host, port, "command_not_supported");
            return Ok(());
        }
        let admitted = self
            .access
            .scope_of(task_id)
            .ok_or(Denial::UnknownTask)
            .and_then(|scope| {
                match authorize_initial_target(
                    // a url form keeps a domain name from reading as a scheme.
                    &tcp_target(&host, port),
                    &scope.rules,
                    usize::from(scope.target_gate),
                ) {
                    Ok(()) => Ok(scope),
                    Err(EgressError::OutsideScope) => Err(Denial::OutsideScope),
                    Err(EgressError::ApprovalRequired) => Err(Denial::ApprovalRequired),
                    Err(_) => Err(Denial::ForbiddenTarget),
                }
            });
        let scope = match admitted {
            Ok(scope) => scope,
            Err(denial) => {
                let _ = client
                    .write_all(&reply(REPLY_NOT_ALLOWED, unspecified()))
                    .await;
                self.record_denial(Some(task_id), &host, port, denial.label());
                return Ok(());
            }
        };
        // the stream limit applies before any pacing or dial.
        let Ok(_permit) = self.streams.clone().try_acquire_owned() else {
            let _ = client
                .write_all(&reply(REPLY_GENERAL_FAILURE, unspecified()))
                .await;
            return Ok(());
        };
        let upstream = match self.dial(task_id, &scope, &host, port).await {
            Ok(upstream) => upstream,
            Err(()) => {
                let _ = client
                    .write_all(&reply(REPLY_GENERAL_FAILURE, unspecified()))
                    .await;
                return Ok(());
            }
        };
        let bound = upstream.local_addr().unwrap_or_else(|_| unspecified());
        client.write_all(&reply(REPLY_SUCCESS, bound)).await?;

        let started_at = acedia_core::now();
        let activity = Arc::new(Mutex::new(Instant::now()));
        let mut up = Direction::capture(self.config.max_bytes_per_direction);
        let mut down = Direction::capture(self.config.max_bytes_per_direction);
        let (mut upstream_read, mut upstream_write) = upstream.into_split();
        let (mut client_read, mut client_write) = client.into_split();
        let to_server = relay(
            &mut client_read,
            &mut upstream_write,
            &mut up,
            self.config.idle_timeout,
            Arc::clone(&activity),
        );
        let to_client = relay(
            &mut upstream_read,
            &mut client_write,
            &mut down,
            self.config.idle_timeout,
            Arc::clone(&activity),
        );
        let _ = tokio::join!(to_server, to_client);
        self.record(RawStream {
            id: Uuid::new_v4(),
            task_id: Some(task_id),
            host,
            port,
            started_at,
            ended_at: acedia_core::now(),
            client_to_server_bytes: up.total,
            server_to_client_bytes: down.total,
            client_to_server: up.data,
            server_to_client: down.data,
            truncated: up.truncated || down.truncated,
            denial: None,
            sequence: 0,
        });
        Ok(())
    }

    /// rfc 1928 udp associate. the client's udp source is pinned to its first
    /// datagram, every destination passes the target gate and a scoped
    /// resolution, and the association ends with its tcp control connection,
    /// an idle interval or an exhausted budget.
    async fn handle_udp_associate(
        &self,
        mut client: TcpStream,
        task_id: Id,
        request_host: String,
        request_port: u16,
    ) -> std::io::Result<()> {
        let Ok(_permit) = self.streams.clone().try_acquire_owned() else {
            let _ = client
                .write_all(&reply(REPLY_GENERAL_FAILURE, unspecified()))
                .await;
            return Ok(());
        };
        let relay = UdpSocket::bind("127.0.0.1:0").await?;
        let upstream = UdpSocket::bind("0.0.0.0:0").await?;
        let relay_address = relay.local_addr()?;
        client
            .write_all(&reply(REPLY_SUCCESS, relay_address))
            .await?;
        let expected_ip = request_host
            .parse::<std::net::Ipv4Addr>()
            .ok()
            .filter(|address| !address.is_unspecified() && request_port != 0)
            .map(std::net::IpAddr::V4)
            .or_else(|| client.peer_addr().ok().map(|address| address.ip()));
        let association = Uuid::new_v4();
        let mut pinned_client: Option<SocketAddr> = None;
        let mut peers: BTreeSet<SocketAddr> = BTreeSet::new();
        let mut budget = Budget::default();
        let mut client_buffer = vec![0_u8; MAX_DATAGRAM];
        let mut upstream_buffer = vec![0_u8; MAX_DATAGRAM];
        let mut control = [0_u8; 1];
        let mut last_active = Instant::now();
        loop {
            let idle = tokio::time::sleep_until(tokio::time::Instant::from_std(
                last_active + self.config.udp_idle_timeout,
            ));
            tokio::select! {
                received = relay.recv_from(&mut client_buffer) => {
                    let Ok((length, source)) = received else { break };
                    // datagrams from another host, or from another source port
                    // after the first one, are not this association's client.
                    if expected_ip.is_some_and(|ip| ip != source.ip()) {
                        continue;
                    }
                    match pinned_client {
                        None => pinned_client = Some(source),
                        Some(pinned) if pinned != source => continue,
                        Some(_) => {}
                    }
                    last_active = Instant::now();
                    self.forward_datagram(
                        &upstream,
                        &mut peers,
                        task_id,
                        association,
                        &mut budget,
                        &client_buffer[..length],
                    )
                    .await;
                }
                received = upstream.recv_from(&mut upstream_buffer) => {
                    let Ok((length, source)) = received else { break };
                    // only peers this association forwarded to may answer.
                    if !peers.contains(&source) {
                        continue;
                    }
                    let Some(pinned) = pinned_client else {
                        continue;
                    };
                    let Some(packet) = udp::build_reply_packet(source, &upstream_buffer[..length]) else {
                        continue;
                    };
                    if !budget.consume(length) {
                        self.record_datagram(
                association,
                task_id,
                "s2c",
                (&source.ip().to_string(), source.port()), &[], Some("budget_exhausted"));
                        continue;
                    }
                    last_active = Instant::now();
                    if relay.send_to(&packet, pinned).await.is_ok() {
                        self.record_datagram(
                association,
                task_id,
                "s2c",
                (&source.ip().to_string(), source.port()), &upstream_buffer[..length], None);
                    }
                }
                read = client.read(&mut control) => {
                    // the control connection closes the association.
                    match read {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
                _ = idle => break,
            }
        }
        Ok(())
    }

    /// checks one client datagram against the target gate and a scoped,
    /// pinned resolution before it is forwarded. a refused datagram is
    /// recorded and dropped, never recorded as forwarded.
    async fn forward_datagram(
        &self,
        upstream: &UdpSocket,
        peers: &mut BTreeSet<SocketAddr>,
        task_id: Id,
        association: Id,
        budget: &mut Budget,
        packet: &[u8],
    ) {
        let datagram = match udp::parse_client_packet(packet) {
            Ok(datagram) => datagram,
            Err(refusal) => {
                self.record_datagram(
                    association,
                    task_id,
                    "c2s",
                    ("", 0),
                    &[],
                    Some(refusal.label()),
                );
                return;
            }
        };
        let host = match &datagram.destination {
            udp::Destination::Ip(address) => address.to_string(),
            udp::Destination::Domain(domain) => domain.clone(),
        };
        let refused = |reason: &str| {
            self.record_datagram(
                association,
                task_id,
                "c2s",
                (&host, datagram.port),
                &[],
                Some(reason),
            );
        };
        let Ok(name) = host.parse::<reqwest::dns::Name>() else {
            return refused("malformed_datagram");
        };
        let Some(scope) = self.access.scope_of(task_id) else {
            return refused("unknown_task");
        };
        match authorize_initial_target(
            &tcp_target(&host, datagram.port),
            &scope.rules,
            usize::from(scope.target_gate),
        ) {
            Ok(()) => {}
            Err(EgressError::OutsideScope) => return refused("outside_scope"),
            Err(EgressError::ApprovalRequired) => return refused("approval_required"),
            Err(_) => return refused("forbidden_target"),
        }
        let resolver = self.resolver(task_id, &scope);
        let Ok(addresses) = resolver.resolve(name).await else {
            return refused("resolution_refused");
        };
        // udp associate is ipv4 first: an ipv6-only destination is refused.
        let Some(address) = addresses
            .map(|address| SocketAddr::new(address.ip(), datagram.port))
            .find(|address| address.is_ipv4())
        else {
            return refused("unsupported_address");
        };
        if !budget.consume(datagram.payload.len()) {
            return refused("budget_exhausted");
        }
        if upstream.send_to(&datagram.payload, address).await.is_ok() {
            peers.insert(address);
            self.record_datagram(
                association,
                task_id,
                "c2s",
                (&address.ip().to_string(), datagram.port),
                &datagram.payload,
                None,
            );
        } else {
            self.record_datagram(
                association,
                task_id,
                "c2s",
                (&address.ip().to_string(), datagram.port),
                &[],
                Some("not_forwarded"),
            );
        }
    }

    fn record_datagram(
        &self,
        association: Id,
        task_id: Id,
        direction: &str,
        target: (&str, u16),
        payload: &[u8],
        denial: Option<&str>,
    ) {
        let record = RawDatagram {
            id: Uuid::new_v4(),
            association,
            task_id: Some(task_id),
            host: target.0.to_owned(),
            port: target.1,
            direction: direction.to_owned(),
            at: acedia_core::now(),
            payload: payload.to_vec(),
            denial: denial.map(str::to_owned),
            sequence: 0,
        };
        if let Err(error) = self.traffic.record_datagram(record) {
            eprintln!("acedia traffic: datagram recording failed: {error}");
        }
    }

    /// rfc 1928 greeting followed by rfc 1929 username/password. the username
    /// names the task and the password is its proxy token; a client that
    /// offers no authentication is refused, because this listener is shared.
    async fn negotiate(&self, client: &mut TcpStream) -> Result<Id, Negotiation> {
        let mut head = [0_u8; 2];
        let mut filled = 0;
        while filled < 2 {
            match client.read(&mut head[filled..]).await {
                Ok(0) if filled == 0 => return Err(Negotiation::Closed),
                Ok(0) => {
                    return Err(Negotiation::Denied(Denial::Unauthenticated));
                }
                Ok(count) => filled += count,
                Err(_) if filled == 0 => return Err(Negotiation::Closed),
                Err(_) => {
                    return Err(Negotiation::Denied(Denial::Unauthenticated));
                }
            }
        }
        let methods = read_exact(client, head[1] as usize)
            .await
            .map_err(|_| Negotiation::Denied(Denial::Unauthenticated))?;
        let Some(greeting) = parse_greeting(&[head.as_slice(), methods.as_slice()].concat()) else {
            let _ = client.write_all(&[VERSION, METHOD_NONE_ACCEPTABLE]).await;
            return Err(Negotiation::Denied(Denial::Unauthenticated));
        };
        if !greeting.username {
            let _ = client.write_all(&[VERSION, METHOD_NONE_ACCEPTABLE]).await;
            return Err(Negotiation::Denied(Denial::Unauthenticated));
        }
        client
            .write_all(&[VERSION, METHOD_USERNAME])
            .await
            .map_err(|_| Negotiation::Denied(Denial::Unauthenticated))?;
        let head = read_exact(client, 2)
            .await
            .map_err(|_| Negotiation::Denied(Denial::Unauthenticated))?;
        let rest = read_exact(client, head[1] as usize + 1)
            .await
            .map_err(|_| Negotiation::Denied(Denial::Unauthenticated))?;
        let password_length = *rest
            .last()
            .ok_or(Negotiation::Denied(Denial::Unauthenticated))?
            as usize;
        let password = read_exact(client, password_length)
            .await
            .map_err(|_| Negotiation::Denied(Denial::Unauthenticated))?;
        let credentials = [head.as_slice(), rest.as_slice(), password.as_slice()].concat();
        let Some((username, password)) = parse_username_password(&credentials) else {
            let _ = client.write_all(&[AUTH_VERSION, AUTH_FAILED]).await;
            return Err(Negotiation::Denied(Denial::Unauthenticated));
        };
        let Some(task_id) = self
            .access
            .task_for(Some(&format!("{username}:{password}")))
        else {
            let _ = client.write_all(&[AUTH_VERSION, AUTH_FAILED]).await;
            return Err(Negotiation::Denied(Denial::Unauthenticated));
        };
        client
            .write_all(&[AUTH_VERSION, AUTH_OK])
            .await
            .map_err(|_| Negotiation::Denied(Denial::Unauthenticated))?;
        Ok(task_id)
    }

    /// the target gate has passed; the pacing slot and the pinned dial follow.
    async fn dial(
        &self,
        task_id: Id,
        scope: &TaskScope,
        host: &str,
        port: u16,
    ) -> Result<TcpStream, ()> {
        if tokio::time::timeout(self.config.pace_timeout, self.governor.acquire(host))
            .await
            .is_err()
        {
            return Err(());
        }
        let resolver = self.resolver(task_id, scope);
        let name = host.parse::<reqwest::dns::Name>().map_err(|_| ())?;
        let addresses: Vec<SocketAddr> = resolver
            .resolve(name)
            .await
            .map_err(|_| ())?
            .map(|address| SocketAddr::new(address.ip(), port))
            .collect();
        for address in addresses {
            if let Ok(stream) =
                tokio::time::timeout(self.config.dial_timeout, TcpStream::connect(address)).await
                && let Ok(stream) = stream
            {
                return Ok(stream);
            }
        }
        Err(())
    }
}

/// how a socks5 handshake ended before a request.
enum Negotiation {
    Closed,
    Denied(Denial),
}

/// datagrams and payload bytes one association has forwarded.
#[derive(Default)]
struct Budget {
    datagrams: usize,
    bytes: u64,
}

impl Budget {
    fn consume(&mut self, payload: usize) -> bool {
        if self.datagrams.saturating_add(1) > MAX_DATAGRAMS
            || self.bytes.saturating_add(payload as u64) > MAX_DATAGRAM_BYTES
        {
            return false;
        }
        self.datagrams += 1;
        self.bytes += payload as u64;
        true
    }
}

/// one direction of a relay: an exact byte count and a bounded capture.
struct Direction {
    total: u64,
    data: Vec<u8>,
    truncated: bool,
    limit: usize,
}

impl Direction {
    fn capture(limit: usize) -> Self {
        Self {
            total: 0,
            data: Vec::new(),
            truncated: false,
            limit,
        }
    }

    fn push(&mut self, bytes: &[u8]) {
        self.total = self.total.saturating_add(bytes.len() as u64);
        let room = self.limit.saturating_sub(self.data.len());
        if bytes.len() > room {
            self.truncated = true;
        }
        let kept = bytes.len().min(room);
        self.data.extend_from_slice(&bytes[..kept]);
    }
}

/// copies one direction until eof or an idle interval, then half-closes the
/// writer so the other direction can finish.
async fn relay<R, W>(
    reader: &mut R,
    writer: &mut W,
    capture: &mut Direction,
    idle: Duration,
    activity: Arc<Mutex<Instant>>,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = vec![0_u8; 16 * 1024];
    loop {
        let quiet = idle.saturating_sub(activity.lock().elapsed());
        let read = match tokio::time::timeout(quiet, reader.read(&mut buffer)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(count)) => count,
            Ok(Err(error)) => {
                let _ = writer.shutdown().await;
                return Err(error);
            }
            Err(_) => break,
        };
        *activity.lock() = Instant::now();
        capture.push(&buffer[..read]);
        writer.write_all(&buffer[..read]).await?;
    }
    writer.shutdown().await
}

async fn read_exact(client: &mut TcpStream, length: usize) -> Result<Vec<u8>, ()> {
    if length == 0 {
        return Ok(Vec::new());
    }
    if length > 512 {
        return Err(());
    }
    let mut buffer = vec![0_u8; length];
    client.read_exact(&mut buffer).await.map_err(|_| ())?;
    Ok(buffer)
}

async fn read_request(client: &mut TcpStream) -> Result<Request, u8> {
    let head = read_exact(client, 4)
        .await
        .map_err(|_| REPLY_GENERAL_FAILURE)?;
    let address_type = head[3];
    let mut bytes = head;
    match address_type {
        ADDRESS_IPV4 => bytes.extend_from_slice(
            &read_exact(client, 6)
                .await
                .map_err(|_| REPLY_GENERAL_FAILURE)?,
        ),
        ADDRESS_IPV6 => bytes.extend_from_slice(
            &read_exact(client, 18)
                .await
                .map_err(|_| REPLY_GENERAL_FAILURE)?,
        ),
        ADDRESS_DOMAIN => {
            let length = read_exact(client, 1)
                .await
                .map_err(|_| REPLY_GENERAL_FAILURE)?;
            let domain = read_exact(client, length[0] as usize)
                .await
                .map_err(|_| REPLY_GENERAL_FAILURE)?;
            bytes.extend_from_slice(&length);
            bytes.extend_from_slice(&domain);
            bytes.extend_from_slice(
                &read_exact(client, 2)
                    .await
                    .map_err(|_| REPLY_GENERAL_FAILURE)?,
            );
        }
        _ => return Err(REPLY_ADDRESS_NOT_SUPPORTED),
    }
    parse_request(&bytes)
}

/// `host:port` in a form the scope parser reads as an authority.
fn tcp_target(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("tcp://[{host}]:{port}")
    } else {
        format!("tcp://{host}:{port}")
    }
}

fn unspecified() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 0))
}

/// a bound socks5 listener.
pub struct Socks5Handle {
    pub address: SocketAddr,
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl Socks5Handle {
    pub async fn stop(self) {
        self.stop.send(true).ok();
        self.task.await.ok();
    }
}

impl Socks5Server {
    pub async fn bind(self: &Arc<Self>, address: SocketAddr) -> Result<Socks5Handle, Socks5Error> {
        if !address.ip().is_loopback() {
            return Err(Socks5Error::NonLoopback);
        }
        let listener = TcpListener::bind(address).await?;
        let bound = listener.local_addr()?;
        let (stop, stop_rx) = watch::channel(false);
        let task = tokio::spawn(Arc::clone(self).serve(listener, stop_rx));
        Ok(Socks5Handle {
            address: bound,
            stop,
            task,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn greeting_username_password_and_request_are_decoded() {
        let greeting = parse_greeting(&[5, 2, 0, 2]).unwrap();
        assert!(greeting.no_auth && greeting.username);
        assert!(parse_greeting(&[4, 1, 0]).is_none());
        assert!(parse_greeting(&[5, 3, 0]).is_none());
        assert_eq!(
            parse_username_password(b"\x01\x04task\x04tok1").unwrap(),
            ("task".into(), "tok1".into())
        );
        assert!(parse_username_password(b"\x02\x04task\x04tok1").is_none());
        let request = parse_request(&[5, 1, 0, 1, 127, 0, 0, 1, 0, 80]).unwrap();
        assert_eq!(
            request,
            Request {
                command: COMMAND_CONNECT,
                address_type: 1,
                host: "127.0.0.1".into(),
                port: 80
            }
        );
        let domain = parse_request(&[
            5, 1, 0, 3, 9, b'l', b'o', b'c', b'a', b'l', b'h', b'o', b's', b't', 0x01, 0xbb,
        ])
        .unwrap();
        assert_eq!(domain.host, "localhost");
        assert_eq!(domain.port, 443);
        let ipv6 = parse_request(&[
            5, 1, 0, 4, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1,
        ])
        .unwrap();
        assert_eq!(ipv6.host, "1::1");
        assert_eq!(
            parse_request(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]),
            Err(REPLY_COMMAND_NOT_SUPPORTED)
        );
        assert_eq!(
            parse_request(&[5, 1, 0, 9, 0, 0]),
            Err(REPLY_ADDRESS_NOT_SUPPORTED)
        );
        assert!(parse_request(&[5, 1, 0]).is_err());
    }

    #[test]
    fn a_domain_target_reads_as_an_authority_not_a_scheme() {
        assert_eq!(tcp_target("localhost", 8443), "tcp://localhost:8443");
        assert_eq!(tcp_target("::1", 443), "tcp://[::1]:443");
        assert_eq!(
            acedia_core::guard::scope_host(&tcp_target("localhost", 8443)).as_deref(),
            Some("localhost")
        );
        assert_eq!(
            acedia_core::guard::scope_host(&tcp_target("::1", 443)).as_deref(),
            Some("::1")
        );
    }

    #[test]
    fn replies_carry_the_bound_address() {
        let bound: SocketAddr = "127.0.0.1:8123".parse().unwrap();
        let bytes = reply(REPLY_SUCCESS, bound);
        assert_eq!(bytes[..4], [5, 0, 0, 1]);
        assert_eq!(&bytes[4..8], &[127, 0, 0, 1]);
        assert_eq!(&bytes[8..], &8123_u16.to_be_bytes());
        let refused = reply(REPLY_NOT_ALLOWED, unspecified());
        assert_eq!(&refused[..4], &[5, 2, 0, 1]);
    }

    #[test]
    fn a_direction_counts_exact_bytes_and_marks_truncation() {
        let mut direction = Direction::capture(10);
        direction.push(b"12345");
        direction.push(b"67890123");
        assert_eq!(direction.total, 13);
        assert_eq!(direction.data, b"1234567890");
        assert!(direction.truncated);
    }
}
