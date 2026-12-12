#![forbid(unsafe_code)]

use acedia_core::guard::{GateDecision, SecretBox};
use acedia_core::model::{Id, now};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use thiserror::Error;
use url::Url;
use uuid::Uuid;

pub const BODY_PREVIEW_LIMIT: usize = 256 * 1024;
pub const INGEST_BATCH_LIMIT: usize = 50;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedBody {
    pub bytes: Vec<u8>,
    pub complete: bool,
    pub original_len: usize,
}

impl CapturedBody {
    pub fn new(bytes: Vec<u8>) -> Self {
        let original_len = bytes.len();
        let complete = original_len <= BODY_PREVIEW_LIMIT;
        Self {
            bytes: bytes.into_iter().take(BODY_PREVIEW_LIMIT).collect(),
            complete,
            original_len,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Exchange {
    pub id: Id,
    pub task_id: Option<Id>,
    pub session_id: Option<String>,
    pub source: String,
    pub created_at: i64,
    pub method: String,
    pub url: String,
    pub request_headers: Vec<(String, String)>,
    pub request_body: CapturedBody,
    pub response_status: Option<u16>,
    pub response_headers: Vec<(String, String)>,
    pub response_body: CapturedBody,
    pub duration_ms: u64,
    pub parent_id: Option<Id>,
    pub labels: BTreeMap<String, String>,
    /// arrival order inside one traffic book; timestamps alone are too coarse.
    #[serde(default)]
    pub sequence: u64,
}

/// A desktop list entry has no free text from the exchange. In particular,
/// paths, headers, session labels and both bodies stay out of the view model.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExchangeSummary {
    pub id: Id,
    pub method: &'static str,
    pub status: Option<u16>,
    pub duration_ms: u64,
    pub response_bytes: usize,
    pub response_complete: bool,
}

impl From<&Exchange> for ExchangeSummary {
    fn from(exchange: &Exchange) -> Self {
        let method = [
            "get", "head", "post", "put", "patch", "delete", "options", "connect", "trace",
        ]
        .into_iter()
        .find(|method| exchange.method.eq_ignore_ascii_case(method))
        .unwrap_or("other");
        let body = &exchange.response_body;
        Self {
            id: exchange.id,
            method,
            status: exchange.response_status.filter(|s| (100..600).contains(s)),
            duration_ms: exchange.duration_ms,
            response_bytes: body.original_len,
            response_complete: body.complete && body.original_len == body.bytes.len(),
        }
    }
}

impl Exchange {
    pub fn can_replay(&self) -> bool {
        self.request_body.complete && !self.method.is_empty() && Url::parse(&self.url).is_ok()
    }
}

/// one relayed tcp connection, or one refused request. byte totals are exact
/// even when the stored capture is truncated.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawStream {
    pub id: Id,
    pub task_id: Option<Id>,
    pub host: String,
    pub port: u16,
    pub started_at: i64,
    pub ended_at: i64,
    pub client_to_server_bytes: u64,
    pub server_to_client_bytes: u64,
    pub client_to_server: Vec<u8>,
    pub server_to_client: Vec<u8>,
    pub truncated: bool,
    pub denial: Option<String>,
    /// arrival order shared with exchanges; timestamps alone are too coarse.
    #[serde(default)]
    pub sequence: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamDirection {
    ClientToServer,
    ServerToClient,
}

impl StreamDirection {
    pub fn suffix(self) -> &'static str {
        match self {
            Self::ClientToServer => "c2s",
            Self::ServerToClient => "s2c",
        }
    }

    fn bytes_mut(self, stream: &mut RawStream) -> &mut Vec<u8> {
        match self {
            Self::ClientToServer => &mut stream.client_to_server,
            Self::ServerToClient => &mut stream.server_to_client,
        }
    }

    fn bytes_of(self, stream: &RawStream) -> &[u8] {
        match self {
            Self::ClientToServer => &stream.client_to_server,
            Self::ServerToClient => &stream.server_to_client,
        }
    }
}

/// one forwarded udp datagram, or one that the relay refused to forward.
/// fragments are not reassembled; each datagram is recorded on arrival.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawDatagram {
    pub id: Id,
    pub association: Id,
    pub task_id: Option<Id>,
    pub host: String,
    pub port: u16,
    /// `c2s` or `s2c`.
    pub direction: String,
    pub at: i64,
    pub payload: Vec<u8>,
    pub denial: Option<String>,
    #[serde(default)]
    pub sequence: u64,
}

/// one recorded websocket message or server-sent event, or the limit marker
/// of a stream that dropped messages.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamMessage {
    pub id: Id,
    pub exchange_id: Id,
    pub seq: u64,
    pub ts: i64,
    /// `c2s`, `s2c` or `meta`.
    pub direction: String,
    /// the websocket opcode: 1 text, 2 binary, 0 for an event or a marker.
    pub kind: u8,
    #[serde(default)]
    pub event: String,
    #[serde(default)]
    pub event_id: String,
    #[serde(default)]
    pub retry: i64,
    /// size of the complete payload.
    pub size: usize,
    /// the kept preview.
    pub payload: Vec<u8>,
    /// sha256 of the complete payload when it spilled to a blob.
    #[serde(default)]
    pub blob: Option<String>,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub sequence: u64,
}

impl StreamMessage {
    /// `text`, `binary`, `event` or `meta`.
    pub fn kind_label(&self) -> &'static str {
        match (self.direction.as_str(), self.kind) {
            ("meta", _) => "meta",
            (_, 1) => "text",
            (_, 2) => "binary",
            _ => "event",
        }
    }

    /// the payload as the agent reads it: at most one kibibyte of text, or
    /// half as many bytes in hex for a binary payload.
    pub fn tool_preview(&self) -> String {
        if self.kind == 2 {
            let hex: String = self
                .payload
                .iter()
                .take(512)
                .map(|byte| format!("{byte:02x}"))
                .collect();
            return format!("hex:{hex}");
        }
        String::from_utf8_lossy(&self.payload)
            .chars()
            .take(1024)
            .collect()
    }
}

/// a page of the messages of one stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamPage {
    pub items: Vec<StreamMessage>,
    /// rows including the limit marker.
    pub total: usize,
    /// recorded messages without the marker.
    pub message_total: usize,
}

/// inline stream preview kept in the sealed record; the rest spills to a blob.
pub const STREAM_PREVIEW: usize = 8 * 1024;
/// preview kept in a message row.
pub const MESSAGE_PREVIEW: usize = 4 * 1024;
/// the largest payload one message keeps.
pub const MAX_MESSAGE_PAYLOAD: usize = 1024 * 1024;
/// messages one stream keeps.
pub const MAX_STREAM_MESSAGES: usize = 10_000;
/// stored bytes one stream keeps.
pub const MAX_STREAM_BYTES: u64 = 32 * 1024 * 1024;

/// enforces the per-stream message and byte limits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StreamBudget {
    pub stored: usize,
    pub stored_bytes: u64,
    pub dropped_messages: u64,
    pub dropped_bytes: u64,
}

impl StreamBudget {
    /// admits one message after its payload was cut to the cap; a message
    /// beyond a limit is counted as dropped.
    pub fn admit(&mut self, size: usize) -> bool {
        let cost = size.min(MAX_MESSAGE_PAYLOAD) as u64;
        if self.stored >= MAX_STREAM_MESSAGES || self.stored_bytes + cost > MAX_STREAM_BYTES {
            self.dropped_messages += 1;
            self.dropped_bytes += size as u64;
            return false;
        }
        self.stored += 1;
        self.stored_bytes += cost;
        true
    }

    pub fn exhausted(&self) -> bool {
        self.dropped_messages > 0
    }
}

/// one message to record.
pub struct MessageRow {
    pub direction: &'static str,
    pub kind: u8,
    pub event: String,
    pub event_id: String,
    pub retry: i64,
    pub payload: Vec<u8>,
}

#[derive(Error, Debug)]
pub enum TrafficError {
    #[error("traffic batch contains more than 50 entries")]
    BatchTooLarge,
    #[error("invalid url scheme; only http and https are captured")]
    Scheme,
    #[error("replay refuses an incomplete request body")]
    IncompleteBody,
    #[error("target is not authorized for replay")]
    ScopeDenied,
    #[error("traffic storage failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("traffic encoding failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("cryptographic evidence error: {0}")]
    Crypto(String),
    #[error("invalid recorded method")]
    Method,
    #[error("replay failed: {0}")]
    Replay(String),
}

pub fn is_text_content(headers: &[(String, String)]) -> bool {
    let kind = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .map(|(_, value)| value.to_lowercase())
        .unwrap_or_default();
    kind.is_empty()
        || kind.starts_with("text/")
        || [
            "json",
            "xml",
            "javascript",
            "x-www-form-urlencoded",
            "html",
            "yaml",
            "graphql",
        ]
        .iter()
        .any(|part| kind.contains(part))
}

pub fn sanitize_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(name, value)| {
            let masked = matches!(
                name.to_lowercase().as_str(),
                "authorization" | "proxy-authorization" | "cookie" | "set-cookie" | "x-api-key"
            );
            (
                name.to_lowercase(),
                if masked {
                    "[sealed]".into()
                } else {
                    value.clone()
                },
            )
        })
        .collect()
}

#[derive(Clone)]
pub struct TrafficBook {
    entries: Arc<RwLock<BTreeMap<Id, Exchange>>>,
    streams: Arc<RwLock<BTreeMap<Id, RawStream>>>,
    datagrams: Arc<RwLock<BTreeMap<Id, RawDatagram>>>,
    messages: Arc<RwLock<BTreeMap<(Id, u64), StreamMessage>>>,
    sequences: Arc<RwLock<BTreeMap<Id, u64>>>,
    markers: Arc<RwLock<BTreeMap<Id, (Id, u64)>>>,
    root: PathBuf,
    secrets: SecretBox,
    sequence: Arc<std::sync::atomic::AtomicU64>,
}

impl TrafficBook {
    pub fn new(root: impl Into<PathBuf>, secrets: SecretBox) -> Result<Self, TrafficError> {
        let root = root.into();
        std::fs::create_dir_all(&root)?;
        Ok(Self {
            entries: Arc::new(RwLock::new(BTreeMap::new())),
            streams: Arc::new(RwLock::new(BTreeMap::new())),
            datagrams: Arc::new(RwLock::new(BTreeMap::new())),
            messages: Arc::new(RwLock::new(BTreeMap::new())),
            sequences: Arc::new(RwLock::new(BTreeMap::new())),
            markers: Arc::new(RwLock::new(BTreeMap::new())),
            root,
            secrets,
            sequence: Arc::new(std::sync::atomic::AtomicU64::new(1)),
        })
    }

    /// reloads every sealed exchange from disk so recorded evidence stays
    /// reachable after a restart. a tampered or unreadable file is skipped and
    /// counted, never rewritten or trusted.
    pub fn open(
        root: impl Into<PathBuf>,
        secrets: SecretBox,
    ) -> Result<(Self, usize, usize), TrafficError> {
        let book = Self::new(root, secrets)?;
        let mut loaded = 0;
        let mut rejected = 0;
        for entry in std::fs::read_dir(&book.root)? {
            let Ok(entry) = entry else {
                rejected += 1;
                continue;
            };
            if !entry.path().extension().is_some_and(|ext| ext == "traffic") {
                continue;
            }
            let restored = std::fs::read_to_string(entry.path())
                .ok()
                .and_then(|sealed| book.secrets.open("traffic.exchange", &sealed).ok())
                .and_then(|document| serde_json::from_slice::<Exchange>(&document).ok());
            match restored {
                Some(exchange) => {
                    book.entries.write().insert(exchange.id, exchange);
                    loaded += 1;
                }
                None => rejected += 1,
            }
        }
        for entry in std::fs::read_dir(&book.root)? {
            let Ok(entry) = entry else {
                continue;
            };
            let path = entry.path();
            let is_stream = path.extension().is_some_and(|ext| ext == "stream");
            if path.extension().is_some_and(|ext| ext == "message") {
                let restored = path
                    .file_stem()
                    .and_then(|stem| stem.to_str())
                    .and_then(|stem| stem.parse::<Id>().ok())
                    .and_then(|id| {
                        std::fs::read_to_string(&path).ok().and_then(|sealed| {
                            book.secrets
                                .open(&format!("traffic.message.{id}"), &sealed)
                                .ok()
                        })
                    })
                    .and_then(|document| serde_json::from_slice::<StreamMessage>(&document).ok());
                if let Some(message) = restored {
                    let mut sequences = book.sequences.write();
                    let next = sequences.entry(message.exchange_id).or_insert(0);
                    *next = (*next).max(message.seq);
                    if message.direction == "meta" {
                        book.markers
                            .write()
                            .insert(message.exchange_id, (message.id, message.seq));
                    }
                    book.messages
                        .write()
                        .insert((message.exchange_id, message.seq), message);
                }
                continue;
            }
            if path.extension().is_some_and(|ext| ext == "datagram") {
                let restored = path
                    .file_stem()
                    .and_then(|stem| stem.to_str())
                    .and_then(|stem| stem.parse::<Id>().ok())
                    .and_then(|id| {
                        std::fs::read_to_string(&path).ok().and_then(|sealed| {
                            book.secrets
                                .open(&format!("traffic.datagram.{id}"), &sealed)
                                .ok()
                        })
                    })
                    .and_then(|document| serde_json::from_slice::<RawDatagram>(&document).ok());
                if let Some(datagram) = restored {
                    book.datagrams.write().insert(datagram.id, datagram);
                }
                continue;
            }
            let Some(stem) = path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .map(str::to_owned)
            else {
                continue;
            };
            if !is_stream {
                continue;
            }
            if entry.path().extension().is_some_and(|ext| ext != "stream") {
                continue;
            }
            let restored = stem.parse::<Id>().ok().and_then(|id| {
                std::fs::read_to_string(entry.path())
                    .ok()
                    .and_then(|sealed| {
                        book.secrets
                            .open(&format!("traffic.stream.{id}"), &sealed)
                            .ok()
                    })
                    .and_then(|document| serde_json::from_slice::<RawStream>(&document).ok())
            });
            if let Some(stream) = restored {
                book.streams.write().insert(stream.id, stream);
            }
        }
        if let Some(last) = book
            .messages
            .read()
            .values()
            .map(|message| message.sequence)
            .max()
        {
            book.sequence
                .fetch_max(last + 1, std::sync::atomic::Ordering::Relaxed);
        }
        if let Some(last) = book
            .datagrams
            .read()
            .values()
            .map(|datagram| datagram.sequence)
            .max()
        {
            book.sequence
                .fetch_max(last + 1, std::sync::atomic::Ordering::Relaxed);
        }
        if let Some(last) = book
            .streams
            .read()
            .values()
            .map(|stream| stream.sequence)
            .max()
        {
            book.sequence
                .fetch_max(last + 1, std::sync::atomic::Ordering::Relaxed);
        }
        if let Some(last) = book
            .entries
            .read()
            .values()
            .map(|exchange| exchange.sequence)
            .max()
        {
            book.sequence
                .store(last + 1, std::sync::atomic::Ordering::Relaxed);
        }
        Ok((book, loaded, rejected))
    }

    pub fn ingest(&self, batch: Vec<Exchange>) -> Result<Vec<Id>, TrafficError> {
        if batch.len() > INGEST_BATCH_LIMIT {
            return Err(TrafficError::BatchTooLarge);
        }
        let mut ids = Vec::new();
        for mut exchange in batch {
            let url = Url::parse(&exchange.url).map_err(|_| TrafficError::Scheme)?;
            if !matches!(url.scheme(), "http" | "https") {
                return Err(TrafficError::Scheme);
            }

            if !is_text_content(&exchange.request_headers) {
                exchange.request_body = CapturedBody::new(Vec::new());
            }
            if !is_text_content(&exchange.response_headers) {
                exchange.response_body = CapturedBody::new(Vec::new());
            }
            ids.push(self.insert(exchange)?);
        }
        Ok(ids)
    }

    pub fn insert(&self, mut exchange: Exchange) -> Result<Id, TrafficError> {
        let id = exchange.id;
        exchange.sequence = self
            .sequence
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.seal_headers(id, "request", &exchange.request_headers)?;
        self.seal_headers(id, "response", &exchange.response_headers)?;
        exchange.request_headers = sanitize_headers(&exchange.request_headers);
        exchange.response_headers = sanitize_headers(&exchange.response_headers);
        let document = serde_json::to_vec(&exchange)?;
        let digest = format!("{:x}", Sha256::digest(&document));
        let sealed = self
            .secrets
            .seal("traffic.exchange", &document)
            .map_err(|error| TrafficError::Crypto(error.to_string()))?;
        let path = self.root.join(format!("{digest}.traffic"));
        let temporary = self.root.join(format!(".{digest}.tmp"));
        std::fs::write(&temporary, sealed.as_bytes())?;
        std::fs::rename(&temporary, &path)?;
        self.entries.write().insert(id, exchange);
        Ok(id)
    }

    fn seal_headers(
        &self,
        id: Id,
        direction: &str,
        headers: &[(String, String)],
    ) -> Result<(), TrafficError> {
        let document = serde_json::to_vec(headers)?;
        let aad = format!("traffic.{direction}.headers.{id}");
        let sealed = self
            .secrets
            .seal(&aad, &document)
            .map_err(|error| TrafficError::Crypto(error.to_string()))?;
        let path = self.root.join(format!("{id}.{direction}.headers"));
        let temporary = self.root.join(format!(".{id}.{direction}.tmp"));
        std::fs::write(&temporary, sealed.as_bytes())?;
        std::fs::rename(&temporary, &path)?;
        Ok(())
    }

    pub fn raw_request_headers(&self, id: Id) -> Option<Vec<(String, String)>> {
        let sealed =
            std::fs::read_to_string(self.root.join(format!("{id}.request.headers"))).ok()?;
        let aad = format!("traffic.request.headers.{id}");
        let document = self.secrets.open(&aad, &sealed).ok()?;
        serde_json::from_slice(&document).ok()
    }

    /// the original header pairs of one side of an exchange, opened from
    /// their sealed record.
    pub fn sealed_headers(
        &self,
        id: Id,
        direction: &str,
    ) -> Result<Vec<(String, String)>, TrafficError> {
        let sealed = std::fs::read_to_string(self.root.join(format!("{id}.{direction}.headers")))?;
        let document = self
            .secrets
            .open(&format!("traffic.{direction}.headers.{id}"), &sealed)
            .map_err(|error| TrafficError::Crypto(error.to_string()))?;
        Ok(serde_json::from_slice(&document)?)
    }

    /// rewrites the labels of a stored exchange. the record is content
    /// addressed, so the changed document is sealed to a new file and the
    /// previous one is removed.
    pub fn set_labels(
        &self,
        id: Id,
        update: impl FnOnce(&mut BTreeMap<String, String>),
    ) -> Result<(), TrafficError> {
        let mut entries = self.entries.write();
        let Some(exchange) = entries.get_mut(&id) else {
            return Err(TrafficError::Replay("unknown exchange".into()));
        };
        let previous = serde_json::to_vec(exchange)?;
        let previous_digest = format!("{:x}", Sha256::digest(&previous));
        let mut labels = exchange.labels.clone();
        update(&mut labels);
        exchange.labels = labels;
        let document = serde_json::to_vec(exchange)?;
        let digest = format!("{:x}", Sha256::digest(&document));
        let sealed = self.seal("traffic.exchange", &document)?;
        self.write_sealed(&format!("{digest}.traffic"), &sealed)?;
        let _ = std::fs::remove_file(self.root.join(format!("{previous_digest}.traffic")));
        Ok(())
    }

    /// whether an exchange with this id is already stored.
    pub fn contains(&self, id: Id) -> bool {
        self.entries.read().contains_key(&id)
    }

    pub fn get(&self, id: Id) -> Option<Exchange> {
        self.entries.read().get(&id).cloned()
    }

    /// seals one raw stream. the inline preview stays in the record; a larger
    /// capture spills into its own sealed blob.
    pub fn record_stream(&self, mut stream: RawStream) -> Result<Id, TrafficError> {
        let id = stream.id;
        for direction in [
            StreamDirection::ClientToServer,
            StreamDirection::ServerToClient,
        ] {
            let bytes = direction.bytes_mut(&mut stream);
            if bytes.len() <= STREAM_PREVIEW {
                continue;
            }
            let full = std::mem::take(bytes);
            *direction.bytes_mut(&mut stream) = full[..STREAM_PREVIEW].to_vec();
            let sealed = self.seal(
                &format!("traffic.stream.payload.{id}.{}", direction.suffix()),
                &full,
            )?;
            self.write_sealed(&format!("{id}.{}.payload", direction.suffix()), &sealed)?;
        }
        stream.sequence = self
            .sequence
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let document = serde_json::to_vec(&stream)?;
        let sealed = self.seal(&format!("traffic.stream.{id}"), &document)?;
        self.write_sealed(&format!("{id}.stream"), &sealed)?;
        self.streams.write().insert(id, stream);
        Ok(id)
    }

    fn seal(&self, aad: &str, document: &[u8]) -> Result<String, TrafficError> {
        self.secrets
            .seal(aad, document)
            .map_err(|error| TrafficError::Crypto(error.to_string()))
    }

    fn write_sealed(&self, name: &str, sealed: &str) -> Result<(), TrafficError> {
        let path = self.root.join(name);
        let temporary = self.root.join(format!(".{name}.tmp"));
        std::fs::write(&temporary, sealed.as_bytes())?;
        std::fs::rename(&temporary, &path)?;
        Ok(())
    }

    /// recorded streams and refusals in arrival order.
    pub fn streams(&self) -> Vec<RawStream> {
        let streams = self.streams.read();
        let mut list: Vec<RawStream> = streams.values().cloned().collect();
        drop(streams);
        list.sort_by_key(|stream| (stream.started_at, stream.sequence, stream.id));
        list
    }

    pub fn stream(&self, id: Id) -> Option<RawStream> {
        self.streams.read().get(&id).cloned()
    }

    /// the complete captured payload of one direction, preview or sealed blob.
    pub fn stream_payload(&self, id: Id, direction: StreamDirection) -> Option<Vec<u8>> {
        let stream = self.stream(id)?;
        let sealed = std::fs::read_to_string(
            self.root
                .join(format!("{id}.{}.payload", direction.suffix())),
        );
        match sealed {
            Ok(sealed) => self
                .secrets
                .open(
                    &format!("traffic.stream.payload.{id}.{}", direction.suffix()),
                    &sealed,
                )
                .ok(),
            Err(_) => Some(direction.bytes_of(&stream).to_vec()),
        }
    }

    /// records one message of a stream as it arrives. the payload is cut to
    /// the cap, the preview stays inline and a longer payload spills to a
    /// sealed blob named by the digest of its content.
    pub fn record_stream_message(
        &self,
        exchange_id: Id,
        ts: i64,
        row: MessageRow,
    ) -> Result<StreamMessage, TrafficError> {
        let size = row.payload.len();
        let truncated = size > MAX_MESSAGE_PAYLOAD;
        let mut kept = row.payload;
        kept.truncate(MAX_MESSAGE_PAYLOAD);
        let mut blob = None;
        if kept.len() > MESSAGE_PREVIEW {
            let digest = format!("{:x}", Sha256::digest(&kept));
            let sealed = self.seal(&format!("traffic.message.payload.{digest}"), &kept)?;
            self.write_sealed(&format!("{digest}.payload"), &sealed)?;
            blob = Some(digest);
            kept.truncate(MESSAGE_PREVIEW);
        }
        let seq = {
            let mut sequences = self.sequences.write();
            let next = sequences.entry(exchange_id).or_insert(0);
            *next += 1;
            *next
        };
        let mut message = StreamMessage {
            id: uuid::Uuid::new_v4(),
            exchange_id,
            seq,
            ts,
            direction: row.direction.to_owned(),
            kind: row.kind,
            event: row.event,
            event_id: row.event_id,
            retry: row.retry,
            size,
            payload: kept,
            blob,
            truncated,
            sequence: 0,
        };
        message.sequence = self
            .sequence
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let document = serde_json::to_vec(&message)?;
        let sealed = self.seal(&format!("traffic.message.{}", message.id), &document)?;
        self.write_sealed(&format!("{}.message", message.id), &sealed)?;
        self.messages
            .write()
            .insert((exchange_id, message.seq), message.clone());
        Ok(message)
    }

    /// the limit marker of a stream. it is written once, where the first
    /// message was dropped, and rewritten with the final counts at the end.
    pub fn record_stream_marker(
        &self,
        exchange_id: Id,
        ts: i64,
        budget: &StreamBudget,
    ) -> Result<Id, TrafficError> {
        let seq = {
            let mut sequences = self.sequences.write();
            let next = sequences.entry(exchange_id).or_insert(0);
            *next += 1;
            *next
        };
        let mut marker = StreamMessage {
            id: uuid::Uuid::new_v4(),
            exchange_id,
            seq,
            ts,
            direction: "meta".into(),
            kind: 0,
            event: String::new(),
            event_id: String::new(),
            retry: 0,
            size: 0,
            payload: Vec::new(),
            blob: None,
            truncated: false,
            sequence: 0,
        };
        self.write_marker(&mut marker, budget)?;
        self.markers
            .write()
            .insert(exchange_id, (marker.id, marker.seq));
        Ok(marker.id)
    }

    pub fn update_stream_marker(
        &self,
        exchange_id: Id,
        budget: &StreamBudget,
    ) -> Result<(), TrafficError> {
        let Some((id, seq)) = self.markers.read().get(&exchange_id).copied() else {
            return Ok(());
        };
        let mut marker = StreamMessage {
            id,
            exchange_id,
            seq,
            ts: acedia_core::now(),
            direction: "meta".into(),
            kind: 0,
            event: String::new(),
            event_id: String::new(),
            retry: 0,
            size: 0,
            payload: Vec::new(),
            blob: None,
            truncated: false,
            sequence: 0,
        };
        self.write_marker(&mut marker, budget)
    }

    fn write_marker(
        &self,
        marker: &mut StreamMessage,
        budget: &StreamBudget,
    ) -> Result<(), TrafficError> {
        marker.payload = serde_json::to_vec(&serde_json::json!({
            "dropped_messages": budget.dropped_messages,
            "dropped_bytes": budget.dropped_bytes,
        }))?;
        marker.size = marker.payload.len();
        marker.sequence = self
            .sequence
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let document = serde_json::to_vec(marker)?;
        let sealed = self.seal(&format!("traffic.message.{}", marker.id), &document)?;
        self.write_sealed(&format!("{}.message", marker.id), &sealed)?;
        self.messages
            .write()
            .insert((marker.exchange_id, marker.seq), marker.clone());
        Ok(())
    }

    /// one page of a stream's messages in arrival order. a direction filter
    /// keeps the limit marker so a reader never misses dropped messages.
    pub fn stream_messages(
        &self,
        exchange_id: Id,
        direction: Option<&str>,
        offset: usize,
        limit: usize,
    ) -> StreamPage {
        let messages = self.messages.read();
        let mut rows: Vec<StreamMessage> = messages
            .iter()
            .filter(|((exchange, _), _)| *exchange == exchange_id)
            .map(|(_, message)| message.clone())
            .collect();
        rows.sort_by_key(|message| (message.seq, message.sequence));
        let total = rows.len();
        let message_total = rows
            .iter()
            .filter(|message| message.direction != "meta")
            .count();
        if let Some(direction) = direction {
            rows.retain(|message| message.direction == direction || message.direction == "meta");
        }
        let filtered_total = rows.len();
        let items = rows
            .into_iter()
            .skip(offset)
            .take(limit.clamp(1, 200))
            .collect();
        StreamPage {
            items,
            total: if direction.is_some() {
                filtered_total
            } else {
                total
            },
            message_total,
        }
    }

    /// the kind of a stream exchange and how many rows it holds.
    pub fn stream_info(&self, exchange_id: Id) -> Option<(usize, &'static str)> {
        let kind = match self
            .entries
            .read()
            .get(&exchange_id)?
            .labels
            .get("stream")
            .map(String::as_str)
        {
            Some("websocket") => "websocket",
            Some("sse") => "sse",
            _ => return None,
        };
        let count = self
            .messages
            .read()
            .keys()
            .filter(|(exchange, _)| *exchange == exchange_id)
            .count();
        Some((count, kind))
    }

    /// the complete payload of a message that spilled to its blob.
    pub fn message_blob(&self, digest: &str) -> Option<Vec<u8>> {
        if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        let sealed = std::fs::read_to_string(self.root.join(format!("{digest}.payload"))).ok()?;
        self.secrets
            .open(&format!("traffic.message.payload.{digest}"), &sealed)
            .ok()
    }

    /// seals one datagram record. payloads are bounded by the datagram size.
    pub fn record_datagram(&self, mut datagram: RawDatagram) -> Result<Id, TrafficError> {
        let id = datagram.id;
        datagram.sequence = self
            .sequence
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let document = serde_json::to_vec(&datagram)?;
        let sealed = self.seal(&format!("traffic.datagram.{id}"), &document)?;
        self.write_sealed(&format!("{id}.datagram"), &sealed)?;
        self.datagrams.write().insert(id, datagram);
        Ok(id)
    }

    /// recorded datagrams in arrival order.
    pub fn datagrams(&self) -> Vec<RawDatagram> {
        let datagrams = self.datagrams.read();
        let mut list: Vec<RawDatagram> = datagrams.values().cloned().collect();
        drop(datagrams);
        list.sort_by_key(|datagram| (datagram.at, datagram.sequence, datagram.id));
        list
    }

    /// Newest first, in reverse `list` order. Filter before taking the limit
    /// so another task's captures cannot displace these rows. Keep at most
    /// 200 references under the read lock, not a copy of every stored body.
    pub fn recent_summaries(&self, task: Id) -> Vec<ExchangeSummary> {
        let entries = self.entries.read();
        let mut recent = BTreeMap::new();
        for row in entries.values().filter(|row| row.task_id == Some(task)) {
            let key = (row.created_at, row.sequence, row.id);
            if recent.len() == 200 {
                if recent
                    .first_key_value()
                    .is_some_and(|(first, _)| key <= *first)
                {
                    continue;
                }
                recent.pop_first();
            }
            recent.insert(key, row);
        }
        recent
            .into_values()
            .rev()
            .map(ExchangeSummary::from)
            .collect()
    }

    /// recorded exchanges in arrival order.
    pub fn list(&self) -> Vec<Exchange> {
        let entries = self.entries.read();
        let mut list: Vec<Exchange> = entries.values().cloned().collect();
        drop(entries);
        list.sort_by_key(|exchange| (exchange.created_at, exchange.sequence, exchange.id));
        list
    }

    pub fn remove(&self, id: Id) -> Option<Exchange> {
        let _ = std::fs::remove_file(self.root.join(format!("{id}.request.headers")));
        let _ = std::fs::remove_file(self.root.join(format!("{id}.response.headers")));
        self.entries.write().remove(&id)
    }

    pub fn retention_candidates(&self, cutoff: i64, bound_evidence: &[Id]) -> Vec<Id> {
        self.entries
            .read()
            .values()
            .filter(|entry| entry.created_at < cutoff && !bound_evidence.contains(&entry.id))
            .map(|entry| entry.id)
            .collect()
    }

    pub fn replay_path(&self, id: Id) -> Option<PathBuf> {
        let exchange = self.get(id)?;
        let digest = format!("{:x}", Sha256::digest(serde_json::to_vec(&exchange).ok()?));
        Some(self.root.join(format!("{digest}.traffic")))
    }

    pub async fn replay<F>(&self, id: Id, authorize: F) -> Result<Exchange, TrafficError>
    where
        F: FnOnce(&str) -> GateDecision,
    {
        let stored = self
            .entries
            .read()
            .get(&id)
            .cloned()
            .ok_or(TrafficError::IncompleteBody)?;
        if !stored.can_replay() {
            return Err(TrafficError::IncompleteBody);
        }
        if authorize(&stored.url) != GateDecision::Allow {
            return Err(TrafficError::ScopeDenied);
        }
        let method = reqwest::Method::from_bytes(stored.method.as_bytes())
            .map_err(|_| TrafficError::Method)?;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|error| TrafficError::Replay(error.to_string()))?;
        let mut request = client.request(method, &stored.url);
        let raw_headers = self
            .raw_request_headers(id)
            .unwrap_or_else(|| stored.request_headers.clone());
        for (name, value) in &raw_headers {
            if matches!(
                name.as_str(),
                "host" | "content-length" | "proxy-authorization" | "connection"
            ) {
                continue;
            }
            request = request.header(name, value);
        }
        request = request.body(stored.request_body.bytes.clone());
        let timer = std::time::Instant::now();
        let response = request
            .send()
            .await
            .map_err(|error| TrafficError::Replay(error.to_string()))?;
        let status = response.status().as_u16();
        let headers = sanitize_headers(
            &response
                .headers()
                .iter()
                .map(|(name, value)| {
                    (
                        name.as_str().to_owned(),
                        String::from_utf8_lossy(value.as_bytes()).into_owned(),
                    )
                })
                .collect::<Vec<_>>(),
        );
        let body = response
            .bytes()
            .await
            .map_err(|error| TrafficError::Replay(error.to_string()))?
            .to_vec();
        let mut replay = stored.clone();
        replay.id = Uuid::new_v4();
        replay.parent_id = Some(id);
        replay.created_at = now();
        replay.response_status = Some(status);
        replay.response_headers = headers;
        replay.response_body = CapturedBody::new(body);
        replay.duration_ms = timer.elapsed().as_millis() as u64;
        replay.source = "replay".into();
        self.insert(replay.clone())?;
        Ok(replay)
    }
}

pub fn preview(body: &CapturedBody) -> String {
    String::from_utf8_lossy(&body.bytes)
        .chars()
        .take(8192)
        .collect()
}

pub fn stored_archive_path(root: &Path, digest: &str) -> Option<PathBuf> {
    if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(root.join(format!("{digest}.traffic")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exchange() -> Exchange {
        Exchange {
            id: Uuid::new_v4(),
            task_id: None,
            session_id: None,
            source: "test".into(),
            created_at: 0,
            method: "GET".into(),
            url: "http://localhost/health".into(),
            request_headers: vec![("authorization".into(), "test-secret".into())],
            request_body: CapturedBody::new(Vec::new()),
            response_status: Some(200),
            response_headers: vec![("content-type".into(), "application/json".into())],
            response_body: CapturedBody::new(br#"{"ok":true}"#.to_vec()),
            duration_ms: 0,
            parent_id: None,
            labels: BTreeMap::new(),
            sequence: 0,
        }
    }

    #[test]
    fn summaries_limit_after_task_filter_and_do_not_copy_private_text() {
        let dir = tempfile::tempdir().unwrap();
        let book = TrafficBook::new(dir.path(), SecretBox::new([1; 32])).unwrap();
        let task = Id::new_v4();
        let other = Id::new_v4();
        let mut rows = book.entries.write();
        for i in 1..=450 {
            let mut item = exchange();
            item.id = Id::from_u128(i);
            item.task_id = match i {
                1..=210 => Some(task),
                211..=440 => Some(other),
                _ => None,
            };
            item.sequence = i as u64;
            item.created_at = if i == 1 { 2 } else { 1 };
            if i == 1 {
                item.method = "private-method".into();
                item.response_status = Some(999);
                item.response_body.original_len = 8_000_000;
                item.request_body = CapturedBody::new(b"test-secret".to_vec());
            }
            rows.insert(item.id, item);
        }
        drop(rows);
        let result = book.recent_summaries(task);
        assert_eq!(result.len(), 200);
        assert_eq!(result[0].id, Id::from_u128(1));
        assert_eq!(result[0].response_bytes, 8_000_000);
        assert!(!result[0].response_complete);
        assert_eq!(result[0].method, "other");
        assert_eq!(result[0].status, None);
        assert_eq!(result[1].id, Id::from_u128(210));
        assert_eq!(result[1].method, "get");
        assert_eq!(result[1].status, Some(200));
        assert!(result[1].response_complete);
        assert_eq!(result[199].id, Id::from_u128(12));
        assert!(!format!("{result:?}").contains("test-secret"));
        assert!(book.recent_summaries(Id::new_v4()).is_empty());
        assert_eq!(book.entries.read().len(), 450);
    }

    #[test]
    fn binary_bodies_are_skipped_and_auth_is_masked() {
        let directory = tempfile::tempdir().unwrap();
        let book = TrafficBook::new(directory.path(), SecretBox::new([1; 32])).unwrap();
        let mut input = exchange();
        input
            .request_headers
            .push(("content-type".into(), "image/png".into()));
        input.request_body = CapturedBody::new(vec![1, 2, 3]);
        let id = book.ingest(vec![input]).unwrap()[0];
        let captured = book.get(id).unwrap();
        assert_eq!(captured.request_headers[0].1, "[sealed]");
        assert!(captured.request_body.bytes.is_empty());
        assert_eq!(captured.response_body.bytes, br#"{"ok":true}"#);
        assert_eq!(book.raw_request_headers(id).unwrap()[0].1, "test-secret");
    }

    #[test]
    fn sealed_exchanges_reload_and_tampering_is_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("captures");
        let id = {
            let book = TrafficBook::new(&root, SecretBox::new([4; 32])).unwrap();
            book.insert(exchange()).unwrap()
        };
        let (book, loaded, rejected) = TrafficBook::open(&root, SecretBox::new([4; 32])).unwrap();
        assert_eq!((loaded, rejected), (1, 0));
        assert_eq!(book.get(id).unwrap().url, "http://localhost/health");
        // a file rewritten under another key is refused rather than decoded.
        let (other, _, _) = TrafficBook::open(&root, SecretBox::new([5; 32])).unwrap();
        assert!(other.get(id).is_none());
    }

    #[test]
    fn exchanges_are_listed_in_arrival_order_within_one_second() {
        let directory = tempfile::tempdir().unwrap();
        let book = TrafficBook::new(directory.path(), SecretBox::new([3; 32])).unwrap();
        for _ in 0..5 {
            let mut item = exchange();
            item.created_at = 1_700_000_000;
            book.insert(item).unwrap();
        }
        let listed = book.list();
        assert_eq!(listed.len(), 5);
        let sequences: Vec<u64> = listed.iter().map(|item| item.sequence).collect();
        assert!(sequences.windows(2).all(|pair| pair[0] < pair[1]));
        let (reloaded, _, _) =
            TrafficBook::open(directory.path(), SecretBox::new([3; 32])).unwrap();
        let mut next = exchange();
        next.created_at = 1_700_000_000;
        reloaded.insert(next).unwrap();
        assert_eq!(reloaded.list().last().unwrap().sequence, 6);
    }

    #[test]
    fn stream_messages_are_sealed_paged_and_bounded() {
        let directory = tempfile::tempdir().unwrap();
        let book = TrafficBook::new(directory.path(), SecretBox::new([8; 32])).unwrap();
        let exchange = book.insert(exchange()).unwrap();
        let mut budget = StreamBudget::default();
        let large: Vec<u8> = (0..10_000_u32).map(|value| (value % 251) as u8).collect();
        for seq in 0..3 {
            assert!(budget.admit(4));
            book.record_stream_message(
                exchange,
                1_700_000_000,
                MessageRow {
                    direction: if seq % 2 == 0 { "c2s" } else { "s2c" },
                    kind: 1,
                    event: String::new(),
                    event_id: String::new(),
                    retry: 0,
                    payload: format!("message {seq}").into_bytes(),
                },
            )
            .unwrap();
        }
        assert!(budget.admit(large.len()));
        let spilled = book
            .record_stream_message(
                exchange,
                1_700_000_000,
                MessageRow {
                    direction: "s2c",
                    kind: 2,
                    event: String::new(),
                    event_id: String::new(),
                    retry: 0,
                    payload: large.clone(),
                },
            )
            .unwrap();
        assert_eq!(spilled.payload.len(), MESSAGE_PREVIEW);
        assert_eq!(spilled.size, large.len());
        assert!(!spilled.truncated);
        assert_eq!(
            book.message_blob(spilled.blob.as_deref().unwrap()).unwrap(),
            large
        );
        assert!(book.message_blob("../escape").is_none());
        assert!(book.stream_info(exchange).is_none());
        // the page keeps arrival order and a direction filter keeps the marker.
        let page = book.stream_messages(exchange, None, 0, 50);
        assert_eq!(
            (page.items.len(), page.total, page.message_total),
            (4, 4, 4)
        );
        assert_eq!(page.items[1].direction, "s2c");
        assert_eq!(page.items[2].tool_preview(), "message 2");
        assert!(page.items[3].tool_preview().starts_with("hex:"));
        assert_eq!(book.stream_messages(exchange, Some("c2s"), 0, 50).total, 2);
        // the byte limit drops messages and leaves a marker.
        let mut tight = StreamBudget {
            stored_bytes: MAX_STREAM_BYTES - 1,
            ..StreamBudget::default()
        };
        assert!(!tight.admit(2));
        assert!(!tight.admit(2));
        assert!(tight.exhausted());
        let marker = book
            .record_stream_marker(exchange, 1_700_000_001, &tight)
            .unwrap();
        let filtered = book.stream_messages(exchange, Some("c2s"), 0, 50);
        assert_eq!(filtered.total, 3);
        assert_eq!(filtered.items.last().unwrap().direction, "meta");
        assert_eq!(filtered.message_total, 4);
        assert_eq!(marker, filtered.items.last().unwrap().id);
        // the marker is rewritten with the final counts.
        tight.dropped_messages = 9;
        book.update_stream_marker(exchange, &tight).unwrap();
        let page = book.stream_messages(exchange, None, 0, 50);
        assert_eq!(page.total, 5);
        let marker = page.items.last().unwrap();
        let counts: serde_json::Value = serde_json::from_slice(&marker.payload).unwrap();
        assert_eq!(counts["dropped_messages"], 9);
        // a reload restores every row, the spill and the marker.
        let (reloaded, _, _) =
            TrafficBook::open(directory.path(), SecretBox::new([8; 32])).unwrap();
        let page = reloaded.stream_messages(exchange, None, 0, 50);
        assert_eq!(page.total, 5);
        assert_eq!(
            reloaded
                .message_blob(spilled.blob.as_deref().unwrap())
                .unwrap()
                .len(),
            10_000
        );
        let mut again = StreamBudget::default();
        assert!(again.admit(4));
        let next = reloaded
            .record_stream_message(
                exchange,
                1_700_000_002,
                MessageRow {
                    direction: "c2s",
                    kind: 1,
                    event: String::new(),
                    event_id: String::new(),
                    retry: 0,
                    payload: b"after reload".to_vec(),
                },
            )
            .unwrap();
        assert_eq!(next.seq, 6);
    }

    #[test]
    fn a_large_stream_keeps_an_exact_count_a_preview_and_a_sealed_blob() {
        let directory = tempfile::tempdir().unwrap();
        let book = TrafficBook::new(directory.path(), SecretBox::new([7; 32])).unwrap();
        let id = Id::new_v4();
        let payload: Vec<u8> = (0..100_000_u32).map(|value| (value % 251) as u8).collect();
        book.record_stream(RawStream {
            id,
            task_id: None,
            host: "127.0.0.1".into(),
            port: 8080,
            started_at: 5,
            ended_at: 9,
            client_to_server_bytes: 250_000,
            server_to_client_bytes: 3,
            client_to_server: payload.clone(),
            server_to_client: b"abc".to_vec(),
            truncated: true,
            denial: None,
            sequence: 0,
        })
        .unwrap();
        let stream = book.stream(id).unwrap();
        assert_eq!(stream.client_to_server.len(), STREAM_PREVIEW);
        assert_eq!(stream.client_to_server_bytes, 250_000);
        assert!(stream.truncated);
        assert_eq!(stream.server_to_client, b"abc");
        assert_eq!(
            book.stream_payload(id, StreamDirection::ClientToServer)
                .unwrap(),
            payload
        );
        assert_eq!(
            book.stream_payload(id, StreamDirection::ServerToClient)
                .unwrap(),
            b"abc".to_vec()
        );
        let raw = std::fs::read_to_string(directory.path().join(format!("{id}.stream"))).unwrap();
        assert!(raw.starts_with("enc:v1:"));
        // a reload restores the stream record; its blob stays available.
        let (reloaded, _, _) =
            TrafficBook::open(directory.path(), SecretBox::new([7; 32])).unwrap();
        assert_eq!(reloaded.streams().len(), 1);
        assert_eq!(
            reloaded
                .stream_payload(id, StreamDirection::ClientToServer)
                .unwrap()
                .len(),
            100_000
        );
    }

    #[test]
    fn incomplete_body_disables_replay() {
        let mut input = exchange();
        input.request_body.complete = false;
        assert!(!input.can_replay());
    }

    #[test]
    fn sealed_at_rest_does_not_contain_urls() {
        let directory = tempfile::tempdir().unwrap();
        let book = TrafficBook::new(directory.path(), SecretBox::new([2; 32])).unwrap();
        let id = book.insert(exchange()).unwrap();
        let raw = std::fs::read_to_string(book.replay_path(id).unwrap()).unwrap();
        assert!(!raw.contains("localhost"));
        assert!(raw.starts_with("enc:v1:"));
    }

    #[test]
    fn retention_keeps_bound_evidence() {
        let directory = tempfile::tempdir().unwrap();
        let book = TrafficBook::new(directory.path(), SecretBox::new([2; 32])).unwrap();
        let input = exchange();
        book.insert(input.clone()).unwrap();
        assert!(book.retention_candidates(10, &[input.id]).is_empty());
        assert_eq!(book.retention_candidates(10, &[]), vec![input.id]);
    }
}
