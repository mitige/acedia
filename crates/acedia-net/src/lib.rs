#![forbid(unsafe_code)]
//! authorized traffic capture, egress governance, replay and process isolation boundaries.

pub mod access;
pub mod archive;
pub mod ca;
pub mod egress;
pub mod har;
pub mod http_client;
pub mod identity;
pub mod noise;
pub mod process;
pub mod proxy;
pub mod proxy_stream;
pub mod replay;
pub mod resolver;
pub mod rewrite;
pub mod socks5;
pub mod sse;
pub mod supervisor;
pub mod traffic;
pub mod udp;
pub mod ws;

pub use access::{Denial, ProxyAccess, TaskScope, TokenBook};
pub use ca::CertificateAuthority;
pub use har::{
    Har, HarError, HarExportMeta, HarExportOptions, HarImportError, HarImportOptions,
    HarImportResult,
};
pub use http_client::{
    HttpClientError, HttpRequest, ScopedHttpClient, SystemResolver, TargetResolver,
};
pub use identity::{IDENTITY_BODY_LIMIT, IDENTITY_FIELD_LIMIT, IdentityDiff};
pub use noise::{NoiseGovernor, NoiseProfile};
pub use process::{ExecutionBackend, ExecutionRequest, ExecutionResult};
pub use proxy::RecordingProxy;
pub use proxy_stream::StreamSink;
pub use replay::{
    MAX_REPLAY_BODY, MAX_REPLAY_HEADERS, MAX_REPLAY_RESPONSE, PreparedReplay, ReplayError,
    ReplayHeader, ReplayRequest,
};
pub use rewrite::{
    Phase as RewritePhase, RewriteInput, RewriteRequest, RewriteResponse, RewriteResult,
    Rule as RewriteRule, RuleSet as RewriteRuleSet, TraceLine,
};
pub use socks5::Socks5Config;
pub use socks5::Socks5Server;
pub use supervisor::ProxySupervisor;
pub use traffic::RawDatagram;
pub use traffic::{
    Exchange, MessageRow, RawStream, StreamBudget, StreamDirection, StreamMessage, StreamPage,
    TrafficBook, TrafficError,
};
