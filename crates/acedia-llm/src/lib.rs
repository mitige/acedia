#![forbid(unsafe_code)]
//! a standalone multi-provider llm pool. it has no desktop, harness or plugin dependencies.

mod pool;
mod transport;
mod types;

pub use pool::{
    BreakerPolicy, COOLDOWN_LADDER, ChainState, ContextSink, ContextTotals, DEFAULT_SOFT_TRIP,
    HealthForget, HealthSink, Pool, ProfileHealth, estimate_tokens, now_unix_ms,
};
pub use transport::{
    CompositeCredentials, CredentialResolver, EnvironmentCredentials, HttpTransport, MockTransport,
    Transport,
};
pub use types::*;
