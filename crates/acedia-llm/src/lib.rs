#![forbid(unsafe_code)]
//! a standalone multi-provider llm pool. it has no desktop, harness or plugin dependencies.

mod pool;
mod transport;
mod types;

pub use pool::{ChainState, Pool, ProfileHealth};
pub use transport::{
    CompositeCredentials, CredentialResolver, EnvironmentCredentials, HttpTransport, MockTransport,
    Transport,
};
pub use types::*;
