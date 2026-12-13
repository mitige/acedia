#![forbid(unsafe_code)]
//! durable domain model, dual graphs, scope gates, approvals, budgets, evidence and storage.

pub mod assets_query;
pub mod cors;
pub mod coverage;
pub mod evidence;
pub mod guard;
pub mod hypothesis;
pub mod judge;
pub mod model;
pub mod risk;
pub mod store;
pub mod targets;

pub use evidence::{
    Evidence, EvidenceError, EvidenceStore, apply_verification, evidence_quotes_verified,
};
pub use guard::{GateDecision, Guard, InterceptRule, SecretBox, evaluate_scope};
pub use hypothesis::{
    Approach, Author, EdgeOp, Gate, Hypothesis, HypothesisEvidence, HypothesisStatus,
    ObjectiveStatus, Route, Routing, RoutingSignals, Subobjective, adapt_split, rank_hypotheses,
    route,
};
pub use model::*;
pub use store::{Database, StoreError, ToolEvent};
