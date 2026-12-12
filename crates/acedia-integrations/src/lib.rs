#![forbid(unsafe_code)]
//! optional external capabilities; each connector is configured explicitly and fails closed.

pub mod reports;
pub mod skills;
pub mod sync;

pub use reports::{ReportFormat, generate_finding_report, generate_report};
pub use skills::{Skill, SkillBook};
pub use sync::{ScopeSentry, SyncQuery};
