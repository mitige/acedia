#![forbid(unsafe_code)]
//! Verify the bindings in a received findings md-zip. No application state,
//! extraction, credentials or network. A pin and internal consistency are
//! independent checks; neither establishes the truth of a finding.

mod archive;
mod checks;
mod cli;
mod manifest;

pub use cli::VerifyArgs;
pub use manifest::snapshot_identity;
use serde::Serialize;
use std::path::Path;

#[derive(Clone, Copy, Debug, clap::Args)]
pub struct Limits {
    /// maximum bytes in the original zip
    #[arg(long, allow_negative_numbers = true, default_value_t = 1 << 30)]
    pub max_archive_bytes: i64,
    /// maximum directory records (at most 65534)
    #[arg(long, allow_negative_numbers = true, default_value_t = 20_000)]
    pub max_entries: i64,
    /// maximum expanded bytes per manifest
    #[arg(long, allow_negative_numbers = true, default_value_t = 4 << 20)]
    pub max_manifest_bytes: i64,
    /// maximum expanded bytes across all entries
    #[arg(long, allow_negative_numbers = true, default_value_t = 4_i64 << 30)]
    pub max_expanded_bytes: i64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_archive_bytes: 1 << 30,
            max_entries: 20_000,
            max_manifest_bytes: 4 << 20,
            max_expanded_bytes: 4 << 30,
        }
    }
}

impl Limits {
    fn validate(self) -> Result<(), &'static str> {
        if !(1..=4_294_967_294).contains(&self.max_archive_bytes) {
            return Err("archive size limit must be between 1 and 4294967294 bytes");
        }
        if !(1..=65_534).contains(&self.max_entries) {
            return Err("entry limit must be between 1 and 65534");
        }
        if self.max_manifest_bytes < 1 || self.max_expanded_bytes < 1 {
            return Err("manifest and expanded size limits must be positive");
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Pin {
    #[default]
    Absent,
    Matched,
    Mismatched,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Outcome {
    #[default]
    Refused,
    Fail,
    NoBoundTraffic,
    Pass,
}

/// Diagnostics contain no manifest text, headers, urls, body data or OS errors.
#[derive(Debug, Serialize)]
pub struct Failure {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub finding_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub binding_id: String,
    pub entry: String,
    pub check: &'static str,
    pub reason: &'static str,
}

#[derive(Debug, Default, Serialize)]
pub struct Report {
    pub outcome: Outcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refusal: Option<&'static str>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    pub archive_bytes: u64,
    pub pin: Pin,
    pub entries: usize,
    pub other_entries: usize,
    pub bindings_checked: usize,
    pub bindings_consistent: usize,
    pub identity_not_recomputed: usize,
    pub failures: Vec<Failure>,
    #[serde(skip_serializing_if = "is_zero")]
    pub failures_omitted: usize,
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

impl Report {
    fn fail(&mut self, failure: Failure) {
        if self.failures.len() < 100 {
            self.failures.push(failure);
        } else {
            self.failures_omitted += 1;
        }
    }

    fn evaluate(
        &mut self,
        path: &Path,
        expected: &str,
        limits: Limits,
    ) -> Result<Outcome, &'static str> {
        limits.validate()?;
        let expected = parse_pin(expected)?;
        let mut source = archive::Source::open(path, limits, self)?;
        if !expected.is_empty() {
            self.pin = if expected == self.sha256 {
                Pin::Matched
            } else {
                Pin::Mismatched
            };
        }
        let entries = source.directory(limits)?;
        self.entries = entries.len();
        let mut budget = limits.max_expanded_bytes as u64;
        for entry in &entries {
            budget = budget
                .checked_sub(entry.size)
                .ok_or("entries expand past the total byte limit")?;
        }
        checks::check(&mut source, &entries, limits, self);
        source.finish()?;
        Ok(
            if !self.failures.is_empty() || self.pin == Pin::Mismatched {
                Outcome::Fail
            } else if self.bindings_checked == 0 {
                Outcome::NoBoundTraffic
            } else {
                Outcome::Pass
            },
        )
    }
}

fn valid_hash(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

/// Empty means that no independent comparison was requested.
pub fn parse_pin(value: &str) -> Result<String, &'static str> {
    let lower = value.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return Ok(lower);
    }
    let digits = lower.strip_prefix("sha256:").unwrap_or(&lower);
    if !valid_hash(digits) {
        return Err("expected sha-256 must be 64 hexadecimal digits");
    }
    Ok(digits.to_owned())
}

pub fn verify_file(path: impl AsRef<Path>, expected: &str, limits: Limits) -> Report {
    let mut report = Report::default();
    match report.evaluate(path.as_ref(), expected, limits) {
        Ok(outcome) => report.outcome = outcome,
        Err(reason) => report.refusal = Some(reason),
    }
    report
}
