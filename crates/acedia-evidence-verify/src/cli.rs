#![forbid(unsafe_code)]

use crate::{Limits, Outcome, Pin, Report, parse_pin, verify_file};
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Clone, clap::Parser)]
#[command(about = "verify a findings md-zip offline without extracting it")]
pub struct VerifyArgs {
    /// independent sha-256 received separately from the archive
    #[arg(
        long,
        value_name = "digest",
        hide_default_value = true,
        default_value = ""
    )]
    sha256: String,
    /// print machine-readable results
    #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true,
          value_parser = flag, default_missing_value = "true", default_value = "false", hide_default_value = true)]
    json: bool,
    /// exit 3 for a readable archive with no bound traffic
    #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true,
          value_parser = flag, default_missing_value = "true", default_value = "false", hide_default_value = true)]
    require_bindings: bool,
    #[command(flatten)]
    limits: Limits,
    #[arg(value_name = "findings.zip")]
    path: PathBuf,
}

fn flag(value: &str) -> Result<bool, &'static str> {
    match value {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Ok(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Ok(false),
        _ => Err("expected a boolean"),
    }
}

impl VerifyArgs {
    pub fn run(&self, mut out: impl Write) -> io::Result<ExitCode> {
        // Unlike a clap value error, don't echo a malformed digest. The user
        // might have pasted other clipboard contents instead of a hash.
        if let Err(reason) = parse_pin(&self.sha256) {
            writeln!(io::stderr().lock(), "--sha256: {reason}")?;
            return Ok(ExitCode::from(2));
        }
        let report = verify_file(&self.path, &self.sha256, self.limits);
        if self.json {
            serde_json::to_writer_pretty(&mut out, &report)?;
            writeln!(out)?;
        } else {
            report.write_text(&mut out)?;
        }
        out.flush()?;
        Ok(match report.outcome {
            Outcome::NoBoundTraffic if self.require_bindings => ExitCode::from(3),
            Outcome::Pass | Outcome::NoBoundTraffic => ExitCode::SUCCESS,
            Outcome::Fail | Outcome::Refused => ExitCode::FAILURE,
        })
    }
}

impl Report {
    fn write_text(&self, out: &mut impl Write) -> io::Result<()> {
        if let Some(reason) = self.refusal {
            writeln!(out, "refused: {reason}")?;
        }
        if !self.sha256.is_empty() {
            writeln!(
                out,
                "archive sha256: {} ({} bytes)",
                self.sha256, self.archive_bytes
            )?;
            let comparison = match self.pin {
                Pin::Matched => "matched; these are the bytes named by the supplied sha-256",
                Pin::Mismatched => {
                    "mismatched; these are not the bytes named by the supplied sha-256"
                }
                Pin::Absent => "absent; no sha-256 was supplied to compare with the sender's copy",
            };
            writeln!(out, "independent digest: {comparison}")?;
        }
        if self.outcome != Outcome::Refused {
            writeln!(
                out,
                "entries: {} ({} outside bindings, zip integrity only)",
                self.entries, self.other_entries
            )?;
            writeln!(
                out,
                "bindings checked: {}, consistent with their manifest: {}",
                self.bindings_checked, self.bindings_consistent
            )?;
            if self.identity_not_recomputed > 0 {
                writeln!(
                    out,
                    "snapshot identity not recomputed for {} binding(s): unknown snapshot fields",
                    self.identity_not_recomputed
                )?;
            }
            for f in &self.failures {
                write!(out, "fail ")?;
                if !f.binding_id.is_empty() {
                    write!(out, "finding {} binding {} ", f.finding_id, f.binding_id)?;
                }
                writeln!(out, "{}: {}", f.entry, f.reason)?;
            }
            if self.failures_omitted > 0 {
                writeln!(
                    out,
                    "fail {} further reason(s) not shown",
                    self.failures_omitted
                )?;
            }
        }
        match self.outcome {
            Outcome::Refused => writeln!(out, "result: refused"),
            Outcome::Fail => writeln!(out, "result: fail"),
            Outcome::NoBoundTraffic => writeln!(
                out,
                "result: no-bound-traffic\nnote: this export binds no traffic, so no traffic was checked."
            ),
            Outcome::Pass => writeln!(
                out,
                "result: pass\nnote: only the bindings present were checked. this does not establish completeness, capture authenticity or the truth of a finding."
            ),
        }
    }
}
