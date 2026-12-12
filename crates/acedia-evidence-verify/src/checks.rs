#![forbid(unsafe_code)]

use crate::archive::{Entry, Source};
use crate::{Failure, Limits, Report, manifest};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

const MEMBERS: [&str; 5] = [
    "manifest.json",
    "request.http",
    "request.bin",
    "response.http",
    "response.bin",
];

struct Binding<'a> {
    finding: &'a str,
    id: &'a str,
    members: [Option<&'a Entry>; 5],
    duplicate: bool,
}

fn member_path(path: &str) -> Option<(&str, &str, &str, usize)> {
    let (parent, name) = path.rsplit_once('/')?;
    let mut parts = parent.rsplit('/');
    let binding = parts.next()?;
    let finding = parts.next()?;
    let canonical = |id: &str| {
        id.parse::<i64>()
            .is_ok_and(|n| n > 0 && n.to_string() == id)
    };
    if parts.next()? != "evidence" || !canonical(finding) || !canonical(binding) {
        return None;
    }
    let slot = MEMBERS.iter().position(|&s| s == name)?;
    Some((parent, finding, binding, slot))
}

fn valid_name(bytes: &[u8]) -> Option<(&str, bool)> {
    let name = std::str::from_utf8(bytes).ok()?;
    let path = name.strip_suffix('/').unwrap_or(name);
    if path.contains('\\')
        || path.chars().any(char::is_control)
        || path.split('/').any(|s| matches!(s, "" | "." | ".."))
    {
        return None;
    }
    Some((path, path != name))
}

fn problem(entry: &Entry, check: &'static str, reason: &'static str) -> Failure {
    // Do not interpolate a path from the archive directly into a terminal.
    let bytes = &entry.name[..entry.name.len().min(200)];
    let mut name = String::from("\"");
    for &byte in bytes {
        name.extend(std::ascii::escape_default(byte).map(char::from));
    }
    if entry.name.len() > bytes.len() {
        name.push_str("...");
    }
    name.push('"');
    Failure {
        finding_id: String::new(),
        binding_id: String::new(),
        entry: name,
        check,
        reason,
    }
}

pub(super) fn check(source: &mut Source, entries: &[Entry], limits: Limits, report: &mut Report) {
    let mut seen = HashSet::new();
    let mut indices = HashMap::new();
    let mut groups: Vec<Binding<'_>> = Vec::new();
    for entry in entries {
        let Some((path, directory)) = valid_name(&entry.name) else {
            report.fail(problem(
                entry,
                "entry-name",
                "invalid or unsafe zip entry name",
            ));
            continue;
        };
        if !seen.insert(path) {
            if let Some((dir, _, _, slot)) = member_path(path)
                && let Some(&index) = indices.get(dir)
            {
                let binding: &mut Binding<'_> = &mut groups[index];
                binding.duplicate = true;
                report.fail(binding.problem(slot, "duplicate-entry", "duplicate archive member"));
            } else {
                report.fail(problem(
                    entry,
                    "duplicate-entry",
                    "duplicate archive member",
                ));
            }
            continue;
        }
        if !entry.valid_type(directory) {
            report.fail(problem(
                entry,
                "entry-type",
                "only regular files and directory records are allowed",
            ));
            continue;
        }
        if directory || !path.split('/').any(|s| s == "evidence") {
            report.other_entries += 1;
            if directory && entry.size != 0 {
                report.fail(problem(entry, "entry-name", "directory entry carries data"));
            } else if let Err(reason) = source.visit(entry, |_| {}) {
                report.fail(problem(entry, "zip-entry", reason));
            }
            continue;
        }
        let Some((dir, finding, id, slot)) = member_path(path) else {
            report.fail(problem(
                entry,
                "evidence-layout",
                "unexpected evidence path, identifier or member",
            ));
            continue;
        };
        let index = *indices.entry(dir).or_insert_with(|| {
            groups.push(Binding {
                finding,
                id,
                members: [None; 5],
                duplicate: false,
            });
            groups.len() - 1
        });
        groups[index].members[slot] = Some(entry);
    }
    // Keep diagnostics in first-seen order, independent of hash map order.
    for group in groups {
        report.bindings_checked += 1;
        let before = report.failures.len() + report.failures_omitted;
        group.check(source, limits, report);
        if !group.duplicate && before == report.failures.len() + report.failures_omitted {
            report.bindings_consistent += 1;
        }
    }
}

impl Binding<'_> {
    fn problem(&self, slot: usize, check: &'static str, reason: &'static str) -> Failure {
        Failure {
            finding_id: self.finding.to_owned(),
            binding_id: self.id.to_owned(),
            entry: MEMBERS[slot].to_owned(),
            check,
            reason,
        }
    }

    fn check(&self, source: &mut Source, limits: Limits, report: &mut Report) {
        for (i, entry) in self.members.iter().enumerate() {
            if entry.is_none() {
                report.fail(self.problem(
                    i,
                    "incomplete-binding",
                    "missing from the binding directory",
                ));
            }
        }
        let Some(file) = self.members[0] else { return };
        if file.size > limits.max_manifest_bytes as u64 {
            report.fail(self.problem(0, "manifest-size", "manifest exceeds its byte limit"));
            return;
        }
        let mut bytes = Vec::new();
        if let Err(reason) = source.visit(file, |part| bytes.extend_from_slice(part)) {
            report.fail(self.problem(0, "zip-entry", reason));
            return;
        }
        let (m, recognized) = match manifest::parse(&bytes) {
            Ok(m) => m,
            Err(reason) => {
                report.fail(self.problem(0, "manifest-format", reason));
                return;
            }
        };
        if m.id != self.id {
            report.fail(self.problem(
                0,
                "binding-id",
                "manifest id differs from the binding directory",
            ));
        }
        if m.finding_id != self.finding {
            report.fail(self.problem(
                0,
                "finding-id",
                "manifest finding_id differs from the finding directory",
            ));
        }
        let snap = m.snapshot;
        if m.snapshot_id != snap.id {
            report.fail(self.problem(
                0,
                "snapshot-id",
                "snapshot_id differs from the nested snapshot id",
            ));
        }
        if !recognized {
            report.identity_not_recomputed += 1;
        } else if !snap.matches_identity() {
            report.fail(self.problem(
                0,
                "snapshot-identity",
                "snapshot id is not the identity of the recorded metadata",
            ));
        }
        if self.members.iter().all(Option::is_some) {
            for (slot, head, hash, length) in [
                (1, &snap.req_head, &snap.req_hash, snap.req_len),
                (3, &snap.resp_head, &snap.resp_hash, snap.resp_len),
            ] {
                for (i, header) in [(slot + 1, None), (slot, Some(head.as_str()))] {
                    if let Some(entry) = self.members[i]
                        && let Err((check, reason)) =
                            body(source, entry, header, hash, length as u64)
                    {
                        report.fail(self.problem(i, check, reason));
                    }
                }
            }
        }
    }
}

// The .http rendering uses the stored head minus trailing CR/LF, then two
// line feeds, then the original binary body. Do not interpret HTTP or decode
// content encodings. Each of the two copies must independently match.
fn body(
    source: &mut Source,
    entry: &Entry,
    head: Option<&str>,
    hash: &str,
    length: u64,
) -> Result<(), (&'static str, &'static str)> {
    let expected = head
        .map(|h| format!("{}\n\n", h.trim_end_matches(['\r', '\n'])))
        .unwrap_or_default();
    let mut prefix = expected.as_bytes();
    let mut matches = true;
    let mut digest = Sha256::new();
    let mut count = 0;
    source
        .visit(entry, |part| {
            let n = part.len().min(prefix.len());
            matches &= part[..n] == prefix[..n];
            prefix = &prefix[n..];
            digest.update(&part[n..]);
            count += (part.len() - n) as u64;
        })
        .map_err(|why| ("zip-entry", why))?;
    if !matches || !prefix.is_empty() {
        return Err((
            "rendered-head",
            "rendered header block differs from the manifest",
        ));
    }
    if count != length {
        return Err(if head.is_some() {
            (
                "rendered-body-length",
                "rendered body length differs from the manifest",
            )
        } else {
            (
                "raw-body-length",
                "raw body length differs from the manifest",
            )
        });
    }
    if format!("{:x}", digest.finalize()) != hash {
        return Err(if head.is_some() {
            (
                "rendered-body-sha256",
                "rendered body sha-256 differs from the manifest",
            )
        } else {
            (
                "raw-body-sha256",
                "raw body sha-256 differs from the manifest",
            )
        });
    }
    Ok(())
}
