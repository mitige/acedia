#![forbid(unsafe_code)]
//! the same admission and integrity checks apply to both initial evidence
//! and later appends. never fall back to masked headers as the original.

use super::{ToolContext, ToolError, ToolRuntime};
use acedia_core::evidence::{
    Evidence, EvidenceSource, MAX_BATCH_BYTES, MAX_BATCH_RECORDS, apply_verification,
    assess_quotes, evidence_digest,
};
use acedia_core::{Asset, AssetKind, Finding, Id, TrafficBinding, TrafficRole, Workspace, now};
use acedia_net::traffic::{CapturedBody, sanitize_headers};
use acedia_net::{Exchange, TrafficBook};
use serde_json::Value;
use std::collections::BTreeSet;

pub(super) fn ids(args: &Value, key: &str, singular: Option<&str>) -> Result<Vec<Id>, ToolError> {
    let mut ids = Vec::new();
    let mut seen = BTreeSet::new();
    let mut add = |item: &Value| -> Result<(), ToolError> {
        let id = item
            .as_str()
            .and_then(|s| s.trim().parse::<Id>().ok())
            .filter(|id| !id.is_nil())
            .ok_or_else(|| ToolError::InvalidInput(format!("{key} contains an invalid id")))?;
        if seen.insert(id) {
            ids.push(id);
        }
        Ok(())
    };
    if let Some(value) = args.get(key) {
        match value {
            Value::Array(values) => {
                for item in values {
                    add(item)?;
                }
            }
            _ => add(value)?,
        }
    }
    if let Some(item) = singular.and_then(|key| args.get(key)) {
        add(item)?;
    }
    Ok(ids)
}

pub(super) struct Reference {
    id: Id,
    role: TrafficRole,
    note: String,
}

fn details(args: &Value, initial: bool) -> Result<(TrafficRole, String), ToolError> {
    let role = match args.get("role") {
        None if initial => TrafficRole::Proof,
        None => TrafficRole::Supporting,
        Some(value) => match value.as_str() {
            Some("") => TrafficRole::Supporting,
            Some(name) => TrafficRole::parse(name)
                .ok_or_else(|| ToolError::InvalidInput("invalid traffic role".into()))?,
            None => return Err(ToolError::InvalidInput("invalid traffic role".into())),
        },
    };
    let note = match args.get("note") {
        None if initial => "initial proof",
        None => "",
        Some(value) => value
            .as_str()
            .ok_or_else(|| ToolError::InvalidInput("traffic note must be text".into()))?,
    };
    if note.chars().count() > 500 {
        return Err(ToolError::InvalidInput(
            "traffic note exceeds 500 characters".into(),
        ));
    }
    Ok((role, note.to_owned()))
}

/// the first occurrence of an exchange owns its position, role and note. all
/// entries, including duplicates, must be valid before publication begins.
pub(super) fn references(args: &Value, initial: bool) -> Result<Vec<Reference>, ToolError> {
    let Some(refs) = args.get("traffic_refs") else {
        let (role, note) = details(args, initial)?;
        return Ok(ids(args, "traffic_ids", Some("traffic_id"))?
            .into_iter()
            .map(|id| Reference {
                id,
                role,
                note: note.clone(),
            })
            .collect());
    };
    if ["traffic_ids", "traffic_id", "note", "role"]
        .iter()
        .any(|key| args.get(key).is_some())
    {
        return Err(ToolError::InvalidInput(
            "traffic_refs cannot be mixed with legacy fields".into(),
        ));
    }
    let values = refs
        .as_array()
        .ok_or_else(|| ToolError::InvalidInput("traffic_refs must be an array".into()))?;
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for value in values {
        let id = value
            .get("traffic_id")
            .and_then(Value::as_str)
            .and_then(|v| v.trim().parse::<Id>().ok())
            .filter(|id| !id.is_nil())
            .ok_or_else(|| {
                ToolError::InvalidInput("traffic_ref requires a valid traffic_id".into())
            })?;
        let (role, note) = details(value, false)?;
        if seen.insert(id) {
            out.push(Reference { id, role, note });
        }
    }
    Ok(out)
}

fn complete(body: &CapturedBody) -> bool {
    body.complete && body.original_len == body.bytes.len()
}

fn snapshot(book: &TrafficBook, task_id: Id, exchange: Exchange) -> Result<Evidence, ToolError> {
    if exchange.task_id != Some(task_id) {
        return Err(ToolError::Denied(
            "traffic record belongs to another task or has no task".into(),
        ));
    }
    if !complete(&exchange.response_body) || !complete(&exchange.request_body) {
        return Err(ToolError::InvalidInput(
            "traffic record has an incomplete body and cannot be bound".into(),
        ));
    }
    let status = exchange
        .response_status
        .filter(|code| (100..=599).contains(code));
    if exchange.labels.contains_key("denied") || exchange.labels.contains_key("stream") {
        return Err(ToolError::InvalidInput(
            "refusals and streams are not complete response snapshots".into(),
        ));
    }
    let response_status = status
        .ok_or_else(|| ToolError::InvalidInput("traffic record has no response status".into()))?;
    let headers = |direction: &str, view: &[(String, String)]| {
        let original = book.sealed_headers(exchange.id, direction).map_err(|_| {
            ToolError::Failed("original traffic headers are missing or damaged".into())
        })?;
        if sanitize_headers(&original) != view {
            return Err(ToolError::Failed(
                "traffic headers do not match the recorded exchange".into(),
            ));
        }
        Ok(original)
    };
    let request_headers = headers("request", &exchange.request_headers)?;
    let response_headers = headers("response", &exchange.response_headers)?;
    let content_type = response_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map_or_else(|| "application/octet-stream".to_owned(), |(_, v)| v.clone());
    let encodings: Vec<_> = response_headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
        .map(|(_, value)| value.as_str())
        .collect();
    let encoding = (!encodings.is_empty()).then(|| encodings.join(","));
    let mut rewrite_rule_ids: Vec<u64> = exchange
        .labels
        .get("rewrite_rules")
        .into_iter()
        .flat_map(|ids| ids.split(','))
        .map(|id| {
            id.trim()
                .parse()
                .map_err(|_| ToolError::InvalidInput("invalid rewrite provenance".into()))
        })
        .collect::<Result<_, _>>()?;
    rewrite_rule_ids.sort_unstable();
    rewrite_rule_ids.dedup();
    let rewritten = !rewrite_rule_ids.is_empty()
        || exchange.labels.contains_key("rewrite_trace")
        || exchange
            .labels
            .get("rewritten")
            .is_some_and(|v| v != "false");
    let mut evidence = Evidence {
        id: Id::new_v4(),
        sha256: String::new(),
        content_type,
        encoding,
        request_headers,
        request_body: exchange.request_body.bytes,
        response_status,
        response_headers,
        response_body: exchange.response_body.bytes,
        captured_at: exchange.created_at,
        source: Some(EvidenceSource {
            task_id,
            exchange_id: exchange.id,
            method: exchange.method,
            url: exchange.url,
            rewritten,
            rewrite_rule_ids,
        }),
    };
    evidence.sha256 = evidence_digest(&evidence);
    Ok(evidence)
}

/// verify the order, task and exchange of each binding. reading does not
/// depend on the continuing availability of the disposable traffic book.
pub(super) fn load(runtime: &ToolRuntime, finding: &Finding) -> Result<Vec<Evidence>, ToolError> {
    if finding.evidence_ids.len() != finding.traffic.len()
        || finding.traffic.len() > MAX_BATCH_RECORDS
    {
        return Err(ToolError::Failed(
            "inconsistent evidence binding count".into(),
        ));
    }
    if finding.traffic.is_empty() {
        return Ok(Vec::new());
    }
    let store = runtime
        .evidence
        .as_ref()
        .ok_or_else(|| ToolError::Capability("evidence storage".into()))?;
    let records = store
        .get_many_by_id(&finding.evidence_ids)
        .map_err(|e| ToolError::Failed(e.to_string()))?;
    let mut seen = BTreeSet::new();
    for (record, binding) in records.iter().zip(&finding.traffic) {
        if binding.evidence_id != Some(record.id)
            || !seen.insert(binding.exchange_id)
            || record.source.as_ref().is_some_and(|source| {
                source.task_id != finding.task_id || source.exchange_id != binding.exchange_id
            })
        {
            return Err(ToolError::Failed(
                "evidence does not match the finding binding".into(),
            ));
        }
    }
    Ok(records)
}

fn matches_asset(host: &str, asset: &Asset) -> bool {
    let value = asset.value.trim().trim_end_matches('.');
    let candidate = match asset.kind {
        AssetKind::RootDomain | AssetKind::Subdomain => value.to_ascii_lowercase(),
        AssetKind::Ip => match value.parse::<std::net::IpAddr>() {
            Ok(ip) => ip.to_string(),
            Err(_) => return false,
        },
        AssetKind::Service | AssetKind::Endpoint | AssetKind::App => {
            let parsed = if value.contains("://") {
                url::Url::parse(value)
            } else {
                url::Url::parse(&format!("http://{value}"))
            };
            let Ok(url) = parsed else { return false };
            if !url.username().is_empty() || url.password().is_some() {
                return false;
            }
            let Some(name) = url.host_str() else {
                return false;
            };
            name.trim_matches(['[', ']'])
                .trim_end_matches('.')
                .to_ascii_lowercase()
        }
    };
    !candidate.is_empty()
        && (host == candidate
            || (asset.kind == AssetKind::RootDomain
                && host
                    .strip_suffix(&candidate)
                    .is_some_and(|prefix| prefix.len() > 1 && prefix.ends_with('.'))))
}

/// offline snapshot inspection survives eviction. settling a goal additionally
/// needs a matching current, task-owned recording and a linked asset host.
pub(super) fn check_goal_proof(
    runtime: &ToolRuntime,
    workspace: &Workspace,
    finding: &Finding,
) -> Result<(), ToolError> {
    let records = load(runtime, finding)?;
    if assess_quotes(finding, &records).0 != acedia_core::VerificationStatus::Verified {
        return Err(ToolError::Failed(
            "goal has no verified direct proof in the sealed evidence".into(),
        ));
    }
    if finding.asset_ids.is_empty() {
        return Err(ToolError::Failed("finding has no linked asset".into()));
    }
    let task = workspace
        .tasks
        .get(&finding.task_id)
        .ok_or_else(|| ToolError::NotAuthorized("unknown task".into()))?;
    let book = runtime
        .traffic
        .as_ref()
        .ok_or_else(|| ToolError::Capability("traffic capture".into()))?;
    let mut matched = false;
    let mut missing = false;
    for record in &records {
        let source = record
            .source
            .as_ref()
            .ok_or_else(|| ToolError::Failed("unattributed evidence".into()))?;
        let Some(current) = book.get(source.exchange_id) else {
            missing = true;
            continue;
        };
        let rebuilt = snapshot(book, finding.task_id, current)?;
        if rebuilt.sha256 != record.sha256 || rebuilt.source != record.source {
            return Err(ToolError::Failed(
                "recorded traffic no longer matches the original evidence".into(),
            ));
        }
        let Ok(url) = url::Url::parse(&source.url) else {
            continue;
        };
        let Some(host) = url.host_str() else { continue };
        let host = host
            .trim_matches(['[', ']'])
            .trim_end_matches('.')
            .to_ascii_lowercase();
        matched |= finding.asset_ids.iter().any(|id| {
            workspace.assets.get(id).is_some_and(|asset| {
                asset.company_id == task.company_id && matches_asset(&host, asset)
            })
        });
    }
    if matched {
        Ok(())
    } else if missing {
        Err(ToolError::Failed(
            "bound evidence has no matching record in this task's capture".into(),
        ))
    } else {
        Err(ToolError::Failed(
            "bound traffic host does not match a linked asset".into(),
        ))
    }
}

/// holds the caller's workspace write guard throughout. old records must be
/// readable before any new id is published. a duplicate is a genuine no-op.
pub(super) fn append(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    finding: &mut Finding,
    references: &[Reference],
) -> Result<Vec<Id>, ToolError> {
    if finding.task_id != ctx.task_id {
        return Err(ToolError::Denied("finding belongs to another task".into()));
    }
    let mut records = load(runtime, finding)?;
    let mut seen: BTreeSet<_> = finding.traffic.iter().map(|b| b.exchange_id).collect();
    let added: Vec<_> = references.iter().filter(|r| seen.insert(r.id)).collect();
    if added.is_empty() {
        return Ok(Vec::new());
    }
    if seen.len() > MAX_BATCH_RECORDS {
        return Err(ToolError::InvalidInput(format!(
            "at most {MAX_BATCH_RECORDS} bindings per finding"
        )));
    }
    let next = finding
        .evidence_version
        .checked_add(1)
        .filter(|next| i64::try_from(*next).is_ok())
        .ok_or_else(|| ToolError::Failed("evidence version exhausted".into()))?;
    let book = runtime
        .traffic
        .as_ref()
        .ok_or_else(|| ToolError::Capability("traffic capture".into()))?;
    let store = runtime
        .evidence
        .as_ref()
        .ok_or_else(|| ToolError::Capability("evidence storage".into()))?;
    let mut bytes = records.iter().map(Evidence::capture_size).sum::<usize>();
    let start = records.len();
    for reference in &added {
        let exchange = book
            .get(reference.id)
            .ok_or_else(|| ToolError::InvalidInput("unknown traffic record".into()))?;
        let item = snapshot(book, ctx.task_id, exchange)?;
        bytes += item.capture_size();
        if bytes > MAX_BATCH_BYTES {
            return Err(ToolError::InvalidInput(
                "evidence exceeds 32 mib per finding".into(),
            ));
        }
        records.push(item);
    }
    store
        .put_batch(&records[start..])
        .map_err(|error| ToolError::Failed(error.to_string()))?;
    for (record, reference) in records[start..].iter().zip(&added) {
        finding.evidence_ids.push(record.id);
        finding.traffic.push(TrafficBinding {
            exchange_id: reference.id,
            evidence_id: Some(record.id),
            role: reference.role,
            note: reference.note.clone(),
            bound_by: ctx.actor(),
            at: now(),
        });
    }
    finding.evidence_version = next;
    apply_verification(finding, &records);
    Ok(added.into_iter().map(|reference| reference.id).collect())
}
