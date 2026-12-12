#![forbid(unsafe_code)]
//! bounded ingestion of scanner output into scope-checked assets and facts.

use super::exec::{confined, regular_file, task_of};
use super::graph::text;
use super::{HandlerOutput, ToolContext, ToolError, ToolRuntime};
use acedia_core::guard::scope_host;
use acedia_core::model::{Asset, AssetKind, ExplorationNode, NodeKind};
use serde_json::{Value, json};

const MAX_FILE: u64 = 256 * 1024 * 1024;
const MAX_LINE: usize = 64 * 1024;
const MAX_RECORDS: usize = 50_000;
const MAX_ITEMS: usize = 200;

const FORMATS: [&str; 5] = [
    "nmap-xml",
    "nuclei-jsonl",
    "httpx-jsonl",
    "ffuf-json",
    "bbot-jsonl",
];

/// one parsed observation: hosts that may become assets plus reportable detail.
struct Record {
    assets: Vec<(AssetKind, String, Option<String>)>,
    /// the host a record is about when it yields no asset: a scanner match.
    subject: Option<String>,
    detail: Value,
}

fn string(value: &Value, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| {
        value
            .get(*key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
    })
}

fn host_kind(host: &str) -> AssetKind {
    if host.parse::<std::net::IpAddr>().is_ok() {
        AssetKind::Ip
    } else {
        AssetKind::Subdomain
    }
}

fn httpx(line: &Value) -> Option<Record> {
    let url = string(line, &["url", "input"])?;
    let host = string(line, &["host"]).or_else(|| scope_host(&url))?;
    let mut assets = vec![(AssetKind::Endpoint, url.clone(), Some(host.clone()))];
    assets.push((host_kind(&host), host.clone(), None));
    Some(Record {
        assets,
        subject: None,
        detail: json!({
            "url": url,
            "status": line.get("status_code").or_else(|| line.get("status-code")).and_then(Value::as_u64),
            "title": string(line, &["title"]),
            "webserver": string(line, &["webserver"]),
            "tech": line.get("tech"),
        }),
    })
}

fn nuclei(line: &Value) -> Option<Record> {
    let matched = string(line, &["matched-at", "matched_at", "host"])?;
    let info = line.get("info").cloned().unwrap_or(Value::Null);
    Some(Record {
        assets: Vec::new(),
        subject: Some(matched.clone()),
        detail: json!({
            "target": matched,
            "template": string(line, &["template-id", "template_id", "template"]),
            "name": info.get("name").and_then(Value::as_str),
            "severity": info.get("severity").and_then(Value::as_str),
        }),
    })
}

fn ffuf(document: &Value) -> Vec<Record> {
    let input = document
        .get("config")
        .and_then(|config| config.get("url"))
        .and_then(Value::as_str)
        .and_then(scope_host)
        .unwrap_or_default();
    document
        .get("results")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|result| {
            let url = string(result, &["url"])?;
            let host = scope_host(&url).or_else(|| (!input.is_empty()).then(|| input.clone()))?;
            Some(Record {
                assets: vec![(AssetKind::Endpoint, url.clone(), Some(host))],
                subject: None,
                detail: json!({
                    "url": url,
                    "status": result.get("status").and_then(Value::as_u64),
                    "length": result.get("length").and_then(Value::as_u64),
                    "input": result.get("input"),
                }),
            })
        })
        .collect()
}

fn bbot(line: &Value) -> Option<Record> {
    if line.get("type").and_then(Value::as_str) != Some("FINDING") {
        return None;
    }
    let data = line.get("data")?;
    let host = string(data, &["host"])?;
    Some(Record {
        assets: vec![(host_kind(&host), host.clone(), None)],
        subject: None,
        detail: json!({
            "host": host,
            "module": string(line, &["module"]).or_else(|| string(data, &["module"])),
            "description": string(data, &["description"]),
        }),
    })
}

/// reads `<host>` blocks for open ports; nothing here executes or trusts the
/// scanner's verdicts beyond recording them.
fn nmap(xml: &str) -> Vec<Record> {
    let mut records = Vec::new();
    let normalized = xml.replace("<host>", "<host >");
    for block in normalized.split("<host ").skip(1) {
        let Some(address) = block
            .split("addr=\"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .map(str::to_owned)
        else {
            continue;
        };
        for port in block.split("<port ").skip(1) {
            let Some(number) = port
                .split("portid=\"")
                .nth(1)
                .and_then(|rest| rest.split('"').next())
            else {
                continue;
            };
            if !port.contains("state=\"open\"") {
                continue;
            }
            let service = port
                .split("name=\"")
                .nth(1)
                .and_then(|rest| rest.split('"').next())
                .map(str::to_owned);
            records.push(Record {
                subject: None,
                assets: vec![
                    (AssetKind::Ip, address.clone(), None),
                    (
                        AssetKind::Service,
                        format!("{address}:{number}"),
                        Some(address.clone()),
                    ),
                ],
                detail: json!({"address": address, "port": number, "service": service}),
            });
            if records.len() >= MAX_RECORDS {
                return records;
            }
        }
    }
    records
}

fn parse(format: &str, content: &str) -> Result<Vec<Record>, ToolError> {
    let mut records = Vec::new();
    match format {
        "ffuf-json" => {
            records = ffuf(
                &serde_json::from_str(content)
                    .map_err(|_| ToolError::InvalidInput("ffuf output is not valid json".into()))?,
            )
        }
        "nmap-xml" => records = nmap(content),
        line_format => {
            let parse_line: fn(&Value) -> Option<Record> = match line_format {
                "httpx-jsonl" => httpx,
                "nuclei-jsonl" => nuclei,
                "bbot-jsonl" => bbot,
                other => return Err(ToolError::InvalidInput(format!("unknown format {other}"))),
            };
            for line in content.lines().take(MAX_RECORDS) {
                if line.len() > MAX_LINE {
                    return Err(ToolError::InvalidInput(
                        "a line exceeds 64 KiB; split the scanner output".into(),
                    ));
                }
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let Ok(value) = serde_json::from_str::<Value>(trimmed) else {
                    continue;
                };
                if let Some(record) = parse_line(&value) {
                    records.push(record);
                }
            }
        }
    }
    Ok(records)
}

pub(super) fn ingest(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
    format_hint: Option<&str>,
) -> Result<HandlerOutput, ToolError> {
    let task = task_of(runtime, ctx)?;
    let path = confined(runtime, ctx, text(args, "path").unwrap_or_default())?;
    let metadata = regular_file(&path)?;
    if metadata.len() > MAX_FILE {
        return Err(ToolError::InvalidInput(
            "scanner output exceeds 256 MiB".into(),
        ));
    }
    let format = format_hint
        .or_else(|| text(args, "format"))
        .unwrap_or_default();
    if !FORMATS.contains(&format) {
        return Err(ToolError::InvalidInput(format!(
            "format must be one of {}",
            FORMATS.join(", ")
        )));
    }
    let content = std::fs::read_to_string(&path)
        .map_err(|_| ToolError::InvalidInput("scanner output is not utf-8 text".into()))?;
    let records = parse(format, &content)?;
    let mut workspace = runtime.workspace.write();
    let (mut inserted, mut known, mut out_of_scope) = (0, 0, 0);
    let mut items = Vec::new();
    let explicitly = |host: &str| {
        !task.scope.iter().any(|rule| {
            rule.decision == acedia_core::ScopeDecision::Deny
                && acedia_core::guard::pattern_matches(&rule.pattern, host)
        }) && task.scope.iter().any(|rule| {
            rule.decision == acedia_core::ScopeDecision::Allow
                && acedia_core::guard::pattern_matches(&rule.pattern, host)
        })
    };
    for record in &records {
        // a scanner match that yields no asset is still about a host. a
        // redirect can move a match to a host the scan never targeted, so
        // the matched host passes the same gate as any observed asset.
        if let Some(subject) = &record.subject
            && !scope_host(subject).is_some_and(|host| explicitly(&host))
        {
            out_of_scope += 1;
            continue;
        }
        if items.len() < MAX_ITEMS {
            items.push(record.detail.clone());
        }
        for (kind, value, parent) in &record.assets {
            let Some(host) = scope_host(value) else {
                out_of_scope += 1;
                continue;
            };
            if !explicitly(&host) {
                out_of_scope += 1;
                continue;
            }
            let parent_id = parent.as_ref().and_then(|parent| {
                workspace
                    .assets
                    .values()
                    .find(|asset| &asset.value == parent)
                    .map(|asset| asset.id)
            });
            let (id, fresh) =
                workspace.insert_asset(Asset::new(task.company_id, *kind, value, parent_id));
            if fresh {
                inserted += 1;
            } else {
                known += 1;
            }
            if let Some(intent_id) = ctx.intent_id {
                let _ = workspace.anchor(intent_id, id);
            }
        }
    }
    let fact = ExplorationNode::new(
        ctx.task_id,
        NodeKind::Fact,
        format!("ingested {} records from {format}", records.len()),
        json!({
            "kind": "scanner_output",
            "format": format,
            "file": path.file_name().map(|name| name.display().to_string()).unwrap_or_default(),
            "records": records.len(),
            "assets_inserted": inserted,
            "assets_known": known,
            "out_of_scope": out_of_scope,
            "source": "third_party_intel",
            "provenance": "unverified",
            "items": items,
        })
        .to_string(),
    );
    let fact_id = fact.id;
    let _ = workspace.insert_node(fact);
    if let Some(intent_id) = ctx.intent_id {
        let _ = workspace.connect(intent_id, fact_id, acedia_core::EdgeKind::Yields);
    }
    workspace.activity(
        Some(ctx.task_id),
        &ctx.actor(),
        "scan_output_ingested",
        &format!("{format}: {} records", records.len()),
    );
    Ok(HandlerOutput {
        facts: vec![fact_id],
        changed: true,
        ..HandlerOutput::untrusted(json!({
            "format": format,
            "records": records.len(),
            "assets_inserted": inserted,
            "assets_known": known,
            "out_of_scope": out_of_scope,
            "fact_id": fact_id,
            "note": "scanner output is third-party intelligence, never a confirmed finding",
        }))
    })
}

pub(crate) fn ingest_scan_output(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    ingest(runtime, ctx, args, None)
}

pub(crate) fn ingest_bbot(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    ingest(runtime, ctx, args, Some("bbot-jsonl"))
}
