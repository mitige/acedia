#![forbid(unsafe_code)]
//! traffic reading tools over the sealed, reloadable traffic book.

use super::exec::task_of;
use super::graph::{limit, text};
use super::{HandlerOutput, ToolContext, ToolError, ToolRuntime};
use acedia_net::traffic::is_text_content;
use serde_json::{Value, json};

fn this_task(runtime: &ToolRuntime, ctx: &ToolContext) -> Result<(), ToolError> {
    task_of(runtime, ctx)?;
    if runtime.traffic.is_none() {
        return Err(ToolError::Capability("traffic capture".into()));
    }
    Ok(())
}

fn text_body(body: &[u8], max: usize) -> String {
    String::from_utf8_lossy(body)
        .chars()
        .filter(|character| !character.is_control() || *character == '\n' || *character == '\t')
        .take(max)
        .collect()
}

fn row(exchange: &acedia_net::Exchange) -> Value {
    json!({
        "exchange_id": exchange.id,
        "method": exchange.method,
        "url": exchange.url,
        "status": exchange.response_status,
        "bytes": exchange.response_body.original_len,
        "source": exchange.source,
        "created_at": exchange.created_at,
    })
}

/// lists recorded exchanges of this task. a body-text query also needs a host
/// constraint and a term of at least three characters.
pub(crate) fn traffic_search(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    this_task(runtime, ctx)?;
    let host = text(args, "host").map(str::to_lowercase);
    let method = text(args, "method").map(|value| value.to_uppercase());
    let status = args
        .get("status")
        .and_then(Value::as_u64)
        .map(|value| value as u16);
    let query = text(args, "query").map(str::to_lowercase);
    if let Some(query) = &query
        && (query.chars().count() < 3 || host.is_none())
    {
        return Err(ToolError::InvalidInput(
            "a body query needs a term of at least 3 characters and a host".into(),
        ));
    }
    let max = limit(args, "limit", 50, 200);
    let book = runtime.traffic.as_ref().expect("checked above");
    let mut matches: Vec<Value> = book
        .list()
        .into_iter()
        .filter(|exchange| exchange.task_id == Some(ctx.task_id))
        .filter(|exchange| {
            host.as_deref().is_none_or(|host| {
                acedia_core::guard::scope_host(&exchange.url).is_some_and(|value| value == host)
            })
        })
        .filter(|exchange| {
            method
                .as_deref()
                .is_none_or(|method| exchange.method.eq_ignore_ascii_case(method))
        })
        .filter(|exchange| status.is_none_or(|status| exchange.response_status == Some(status)))
        .filter(|exchange| {
            query.as_deref().is_none_or(|query| {
                is_text_content(&exchange.response_headers)
                    && String::from_utf8_lossy(&exchange.response_body.bytes)
                        .to_lowercase()
                        .contains(query)
            })
        })
        .map(|exchange| row(&exchange))
        .collect();
    matches.sort_by_key(|row| row["created_at"].as_i64().unwrap_or_default());
    let total = matches.len();
    Ok(HandlerOutput::untrusted(json!({
        "total": total,
        "exchanges": matches.into_iter().take(max).collect::<Vec<_>>(),
    })))
}

/// one recorded exchange with masked headers and a bounded body preview.
pub(crate) fn traffic_get(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    this_task(runtime, ctx)?;
    let id = super::graph::required_id(args, "exchange_id")?;
    let exchange = runtime
        .traffic
        .as_ref()
        .and_then(|book| book.get(id))
        .ok_or_else(|| ToolError::InvalidInput("unknown traffic record".into()))?;
    if exchange.task_id != Some(ctx.task_id) {
        return Err(ToolError::InvalidInput(
            "traffic record belongs to another task or has no task".into(),
        ));
    }
    Ok(HandlerOutput::untrusted(json!({
        "exchange_id": exchange.id,
        "method": exchange.method,
        "url": exchange.url,
        "request_headers": exchange.request_headers,
        "request_body": text_body(&exchange.request_body.bytes, 8 * 1024),
        "status": exchange.response_status,
        "response_headers": exchange.response_headers,
        "response_body": text_body(&exchange.response_body.bytes, 32 * 1024),
        "body_complete": exchange.response_body.complete,
        "body_bytes": exchange.response_body.original_len,
        "duration_ms": exchange.duration_ms,
        "labels": exchange.labels,
    })))
}

/// one page of the messages of a websocket or server-sent event record, in
/// arrival order. a message shows at most a preview and the digest of its
/// complete payload.
pub(crate) fn traffic_messages(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    this_task(runtime, ctx)?;
    let id = super::graph::required_id(args, "exchange_id")?;
    let direction = match text(args, "direction").map(str::trim) {
        Some("") | None => None,
        Some(choice @ ("c2s" | "s2c")) => Some(choice),
        Some(other) => {
            return Err(ToolError::InvalidInput(format!(
                "direction must be c2s or s2c, not {other}"
            )));
        }
    };
    let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
    let limit = super::graph::limit(args, "limit", 20, 50);
    let book = runtime
        .traffic
        .as_ref()
        .ok_or_else(|| ToolError::Capability("traffic capture".into()))?;
    let exchange = book
        .get(id)
        .ok_or_else(|| ToolError::InvalidInput("unknown traffic record".into()))?;
    if exchange.task_id != Some(ctx.task_id) {
        return Err(ToolError::InvalidInput(
            "traffic record belongs to another task or has no task".into(),
        ));
    }
    let empty = match direction {
        Some(direction) => format!(
            "no {direction} stream messages recorded for this id (not a websocket or server-sent event record, or no message was sent in that direction)."
        ),
        None => "no stream messages recorded for this id (not a websocket or server-sent event record, or no message was exchanged).".to_owned(),
    };
    let Some((_, kind)) = book.stream_info(id) else {
        return Ok(HandlerOutput::untrusted(Value::String(empty)));
    };
    let page = book.stream_messages(id, direction, offset, limit);
    if page.message_total == 0 {
        return Ok(HandlerOutput::untrusted(Value::String(empty)));
    }
    let messages: Vec<Value> = page
        .items
        .iter()
        .map(|message| {
            json!({
                "seq": message.seq,
                "direction": message.direction,
                "type": message.kind_label(),
                "event": message.event,
                "size": message.size,
                "preview": message.tool_preview(),
                "blob": message.blob.as_ref().map(|digest| format!("@blob sha256:{digest}")),
                "truncated": message.truncated,
            })
        })
        .collect();
    Ok(HandlerOutput::untrusted(json!({
        "kind": kind,
        "range": format!(
            "[messages {}-{} of {}]",
            offset + 1,
            offset + messages.len(),
            page.total
        ),
        "messages": messages,
    })))
}

/// compares two recorded exchanges of this task from authorization tests. it
/// sends nothing and returns no credential or body value: the result
/// describes captured evidence and is not an authorization verdict.
pub(crate) fn diff_identity(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    this_task(runtime, ctx)?;
    let baseline_id = super::graph::required_id(args, "baseline_id")?;
    let comparison_id = super::graph::required_id(args, "comparison_id")?;
    let book = runtime
        .traffic
        .as_ref()
        .ok_or_else(|| ToolError::Capability("traffic capture".into()))?;
    for id in [baseline_id, comparison_id] {
        let exchange = book
            .get(id)
            .ok_or_else(|| ToolError::InvalidInput("unknown traffic record".into()))?;
        if exchange.task_id != Some(ctx.task_id) {
            return Err(ToolError::InvalidInput(
                "traffic record belongs to another task or has no task".into(),
            ));
        }
    }
    let diff = book
        .diff_identity(baseline_id, comparison_id)
        .map_err(|error| ToolError::InvalidInput(error.to_string()))?;
    let mut output =
        serde_json::to_value(&diff).map_err(|error| ToolError::InvalidInput(error.to_string()))?;
    if let Some(object) = output.as_object_mut() {
        object.insert(
            "note".into(),
            json!("this describes captured evidence, not an authorization verdict; different credentials do not prove different users, and matching responses do not prove access to another user's resource"),
        );
    }
    Ok(HandlerOutput::untrusted(output))
}

/// the complete text of one side of an exchange.
pub(crate) fn traffic_blob(
    runtime: &ToolRuntime,
    ctx: &ToolContext,
    args: &Value,
) -> Result<HandlerOutput, ToolError> {
    this_task(runtime, ctx)?;
    let id = super::graph::required_id(args, "exchange_id")?;
    let direction = text(args, "direction").unwrap_or("response");
    let exchange = runtime
        .traffic
        .as_ref()
        .and_then(|book| book.get(id))
        .ok_or_else(|| ToolError::InvalidInput("unknown traffic record".into()))?;
    if exchange.task_id != Some(ctx.task_id) {
        return Err(ToolError::InvalidInput(
            "traffic record belongs to another task or has no task".into(),
        ));
    }
    let (body, headers) = match direction {
        "request" => (&exchange.request_body, &exchange.request_headers),
        "response" => (&exchange.response_body, &exchange.response_headers),
        other => {
            return Err(ToolError::InvalidInput(format!(
                "direction must be request or response, not {other}"
            )));
        }
    };
    let text_body = if is_text_content(headers) {
        text_body(&body.bytes, 256 * 1024)
    } else {
        String::new()
    };
    Ok(HandlerOutput::untrusted(json!({
        "exchange_id": exchange.id,
        "direction": direction,
        "text": text_body,
        "is_text": is_text_content(headers),
        "complete": body.complete,
        "original_bytes": body.original_len,
    })))
}
