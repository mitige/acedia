#![forbid(unsafe_code)]
//! parameter schemas of the agent tools. a tool without an entry keeps the
//! open object schema; the handler still validates every field.

use serde_json::{Value, json};

fn id(description: &str) -> Value {
    json!({"type": "string", "description": description})
}

fn text(description: &str) -> Value {
    json!({"type": "string", "description": description})
}

fn ids(description: &str) -> Value {
    json!({"type": "array", "items": {"type": "string"}, "description": description})
}

fn texts(description: &str) -> Value {
    json!({"type": "array", "items": {"type": "string"}, "description": description})
}

fn traffic_refs() -> Value {
    json!({"type":"array", "description":"ordered references; the first role and note for each id are retained", "items": object(json!({
        "traffic_id":id("recorded exchange id of this task"),
        "role":choice(&["baseline", "proof", "verification", "supporting"], "default supporting; only proof or verification can support quotes"),
        "note":text("purpose of this record"),
    }), &["traffic_id"])})
}

fn flag(description: &str) -> Value {
    json!({"type": "boolean", "description": description})
}

fn number(description: &str) -> Value {
    json!({"type": "number", "description": description})
}

fn choice(values: &[&str], description: &str) -> Value {
    json!({"type": "string", "enum": values, "description": description})
}

fn object(properties: Value, required: &[&str]) -> Value {
    let mut schema = json!({"type": "object", "properties": properties});
    if !required.is_empty() {
        schema["required"] = json!(required);
    }
    schema
}

fn optional(properties: Value) -> Value {
    object(properties, &[])
}

/// the json schema of one tool's input, when the tool declares one.
pub fn parameters(name: &str) -> Value {
    match name {
        "graph_overview" | "task_brief" | "list_goals" | "list_companies" | "list_tasks"
        | "list_worker_traces" | "list_llm_profiles" => object(json!({}), &[]),
        "hypothesis_tree" => optional(json!({
            "goal_id": id("optional goal id filter"),
            "strategy": choice(&["mc_nest", "voi", "falsify", "evolve", "resample"], "portfolio selection strategy, default mc_nest"),
        })),
        "close_task" => object(
            json!({
                "summary": text("what the task did and found, in at most 1200 characters"),
                "lessons": {
                    "type": "array",
                    "maxItems": 8,
                    "items": {"type": "string"},
                    "description": "what later work in this company should know. at most 8 lessons of at most 400 characters each"
                }
            }),
            &["summary"],
        ),
        "get_intent_context" => object(
            json!({
                "intent_id": id("the direction to read. it defaults to the direction assigned to the caller"),
                "before": id("a reference id. the page starts after it"),
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 50,
                    "description": "how many references one page holds. the default is 16"
                }
            }),
            &[],
        ),
        "node_detail" => object(json!({"id": id("exploration node id")}), &[]),
        "get_task_node_detail"
        | "get_task_worker_trace"
        | "list_task_findings"
        | "get_task_graph"
        | "list_task_worker_traces"
        | "search_task_worker_traces" => object(
            json!({"task_id": id("task id"), "intent_id": id("intent node id"), "id": id("node id"), "query": text("search terms")}),
            &["task_id"],
        ),
        "list_facts" => optional(json!({
            "intent_id": id("only facts yielded by this intent"),
            "limit": number("maximum facts, default 30"),
        })),
        "list_findings" => optional(json!({
            "task_id": id("defaults to the active task"),
            "status": choice(&["draft", "suspected", "verified", "fixed", "false_positive", "retest_failed"], "filter by status"),
            "limit": number("maximum findings, default 50"),
        })),
        "list_planning_continuations" | "coverage_report" => object(json!({}), &[]),
        "list_untested_assets" => optional(json!({
            "limit": number("maximum assets"),
        })),
        "list_assets" => optional(json!({
            "kind": choice(&["root_domain", "subdomain", "ip", "service", "app", "endpoint"], "asset type filter. an expression cannot widen it"),
            "query": text("an asset search expression: field=value contains, field==value is exact, field!=value excludes and keeps assets without the field, port>8000 compares a number, a bare word matches any text. and binds tighter than or, and parentheses group"),
            "limit": number("maximum assets"),
        })),
        "get_worker_trace" => optional(json!({
            "intent_id": id("steps of this intent; defaults to the calling worker"),
            "step_ids": ids("only these step ids"),
            "limit": number("maximum steps, default 40"),
        })),
        "search_all_worker_traces" | "traffic_search" => object(
            json!({"query": text("space separated search terms"), "limit": number("maximum results")}),
            &["query"],
        ),
        "get_finding_traffic" | "get_finding_retest_context" => object(
            json!({"finding_id": id("standalone finding id of this task, not the graph node id")}),
            &["finding_id"],
        ),
        "get_worker_output" | "kill_work" | "steer_work" => object(
            json!({
                "intent_id": id("intent node id"),
                "text": text("steering note in your own words"),
                "message": text("steering note"),
            }),
            &[],
        ),
        "decompose_goal" => object(
            json!({
                "goal_id": id("goal to decompose"),
                "objective_id": id("sub-objective to split; defaults to the goal's root"),
            }),
            &["goal_id"],
        ),
        "record_fact" => object(
            json!({"facts": {"type": "array", "items": fact_item()}}),
            &["facts"],
        ),
        "add_hint" => object(json!({"text": text("planning hint")}), &["text"]),
        "set_constraints" => object(
            json!({"constraints": texts("operation constraints")}),
            &["constraints"],
        ),
        "set_goals" => object(
            json!({"goals": {"type": "array", "items": object(json!({"title": text("goal title"), "body": text("what met means")}), &["title"])}}),
            &["goals"],
        ),
        "add_intent" => object(
            json!({"intents": {"type": "array", "items": intent_item()}}),
            &["intents"],
        ),
        "prove_goal" => object(
            json!({"goal_id": id("goal node id"), "finding_id": id("verified finding id")}),
            &["goal_id", "finding_id"],
        ),
        "insert_assets" => object(
            json!({"assets": {"type": "array", "items": object(json!({
                "type": choice(&["root_domain", "subdomain", "ip", "service", "app", "endpoint"], "asset type"),
                "value": text("host, address or url"),
                "parent_id": id("parent asset id"),
                "attributes": {"type": "object"},
            }), &["type", "value"])}}),
            &["assets"],
        ),
        "record_coverage" => object(
            json!({
                "asset_id": id("tested asset id"),
                "outcome": choice(&["tested", "no_issue_found", "ruled_out", "not_applicable", "follow_up"], "coverage outcome"),
                "reason": text("required for ruled_out and not_applicable"),
                "evidence": text("required for no_issue_found"),
                "risk_area": text("optional coverage frontier risk class, e.g. idor_bola or authn_bypass"),
                "actor": text("optional coverage frontier actor identity"),
            }),
            &["asset_id", "outcome"],
        ),
        "report_finding" => object(
            json!({
                "title": text("finding title"),
                "class": text("vulnerability class, for example idor or ssti"),
                "severity": choice(&["info", "low", "medium", "high", "critical", "unknown"], "severity"),
                "summary": text("what was observed and why it matters"),
                "evidence": {"type": "array", "maxItems": 20, "items": {"type": "string", "minLength": 1}, "description": "case-sensitive proof or verification response quotes; whitespace is normalized, at least one quote must have 8 or more characters after normalization"},
                "asset_ids": ids("affected asset ids"),
                "traffic_refs": traffic_refs(),
                "traffic_ids": ids("legacy proof ids; do not combine with traffic_refs"),
                "goal_id": id("goal this finding proves"),
                "poe": {"type": "integer", "minimum": 0, "maximum": 4, "description": "declared proof level, default 0; quote verification requires at least 3"},
                "confidence": number("0 to 1"),
            }),
            &["title", "class"],
        ),
        "update_finding_report" => {
            let mut schema = object(
                json!({
                    "finding_id": id("finding_node_id from report_finding or list_findings, not the standalone finding id"),
                    "report": text("complete replacement markdown; an empty string clears the report"),
                    "evidence_version": {"type":"integer", "minimum":0, "maximum":i64::MAX, "description":"version read from get_finding_traffic. omit if unread; never guess. omission with bound evidence marks the report stale"},
                    "poe_level": {"type":"integer", "minimum":0, "maximum":4, "description":"declared proof level, default 0. verification requires at least 3"},
                    "evidence_quotes": {"type":"array", "maxItems":20, "items":{"type":"string", "minLength":1}, "description":"exact quotes from stored proof or verification responses only. omission means no claims"}
                }),
                &["finding_id", "report"],
            );
            schema["additionalProperties"] = json!(false);
            schema
        }
        "bind_finding_traffic" => {
            let mut schema = object(
                json!({
                    "finding_id": id("standalone finding id of this task, not the graph node id"),
                    "traffic_refs": traffic_refs(),
                    "traffic_ids": ids("legacy exchange ids; supply this or traffic_refs"),
                    "expected_version": {"type": "integer", "minimum": 0, "description": "evidence_version from get_finding_traffic; stale versions are refused"},
                    "role": choice(&["baseline", "proof", "verification", "supporting"], "legacy evidence role, default supporting"),
                    "note": text("legacy note for the whole batch"),
                }),
                &["finding_id"],
            );
            schema["oneOf"] = json!([{"required":["traffic_refs"]},{"required":["traffic_ids"]}]);
            schema
        }
        "add_task_scope" | "add_company_scope" | "network_access" => object(
            json!({"host": text("one exact lowercase host or canonical ip address, without a port, range or wildcard"), "reason": text("why this target is needed")}),
            &["host"],
        ),
        "save_task_credential" => object(
            json!({
                "username": text("account name"),
                "password": text("password to seal; empty when the account still needs one"),
                "domain": text("domain the account belongs to"),
                "notes": text("usage notes without the secret"),
            }),
            &["username", "domain"],
        ),
        "list_task_credentials" => object(json!({}), &[]),
        "spawn_task" => object(
            json!({"title": text("task title"), "goal": text("what the task should establish")}),
            &["title"],
        ),
        "pause_task" => object(json!({"task_id": id("task id")}), &["task_id"]),
        "delete_assets_by_host" => object(json!({"host": text("exact host value")}), &["host"]),
        "ask_operator" => object(
            json!({"question": text("question for the operator")}),
            &["question"],
        ),
        "upsert_hypothesis" => object(
            json!({
                "id": id("existing hypothesis id to update, close or reopen"),
                "hypothesis": text("concise testable statement"),
                "title": text("short title"),
                "direction": text("normalized attack direction/endpoint pattern used to match duplicate variants"),
                "goal_id": id("goal this hypothesis serves"),
                "parent_ids": ids("hypotheses it refines"),
                "approach": choice(&["surface", "access", "injection", "logic", "crypto", "configuration", "supply_chain", "human_insight"], "approach island"),
                "edge_op": choice(&["root", "refine", "decompose", "merge", "analogy", "refute", "monster_bar", "lemma_incorporate", "human_fork", "resample_answer", "specialist_cascade"], "how it was derived"),
                "prior": number("prior probability 0.05 to 0.95, default 0.5"),
                "falsification_test": text("what result would refute it"),
                "counterexample": text("record a falsifying counterexample on an existing hypothesis"),
                "status": choice(&["open", "closed"], "hypothesis status"),
                "close_reason": text("required when closing"),
                "new_evidence": text("required when reopening"),
                "reopen_reason": text("required when reopening"),
            }),
            &[],
        ),
        "record_capability" => object(
            json!({
                "status": choice(&["held", "required", "closed"], "capability status"),
                "holder": text("actor holding or needing the capability"),
                "verb": text("action verb"),
                "object": text("target object"),
                "evidence": text("observed evidence or requirement rationale"),
                "confidence": choice(&["observed", "inferred"], "confidence"),
                "precondition": text("optional precondition"),
                "proving_ids": ids("finding or fact node ids that prove it"),
                "asset_ids": ids("related asset ids"),
                "close_reason": text("required when closed"),
            }),
            &[
                "status",
                "holder",
                "verb",
                "object",
                "evidence",
                "confidence",
            ],
        ),
        "lease_status" | "wait_for_lease" => optional(json!({
            "host": text("host to inspect or wait for"),
            "timeout_secs": number("wait bound, default 120, at most 300"),
        })),
        "http" => object(
            json!({
                "method": choice(&["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"], "request method"),
                "url": text("authorized target url"),
                "headers": {"type": "object", "description": "request headers"},
                "body": text("request body"),
            }),
            &["url"],
        ),
        "webfetch" => optional(json!({
            "url": text("authorized target url"),
            "max_chars": number("maximum page text, default 16384"),
        })),
        "bash" => object(
            json!({
                "command": text("one simple command with literal arguments"),
                "timeout_secs": number("execution bound, at most 600"),
            }),
            &["command"],
        ),
        "sleep" => optional(json!({"seconds": number("wait up to 30 seconds")})),
        "read" | "write" | "edit" | "multiedit" | "ls" | "glob" | "grep" => optional(json!({
            "path": text("path inside the task workspace"),
            "content": text("file content"),
            "old_string": text("exact text to replace"),
            "new_string": text("replacement text"),
            "replace_all": flag("replace every match"),
            "edits": {"type": "array", "items": {"type": "object"}},
            "offset": number("first line, 1 based"),
            "limit": number("maximum lines"),
            "pattern": text("glob pattern or search term"),
        })),
        "traffic_get" | "traffic_blob" => object(
            json!({
                "exchange_id": id("recorded exchange id"),
                "direction": choice(&["request", "response"], "body side"),
            }),
            &["exchange_id"],
        ),
        "diff_identity" => object(
            json!({
                "baseline_id": id("recorded exchange captured with the baseline session"),
                "comparison_id": id("recorded exchange captured with the comparison session"),
            }),
            &["baseline_id", "comparison_id"],
        ),
        "traffic_messages" => object(
            json!({
                "exchange_id": id("a websocket status-101 or server-sent event record"),
                "direction": choice(&["c2s", "s2c"], "client to server or server to client; omit for both"),
                "offset": number("messages to skip, default 0"),
                "limit": number("messages to return, default 20, at most 50"),
            }),
            &["exchange_id"],
        ),
        "ingest_scan_output" => object(
            json!({
                "path": text("scanner output inside the task workspace"),
                "format": choice(&["nmap-xml", "nuclei-jsonl", "httpx-jsonl", "ffuf-json"], "scanner format"),
            }),
            &["path", "format"],
        ),
        "ingest_bbot" => object(
            json!({"path": text("bbot jsonl inside the task workspace")}),
            &["path"],
        ),
        "nuclei_scan" => optional(json!({
            "targets": {"type": "array", "items": {"type": "string"}, "description": "in-scope urls or hosts, at most 64"},
            "assets": flag("scan the company assets of this task instead of listing targets"),
            "mode": choice(&["tech", "targeted", "custom"], "scan preset: tech fingerprints stack/exposures fast; targeted derives tags from observed facts/assets/traffic; custom uses explicit filters"),
            "auto_tags": flag("derive nuclei template tags automatically from observed stack facts, assets and response headers"),
            "severity": text("comma list such as critical,high,medium; omit for every severity"),
            "tags": text("comma list of template tags; omit for every installed template"),
            "rescan": flag("scan again targets a completed scan covered within a day"),
            "timeout_secs": number("execution bound, at most 600"),
        })),
        other => {
            let _ = other;
            object(json!({}), &[])
        }
    }
}

fn fact_item() -> Value {
    object(
        json!({
            "summary": text("one sentence conclusion"),
            "detail": text("related details"),
            "evidence": text("one line copied verbatim from a tool output"),
            "confidence": choice(&["observed", "inferred"], "how the conclusion was reached"),
            "source": choice(&["target_response", "tool_output", "third_party_intel", "operator_input", "inference"], "where the content came from"),
            "outcome": choice(&["positive", "negative"], "a negative conclusion needs observation_scope"),
            "intent_id": id("defaults to the running intent"),
            "asset_ids": ids("assets this fact describes"),
            "tested_asset_ids": ids("assets this fact tested"),
            "hypothesis_id": id("hypothesis this evidence supports or weakens"),
            "checkpoint": text("resumable checkpoint"),
            "revisit_condition": text("when to look again"),
            "test_dimension": text("what was tested"),
            "observation_scope": {"type": "object", "description": "host, path, method, actor, status_code, untested_dimensions"},
        }),
        &["summary"],
    )
}

fn intent_item() -> Value {
    object(
        json!({
            "summary": text("one sentence exploration direction"),
            "body": text("details for the worker"),
            "asset_ids": ids("asset ids this direction tests"),
            "parent_ids": ids("confirmed fact or finding node ids it builds on"),
            "hypothesis_id": id("hypothesis this intent tests"),
            "priority": number("0 most urgent to 10, default 5"),
            "not_before": number("unix time after which the intent may run"),
            "consumes": ids("capability fact ids this direction relies on"),
            "gains": {"type": "array", "items": {"type": "string"}, "description": "capabilities this direction aims to gain or verify"},
            "wait_for_lease": flag("allow queuing a mutating direction even while a host mutation lease is active"),
            "new_evidence": text("required to reopen a closed hypothesis"),
            "reopen_reason": text("required to reopen a closed hypothesis"),
        }),
        &["summary"],
    )
}
