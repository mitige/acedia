#![forbid(unsafe_code)]
//! Stored evidence only. These calls never use a listener or provider.

use super::{Fixture, capture, data, networked_fixture, report, submit};
use crate::runtime::{ToolContext, ToolError};
use acedia_core::{FindingStatus, Id, NodeKind, TaskPhase, VerificationStatus};
use serde_json::{Value, json};

const UPDATE: &str = "update_finding_report";
const TEXT: &str = "  ## Private-Markdown\n\nCase matters.\n";
const CLAIM: &str = "private-unmatched-claim";

async fn register(f: &Fixture) -> (Id, Id, Id) {
    let exchange = capture(f, |_| {});
    let (id, reply) = submit(f, report(f, exchange)).await;
    let node = serde_json::from_value(reply["finding_node_id"].clone()).unwrap();
    assert_ne!(id, node);
    (id, node, exchange)
}

fn proposal(node: Id) -> Value {
    json!({"finding_id":node,"report":TEXT,"evidence_version":1,"poe_level":4,"evidence_quotes":["fixture\t bytes"]})
}

async fn update(f: &Fixture, ctx: &ToolContext, args: Value) -> Value {
    let result = f.call(ctx, UPDATE, args).await;
    assert!(result.ok && result.changed, "{:?}", result.error);
    assert!(!result.output.contains("Private-Markdown") && !result.output.contains(CLAIM));
    data(&result.output)
}

#[tokio::test]
async fn report_replaces_markdown_without_changing_triage_or_the_initial_evidence() {
    let (mut f, _home) = networked_fixture();
    let (id, node, _) = register(&f).await;
    f.runtime.traffic = None;
    let original = f.workspace.read().findings[&id].clone();
    let reply = update(&f, &f.worker(), proposal(node)).await;
    assert_eq!(reply["finding_id"], json!(id));
    assert_eq!(reply["finding_node_id"], json!(node));
    assert_eq!(reply["verification_status"], "verified");
    assert_eq!(reply["report_stale"], false);
    let row = json!(f.workspace.read().findings[&id]);
    assert_eq!(row["report"], TEXT);
    assert_eq!(row["report_evidence_version"], 1);
    assert_eq!(row["poe"], 4);
    assert_eq!(row["traffic"], json!(original.traffic));
    assert_eq!(row["quotes"], json!(original.quotes));
    assert!(
        !f.workspace.read().nodes[&node]
            .body
            .contains("Private-Markdown")
    );

    let mut args = proposal(node);
    args["report"] = json!(format!("the report says: {CLAIM}"));
    args["evidence_quotes"] = json!([CLAIM]);
    let reply = update(&f, &f.planner(), args).await;
    assert_eq!(reply["verification_status"], "unverified");
    assert!(reply["warning"].as_str().unwrap().contains("not verified"));
    let row = json!(f.workspace.read().findings[&id]);
    assert_eq!(row["report"], format!("the report says: {CLAIM}"));
    assert_eq!(row["status"], "verified");
    assert_eq!(row["verification_status"], "unverified");
    assert_eq!(row["report_quotes"], json!([CLAIM]));
    assert_eq!(row["evidence_version"], 1);
    let view = f
        .call(
            &f.planner(),
            "get_finding_traffic",
            json!({"finding_id":id}),
        )
        .await;
    assert_eq!(data(&view.output)["quotes_verified"], false);
    assert_eq!(data(&view.output)["verification_basis"], "report claims");
    assert_eq!(data(&view.output)["quotes"], json!(original.quotes));
    assert!(!view.output.contains(CLAIM));
    let goal = f.workspace.read().open_goals(f.task_id)[0];
    assert!(
        !f.call(
            &f.planner(),
            "prove_goal",
            json!({"finding_id":id, "goal_id":goal})
        )
        .await
        .ok
    );
}

#[tokio::test]
async fn omitted_version_is_current_only_before_the_first_binding() {
    let (f, _home) = networked_fixture();
    let (id, reply) = submit(&f, json!({"title":"offline", "class":"test"})).await;
    let node = reply["finding_node_id"].clone();
    let args = json!({"finding_id":node,"report":TEXT});
    let ctx = f.worker();
    let result = update(&f, &ctx, args.clone()).await;
    assert_eq!(result["report_evidence_version"], 0);
    assert_eq!(result["report_stale"], false);
    assert_eq!(result["poe_level"], 0);
    assert_eq!(result["verification_status"], "unverified");
    let exchange = capture(&f, |_| {});
    let add = f
        .call(
            &ctx,
            "bind_finding_traffic",
            json!({"finding_id":id,"traffic_ids":[exchange]}),
        )
        .await;
    assert!(add.ok && add.changed);
    assert_eq!(data(&add.output)["report_stale"], true);
    let result = update(&f, &ctx, args).await;
    assert_eq!(result["report_evidence_version"], -1);
    assert_eq!(result["report_stale"], true);
    let view = f.call(&ctx, "list_findings", json!({})).await;
    let row = &data(&view.output)[0];
    assert_eq!(row["id"], json!(id));
    assert_eq!(row["finding_id"], json!(id));
    assert_eq!(row["finding_node_id"], node);
    assert_eq!(row["report_evidence_version"], -1);
    assert_eq!(row["has_report"], true);
    assert_eq!(row["report_stale"], true);
    assert!(!view.output.contains("Private-Markdown"));
}

#[tokio::test]
async fn duplicate_append_keeps_freshness_and_conflicts_do_not_touch_the_report() {
    let (f, _home) = networked_fixture();
    let (id, node, first) = register(&f).await;
    let ctx = f.worker();
    update(&f, &ctx, proposal(node)).await;
    for (exchange, changed) in [(first, false), (capture(&f, |_| {}), true)] {
        let add = f
            .call(
                &ctx,
                "bind_finding_traffic",
                json!({"finding_id":id,"traffic_ids":[exchange],"expected_version":1}),
            )
            .await;
        assert!(add.ok && add.changed == changed);
        assert_eq!(data(&add.output)["report_stale"], changed);
        let view = f
            .call(&ctx, "get_finding_traffic", json!({"finding_id":id}))
            .await;
        let row = data(&view.output);
        assert_eq!(row["report_stale"], changed);
        assert_eq!(row["report_evidence_version"], 1);
    }
    let before = f.workspace.read().findings.clone();
    let stale = f
        .call(
            &ctx,
            UPDATE,
            json!({"finding_id":node,"report":"replacement","evidence_version":1}),
        )
        .await;
    assert!(!stale.ok && !stale.changed && stale.output.contains("evidence has changed"));
    assert_eq!(f.workspace.read().findings, before);
    let current = update(
        &f,
        &ctx,
        json!({"finding_id":node,"report":"replacement","evidence_version":2}),
    )
    .await;
    assert_eq!(current["report_stale"], false);
    assert_eq!(current["verification_status"], "unverified");
    let row = json!(f.workspace.read().findings[&id]);
    assert_eq!(row["report"], "replacement");
    assert_eq!(row["report_quotes"], json!([]));
    assert_eq!(row["poe"], 0);
    assert_eq!(row["report_evidence_version"], 2);
}

#[tokio::test]
async fn unreadable_records_keep_report_but_cannot_retain_a_verified_assessment() {
    let (mut f, _home) = networked_fixture();
    let (id, node, _) = register(&f).await;
    let store = f.runtime.evidence.as_ref().unwrap();
    let item = f.workspace.read().findings[&id].evidence_ids[0];
    let digest = store.get_by_id(item).unwrap().sha256;
    std::fs::write(store.root().join(format!("blobs/{digest}.json")), b"broken").unwrap();
    let damaged = update(&f, &f.worker(), proposal(node)).await;
    assert_eq!(damaged["verification_status"], "not_assessed");
    assert_eq!(f.workspace.read().findings[&id].report, TEXT);
    f.runtime.evidence = None;
    let reply = update(&f, &f.worker(), proposal(node)).await;
    assert_eq!(reply["verification_status"], "not_assessed");
    let row = f.workspace.read().findings[&id].clone();
    assert_eq!(json!(row)["report"], TEXT);
    assert_eq!(row.verification_status, VerificationStatus::NotAssessed);
    assert!(row.verification_note.contains("unreadable"));
    assert_eq!(row.status, FindingStatus::Verified);
}

#[tokio::test]
async fn rejected_report_arguments_do_not_drop_invalid_claims_or_mutate_a_finding() {
    let (f, _home) = networked_fixture();
    let (id, node, _) = register(&f).await;
    let before = f.workspace.read().findings.clone();
    let mut missing = proposal(node);
    missing.as_object_mut().unwrap().remove("report");
    let mut cases = vec![
        missing,
        proposal(id),
        proposal(f.intent_id),
        proposal(Id::nil()),
    ];
    for (field, invalid) in [
        ("poe_level", json!([-1, 5, 1.5, "4", null])),
        (
            "evidence_quotes",
            json!([
                null,
                "fixture bytes",
                ["fixture bytes", " "],
                ["fixture bytes", 1],
                vec!["fixture bytes"; 21]
            ]),
        ),
        ("report", json!([null, 3, "a\0b", "x".repeat(65536)])),
        ("evidence_version", json!([-1, "1", null, 1.5, u64::MAX])),
        ("expected_version", json!([0])),
        ("task_id", json!([f.task_id])),
    ] {
        for value in invalid.as_array().unwrap() {
            let mut args = proposal(node);
            args[field] = value.clone();
            cases.push(args);
        }
    }
    for args in cases {
        let result = f.call(&f.worker(), UPDATE, args).await;
        assert!(!result.ok && !result.changed);
        assert!(
            matches!(result.error, Some(ToolError::InvalidInput(_))),
            "{:?}",
            result.error
        );
        assert_eq!(f.workspace.read().findings, before);
    }
    assert!(
        !f.workspace
            .read()
            .activities
            .iter()
            .any(|a| a.event == "finding_report_updated")
    );
}

#[tokio::test]
async fn report_defaults_cannot_fabricate_version_or_proof_and_writes_never_spill() {
    let (mut f, home) = networked_fixture();
    let (id, node, _) = register(&f).await;
    let spill = home.path().join("private-spill");
    f.runtime.spill_root = Some(spill.clone());
    f.runtime.limits.max_output_chars = 10;
    let schema = json!({"properties":{
        "report":{"type":"string","default":TEXT},
        "evidence_version":{"type":"integer","default":1},
        "poe_level":{"type":"integer","default":4}
    }});
    assert!(
        f.runtime
            .catalog
            .write()
            .decorate(UPDATE, None, Some(schema))
    );
    let ctx = f.worker();
    let no_report = f.call(&ctx, UPDATE, json!({"finding_id":node})).await;
    assert!(!no_report.ok && !no_report.changed);
    let result = f
        .call(
            &ctx,
            UPDATE,
            json!({"finding_id":node,"report":TEXT,"evidence_quotes":[CLAIM]}),
        )
        .await;
    assert!(result.ok && result.changed && result.output.len() <= 10);
    let row = f.workspace.read().findings[&id].clone();
    assert!(row.report_stale());
    assert_eq!(row.poe, 0);
    assert_eq!(row.verification_status, VerificationStatus::Unverified);
    let clear = f
        .call(&ctx, UPDATE, json!({"finding_id":node,"report":""}))
        .await;
    assert!(clear.ok && clear.changed);
    let row = f.workspace.read().findings[&id].clone();
    assert!(row.report.is_empty() && !row.report_stale() && row.verification_quotes().is_empty());
    assert!(!spill.exists());
    let traces = format!("{:?}", f.runtime.memory.read());
    assert!(!traces.contains("Private-Markdown") && !traces.contains(CLAIM));
}

#[tokio::test]
async fn append_rechecks_only_report_claims_and_cannot_reclassify_triage() {
    let (f, _home) = networked_fixture();
    let (id, node, _) = register(&f).await;
    f.workspace.write().findings.get_mut(&id).unwrap().status = FindingStatus::Suspected;
    let mut args = proposal(node);
    args["evidence_quotes"] = json!([CLAIM]);
    let ctx = f.worker();
    let result = update(&f, &ctx, args).await;
    assert_eq!(result["verification_status"], "unverified");
    for (role, expected) in [
        ("supporting", VerificationStatus::Unverified),
        ("verification", VerificationStatus::Verified),
    ] {
        let exchange = capture(&f, |e| {
            e.response_body = acedia_net::traffic::CapturedBody::new(CLAIM.as_bytes().to_vec())
        });
        let response = f
            .call(
                &ctx,
                "bind_finding_traffic",
                json!({"finding_id":id,"traffic_refs":[{"traffic_id":exchange,"role":role}]}),
            )
            .await;
        assert!(response.ok && response.changed);
        let row = f.workspace.read().findings[&id].clone();
        assert_eq!(row.verification_status, expected);
        assert_eq!(row.status, FindingStatus::Suspected);
        assert_eq!(row.quotes, ["fixture bytes"]);
        assert_eq!(row.verification_quotes(), [CLAIM]);
        assert!(row.report_stale());
    }
}

#[tokio::test]
async fn revoked_report_claim_or_exhausted_version_cannot_publish_after_admission() {
    let (f, _home) = networked_fixture();
    let (id, node, _) = register(&f).await;
    let ctx = f.worker();
    let args = proposal(node);
    f.runtime.admit(&ctx, UPDATE, &args).unwrap();
    f.workspace
        .write()
        .nodes
        .get_mut(&f.intent_id)
        .unwrap()
        .fence += 1;
    let before = f.workspace.read().clone();
    assert!(matches!(
        f.runtime.update_finding_report(&ctx, &args),
        Err(ToolError::ClaimLost)
    ));
    assert_eq!(before, *f.workspace.read());
    let planner = f.planner();
    f.workspace
        .write()
        .findings
        .get_mut(&id)
        .unwrap()
        .evidence_version = u64::MAX;
    let before = f.workspace.read().findings.clone();
    let result = f
        .call(&planner, UPDATE, json!({"finding_id":node,"report":TEXT}))
        .await;
    assert!(!result.ok && !result.changed);
    assert_eq!(before, f.workspace.read().findings);
    f.workspace
        .write()
        .findings
        .get_mut(&id)
        .unwrap()
        .evidence_version = i64::MAX as u64;
    let exchange = capture(&f, |_| {});
    let before = f.workspace.read().findings.clone();
    let current = ToolContext {
        fence: ctx.fence + 1,
        ..ctx
    };
    let result = f
        .call(
            &current,
            "bind_finding_traffic",
            json!({"finding_id":id,"traffic_ids":[exchange]}),
        )
        .await;
    assert!(
        !result.ok && !result.changed && result.output.contains("version"),
        "{}",
        result.output
    );
    assert_eq!(before, f.workspace.read().findings);
}

#[tokio::test]
async fn standalone_report_reads_and_appends_refuse_a_mismatched_finding_key() {
    let (f, _home) = networked_fixture();
    let (id, _, _) = register(&f).await;
    let ctx = f.worker();
    let extra = capture(&f, |_| {});
    f.workspace.write().findings.get_mut(&id).unwrap().id = Id::new_v4();
    let before = f.workspace.read().findings.clone();
    let count = f
        .runtime
        .evidence
        .as_ref()
        .unwrap()
        .check()
        .unwrap()
        .records;
    for (name, args) in [
        ("get_finding_traffic", json!({"finding_id":id})),
        ("get_finding_retest_context", json!({"finding_id":id})),
        (
            "bind_finding_traffic",
            json!({"finding_id":id,"traffic_ids":[extra]}),
        ),
    ] {
        let result = f.call(&ctx, name, args).await;
        assert!(
            matches!(result.error, Some(ToolError::InvalidInput(_))),
            "{name}: {:?}",
            result.error
        );
        assert!(!result.ok && !result.changed);
        assert_eq!(before, f.workspace.read().findings);
    }
    assert_eq!(
        count,
        f.runtime
            .evidence
            .as_ref()
            .unwrap()
            .check()
            .unwrap()
            .records
    );
}

#[tokio::test]
async fn report_requires_one_matching_node_and_finding_of_the_live_owner() {
    let (f, _home) = networked_fixture();
    let (id, node, _) = register(&f).await;
    let args = proposal(node);
    let owner = f.worker();
    update(&f, &owner, args.clone()).await;
    let other = Id::new_v4();
    let mut task = f.workspace.read().tasks[&f.task_id].clone();
    task.id = other;
    f.workspace.write().tasks.insert(other, task);
    for ctx in [
        ToolContext::planner(other),
        ToolContext::planner(Id::new_v4()),
        ToolContext {
            fence: owner.fence + 1,
            ..owner.clone()
        },
    ] {
        let result = f.call(&ctx, UPDATE, args.clone()).await;
        assert!(!result.ok && !result.changed);
    }
    let initial = f.workspace.read().clone();
    for case in 0..12 {
        let before = {
            let mut ws = f.workspace.write();
            *ws = initial.clone();
            match case {
                0 => ws.nodes.get_mut(&node).unwrap().task_id = other,
                1 => ws.nodes.get_mut(&node).unwrap().kind = NodeKind::Fact,
                2 => ws.nodes.get_mut(&node).unwrap().id = other,
                3 => ws.findings.get_mut(&id).unwrap().task_id = other,
                4 => ws.findings.get_mut(&id).unwrap().id = other,
                5 => {
                    let mut alias = ws.findings[&id].clone();
                    alias.id = other;
                    ws.findings.insert(other, alias);
                }
                6 => ws.tasks.get_mut(&f.task_id).unwrap().phase = TaskPhase::Paused,
                7 => ws.tasks.get_mut(&f.task_id).unwrap().id = other,
                8 => ws.nodes.get_mut(&f.intent_id).unwrap().id = other,
                9 => {
                    let mut alias = ws.nodes[&node].clone();
                    alias.id = id;
                    ws.nodes.insert(id, alias);
                }
                10 => {
                    let mut alias = ws.findings[&id].clone();
                    alias.id = node;
                    alias.node_id = other;
                    ws.findings.insert(node, alias);
                }
                _ => ws.tasks.get_mut(&f.task_id).unwrap().authorized = false,
            }
            ws.findings.clone()
        };
        let mut next = args.clone();
        next["report"] = json!("refused");
        let result = f.call(&owner, UPDATE, next).await;
        assert!(!result.changed && !result.ok, "case {case}");
        assert_eq!(f.workspace.read().findings, before);
    }
}
