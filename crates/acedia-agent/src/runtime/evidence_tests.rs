#![forbid(unsafe_code)]
//! simulated captures only. no listener, resolver or provider.

use super::{Fixture, data, networked_fixture};
use acedia_core::{Asset, AssetKind, Database, EvidenceStore, Id, SecretBox, TrafficRole};
use acedia_net::{Exchange, TrafficBook, traffic::CapturedBody};
use serde_json::{Value, json};
use std::fs;

fn sample(task_id: Option<Id>) -> Exchange {
    Exchange {
        id: Id::new_v4(),
        task_id,
        session_id: None,
        source: "fixture".into(),
        created_at: 1700000000,
        method: "GET".into(),
        url: "http://localhost/one".into(),
        request_headers: vec![("Cookie".into(), "session=fixture-private".into())],
        request_body: CapturedBody::new(vec![]),
        response_status: Some(200),
        response_headers: vec![
            ("Content-Type".into(), "text/plain".into()),
            ("Set-Cookie".into(), "fixture-private=two".into()),
        ],
        response_body: CapturedBody::new(b"fixture bytes".to_vec()),
        duration_ms: 2,
        parent_id: None,
        labels: Default::default(),
        sequence: 0,
    }
}

fn capture(fixture: &Fixture, edit: impl FnOnce(&mut Exchange)) -> Id {
    let mut exchange = sample(Some(fixture.task_id));
    edit(&mut exchange);
    fixture
        .runtime
        .traffic
        .as_ref()
        .unwrap()
        .insert(exchange)
        .unwrap()
}

fn report(fixture: &Fixture, id: Id) -> Value {
    let ws = fixture.workspace.read();
    json!({"title":"local evidence", "class":"other", "poe":3, "traffic_ids":[id],
        "asset_ids":[ws.assets.values().next().unwrap().id], "goal_id":ws.open_goals(fixture.task_id)[0],
        "evidence":["fixture bytes"]})
}

async fn submit(fixture: &Fixture, args: Value) -> (Id, Value) {
    let result = fixture
        .call(&fixture.worker(), "report_finding", args)
        .await;
    assert!(result.ok, "{}", result.output);
    let reply = data(&result.output);
    (
        serde_json::from_value(reply["finding_id"].clone()).unwrap(),
        reply,
    )
}

#[path = "report_tests.rs"]
mod reports;

#[tokio::test]
async fn a_cors_finding_is_proven_from_the_captured_headers() {
    use acedia_core::VerificationStatus;
    let (mut f, root) = networked_fixture();
    let db_path = root.path().join("isolated.db");
    f.runtime = f
        .runtime
        .clone()
        .with_storage(Database::open(&db_path).unwrap(), SecretBox::new([6; 32]));
    let origin = "https://app.example.com";
    // a captured exchange in which the response echoes the browser origin.
    let echoed = capture(&f, |exchange| {
        exchange.request_headers = vec![("Origin".into(), origin.into())];
        exchange.response_headers = vec![
            ("Content-Type".into(), "text/plain".into()),
            ("Access-Control-Allow-Origin".into(), origin.into()),
        ];
    });
    let args = {
        let ws = f.workspace.read();
        json!({"title":"local cors", "class":"cors", "poe":4, "traffic_ids":[echoed],
            "asset_ids":[ws.assets.values().next().unwrap().id],
            "goal_id":ws.open_goals(f.task_id)[0],
            "evidence":["fixture bytes"]})
    };
    let (id, reply) = submit(&f, args).await;
    assert_eq!(reply["status"], "verified", "{reply}");
    {
        let ws = f.workspace.read();
        let finding = &ws.findings[&id];
        assert_eq!(finding.verification_status, VerificationStatus::Verified);
        assert_eq!(finding.traffic[0].role, TrafficRole::Proof);
    }
    // a second exchange with the same body allows another origin. bound as
    // proof, it fails the claim: the finding is no longer verified, and a
    // goal cannot be settled on it.
    let other = capture(&f, |exchange| {
        exchange.request_headers = vec![("Origin".into(), origin.into())];
        exchange.response_headers = vec![(
            "Access-Control-Allow-Origin".into(),
            "https://other.example.com".into(),
        )];
    });
    let worker = f.worker();
    let add = f
        .call(
            &worker,
            "bind_finding_traffic",
            json!({"finding_id":id, "traffic_ids":[other], "expected_version":1, "role":"proof", "note":"second proof"}),
        )
        .await;
    assert!(add.ok && add.changed, "{}", add.output);
    assert_eq!(
        f.workspace.read().findings[&id].traffic[1].role,
        TrafficRole::Proof
    );
    // binding a proof exchange runs the assessment again.
    {
        let ws = f.workspace.read();
        let finding = &ws.findings[&id];
        assert_eq!(finding.verification_status, VerificationStatus::Unverified);
        assert_eq!(
            finding.verification_note,
            "cors proof invalid: the allowed origin differs from the requesting origin"
        );
    }
    let goal = f.workspace.read().open_goals(f.task_id)[0];
    let planner = f.planner();
    let settled = f
        .call(
            &planner,
            "prove_goal",
            json!({"goal_id": goal, "finding_id": id}),
        )
        .await;
    assert!(!settled.ok);
    assert!(
        settled.output.contains("no verified direct proof"),
        "{}",
        settled.output
    );
    assert!(
        !settled.output.contains("app.example.com"),
        "the reason names no stored header value: {}",
        settled.output
    );
    // a finding of another class with the same exchange is judged by its quote.
    let plain = {
        let ws = f.workspace.read();
        json!({"title":"local evidence", "class":"other", "poe":3, "traffic_ids":[other],
            "asset_ids":[ws.assets.values().next().unwrap().id],
            "goal_id":ws.open_goals(f.task_id)[0],
            "evidence":["fixture bytes"]})
    };
    let (_, reply) = submit(&f, plain).await;
    assert_eq!(reply["status"], "verified", "{reply}");
}

#[tokio::test]
async fn ordered_batch_keeps_the_first_note_and_bumps_once_across_restart() {
    let (mut f, root) = networked_fixture();
    let db_path = root.path().join("isolated.db");
    f.runtime = f
        .runtime
        .clone()
        .with_storage(Database::open(&db_path).unwrap(), SecretBox::new([6; 32]));
    let first = capture(&f, |_| {});
    let second = capture(&f, |_| {});
    let third = capture(&f, |_| {});
    let args = report(&f, first);
    let (id, reply) = submit(&f, args).await;
    assert_eq!(reply["status"], "verified");
    assert_eq!(reply["evidence_version"], 1);
    let worker = f.worker();
    let bind = "bind_finding_traffic";
    let add = f.call(&worker, bind, json!({"finding_id":id,"traffic_ids":[second,first,second,third],"expected_version":1,"note":"original note"})).await;
    assert!(add.ok && add.changed, "{}", add.output);
    assert_eq!(add.traffic, [second, third]);
    assert_eq!(data(&add.output)["evidence_version"], 2);
    let duplicate = f.call(&worker, bind, json!({"finding_id":id,"traffic_ids":[first,second],"role":"verification","note":"replacement","expected_version":2})).await;
    assert!(duplicate.ok && !duplicate.changed);
    assert_eq!(data(&duplicate.output)["evidence_version"], 2);
    let fourth = capture(&f, |_| {});
    for invalid in [
        json!({"expected_version":1}),
        json!({"expected_version":-1}),
        json!({"role":"other"}),
    ] {
        let mut args = invalid;
        args["finding_id"] = json!(id);
        args["traffic_ids"] = json!([fourth]);
        let rejected = f.call(&worker, bind, args).await;
        assert!(!rejected.ok && !rejected.changed);
    }
    let view = f
        .call(&worker, "get_finding_traffic", json!({"finding_id":id}))
        .await;
    assert!(
        view.ok && view.output.contains("<untrusted_output_"),
        "{}",
        view.output
    );
    assert!(!view.output.contains("fixture-private"));
    let bad_id = f
        .call(
            &worker,
            "get_finding_traffic",
            json!({"finding_id":"fixture-private"}),
        )
        .await;
    assert!(!bad_id.ok && !bad_id.output.contains("fixture-private"));
    assert_eq!(data(&view.output)["quotes_verified"], true);
    assert_eq!(data(&view.output)["evidence_version"], 2);
    assert_eq!(
        data(&view.output)["evidence_digests"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    let db = f.runtime.database.as_ref().unwrap();
    db.save_workspace("fixture", &f.workspace.read()).unwrap();
    let task = f.task_id;
    drop(f);
    let db = Database::open(db_path)
        .unwrap()
        .with_workspace_key(SecretBox::new([6; 32]));
    let ws = db.load_workspace("fixture").unwrap().unwrap();
    assert!(matches!(
        Database::in_memory().unwrap().save_workspace("unsafe", &ws),
        Err(acedia_core::StoreError::WorkspaceProtection)
    ));
    let finding = &ws.findings[&id];
    assert_eq!(finding.evidence_version, 2);
    assert!(
        ws.anchors
            .contains(&(finding.node_id, finding.asset_ids[0]))
    );
    assert_eq!(
        finding
            .traffic
            .iter()
            .map(|b| b.exchange_id)
            .collect::<Vec<_>>(),
        [first, second, third]
    );
    assert_eq!(finding.traffic[0].role, TrafficRole::Proof);
    assert_eq!(finding.traffic[1].role, TrafficRole::Supporting);
    assert_eq!(finding.traffic[1].note, "original note");
    assert_eq!(
        ws.activities
            .iter()
            .filter(|a| a.event == "finding_traffic_bound")
            .count(),
        1
    );
    let store = EvidenceStore::open_existing(root.path().join("evidence"), SecretBox::new([6; 32]))
        .unwrap();
    assert_eq!(store.check().unwrap().records, 3);
    let records = store.get_many_by_id(&finding.evidence_ids).unwrap();
    assert_eq!(records[0].request_headers[0].1, "session=fixture-private");
    assert_eq!(records[0].response_headers[1].1, "fixture-private=two");
    assert_eq!(records[0].captured_at, 1700000000);
    let events = db.tool_events(task, None).unwrap();
    assert_eq!(events.iter().filter(|event| !event.success).count(), 4);
    assert!(
        events
            .iter()
            .all(|event| !event.output.contains("fixture-private"))
    );
    let traces = serde_json::to_string(&events).unwrap();
    assert!(!traces.contains("fixture bytes") && !traces.contains("original note"));
    assert!(db.verify_audit().unwrap());
}

#[tokio::test]
async fn revoked_claim_and_invalid_duplicate_refs_do_not_publish_or_spill() {
    let (mut f, root) = networked_fixture();
    let worker = f.worker();
    let id = capture(&f, |_| {});
    let args = report(&f, id);
    let mut unclaimed = worker.clone();
    unclaimed.intent_id = None;
    assert!(matches!(
        f.runtime.admit(&unclaimed, "report_finding", &args),
        Err(super::ToolError::ClaimLost)
    ));
    let deadline = f.workspace.read().nodes[&f.intent_id].claim_deadline;
    f.workspace
        .write()
        .nodes
        .get_mut(&f.intent_id)
        .unwrap()
        .claim_deadline = acedia_core::now();
    assert!(matches!(
        f.runtime.admit(&worker, "report_finding", &args),
        Err(super::ToolError::ClaimLost)
    ));
    f.workspace
        .write()
        .nodes
        .get_mut(&f.intent_id)
        .unwrap()
        .claim_deadline = deadline;
    f.runtime.admit(&worker, "report_finding", &args).unwrap();
    f.workspace
        .write()
        .nodes
        .get_mut(&f.intent_id)
        .unwrap()
        .fence += 1;
    assert!(matches!(
        super::super::write::report_finding(&f.runtime, &worker, &args),
        Err(super::ToolError::ClaimLost)
    ));
    f.workspace
        .write()
        .nodes
        .get_mut(&f.intent_id)
        .unwrap()
        .fence = f.fence;
    for invalid in [
        json!({"traffic_id":id,"role":"wrong"}),
        json!({"traffic_id":id,"note":123}),
        json!({"traffic_id":""}),
    ] {
        let mut bad = args.clone();
        bad.as_object_mut().unwrap().remove("traffic_ids");
        bad["traffic_refs"] = json!([{"traffic_id":id,"role":"proof"},invalid]);
        assert!(!f.call(&worker, "report_finding", bad).await.ok);
    }
    assert_eq!(
        f.runtime
            .evidence
            .as_ref()
            .unwrap()
            .check()
            .unwrap()
            .records,
        0
    );
    assert!(f.workspace.read().findings.is_empty());
    let (finding, _) = submit(&f, args).await;
    let spill = root.path().join("evidence-spill");
    f.runtime.spill_root = Some(spill.clone());
    f.runtime.limits.max_output_chars = 100;
    let result = f
        .call(
            &worker,
            "get_finding_traffic",
            json!({"finding_id":finding}),
        )
        .await;
    assert!(!result.ok && result.output.contains("output limit"));
    assert!(!spill.exists());
}

#[tokio::test]
async fn invalid_members_never_publish_a_partial_finding_or_append() {
    let (f, root) = networked_fixture();
    let worker = f.worker();
    let eligible = capture(&f, |_| {});
    let damaged = capture(&f, |_| {});
    fs::write(
        root.path()
            .join(format!("captures/{damaged}.response.headers")),
        b"broken",
    )
    .unwrap();
    let foreign_task = Id::new_v4();
    let foreign = capture(&f, |e| e.task_id = Some(foreign_task));
    let unassigned = capture(&f, |e| e.task_id = None);
    for id in [foreign, unassigned] {
        for tool in ["traffic_get", "traffic_blob", "traffic_messages"] {
            let read = f.call(&worker, tool, json!({"exchange_id":id})).await;
            assert!(
                !read.ok && read.output.contains("another task"),
                "{tool}: {}",
                read.output
            );
        }
    }
    let search = f.call(&worker, "traffic_search", json!({})).await;
    assert_eq!(data(&search.output)["total"], 2);
    let (finding, _) = submit(&f, json!({"title":"unbound", "class":"other"})).await;
    let nodes = f.workspace.read().nodes.len();
    for invalid in [
        json!(foreign),
        json!(unassigned),
        json!(damaged),
        json!(Id::new_v4()),
        json!(Id::nil()),
        json!(7),
        json!("invalid"),
        json!(capture(&f, |e| e.response_body.complete = false)),
        json!(capture(&f, |e| e.request_body.original_len += 1)),
        json!(capture(&f, |e| e.response_status = None)),
        json!(capture(&f, |e| {
            e.labels.insert("stream".into(), "websocket".into());
        })),
        json!(capture(&f, |e| {
            e.labels.insert("denied".into(), "refused".into());
        })),
    ] {
        let mut args = report(&f, eligible);
        args["traffic_ids"] = json!([eligible, invalid]);
        let created = f.call(&worker, "report_finding", args).await;
        assert!(!created.ok, "{}", created.output);
        let result = f
            .call(
                &worker,
                "bind_finding_traffic",
                json!({"finding_id":finding,"traffic_ids":[eligible, invalid]}),
            )
            .await;
        assert!(!result.ok && !result.changed, "{}", result.output);
    }
    let ws = f.workspace.read();
    assert_eq!(ws.findings.len(), 1);
    assert_eq!(ws.nodes.len(), nodes);
    assert_eq!(ws.findings[&finding].evidence_version, 0);
    assert!(ws.findings[&finding].traffic.is_empty());
    assert_eq!(
        f.runtime
            .evidence
            .as_ref()
            .unwrap()
            .check()
            .unwrap()
            .records,
        0
    );
}

#[tokio::test]
async fn foreign_findings_are_not_visible_or_mutable_via_evidence_handlers() {
    let (f, _root) = networked_fixture();
    let id = capture(&f, |_| {});
    let (finding, _) = submit(&f, report(&f, id)).await;
    let other = Id::new_v4();
    f.workspace
        .write()
        .findings
        .get_mut(&finding)
        .unwrap()
        .task_id = other;
    for tool in [
        "get_finding_traffic",
        "get_finding_retest_context",
        "bind_finding_traffic",
        "list_findings",
        "list_task_findings",
    ] {
        let result = f
            .call(
                &f.worker(),
                tool,
                json!({"finding_id":finding,"task_id":other,"traffic_ids":[id]}),
            )
            .await;
        assert!(!result.ok && !result.changed, "{tool}: {}", result.output);
        assert!(!result.output.contains("fixture bytes"));
        assert!(
            !matches!(result.error, Some(super::ToolError::NotBound(..))),
            "{tool}: {}",
            result.output
        );
    }
}

#[tokio::test]
async fn goal_settlement_rechecks_current_capture_and_sealed_proof() {
    let (mut f, root) = networked_fixture();
    let exchange = capture(&f, |_| {});
    let args = report(&f, exchange);
    let goal = f.workspace.read().open_goals(f.task_id)[0];
    let (finding, _) = submit(&f, args).await;
    let prove = json!({"finding_id":finding,"goal_id":goal});
    let book = f.runtime.traffic.take().unwrap();
    let planner = f.planner();
    assert!(!f.call(&planner, "prove_goal", prove.clone()).await.ok);
    f.runtime.traffic =
        Some(TrafficBook::new(root.path().join("other"), SecretBox::new([6; 32])).unwrap());
    let missing = f.call(&planner, "prove_goal", prove.clone()).await;
    assert!(!missing.ok && missing.output.contains("no matching record"));
    let view = f
        .call(
            &f.worker(),
            "get_finding_traffic",
            json!({"finding_id":finding}),
        )
        .await;
    assert!(view.ok && data(&view.output)["quotes_verified"] == true);
    f.runtime.traffic = Some(book);
    let more = capture(&f, |_| {});
    let item = f.workspace.read().findings[&finding].evidence_ids[0];
    let store = f.runtime.evidence.as_ref().unwrap();
    let digest = store.get_by_id(item).unwrap().sha256;
    let path = store.root().join(format!("blobs/{digest}.json"));
    let original = fs::read(&path).unwrap();
    fs::write(&path, b"unreadable").unwrap();
    for (ctx, tool) in [
        (&planner, "prove_goal"),
        (&f.worker(), "get_finding_traffic"),
        (&f.worker(), "bind_finding_traffic"),
    ] {
        let mut args = prove.clone();
        args["traffic_ids"] = json!([more]);
        let result = f.call(ctx, tool, args).await;
        assert!(
            !result.ok && result.output.contains("digest"),
            "{tool}: {}",
            result.output
        );
    }
    assert_eq!(f.workspace.read().open_goals(f.task_id), [goal]);
    fs::write(path, original).unwrap();
    assert_eq!(store.check().unwrap().records, 1);
    assert!(f.call(&planner, "prove_goal", prove).await.ok);
    assert!(f.workspace.read().open_goals(f.task_id).is_empty());
}

#[tokio::test]
async fn a_quote_receipt_alone_never_settles_an_unlinked_or_superseded_goal() {
    use acedia_core::NodeStatus;
    let (f, _root) = networked_fixture();
    let exchange = capture(&f, |_| {});
    let args = report(&f, exchange);
    let goal = f.workspace.read().open_goals(f.task_id)[0];
    let mut unlinked = args.clone();
    unlinked["asset_ids"] = json!([]);
    let (id, reply) = submit(&f, unlinked).await;
    assert_eq!(reply["verification_status"], "verified");
    let result = f
        .call(
            &f.planner(),
            "prove_goal",
            json!({"goal_id":goal,"finding_id":id}),
        )
        .await;
    assert!(!result.ok && result.output.contains("no linked asset"));
    let (id, _) = submit(&f, args).await;
    for status in [NodeStatus::Superseded, NodeStatus::Cancelled] {
        f.workspace.write().nodes.get_mut(&goal).unwrap().status = status;
        let result = f
            .call(
                &f.planner(),
                "prove_goal",
                json!({"goal_id":goal,"finding_id":id}),
            )
            .await;
        assert!(!result.ok && !result.changed);
        assert_eq!(f.workspace.read().nodes[&goal].status, status);
    }
}

#[tokio::test]
async fn proof_requires_a_host_match_with_a_domain_label_boundary() {
    let (f, _root) = networked_fixture();
    let goal = f.workspace.read().open_goals(f.task_id)[0];
    let company = f.workspace.read().tasks[&f.task_id].company_id;
    let (asset, _) = f.workspace.write().insert_asset(Asset::new(
        company,
        AssetKind::RootDomain,
        "example.test.",
        None,
    ));
    for (url, expected) in [
        ("http://127.0.0.1/", false),
        ("http://notexample.test/", false),
        ("http://a.example.test./", true),
    ] {
        let exchange = capture(&f, |e| e.url = url.into());
        let mut args = report(&f, exchange);
        if url.contains("example.test") {
            args["asset_ids"] = json!([asset]);
        } else {
            args["asset_ids"] = json!([f
                .workspace
                .read()
                .assets
                .values()
                .find(|a| a.value == "localhost")
                .unwrap()
                .id]);
        }
        let (finding, reply) = submit(&f, args).await;
        assert_eq!(reply["verified_quotes"], true);
        let result = f
            .call(
                &f.planner(),
                "prove_goal",
                json!({"goal_id":goal,"finding_id":finding}),
            )
            .await;
        assert_eq!(result.ok, expected, "{}", result.output);
        if !expected {
            assert!(result.output.contains("host does not match"));
        }
    }
}

#[tokio::test]
async fn role_aware_proof_can_arrive_later_and_quotes_can_span_distinct_records() {
    let (f, _root) = networked_fixture();
    let baseline = capture(&f, |_| {});
    let proof = capture(&f, |e| {
        e.response_body = CapturedBody::new(b"first\n proof".to_vec())
    });
    let other = capture(&f, |e| {
        e.response_body = CapturedBody::new(b"second proof".to_vec())
    });
    let mut args = report(&f, baseline);
    args.as_object_mut().unwrap().remove("traffic_ids");
    args["traffic_refs"] = json!([{"traffic_id":baseline, "role":"baseline"}]);
    let (id, reply) = submit(&f, args.clone()).await;
    assert_eq!(reply["verification_status"], "unverified");
    assert_eq!(reply["poe"], 3);
    let supporting = capture(&f, |_| {});
    let append = f
        .call(
            &f.worker(),
            "bind_finding_traffic",
            json!({"finding_id":id,"traffic_refs":[{"traffic_id":supporting}]}),
        )
        .await;
    assert_eq!(data(&append.output)["status"], "suspected");
    args["evidence"] = json!(["first proof", "short", "second\tproof"]);
    let (id, _) = submit(&f, args).await;
    let refs = json!([{"traffic_id":proof,"role":"proof","note":"one"},
        {"traffic_id":proof,"role":"supporting","note":"ignored"},
        {"traffic_id":other,"role":"verification","note":"two"}]);
    let append = f
        .call(
            &f.worker(),
            "bind_finding_traffic",
            json!({"finding_id":id,"traffic_refs":refs,"expected_version":1}),
        )
        .await;
    assert_eq!(append.traffic, [proof, other]);
    assert_eq!(data(&append.output)["status"], "verified");
    let ws = f.workspace.read();
    let finding = &ws.findings[&id];
    assert_eq!(finding.evidence_version, 2);
    assert_eq!(finding.traffic[1].role, TrafficRole::Proof);
    assert_eq!(finding.traffic[1].note, "one");
    assert_eq!(finding.traffic[2].role, TrafficRole::Verification);
    assert_eq!(finding.traffic[2].note, "two");
}

#[tokio::test]
async fn missing_level_short_quotes_and_unreadable_bodies_remain_distinct() {
    let (f, _root) = networked_fixture();
    let id = capture(&f, |_| {});
    let mut args = report(&f, id);
    args.as_object_mut().unwrap().remove("poe");
    let (_, reply) = submit(&f, args).await;
    assert_eq!(reply["poe"], 0);
    assert_eq!(reply["verification_status"], "unverified");
    let mut args = report(&f, id);
    args["evidence"] = json!(["fixture"]);
    assert_eq!(
        submit(&f, args).await.1["verification_note"],
        "evidence quote too short"
    );
    let id = capture(&f, |e| {
        e.response_headers
            .push(("Content-Encoding".into(), "invalid".into()))
    });
    assert_eq!(
        submit(&f, report(&f, id)).await.1["verification_status"],
        "not_assessed"
    );
}

#[tokio::test]
async fn malformed_claims_and_rewritten_provenance_cannot_verify() {
    let (f, _root) = networked_fixture();
    let original = capture(&f, |_| {});
    for edits in [
        json!({"evidence":["fixture bytes",null]}),
        json!({"evidence":["fixture bytes"," "]}),
        json!({"evidence":vec!["fixture bytes";21]}),
        json!({"poe":5}),
        json!({"poe":"3"}),
        json!({"quotes":["also"]}),
    ] {
        let mut args = report(&f, original);
        for (k, v) in edits.as_object().unwrap() {
            args[k] = v.clone();
        }
        let result = f.call(&f.worker(), "report_finding", args).await;
        assert!(!result.ok && !result.changed);
    }
    assert!(f.workspace.read().findings.is_empty());
    let mut args = report(&f, original);
    args["evidence"] = json!([" fixture\n bytes"]);
    assert_eq!(submit(&f, args).await.1["status"], "verified");
    let rewritten = capture(&f, |e| {
        e.labels.insert("rewrite_rules".into(), "7,2,7".into());
    });
    let (finding, reply) = submit(&f, report(&f, rewritten)).await;
    assert_eq!(reply["status"], "suspected");
    let view = f
        .call(
            &f.worker(),
            "get_finding_traffic",
            json!({"finding_id":finding}),
        )
        .await;
    let view = data(&view.output);
    assert_eq!(view["verification_status"], "blocked");
    assert_eq!(view["bindings"][0]["rewritten"], true);
    assert_eq!(view["bindings"][0]["rewrite_rule_ids"], json!([2, 7]));
    assert_eq!(view["quotes_verified"], false);
}
