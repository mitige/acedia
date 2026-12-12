#![forbid(unsafe_code)]

use super::*;
use acedia_agent::{ToolContext, ToolError};
use acedia_core::{FindingStatus, VerificationStatus};
use rusqlite::Connection;
use serde_json::Value;

const WRITE: &str = "update_finding_report";
const TEXT: &str = "private-report-2b47";
const CLAIM: &str = "private-claim-5da2";

fn fixture(home: &Home) -> (AppRuntime, Id, Id, Id) {
    let app = seeded(home);
    let mut ws = app.workspace.write();
    let task = *ws.tasks.keys().next().unwrap();
    let node = ws
        .insert_node(ExplorationNode::new(
            task,
            NodeKind::Finding,
            "local",
            "local",
        ))
        .unwrap();
    let id = Id::new_v4();
    let row = serde_json::from_value(json!({
        "id":id,"node_id":node,"task_id":task,"title":"local note","class":"test",
        "severity":"info","confidence":0.5,"poe":0,"status":"fixed","verification_note":"",
        "asset_ids":[],"evidence_ids":[],"quotes":[],"original_evidence_preserved":true
    }))
    .unwrap();
    ws.findings.insert(id, row);
    drop(ws);
    app.start(task).unwrap();
    (app, task, id, node)
}

fn reopen(home: &Home) -> AppRuntime {
    AppRuntime::open_with(home.directory.path(), home.transport.clone()).unwrap()
}

fn proposal(node: Id, report: &str) -> Value {
    json!({"finding_id":node, "report":report, "evidence_version":0, "poe_level":4, "evidence_quotes":[CLAIM]})
}

fn script(home: &Home, id: &str, arguments: Value, second: bool) {
    let mut tool_calls = vec![ToolCall {
        id: id.into(),
        name: WRITE.into(),
        arguments,
    }];
    if second {
        tool_calls.push(ToolCall {
            id: "must-not-run".into(),
            name: "list_goals".into(),
            arguments: json!({}),
        });
    }
    home.transport.script(
        "mock",
        vec![Ok(Completion {
            content: String::new(),
            model: "local".into(),
            usage: usage(3, 5),
            provider_response: json!({}),
            tool_calls,
        })],
    );
}

fn private_surfaces(app: &AppRuntime, task: Id) {
    let events = app.database.tool_events(task, None).unwrap();
    let audit = app.database.audit_events(None).unwrap();
    let traces = app.runtime().memory.read();
    let ws = app.workspace.read();
    for private in [TEXT, CLAIM] {
        for surface in [
            format!("{events:?}"),
            format!("{audit:?}"),
            format!("{traces:?}"),
            format!("{:?}", ws.activities),
            format!("{:?}", ws.nodes),
        ] {
            assert!(!surface.contains(private));
        }
        for name in ["acedia.db", "acedia.db-wal"] {
            let path = app.home().join(name);
            if path.exists() {
                let bytes = std::fs::read(path).unwrap();
                assert!(
                    !bytes
                        .windows(private.len())
                        .any(|w| w == private.as_bytes())
                );
            }
        }
    }
    assert!(app.database.verify_audit().unwrap());
}

#[tokio::test]
async fn worker_and_planner_replace_a_sealed_report_across_restarts_without_copying_private_text() {
    let home = home();
    let (app, task, id, node) = fixture(&home);
    let body = format!("{TEXT}\n{}End", "ü".repeat(8000));
    script(&home, "worker-report", proposal(node, &body), false);
    app.step(task).await.unwrap();
    drop(app);
    let app = reopen(&home);
    let stored = app.workspace.read().findings[&id].clone();
    assert_eq!(stored.report, body);
    assert_eq!(stored.status, FindingStatus::Fixed);
    assert_eq!(stored.verification_status, VerificationStatus::Unverified);
    assert_eq!(stored.verification_note, "no proof traffic bound");
    assert_eq!(stored.verification_quotes(), [CLAIM]);
    assert_eq!(stored.poe, 4);
    assert!(!stored.report_stale());
    private_surfaces(&app, task);
    script(
        &home,
        "planner-report",
        json!({"finding_id":node,"report":"replacement"}),
        false,
    );
    app.plan(task).await.unwrap();
    let requests = home.transport.requests("mock");
    assert_eq!(requests.len(), 4);
    for (offset, role) in [(0, "worker-report"), (2, "planner-report")] {
        let tool = requests[offset]
            .tools
            .iter()
            .find(|t| t.name == WRITE)
            .unwrap();
        assert!(!tool.read_only);
        assert_eq!(tool.parameters["required"], json!(["finding_id", "report"]));
        let props = &tool.parameters["properties"];
        assert!(
            props["finding_id"]["description"]
                .as_str()
                .unwrap()
                .contains("finding_node_id")
        );
        assert_eq!(props["poe_level"]["maximum"], 4);
        assert_eq!(props["evidence_quotes"]["maxItems"], 20);
        let response = requests[offset + 1].messages.last().unwrap();
        assert_eq!(response.tool_call_id.as_deref(), Some(role));
        let reply: Value = serde_json::from_str(&response.content).unwrap();
        assert_eq!(reply["finding_id"], json!(id));
        assert_eq!(reply["report_stale"], false);
        assert_eq!(reply["verification_status"], "unverified");
    }
    for request in &requests {
        let messages = format!("{:?}", request.messages);
        assert!(!messages.contains(TEXT) && !messages.contains(CLAIM));
    }
    drop(app);
    let app = reopen(&home);
    let stored = app.workspace.read().findings[&id].clone();
    assert_eq!(stored.report, "replacement");
    assert_eq!(stored.poe, 0);
    assert_eq!(stored.report_quotes, Some(vec![]));
    assert_eq!(stored.status, FindingStatus::Fixed);
    let events = app.database.tool_events(task, None).unwrap();
    assert_eq!(events.len(), 2);
    assert!(
        events
            .iter()
            .all(|e| e.success && e.tool == WRITE && e.input["finding_id"] == json!(node))
    );
    assert_eq!(
        app.database
            .audit_events(None)
            .unwrap()
            .iter()
            .filter(|e| e.event == "finding_report_updated")
            .count(),
        2
    );
    private_surfaces(&app, task);
}

#[tokio::test]
async fn malformed_report_calls_cannot_echo_untrusted_arguments_into_history_or_receipts() {
    let home = home();
    let (app, task, id, _) = fixture(&home);
    script(
        &home,
        "invalid",
        json!({"finding_id":TEXT,"report":TEXT,"evidence_quotes":[CLAIM], "evidence_version":CLAIM}),
        false,
    );
    app.step(task).await.unwrap();
    let requests = home.transport.requests("mock");
    assert_eq!(requests.len(), 2);
    let messages = &requests[1].messages;
    let call = messages
        .iter()
        .flat_map(|m| &m.tool_calls)
        .find(|c| c.id == "invalid")
        .unwrap();
    assert_eq!(
        call.arguments,
        json!({"finding_id":null,"evidence_version":null})
    );
    let output = messages.last().unwrap();
    assert_eq!(output.tool_call_id.as_deref(), Some("invalid"));
    assert!(!format!("{messages:?}").contains(TEXT) && !format!("{messages:?}").contains(CLAIM));
    let events = app.database.tool_events(task, None).unwrap();
    assert_eq!(events.len(), 1);
    assert!(!events[0].success && events[0].input.is_null());
    assert!(app.workspace.read().findings[&id].report.is_empty());
    private_surfaces(&app, task);
}

#[tokio::test]
async fn direct_report_commit_precedes_its_receipt_and_rejects_a_stale_second_writer() {
    let home = home();
    let (first, task, id, node) = fixture(&home);
    let stale = reopen(&home);
    let ctx = ToolContext::planner(task);
    let result = first
        .runtime()
        .call(&ctx, WRITE, proposal(node, TEXT))
        .await;
    assert!(result.ok && result.changed);
    first.check_revision().unwrap();
    let saved = first
        .database
        .load_workspace_at(WORKSPACE_ID)
        .unwrap()
        .unwrap();
    assert_eq!(saved.1.findings[&id].report, TEXT);
    let audit = first.database.audit_events(None).unwrap();
    let commit = audit
        .iter()
        .find(|row| row.event == "finding_report_updated")
        .unwrap();
    let receipt = audit.iter().find(|row| row.event == "tool_call").unwrap();
    assert_eq!(commit.payload["revision"], saved.0);
    assert_eq!(commit.sequence + 1, receipt.sequence);
    let refused = stale
        .runtime()
        .call(&ctx, WRITE, proposal(node, "competing"))
        .await;
    assert_eq!(refused.error, Some(ToolError::ReportPublication));
    assert!(!refused.changed && stale.workspace.read().findings[&id].report.is_empty());
    assert_eq!(
        first
            .database
            .load_workspace_at(WORKSPACE_ID)
            .unwrap()
            .unwrap(),
        saved
    );
    private_surfaces(&first, task);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn competing_report_writers_publish_exactly_one_revision_and_one_success() {
    let home = home();
    let (first, task, id, node) = fixture(&home);
    let second = reopen(&home);
    let before = first
        .database
        .load_workspace_at(WORKSPACE_ID)
        .unwrap()
        .unwrap()
        .0;
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let attempt = |runtime: AppRuntime, body: &'static str| {
        let gate = barrier.clone();
        tokio::spawn(async move {
            gate.wait().await;
            let result = runtime
                .runtime()
                .call(&ToolContext::planner(task), WRITE, proposal(node, body))
                .await;
            let local = runtime.workspace.read().findings[&id].report.clone();
            (body, result, local)
        })
    };
    let (a, b) = tokio::join!(attempt(first, "first"), attempt(second, "second"));
    let results = [a.unwrap(), b.unwrap()];
    let check = reopen(&home);
    let saved = check
        .database
        .load_workspace_at(WORKSPACE_ID)
        .unwrap()
        .unwrap();
    assert_eq!(saved.0, before + 1);
    assert_eq!(results.iter().filter(|(_, r, _)| r.ok).count(), 1);
    for (body, r, local) in results {
        if r.ok {
            assert!(r.changed && local == body);
            assert_eq!(saved.1.findings[&id].report, body);
        } else {
            assert_eq!(r.error, Some(ToolError::ReportPublication));
            assert!(!r.changed && local.is_empty());
        }
    }
    let events = check.database.tool_events(task, None).unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events.iter().filter(|e| e.success).count(), 1);
    private_surfaces(&check, task);
}

#[tokio::test]
async fn failed_report_audit_rolls_back_both_copies_and_stops_the_batch() {
    let home = home();
    let (app, task, id, node) = fixture(&home);
    script(&home, "refused", proposal(node, TEXT), true);
    let sql = Connection::open(app.home().join("acedia.db")).unwrap();
    sql.execute_batch("create trigger refuse before insert on audit_events when new.event='finding_report_updated' begin select raise(ignore); end;").unwrap();
    let error = app.step(task).await.unwrap_err();
    assert!(error.to_string().contains("report save"));
    assert_eq!(home.transport.requests("mock").len(), 1);
    for ws in [
        app.workspace.read().clone(),
        app.database.load_workspace(WORKSPACE_ID).unwrap().unwrap(),
    ] {
        assert_eq!(ws.tasks[&task].phase, TaskPhase::Paused);
        assert_eq!(ws.tasks[&task].budget.used_tokens, 8);
        assert!(ws.findings[&id].report.is_empty());
        assert_eq!(ws.findings[&id].poe, 0);
        assert!(
            !ws.activities
                .iter()
                .any(|e| e.event == "finding_report_updated")
        );
    }
    let events = app.database.tool_events(task, None).unwrap();
    assert_eq!(events.len(), 1);
    assert!(!events[0].success && events[0].input.is_null());
    private_surfaces(&app, task);
}

#[cfg(unix)]
#[tokio::test]
async fn full_export_refuses_an_unsaved_tail_change_or_a_stale_request_without_replacing_the_file()
{
    use std::os::unix::fs::MetadataExt;
    let home = home();
    let (app, task, id, node) = fixture(&home);
    let ctx = ToolContext::planner(task);
    let text = format!("{}-original", "a".repeat(9000));
    assert!(
        app.runtime()
            .call(&ctx, WRITE, proposal(node, &text))
            .await
            .ok
    );
    let target = app.workspace.read().finding_target(task, id).unwrap();
    app.export_finding_report(target).unwrap();
    let file = app.home().join("reports").join(target.filename());
    let original = std::fs::File::open(&file).unwrap();
    let inode = original.metadata().unwrap().ino();
    assert!(std::fs::read_to_string(&file).unwrap().contains(&text));
    app.workspace
        .write()
        .findings
        .get_mut(&id)
        .unwrap()
        .report
        .push_str("-new");
    let next = app.workspace.read().finding_target(task, id).unwrap();
    assert_ne!(target, next);
    assert!(app.export_finding_report(target).is_err());
    assert!(
        app.export_finding_report(next)
            .unwrap_err()
            .to_string()
            .contains("save")
    );
    assert_eq!(std::fs::metadata(&file).unwrap().ino(), inode);
    app.save("operator", "updated").unwrap();
    assert!(app.export_finding_report(target).is_err());
    assert_eq!(std::fs::metadata(&file).unwrap().ino(), inode);
    app.export_finding_report(next).unwrap();
    assert_ne!(std::fs::metadata(&file).unwrap().ino(), inode);
    assert!(
        std::fs::read_to_string(&file)
            .unwrap()
            .contains("-original-new")
    );
    let competing = reopen(&home);
    competing.pause(task).unwrap();
    assert!(matches!(
        app.export_finding_report(next),
        Err(RuntimeError::Store(acedia_core::StoreError::StaleWorkspace))
    ));
    assert!(home.transport.requests("mock").is_empty());
}

#[cfg(unix)]
#[tokio::test]
async fn full_export_checks_even_invisible_claim_changes_and_rejects_a_corrupt_save() {
    use std::os::unix::fs::MetadataExt;
    let home = home();
    let (app, task, id, node) = fixture(&home);
    let ctx = ToolContext::planner(task);
    let target = || app.workspace.read().finding_target(task, id).unwrap();
    let args = proposal(node, TEXT);
    assert!(app.runtime().call(&ctx, WRITE, args.clone()).await.ok);
    let before = target();
    app.export_finding_report(before).unwrap();
    let file = app.home().join("reports").join(before.filename());
    let previous = std::fs::File::open(&file).unwrap();
    let original = std::fs::read_to_string(&file).unwrap();
    assert!(original.contains(TEXT) && !original.contains(CLAIM));
    let mut changed = args;
    changed["evidence_quotes"] = json!(["private-unseen-replacement"]);
    assert!(app.runtime().call(&ctx, WRITE, changed).await.ok);
    let next = target();
    assert_ne!(before, next);
    assert!(app.export_finding_report(before).is_err());
    let conn = Connection::open(app.home().join("acedia.db")).unwrap();
    assert_eq!(
        conn.execute(
            "update workspace_snapshots set document='sealed:workspace:v1' where id='local'",
            []
        )
        .unwrap(),
        1
    );
    assert!(matches!(
        app.export_finding_report(next),
        Err(RuntimeError::Store(
            acedia_core::StoreError::WorkspaceProtection
        ))
    ));
    assert_eq!(
        std::fs::metadata(&file).unwrap().ino(),
        previous.metadata().unwrap().ino()
    );
    assert_eq!(std::fs::read_to_string(&file).unwrap(), original);
    assert!(home.transport.requests("mock").is_empty());
}

#[tokio::test]
async fn report_receipt_recovery_does_not_repeat_the_committed_write() {
    let home = home();
    let (app, task, id, node) = fixture(&home);
    script(&home, "queued", proposal(node, TEXT), true);
    let sql = Connection::open(app.home().join("acedia.db")).unwrap();
    sql.execute_batch("create trigger interrupt before insert on audit_events when new.event='tool_call' begin select raise(abort,'fixture'); end;").unwrap();
    assert!(
        app.step(task)
            .await
            .unwrap_err()
            .to_string()
            .contains("queued for recovery")
    );
    assert_eq!(app.workspace.read().findings[&id].report, TEXT);
    assert!(app.database.tool_events(task, None).unwrap().is_empty());
    drop(app);
    sql.execute_batch("drop trigger interrupt").unwrap();
    for _ in 0..2 {
        let app = reopen(&home);
        assert_eq!(app.workspace.read().findings[&id].report, TEXT);
        assert_eq!(app.workspace.read().tasks[&task].phase, TaskPhase::Paused);
        assert_eq!(
            app.database
                .audit_events(None)
                .unwrap()
                .iter()
                .filter(|r| r.event == "finding_report_updated")
                .count(),
            1
        );
        let events = app.database.tool_events(task, None).unwrap();
        assert_eq!(events.len(), 1);
        assert!(events[0].success && events[0].tool == WRITE);
        assert_eq!(home.transport.requests("mock").len(), 1);
        private_surfaces(&app, task);
    }
}
