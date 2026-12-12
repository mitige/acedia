#![forbid(unsafe_code)]

use super::*;
use acedia_agent::{ToolContext, ToolError};
use acedia_core::StoreError;
use acedia_core::store::PageDirection;

fn sql(home: &Home, sql: &str) {
    rusqlite::Connection::open(home.directory.path().join("acedia.db"))
        .unwrap()
        .execute_batch(sql)
        .unwrap();
}

fn reopen(home: &Home) -> AppRuntime {
    AppRuntime::open_with(home.directory.path(), home.transport.clone()).unwrap()
}

fn batch(home: &Home, name: &str, arguments: serde_json::Value) {
    home.transport.script(
        "mock",
        vec![Ok(Completion {
            content: String::new(),
            model: "mock".into(),
            usage: usage(7, 4),
            provider_response: json!({}),
            tool_calls: vec![
                ToolCall {
                    id: "first".into(),
                    name: name.into(),
                    arguments,
                },
                ToolCall {
                    id: "must-not-run".into(),
                    name: "list_goals".into(),
                    arguments: json!({}),
                },
            ],
        })],
    );
}

#[tokio::test]
async fn worker_failure_stops_the_batch_and_restart_replays_only_the_receipt() {
    let home = home();
    let app = seeded(&home);
    let task = *app.workspace.read().tasks.keys().next().unwrap();
    let intent = app.workspace.read().task_nodes(task, NodeKind::Intent)[0].id;
    app.start(task).unwrap();
    batch(
        &home,
        "record_fact",
        json!({"summary":"one local observation", "password":"private-input"}),
    );
    sql(
        &home,
        "create trigger interrupt before insert on audit_events when new.event='tool_call'
        begin select raise(abort,'private-diagnostic'); end;",
    );
    let error = app.step(task).await.unwrap_err().to_string();
    assert!(
        error.contains("queued for recovery") && error.contains("do not retry"),
        "{error}"
    );
    assert!(!error.contains("private"));
    assert_eq!(home.transport.requests("mock").len(), 1);
    let stored = app.database.load_workspace("local").unwrap().unwrap();
    assert_eq!(stored.tasks[&task].phase, TaskPhase::Paused);
    assert_eq!(stored.tasks[&task].budget.used_tokens, 11);
    assert_eq!(stored.tasks[&task].budget.used_turns, 1);
    assert_eq!(stored.nodes[&intent].status, NodeStatus::Failed);
    assert!(stored.nodes[&intent].assignee.is_none());
    assert_eq!(stored.task_nodes(task, NodeKind::Fact).len(), 1);
    assert!(!stored.activities.iter().any(|a| matches!(
        a.event.as_str(),
        "tool_call" | "worker_finished"
    ) || a.detail.contains("private")));
    assert!(
        stored
            .activities
            .iter()
            .any(|a| a.event == "activity_error")
    );
    assert!(app.database.tool_events(task, None).unwrap().is_empty());
    assert!(
        app.runtime()
            .memory
            .read()
            .list_worker_traces(task)
            .is_empty()
    );
    assert!(app.step(task).await.is_err());
    assert!(app.resume(task).is_err());
    assert_eq!(app.task(task).unwrap().phase, TaskPhase::Paused);
    drop(app);
    let paused = reopen(&home);
    assert!(paused.resume(task).is_err());
    assert_eq!(paused.task(task).unwrap().phase, TaskPhase::Paused);
    drop(paused);
    sql(&home, "drop trigger interrupt");
    let recovered = reopen(&home);
    let receipts = recovered.database.tool_events(task, Some(intent)).unwrap();
    assert_eq!(receipts.len(), 1);
    assert!(receipts[0].success);
    assert_eq!(receipts[0].input["password"], "[sealed]");
    assert_eq!(
        recovered.runtime().memory.read().intent_trace(task, intent)[0].id,
        receipts[0].id
    );
    assert_eq!(
        recovered
            .workspace
            .read()
            .task_nodes(task, NodeKind::Fact)
            .len(),
        1
    );
    assert!(recovered.plan(task).await.is_err());
    assert!(recovered.engine.resumed_task(task).is_err());
    assert!(recovered.engine.advance(task).await.is_err());
    let blocked = recovered
        .runtime()
        .call(&ToolContext::planner(task), "list_goals", json!({}))
        .await;
    assert_eq!(blocked.error, Some(ToolError::ActivityHeld));
    assert_eq!(home.transport.requests("mock").len(), 1);
    assert_eq!(
        recovered.workspace.write().release_expired_claims(i64::MAX),
        0
    );
    sql(
        &home,
        "create trigger resume_error before insert on audit_events when new.event='task_resumed' begin select raise(ignore); end",
    );
    assert!(recovered.resume(task).is_err());
    assert!(recovered.database.activity_hold(task).unwrap().is_some());
    assert_eq!(recovered.task(task).unwrap().phase, TaskPhase::Paused);
    sql(&home, "drop trigger resume_error");
    recovered.resume(task).unwrap();
    drop(recovered);
    let app = reopen(&home);
    assert_eq!(app.task(task).unwrap().phase, TaskPhase::Running);
    assert!(app.database.activity_hold(task).unwrap().is_none());
    assert_eq!(
        app.database
            .audit_events(None)
            .unwrap()
            .iter()
            .filter(|row| row.event == "tool_call" && row.payload["recovered"] == true)
            .count(),
        1
    );
    assert!(app.database.verify_audit().unwrap());
    assert_eq!(home.transport.requests("mock").len(), 1);
}

#[tokio::test]
async fn planner_action_is_not_repeated_or_claimed_when_its_receipt_is_deferred() {
    let home = home();
    let app = seeded(&home);
    let task = *app.workspace.read().tasks.keys().next().unwrap();
    for node in app
        .workspace
        .write()
        .nodes
        .values_mut()
        .filter(|n| n.kind == NodeKind::Intent)
    {
        node.status = NodeStatus::Done;
    }
    app.start(task).unwrap();
    batch(
        &home,
        "add_intent",
        json!({"intents":[{"summary":"review the local document"}]}),
    );
    sql(
        &home,
        "create trigger interrupt before insert on tool_events begin select raise(ignore); end;",
    );
    assert!(
        app.step(task)
            .await
            .unwrap_err()
            .to_string()
            .contains("do not retry")
    );
    assert_eq!(app.workspace.read().ready_frontier(task).len(), 1);
    assert_eq!(app.task(task).unwrap().phase, TaskPhase::Paused);
    assert!(app.engine.tick().is_empty());
    sql(&home, "drop trigger interrupt");
    drop(app);
    let app = reopen(&home);
    let ws = app.workspace.read();
    assert_eq!(ws.task_nodes(task, NodeKind::Intent).len(), 2);
    assert_eq!(ws.ready_frontier(task).len(), 1);
    assert_eq!(ws.tasks[&task].budget.used_tokens, 11);
    assert!(!ws.activities.iter().any(|e| e.event == "planner_round"));
    assert_eq!(home.transport.requests("mock").len(), 1);
    let entries = app.database.tool_events(task, None).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].worker, "planner");
}

#[tokio::test]
async fn an_operator_question_stops_the_batch_without_inventing_an_observation() {
    let home = home();
    let app = seeded(&home);
    let task = *app.workspace.read().tasks.keys().next().unwrap();
    app.start(task).unwrap();
    batch(
        &home,
        "ask_operator",
        json!({"question":"is this complete?"}),
    );
    app.step(task).await.unwrap();
    drop(app);
    let app = reopen(&home);
    let ws = app.workspace.read();
    assert_eq!(
        ws.task_nodes(task, NodeKind::Intent)[0].status,
        NodeStatus::Waiting
    );
    assert!(ws.task_nodes(task, NodeKind::Fact).is_empty());
    assert_eq!(ws.approvals.len(), 1);
    assert_eq!(ws.tasks[&task].budget.used_tokens, 11);
    let events = app.database.tool_events(task, None).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].tool, "ask_operator");
    assert!(!format!("{events:?}").contains("is this complete?"));
    let approval = ws.approvals.values().next().unwrap().clone();
    assert_eq!(approval.review_text(), Some("is this complete?"));
    drop(ws);
    app.decide_reviewed(approval.review(), true, Some("yes, stop here"))
        .unwrap();
    drop(app);
    let app = reopen(&home);
    let ws = app.workspace.read();
    let node = &ws.nodes[&approval.node_id.unwrap()];
    assert_eq!(node.status, NodeStatus::Queued);
    assert!(node.body.ends_with("[operator answer] yes, stop here"));
    assert_eq!(node.claim_deadline, 0);
    assert!(node.assignee.is_none());
    assert_eq!(
        ws.approvals[&approval.id].decision,
        ApprovalDecision::Allowed
    );
    assert_eq!(home.transport.requests("mock").len(), 1);
}

#[tokio::test]
async fn double_failure_retains_the_durable_hold_even_if_the_snapshot_rolled_back() {
    let home = home();
    let app = seeded(&home);
    let task = *app.workspace.read().tasks.keys().next().unwrap();
    app.start(task).unwrap();
    batch(&home, "list_goals", json!({}));
    sql(
        &home,
        "create trigger interrupt before insert on audit_events begin select raise(abort,'private-diagnostic'); end;",
    );
    let error = app.step(task).await.unwrap_err().to_string();
    assert!(error.contains("workspace save also failed") && !error.contains("private"));
    assert_eq!(
        app.database.load_workspace("local").unwrap().unwrap().tasks[&task].phase,
        TaskPhase::Running
    );
    assert_eq!(app.task(task).unwrap().phase, TaskPhase::Paused);
    drop(app);
    sql(&home, "drop trigger interrupt");
    let app = reopen(&home);
    assert_eq!(app.task(task).unwrap().phase, TaskPhase::Paused);
    assert!(app.step(task).await.is_err());
    assert!(app.engine.tick().is_empty());
    assert_eq!(app.database.tool_events(task, None).unwrap().len(), 1);
    assert_eq!(home.transport.requests("mock").len(), 1);
}

#[tokio::test]
async fn a_forged_claim_cannot_create_a_trace_or_quarantine_another_task() {
    let home = home();
    let app = seeded(&home);
    let task = *app.workspace.read().tasks.keys().next().unwrap();
    app.start(task).unwrap();
    let wrong = ToolContext::worker(task, Id::new_v4(), 1, "private-worker");
    sql(
        &home,
        "create trigger fail before insert on tool_events begin select raise(ignore); end;",
    );
    let result = app
        .runtime()
        .call(&wrong, "list_goals", json!({"value":"private-payload"}))
        .await;
    assert_eq!(result.error, Some(ToolError::ClaimLost));
    let audit = app.database.audit_events(Some(1)).unwrap();
    assert_eq!(audit[0].event, "context_refused");
    assert!(!format!("{audit:?}").contains("private"));
    sql(
        &home,
        "create trigger reject before insert on audit_events begin select raise(abort,'private-diagnostic'); end;",
    );
    let failure = app.runtime().call(&wrong, "list_goals", json!({})).await;
    assert_eq!(failure.error, Some(ToolError::ActivityUnavailable));
    assert!(!failure.output.contains("private"));
    let page = app
        .database
        .activity_page(task, None, None, PageDirection::Latest, 10)
        .unwrap();
    assert!(!page.held && page.entries.is_empty() && page.pending == 0);
    assert_eq!(app.task(task).unwrap().phase, TaskPhase::Running);
    assert!(
        app.runtime()
            .memory
            .read()
            .list_worker_traces(task)
            .is_empty()
    );
}

#[tokio::test]
async fn unqueueable_receipt_preserves_applied_effects_and_waiting_state() {
    for (name, args, held) in [
        (
            "record_fact",
            json!({"summary":"one local observation"}),
            false,
        ),
        (
            "ask_operator",
            json!({"question":"is this complete?"}),
            true,
        ),
    ] {
        let home = home();
        let app = seeded(&home);
        let task = *app.workspace.read().tasks.keys().next().unwrap();
        app.start(task).unwrap();
        let intent = app
            .workspace
            .write()
            .claim_next(task, "worker-0", "mock", 1800)
            .unwrap();
        let ctx = ToolContext::worker(
            task,
            intent,
            app.workspace.read().nodes[&intent].fence,
            "worker-0",
        );
        sql(&home,"create trigger fail before insert on tool_events begin select raise(ignore); end;
            create trigger deny before insert on activity_outbox begin select raise(abort,'private-diagnostic'); end;");
        let result = app.runtime().call(&ctx, name, args).await;
        assert_eq!(result.error, Some(ToolError::ActivityUnavailable));
        assert!(!result.ok && result.changed && !result.output.contains("private"));
        assert_eq!(result.held, held);
        let ws = app.workspace.read();
        assert_eq!(ws.tasks[&task].phase, TaskPhase::Paused);
        assert_eq!(
            ws.nodes[&intent].status,
            if held {
                NodeStatus::Waiting
            } else {
                NodeStatus::Failed
            }
        );
        if held {
            assert_eq!(ws.approvals.len(), 1);
        } else {
            assert_eq!(result.facts.len(), 1);
            assert_eq!(ws.nodes[&result.facts[0]].kind, NodeKind::Fact);
        }
        assert!(
            app.runtime()
                .memory
                .read()
                .list_worker_traces(task)
                .is_empty()
        );
        assert_eq!(
            app.database
                .activity_page(task, None, None, PageDirection::Latest, 10)
                .unwrap()
                .pending,
            0
        );
    }
}

#[tokio::test]
async fn stale_runtime_cannot_overwrite_pause_or_request_another_completion() {
    let home = home();
    let app = seeded(&home);
    let task = *app.workspace.read().tasks.keys().next().unwrap();
    app.start(task).unwrap();
    let stale = reopen(&home);
    assert!(stale.access.has_task(task));
    app.pause(task).unwrap();
    stale.refresh_proxy_scopes();
    assert!(!stale.access.has_task(task));
    for error in [
        stale.save("operator", "stale").unwrap_err(),
        stale.step(task).await.unwrap_err(),
        stale.plan(task).await.unwrap_err(),
    ] {
        assert!(matches!(
            error,
            RuntimeError::Store(StoreError::StaleWorkspace)
        ));
    }
    assert!(home.transport.requests("mock").is_empty());
    assert_eq!(reopen(&home).task(task).unwrap().phase, TaskPhase::Paused);
    assert!(
        !app.database
            .audit_events(None)
            .unwrap()
            .iter()
            .any(|a| a.event == "stale")
    );
}

#[tokio::test]
async fn startup_decodes_only_the_retained_window_and_refuses_broken_recent_rows() {
    let home = home();
    let app = seeded(&home);
    let task = *app.workspace.read().tasks.keys().next().unwrap();
    app.start(task).unwrap();
    let ctx = ToolContext::planner(task);
    for _ in 0..203 {
        assert!(app.runtime().call(&ctx, "list_goals", json!({})).await.ok);
    }
    drop(app);
    sql(
        &home,
        "update tool_events set sealed='damaged old record' where sequence=3",
    );
    let app = reopen(&home);
    assert_eq!(app.runtime().restore_traces(task).unwrap(), 200);
    assert_eq!(
        app.runtime()
            .memory
            .read()
            .get_worker_trace(task, "planner")[0]
            .sequence,
        4
    );
    assert!(app.runtime().call(&ctx, "list_goals", json!({})).await.ok);
    assert_eq!(
        app.runtime().memory.read().list_worker_traces(task),
        [("planner".into(), 200, 204)]
    );
    drop(app);
    sql(
        &home,
        "update tool_events set sealed='damaged recent record' where sequence=204",
    );
    assert!(matches!(
        AppRuntime::open_with(home.directory.path(), home.transport.clone()),
        Err(RuntimeError::Store(StoreError::ActivityProtection))
    ));
    assert!(home.transport.requests("mock").is_empty());
}
