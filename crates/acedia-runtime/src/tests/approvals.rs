#![forbid(unsafe_code)]

use super::*;

fn sql(home: &Home, statement: &str) {
    rusqlite::Connection::open(home.directory.path().join("acedia.db"))
        .unwrap()
        .execute_batch(statement)
        .unwrap();
}

fn pending(home: &Home) -> (AppRuntime, Id, Id, Id) {
    let app = seeded(home);
    let task = *app.workspace.read().tasks.keys().next().unwrap();
    let intent = app.workspace.read().task_nodes(task, NodeKind::Intent)[0].id;
    let id = app
        .workspace
        .write()
        .ask_operator(intent, "private-question");
    app.save("operator", "fixture").unwrap();
    (app, task, intent, id)
}

#[test]
fn a_failed_decision_audit_leaves_the_question_pending_and_held() {
    let home = home();
    let (app, _, intent, id) = pending(&home);
    sql(
        &home,
        "create trigger stop_decision before insert on audit_events when new.event='approval_allowed' begin select raise(abort,'private-diagnostic'); end;",
    );
    let err = app
        .decide(id, true, Some("private-answer"), "operator")
        .unwrap_err();
    assert!(!err.to_string().contains("private"));
    for project in [
        app.workspace.read().clone(),
        app.database().load_workspace("local").unwrap().unwrap(),
    ] {
        assert_eq!(project.approvals[&id].decision, ApprovalDecision::Pending);
        assert_eq!(project.nodes[&intent].status, NodeStatus::Waiting);
        assert!(!project.nodes[&intent].body.contains("private-answer"));
        assert!(
            !project
                .activities
                .iter()
                .any(|a| a.event == "approval_allowed")
        );
    }
    assert_eq!(app.database().audit_events(None).unwrap().len(), 1);
    sql(&home, "drop trigger stop_decision;");
    app.decide(id, true, Some("private-answer"), "operator")
        .unwrap();
    assert_eq!(
        app.workspace.read().nodes[&intent].status,
        NodeStatus::Queued
    );
    assert!(app.database().verify_audit().unwrap());
}

#[test]
fn a_rejected_snapshot_cannot_leave_a_false_decision_audit() {
    let home = home();
    let (app, _, _, id) = pending(&home);
    let before = app.database().audit_events(None).unwrap();
    sql(
        &home,
        "create trigger stop_snapshot before update on workspace_snapshots begin select raise(ignore); end;",
    );
    assert!(app.decide(id, false, None, "operator").is_err());
    assert_eq!(app.database().audit_events(None).unwrap(), before);
    assert_eq!(
        app.approval(id).unwrap().decision,
        ApprovalDecision::Pending
    );
    assert_eq!(
        app.database()
            .load_workspace_at("local")
            .unwrap()
            .unwrap()
            .0,
        1
    );
}

#[test]
fn the_losing_runtime_cannot_publish_an_opposite_decision() {
    let home = home();
    let (app, _, intent, id) = pending(&home);
    let other = AppRuntime::open_with(home.directory.path(), home.transport.clone()).unwrap();
    app.decide(id, false, None, "operator").unwrap();
    let before = app.database().audit_events(None).unwrap();
    assert!(other.decide(id, true, None, "operator").is_err());
    assert_eq!(other.database().audit_events(None).unwrap(), before);
    assert_eq!(
        other.approval(id).unwrap().decision,
        ApprovalDecision::Pending
    );
    let stored = other.database().load_workspace("local").unwrap().unwrap();
    assert_eq!(stored.approvals[&id].decision, ApprovalDecision::Denied);
    assert_eq!(stored.nodes[&intent].status, NodeStatus::Cancelled);
}

#[test]
fn a_late_answer_cannot_requeue_a_replaced_claim() {
    let home = home();
    let (app, _, intent, id) = pending(&home);
    let replacement = {
        let mut ws = app.workspace.write();
        let node = ws.nodes.get_mut(&intent).unwrap();
        node.fence += 1;
        node.assignee = Some("replacement".into());
        node.status = NodeStatus::Claimed;
        node.clone()
    };
    assert!(app.decide(id, true, Some("late"), "operator").is_err());
    assert_eq!(app.workspace.read().nodes[&intent], replacement);
    assert_eq!(
        app.approval(id).unwrap().decision,
        ApprovalDecision::Pending
    );
}

#[test]
fn competing_reviewers_commit_exactly_one_answer_and_one_audit() {
    let home = home();
    let (first, task, intent, id) = pending(&home);
    let second = AppRuntime::open_with(home.directory.path(), home.transport.clone()).unwrap();
    let review = first.approval(id).unwrap().review();
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let threads = [(first.clone(), true), (second, false)].map(|(app, allow)| {
        let barrier = barrier.clone();
        std::thread::spawn(move || {
            barrier.wait();
            app.decide_reviewed(review, allow, allow.then_some("private-answer"))
        })
    });
    let results = threads.map(|thread| thread.join().unwrap());
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert!(results.iter().any(|r| matches!(
        r,
        Err(RuntimeError::Store(acedia_core::StoreError::StaleWorkspace))
    )));
    let winner = results.into_iter().find_map(Result::ok).unwrap();
    let allowed = winner.decision == ApprovalDecision::Allowed;
    let (revision, ws) = first.database.load_workspace_at("local").unwrap().unwrap();
    assert_eq!(revision, 2);
    assert_eq!(ws.approvals[&id], winner);
    assert_eq!(
        ws.nodes[&intent].status,
        if allowed {
            NodeStatus::Queued
        } else {
            NodeStatus::Cancelled
        }
    );
    assert_eq!(
        ws.nodes[&intent].body.matches("private-answer").count(),
        usize::from(allowed)
    );
    let audit = first.database.audit_events(None).unwrap();
    assert_eq!(audit.len(), 3);
    assert_eq!(audit[0].event, "approval_decided");
    let decision = &audit[1];
    assert_eq!(
        decision.event,
        if allowed {
            "approval_allowed"
        } else {
            "approval_denied"
        }
    );
    assert_eq!(decision.actor, "operator");
    assert_eq!(decision.payload["actor_class"], "human");
    assert_eq!(decision.payload["task_id"], json!(task));
    assert_eq!(decision.payload["intent_id"], json!(intent));
    assert_eq!(decision.payload["approval_id"], json!(id));
    assert_eq!(decision.payload["revision"], revision);
    assert_eq!(
        decision.payload["decided_at"],
        json!(winner.decided_at.unwrap())
    );
    assert!(!format!("{audit:?}{:?}", ws.activities).contains("private"));
    assert!(first.database.verify_audit().unwrap());
    assert!(home.transport.requests("mock").is_empty());
}

#[test]
fn the_sealed_request_and_terminal_history_cannot_be_rewritten_by_a_save() {
    use acedia_core::StoreError;
    let home = home();
    let (app, _, _, id) = pending(&home);
    let initial = app.workspace.read().clone();
    let review = initial.approvals[&id].review();
    let mut edited = initial.clone();
    edited.approvals.get_mut(&id).unwrap().detail = "a different question?".into();
    *app.workspace.write() = edited.clone();
    assert!(app.decide_reviewed(review, true, None).is_err());
    assert!(matches!(
        app.decide(id, false, None, "operator"),
        Err(RuntimeError::Store(StoreError::ApprovalConflict))
    ));
    assert!(matches!(
        app.save("desktop", "save"),
        Err(RuntimeError::Store(StoreError::ApprovalConflict))
    ));
    assert!(app.replace_workspace(initial.clone()).is_err());
    assert_eq!(app.database.audit_events(None).unwrap().len(), 1);
    *app.workspace.write() = initial.clone();
    let mut forged = initial.clone();
    assert!(
        forged
            .approvals
            .get_mut(&id)
            .unwrap()
            .decide(true, "operator")
    );
    assert!(matches!(
        app.database.save_workspace("local", &forged),
        Err(StoreError::ApprovalConflict)
    ));
    let db = Database::open(home.directory.path().join("unkeyed.db")).unwrap();
    assert!(matches!(
        db.save_workspace("local", &initial),
        Err(StoreError::WorkspaceProtection)
    ));
    app.decide_reviewed(review, false, None).unwrap();
    let mut erased = app.workspace.read().clone();
    erased.approvals.clear();
    for ws in [initial, erased, forged, edited] {
        assert!(matches!(
            app.database
                .save_workspace_at("local", &ws, 2, "desktop", "save"),
            Err(StoreError::ApprovalConflict)
        ));
    }
    let (revision, stored) = app.database.load_workspace_at("local").unwrap().unwrap();
    assert_eq!(revision, 2);
    assert_eq!(stored, *app.workspace.read());
    assert_eq!(stored.approvals[&id].decision, ApprovalDecision::Denied);
    assert_eq!(app.database.audit_events(None).unwrap().len(), 3);
    assert!(app.database.verify_audit().unwrap());
}

#[test]
fn a_scope_decision_and_both_audits_commit_once_or_not_at_all() {
    let home = home();
    let app = seeded(&home);
    let task = *app.workspace.read().tasks.keys().next().unwrap();
    let host = "private.localhost";
    let id = app
        .workspace
        .write()
        .request_scope(task, "task scope", host, "private-reason");
    app.save("operator", "fixture").unwrap();
    let before = app.workspace.read().clone();
    let review = before.approvals[&id].review();
    for event in ["scope_approved", "approval_decided"] {
        sql(
            &home,
            &format!(
                "create trigger interrupt before insert on audit_events when new.event='{event}' begin select raise(ignore); end;"
            ),
        );
        assert!(app.decide_reviewed(review, true, None).is_err());
        assert_eq!(*app.workspace.read(), before);
        assert_eq!(
            app.database.load_workspace("local").unwrap().unwrap(),
            before
        );
        assert_eq!(app.database.audit_events(None).unwrap().len(), 1);
        sql(&home, "drop trigger interrupt");
    }
    let result = app.decide_reviewed(review, true, None).unwrap();
    assert!(result.scope_applied_at.is_some());
    let audit = app.database.audit_events(None).unwrap();
    assert_eq!(
        audit
            .iter()
            .map(|row| row.event.as_str())
            .collect::<Vec<_>>(),
        [
            "approval_decided",
            "scope_approved",
            "approval_allowed",
            "fixture"
        ]
    );
    assert!(audit[..3].iter().all(|row| row.payload["revision"] == 2));
    assert!(!format!("{audit:?}{:?}", app.workspace.read().activities).contains("private"));
    drop(app);
    let app = AppRuntime::open_with(home.directory.path(), home.transport.clone()).unwrap();
    assert_eq!(app.approval(id), Some(result));
    assert!(app.apply_scope_approval(id, "operator").is_err());
    assert!(app.decide_reviewed(review, false, None).is_err());
    assert_eq!(app.database.audit_events(None).unwrap(), audit);
    assert!(app.database.verify_audit().unwrap());
    assert_eq!(
        app.task(task)
            .unwrap()
            .scope
            .iter()
            .filter(|rule| rule.pattern == host)
            .count(),
        1
    );
    assert!(!app.access.has_task(task));
    assert!(home.transport.requests("mock").is_empty());
}

#[test]
fn company_reviews_do_not_modify_the_authorizations_of_existing_tasks() {
    let home = home();
    let app = seeded(&home);
    let task = *app.workspace.read().tasks.keys().next().unwrap();
    let company = app.task(task).unwrap().company_id;
    let host = "fixture.localhost";
    let before = app.workspace.read().clone();
    let id = app
        .workspace
        .write()
        .request_scope(task, "company scope", host, "fixture");
    app.save("operator", "fixture").unwrap();
    let review = app.approval(id).unwrap().review();
    let grant = app.decide_reviewed(review, true, None).unwrap();
    assert!(grant.scope_applied_at.is_some());
    assert!(app.apply_scope_approval(id, "operator").is_err());
    let ws = app.database().load_workspace("local").unwrap().unwrap();
    let mut expected = before.companies;
    expected
        .get_mut(&company)
        .unwrap()
        .scope
        .push(ScopeRule::allow(host));
    assert_eq!(ws.companies, expected);
    assert_eq!(ws.tasks, before.tasks);
    assert_eq!(ws.approvals[&id], grant);
    assert!(app.database.verify_audit().unwrap());
    assert!(home.transport.requests("mock").is_empty());
}

#[test]
fn malformed_foreign_and_denied_requests_never_extend_scope() {
    let home = home();
    let app = seeded(&home);
    let task = *app.workspace.read().tasks.keys().next().unwrap();
    let company = app.task(task).unwrap().company_id;
    let host = "fixture.localhost";
    let request = |target| {
        app.workspace
            .write()
            .request_scope(task, "task scope", target, "fixture")
    };
    for target in [
        "",
        "*",
        "*.localhost",
        "localhost:80",
        "http://localhost/test",
        "user@localhost",
        "localhost.",
        "127.1",
        "127.0.0.1/32",
        "127.0.0.01",
        "0x7f000001",
        "foo..localhost",
        "invalid\nname",
        "LOCALHOST",
    ] {
        let id = request(target);
        assert!(
            app.decide(id, true, None, "operator").is_err(),
            "{target:?}"
        );
        assert!(app.approval(id).unwrap().is_pending());
    }
    let id = request(host);
    for actor in [
        "",
        "unknown",
        "Human",
        "admin",
        "system",
        "rule",
        "operator ",
    ] {
        assert!(app.decide(id, true, None, actor).is_err());
    }
    let original = app.workspace.read().clone();
    for reason in [
        "company",
        "deny",
        "authorization",
        "archived",
        "missing target",
        "legacy",
        "task deny",
    ] {
        {
            let mut ws = app.workspace.write();
            *ws = original.clone();
            match reason {
                "company" => {
                    let other = ws.add_company("other", vec![]);
                    ws.tasks.get_mut(&task).unwrap().company_id = other;
                }
                "authorization" => ws.tasks.get_mut(&task).unwrap().authorized = false,
                "archived" => ws.tasks.get_mut(&task).unwrap().phase = TaskPhase::Archived,
                "missing target" => ws.approvals.get_mut(&id).unwrap().target = None,
                "legacy" => ws.approvals.get_mut(&id).unwrap().company_id = None,
                "task deny" => ws
                    .tasks
                    .get_mut(&task)
                    .unwrap()
                    .scope
                    .push(ScopeRule::deny("*.localhost")),
                _ => ws
                    .companies
                    .get_mut(&company)
                    .unwrap()
                    .scope
                    .push(ScopeRule::deny(host)),
            }
        }
        let before = app.workspace.read().clone();
        assert!(app.decide(id, true, None, "operator").is_err(), "{reason}");
        assert_eq!(*app.workspace.read(), before);
        assert!(app.database.audit_events(None).unwrap().is_empty());
    }
    *app.workspace.write() = original;
    let allowed = app.decide(id, true, None, "operator").unwrap();
    assert!(allowed.scope_applied_at.is_none());
    assert!(
        !app.task(task)
            .unwrap()
            .scope
            .contains(&ScopeRule::allow(host))
    );
    app.workspace
        .write()
        .companies
        .get_mut(&company)
        .unwrap()
        .scope
        .push(ScopeRule::deny(host));
    assert!(app.apply_scope_approval(id, "operator").is_err());
    assert_eq!(app.approval(id).unwrap(), allowed);
    assert!(
        !app.task(task)
            .unwrap()
            .scope
            .contains(&ScopeRule::allow(host))
    );
}

#[test]
fn questions_require_the_original_task_and_waiting_generation() {
    let home = home();
    let (app, _, intent, id) = pending(&home);
    let original = app.workspace.read().clone();
    for reason in ["foreign", "replaced", "duplicate", "legacy", "wrong kind"] {
        {
            let mut ws = app.workspace.write();
            *ws = original.clone();
            match reason {
                "foreign" => ws.nodes.get_mut(&intent).unwrap().task_id = Id::new_v4(),
                "replaced" => ws.nodes.get_mut(&intent).unwrap().fence += 1,
                "duplicate" => {
                    ws.ask_operator(intent, "duplicate");
                }
                "legacy" => ws.approvals.get_mut(&id).unwrap().node_fence = None,
                _ => ws.nodes.get_mut(&intent).unwrap().kind = NodeKind::Goal,
            }
        }
        let before = app.workspace.read().clone();
        for allow in [true, false] {
            assert!(app.decide(id, allow, None, "operator").is_err(), "{reason}");
        }
        assert_eq!(*app.workspace.read(), before);
        assert_eq!(app.database.audit_events(None).unwrap().len(), 1);
    }
}

#[test]
fn failed_desktop_edits_do_not_publish_any_part_of_a_draft_or_intent() {
    let home = home();
    let app = seeded(&home);
    let task = *app.workspace.read().tasks.keys().next().unwrap();
    let before = app.workspace.read().clone();
    assert!(app.queue_intent(Id::new_v4()).is_err());
    assert!(app.create_draft(Some(Id::new_v4())).is_err());
    assert!(
        app.create_task("fixture", "local", vec!["localhost".into()], false)
            .is_err()
    );
    sql(
        &home,
        "create trigger stop_edit before insert on audit_events begin select raise(ignore); end;",
    );
    assert!(
        app.create_task("fixture", "local", vec!["localhost".into()], true)
            .is_err()
    );
    assert!(app.create_draft(None).is_err());
    assert!(app.queue_intent(task).is_err());
    assert_eq!(*app.workspace.read(), before);
    assert!(app.database.load_workspace("local").unwrap().is_none());
    sql(&home, "drop trigger stop_edit");
    let goal = before.open_goals(task)[0];
    let id = app.queue_intent(task).unwrap();
    let ws = app.database.load_workspace("local").unwrap().unwrap();
    assert_eq!(ws.nodes[&id].status, NodeStatus::Queued);
    assert!(
        ws.edges
            .iter()
            .any(|e| e.from == goal && e.to == id && e.kind == acedia_core::EdgeKind::Spawns)
    );
    assert_eq!(ws, *app.workspace.read());
}
