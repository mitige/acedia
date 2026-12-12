#![forbid(unsafe_code)]

use acedia_core::{
    Approval, ApprovalDecision, Database, ExplorationNode, Id, NodeKind, NodeStatus, ScopeRule,
    SecretBox, TaskPhase,
};
use std::process::Command;

#[test]
fn cli_reviews_only_the_named_request_and_reports_committed_decisions() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path();
    let run = |args: &[&str], success: bool| {
        let output = Command::new(env!("CARGO_BIN_EXE_acedia"))
            .env("ACEDIA_HOME", home)
            .env("ACEDIA_LLM_CONFIG", home.join("fixture.toml"))
            .arg("--home")
            .arg(home)
            .arg("task")
            .args(args)
            .output()
            .unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(
            output.status.success(),
            success,
            "{args:?}: {stdout} {stderr}"
        );
        assert!(!stdout.contains("private") && !stderr.contains("private"));
        if !success {
            assert!(stdout.is_empty(), "{stdout}");
        }
        stdout
    };
    let create = |title: &str| {
        let text = run(
            &[
                "new",
                "--title",
                title,
                "--company",
                "fixture",
                "--allow",
                "localhost",
                "--authorized",
            ],
            true,
        );
        text.trim()
            .strip_prefix("created task ")
            .unwrap()
            .parse::<Id>()
            .unwrap()
    };
    let task = create("first");
    let other = create("second");
    let db = Database::open(home.join("acedia.db"))
        .unwrap()
        .with_workspace_key(SecretBox::load_existing(&home.join("keys")).unwrap());
    let (version, mut ws) = db.load_workspace_at("local").unwrap().unwrap();
    assert_eq!(ws.tasks[&task].phase, TaskPhase::Ready);
    assert_eq!(ws.companies.len(), 1);
    let intent = ws
        .insert_node(ExplorationNode::new(
            task,
            NodeKind::Intent,
            "fixture",
            "waiting",
        ))
        .unwrap();
    let question = ws.ask_operator(intent, "use the stored fixture?");
    let host = "sample.localhost";
    let first = ws.request_scope(task, "task scope", host, "private-reason");
    let second = ws.request_scope(task, "task scope", host, "private-reason");
    let foreign = ws.request_scope(other, "task scope", "other.localhost", "private-reason");
    let malformed = ws.request_scope(task, "task scope", "*.localhost", "private-reason");
    let command = Approval::pending(task, "bash", "private-command --token secret", 80);
    ws.approvals.insert(command.id, command.clone());
    db.save_workspace_at("local", &ws, version, "operator", "fixture")
        .unwrap();
    let task_id = task.to_string();
    let list = run(&["approvals", "--task", &task_id, "--pending"], true);
    assert_eq!(list.lines().count(), 5);
    assert!(list.contains("use the stored fixture?") && list.contains(host));
    assert!(!list.contains(&foreign.to_string()) && !list.contains("*.localhost"));
    assert_eq!(list.matches("input withheld").count(), 2);
    assert!(run(&["approvals", "--history"], true).is_empty());
    run(&["approvals", "--history", "--pending"], false);
    run(&["approve", &malformed.to_string()], false);
    run(&["approve", &command.id.to_string()], false);
    run(
        &["approve", &first.to_string(), "--answer", "private-answer"],
        false,
    );
    assert_eq!(db.load_workspace("local").unwrap().unwrap(), ws);
    run(&["approve", &second.to_string(), "--deny"], true);
    run(&["approve", &second.to_string()], false);
    let response = run(&["approve", &first.to_string()], true);
    assert_eq!(response.trim(), format!("approval {first} allowed"));
    let response = run(
        &[
            "approve",
            &question.to_string(),
            "--answer",
            "private-answer",
        ],
        true,
    );
    assert!(response.contains(&format!("intent {intent} returned to the frontier")));
    run(&["approve", &command.id.to_string(), "--deny"], true);
    let history = run(&["approvals", "--history"], true);
    assert_eq!(history.lines().count(), 4);
    assert!(history.contains(&format!("{second}\tdenied")));
    assert!(history.contains(&format!("{first}\tallowed")));
    assert!(!history.contains(host) && !history.contains("stored fixture"));
    let pending = run(&["approvals", "--task", &task_id, "--pending"], true);
    assert_eq!(pending.lines().count(), 1);
    assert!(pending.starts_with(&malformed.to_string()));
    // every listed request carries its risk, scored again when it is read.
    // a scope request is never shown as low.
    assert!(pending.contains("\trisk "));
    assert!(history.contains("risk medium 30 / 100"));
    let (revision, saved) = db.load_workspace_at("local").unwrap().unwrap();
    assert_eq!(revision, version + 5);
    assert_eq!(saved.approvals[&second].decision, ApprovalDecision::Denied);
    assert!(saved.approvals[&first].scope_applied_at.is_some());
    assert!(saved.approvals[&foreign].is_pending());
    assert!(saved.tasks[&task].scope.contains(&ScopeRule::allow(host)));
    assert_eq!(saved.tasks[&other].scope, ws.tasks[&other].scope);
    assert_eq!(saved.nodes[&intent].status, NodeStatus::Queued);
    assert!(
        saved.nodes[&intent]
            .body
            .ends_with("[operator answer] private-answer")
    );
    assert!(db.verify_audit().unwrap());
    let rows = db.audit_events(None).unwrap();
    assert!(!format!("{rows:?}{:?}", saved.activities).contains("private"));
    assert_eq!(
        rows.iter().filter(|a| a.event == "scope_approved").count(),
        1
    );
    let mut stale = saved;
    let held = stale.ask_operator(intent, "private old question?");
    stale.nodes.get_mut(&intent).unwrap().fence += 1;
    db.save_workspace_at("local", &stale, revision, "operator", "fixture")
        .unwrap();
    let view = run(&["approvals", "--pending"], true);
    assert!(view.contains("read only: unmatched hold"));
    run(&["approve", &held.to_string(), "--deny"], false);
    run(&["approve", &held.to_string()], false);
    assert_eq!(db.load_workspace("local").unwrap().unwrap(), stale);
}
