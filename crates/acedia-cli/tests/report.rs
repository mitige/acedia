#![forbid(unsafe_code)]
#![cfg(unix)]

use acedia_core::{Database, Id, SecretBox, TaskPhase};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

#[test]
fn full_report_uses_the_standalone_id_and_never_prints_the_body_or_another_tasks_notes() {
    use acedia_core::Workspace;
    use serde_json::json;
    let root = tempfile::tempdir().unwrap();
    let home = root.path();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_acedia"))
            .env("ACEDIA_HOME", home)
            .env("ACEDIA_LLM_CONFIG", home.join("unused.toml"))
            .env("ACEDIA_UI_LAYOUT", home.join("unused.json"))
            .arg("--home")
            .arg(home)
            .arg("task")
            .args(args)
            .output()
            .unwrap()
    };
    assert!(run(&["list"]).status.success());
    let db = Database::open(home.join("acedia.db"))
        .unwrap()
        .with_workspace_key(SecretBox::load_existing(&home.join("keys")).unwrap());
    let mut ws = Workspace::demo();
    let task = *ws.tasks.keys().next().unwrap();
    let mut other = ws.tasks[&task].clone();
    let foreign = Id::new_v4();
    other.id = foreign;
    ws.tasks.insert(foreign, other);
    let node = Id::new_v4();
    let id = Id::new_v4();
    let body = format!(
        "Private-start\n```text\n{}\n```\nPrivate-end",
        "ä".repeat(5000)
    );
    ws.findings.insert(id,serde_json::from_value(json!({
        "id":id,"node_id":node,"task_id":task,"title":"local","class":"note",
        "severity":"info","confidence":0.3,"poe":1,"status":"fixed","verification_note":"",
        "quotes":[],"asset_ids":[],"evidence_ids":[],"original_evidence_preserved":true,
        "evidence_version":1,"report_evidence_version":-1,"report":body,"report_quotes":["Private-claim"]
    })).unwrap());
    ws.activity(Some(task), "operator", "fixture", "task only");
    ws.activity(Some(foreign), "operator", "fixture", "other task");
    let revision = db.save_workspace("local", &ws).unwrap();
    let audit = db.audit_events(None).unwrap();
    let report = |task: Id, finding: Id, ok: bool| {
        let output = run(&[
            "report",
            &task.to_string(),
            "--finding",
            &finding.to_string(),
        ]);
        let out = String::from_utf8(output.stdout).unwrap();
        let err = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.success(), ok, "{err}");
        assert!(!format!("{out}{err}").to_lowercase().contains("private-"));
        if !ok {
            assert!(out.is_empty());
        }
        out
    };
    report(foreign, id, false);
    report(task, node, false);
    report(task, Id::nil(), false);
    assert!(!home.join("reports").exists());
    let path = format!("reports/finding-{id}.md");
    assert_eq!(report(task, id, true), format!("exported {path}\n"));
    let full = fs::read_to_string(home.join(&path)).unwrap();
    assert!(full.contains(&body) && full.contains("## detailed report"));
    assert!(
        !full.contains("truncated") && !full.contains("task only") && !full.contains("other task")
    );
    assert!(!full.contains("Private-claim"));
    assert_eq!(
        fs::metadata(home.join(&path)).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let task_output = run(&["report", &task.to_string()]);
    assert!(task_output.status.success());
    assert_eq!(
        task_output.stdout,
        format!("exported reports/{task}.md\n").as_bytes()
    );
    let short = fs::read_to_string(home.join(format!("reports/{task}.md"))).unwrap();
    assert!(
        short.contains("Private-start")
            && short.contains("task only")
            && short.contains("truncated at 8 kib")
    );
    assert!(
        !short.contains("Private-end")
            && !short.contains("Private-claim")
            && !short.contains("other task")
    );
    for doc in [&short, &full] {
        assert_eq!(doc.matches("the evidence has changed").count(), 1);
    }
    fs::hard_link(home.join(&path), home.join("link")).unwrap();
    report(task, id, false);
    assert_eq!(fs::read_to_string(home.join(&path)).unwrap(), full);
    assert_eq!(
        db.load_workspace_at("local").unwrap().unwrap(),
        (revision, ws)
    );
    assert_eq!(db.audit_events(None).unwrap(), audit);
    assert!(db.verify_audit().unwrap());
}

#[test]
fn task_report_publishes_only_the_selected_saved_task_without_printing_private_text() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path();
    let run = |args: &[&str], success: bool| {
        let output = Command::new(env!("CARGO_BIN_EXE_acedia"))
            .env("ACEDIA_HOME", home)
            .env("ACEDIA_LLM_CONFIG", home.join("unused.toml"))
            .env("ACEDIA_UI_LAYOUT", home.join("unused.json"))
            .arg("--home")
            .arg(home)
            .arg("task")
            .args(args)
            .output()
            .unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.success(), success, "{stdout} {stderr}");
        assert!(!stdout.contains("private note") && !stderr.contains("private note"));
        if !success {
            assert!(stdout.is_empty());
        }
        stdout
    };
    let create = || {
        run(
            &[
                "new",
                "--title",
                "same title",
                "--company",
                "fixture",
                "--allow",
                "localhost",
                "--authorized",
            ],
            true,
        )
        .trim()
        .strip_prefix("created task ")
        .unwrap()
        .parse::<Id>()
        .unwrap()
    };
    let task = create();
    let other = create();
    let db = Database::open(home.join("acedia.db"))
        .unwrap()
        .with_workspace_key(SecretBox::load_existing(&home.join("keys")).unwrap());
    let (version, mut ws) = db.load_workspace_at("local").unwrap().unwrap();
    ws.activity(Some(task), "operator", "fixture", "first private note");
    ws.activity(Some(other), "operator", "fixture", "second private note");
    db.save_workspace_at("local", &ws, version, "operator", "fixture")
        .unwrap();
    let id = task.to_string();
    run(&["pause", &id], true);
    let before = db.load_workspace_at("local").unwrap().unwrap();
    assert_eq!(before.1.tasks[&task].phase, TaskPhase::Paused);
    assert_eq!(before.1.tasks[&other].phase, TaskPhase::Ready);
    let audit = db.audit_events(None).unwrap();
    run(&["report", &Id::new_v4().to_string()], false);
    assert!(!home.join("reports").exists());
    assert_eq!(
        run(&["report", &id], true),
        format!("exported reports/{id}.md\n")
    );
    let directory = home.join("reports");
    let report = directory.join(format!("{id}.md"));
    assert_eq!(
        fs::metadata(&report).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let text = fs::read_to_string(&report).unwrap();
    assert!(text.contains("first private note") && text.contains("task_paused"));
    assert!(!text.contains("second private note"));
    assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
    fs::hard_link(&report, home.join("other")).unwrap();
    run(&["report", &id], false);
    assert_eq!(fs::read_to_string(&report).unwrap(), text);
    assert_eq!(db.load_workspace_at("local").unwrap().unwrap(), before);
    assert_eq!(db.audit_events(None).unwrap(), audit);
    assert!(db.verify_audit().unwrap());
    assert!(!home.join("unused.toml").exists() && !home.join("unused.json").exists());
}
