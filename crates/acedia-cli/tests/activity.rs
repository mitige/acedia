#![forbid(unsafe_code)]

use acedia_core::{Database, Id, SecretBox, ToolEvent};
use serde_json::{Value, json};
use std::process::Command;

#[test]
fn offline_activity_pages_never_need_keys_providers_or_tool_detail() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path();
    let task = Id::new_v4();
    let intent = Id::new_v4();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_acedia"))
            .arg("--home")
            .arg(home)
            .arg("activity")
            .arg(task.to_string())
            .args(args)
            .output()
            .unwrap()
    };
    assert!(!run(&[]).status.success());
    assert_eq!(std::fs::read_dir(home).unwrap().count(), 0);
    let db = Database::open(home.join("acedia.db"))
        .unwrap()
        .with_workspace_key(SecretBox::generate());
    for (owner, worker) in [
        (task, "planner"),
        (Id::new_v4(), "foreign"),
        (task, "worker"),
        (task, "planner"),
    ] {
        db.append_tool_event(
            ToolEvent {
                id: Id::new_v4(),
                task_id: owner,
                intent_id: Some(intent),
                worker: worker.into(),
                sequence: 0,
                tool: "list_goals".into(),
                input: json!({"value":"private-input"}),
                output: "private-output".into(),
                success: true,
                created_at: 1,
            },
            "fixture",
            1,
        )
        .unwrap();
    }
    let page = |args: &[&str]| {
        let output = run(args);
        assert!(output.status.success(), "{output:?}");
        assert!(output.stderr.is_empty());
        let content = String::from_utf8(output.stdout).unwrap();
        assert!(!content.contains("private") && !content.contains("foreign"));
        serde_json::from_str::<Value>(&content).unwrap()
    };
    let last = page(&["--limit", "2"]);
    assert_eq!(last["has_more"], true);
    assert_eq!(last["entries"][0]["cursor"], 3);
    assert_eq!(last["entries"][1]["cursor"], 4);
    assert_eq!(
        page(&["--before", "3"])["entries"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let rest = page(&[
        "--after",
        "1",
        "--intent",
        &intent.to_string(),
        "--worker",
        "planner",
    ]);
    assert_eq!(rest["entries"].as_array().unwrap().len(), 1);
    assert_eq!(rest["entries"][0]["sequence"], 2);
    assert_eq!(rest["has_more"], false);
    assert!(!run(&["--before", "4", "--after", "2"]).status.success());
    assert!(!run(&["--after", &u64::MAX.to_string()]).status.success());
    assert!(db.verify_audit().unwrap());
    assert_eq!(db.audit_events(None).unwrap().len(), 4);
    for path in ["keys", "evidence", "captures", "run", "ca"] {
        assert!(!home.join(path).exists());
    }
}
