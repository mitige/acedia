#![forbid(unsafe_code)]
//! the operator actions the desktop forms use, through the same runtime by
//! the cli: a task with targets and an objective, a typed intent, an allow
//! rule, and the two settings a scanner needs. no provider is configured.

use acedia_core::{Database, NodeKind, SecretBox};
use std::path::PathBuf;
use std::process::Command;

#[test]
fn cli_creates_a_targeted_task_and_manages_its_intents_scope_and_settings() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path();
    let run = |args: &[&str], success: bool| -> String {
        let output = Command::new(env!("CARGO_BIN_EXE_acedia"))
            .env("ACEDIA_HOME", home)
            .env("ACEDIA_LLM_CONFIG", home.join("fixture.toml"))
            .arg("--home")
            .arg(home)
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
        stdout
    };
    let task = |args: &[&str], success: bool| {
        run(&[std::slice::from_ref(&"task"), args].concat(), success)
    };
    let settings = |args: &[&str], success: bool| {
        run(&[std::slice::from_ref(&"settings"), args].concat(), success)
    };
    let stored = || {
        Database::open(home.join("acedia.db"))
            .unwrap()
            .with_workspace_key(SecretBox::load_existing(&home.join("keys")).unwrap())
    };

    // a url, a port and a credentials prefix are not host rules.
    for rule in [
        "https://127.0.0.1/",
        "127.0.0.1:8443",
        "user:pass@127.0.0.1",
        "*",
    ] {
        task(
            &[
                "new",
                "--title",
                "wrong",
                "--company",
                "fixture",
                "--allow",
                rule,
                "--authorized",
            ],
            false,
        );
    }
    let created = task(
        &[
            "new",
            "--title",
            "review the loopback service",
            "--company",
            "Loopback Lab",
            "--allow",
            "127.0.0.1",
            "--allow",
            "*.example.test",
            "--allow",
            "127.0.0.1",
            "--authorized",
            "--objective",
            "prove what the service exposes",
        ],
        true,
    );
    let id = created
        .trim()
        .strip_prefix("created task ")
        .unwrap()
        .parse()
        .unwrap();
    let workspace = stored().load_workspace("local").unwrap().unwrap();
    let row = &workspace.tasks[&id];
    assert!(row.authorized);
    let scope: Vec<_> = row.scope.iter().map(|rule| rule.pattern.clone()).collect();
    assert_eq!(scope, ["127.0.0.1", "*.example.test"]);
    assert_eq!(row.budget.max_tokens, 2_000_000);
    let goals: Vec<_> = workspace
        .nodes
        .values()
        .filter(|node| node.task_id == id && node.kind == NodeKind::Goal)
        .map(|node| node.title.as_str())
        .collect();
    assert_eq!(goals, ["prove what the service exposes"]);
    assert!(
        workspace
            .assets
            .values()
            .any(|asset| asset.value == "127.0.0.1" && asset.company_id == row.company_id)
    );
    assert!(
        workspace
            .nodes
            .values()
            .all(|node| node.kind != NodeKind::Intent)
    );
    assert_eq!(workspace.companies.len(), 1);

    // an operator direction keeps its text.
    task(
        &[
            "intent",
            &id.to_string(),
            "--summary",
            "probe the login form",
            "--details",
            "request http://127.0.0.1/login and record the status line",
        ],
        true,
    );
    task(
        &[
            "intent",
            &id.to_string(),
            "--summary",
            "probe the login form",
        ],
        false,
    );
    // an open direction can be held back, resumed and cancelled.
    let queued = task(
        &[
            "intent",
            &id.to_string(),
            "--summary",
            "a second direction",
            "--details",
            "look again",
        ],
        true,
    );
    let direction = queued
        .trim()
        .strip_prefix("queued intent ")
        .and_then(|rest| rest.split(' ').next())
        .unwrap()
        .parse::<uuid::Uuid>()
        .unwrap();
    task(
        &["direction", &id.to_string(), &direction.to_string()],
        false,
    );
    task(
        &[
            "direction",
            &id.to_string(),
            &direction.to_string(),
            "--pause",
            "--cancel",
        ],
        false,
    );
    let direction_state =
        || stored().load_workspace("local").unwrap().unwrap().nodes[&direction].status;
    for (flag, expected) in [
        ("--pause", acedia_core::NodeStatus::Paused),
        ("--resume", acedia_core::NodeStatus::Queued),
        ("--cancel", acedia_core::NodeStatus::Cancelled),
    ] {
        task(
            &["direction", &id.to_string(), &direction.to_string(), flag],
            true,
        );
        assert_eq!(direction_state(), expected, "{flag}");
    }
    task(
        &[
            "direction",
            &id.to_string(),
            &direction.to_string(),
            "--resume",
        ],
        false,
    );
    let workspace = stored().load_workspace("local").unwrap().unwrap();
    let intents: Vec<_> = workspace
        .nodes
        .values()
        .filter(|node| node.kind == NodeKind::Intent)
        .collect();
    // the typed direction, and the second one that was cancelled above.
    assert_eq!(intents.len(), 2);
    let typed = intents
        .iter()
        .find(|node| node.title == "probe the login form")
        .expect("the typed direction is kept with its text");
    assert_eq!(
        typed.body,
        "request http://127.0.0.1/login and record the status line"
    );
    assert!(intents.iter().any(|node| node.title == "a second direction"
        && node.status == acedia_core::NodeStatus::Cancelled));

    // a typed allow rule holds literal words, and a program that may never
    // be allowed is refused with its reason.
    task(&["allow", "sudo"], false);
    task(&["allow", "git", "log"], false);
    task(&["allow", "-c"], false);
    task(&["allow", "a;b"], false);
    task(&["allow", "uniq", "-c"], false);
    task(&["allow", "uniq"], true);
    task(&["allow", "uniq"], true);
    let rules = task(&["rules"], true);
    assert!(rules.contains("uniq"), "{rules}");
    assert_eq!(rules.lines().count(), 1, "{rules}");

    // a conversation needs a model profile. without one the message is
    // refused before any request, and nothing is sent to a provider.
    task(&["chat", &id.to_string(), "--text", ""], false);
    task(
        &["chat", &id.to_string(), "--text", "where does this stand?"],
        false,
    );
    let workspace = stored().load_workspace("local").unwrap().unwrap();
    assert_eq!(
        workspace
            .conversation_of(id)
            .iter()
            .map(|message| message.role)
            .collect::<Vec<_>>(),
        [acedia_core::model::ConversationRole::Operator]
    );
    assert!(
        workspace
            .activities
            .iter()
            .any(|activity| activity.event == "chat_turn")
    );

    // a scope rule extends one task and nothing else.
    task(&["scope", &id.to_string(), "--pattern", "10.9.9.9"], true);
    task(
        &["scope", &id.to_string(), "--pattern", "cidr:0.0.0.0/0"],
        false,
    );
    task(
        &["scope", &id.to_string(), "--pattern", "https://10.9.9.9/"],
        false,
    );
    let workspace = stored().load_workspace("local").unwrap().unwrap();
    let scope: Vec<_> = workspace.tasks[&id]
        .scope
        .iter()
        .map(|rule| rule.pattern.as_str())
        .collect();
    assert_eq!(scope, ["127.0.0.1", "*.example.test", "10.9.9.9"]);
    assert!(
        workspace
            .companies
            .values()
            .all(|company| company.scope.is_empty())
    );

    // a deny rule stops a host, and removing it is a separate explicit step.
    task(
        &["scope", &id.to_string(), "--pattern", "10.9.9.9", "--deny"],
        true,
    );
    // the rule and its decision are both named. removing the deny rule
    // leaves the allow rule, and a second removal of it is refused.
    task(
        &[
            "scope",
            &id.to_string(),
            "--pattern",
            "10.9.9.9",
            "--deny",
            "--remove",
        ],
        true,
    );
    task(
        &[
            "scope",
            &id.to_string(),
            "--pattern",
            "10.9.9.9",
            "--deny",
            "--remove",
        ],
        false,
    );
    let workspace = stored().load_workspace("local").unwrap().unwrap();
    let scope: Vec<_> = workspace.tasks[&id]
        .scope
        .iter()
        .map(|rule| rule.pattern.as_str())
        .collect();
    assert_eq!(scope, ["127.0.0.1", "*.example.test", "10.9.9.9"]);
    // the budget is bounded and applies to the named task.
    task(
        &[
            "budget",
            &id.to_string(),
            "--tokens",
            "0",
            "--turns",
            "1000",
        ],
        false,
    );
    task(
        &[
            "budget",
            &id.to_string(),
            "--tokens",
            "500000",
            "--turns",
            "99",
        ],
        false,
    );
    task(
        &[
            "budget",
            &id.to_string(),
            "--tokens",
            "500000",
            "--turns",
            "1000",
        ],
        true,
    );
    let workspace = stored().load_workspace("local").unwrap().unwrap();
    assert_eq!(workspace.tasks[&id].budget.max_tokens, 500_000);
    assert_eq!(workspace.tasks[&id].budget.max_turns, 1_000);

    // a goal can be added to an existing task. a task that is not settled
    // cannot be reopened.
    task(&["goal", &id.to_string(), "--text", ""], false);
    task(
        &["goal", &id.to_string(), "--text", "prove the second claim"],
        true,
    );
    let workspace = stored().load_workspace("local").unwrap().unwrap();
    assert!(
        workspace
            .nodes
            .values()
            .any(|node| { node.task_id == id && node.title == "prove the second claim" })
    );
    task(&["reopen", &id.to_string()], false);

    // a chain names saved profiles. a profile a task names is not deleted.
    let llm =
        |args: &[&str], success: bool| run(&[std::slice::from_ref(&"llm"), args].concat(), success);
    llm(
        &[
            "add",
            "--id",
            "spare",
            "--provider",
            "ollama",
            "--model",
            "local-model",
            "--base-url",
            "http://127.0.0.1:11434",
        ],
        true,
    );
    task(
        &[
            "models",
            &id.to_string(),
            "--profile",
            "spare",
            "--profile",
            "missing",
        ],
        false,
    );
    task(
        &["models", &id.to_string(), "--profile", "spare", "--rotate"],
        true,
    );
    llm(&["remove", "spare"], false);
    let workspace = stored().load_workspace("local").unwrap().unwrap();
    assert_eq!(workspace.tasks[&id].llm_profile_ids, ["spare"]);
    assert!(workspace.tasks[&id].llm_rotate);
    task(&["models", &id.to_string()], true);
    llm(&["remove", "spare"], true);
    llm(&["remove", "spare"], false);
    assert!(stored().list_json("llm_profiles").unwrap().is_empty());

    // settings fail closed and are reloaded from this home.
    assert!(settings(&["show"], true).contains("disabled"));
    assert!(settings(&["show"], true).contains("not configured"));
    settings(
        &["nuclei", "--program", "nuclei", "--templates", "templates"],
        false,
    );
    settings(&["nuclei", "--program", "/nonexistent/nuclei"], false);
    let program = home.join("nuclei-fixture");
    std::fs::write(&program, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::create_dir(home.join("templates")).unwrap();
    settings(
        &[
            "nuclei",
            "--program",
            program.to_str().unwrap(),
            "--templates",
            home.join("templates").to_str().unwrap(),
        ],
        true,
    );
    settings(&["execution", "--local-development"], true);
    let shown = settings(&["show"], true);
    assert!(
        shown.contains("local_development") && shown.contains("nuclei-fixture"),
        "{shown}"
    );
    settings(&["execution"], true);
    assert!(settings(&["show"], true).contains("disabled"));
    settings(&["nuclei", "--clear"], true);
    assert!(settings(&["show"], true).contains("not configured"));
    let audits = stored().audit_events(None).unwrap();
    for event in [
        "task_created",
        "intent_queued",
        "task_scope_changed",
        "task_budget_changed",
        "nuclei_configured",
        "execution_backend_selected",
    ] {
        assert!(audits.iter().any(|record| record.event == event), "{event}");
    }
    assert!(stored().verify_audit().unwrap());
    let _: PathBuf = home.to_path_buf();
}

#[test]
fn cli_sets_the_breaker_policy_and_lists_the_priority_of_a_profile() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path();
    let run = |args: &[&str], success: bool| -> String {
        let output = Command::new(env!("CARGO_BIN_EXE_acedia"))
            .env("ACEDIA_HOME", home)
            .env("ACEDIA_LLM_CONFIG", home.join("fixture.toml"))
            .arg("--home")
            .arg(home)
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
        stdout
    };
    let settings = |args: &[&str], success: bool| {
        run(&[std::slice::from_ref(&"settings"), args].concat(), success)
    };
    let llm =
        |args: &[&str], success: bool| run(&[std::slice::from_ref(&"llm"), args].concat(), success);
    // the default policy is the ladder and three transient failures.
    let shown = settings(&["show"], true);
    assert!(
        shown.contains("breakers\tsoft trip 3 (default)\tcooldown 1m, 5m, 30m"),
        "{shown}"
    );
    // a setting is stored, reloaded from this home and shown again.
    settings(
        &["breakers", "--soft-trip", "1", "--cooldown-secs", "10"],
        true,
    );
    let shown = settings(&["show"], true);
    assert!(
        shown.contains("breakers\tsoft trip 1\tcooldown 10s"),
        "{shown}"
    );
    // an omitted option keeps the stored value.
    settings(&["breakers", "--soft-trip", "0"], true);
    assert!(settings(&["show"], true).contains("cooldown 10s"));
    settings(&["breakers", "--cooldown-secs", "0"], false);
    settings(&["breakers", "--soft-trip", "-5"], false);
    settings(&["breakers", "--soft-trip", "101"], false);
    // a breaker can be closed only for a profile that exists.
    llm(&["recover", "missing"], false);
    // a profile carries a priority and a context window.
    llm(
        &[
            "add",
            "--id",
            "ranked",
            "--provider",
            "ollama",
            "--model",
            "local-model",
            "--base-url",
            "http://127.0.0.1:11434",
            "--priority",
            "5",
            "--context-window",
            "200000",
        ],
        true,
    );
    let shown = llm(&["list"], true);
    assert!(
        shown.contains("ranked\tollama\tlocal-model\thttp://127.0.0.1:11434\t5\t200000\tkeyless"),
        "{shown}"
    );
    llm(&["recover", "ranked"], true);
}

/// a loopback listener that answers each connection and keeps what it
/// received.
fn echo_listener() -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let received = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = received.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                return;
            };
            let mut buffer = Vec::new();
            let mut chunk = [0_u8; 4096];
            while let Ok(read) = stream.read(&mut chunk) {
                if read == 0 {
                    break;
                }
                buffer.extend_from_slice(&chunk[..read]);
                let head = String::from_utf8_lossy(&buffer).to_lowercase();
                if let Some(position) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
                    let length = head
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length:"))
                        .map_or(0, |value| value.trim().parse::<usize>().unwrap_or(0));
                    if buffer.len() >= position + 4 + length {
                        break;
                    }
                }
            }
            sink.lock()
                .unwrap()
                .push(String::from_utf8_lossy(&buffer).into_owned());
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        }
    });
    (address, received)
}

#[test]
fn cli_replays_a_recorded_exchange_as_edited_or_as_it_was() {
    use acedia_runtime::{CapturedBody, Exchange};
    let root = tempfile::tempdir().unwrap();
    let home = root.path();
    let run = |args: &[&str], success: bool| -> String {
        let output = Command::new(env!("CARGO_BIN_EXE_acedia"))
            .env("ACEDIA_HOME", home)
            .env("ACEDIA_LLM_CONFIG", home.join("fixture.toml"))
            .arg("--home")
            .arg(home)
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
        stdout
    };
    let task = |args: &[&str], success: bool| {
        run(&[std::slice::from_ref(&"task"), args].concat(), success)
    };
    let created = task(
        &[
            "new",
            "--title",
            "replay the loopback fixture",
            "--company",
            "Loopback Lab",
            "--allow",
            "127.0.0.1",
            "--authorized",
        ],
        true,
    );
    let task_id: acedia_core::Id = created
        .trim()
        .strip_prefix("created task ")
        .unwrap()
        .parse()
        .unwrap();
    // a recorded exchange of that task, answered by a local listener.
    let (address, received) = echo_listener();
    let stored = {
        let transport = std::sync::Arc::new(acedia_llm::MockTransport::default());
        let app = acedia_runtime::AppRuntime::open_with(home, transport).unwrap();
        let exchange = Exchange {
            id: acedia_core::Id::new_v4(),
            task_id: Some(task_id),
            session_id: None,
            source: "fixture".into(),
            created_at: 1,
            method: "GET".into(),
            url: format!("http://{address}/one"),
            request_headers: vec![("Host".into(), address.clone())],
            request_body: CapturedBody::new(Vec::new()),
            response_status: Some(200),
            response_headers: Vec::new(),
            response_body: CapturedBody::new(b"first".to_vec()),
            duration_ms: 1,
            parent_id: None,
            labels: Default::default(),
            sequence: 0,
        };
        app.runtime()
            .traffic
            .as_ref()
            .unwrap()
            .insert(exchange.clone())
            .unwrap();
        exchange
    };
    let id = stored.id.to_string();
    // as edited.
    let out = task(
        &[
            "replay",
            &id,
            "--method",
            "POST",
            "--header",
            "X-Edited: yes",
            "--body",
            "{}",
        ],
        true,
    );
    assert!(
        out.starts_with("replayed ") && out.contains("status 200"),
        "{out}"
    );
    // as it was recorded.
    let out = task(&["replay", &id], true);
    assert!(out.contains("status 200"), "{out}");
    {
        let sent = received.lock().unwrap();
        assert!(sent[0].starts_with("POST /one HTTP/1.1"), "{}", sent[0]);
        assert!(
            sent[0].to_lowercase().contains("x-edited: yes"),
            "{}",
            sent[0]
        );
        assert!(sent[0].ends_with("{}"), "{}", sent[0]);
        assert!(sent[1].starts_with("GET /one HTTP/1.1"), "{}", sent[1]);
    }
    // each of these is refused before any connection is opened.
    task(&["replay", &id, "--apply-rules"], false);
    task(&["replay", &acedia_core::Id::new_v4().to_string()], false);
    task(&["replay", &id, "--header", "no colon"], false);
    task(
        &["replay", &id, "--url", "http://replay-fixture.invalid/"],
        false,
    );
    task(&["replay", "not-an-id"], false);
    assert_eq!(received.lock().unwrap().len(), 2);
    // both replays are stored under the exchange they came from, with an audit row each.
    let transport = std::sync::Arc::new(acedia_llm::MockTransport::default());
    let app = acedia_runtime::AppRuntime::open_with(home, transport).unwrap();
    let replays: Vec<_> = app
        .runtime()
        .traffic
        .as_ref()
        .unwrap()
        .list()
        .into_iter()
        .filter(|exchange| exchange.parent_id == Some(stored.id) && exchange.source == "replay")
        .collect();
    assert_eq!(replays.len(), 2);
    let events: Vec<String> = app
        .database()
        .audit_events(None)
        .unwrap()
        .into_iter()
        .map(|record| record.event)
        .collect();
    assert_eq!(
        events
            .iter()
            .filter(|event| *event == "traffic_replayed")
            .count(),
        2
    );
}

#[test]
fn cli_shows_the_outcome_of_a_settled_task_with_its_lessons() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path();
    let run = |args: &[&str], success: bool| -> String {
        let output = Command::new(env!("CARGO_BIN_EXE_acedia"))
            .env("ACEDIA_HOME", home)
            .env("ACEDIA_LLM_CONFIG", home.join("fixture.toml"))
            .arg("--home")
            .arg(home)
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
        stdout
    };
    let task = |args: &[&str], success: bool| {
        run(&[std::slice::from_ref(&"task"), args].concat(), success)
    };
    let created = task(
        &[
            "new",
            "--title",
            "a settled fixture",
            "--company",
            "Loopback Lab",
            "--allow",
            "127.0.0.1",
            "--authorized",
        ],
        true,
    );
    let task_id: acedia_core::Id = created
        .trim()
        .strip_prefix("created task ")
        .unwrap()
        .parse()
        .unwrap();
    // a task that has not settled has no outcome to show.
    task(&["outcome", &task_id.to_string()], false);
    task(&["outcome", &acedia_core::Id::new_v4().to_string()], false);
    // the engine settles the task in another process of the same home.
    {
        let transport = std::sync::Arc::new(acedia_llm::MockTransport::default());
        let app = acedia_runtime::AppRuntime::open_with(home, transport).unwrap();
        let mut workspace = app.workspace.write();
        workspace.tasks.get_mut(&task_id).unwrap().phase = acedia_core::TaskPhase::Done;
        workspace.outcomes.push(acedia_core::TaskOutcome {
            id: acedia_core::Id::new_v4(),
            task_id,
            phase: acedia_core::TaskPhase::Done,
            reason: "all 1 goals met".into(),
            goals_met: 1,
            goals_open: 0,
            directions_done: 1,
            directions_failed: 0,
            directions_cancelled: 0,
            findings: 1,
            findings_verified: 1,
            facts: 2,
            tokens: 900,
            turns: 6,
            closing: acedia_core::ClosingNote {
                summary: "the loopback service exposed one route".into(),
                lessons: vec!["the status route answers without a session".into()],
            },
            at: 0,
        });
        drop(workspace);
        app.save("operator", "fixture").unwrap();
    }
    let shown = task(&["outcome", &task_id.to_string()], true);
    assert!(
        shown.starts_with("all 1 goals met. goals 1 met, 0 open."),
        "{shown}"
    );
    assert!(shown.contains("spent 900 tokens in 6 turns"), "{shown}");
    assert!(
        shown.contains("closing summary: the loopback service exposed one route"),
        "{shown}"
    );
    assert!(
        shown.contains("lesson: the status route answers without a session"),
        "{shown}"
    );
}

#[test]
fn cli_searches_assets_with_an_expression() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path();
    let run = |args: &[&str], success: bool| -> String {
        let output = Command::new(env!("CARGO_BIN_EXE_acedia"))
            .env("ACEDIA_HOME", home)
            .env("ACEDIA_LLM_CONFIG", home.join("fixture.toml"))
            .arg("--home")
            .arg(home)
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
        stdout
    };
    let created = run(
        &[
            "task",
            "new",
            "--title",
            "asset search fixture",
            "--company",
            "Loopback Lab",
            "--allow",
            "127.0.0.1",
            "--authorized",
        ],
        true,
    );
    let task_id: acedia_core::Id = created
        .trim()
        .strip_prefix("created task ")
        .unwrap()
        .parse()
        .unwrap();
    let task = task_id.to_string();
    {
        let transport = std::sync::Arc::new(acedia_llm::MockTransport::default());
        let app = acedia_runtime::AppRuntime::open_with(home, transport).unwrap();
        let company = app.workspace.read().tasks[&task_id].company_id;
        let mut workspace = app.workspace.write();
        let mut domain = acedia_core::model::Asset::new(
            company,
            acedia_core::AssetKind::Subdomain,
            "app.fixture.test",
            None,
        );
        domain.attributes.insert("port".into(), "8443".into());
        workspace.insert_asset(domain);
        workspace.insert_asset(acedia_core::model::Asset::new(
            company,
            acedia_core::AssetKind::Ip,
            "127.0.0.9",
            None,
        ));
        drop(workspace);
        app.save("operator", "fixture").unwrap();
    }
    // an expression narrows the assets of the task's company.
    let out = run(&["assets", "search", "port>8000", "--task", &task], true);
    assert_eq!(out, "subdomain\tapp.fixture.test\tport=8443\n");
    let out = run(&["assets", "search", "127 or port", "--task", &task], true);
    // a bare word searches the values: both addresses carry it. the word
    // "port" matches no value, because an attribute's name is not its text.
    assert_eq!(out, "ip\t127.0.0.1\t\nip\t127.0.0.9\t\n");
    // the kind is a separate filter.
    let out = run(
        &[
            "assets",
            "search",
            "fixture or 127",
            "--task",
            &task,
            "--kind",
            "ip",
        ],
        true,
    );
    // the allow rule of the task added an address asset of its own.
    assert_eq!(out, "ip\t127.0.0.1\t\nip\t127.0.0.9\t\n");
    // an expression that breaks a rule is refused with its reason.
    let refused = std::process::Command::new(env!("CARGO_BIN_EXE_acedia"))
        .arg("--home")
        .arg(home)
        .args(["assets", "search", "domain=app and", "--task", &task])
        .output()
        .unwrap();
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("incomplete"));
    let refused = std::process::Command::new(env!("CARGO_BIN_EXE_acedia"))
        .arg("--home")
        .arg(home)
        .args([
            "assets", "search", "port", "--task", &task, "--kind", "server",
        ])
        .output()
        .unwrap();
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("unknown asset type"));
}

#[test]
fn cli_shows_what_each_model_call_sent_by_size_and_can_stop_measuring() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path();
    let run = |args: &[&str], success: bool| -> String {
        let output = Command::new(env!("CARGO_BIN_EXE_acedia"))
            .env("ACEDIA_HOME", home)
            .env("ACEDIA_LLM_CONFIG", home.join("fixture.toml"))
            .arg("--home")
            .arg(home)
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
        stdout
    };
    let settings = |args: &[&str], success: bool| {
        run(&[std::slice::from_ref(&"settings"), args].concat(), success)
    };
    // measurement is on by default, and nothing was measured yet.
    assert!(settings(&["show"], true).contains("telemetry\ton"));
    let shown = run(&["llm", "context"], true);
    assert!(shown.starts_with("calls 0 (0 failed)."), "{shown}");
    // two calls were measured: one that succeeded and one that failed.
    {
        let database = acedia_core::Database::open(home.join("acedia.db")).unwrap();
        let mut sample = serde_json::json!({
            "at": 1700000000, "chain_id": "task", "task_id": null, "role": "planner",
            "profile_id": "lore", "model": "fixture model",
            "tool_count": 2, "message_count": 3, "system_static_bytes": 400,
            "system_dynamic_bytes": 100, "tools_bytes": 200,
            "messages_user_bytes": 300, "messages_assistant_bytes": 50,
            "messages_other_bytes": 20, "tool_result_bytes": 0,
            "last_message_bytes": 300, "input_tokens": 100, "output_tokens": 10,
            "cache_read_tokens": 300, "cache_write_tokens": 0, "success": true
        });
        database
            .put_json(
                "llm_context",
                "0000001700000-00000000000000000000000000000000",
                &sample,
            )
            .unwrap();
        sample["at"] = serde_json::json!(1700000001);
        sample["success"] = serde_json::json!(false);
        sample["input_tokens"] = serde_json::json!(0);
        sample["cache_read_tokens"] = serde_json::json!(0);
        database
            .put_json(
                "llm_context",
                "0000001700001-00000000000000000000000000000000",
                &sample,
            )
            .unwrap();
    }
    let shown = run(&["llm", "context"], true);
    assert!(
        shown.starts_with(
            "calls 2 (1 failed). system 800 bytes static and 200 bytes naming the task. tools 400 bytes. messages 740 bytes, of which tool results 0 bytes. input 100 tokens, output 20 tokens. cache read 300 tokens (75% of the prompt), cache written 0 tokens"
        ),
        "{shown}"
    );
    // the newest row comes first, and a row holds no text.
    let rows: Vec<&str> = shown.lines().skip(1).collect();
    assert_eq!(rows.len(), 2);
    assert!(rows[0].starts_with("at 1700000001\tplanner\tlore\tfixture model\tmessages 3\tsystem 400/100\ttools 200\tlast 300\tin 0\tout 10\tcache 0\tfailed"), "{rows:?}");
    assert!(
        rows[1].ends_with("in 100\tout 10\tcache 300\tok"),
        "{rows:?}"
    );
    assert!(
        run(&["llm", "context", "--limit", "1"], true)
            .lines()
            .count()
            == 2
    );
    // measurement can be switched off, and the choice is shown and kept.
    settings(&["telemetry", "--off"], true);
    assert!(settings(&["show"], true).contains("telemetry\toff"));
    assert!(run(&["llm", "context"], true).contains("measurement is off"));
    settings(&["telemetry", "--on"], true);
    assert!(settings(&["show"], true).contains("telemetry\ton"));
    settings(&["telemetry"], false);
    settings(&["telemetry", "--on", "--off"], false);
}

#[test]
fn cli_shows_the_coverage_ledger_of_a_task() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path();
    let run = |args: &[&str], success: bool| -> String {
        let output = Command::new(env!("CARGO_BIN_EXE_acedia"))
            .env("ACEDIA_HOME", home)
            .env("ACEDIA_LLM_CONFIG", home.join("fixture.toml"))
            .arg("--home")
            .arg(home)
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
        stdout
    };
    let task = |args: &[&str], success: bool| {
        run(&[std::slice::from_ref(&"task"), args].concat(), success)
    };
    let created = task(
        &[
            "new",
            "--title",
            "coverage fixture",
            "--company",
            "Loopback Lab",
            "--allow",
            "127.0.0.1",
            "--allow",
            "app.fixture.test",
            "--authorized",
        ],
        true,
    );
    let task_id: acedia_core::Id = created
        .trim()
        .strip_prefix("created task ")
        .unwrap()
        .parse()
        .unwrap();
    let id = task_id.to_string();
    // a task that is running has examined nothing.
    let shown = task(&["coverage", &id], true);
    assert!(
        shown.starts_with("coverage: 0 of 2 assets examined, 2 open, run in_progress"),
        "{shown}"
    );
    assert!(shown.contains("incomplete scan (in progress)"), "{shown}");
    assert!(shown.contains("verdicts: none") && shown.contains("findings: 0"));
    assert_eq!(shown.matches("unrecorded_asset").count(), 2, "{shown}");
    assert!(shown.contains("unrecorded_asset\t127.0.0.1"), "{shown}");
    assert!(
        shown.contains("unrecorded_asset\tapp.fixture.test"),
        "{shown}"
    );
    // the engine records verdicts in another process of the same home.
    {
        let transport = std::sync::Arc::new(acedia_llm::MockTransport::default());
        let app = acedia_runtime::AppRuntime::open_with(home, transport).unwrap();
        let address = app
            .workspace
            .read()
            .assets
            .values()
            .find(|asset| asset.value == "127.0.0.1")
            .unwrap()
            .id;
        let mut workspace = app.workspace.write();
        workspace.tasks.get_mut(&task_id).unwrap().phase = acedia_core::TaskPhase::Done;
        let entry = acedia_core::model::CoverageEntry {
            id: acedia_core::Id::new_v4(),
            task_id,
            asset_id: address,
            node_id: acedia_core::Id::new_v4(),
            outcome: acedia_core::model::CoverageOutcome::NoIssueFound,
            reason: String::new(),
            evidence: "the status route answered 404".into(),
            at: 1,
        };
        workspace.coverage.insert(entry.id, entry);
        drop(workspace);
        app.save("operator", "fixture").unwrap();
    }
    let shown = task(&["coverage", &id], true);
    assert!(
        shown.starts_with("coverage: 1 of 2 assets examined, 1 open, run complete"),
        "{shown}"
    );
    assert!(shown.contains("verdicts: no_issue_found 1"), "{shown}");
    assert!(shown.contains("the run ended on its own"), "{shown}");
    assert_eq!(shown.matches("unrecorded_asset").count(), 1, "{shown}");
    assert!(!shown.contains("unrecorded_asset\t127.0.0.1"), "{shown}");
    // the task is not covered while an asset was never examined.
    assert!(!shown.contains(". covered"), "{shown}");
    task(&["coverage", &acedia_core::Id::new_v4().to_string()], false);
}

#[test]
fn cli_shows_the_target_gate_posture_and_turns_a_gate() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path();
    let run = |args: &[&str], success: bool| -> String {
        let output = Command::new(env!("CARGO_BIN_EXE_acedia"))
            .env("ACEDIA_HOME", home)
            .env("ACEDIA_LLM_CONFIG", home.join("fixture.toml"))
            .arg("--home")
            .arg(home)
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
        stdout
    };
    let task = |args: &[&str], success: bool| {
        run(&[std::slice::from_ref(&"task"), args].concat(), success)
    };
    let created = task(
        &[
            "new",
            "--title",
            "gate fixture",
            "--company",
            "Loopback Lab",
            "--allow",
            "127.0.0.1",
            "--authorized",
        ],
        true,
    );
    let task_id: acedia_core::Id = created
        .trim()
        .strip_prefix("created task ")
        .unwrap()
        .parse()
        .unwrap();
    let id = task_id.to_string();
    // a task created with a scope rule is behind the target gate.
    let shown = task(&["posture"], true);
    assert_eq!(
        shown,
        "0 unfinished tasks without a target gate. 0 unfinished tasks run in turbo\nungated unfinished 0\topt out by choice 0\tturbo unfinished 0\n"
    );
    // turning the gate off is the operator's choice, and it is counted as one.
    let shown = task(&["gate", &id, "--off"], true);
    assert!(
        shown.starts_with(&format!("target gate off for task {task_id}.")),
        "{shown}"
    );
    let shown = task(&["posture"], true);
    assert!(
        shown.starts_with(
            "1 unfinished tasks without a target gate, 1 of them by the operator's choice."
        ),
        "{shown}"
    );
    assert!(
        shown.contains("ungated unfinished 1\topt out by choice 1"),
        "{shown}"
    );
    // the gate comes back on, and the choice is no longer counted.
    task(&["gate", &id, "--on"], true);
    let shown = task(&["posture"], true);
    assert_eq!(
        shown.lines().next().unwrap(),
        "0 unfinished tasks without a target gate. 0 unfinished tasks run in turbo"
    );
    // the choice was audited each time.
    {
        let runtime = acedia_runtime::AppRuntime::open(home).unwrap();
        let events: Vec<String> = runtime
            .database()
            .audit_events(None)
            .unwrap()
            .into_iter()
            .map(|record| record.event)
            .collect();
        assert_eq!(
            events
                .iter()
                .filter(|event| *event == "target_gate_off")
                .count(),
            1
        );
        assert_eq!(
            events
                .iter()
                .filter(|event| *event == "target_gate_on")
                .count(),
            1
        );
    }
    // one direction has to be named, and only for an existing task.
    task(&["gate", &id], false);
    task(&["gate", &id, "--on", "--off"], false);
    task(
        &["gate", &acedia_core::Id::new_v4().to_string(), "--off"],
        false,
    );
}

#[test]
fn cli_switches_the_turbo_mode_of_a_task() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path();
    let run = |args: &[&str], success: bool| -> String {
        let output = Command::new(env!("CARGO_BIN_EXE_acedia"))
            .env("ACEDIA_HOME", home)
            .env("ACEDIA_LLM_CONFIG", home.join("fixture.toml"))
            .arg("--home")
            .arg(home)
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
        stdout
    };
    let task = |args: &[&str], success: bool| {
        run(&[std::slice::from_ref(&"task"), args].concat(), success)
    };
    let created = task(
        &[
            "new",
            "--title",
            "turbo fixture",
            "--company",
            "Loopback Lab",
            "--allow",
            "127.0.0.1",
            "--authorized",
        ],
        true,
    );
    let task_id: acedia_core::Id = created
        .trim()
        .strip_prefix("created task ")
        .unwrap()
        .parse()
        .unwrap();
    let id = task_id.to_string();
    assert!(task(&["posture"], true).contains("turbo unfinished 0"));
    // the mode is switched on, and the unfinished task is counted for it.
    let shown = task(&["turbo", &id, "--on"], true);
    assert!(
        shown.starts_with(&format!("turbo mode on for task {task_id}.")),
        "{shown}"
    );
    let shown = task(&["posture"], true);
    assert!(shown.contains("1 unfinished tasks run in turbo"), "{shown}");
    assert!(shown.contains("turbo unfinished 1"), "{shown}");
    // the gate of the task is not changed by the mode.
    assert!(
        shown.contains("0 unfinished tasks without a target gate."),
        "{shown}"
    );
    // the mode is switched off again.
    let shown = task(&["turbo", &id, "--off"], true);
    assert!(
        shown.starts_with(&format!("turbo mode off for task {task_id}.")),
        "{shown}"
    );
    assert!(task(&["posture"], true).contains("turbo unfinished 0"));
    {
        let runtime = acedia_runtime::AppRuntime::open(home).unwrap();
        let events: Vec<String> = runtime
            .database()
            .audit_events(None)
            .unwrap()
            .into_iter()
            .map(|record| record.event)
            .collect();
        assert_eq!(
            events.iter().filter(|event| *event == "turbo_on").count(),
            1
        );
        assert_eq!(
            events.iter().filter(|event| *event == "turbo_off").count(),
            1
        );
    }
    task(&["turbo", &id], false);
    task(&["turbo", &id, "--on", "--off"], false);
    task(
        &["turbo", &acedia_core::Id::new_v4().to_string(), "--on"],
        false,
    );
}

#[test]
fn cli_names_the_judge_and_shows_whether_one_is_named() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path();
    let run = |args: &[&str], success: bool| -> String {
        let output = Command::new(env!("CARGO_BIN_EXE_acedia"))
            .env("ACEDIA_HOME", home)
            .env("ACEDIA_LLM_CONFIG", home.join("fixture.toml"))
            .arg("--home")
            .arg(home)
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
        stdout
    };
    let settings = |args: &[&str], success: bool| {
        run(&[std::slice::from_ref(&"settings"), args].concat(), success)
    };
    // no judge is named on a fresh home.
    assert!(
        settings(&["show"], true)
            .contains("judge\tnone. a command no rule decides waits for an operator")
    );
    // the judge must be a saved profile.
    let refused = Command::new(env!("CARGO_BIN_EXE_acedia"))
        .arg("--home")
        .arg(home)
        .args(["settings", "judge", "--profile", "missing"])
        .output()
        .unwrap();
    assert!(!refused.status.success());
    // an operator saves a profile and names it.
    {
        let transport = std::sync::Arc::new(acedia_llm::MockTransport::default());
        let app = acedia_runtime::AppRuntime::open_with(home, transport).unwrap();
        let mut profile = acedia_llm::Profile::lore();
        profile.id = "judge".into();
        profile.name = "judge".into();
        app.add_desktop_profile(profile).unwrap();
    }
    assert_eq!(
        settings(&["judge", "--profile", "judge"], true),
        "judge\tjudge\n"
    );
    assert!(settings(&["show"], true).contains("judge\tjudge"));
    // it is removed again. one direction has to be named.
    assert_eq!(settings(&["judge", "--off"], true), "judge\tnone\n");
    settings(&["judge"], false);
    settings(&["judge", "--profile", "judge", "--off"], false);
}

#[test]
fn cli_sets_the_noise_profile() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path();
    let run = |args: &[&str], success: bool| -> String {
        let output = Command::new(env!("CARGO_BIN_EXE_acedia"))
            .env("ACEDIA_HOME", home)
            .env("ACEDIA_LLM_CONFIG", home.join("fixture.toml"))
            .arg("--home")
            .arg(home)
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
        stdout
    };
    let settings = |args: &[&str], success: bool| {
        run(&[std::slice::from_ref(&"settings"), args].concat(), success)
    };
    // no request waits until an operator chooses a profile.
    assert!(settings(&["show"], true).contains("noise\toff"));
    assert_eq!(
        settings(&["noise", "--profile", "quiet"], true),
        "noise\tquiet. two requests a second to a host\n"
    );
    assert!(settings(&["show"], true).contains("noise\tquiet"));
    // the profile is kept with the home.
    {
        let runtime = acedia_runtime::AppRuntime::open(home).unwrap();
        assert_eq!(runtime.noise(), acedia_runtime::NoiseProfile::Quiet);
    }
    assert_eq!(
        settings(&["noise", "--profile", "aggressive"], true),
        "noise\taggressive. twenty requests a second to a host\n"
    );
    assert_eq!(
        settings(&["noise", "--profile", "off"], true),
        "noise\toff. no request waits\n"
    );
    // a profile that does not exist is refused.
    settings(&["noise", "--profile", "loud"], false);
}

#[test]
fn cli_moves_traffic_between_two_homes_in_a_portable_archive() {
    use acedia_runtime::{CapturedBody, Exchange};
    let root = tempfile::tempdir().unwrap();
    let first = root.path().join("first");
    let second = root.path().join("second");
    std::fs::create_dir_all(&first).unwrap();
    std::fs::create_dir_all(&second).unwrap();
    let run = |home: &std::path::Path, args: &[&str], success: bool| -> String {
        let output = Command::new(env!("CARGO_BIN_EXE_acedia"))
            .env("ACEDIA_HOME", home)
            .env("ACEDIA_LLM_CONFIG", home.join("fixture.toml"))
            .arg("--home")
            .arg(home)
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
        stdout
    };
    // the first home recorded two exchanges.
    let exchange = |url: &str| Exchange {
        id: acedia_core::Id::new_v4(),
        task_id: None,
        session_id: None,
        source: "recording proxy".into(),
        created_at: 10,
        method: "GET".into(),
        url: url.into(),
        request_headers: vec![("authorization".into(), "Bearer local-fixture-token".into())],
        request_body: CapturedBody::new(Vec::new()),
        response_status: Some(200),
        response_headers: Vec::new(),
        response_body: CapturedBody::new(b"the local answer".to_vec()),
        duration_ms: 1,
        parent_id: None,
        labels: Default::default(),
        sequence: 0,
    };
    let (kept, other) = (
        exchange("https://app.example.test/a"),
        exchange("https://other.example.test/b"),
    );
    {
        let transport = std::sync::Arc::new(acedia_llm::MockTransport::default());
        let app = acedia_runtime::AppRuntime::open_with(&first, transport).unwrap();
        let traffic = app.runtime().traffic.as_ref().unwrap();
        traffic.insert(kept.clone()).unwrap();
        traffic.insert(other).unwrap();
    }
    let archive = root.path().join("archive");
    let archive_args = ["traffic", "export-archive"];
    let dir = archive.to_string_lossy().into_owned();
    // a host names what is exported. both kinds of writing of the host match.
    let shown = run(
        &first,
        &[
            archive_args[0],
            archive_args[1],
            "--host",
            "APP.example.test.",
            "--dir",
            &dir,
        ],
        false,
    );
    assert!(shown.is_empty());
    let shown = run(
        &first,
        &[
            archive_args[0],
            archive_args[1],
            &dir,
            "--host",
            "APP.example.test.",
        ],
        true,
    );
    assert_eq!(
        shown,
        format!("archived 1 of 1 exchanges to {}\n", archive.display())
    );
    // a command must name at least one host.
    run(&first, &[archive_args[0], archive_args[1], &dir], false);
    // the second home holds nothing yet. it restores the archive.
    {
        let transport = std::sync::Arc::new(acedia_llm::MockTransport::default());
        let app = acedia_runtime::AppRuntime::open_with(&second, transport).unwrap();
        assert!(!app.runtime().traffic.as_ref().unwrap().contains(kept.id));
    }
    let shown = run(&second, &["traffic", "import-archive", &dir], true);
    assert_eq!(shown, "restored 1 exchanges, 0 already held\n");
    {
        let transport = std::sync::Arc::new(acedia_llm::MockTransport::default());
        let app = acedia_runtime::AppRuntime::open_with(&second, transport).unwrap();
        let traffic = app.runtime().traffic.as_ref().unwrap();
        let restored = traffic.get(kept.id).expect("the exchange was restored");
        assert_eq!(restored.response_body.bytes, b"the local answer");
        assert_eq!(
            traffic.raw_request_headers(kept.id).unwrap(),
            vec![(
                "authorization".to_owned(),
                "Bearer local-fixture-token".to_owned()
            )]
        );
        // the exchange of the other host was not in the archive.
        assert_eq!(traffic.list().len(), 1);
    }
    // a second restore leaves what the home holds.
    let shown = run(&second, &["traffic", "import-archive", &dir], true);
    assert_eq!(shown, "restored 0 exchanges, 1 already held\n");
    // a directory with no archive is refused.
    let empty = root.path().join("empty");
    std::fs::create_dir_all(&empty).unwrap();
    let empty = empty.to_string_lossy().into_owned();
    run(&second, &["traffic", "import-archive", &empty], false);
}

#[test]
fn cli_detects_local_nuclei_and_sets_custom_limits() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let fake_bin = root.path().join("nuclei");
    let fake_tpl = root.path().join("templates");
    std::fs::write(&fake_bin, "#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fake_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::fs::create_dir_all(&fake_tpl).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_acedia"))
        .env("ACEDIA_HOME", &home)
        .env("ACEDIA_LLM_CONFIG", home.join("fixture.toml"))
        .env("ACEDIA_NUCLEI_BIN", &fake_bin)
        .env("ACEDIA_NUCLEI_TEMPLATES", &fake_tpl)
        .args([
            "--home",
            &home.to_string_lossy(),
            "settings",
            "nuclei",
            "--detect",
            "--rate-limit",
            "15",
            "--concurrency",
            "6",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "{stdout} {stderr}");
    assert!(stdout.contains("nuclei detected"), "{stdout}");
    assert!(stdout.contains("15 req/s"), "{stdout}");
    assert!(stdout.contains("6 concurrent"), "{stdout}");
    let app = acedia_runtime::AppRuntime::open_with(
        &home,
        std::sync::Arc::new(acedia_llm::MockTransport::default()),
    )
    .unwrap();
    let stored = app.nuclei_config().expect("detected config persisted");
    assert_eq!(stored.program, fake_bin);
    assert_eq!(stored.templates, fake_tpl);
    assert_eq!(stored.rate_limit, 15);
    assert_eq!(stored.concurrency, 6);
}
