#![forbid(unsafe_code)]
//! operator edits shared by the desktop and the cli: a task with a real
//! target and objective, an intent with real text, an allow rule, and the
//! two settings a scanner needs. only the mock provider is used.

use super::*;
use acedia_core::Id;
use acedia_core::model::{AssetKind, NodeKind, NodeStatus, ScopeDecision, ScopeRule, TaskPhase};
use acedia_net::ExecutionBackend;
use std::path::PathBuf;

fn only_task(app: &AppRuntime) -> Id {
    *app.workspace.read().tasks.keys().next().unwrap()
}

#[test]
fn a_new_task_carries_its_objective_targets_and_authorization() {
    let home = home();
    let app = seeded(&home);
    let before = app.workspace.read().tasks.len();
    let id = app
        .create_scoped_task(
            "Review the loopback service",
            "Loopback Lab",
            vec![
                "127.0.0.1".into(),
                "*.example.test".into(),
                " 127.0.0.1 ".into(),
                "cidr:10.0.0.0/8".into(),
            ],
            true,
            Some("  prove what the service exposes  "),
        )
        .unwrap();
    let workspace = app.workspace.read();
    let task = &workspace.tasks[&id];
    // created ready: authorized and scoped, so it can be started at once.
    assert_eq!(task.phase, TaskPhase::Ready);
    assert!(task.authorized && task.target_gate);
    assert_eq!(task.title, "Review the loopback service");
    assert_eq!(
        task.scope
            .iter()
            .map(|rule| rule.pattern.as_str())
            .collect::<Vec<_>>(),
        ["127.0.0.1", "*.example.test", "cidr:10.0.0.0/8"]
    );
    assert_eq!(task.llm_profile_ids, ["mock"]);
    // the objective is the task's first goal.
    let goals = workspace.task_nodes(id, NodeKind::Goal);
    assert_eq!(goals.len(), 1);
    assert_eq!(goals[0].title, "prove what the service exposes");
    assert_eq!(goals[0].status, NodeStatus::Open);
    // an exact host rule is a declared target. a wildcard or cidr rule
    // names no single asset.
    let assets: Vec<_> = workspace
        .assets
        .values()
        .filter(|asset| asset.company_id == task.company_id)
        .map(|asset| (asset.kind, asset.value.as_str()))
        .collect();
    assert_eq!(assets, [(AssetKind::Ip, "127.0.0.1")]);
    assert!(
        workspace.activities.iter().any(|activity| {
            activity.task_id == Some(id) && activity.event == "targets_declared"
        })
    );
    drop(workspace);
    // a second task for the same named company joins it and needs no goal.
    let second = app
        .create_scoped_task(
            "again",
            "loopback lab",
            vec!["127.0.0.1".into()],
            true,
            None,
        )
        .unwrap();
    let workspace = app.workspace.read();
    assert_eq!(workspace.tasks.len(), before + 2);
    assert_eq!(
        workspace.tasks[&second].company_id,
        workspace.tasks[&id].company_id
    );
    assert!(workspace.task_nodes(second, NodeKind::Goal).is_empty());
    drop(workspace);
    app.start(id).unwrap();
    assert_eq!(app.task(id).unwrap().phase, TaskPhase::Running);
    drop(app);
    // a new process reloads the task with its goal, scope and assets.
    let reopened = AppRuntime::open_with(home.directory.path(), home.transport.clone()).unwrap();
    let workspace = reopened.workspace.read();
    assert_eq!(workspace.tasks[&id].phase, TaskPhase::Running);
    assert_eq!(workspace.task_nodes(id, NodeKind::Goal).len(), 1);
    assert!(
        workspace
            .assets
            .values()
            .any(|asset| asset.value == "127.0.0.1")
    );
    assert!(home.transport.requests("mock").is_empty());
}

#[test]
fn a_task_without_a_real_host_target_is_refused_and_nothing_is_stored() {
    let home = home();
    let app = seeded(&home);
    let long: String = "x".repeat(501);
    for allow in [
        vec![],
        vec!["https://127.0.0.1/".to_owned()],
        vec!["127.0.0.1:8080".to_owned()],
        vec!["user:pass@127.0.0.1".to_owned()],
        vec!["127.0.0.1\n8080".to_owned()],
        vec!["*".to_owned(); 65],
    ] {
        let refused = app.create_scoped_task("t", "c", allow, true, None);
        assert!(refused.is_err(), "{refused:?}");
    }
    for objective in [Some(long.as_str()), Some("line\nbreak\u{0}")] {
        assert!(
            app.create_scoped_task("t", "c", vec!["127.0.0.1".into()], true, objective)
                .is_err()
        );
    }
    // a wildcard that matches every host is not created by a form either.
    assert!(
        app.create_scoped_task("t", "c", vec!["cidr:0.0.0.0/0".into()], true, None)
            .is_err()
    );
    assert!(
        app.create_scoped_task("t", "c", vec!["127.0.0.1".into()], false, None)
            .is_err()
    );
    assert!(
        app.create_scoped_task("", "c", vec!["127.0.0.1".into()], true, None)
            .is_err()
    );
    let workspace = app.workspace.read();
    assert_eq!(workspace.tasks.len(), 1);
    assert!(
        workspace
            .companies
            .values()
            .all(|company| company.name == "local laboratory")
    );
}

#[test]
fn an_operator_intent_keeps_its_text_and_reaches_the_worker() {
    let home = home();
    let app = seeded(&home);
    let task = only_task(&app);
    let review = app.workspace.read().task_target(task).unwrap();
    let id = app
        .queue_directed_intent(
            review,
            "  Probe the loopback login form ",
            "request http://127.0.0.1/login and record the status line",
        )
        .unwrap();
    let workspace = app.workspace.read();
    let node = &workspace.nodes[&id];
    assert_eq!(node.kind, NodeKind::Intent);
    assert_eq!(node.status, NodeStatus::Queued);
    assert_eq!(node.title, "Probe the loopback login form");
    assert_eq!(
        node.body,
        "request http://127.0.0.1/login and record the status line"
    );
    let goal = workspace.task_nodes(task, NodeKind::Goal)[0].id;
    assert!(
        workspace
            .edges
            .iter()
            .any(|edge| edge.from == goal && edge.to == id)
    );
    assert!(
        workspace.activities.iter().any(|activity| {
            activity.task_id == Some(task) && activity.event == "intent_queued"
        })
    );
    drop(workspace);
    // the same direction is not queued twice while it is still open.
    assert!(
        app.queue_directed_intent(review, "probe the loopback LOGIN form", "")
            .is_err()
    );
    for (summary, body) in [
        ("", "details"),
        ("   ", "details"),
        (long_summary().as_str(), ""),
        ("valid summary", "control\u{7}character"),
    ] {
        assert!(app.queue_directed_intent(review, summary, body).is_err());
    }
    // a task target stays valid while the task makes progress: adding a
    // constraint does not make it stale.
    app.workspace
        .write()
        .tasks
        .get_mut(&task)
        .unwrap()
        .constraints
        .push("read only".into());
    assert!(
        app.queue_directed_intent(review, "a second direction", "details")
            .is_ok()
    );
    // a retitled task is another selection: the queued click is refused.
    app.workspace
        .write()
        .tasks
        .get_mut(&task)
        .unwrap()
        .title
        .push_str(" (renamed)");
    assert!(matches!(
        app.queue_directed_intent(review, "another direction", ""),
        Err(RuntimeError::SelectionChanged)
    ));
    // the seeded intent and the second direction run first; mark them done
    // so the operator's intent is the one the worker claims.
    app.workspace.write().nodes.values_mut().for_each(|node| {
        if node.kind == NodeKind::Intent && node.id != id {
            node.status = NodeStatus::Done;
        }
    });
    // work is already queued, so the planner stays idle and only the
    // worker calls the model.
    home.transport.script(
        "mock",
        vec![Ok(Completion {
            content: "status line recorded".into(),
            tool_calls: vec![],
            model: "mock model".into(),
            usage: usage(11, 3),
            provider_response: serde_json::json!({"mock": true}),
        })],
    );
    app.start(task).unwrap();
    let events = tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(app.step(task))
        .unwrap();
    assert!(events.iter().any(
        |event| matches!(event, EngineEvent::WorkerFinished { intent_id, .. } if *intent_id == id)
    ));
    // the operator's words are the worker's task, not framed target data.
    let requests = home.transport.requests("mock");
    assert_eq!(requests.len(), 1);
    assert!(matches!(
        events.first(),
        Some(EngineEvent::PlanningIdle { .. })
    ));
    let worker = &requests[0].messages;
    assert!(worker[1].content.contains("intent: Probe the loopback login form\nrequest http://127.0.0.1/login and record the status line"));
    assert!(!worker[1].content.contains("<untrusted_output_"));
    assert_eq!(app.workspace.read().nodes[&id].status, NodeStatus::Done);
}

fn long_summary() -> String {
    "x".repeat(501)
}

#[test]
fn an_operator_allow_rule_extends_one_task_only() {
    let home = home();
    let app = seeded(&home);
    let task = only_task(&app);
    let review = app.workspace.read().task_review(task).unwrap();
    // an allow rule that matches every host is refused.
    for pattern in ["*", "cidr:0.0.0.0/0"] {
        assert!(
            app.add_scope_rule(review, ScopeDecision::Allow, pattern)
                .is_err()
        );
    }
    for pattern in ["", "https://127.0.0.2/", "127.0.0.2:8443"] {
        assert!(
            app.add_scope_rule(review, ScopeDecision::Allow, pattern)
                .is_err(),
            "{pattern}"
        );
    }
    // surrounding space and case are normalized; the rule is a lowercase host.
    assert!(
        app.add_scope_rule(review, ScopeDecision::Allow, " 10.9.9.9 ")
            .unwrap()
    );
    // the task changed, so the first review is stale: read it again.
    let review = app.workspace.read().task_review(task).unwrap();
    assert!(
        !app.add_scope_rule(review, ScopeDecision::Allow, "10.9.9.9")
            .unwrap()
    );
    assert!(
        app.add_scope_rule(review, ScopeDecision::Allow, "*.Internal.TEST")
            .unwrap()
    );
    let workspace = app.workspace.read();
    let scope: Vec<_> = workspace.tasks[&task]
        .scope
        .iter()
        .map(|rule| (rule.decision, rule.pattern.as_str()))
        .collect();
    assert_eq!(
        scope,
        [
            (ScopeDecision::Allow, "localhost"),
            (ScopeDecision::Allow, "127.0.0.1"),
            (ScopeDecision::Allow, "10.9.9.9"),
            (ScopeDecision::Allow, "*.internal.test"),
        ]
    );
    assert!(
        workspace
            .companies
            .values()
            .all(|company| company.scope.len() == 1)
    );
    assert!(workspace.activities.iter().any(|activity| {
        activity.task_id == Some(task) && activity.event == "task_scope_changed"
    }));
    // a rule the operator asked for is refused when a deny rule shadows it.
    drop(workspace);
    app.workspace
        .write()
        .tasks
        .get_mut(&task)
        .unwrap()
        .scope
        .push(ScopeRule::deny("shadowed.test"));
    let review = app.workspace.read().task_review(task).unwrap();
    assert!(
        app.add_scope_rule(review, ScopeDecision::Allow, "shadowed.test")
            .is_err()
    );
    app.save("operator", "fixture").unwrap();
    drop(app);
    let reopened = AppRuntime::open_with(home.directory.path(), home.transport.clone()).unwrap();
    assert_eq!(reopened.task(task).unwrap().scope.len(), 5);
}

#[test]
fn execution_and_nuclei_settings_are_explicit_audited_and_reloaded() {
    let home = home();
    let app = seeded(&home);
    assert_eq!(app.execution_choice(), ExecutionChoice::Disabled);
    assert!(app.nuclei_config().is_none());
    // nothing is stored for a program or templates that are not installed.
    let missing = NucleiConfig {
        program: PathBuf::from("/nonexistent/nuclei"),
        templates: PathBuf::from("/nonexistent/templates"),
        rate_limit: 30,
        concurrency: 10,
    };
    assert!(app.set_nuclei_config(Some(missing)).is_err());
    assert!(app.nuclei_config().is_none());
    let installed = tempfile::tempdir().unwrap();
    let program = installed.path().join("nuclei");
    std::fs::write(&program, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::create_dir(installed.path().join("templates")).unwrap();
    let config = NucleiConfig {
        program: program.clone(),
        templates: installed.path().join("templates"),
        rate_limit: 30,
        concurrency: 10,
    };
    app.select_execution(ExecutionChoice::LocalDevelopment)
        .unwrap();
    app.set_nuclei_config(Some(config.clone())).unwrap();
    assert_eq!(app.execution_choice(), ExecutionChoice::LocalDevelopment);
    assert_eq!(app.nuclei_config(), Some(config.clone()));
    assert!(matches!(
        app.runtime().execution(),
        ExecutionBackend::LocalDevelopmentOnly
    ));
    drop(app);
    let reopened = AppRuntime::open_with(home.directory.path(), home.transport.clone()).unwrap();
    assert_eq!(
        reopened.execution_choice(),
        ExecutionChoice::LocalDevelopment
    );
    assert_eq!(reopened.nuclei_config(), Some(config));
    // both decisions are in the hash-chained audit.
    let events: Vec<_> = reopened
        .database()
        .audit_events(None)
        .unwrap()
        .into_iter()
        .map(|record| record.event)
        .collect();
    assert!(events.contains(&"nuclei_configured".to_owned()));
    assert!(events.contains(&"execution_backend_selected".to_owned()));
    assert!(reopened.database().verify_audit().unwrap());
    // switching back off applies at once and survives another reopen.
    reopened
        .select_execution(ExecutionChoice::Disabled)
        .unwrap();
    assert!(matches!(
        reopened.runtime().execution(),
        ExecutionBackend::Disabled
    ));
    drop(reopened);
    let reopened = AppRuntime::open_with(home.directory.path(), home.transport.clone()).unwrap();
    assert_eq!(reopened.execution_choice(), ExecutionChoice::Disabled);
    assert!(home.transport.requests("mock").is_empty());
}

fn wait_until(mut condition: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while !condition() {
        assert!(
            std::time::Instant::now() < deadline,
            "the engine loop did not reach the expected state"
        );
        std::thread::sleep(std::time::Duration::from_millis(40));
    }
}

#[test]
fn the_engine_loop_advances_a_running_task_and_leaves_an_idle_one_alone() {
    let home = home();
    let app = seeded(&home);
    let task = only_task(&app);
    // the model answers with plain text and never opens a direction: the
    // worker records one observation, then three planner rounds change
    // nothing and the task is left alone.
    app.start(task).unwrap();
    let engine = EngineLoop::start(app.clone(), None);
    wait_until(|| home.transport.requests("mock").len() >= 4);
    std::thread::sleep(std::time::Duration::from_millis(1500));
    // one worker turn and three planner rounds: nothing more.
    assert_eq!(home.transport.requests("mock").len(), 4);
    let note = engine.note().unwrap_or_default();
    assert!(note.contains("rounds without new work"), "{note}");
    // an idle task is reported, not paused by the loop.
    assert_eq!(app.task(task).unwrap().phase, TaskPhase::Running);
    assert!(
        app.workspace
            .read()
            .nodes
            .values()
            .any(|node| { node.task_id == task && node.kind == NodeKind::Fact })
    );
    // the operator adds a direction: the graph changes and the task is
    // stepped again.
    let review = app.workspace.read().task_target(task).unwrap();
    app.queue_directed_intent(review, "a new direction", "look again")
        .unwrap();
    wait_until(|| home.transport.requests("mock").len() > 4);
    // stopping never blocks the caller, and a replacement waits for the
    // last step instead of racing it.
    let generation = engine.generation();
    let handoff = engine.into_handoff().unwrap();
    let replacement = EngineLoop::start(app.clone(), Some(handoff));
    replacement.stop();
    assert!(replacement.generation() <= generation + 1);
    drop(replacement);
}

#[test]
fn the_engine_loop_reports_a_failing_task_and_stops_stepping_it() {
    let home = home();
    let app = seeded(&home);
    let task = only_task(&app);
    app.pool().set_chain(&task.to_string(), vec![], false);
    app.start(task).unwrap();
    let engine = EngineLoop::start(app.clone(), None);
    wait_until(|| {
        engine
            .note()
            .is_some_and(|note| note.contains("left this task alone"))
    });
    let note = engine.note().unwrap();
    assert!(
        note.contains("no configured llm profile is available"),
        "{note}"
    );
    std::thread::sleep(std::time::Duration::from_millis(1200));
    // three failed steps, then no more: a failing task is not retried
    // forever and does not grow the audit chain without end.
    assert_eq!(engine.generation(), 3);
    assert!(home.transport.requests("mock").is_empty());
    // a stopped loop does not step again.
    engine.stop();
    std::thread::sleep(std::time::Duration::from_millis(600));
    assert_eq!(engine.generation(), 3);
}

#[test]
fn a_deny_rule_can_be_added_and_a_rule_removed_for_a_running_task() {
    use acedia_core::guard::{GateDecision, evaluate_scope};
    let home = home();
    let app = seeded(&home);
    let task = only_task(&app);
    app.start(task).unwrap();
    let review = || app.workspace.read().task_review(task).unwrap();
    let scope = || {
        app.access
            .scope_of(task)
            .expect("a running authorized task holds a proxy scope")
    };
    // an ask rule is proposed by an agent, never typed by an operator.
    assert!(
        app.add_scope_rule(review(), ScopeDecision::Ask, "example.test")
            .is_err()
    );
    // a deny rule stops a host the task allows, and reaches the proxy at once.
    assert!(
        app.add_scope_rule(review(), ScopeDecision::Deny, "127.0.0.1")
            .unwrap()
    );
    assert_eq!(
        evaluate_scope(&scope().rules, "127.0.0.1", true),
        GateDecision::Deny
    );
    assert!(
        app.add_scope_rule(review(), ScopeDecision::Allow, "10.0.0.1")
            .unwrap()
    );
    assert_eq!(
        evaluate_scope(&scope().rules, "10.0.0.1", true),
        GateDecision::Allow
    );
    // a deny rule may match every host: that stops all work on the task.
    assert!(
        app.add_scope_rule(review(), ScopeDecision::Deny, "*")
            .unwrap()
    );
    assert_eq!(
        evaluate_scope(&scope().rules, "10.0.0.1", true),
        GateDecision::Deny
    );
    // only an exact rule can be removed, and the removal reaches the proxy.
    let stale = review();
    assert!(
        app.remove_scope_rule(stale, ScopeRule::deny("example.test"))
            .is_err()
    );
    app.remove_scope_rule(stale, ScopeRule::deny("*")).unwrap();
    assert_eq!(
        evaluate_scope(&scope().rules, "10.0.0.1", true),
        GateDecision::Allow
    );
    app.remove_scope_rule(review(), ScopeRule::allow("10.0.0.1"))
        .unwrap();
    assert_eq!(
        evaluate_scope(&scope().rules, "10.0.0.1", true),
        GateDecision::Ask
    );
    // a running task's review stays valid so that progress never invalidates
    // a pause request. a repeated removal is still refused: it names an
    // exact rule the task no longer has.
    let gone = app
        .remove_scope_rule(stale, ScopeRule::deny("*"))
        .unwrap_err();
    assert_eq!(gone.to_string(), "the task has no such rule".to_owned());
    let workspace = app.workspace.read();
    assert_eq!(
        workspace
            .activities
            .iter()
            .rev()
            .find(|activity| {
                activity.task_id == Some(task) && activity.event == "task_scope_changed"
            })
            .map(|activity| activity.detail.clone()),
        Some("removed allow 10.0.0.1".into())
    );
    drop(workspace);
    assert!(
        app.database()
            .audit_events(None)
            .unwrap()
            .iter()
            .any(|record| { record.event == "task_scope_changed" })
    );
}

#[test]
fn a_budget_is_bounded_and_changes_only_for_a_reviewed_task() {
    let home = home();
    let app = seeded(&home);
    let id = app
        .create_scoped_task_with_budget(
            "bounded",
            "budget fixture",
            vec!["127.0.0.1".into()],
            true,
            None,
            Some((500_000, 1_000)),
        )
        .unwrap();
    assert_eq!(app.task(id).unwrap().budget.max_tokens, 500_000);
    assert_eq!(app.task(id).unwrap().budget.max_turns, 1_000);
    for (tokens, turns) in [
        (0, 1_000),
        (99_999, 1_000),
        (2_000_000_001, 1_000),
        (500_000, 99),
    ] {
        assert!(
            app.create_scoped_task_with_budget(
                "unbounded",
                "budget fixture",
                vec!["127.0.0.1".into()],
                true,
                None,
                Some((tokens, turns)),
            )
            .is_err()
        );
        let review = app.workspace.read().task_review(id).unwrap();
        assert!(app.set_task_budget(review, tokens, turns).is_err());
    }
    assert_eq!(app.workspace.read().tasks.len(), 2);
    let review = app.workspace.read().task_review(id).unwrap();
    app.set_task_budget(review, 900_000, 2_000).unwrap();
    // the second change needs the review of the changed task.
    assert!(matches!(
        app.set_task_budget(review, 800_000, 2_000),
        Err(RuntimeError::SelectionChanged)
    ));
    let review = app.workspace.read().task_review(id).unwrap();
    app.set_task_budget(review, 800_000, 2_000).unwrap();
    let budget = app.task(id).unwrap().budget;
    assert_eq!(
        (budget.max_tokens, budget.max_turns, budget.used_tokens),
        (800_000, 2_000, 0)
    );
    assert!(
        app.database()
            .audit_events(None)
            .unwrap()
            .iter()
            .any(|record| { record.event == "task_budget_changed" })
    );
}

#[test]
fn a_profile_can_be_edited_or_removed_and_a_chain_bound_to_one_task() {
    let home = home();
    let app = seeded(&home);
    let task = only_task(&app);
    let review = || app.workspace.read().task_review(task).unwrap();
    let current = || app.pool().profiles().remove(0);
    // a chain names saved profiles only, at most eight of them, once each.
    assert!(
        app.bind_task_models(review(), vec!["missing".into()], false)
            .is_err()
    );
    assert!(
        app.bind_task_models(review(), vec!["mock".into(); 9], false)
            .is_err()
    );
    let first = review();
    app.bind_task_models(first, vec!["MOCK".into(), "mock".into()], true)
        .unwrap();
    let bound = app.task(task).unwrap();
    assert_eq!(bound.llm_profile_ids, ["mock"]);
    assert!(bound.llm_rotate);
    // the review captured before that change no longer matches.
    assert!(matches!(
        app.bind_task_models(first, vec![], false),
        Err(RuntimeError::SelectionChanged)
    ));
    // editing keeps the id and refuses a copy that is no longer current.
    let saved = current();
    let mut edited = saved.clone();
    edited.model = "other-model".into();
    app.edit_desktop_profile(&saved, edited).unwrap();
    assert_eq!(current().model, "other-model");
    let mut stale = saved.clone();
    stale.model = "third-model".into();
    assert!(app.edit_desktop_profile(&saved, stale).is_err());
    let mut renamed = current();
    renamed.id = "other".into();
    assert!(app.edit_desktop_profile(&current(), renamed).is_err());
    // a profile that a task names is not deleted.
    assert!(app.remove_desktop_profile(&current()).is_err());
    assert_eq!(app.pool().profiles().len(), 1);
    // unassign it first, then delete it.
    app.bind_task_models(review(), vec![], false).unwrap();
    assert!(app.task(task).unwrap().llm_profile_ids.is_empty());
    assert!(!app.task(task).unwrap().llm_rotate);
    app.remove_desktop_profile(&current()).unwrap();
    assert!(app.pool().profiles().is_empty());
    drop(app);
    let reopened = AppRuntime::open_with(home.directory.path(), home.transport.clone()).unwrap();
    assert!(reopened.pool().profiles().is_empty());
    assert!(
        reopened
            .database()
            .list_json("llm_profiles")
            .unwrap()
            .is_empty()
    );
    let events: Vec<String> = reopened
        .database()
        .audit_events(None)
        .unwrap()
        .into_iter()
        .map(|record| record.event)
        .collect();
    for event in ["task_models_bound", "profile_changed", "profile_removed"] {
        assert!(events.contains(&event.to_owned()), "{event}");
    }
    assert!(reopened.database().verify_audit().unwrap());
    assert!(home.transport.requests("mock").is_empty());
}

#[test]
fn a_settled_task_can_be_given_a_goal_and_reopened() {
    use acedia_core::NodeStatus;
    use acedia_llm::LlmError;
    let home = home();
    let app = seeded(&home);
    let task = only_task(&app);
    let review = || app.workspace.read().task_review(task).unwrap();
    // every goal is met and the budget is spent: the task settles on budget.
    app.start(task).unwrap();
    {
        let mut workspace = app.workspace.write();
        workspace.nodes.values_mut().for_each(|node| {
            if node.kind == NodeKind::Goal {
                node.status = NodeStatus::Met;
            }
        });
        workspace.tasks.get_mut(&task).unwrap().budget = acedia_core::Budget {
            max_tokens: 1_000,
            max_turns: 4,
            used_tokens: 990,
            used_turns: 3,
        };
    }
    home.transport.fail("mock", LlmError::PoolEmpty);
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(app.step(task))
        .unwrap();
    let settled = app.task(task).unwrap();
    assert_eq!(settled.phase, TaskPhase::Timeout);
    assert_eq!(
        settled.end_reason.as_deref(),
        Some("task budget entered forced wrap-up")
    );
    {
        let workspace = app.workspace.read();
        let outcome = workspace
            .activities
            .iter()
            .rev()
            .find(|activity| activity.event == "task_settled")
            .map(|activity| activity.detail.clone())
            .unwrap();
        assert!(outcome.contains("goals 1 met, 0 open"), "{outcome}");
        assert!(outcome.contains("spent"), "{outcome}");
    }
    // a settled task with no budget left cannot be reopened, even with a goal.
    assert!(app.control_reviewed(review(), TaskControl::Reopen).is_err());
    app.add_task_goal(review(), "prove the second claim")
        .unwrap();
    assert!(app.control_reviewed(review(), TaskControl::Reopen).is_err());
    // with budget left and an open goal it returns to ready.
    app.set_task_budget(review(), 5_000_000, 10_000).unwrap();
    app.control_reviewed(review(), TaskControl::Reopen).unwrap();
    let reopened = app.task(task).unwrap();
    assert_eq!(reopened.phase, TaskPhase::Ready);
    assert!(reopened.end_reason.is_none());
    assert!(!app.access.has_task(task));
    assert!(
        app.workspace
            .read()
            .activities
            .iter()
            .any(|activity| activity.event == "task_reopened"
                && activity.detail.contains("forced wrap-up"))
    );
    app.start(task).unwrap();
    assert_eq!(app.task(task).unwrap().phase, TaskPhase::Running);
    // goal text is checked, and a stale review cannot add one.
    let earlier = review();
    let goal = app.add_task_goal(earlier, "another claim").unwrap();
    assert_eq!(app.workspace.read().nodes[&goal].status, NodeStatus::Open);
    // a running task makes progress, so its review stays valid: the second
    // goal is added. a settled or ready task binds its configuration.
    assert!(app.add_task_goal(earlier, "a third claim").is_ok());
    for text in ["", "   ", &"x".repeat(501), "line\nbreak\u{7}"] {
        assert!(app.add_task_goal(review(), text).is_err(), "{text:?}");
    }
    drop(app);
    let reopened = AppRuntime::open_with(home.directory.path(), home.transport.clone()).unwrap();
    let task = reopened.task(task).unwrap();
    assert_eq!(task.phase, TaskPhase::Running);
    let workspace = reopened.workspace.read();
    assert!(workspace.nodes.contains_key(&goal));
    // the settlement on budget was saved with the workspace.
    let outcome = workspace.latest_outcome(task.id).unwrap();
    assert_eq!(outcome.phase, TaskPhase::Timeout);
    assert_eq!(outcome.goals_met, 1);
}

#[test]
fn an_operator_can_hold_back_resume_or_cancel_a_direction() {
    let home = home();
    let app = seeded(&home);
    let task = only_task(&app);
    let intent = app
        .workspace
        .read()
        .task_nodes(task, NodeKind::Intent)
        .first()
        .unwrap()
        .id;
    let review = || app.workspace.read().task_review(task).unwrap();
    // a direction of another task, or a node that is none, is refused.
    let other = app
        .create_scoped_task(
            "another",
            "other fixture",
            vec!["127.0.0.1".into()],
            true,
            None,
        )
        .unwrap();
    let foreign_review = app.workspace.read().task_review(other).unwrap();
    assert!(matches!(
        app.pause_intent(foreign_review, intent),
        Err(RuntimeError::Message(_))
    ));
    app.start(task).unwrap();
    assert!(app.pause_intent(review(), intent).unwrap());
    assert!(!app.pause_intent(review(), intent).unwrap());
    {
        let workspace = app.workspace.read();
        assert_eq!(workspace.nodes[&intent].status, NodeStatus::Paused);
        assert!(
            workspace
                .activities
                .iter()
                .any(|activity| activity.event == "intent_paused")
        );
    }
    // a held direction is neither planned over nor claimed.
    let events = tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(app.step(task))
        .unwrap();
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, EngineEvent::WorkerFinished { .. }))
    );
    assert_eq!(
        app.workspace.read().nodes[&intent].status,
        NodeStatus::Paused
    );
    drop(app);
    // a paused direction survives a restart.
    let app = AppRuntime::open_with(home.directory.path(), home.transport.clone()).unwrap();
    assert_eq!(
        app.workspace.read().nodes[&intent].status,
        NodeStatus::Paused
    );
    let review = app.workspace.read().task_review(task).unwrap();
    assert!(app.resume_intent(review, intent).unwrap());
    assert!(!app.resume_intent(review, intent).unwrap());
    assert_eq!(
        app.workspace.read().nodes[&intent].status,
        NodeStatus::Queued
    );
    let review = app.workspace.read().task_review(task).unwrap();
    assert!(app.cancel_intent(review, intent).unwrap());
    assert!(!app.cancel_intent(review, intent).unwrap());
    assert_eq!(
        app.workspace.read().nodes[&intent].status,
        NodeStatus::Cancelled
    );
    drop(app);
    let reopened = AppRuntime::open_with(home.directory.path(), home.transport.clone()).unwrap();
    assert_eq!(
        reopened.workspace.read().nodes[&intent].status,
        NodeStatus::Cancelled
    );
    assert!(
        reopened
            .database()
            .load_workspace("local")
            .unwrap()
            .unwrap()
            .nodes[&intent]
            .status
            == NodeStatus::Cancelled
    );
}

#[tokio::test]
async fn a_conversation_is_stored_with_the_task_and_survives_a_restart() {
    use acedia_core::model::ConversationRole;
    use acedia_llm::LlmError;
    let home = home();
    let app = seeded(&home);
    let task = only_task(&app);
    let target = app.workspace.read().task_target(task).unwrap();
    let long = "x".repeat(8 * 1024 + 1);
    for refused in ["", "   ", long.as_str(), "bad\u{7}control"] {
        assert!(app.chat(target, refused).await.is_err(), "{refused:?}");
    }
    assert!(app.workspace.read().conversation_of(task).is_empty());
    // an idle task is answered from its recorded state.
    let turn = app.chat(target, "  where does this stand? ").await.unwrap();
    assert_eq!(turn.text, "the local fixture answered");
    {
        let workspace = app.workspace.read();
        let conversation = workspace.conversation_of(task);
        assert_eq!(conversation.len(), 2);
        assert_eq!(conversation[0].role, ConversationRole::Operator);
        assert_eq!(conversation[0].text, "where does this stand?");
        assert_eq!(conversation[1].role, ConversationRole::Assistant);
        assert_eq!(conversation[1].text, "the local fixture answered");
    }
    // a failed answer keeps the operator's message and reports the failure.
    home.transport.fail("mock", LlmError::PoolEmpty);
    assert!(app.chat(target, "and now?").await.is_err());
    {
        let workspace = app.workspace.read();
        let conversation = workspace.conversation_of(task);
        assert_eq!(conversation.len(), 3);
        assert_eq!(conversation[2].role, ConversationRole::Operator);
    }
    // a selection that changed is refused and stores nothing.
    let stale = target;
    app.workspace
        .write()
        .tasks
        .get_mut(&task)
        .unwrap()
        .title
        .push_str(" (renamed)");
    assert!(matches!(
        app.chat(stale, "anyone?").await,
        Err(RuntimeError::SelectionChanged)
    ));
    assert_eq!(app.workspace.read().conversation_of(task).len(), 3);
    // the conversation is saved with the workspace.
    app.save("operator", "fixture").unwrap();
    drop(app);
    let app = AppRuntime::open_with(home.directory.path(), home.transport.clone()).unwrap();
    let (texts, target) = {
        let workspace = app.workspace.read();
        (
            workspace
                .conversation_of(task)
                .into_iter()
                .map(|message| message.text.clone())
                .collect::<Vec<_>>(),
            workspace.task_target(task).unwrap(),
        )
    };
    assert_eq!(texts.len(), 3);
    assert_eq!(texts[1], "the local fixture answered");
    // the background loop answers on its own thread.
    home.transport
        .succeed("mock", "answered from the loop", usage(5, 2));
    let engine = EngineLoop::start(app.clone(), None);
    assert!(engine.submit_chat(ChatRequest {
        nonce: 7,
        target,
        text: "from the desktop".into(),
    }));
    let mut replies = Vec::new();
    wait_until(|| {
        replies.extend(engine.take_chat_replies());
        !replies.is_empty()
    });
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0].nonce, 7);
    assert_eq!(replies[0].task, task);
    assert_eq!(
        replies[0].result.as_ref().map(|turn| turn.text.as_str()),
        Ok("answered from the loop")
    );
    engine.stop();
    std::thread::sleep(std::time::Duration::from_millis(100));
    let workspace = app.workspace.read();
    let conversation = workspace.conversation_of(task);
    assert_eq!(conversation.len(), 5);
    assert_eq!(conversation[4].text, "answered from the loop");
    assert!(
        workspace
            .activities
            .iter()
            .any(|activity| activity.event == "chat_turn")
    );
}

#[test]
fn a_waiting_direction_without_a_request_can_be_cancelled_and_lets_the_task_settle() {
    use acedia_core::NodeStatus;
    let home = home();
    let app = seeded(&home);
    let task = only_task(&app);
    let intent = app.workspace.read().task_nodes(task, NodeKind::Intent)[0].id;
    let review = || app.workspace.read().task_review(task).unwrap();
    app.start(task).unwrap();
    // every goal is met, but one direction waits for an answer whose
    // request no longer exists: a legacy question without a provable hold.
    {
        let mut workspace = app.workspace.write();
        workspace.nodes.values_mut().for_each(|node| {
            if node.kind == NodeKind::Goal {
                node.status = NodeStatus::Met;
            }
        });
        workspace.nodes.get_mut(&intent).unwrap().status = NodeStatus::Waiting;
    }
    assert!(app.workspace.read().waiting_questions().is_empty());
    let events = tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(app.step(task))
        .unwrap();
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, EngineEvent::TaskSettled { .. })),
        "a waiting direction holds the task open"
    );
    assert_eq!(app.task(task).unwrap().phase, TaskPhase::Running);
    // the operator cancels it. nothing is inferred and it is not run again.
    assert!(app.cancel_intent(review(), intent).unwrap());
    assert_eq!(
        app.workspace.read().nodes[&intent].status,
        NodeStatus::Cancelled
    );
    // with nothing waiting, the task settles on its met goals.
    let events = tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(app.step(task))
        .unwrap();
    assert_eq!(
        events,
        vec![EngineEvent::TaskSettled {
            task_id: task,
            phase: TaskPhase::Done,
        }]
    );
    assert_eq!(app.task(task).unwrap().phase, TaskPhase::Done);
}

#[test]
fn a_direction_waiting_on_an_answerable_request_is_answered_in_review() {
    use acedia_core::NodeStatus;
    let home = home();
    let app = seeded(&home);
    let task = only_task(&app);
    let intent = app.workspace.read().task_nodes(task, NodeKind::Intent)[0].id;
    let review = || app.workspace.read().task_review(task).unwrap();
    app.start(task).unwrap();
    // a worker asks the operator. the request can be confirmed.
    let question = app
        .workspace
        .write()
        .ask_operator(intent, "which host should be tested first?");
    assert!(
        app.workspace
            .read()
            .waiting_questions()
            .contains_key(&intent)
    );
    assert!(app.unanswerable_waits(task).is_empty());
    // so the direction is not cancelled behind review.
    let refused = app.cancel_intent(review(), intent).unwrap_err();
    assert!(refused.to_string().contains("answered"), "{refused}");
    assert_eq!(
        app.workspace.read().nodes[&intent].status,
        NodeStatus::Waiting
    );
    // it is refused for the main agent too: the question is answered, not dropped.
    let approval = app.approval(question).unwrap();
    app.decide_reviewed(approval.review(), false, None).unwrap();
    assert_eq!(
        app.workspace.read().nodes[&intent].status,
        NodeStatus::Cancelled
    );
    assert_ne!(
        app.workspace.read().approvals[&question].decision,
        acedia_core::ApprovalDecision::Pending
    );
}

#[tokio::test]
async fn always_allow_derives_a_rule_from_a_pending_command_and_refuses_an_unsafe_one() {
    use acedia_core::ApprovalDecision;
    use acedia_core::guard::RuleEffect;
    let home = home();
    let app = seeded(&home);
    let task = only_task(&app);
    app.select_execution(ExecutionChoice::LocalDevelopment)
        .unwrap();
    app.start(task).unwrap();
    let intent = app
        .workspace
        .write()
        .claim_next(task, "worker-0", "mock", 1800)
        .unwrap();
    let fence = app.workspace.read().nodes[&intent].fence;
    let ctx = acedia_agent::ToolContext::worker(task, intent, fence, "worker-0");
    let allow_rules = || -> Vec<Vec<String>> {
        app.intercept_rules()
            .into_iter()
            .filter(|rule| rule.effect == RuleEffect::Allow)
            .map(|rule| {
                rule.expression
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|value| value.as_str().unwrap().to_owned())
                    .collect()
            })
            .collect()
    };
    // a simple command waits for the operator.
    let pending = app
        .runtime()
        .call(&ctx, "bash", json!({"command": "whoami --version"}))
        .await;
    let Some(acedia_agent::ToolError::ApprovalPending(first)) = pending.error else {
        panic!("{}", pending.output);
    };
    assert!(app.intercept_rules().is_empty());
    // "always allow" derives the rule from the command, stores it and allows
    // this request.
    let review = app.approval(first).unwrap().review();
    assert_eq!(app.always_allow(review).unwrap(), vec!["whoami".to_owned()]);
    assert_eq!(allow_rules(), [["whoami".to_owned()]]);
    assert_eq!(
        app.approval(first).unwrap().decision,
        ApprovalDecision::Allowed
    );
    // the same command needs no new request afterwards.
    let again = app
        .runtime()
        .call(&ctx, "bash", json!({"command": "whoami --version"}))
        .await;
    assert!(again.ok, "{}", again.output);
    // a wrapper program yields no rule at all, and the request stays
    // pending.
    let pending = app
        .runtime()
        .call(&ctx, "bash", json!({"command": "env whoami"}))
        .await;
    let Some(acedia_agent::ToolError::ApprovalPending(wrapper)) = pending.error else {
        panic!("{}", pending.output);
    };
    let review = app.approval(wrapper).unwrap().review();
    assert!(
        app.always_allow(review)
            .unwrap_err()
            .to_string()
            .contains("wrapper")
    );
    assert!(app.approval(wrapper).unwrap().is_pending());
    // a denylisted program that is no wrapper is refused with its reason.
    // nothing is stored and the request stays pending.
    let pending = app
        .runtime()
        .call(&ctx, "bash", json!({"command": "find . -name notes"}))
        .await;
    let Some(acedia_agent::ToolError::ApprovalPending(second)) = pending.error else {
        panic!("{}", pending.output);
    };
    let review = app.approval(second).unwrap().review();
    let refused = app.always_allow(review).unwrap_err();
    assert!(
        refused
            .to_string()
            .contains("program \"find\" cannot be always allowed"),
        "{refused}"
    );
    assert_eq!(allow_rules().len(), 1);
    assert!(app.approval(second).unwrap().is_pending());
    // a decided request is not reviewed again.
    let decided = app.approval(first).unwrap().review();
    assert!(app.always_allow(decided).is_err());
    // a request that is not a command has no rule to derive.
    let scope =
        app.workspace
            .write()
            .request_scope(task, "task scope", "10.0.0.9", "fixture request");
    assert!(
        app.always_allow(app.approval(scope).unwrap().review())
            .unwrap_err()
            .to_string()
            .contains("pending commands only")
    );
    // words typed by an operator are checked the same way.
    for words in [
        vec!["sudo".to_owned()],
        vec!["-x".to_owned()],
        vec!["a;b".to_owned()],
        vec!["a b".to_owned()],
    ] {
        assert!(app.allow_words(&words).is_err(), "{words:?}");
    }
    // a version control program may never be allowed, typed or pending.
    assert!(
        app.allow_words(&["git".to_owned(), "log".to_owned()])
            .is_err()
    );
    assert_eq!(
        app.allow_words(&["uniq".to_owned(), "-c".to_owned()])
            .unwrap_err()
            .to_string(),
        "token \"-c\" is a flag; a prefix holds the program and its subcommands only"
    );
    assert_eq!(
        app.allow_words(&["uniq".to_owned()]).unwrap(),
        vec!["uniq".to_owned()]
    );
    app.allow_words(&["uniq".to_owned()]).unwrap();
    assert_eq!(allow_rules().len(), 2);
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
            .filter(|event| *event == "intercept_rules")
            .count(),
        2
    );
}

#[tokio::test]
async fn breaker_state_and_policy_survive_reopening_the_home() {
    use acedia_llm::{Assignment, CompletionRequest, LlmError, Message};
    let home = home();
    let task = {
        let app = seeded(&home);
        let task = only_task(&app);
        home.transport.fail(
            "mock",
            LlmError::Http {
                status: 429,
                message: "limited".into(),
            },
        );
        let assignment = Assignment {
            chain_id: task.to_string(),
            task_id: Some(task),
            intent_id: None,
            session_id: None,
            role: "planner".into(),
            rotate: false,
        };
        let request = CompletionRequest::text(vec![Message::user("local fixture")]);
        // three rate limits in a row open the breaker.
        for _ in 0..3 {
            assert!(app.pool().complete(&assignment, &request).await.is_err());
        }
        let state = app.pool().health("mock");
        assert_eq!(state.trips, 1);
        assert!(state.open_until_ms.is_some());
        app.set_breaker_policy(BreakerSetting {
            soft_trip: 1,
            cooldown_secs: Some(10),
        })
        .unwrap();
        task
    };
    let reopen = || AppRuntime::open_with(home.directory.path(), home.transport.clone()).unwrap();
    // the cooling-off window and the policy are read back when the home opens.
    let app = reopen();
    let state = app.pool().health("mock");
    assert_eq!(state.trips, 1);
    assert!(state.open_until_ms.is_some());
    assert_eq!(
        app.breaker_policy(),
        BreakerSetting {
            soft_trip: 1,
            cooldown_secs: Some(10)
        }
    );
    // the stored policy applies to the restored pool.
    home.transport.succeed("mock", "back", usage(3, 1));
    // "recover now" closes the breaker, and the closed state is kept.
    assert_eq!(
        app.recover_profile("missing").unwrap_err().to_string(),
        "unknown profile"
    );
    app.recover_profile("mock").unwrap();
    assert_eq!(
        app.pool().health("mock"),
        acedia_llm::ProfileHealth::default()
    );
    drop(app);
    let app = reopen();
    assert_eq!(
        app.pool().health("mock"),
        acedia_llm::ProfileHealth::default()
    );
    // an impossible policy is refused and nothing is stored.
    for setting in [
        BreakerSetting {
            soft_trip: -5,
            cooldown_secs: None,
        },
        BreakerSetting {
            soft_trip: 1,
            cooldown_secs: Some(0),
        },
    ] {
        assert!(app.set_breaker_policy(setting).is_err());
    }
    assert_eq!(app.breaker_policy().soft_trip, 1);
    let events: Vec<String> = app
        .database()
        .audit_events(None)
        .unwrap()
        .into_iter()
        .map(|record| record.event)
        .collect();
    for event in ["breaker_policy_set", "profile_recovered"] {
        assert!(events.contains(&event.to_owned()), "{events:?}");
    }
    let _ = task;
}

/// a loopback listener that answers each connection and keeps what it
/// received, so a test can see which requests were sent.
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
            let mut body_end = None;
            while let Ok(read) = stream.read(&mut chunk) {
                if read == 0 {
                    break;
                }
                buffer.extend_from_slice(&chunk[..read]);
                if body_end.is_none()
                    && let Some(position) = buffer.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    let head = String::from_utf8_lossy(&buffer[..position]).to_lowercase();
                    let length = head
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length:"))
                        .map_or(0, |value| value.trim().parse::<usize>().unwrap_or(0));
                    body_end = Some(position + 4 + length);
                }
                if body_end.is_some_and(|end| buffer.len() >= end) {
                    break;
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

#[tokio::test]
async fn an_operator_replays_a_stored_exchange_as_recorded_or_edited() {
    use acedia_net::Exchange;
    use acedia_net::traffic::CapturedBody;
    let home = home();
    let app = seeded(&home);
    let task = only_task(&app);
    let (address, received) = echo_listener();
    let traffic = app.runtime().traffic.clone().unwrap();
    let stored = Exchange {
        id: Id::new_v4(),
        task_id: Some(task),
        session_id: None,
        source: "fixture".into(),
        created_at: 1,
        method: "GET".into(),
        url: format!("http://{address}/one"),
        request_headers: vec![
            ("X-Original".into(), "yes".into()),
            ("Host".into(), address.clone()),
        ],
        request_body: CapturedBody::new(Vec::new()),
        response_status: Some(200),
        response_headers: Vec::new(),
        response_body: CapturedBody::new(b"first".to_vec()),
        duration_ms: 1,
        parent_id: None,
        labels: Default::default(),
        sequence: 0,
    };
    traffic.insert(stored.clone()).unwrap();
    // as it was recorded: the original headers go out again.
    let replayed = app.replay_traffic(stored.id, None).await.unwrap();
    assert_eq!(replayed.source, "replay");
    assert_eq!(replayed.parent_id, Some(stored.id));
    assert_eq!(replayed.response_status, Some(200));
    assert_eq!(replayed.response_body.bytes, b"ok");
    assert!(
        replayed
            .request_headers
            .iter()
            .any(|(name, value)| name.eq_ignore_ascii_case("x-original") && value == "yes")
    );
    let sent = received.lock().unwrap().clone();
    assert!(sent[0].starts_with("GET /one HTTP/1.1"), "{}", sent[0]);
    assert!(
        sent[0].to_lowercase().contains("x-original: yes"),
        "{}",
        sent[0]
    );
    // as an operator edited it.
    let edited = acedia_net::ReplayRequest {
        method: "POST".into(),
        url: format!("http://{address}/one"),
        headers: vec![acedia_net::ReplayHeader {
            name: "X-Edited".into(),
            value: "yes".into(),
        }],
        body: b"{}".to_vec(),
        apply_rules: false,
    };
    let replayed = app
        .replay_traffic(stored.id, Some(edited.clone()))
        .await
        .unwrap();
    assert_eq!(replayed.method, "POST");
    assert_eq!(replayed.request_body.bytes, b"{}");
    let sent = received.lock().unwrap().clone();
    assert!(sent[1].starts_with("POST /one HTTP/1.1"), "{}", sent[1]);
    assert!(sent[1].ends_with("{}"), "{}", sent[1]);
    // everything below is refused before any connection is opened.
    let before = received.lock().unwrap().len();
    let mut rules = edited.clone();
    rules.apply_rules = true;
    assert!(
        app.replay_traffic(stored.id, Some(rules))
            .await
            .unwrap_err()
            .to_string()
            .contains("rewrite rules")
    );
    assert_eq!(
        app.replay_traffic(Id::new_v4(), None)
            .await
            .unwrap_err()
            .to_string(),
        "unknown exchange"
    );
    let mut upgrade = edited.clone();
    upgrade.headers.push(acedia_net::ReplayHeader {
        name: "Upgrade".into(),
        value: "websocket".into(),
    });
    assert!(
        app.replay_traffic(stored.id, Some(upgrade))
            .await
            .unwrap_err()
            .to_string()
            .contains("cannot be replayed")
    );
    // an exchange outside the scope of its task opens no connection.
    let mut outside = stored.clone();
    outside.id = Id::new_v4();
    // a host no rule of the task or its company names. the name is under a
    // reserved domain, so it could not resolve even if the gate failed.
    outside.url = "http://replay-fixture.invalid/outside".into();
    outside.request_headers[1].1 = "replay-fixture.invalid".into();
    traffic.insert(outside.clone()).unwrap();
    assert_eq!(
        app.replay_traffic(outside.id, None)
            .await
            .unwrap_err()
            .to_string(),
        "target is not authorized for replay"
    );
    // an exchange that belongs to no task has no scope to check against.
    let mut orphan = stored.clone();
    orphan.id = Id::new_v4();
    orphan.task_id = None;
    traffic.insert(orphan.clone()).unwrap();
    assert!(
        app.replay_traffic(orphan.id, None)
            .await
            .unwrap_err()
            .to_string()
            .contains("belongs to no task")
    );
    // a task that is not authorized replays nothing.
    app.workspace
        .write()
        .tasks
        .get_mut(&task)
        .unwrap()
        .authorized = false;
    assert!(app.replay_traffic(stored.id, None).await.is_err());
    assert_eq!(received.lock().unwrap().len(), before);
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

/// an installed program, looked up on the path of this process.
fn installed(program: &str) -> Option<std::path::PathBuf> {
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|directory| directory.join(program))
            .find(|path| path.is_file())
    })
}

/// a loopback laboratory with one marker that only a local template knows.
async fn marked_laboratory() -> (
    std::net::SocketAddr,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut request = [0_u8; 4096];
            let read = stream.read(&mut request).await.unwrap_or(0);
            let head = String::from_utf8_lossy(&request[..read]).into_owned();
            let path = head
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .unwrap_or_default()
                .to_owned();
            sink.lock().unwrap().push(path.clone());
            let answer = if path.ends_with("/health") {
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 52\r\nConnection: close\r\n\r\n{\"service\":\"acedia-fixture-7f3a\",\"version\":\"lab\"}"
            } else {
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            };
            let _ = stream.write_all(answer.as_bytes()).await;
        }
    });
    (address, seen)
}

/// one scan with the installed nuclei engine, as an operator runs it: the
/// settings name the engine and a template, the capture switch is on, and a
/// worker calls the tool. the engine talks to the loopback laboratory only.
/// the test is skipped when the engine is not installed, so the default suite
/// stays hermetic and the stand-in tests remain the rule.
#[tokio::test]
async fn the_installed_nuclei_engine_scans_the_loopback_laboratory() {
    use acedia_core::model::{Asset, AssetKind, EdgeKind, NodeKind};
    let Some(program) = installed("nuclei") else {
        eprintln!("nuclei is not installed on the path of this process; skipped");
        return;
    };
    let home = home();
    let app = seeded(&home);
    let task = only_task(&app);
    let (lab, seen) = marked_laboratory().await;
    let target = format!("http://127.0.0.1:{}/", lab.port());
    let templates = tempfile::tempdir().unwrap();
    std::fs::write(
        templates.path().join("acedia-fixture-marker.yaml"),
        concat!(
            "id: acedia-fixture-marker\n",
            "info:\n",
            "  name: acedia local laboratory marker\n",
            "  author: acedia\n",
            "  severity: info\n",
            "  description: marks the loopback laboratory of the acedia tests.\n",
            "http:\n",
            "  - method: GET\n",
            "    path:\n",
            "      - \"{{BaseURL}}/health\"\n",
            "    matchers:\n",
            "      - type: word\n",
            "        part: body\n",
            "        words:\n",
            "          - \"acedia-fixture-7f3a\"\n",
        ),
    )
    .unwrap();
    // the operator names the engine and the template, and turns capture on.
    app.select_execution(ExecutionChoice::LocalDevelopment)
        .unwrap();
    app.set_nuclei_config(Some(NucleiConfig {
        program,
        templates: templates.path().to_path_buf(),
        rate_limit: 20,
        concurrency: 2,
    }))
    .unwrap();
    let proxy = app
        .start_capture("127.0.0.1:0".parse().unwrap(), None)
        .unwrap();
    assert!(proxy.ip().is_loopback());
    {
        let company = app.workspace.read().tasks[&task].company_id;
        app.workspace
            .write()
            .insert_asset(Asset::new(company, AssetKind::Ip, "127.0.0.1", None));
    }
    app.start(task).unwrap();
    let intent = app
        .workspace
        .write()
        .claim_next(task, "worker-0", "mock", 1800)
        .unwrap();
    let fence = app.workspace.read().nodes[&intent].fence;
    let ctx = acedia_agent::ToolContext::worker(task, intent, fence, "worker-0");
    let result = app
        .runtime()
        .call(
            &ctx,
            "nuclei_scan",
            json!({"targets": [target], "timeout_secs": 120}),
        )
        .await;
    assert!(result.ok, "{}", result.output);
    let start = result.output.find("<untrusted_output_").map_or(0, |index| {
        result.output[index..]
            .find('\n')
            .map_or(0, |offset| index + offset + 1)
    });
    let end = result
        .output
        .rfind("\n</untrusted_output_")
        .unwrap_or(result.output.len());
    let reply: serde_json::Value = serde_json::from_str(&result.output[start..end]).unwrap();
    // the engine ran the template, matched the marker and finished cleanly.
    assert_eq!(reply["complete"], true, "{reply}");
    assert_eq!(reply["records"], 1, "{reply}");
    let items = reply["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{reply}");
    assert_eq!(items[0]["template"], "acedia-fixture-marker", "{reply}");
    assert_eq!(items[0]["severity"], "info");
    assert_eq!(reply["matches_by_severity"], json!({"info": 1}));
    // the match is stored as third-party intelligence, not as a finding.
    let fact: Id = reply["fact_id"].as_str().unwrap().parse().unwrap();
    {
        let workspace = app.workspace.read();
        let node = &workspace.nodes[&fact];
        assert_eq!(node.kind, NodeKind::Fact);
        assert_eq!(node.title, "nuclei scan: 1 matches on 1 targets");
        let fields: serde_json::Value = serde_json::from_str(&node.body).unwrap();
        assert_eq!(fields["kind"], "nuclei_scan");
        assert_eq!(fields["source"], "third_party_intel");
        assert_eq!(fields["complete"], true);
        assert!(
            workspace.edges.iter().any(|edge| edge.from == intent
                && edge.to == fact
                && edge.kind == EdgeKind::Yields),
            "the scan is linked to the direction"
        );
    }
    // the engine asked the laboratory for the one path of the template, and
    // the request reached it through the recording proxy.
    let paths = seen.lock().unwrap().clone();
    assert!(paths.iter().any(|path| path == "/health"), "{paths:?}");
    assert!(
        paths.iter().all(|path| path == "/health"),
        "the engine asked for another path: {paths:?}"
    );
    // the engine reaches the laboratory directly. a proxy named through the
    // environment is never used for a loopback address, so a scan of a target
    // on this machine leaves no recorded traffic. other hosts pass through the
    // recording proxy.
    let recorded = app
        .runtime()
        .traffic
        .as_ref()
        .unwrap()
        .list()
        .into_iter()
        .filter(|exchange| exchange.task_id == Some(task))
        .count();
    assert_eq!(recorded, 0);
    // the output of the engine is kept with the task.
    let output = reply["output_file"].as_str().unwrap();
    let kept = app
        .runtime()
        .run_root
        .as_ref()
        .expect("a task directory")
        .join(task.to_string())
        .join(output);
    assert!(kept.is_file(), "{}", kept.display());
}

/// a task that runs on its own gets its proxy credentials when it starts,
/// and a proxy that starts under running tasks gives them too. no person has
/// to ask for the proxy address first.
#[tokio::test]
async fn a_running_task_gets_its_proxy_credentials_without_a_person_asking() {
    let first_home = home();
    let app = seeded(&first_home);
    let task = only_task(&app);
    let credentials = |app: &AppRuntime| {
        app.runtime()
            .proxy_link
            .as_ref()
            .and_then(|link| link.url_for(task))
    };
    app.start(task).unwrap();
    // no proxy is running, so there is nothing to hand out.
    assert!(credentials(&app).is_none());
    app.start_capture("127.0.0.1:0".parse().unwrap(), None)
        .unwrap();
    // the proxy started while the task was running.
    let first = credentials(&app).expect("the running task has credentials");
    assert!(first.starts_with("http://") && first.contains('@'));
    // a task that starts under a running proxy has them at once.
    // a paused task keeps its token, but its scope is withdrawn at the proxy,
    // so the token grants nothing until the task resumes.
    app.pause(task).unwrap();
    assert!(app.access.scope_of(task).is_none());
    app.resume(task).unwrap();
    assert!(app.access.scope_of(task).is_some());
    assert_eq!(credentials(&app).as_deref(), Some(first.as_str()));
    let second = home();
    let other = seeded(&second);
    let other_task = only_task(&other);
    other
        .start_capture("127.0.0.1:0".parse().unwrap(), None)
        .unwrap();
    assert!(
        other
            .runtime()
            .proxy_link
            .as_ref()
            .unwrap()
            .url_for(other_task)
            .is_none()
    );
    other.start(other_task).unwrap();
    assert!(
        other
            .runtime()
            .proxy_link
            .as_ref()
            .unwrap()
            .url_for(other_task)
            .is_some()
    );
}

#[tokio::test]
async fn model_calls_are_stored_by_size_and_the_measurement_can_be_turned_off() {
    let home = home();
    let app = seeded(&home);
    let task = only_task(&app);
    app.start(task).unwrap();
    let _ = app.step(task).await;
    // one row for each call the step made.
    let stored = app.database().list_json("llm_context").unwrap();
    assert!(!stored.is_empty(), "a model call was measured");
    let shown = format!("{stored:?}");
    assert!(
        !shown.contains("intent context"),
        "no prompt text is stored"
    );
    assert!(!shown.contains("inspect the local fixture"));
    for (_, document) in &stored {
        // a row holds sizes, counts and names only.
        for key in [
            "tool_count",
            "message_count",
            "system_static_bytes",
            "system_dynamic_bytes",
            "tools_bytes",
            "messages_user_bytes",
            "tool_result_bytes",
            "input_tokens",
            "cache_read_tokens",
            "success",
        ] {
            assert!(document.get(key).is_some(), "{key} missing from {document}");
        }
        assert!(document.get("messages").is_none() && document.get("content").is_none());
    }
    // the newest come first.
    let samples = app.context_samples(50).unwrap();
    assert_eq!(samples.len(), stored.len());
    assert!(samples[0].at >= samples[samples.len() - 1].at);
    assert!(samples.iter().all(|sample| sample.task_id == Some(task)));
    assert_eq!(samples[0].role, "worker");
    // switched off, no call is measured, and the choice survives a reopen.
    app.set_context_telemetry(false).unwrap();
    assert!(!app.context_telemetry());
    let before = app.context_samples(500).unwrap().len();
    let _ = app.step(task).await;
    assert_eq!(app.context_samples(500).unwrap().len(), before);
    drop(app);
    let app = AppRuntime::open_with(home.directory.path(), home.transport.clone()).unwrap();
    assert!(!app.context_telemetry());
    app.set_context_telemetry(true).unwrap();
    assert!(app.context_telemetry());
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
            .filter(|event| *event == "context_telemetry_set")
            .count(),
        2
    );
    // the history is bounded: the oldest rows go first.
    let document = serde_json::to_value(&samples[0]).unwrap();
    for index in 0..2100 {
        app.database()
            .put_json(
                "llm_context",
                &format!("{index:013}-00000000-0000-0000-0000-000000000000"),
                &document,
            )
            .unwrap();
    }
    app.set_nuclei_config(app.nuclei_config()).unwrap();
    let task = only_task(&app);
    let _ = app.step(task).await;
    let kept = app.database().list_json("llm_context").unwrap();
    assert!(kept.len() <= 2000, "{} rows kept", kept.len());
    // the newest rows are the ones that stay.
    assert!(
        kept.iter()
            .all(|(key, _)| !key.starts_with("0000000000000-"))
    );
}

#[tokio::test]
async fn turning_the_target_gate_off_is_an_audited_choice_tied_to_the_selected_task() {
    let home = home();
    let app = seeded(&home);
    let task = only_task(&app);
    let review = app.workspace.read().task_review(task).unwrap();
    // the task has scope rules, so its gate is on, and nobody turned it off.
    {
        let workspace = app.workspace.read();
        assert!(workspace.tasks[&task].target_gate);
        assert!(!workspace.tasks[&task].target_gate_opt_out);
        let posture = app.target_gate_posture().unwrap();
        assert_eq!(posture.ungated_unfinished_tasks, 0);
        assert_eq!(posture.turbo_unfinished_tasks, 0);
    }
    // the gate is turned off only for the exact task the operator selected.
    // a change to the task makes the earlier selection stale.
    app.add_scope_rule(review, acedia_core::ScopeDecision::Allow, "127.0.0.2")
        .unwrap();
    let refused = app.set_target_gate(review, false).unwrap_err().to_string();
    assert!(
        refused.contains("changed") || refused.contains("selection"),
        "{refused}"
    );
    assert!(app.workspace.read().tasks[&task].target_gate);
    let review = app.workspace.read().task_review(task).unwrap();
    app.set_target_gate(review, false).unwrap();
    {
        let workspace = app.workspace.read();
        let task = &workspace.tasks[&task];
        assert!(!task.target_gate && task.target_gate_opt_out);
        let posture = app.target_gate_posture().unwrap();
        assert_eq!(posture.ungated_unfinished_tasks, 1);
        assert_eq!(posture.explicit_opt_out_tasks, 1);
    }
    // the choice leaves an audit row and an activity.
    let events: Vec<String> = app
        .database()
        .audit_events(None)
        .unwrap()
        .into_iter()
        .map(|record| record.event)
        .collect();
    assert!(events.contains(&"target_gate_off".to_owned()));
    assert_eq!(
        events
            .iter()
            .filter(|event| *event == "target_gate_off")
            .count(),
        1
    );
    let activities = app.workspace.read().activities.clone();
    assert!(
        activities.iter().any(|activity| {
            activity.task_id == Some(task) && activity.event == "target_gate_off"
        })
    );
    // a new review carries the changed task, and the gate comes back on.
    let review = app.workspace.read().task_review(task).unwrap();
    app.set_target_gate(review, true).unwrap();
    {
        let workspace = app.workspace.read();
        let task = &workspace.tasks[&task];
        assert!(task.target_gate && !task.target_gate_opt_out);
    }
    assert_eq!(
        app.target_gate_posture().unwrap().ungated_unfinished_tasks,
        0
    );
    // another process changes the stored tasks. the count is then an error,
    // so that a panel never shows a zero it cannot vouch for.
    let other = AppRuntime::open_with(home.directory.path(), home.transport.clone()).unwrap();
    let review = other.workspace.read().task_review(task).unwrap();
    other.set_target_gate(review, false).unwrap();
    let error = app.target_gate_posture().unwrap_err().to_string();
    assert!(error.contains("changed"), "{error}");
    drop(other);
    // the count stays unavailable to a runtime that fell behind. it is not
    // read from the state that runtime still holds.
    assert!(app.target_gate_posture().is_err());
    // a reopened application reads the stored tasks and counts the choice.
    drop(app);
    let app = AppRuntime::open_with(home.directory.path(), home.transport.clone()).unwrap();
    let task = only_task(&app);
    assert!(app.workspace.read().tasks[&task].target_gate_opt_out);
    let posture = app.target_gate_posture().unwrap();
    assert_eq!(posture.explicit_opt_out_tasks, 1);
    assert_eq!(posture.ungated_unfinished_tasks, 1);
}

#[tokio::test]
async fn turbo_mode_is_switched_by_the_operator_tied_to_the_selected_task_and_counted() {
    let home = home();
    let app = seeded(&home);
    let task = only_task(&app);
    let review = app.workspace.read().task_review(task).unwrap();
    assert!(!app.workspace.read().tasks[&task].turbo);
    assert_eq!(app.target_gate_posture().unwrap().turbo_unfinished_tasks, 0);
    // a change to the task makes the earlier selection stale.
    app.add_scope_rule(review, acedia_core::ScopeDecision::Allow, "127.0.0.2")
        .unwrap();
    assert!(app.set_turbo(review, true).is_err());
    assert!(!app.workspace.read().tasks[&task].turbo);
    let review = app.workspace.read().task_review(task).unwrap();
    // the mode is switched on for the task as it stands.
    app.set_turbo(review, true).unwrap();
    assert!(app.workspace.read().tasks[&task].turbo);
    assert_eq!(app.target_gate_posture().unwrap().turbo_unfinished_tasks, 1);
    // the gate of the task is not changed by the mode.
    assert!(app.workspace.read().tasks[&task].target_gate);
    // the switch changed the task, so the selection of before is stale.
    assert!(app.set_turbo(review, false).is_err());
    let review = app.workspace.read().task_review(task).unwrap();
    app.set_turbo(review, false).unwrap();
    assert!(!app.workspace.read().tasks[&task].turbo);
    assert_eq!(app.target_gate_posture().unwrap().turbo_unfinished_tasks, 0);
    // each switch leaves an audit row and an activity.
    let events: Vec<String> = app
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
    let activities = app.workspace.read().activities.clone();
    assert!(activities.iter().any(|activity| {
        activity.task_id == Some(task)
            && activity.actor == "operator"
            && activity.event == "turbo_on"
    }));
    // the mode is stored with the home. it is read again by a new process.
    let review = app.workspace.read().task_review(task).unwrap();
    app.set_turbo(review, true).unwrap();
    drop(app);
    let app = AppRuntime::open_with(home.directory.path(), home.transport.clone()).unwrap();
    let task = only_task(&app);
    assert!(app.workspace.read().tasks[&task].turbo);
    assert_eq!(app.target_gate_posture().unwrap().turbo_unfinished_tasks, 1);
}

#[tokio::test]
async fn the_judge_is_named_by_the_operator_kept_with_the_home_and_never_invented() {
    let home = home();
    let app = seeded(&home);
    // without a judge, a command that no rule decides waits for an operator.
    assert_eq!(app.judge(), None);
    // a judge must be a profile the operator saved.
    assert!(app.set_judge(Some("missing".into())).is_err());
    assert_eq!(app.judge(), None);
    let mut profile = acedia_llm::Profile::lore();
    profile.id = "judge".into();
    profile.name = "judge".into();
    app.add_desktop_profile(profile).unwrap();
    app.set_judge(Some("judge".into())).unwrap();
    assert_eq!(app.judge(), Some("judge".into()));
    let events: Vec<String> = app
        .database()
        .audit_events(None)
        .unwrap()
        .into_iter()
        .map(|record| record.event)
        .collect();
    assert!(events.contains(&"judge_set".to_owned()));
    // the choice is kept with the home and read again by a new process.
    drop(app);
    let app = AppRuntime::open_with(home.directory.path(), home.transport.clone()).unwrap();
    assert_eq!(app.judge(), Some("judge".into()));
    // it can be removed again.
    app.set_judge(None).unwrap();
    assert_eq!(app.judge(), None);
    drop(app);
    let app = AppRuntime::open_with(home.directory.path(), home.transport.clone()).unwrap();
    assert_eq!(app.judge(), None);
}

#[tokio::test]
async fn a_scope_rule_is_stored_in_one_form_or_refused_with_its_reason() {
    use acedia_core::ScopeDecision;
    let home = home();
    let app = seeded(&home);
    let task = only_task(&app);
    // a rule in upper case is stored in its canonical form.
    let review = app.workspace.read().task_review(task).unwrap();
    app.add_scope_rule(review, ScopeDecision::Allow, "*.Example.TEST.")
        .unwrap();
    assert!(
        app.workspace.read().tasks[&task]
            .scope
            .contains(&acedia_core::ScopeRule::allow("*.example.test"))
    );
    // each kind of rule is stored.
    for (written, stored) in [
        ("CIDR:10.1.2.3/8", "cidr:10.0.0.0/8"),
        ("Fuzzy:Example", "fuzzy:example"),
        ("fuzzyip:10.0.", "fuzzyip:10.0."),
        (
            "URL:https://Example.test/Login",
            "url:https://example.test/login",
        ),
        ("fuzzyurl:/admin", "fuzzyurl:/admin"),
    ] {
        // each rule changes the task, so the selection is taken again.
        let review = app.workspace.read().task_review(task).unwrap();
        app.add_scope_rule(review, ScopeDecision::Deny, written)
            .unwrap();
        assert!(
            app.workspace.read().tasks[&task]
                .scope
                .iter()
                .any(|rule| rule.pattern == stored),
            "{written}"
        );
    }
    // a rule that would never match is refused with its reason.
    let review = app.workspace.read().task_review(task).unwrap();
    for (written, reason) in [
        ("com", "a single label"),
        ("127.1", "an address"),
        ("cidr:10.0.0.0/33", "not a range"),
        ("url:/login", "not a URL"),
        ("fuzzyip:zz", "no part of an address"),
        ("exa<mple.test", "no part of a name"),
    ] {
        let error = app
            .add_scope_rule(review, ScopeDecision::Allow, written)
            .unwrap_err()
            .to_string();
        assert!(error.contains(reason), "{written}: {error}");
    }
    // nothing refused was stored: the task keeps its two rules of the fixture
    // and the six that were accepted.
    assert_eq!(app.workspace.read().tasks[&task].scope.len(), 8);
}

#[tokio::test]
async fn the_noise_profile_is_set_by_the_operator_and_kept_with_the_home() {
    use acedia_net::NoiseProfile;
    let home = home();
    let app = seeded(&home);
    // no request waits until an operator chooses a profile.
    assert_eq!(app.noise(), NoiseProfile::Off);
    app.set_noise(NoiseProfile::Quiet).unwrap();
    assert_eq!(app.noise(), NoiseProfile::Quiet);
    // the same profile paces the requests of acedia's own http client, so that
    // each of the two paces its own requests and none is paced twice.
    assert_eq!(
        app.runtime().http.as_ref().map(|http| http.noise()),
        Some(NoiseProfile::Quiet)
    );
    let events: Vec<String> = app
        .database()
        .audit_events(None)
        .unwrap()
        .into_iter()
        .map(|record| record.event)
        .collect();
    assert_eq!(
        events.iter().filter(|event| *event == "noise_set").count(),
        1
    );
    // the profile is kept with the home and read again by a new process.
    drop(app);
    let app = AppRuntime::open_with(home.directory.path(), home.transport.clone()).unwrap();
    assert_eq!(app.noise(), NoiseProfile::Quiet);
    app.set_noise(NoiseProfile::Off).unwrap();
    assert_eq!(app.noise(), NoiseProfile::Off);
}

#[tokio::test]
async fn a_traffic_archive_moves_between_homes_and_leaves_what_a_home_holds() {
    use acedia_net::archive::ArchiveOptions;
    use acedia_net::traffic::{CapturedBody, Exchange};
    let source_home = home();
    let source = seeded(&source_home);
    let task = only_task(&source);
    let traffic = source.runtime().traffic.as_ref().unwrap();
    let exchange = Exchange {
        id: Id::new_v4(),
        task_id: Some(task),
        session_id: None,
        source: "recording proxy".into(),
        created_at: 50,
        method: "GET".into(),
        url: "https://app.example.test/login".into(),
        request_headers: vec![("authorization".into(), "Bearer local-fixture-token".into())],
        request_body: CapturedBody::new(Vec::new()),
        response_status: Some(200),
        response_headers: vec![("content-type".into(), "text/plain".into())],
        response_body: CapturedBody::new(b"the local answer".to_vec()),
        duration_ms: 3,
        parent_id: None,
        labels: Default::default(),
        sequence: 0,
    };
    let id = exchange.id;
    traffic.insert(exchange).unwrap();
    traffic
        .insert(Exchange {
            id: Id::new_v4(),
            url: "https://other.example.test/x".into(),
            ..serde_json::from_value(serde_json::to_value(traffic.get(id).unwrap()).unwrap())
                .unwrap()
        })
        .unwrap();
    let archive_dir = source_home.directory.path().join("archive");
    // the archive holds the exchanges of the named host only.
    let export = source
        .export_traffic_archive(&["app.example.test".into()], None, &archive_dir)
        .unwrap();
    assert_eq!((export.exported, export.total_matched), (1, 1));
    assert!(archive_dir.join("traffic.json").is_file());
    // another home restores it. the exchange is whole: its raw header can be
    // opened there, under the key of that home.
    let target_home = home();
    let target = seeded(&target_home);
    let imported = target.import_traffic_archive(&archive_dir).unwrap();
    assert_eq!(
        (imported.imported, imported.skipped, imported.failed),
        (1, 0, 0)
    );
    let restored = target.runtime().traffic.as_ref().unwrap().get(id).unwrap();
    assert_eq!(restored.url, "https://app.example.test/login");
    assert_eq!(restored.task_id, Some(task));
    assert_eq!(restored.response_body.bytes, b"the local answer");
    assert_eq!(
        target
            .runtime()
            .traffic
            .as_ref()
            .unwrap()
            .raw_request_headers(id)
            .unwrap(),
        vec![(
            "authorization".to_owned(),
            "Bearer local-fixture-token".to_owned()
        )]
    );
    // a repeated restore changes nothing.
    let again = target.import_traffic_archive(&archive_dir).unwrap();
    assert_eq!((again.imported, again.skipped), (0, 1));
    // each transfer left an audit row.
    for (runtime, event) in [
        (&source, "traffic_archive_exported"),
        (&target, "traffic_archive_imported"),
    ] {
        assert!(
            runtime
                .database()
                .audit_events(None)
                .unwrap()
                .iter()
                .any(|record| record.event == event),
            "{event}"
        );
    }
    // a directory with no archive is refused with its reason.
    let empty = tempfile::tempdir().unwrap();
    let refused = target
        .import_traffic_archive(empty.path())
        .unwrap_err()
        .to_string();
    assert!(refused.contains("no traffic.json"), "{refused}");
    let _ = ArchiveOptions::bounded();
}
