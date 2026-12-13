#![forbid(unsafe_code)]

use super::*;
use acedia_core::{Id, ScopeRule, Task, TaskPhase, Workspace};
use acedia_llm::MockTransport;
use rune::{Env, Runtime};
use std::fs;
use std::sync::Arc;

struct Fixture {
    shell: Runtime<DesktopShell>,
    /// shifts the frame clock of later clicks. every simulated click would
    /// otherwise run at the same timestamp, and a real interface has a
    /// monotonic clock.
    epoch: f64,
    app: AppRuntime,
    first: Id,
    second: Id,
    home: tempfile::TempDir,
    /// the model of the fixture. a test gives it the answers it needs.
    transport: Arc<MockTransport>,
}

fn fixture(phase: TaskPhase) -> Fixture {
    let home = tempfile::tempdir().unwrap();
    let transport = Arc::new(MockTransport::default());
    let app = AppRuntime::open_with(home.path(), transport.clone()).unwrap();
    let mut ws = Workspace::default();
    let mut add = |name| {
        let company = ws.add_company(name, vec![ScopeRule::allow("localhost")]);
        let mut task = Task::new(company, "same title", vec![]);
        task.authorized = true;
        let id = ws.create_task(task).unwrap();
        ws.tasks.get_mut(&id).unwrap().phase = phase;
        id
    };
    let first = add("fixture one");
    let second = add("fixture two");
    ws.activity(Some(first), "operator", "fixture", "first only");
    ws.activity(Some(second), "operator", "fixture", "second only");
    let mut state = AppState::basic(ws.clone());
    state.selected_task = Some(first);
    app.replace_workspace(ws).unwrap();
    app.save("operator", "fixture").unwrap();
    let desktop = DesktopShell::with_runtime(state, Some(app.clone()));
    let mut shell = Runtime::new(
        desktop,
        render_shell,
        (VIEWPORT_W, VIEWPORT_H),
        Env::new(true, 1.0),
    );
    shell.frame(0.0);
    shell.frame(0.016);
    Fixture {
        shell,
        epoch: 0.0,
        app,
        first,
        second,
        home,
        transport,
    }
}

impl Fixture {
    // Use real pointer events, but leave the application's poll until the
    // selection has moved. The two rows deliberately have the same title.
    fn click(&mut self, key: &str) {
        let (x, y) = self
            .shell
            .find(key)
            .unwrap_or_else(|| panic!("missing {key}"));
        self.shell.pointer_move(x, y);
        self.shell.pointer_down(x, y);
        self.shell.pointer_up(x, y);
        for step in 0..16 {
            self.shell.frame(1.0 + self.epoch + step as f64 / 60.0);
        }
    }

    /// presses a button and returns everything it queued.
    fn queue(&mut self, key: &str) -> Vec<UiOp> {
        if key == "report-export" {
            self.click("ws-4");
        }
        self.click(key);
        assert!(!self.shell.state.ui.pending_ops.is_empty(), "{key}");
        self.shell.state.ui.pending_ops.clone()
    }

    /// "new task" opens a form. the company starts as the selected task's.
    fn open_task_form(&mut self) {
        self.click("new-task");
        assert!(self.shell.state.ui.task_form.open);
        assert!(
            self.shell.state.ui.pending_ops.is_empty(),
            "opening a form queues nothing"
        );
    }

    fn fill_task_form(&mut self, title: &str, targets: &str) {
        self.open_task_form();
        self.type_field("task-title", title);
        self.type_field("task-targets", targets);
        self.click("task-authorized");
    }

    /// types an operator direction for the selected task and queues it.
    fn type_intent(&mut self, summary: &str) {
        let queued = self.shell.state.ui.pending_ops.len();
        self.click("task-queue-intent");
        assert!(self.shell.state.ui.intent_form.form.open);
        // opening the form queues nothing; saving the typed text does.
        assert_eq!(self.shell.state.ui.pending_ops.len(), queued);
        self.type_field("intent-summary", summary);
        self.click("intent-save");
        assert_eq!(self.shell.state.ui.pending_ops.len(), queued + 1);
    }

    fn switch(&mut self) {
        if self.shell.state.ui.active_workspace != 0 {
            self.click("ws-0");
        }
        self.click(&format!("task-{}", self.second));
        assert_eq!(self.shell.state.ui.selected_task, Some(self.second));
        assert!(self.shell.state.poll_step());
    }

    fn type_field(&mut self, key: &str, value: &str) {
        self.click(key);
        assert!(self.shell.state.ui.form_editing(), "{key} did not focus");
        for c in value.chars() {
            let event = KeyEvent {
                key: rune::Key::Text(c.to_string()),
                mods: Default::default(),
            };
            assert!(
                !self.shell.state.ui.handle_key_event(&event),
                "shortcut stole {c}"
            );
            self.shell.key(event);
        }
        self.shell.frame(2.0 + self.epoch);
    }

    fn enter_profile(&mut self) {
        self.click("ws-2");
        self.click("models-add");
        assert!(self.shell.state.ui.profile_form.open);
        self.click("profile-responses");
        self.type_field("profile-id", "local");
        self.type_field("profile-model", "Chat/Test:1");
        self.type_field("profile-base", "https://fixture.invalid/V1/");
    }

    /// the text the interface shows after one more frame.
    fn rendered(&mut self) -> Vec<String> {
        self.shell.frame(4.0);
        self.shell
            .elements()
            .iter()
            .filter_map(|el| el.text.clone())
            .collect()
    }

    fn no_reports(&self) {
        for id in [self.first, self.second] {
            assert!(
                !self
                    .home
                    .path()
                    .join("tasks")
                    .join(id.to_string())
                    .join("findings.md")
                    .exists()
            );
        }
        assert!(!self.home.path().join("reports").exists());
    }
}

fn switched(phase: TaskPhase, key: &str) {
    let mut f = fixture(phase);
    let before = f.app.workspace.read().clone();
    f.queue(key);
    f.switch();
    assert_eq!(
        f.app.task(f.second).unwrap().phase,
        phase,
        "{key} moved to another task"
    );
    assert_eq!(
        f.app.task(f.first).unwrap().phase,
        phase,
        "{key} survived deselection"
    );
    assert_eq!(f.app.workspace.read().tasks.len(), 2);
    assert_eq!(
        f.app.database().load_workspace_at("local").unwrap(),
        Some((1, before.clone()))
    );
    assert_eq!(*f.app.workspace.read(), before);
    assert_eq!(f.app.database().audit_events(None).unwrap().len(), 1);
    f.no_reports();
}

#[test]
fn start_click_never_moves_to_another_ready_task() {
    switched(TaskPhase::Ready, "task-start");
}

#[test]
fn pause_click_never_moves_to_another_running_task() {
    switched(TaskPhase::Running, "task-pause");
}

#[test]
fn resume_click_never_moves_to_another_paused_task() {
    switched(TaskPhase::Paused, "task-resume");
}

#[test]
fn a_new_task_keeps_the_company_and_targets_that_were_typed() {
    let mut f = fixture(TaskPhase::Running);
    let owner = f.app.task(f.first).unwrap().company_id;
    // the title mixes the theme and panel shortcuts: typing must not fire them.
    f.fill_task_form("hello review", "127.0.0.1");
    f.click("task-save");
    assert!(f.shell.state.ui.dark && f.shell.state.ui.panels_locked);
    // a selection change before the poll does not retarget the request: it
    // carries the company and targets that were in the form.
    f.click(&format!("task-{}", f.second));
    assert_eq!(f.shell.state.ui.pending_ops.len(), 1);
    assert!(f.shell.state.poll_step());
    let created = f.shell.state.ui.selected_task.unwrap();
    assert_ne!(created, f.first);
    assert_ne!(created, f.second);
    let task = f.app.task(created).unwrap();
    assert_eq!(task.company_id, owner);
    assert_eq!(task.title, "hello review");
    assert!(task.authorized);
    assert_eq!(task.phase, TaskPhase::Ready);
    let scope: Vec<_> = task.scope.iter().map(|rule| rule.pattern.clone()).collect();
    assert_eq!(scope, ["localhost", "127.0.0.1"]);
    assert!(task.budget.max_tokens > 0, "the budget is bounded");
    assert!(!f.shell.state.ui.task_form.open);
    assert!(!f.shell.state.ui.task_authorized);
    assert!(f.shell.state.ui.task_error.is_none());
}

#[test]
fn a_deny_rule_needs_a_second_click_to_leave_and_a_budget_can_be_set() {
    use acedia_core::ScopeDecision;
    let mut f = fixture(TaskPhase::Ready);
    // the rule rows sit below the task details: give the panel room.
    f.shell.update(|desktop, _| {
        desktop.ui.toggle_panels_locked();
        desktop.ui.panel_mut(PanelKind::Tasks).h = 740.0;
    });
    f.shell.frame(2.0);
    // a deny rule is typed in the scope form of the assets panel.
    f.click("ws-3");
    f.click("assets-add");
    f.click("scope-deny");
    f.type_field("scope-pattern", "10.0.0.1");
    f.click("scope-save");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    let scope = f.app.task(f.first).unwrap().scope;
    assert_eq!(
        scope
            .iter()
            .map(|rule| (rule.decision, rule.pattern.as_str()))
            .collect::<Vec<_>>(),
        [
            (ScopeDecision::Allow, "localhost"),
            (ScopeDecision::Deny, "10.0.0.1")
        ]
    );
    assert!(!f.shell.state.ui.scope_form.form.open);
    // removing a deny rule can widen the task: the first click only asks.
    f.click("ws-0");
    f.click("scope-remove-1");
    assert!(f.shell.state.ui.pending_ops.is_empty());
    f.click("scope-keep-1");
    assert!(f.shell.state.ui.pending_ops.is_empty());
    f.click("scope-remove-1");
    f.click("scope-confirm-1");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    assert_eq!(
        f.app.task(f.first).unwrap().scope.len(),
        1,
        "the confirmed deny rule is removed"
    );
    assert!(f.shell.state.ui.scope_confirm.is_none());
    // an allow rule narrows the task, so it goes at once.
    f.click("scope-remove-0");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    assert!(f.app.task(f.first).unwrap().scope.is_empty());
    assert_eq!(f.app.task(f.second).unwrap().scope.len(), 1);
    // the budget form changes the budget of the selected task only.
    f.click("task-budget");
    // clicking a field that already has focus must keep it: the operator
    // moves the caret that way.
    // typing in the budget field must not fire a workspace, panel or theme
    // shortcut: the letters h, l and t are all in the typed text.
    f.type_field("budget-tokens", "hello");
    assert!(f.shell.state.ui.dark, "t switched the theme");
    assert!(!f.shell.state.ui.panels_locked, "l switched the panel lock");
    assert_eq!(f.shell.state.ui.active_workspace, 0, "h hid the panels");
    // the form opens with the current budget. this task has none, so both
    // fields start at the smallest figure: replace them as an operator would.
    f.shell.update(|desktop, _| {
        desktop.ui.budget_form.form.fields[0].text.clear();
        desktop.ui.budget_form.form.fields[1].text.clear();
    });
    f.shell.frame(60.0);
    f.type_field("budget-tokens", "500000");
    f.type_field("budget-turns", "1000");
    f.click("budget-save");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    let budget = f.app.task(f.first).unwrap().budget;
    assert_eq!((budget.max_tokens, budget.max_turns), (500_000, 1_000));
    assert_eq!(f.app.task(f.second).unwrap().budget.max_tokens, 0);
    assert!(!f.shell.state.ui.budget_form.form.open);
    // a budget below the minimum is refused and the form keeps its text.
    // the second visit runs on a later clock: same-time clicks at one
    // position read as one repeated gesture.
    f.epoch = 50.0;
    f.click("task-budget");
    f.type_field("budget-tokens", "50000");
    f.click("budget-save");
    assert!(f.shell.state.ui.pending_ops.is_empty());
    assert!(f.shell.state.ui.budget_form.form.open);
    assert!(
        f.shell
            .state
            .ui
            .budget_form
            .form
            .notice
            .as_deref()
            .is_some_and(|notice| notice.contains("100000"))
    );
    assert_eq!(f.app.task(f.first).unwrap().budget.max_tokens, 500_000);
}

#[test]
fn a_profile_can_be_edited_or_removed_and_a_chain_chosen_for_a_task() {
    let mut f = fixture(TaskPhase::Ready);
    // three panels share this workspace: give the two in use room.
    f.shell.update(|desktop, _| {
        desktop.ui.toggle_panels_locked();
        desktop.ui.panel_mut(PanelKind::Models).h = 700.0;
        desktop.ui.panel_mut(PanelKind::Agents).h = 700.0;
    });
    f.enter_profile();
    f.type_field("profile-key", "env:FIXTURE_AI_KEY");
    f.click("profile-save");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    // a refusal would leave the form open with its reason.
    assert!(
        f.shell
            .state
            .ui
            .profile_form
            .notice
            .is_some_and(|notice| notice.contains("saved")),
        "{:?}",
        f.shell.state.ui.profile_form.notice
    );
    // the simulated typing can drop a final keystroke: read what was saved.
    let before = f.app.pool().profiles().remove(0);
    assert_eq!(before.id, "local");
    assert!(before.model.starts_with("Chat/Test:1"), "{}", before.model);
    // a new task does not use the profile until it is added to its chain.
    assert!(f.app.task(f.first).unwrap().llm_profile_ids.is_empty());
    f.click("ws-2");
    f.click("chain-add-local");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    assert_eq!(
        f.app.task(f.first).unwrap().llm_profile_ids,
        ["local".to_owned()]
    );
    f.click("chain-rotate");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    assert!(f.app.task(f.first).unwrap().llm_rotate);
    f.click("chain-remove-0");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    assert!(f.app.task(f.first).unwrap().llm_profile_ids.is_empty());
    f.click("chain-add-local");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    // a profile that a task names is not deleted, and the panel says why.
    f.click("profile-remove-local");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    assert!(
        f.app
            .pool()
            .profiles()
            .iter()
            .any(|profile| profile.id == "local")
    );
    assert!(
        f.shell
            .state
            .ui
            .profile_form
            .notice
            .is_some_and(|notice| notice.contains("remove the profile from its task")),
        "{:?}",
        f.shell.state.ui.profile_form.notice
    );
    // the edit form opens on the saved profile with its reference in place.
    f.epoch = 50.0;
    f.click("profile-edit-local");
    let form = &f.shell.state.ui.profile_form;
    assert!(form.open && form.is_editing());
    assert_eq!(form.value(0), "local");
    assert_eq!(form.value(1), before.model);
    assert_eq!(form.value(3), "env:FIXTURE_AI_KEY");
    f.shell
        .update(|desktop, _| desktop.ui.profile_form.clear(1));
    f.shell.frame(60.0);
    f.type_field("profile-model", "Chat/Test:2b");
    f.click("profile-save");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    let saved: Vec<_> = f
        .app
        .database()
        .list_json("llm_profiles")
        .unwrap()
        .into_iter()
        .map(|(key, document)| {
            (
                key,
                serde_json::from_value::<acedia_llm::Profile>(document)
                    .unwrap()
                    .model,
            )
        })
        .collect();
    assert_eq!(saved.len(), 1);
    assert_eq!(saved[0].0, "local");
    assert!(
        saved[0].1.starts_with("Chat/Test:2"),
        "the model was not changed: {saved:?}"
    );
    assert!(!f.shell.state.ui.profile_form.open);
    // unassign it, then it can be removed.
    f.click("chain-remove-0");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    f.epoch = 100.0;
    f.click("profile-remove-local");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    assert!(f.app.pool().profiles().is_empty());
    assert!(
        f.app
            .database()
            .list_json("llm_profiles")
            .unwrap()
            .is_empty()
    );
    // nothing reached a provider.
    let traffic = f.app.runtime().pool.records();
    assert!(traffic.is_empty());
}

#[test]
fn a_settled_task_shows_its_outcome_gets_a_goal_and_can_be_reopened() {
    use acedia_core::NodeKind;
    let mut f = fixture(TaskPhase::Done);
    // the task ended because its goal was met, and the engine recorded it.
    {
        let mut workspace = f.app.workspace.write();
        let task = workspace.tasks.get_mut(&f.first).unwrap();
        task.end_reason = Some("all 1 goals met".into());
        let task_id = task.id;
        workspace.outcomes.push(acedia_core::TaskOutcome {
            id: acedia_core::Id::new_v4(),
            task_id,
            phase: TaskPhase::Done,
            reason: "all 1 goals met".into(),
            goals_met: 1,
            goals_open: 0,
            directions_done: 2,
            directions_failed: 0,
            directions_cancelled: 1,
            findings: 3,
            findings_verified: 1,
            facts: 4,
            tokens: 12_000,
            turns: 40,
            closing: Default::default(),
            at: 0,
        });
    }
    f.app.save("operator", "fixture").unwrap();
    f.shell.update(|desktop, _| desktop.sync_from_runtime());
    f.shell.frame(2.0);
    let shown = f.rendered();
    assert!(
        shown
            .iter()
            .any(|line| line.contains("outcome: all 1 goals met"))
    );
    // the recorded figures are shown beside the reason.
    for line in [
        "1 met / 0 open",
        "2 done / 0 failed / 1 cancelled",
        "3 / 1 verified",
    ] {
        assert!(
            shown.iter().any(|text| text.contains(line)),
            "missing {line}"
        );
    }
    // without an open goal a settled task cannot be reopened.
    f.click("task-reopen");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    assert_eq!(
        f.app.task(f.first).unwrap().phase,
        TaskPhase::Done,
        "{}",
        f.shell.state.ui.task_error.clone().unwrap_or_default()
    );
    assert!(
        f.shell
            .state
            .ui
            .task_error
            .as_deref()
            .is_some_and(|error| error.contains("add a goal"))
    );
    // the operator states a new goal in the exploration panel.
    f.click("goal-add");
    f.type_field("goal-text", "prove the second claim");
    f.click("goal-save");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    let goals: Vec<_> = f
        .app
        .workspace
        .read()
        .nodes
        .values()
        .filter(|node| node.kind == NodeKind::Goal)
        .map(|node| node.title.clone())
        .collect();
    assert_eq!(goals, ["prove the second claim"]);
    assert!(!f.shell.state.ui.goal_form.form.open);
    assert!(
        f.rendered()
            .iter()
            .any(|line| line.contains("prove the second claim"))
    );
    // now the task returns to ready and can be started again.
    f.click("task-reopen");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    assert_eq!(f.app.task(f.first).unwrap().phase, TaskPhase::Ready);
    assert!(f.app.task(f.first).unwrap().end_reason.is_none());
    // the buttons are redrawn for the ready task.
    f.shell.frame(5.0);
    f.click("task-start");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    assert_eq!(f.app.task(f.first).unwrap().phase, TaskPhase::Running);
    // the other task was not touched.
    assert_eq!(f.app.task(f.second).unwrap().phase, TaskPhase::Done);
}

#[test]
fn a_model_chain_can_be_reordered_and_shows_recorded_health() {
    let mut f = fixture(TaskPhase::Ready);
    f.shell.update(|desktop, _| {
        desktop.ui.toggle_panels_locked();
        desktop.ui.panel_mut(PanelKind::Agents).h = 700.0;
        desktop.ui.panel_mut(PanelKind::Models).h = 700.0;
    });
    f.enter_profile();
    f.type_field("profile-key", "env:FIXTURE_AI_KEY");
    f.click("profile-save");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    // a second profile is saved by another surface of the same runtime.
    let second = acedia_llm::Profile::openai("second", "second", "http://127.0.0.1:9/v1", "UNUSED");
    f.app
        .database()
        .put_json(
            "llm_profiles",
            "second",
            &serde_json::to_value(&second).unwrap(),
        )
        .unwrap();
    f.app.pool().upsert(second);
    let app = f.app.clone();
    f.shell.update(|desktop, _| desktop.ui.refresh_models(&app));
    let (app, first) = (f.app.clone(), f.first);
    let chain = || app.task(first).unwrap().llm_profile_ids.clone();
    f.click("ws-2");
    f.click("chain-add-local");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    let _ = f.rendered();
    f.click("chain-add-second");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    assert_eq!(chain(), ["local", "second"]);
    // a profile that has not been called reports that, not a guess.
    assert!(f.rendered().iter().any(|line| line.contains("not tested")));
    // the first entry moves down, and the last one moves back up.
    f.click("chain-down-0");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    assert_eq!(chain(), ["second", "local"]);
    let _ = f.rendered();
    f.click("chain-up-1");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    assert_eq!(chain(), ["local", "second"]);
    // the first entry cannot move further up.
    let _ = f.rendered();
    f.click("chain-up-0");
    assert!(!f.shell.state.poll_step());
    assert_eq!(chain(), ["local", "second"]);
}

#[test]
fn an_operator_can_pause_resume_and_cancel_a_direction() {
    use acedia_core::NodeKind;
    let mut f = fixture(TaskPhase::Running);
    f.type_intent("a direction to hold");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    let intent = f
        .app
        .workspace
        .read()
        .nodes
        .values()
        .find(|node| node.kind == NodeKind::Intent)
        .unwrap()
        .id;
    let tag = &intent.simple().to_string()[..8];
    let app = f.app.clone();
    let status = || {
        app.workspace
            .read()
            .nodes
            .get(&intent)
            .map(|node| node.status)
    };
    assert_eq!(status(), Some(acedia_core::NodeStatus::Queued));
    // the exploration panel lists the open direction with its controls.
    assert!(
        f.rendered()
            .iter()
            .any(|line| line.contains("a direction to hold"))
    );
    assert!(f.shell.find(&format!("direction-pause-{tag}")).is_some());
    // hold it back, bring it back, then cancel it.
    f.click(&format!("direction-pause-{tag}"));
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    assert_eq!(status(), Some(acedia_core::NodeStatus::Paused));
    assert!(f.rendered().iter().any(|line| line.contains("paused")));
    let _ = f.rendered();
    f.click(&format!("direction-resume-{tag}"));
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    assert_eq!(status(), Some(acedia_core::NodeStatus::Queued));
    let _ = f.rendered();
    f.click(&format!("direction-cancel-{tag}"));
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    assert_eq!(status(), Some(acedia_core::NodeStatus::Cancelled));
    // a cancelled direction is no longer listed as open.
    let _ = f.rendered();
    assert!(f.shell.find(&format!("direction-pause-{tag}")).is_none());
    assert!(
        f.shell.state.ui.direction_notice.is_none(),
        "{:?}",
        f.shell.state.ui.direction_notice
    );
}

#[test]
fn an_unanswerable_waiting_direction_is_listed_for_review_and_can_be_cancelled() {
    use acedia_core::NodeKind;
    let mut f = fixture(TaskPhase::Running);
    // a direction waits for an answer, but no request for it exists.
    f.type_intent("a question nobody can answer");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    let intent = f
        .app
        .workspace
        .read()
        .nodes
        .values()
        .find(|node| node.kind == NodeKind::Intent)
        .unwrap()
        .id;
    f.app
        .workspace
        .write()
        .nodes
        .get_mut(&intent)
        .unwrap()
        .status = acedia_core::NodeStatus::Waiting;
    f.app.save("operator", "fixture").unwrap();
    f.shell.update(|desktop, _| desktop.sync_from_runtime());
    f.shell.frame(2.0);
    let tag = &intent.simple().to_string()[..8];
    f.click("ws-4");
    let shown = f.rendered();
    assert!(
        shown
            .iter()
            .any(|line| line.contains("waiting direction without a request"))
    );
    assert!(
        shown
            .iter()
            .any(|line| line.contains("nothing is inferred"))
    );
    // the other task shows no such direction.
    assert_eq!(f.app.unanswerable_waits(f.second).len(), 0);
    f.click(&format!("cancel-waiting-{tag}"));
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    assert_eq!(
        f.app
            .workspace
            .read()
            .nodes
            .get(&intent)
            .map(|node| node.status),
        Some(acedia_core::NodeStatus::Cancelled)
    );
    assert!(f.app.unanswerable_waits(f.first).is_empty());
    let shown = f.rendered();
    assert!(
        !shown
            .iter()
            .any(|line| line.contains("waiting direction without a request"))
    );
}

#[test]
fn the_approvals_panel_shows_the_level_and_the_reasons_of_a_request() {
    use acedia_core::Approval;
    let mut f = fixture(TaskPhase::Running);
    // a command from an earlier build carries the number computed then.
    let destructive = Id::new_v4();
    let question = Id::new_v4();
    {
        let mut workspace = f.app.workspace.write();
        workspace.approvals.insert(
            destructive,
            Approval::pending(f.first, "bash", "rm -rf /tmp/fixture", 0),
        );
        workspace.approvals.insert(
            question,
            Approval::pending(f.first, "task scope", "10.0.0.5: fixture request", 35),
        );
    }
    // the panel reads the live workspace. the requests are not saved: the
    // store keeps the approval history and refuses a hand-made addition.
    f.shell.update(|desktop, _| desktop.sync_from_runtime());
    f.shell.frame(2.0);
    f.click("ws-4");
    let shown = f.rendered();
    // scored again when read: not the stored 0 and 35.
    assert!(shown.iter().any(|line| line.contains("risk high 70 / 100")));
    assert!(
        shown
            .iter()
            .any(|line| line.contains("destructive command"))
    );
    assert!(
        shown
            .iter()
            .any(|line| line.contains("risk medium 30 / 100"))
    );
    assert!(
        shown
            .iter()
            .any(|line| line.contains("adds a target the agent may contact"))
    );
    assert!(!shown.iter().any(|line| line.contains("risk 0 / 100")));
    assert!(!shown.iter().any(|line| line.contains("risk 35 / 100")));
    // the stored requests were not changed by reading them.
    assert_eq!(f.app.workspace.read().approvals[&destructive].risk, 0);
}

#[test]
fn a_pending_command_can_be_allowed_for_good_or_be_refused_in_the_panel() {
    use acedia_agent::ToolContext;
    use acedia_agent::ToolError;
    use acedia_core::guard::RuleEffect;
    let mut f = fixture(TaskPhase::Ready);
    f.app
        .select_execution(acedia_runtime::ExecutionChoice::LocalDevelopment)
        .unwrap();
    // a worker needs a direction to claim before it can request a command.
    f.app.queue_intent(f.first).unwrap();
    f.app.start(f.first).unwrap();
    let intent = f
        .app
        .workspace
        .write()
        .claim_next(f.first, "worker-0", "mock", 1800)
        .unwrap();
    let fence = f.app.workspace.read().nodes[&intent].fence;
    let ctx = ToolContext::worker(f.first, intent, fence, "worker-0");
    let mut pending = Vec::new();
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        for command in ["whoami --version", "find . -name notes"] {
            let refused = f
                .app
                .runtime()
                .call(&ctx, "bash", serde_json::json!({"command": command}))
                .await;
            match refused.error {
                Some(ToolError::ApprovalPending(id)) => pending.push(id),
                other => panic!("{command}: {other:?} {}", refused.output),
            }
        }
    });
    f.shell.update(|desktop, _| desktop.sync_from_runtime());
    f.shell.frame(2.0);
    f.click("ws-4");
    // a command is shown with its risk, and can be allowed once or for good.
    let shown = f.rendered();
    assert!(shown.iter().any(|line| line.contains("whoami --version")));
    // both requests carry their buttons, keyed by the full request id.
    for id in &pending {
        assert!(f.shell.find(&format!("approval-always-{id}")).is_some());
    }
    assert!(!shown.iter().any(|line| line.contains("input withheld")));
    f.click(&format!("approval-always-{}", pending[0]));
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    let rules: Vec<_> = f
        .app
        .intercept_rules()
        .into_iter()
        .filter(|rule| rule.effect == RuleEffect::Allow)
        .collect();
    assert_eq!(rules.len(), 1);
    assert!(!f.app.approval(pending[0]).unwrap().is_pending());
    // a program that may never be allowed is refused with its reason, and
    // the request stays pending.
    let _ = f.rendered();
    f.click(&format!("approval-always-{}", pending[1]));
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    assert!(f.app.approval(pending[1]).unwrap().is_pending());
    assert_eq!(f.app.intercept_rules().len(), 1);
    let shown = f.rendered();
    assert!(
        shown
            .iter()
            .any(|line| line.contains("cannot be always allowed")),
        "{shown:?}"
    );
    // the command of another task is not held once that task is selected.
    f.click("ws-0");
    f.click(&format!("task-{}", f.second));
    f.shell.update(|desktop, _| desktop.sync_from_runtime());
    assert!(!format!("{:?}", f.shell.state.ui.approval_views).contains("whoami --version"));
    f.click(&format!("task-{}", f.first));
    f.shell.update(|desktop, _| desktop.sync_from_runtime());
    assert!(format!("{:?}", f.shell.state.ui.approval_views).contains("find . -name notes"));
}

#[test]
fn a_profile_keeps_its_priority_and_window_and_a_cooling_one_can_be_recovered() {
    use acedia_llm::ProfileHealth;
    let mut f = fixture(TaskPhase::Ready);
    f.shell.update(|desktop, _| {
        desktop.ui.toggle_panels_locked();
        desktop.ui.panel_mut(PanelKind::Models).h = 700.0;
    });
    f.enter_profile();
    f.type_field("profile-key", "env:FIXTURE_AI_KEY");
    f.type_field("profile-priority", "5");
    f.type_field("profile-window", "200000");
    f.click("profile-save");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    let saved = |f: &Fixture| {
        f.app
            .pool()
            .profiles()
            .into_iter()
            .find(|profile| profile.id == "local")
            .expect("the saved profile")
    };
    assert_eq!(
        (saved(&f).priority, saved(&f).context_window),
        (5, Some(200_000))
    );
    let shown = f.rendered();
    assert!(
        shown.iter().any(|line| line.contains("5 / 200000 tokens")),
        "{shown:?}"
    );
    // an edit shows the stored values, and saving keeps them.
    f.click("ws-2");
    f.click("profile-edit-local");
    assert_eq!(f.shell.state.ui.profile_form.value(4), "5");
    assert_eq!(f.shell.state.ui.profile_form.value(5), "200000");
    f.click("profile-save");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    assert_eq!(
        (saved(&f).priority, saved(&f).context_window),
        (5, Some(200_000))
    );
    // a value that is not a number is refused with its reason.
    f.click("ws-2");
    f.click("profile-edit-local");
    f.shell
        .update(|desktop, _| desktop.ui.profile_form.clear(4));
    f.type_field("profile-priority", "first");
    f.click("profile-save");
    // refused in the form itself: nothing reaches the runtime.
    assert!(!f.shell.update_if(|desktop, _| desktop.poll_step()));
    assert!(f.shell.state.ui.profile_form.open);
    assert_eq!(
        f.shell.state.ui.profile_form.notice,
        Some("priority must be a whole number")
    );
    f.shell
        .update(|desktop, _| desktop.ui.profile_form.clear(4));
    f.click("profile-save");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    assert_eq!(saved(&f).priority, 0);
    // a profile in a cooling-off window says how long, and can be recovered.
    f.app.pool().restore_health(
        "local",
        ProfileHealth {
            trips: 2,
            open_until_ms: Some(acedia_llm::now_unix_ms() + 120_000),
            ..ProfileHealth::default()
        },
    );
    f.shell
        .update(|desktop, _| desktop.ui.refresh_models(&f.app));
    f.click("ws-2");
    let shown = f.rendered();
    assert!(
        shown.iter().any(|line| line.contains("cooldown, 2m left")),
        "{shown:?}"
    );
    f.click("profile-recover-local");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    assert_eq!(f.app.pool().health("local"), ProfileHealth::default());
    let shown = f.rendered();
    assert!(!shown.iter().any(|line| line.contains("cooldown")));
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
                if buffer.windows(4).any(|w| w == b"\r\n\r\n") {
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

#[test]
fn a_selected_exchange_is_replayed_on_its_own_thread_and_a_refusal_opens_nothing() {
    use acedia_core::ScopeDecision;
    let (address, received) = echo_listener();
    let mut f = fixture(TaskPhase::Running);
    // the task may contact the loopback listener, and nothing else here.
    let review = f.app.workspace.read().task_review(f.first).unwrap();
    f.app
        .add_scope_rule(review, ScopeDecision::Allow, "127.0.0.1")
        .unwrap();
    let book = f.app.runtime().traffic.as_ref().unwrap().clone();
    let mut stored = recorded(Some(f.first), 200);
    stored.url = format!("http://{address}/one");
    stored.request_headers = vec![("Host".into(), address.clone())];
    stored.session_id = None;
    stored.source = "fixture".into();
    let first = book.insert(stored.clone()).unwrap();
    // a second exchange names a host no rule allows.
    let mut outside = stored.clone();
    outside.id = Id::new_v4();
    outside.url = "http://replay-fixture.invalid/two".into();
    outside.request_headers = vec![("Host".into(), "replay-fixture.invalid".into())];
    let second = book.insert(outside).unwrap();
    f.click("ws-1");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    f.shell.frame(2.0);
    assert!(f.shell.find("traffic-replay").is_some());
    // the newest exchange is selected first: choose the one in scope.
    f.click(&format!("traffic-{first}"));
    f.shell.frame(2.0);
    f.click("traffic-replay");
    // the window keeps running: the request is out on another thread.
    f.shell.update(|desktop, _| {
        desktop.poll_step();
    });
    assert_eq!(
        f.shell.state.ui.traffic_notice.as_deref(),
        Some("replaying the selected exchange.")
    );
    let settled = |f: &mut Fixture| {
        for _ in 0..400 {
            f.shell.update(|desktop, _| {
                desktop.poll_step();
            });
            if f.shell
                .state
                .ui
                .traffic_notice
                .as_deref()
                .is_some_and(|notice| notice != "replaying the selected exchange.")
            {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("the replay did not answer");
    };
    settled(&mut f);
    assert_eq!(
        f.shell.state.ui.traffic_notice.as_deref(),
        Some("replayed the exchange: the answer had status 200 and 2 bytes.")
    );
    let sent = received.lock().unwrap().clone();
    assert!(sent[0].starts_with("GET /one HTTP/1.1"), "{}", sent[0]);
    // the new exchange is stored under the one it came from.
    let replays: Vec<_> = book
        .list()
        .into_iter()
        .filter(|exchange| exchange.parent_id == Some(first) && exchange.source == "replay")
        .collect();
    assert_eq!(replays.len(), 1);
    // the second exchange is selected next. its target is outside every rule,
    // so nothing is sent and the reason is shown without any address.
    f.click(&format!("traffic-{second}"));
    f.shell.frame(2.0);
    assert_eq!(f.shell.state.ui.selected_traffic, Some(second));
    f.click("traffic-replay");
    f.shell.update(|desktop, _| {
        desktop.poll_step();
    });
    assert_eq!(
        f.shell.state.ui.traffic_notice.as_deref(),
        Some("replaying the selected exchange.")
    );
    settled(&mut f);
    let notice = f.shell.state.ui.traffic_notice.clone().unwrap();
    assert!(
        notice.starts_with("the exchange was not replayed: "),
        "{notice}"
    );
    assert!(!notice.contains("replay-fixture.invalid"), "{notice}");
    assert_eq!(received.lock().unwrap().len(), 1);
}

#[test]
fn a_settled_task_shows_the_summary_and_the_lessons_of_its_closing_round() {
    let mut f = fixture(TaskPhase::Done);
    {
        let mut workspace = f.app.workspace.write();
        workspace.tasks.get_mut(&f.first).unwrap().end_reason = Some("all 1 goals met".into());
        let task_id = f.first;
        workspace.outcomes.push(acedia_core::TaskOutcome {
            id: acedia_core::Id::new_v4(),
            task_id,
            phase: TaskPhase::Done,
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
                summary: "The Loopback Service Exposed One Unauthenticated Route".into(),
                lessons: vec![
                    "The Status Route Answers Without A Session Cookie".into(),
                    "A Redirect On This Host Moves To Another Port".into(),
                ],
            },
            at: 0,
        });
    }
    f.app.save("operator", "fixture").unwrap();
    f.shell.update(|desktop, _| desktop.sync_from_runtime());
    f.shell.frame(2.0);
    let shown = f.rendered();
    let text = shown.join("\n");
    assert!(text.contains("outcome: all 1 goals met"), "{text}");
    // the model's account is shown as it was written, in the panel's case.
    assert!(
        text.contains("closing summary: the loopback service exposed one unauthenticated route"),
        "{text}"
    );
    assert!(
        text.contains("lesson: the status route answers without a session cookie"),
        "{text}"
    );
    assert!(
        text.contains("lesson: a redirect on this host moves to another port"),
        "{text}"
    );
    // a settled task without a note shows neither line.
    f.app.workspace.write().outcomes.clear();
    f.shell.update(|desktop, _| desktop.sync_from_runtime());
    let shown = f.rendered().join("\n");
    assert!(
        !shown.contains("closing summary") && !shown.contains("lesson:"),
        "{shown}"
    );
}

#[test]
fn the_assets_panel_searches_with_an_expression_and_shows_a_broken_one() {
    use acedia_core::model::{Asset, AssetKind};
    let mut f = fixture(TaskPhase::Ready);
    let company = f.app.workspace.read().tasks[&f.first].company_id;
    {
        let mut workspace = f.app.workspace.write();
        let mut domain = Asset::new(company, AssetKind::Subdomain, "app.fixture.test", None);
        domain.attributes.insert("port".into(), "8443".into());
        workspace.insert_asset(domain);
        workspace.insert_asset(Asset::new(company, AssetKind::Ip, "127.0.0.9", None));
        // both assets carry a verdict, so the coverage list under the
        // search names no open item. the search is what this test is about.
        let assets: Vec<_> = workspace.assets.values().map(|asset| asset.id).collect();
        for asset_id in assets {
            let entry = acedia_core::model::CoverageEntry {
                id: acedia_core::Id::new_v4(),
                task_id: f.first,
                asset_id,
                node_id: acedia_core::Id::new_v4(),
                outcome: acedia_core::model::CoverageOutcome::Tested,
                reason: String::new(),
                evidence: String::new(),
                at: 1,
            };
            workspace.coverage.insert(entry.id, entry);
        }
    }
    f.app.save("operator", "fixture").unwrap();
    f.shell.update(|desktop, _| desktop.sync_from_runtime());
    f.click("ws-3");
    let shown = f.rendered().join("\n");
    assert!(
        shown.contains("app.fixture.test") && shown.contains("127.0.0.9"),
        "{shown}"
    );
    assert!(f.shell.find("assets-search").is_some());
    // the list is ordered by kind and value. an identifier is random, so its
    // order in the map must never decide what is listed first.
    let listed = shown.find("app.fixture.test").expect("the subdomain");
    let address = shown.find("127.0.0.9").expect("the address");
    assert!(listed < address, "{shown}");
    // an expression narrows the list and counts what matches.
    f.type_field("assets-search", "port>8000");
    let shown = f.rendered().join("\n");
    assert!(shown.contains("app.fixture.test"), "{shown}");
    assert!(!shown.contains("127.0.0.9"), "{shown}");
    assert!(shown.contains("1 of 1"), "{shown}");
    // a bare word matches any text.
    f.shell
        .update(|desktop, _| desktop.ui.asset_query.text.clear());
    f.type_field("assets-search", "127");
    let shown = f.rendered().join("\n");
    assert!(
        shown.contains("127.0.0.9") && !shown.contains("app.fixture.test"),
        "{shown}"
    );
    // an expression that breaks a rule lists nothing and names the rule.
    f.shell
        .update(|desktop, _| desktop.ui.asset_query.text.clear());
    f.type_field("assets-search", "port=open");
    let shown = f.rendered().join("\n");
    assert!(shown.contains("port needs a whole number"), "{shown}");
    assert!(
        !shown.contains("127.0.0.9") && !shown.contains("app.fixture.test"),
        "{shown}"
    );
    // the search is not kept for another task.
    f.click("ws-0");
    f.click(&format!("task-{}", f.second));
    assert!(f.shell.state.ui.asset_query.text.is_empty());
}

#[test]
fn the_models_panel_shows_how_large_a_call_to_each_profile_was() {
    use acedia_core::ScopeDecision;
    let mut f = fixture(TaskPhase::Running);
    // two panels share this workspace: give both room.
    f.shell.update(|desktop, _| {
        desktop.ui.toggle_panels_locked();
        desktop.ui.panel_mut(PanelKind::Models).h = 700.0;
        desktop.ui.panel_mut(PanelKind::Agents).h = 700.0;
    });
    // an operator adds a profile, gives the task a scope and a direction,
    // and binds the profile to the task.
    f.enter_profile();
    f.type_field("profile-key", "env:FIXTURE_AI_KEY");
    f.click("profile-save");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    f.click("ws-2");
    f.click("chain-add-local");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    let review = f.app.workspace.read().task_review(f.first).unwrap();
    f.app
        .add_scope_rule(review, ScopeDecision::Allow, "127.0.0.1")
        .unwrap();
    f.app.queue_intent(f.first).unwrap();
    f.click("ws-2");
    let shown = f.rendered().join("\n");
    assert!(shown.contains("no call measured"), "{shown}");
    // one step of the running task makes one call to the model.
    f.transport.succeed(
        "local",
        "the local answer",
        acedia_llm::Usage {
            input_tokens: 20,
            output_tokens: 4,
            cache_read_tokens: 0,
            cache_write_tokens: 0,
            turns: 1,
        },
    );
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(f.app.step(f.first))
        .unwrap();
    // the desktop syncs after a step of the engine, as it does in the loop.
    f.shell.update(|desktop, _| desktop.sync_engine());
    f.click("ws-2");
    let shown = f.rendered().join("\n");
    // the size of the call, with no text of what it held.
    assert!(
        shown.contains("bytes over 1 calls, 0% read from cache"),
        "{shown}"
    );
    assert!(shown.contains("context per call"), "{shown}");
    assert_eq!(f.app.pool().context_samples().len(), 1);
    assert!(!shown.contains("intent context"), "no prompt text is shown");
    // measurement can be switched off on the runtime the panel reads.
    f.app.set_context_telemetry(false).unwrap();
    assert!(!f.app.context_telemetry());
}

#[test]
fn the_assets_panel_shows_how_much_of_the_scope_was_examined() {
    use acedia_core::model::{Asset, AssetKind, CoverageEntry, CoverageOutcome};
    let mut f = fixture(TaskPhase::Ready);
    let company = f.app.workspace.read().tasks[&f.first].company_id;
    let address = f
        .app
        .workspace
        .write()
        .insert_asset(Asset::new(company, AssetKind::Ip, "127.0.0.9", None))
        .0;
    // an earlier build recorded a verdict that lacks its evidence.
    {
        let mut workspace = f.app.workspace.write();
        let entry = CoverageEntry {
            id: acedia_core::Id::new_v4(),
            task_id: f.first,
            asset_id: address,
            node_id: acedia_core::Id::new_v4(),
            outcome: CoverageOutcome::NoIssueFound,
            reason: String::new(),
            evidence: String::new(),
            at: 1,
        };
        workspace.coverage.insert(entry.id, entry);
    }
    f.app.save("operator", "fixture").unwrap();
    f.shell.update(|desktop, _| desktop.sync_from_runtime());
    f.click("ws-3");
    let shown = f.rendered().join("\n");
    assert!(
        shown.contains("coverage: 1 of 1 assets examined, 1 open, run in_progress"),
        "{shown}"
    );
    // a missing piece of evidence is named, and nothing is called clean.
    assert!(shown.contains("missing_evidence"), "{shown}");
    assert!(!shown.contains("covered"), "{shown}");
    // another task has its own ledger.
    f.click("ws-0");
    f.click(&format!("task-{}", f.second));
    f.click("ws-3");
    let shown = f.rendered().join("\n");
    assert!(
        shown.contains("coverage: 0 of 0 assets examined, 0 open, run in_progress"),
        "{shown}"
    );
}

#[test]
fn the_tasks_panel_counts_tasks_without_a_gate_and_turns_one_off_in_two_steps() {
    let mut f = fixture(TaskPhase::Ready);
    // both tasks of the fixture took the scope rule of their company, so
    // both are behind the gate and there is nothing to warn about.
    f.shell.update(|desktop, _| desktop.sync_from_runtime());
    f.shell.frame(2.0 + f.epoch);
    let warns = |shown: &str| shown.contains("unfinished tasks without a target gate");
    let shown = f.rendered().join("\n");
    assert!(!warns(&shown), "{shown}");
    assert!(shown.contains("target gate"), "{shown}");
    // turning the gate off can widen the task. the first click only asks,
    // and the gate is still on.
    f.click("gate-off");
    f.shell.frame(2.0 + f.epoch);
    assert!(f.shell.state.ui.gate_confirm);
    assert!(f.shell.find("gate-confirm").is_some() && f.shell.find("gate-keep").is_some());
    f.click("gate-keep");
    f.shell.frame(2.0 + f.epoch);
    assert!(!f.shell.state.ui.gate_confirm);
    assert!(f.app.workspace.read().tasks[&f.first].target_gate);
    // the second click turns the gate off. the panel says why, and the count
    // names it as the operator's choice.
    f.click("gate-off");
    f.shell.frame(2.0 + f.epoch);
    f.click("gate-confirm");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    f.shell.frame(2.0 + f.epoch);
    let shown = f.rendered().join("\n");
    assert!(
        shown.contains(
            "1 unfinished tasks without a target gate, 1 of them by the operator's choice."
        ),
        "{shown}"
    );
    assert!(shown.contains("off by the operator's choice"), "{shown}");
    {
        let workspace = f.app.workspace.read();
        assert!(!workspace.tasks[&f.first].target_gate);
        assert!(workspace.tasks[&f.first].target_gate_opt_out);
    }
    // turning the gate on narrows the task: it happens at once, and the
    // warning goes with it.
    f.click("gate-on");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    f.shell.frame(2.0 + f.epoch);
    let shown = f.rendered().join("\n");
    assert!(!warns(&shown), "{shown}");
    assert!(f.app.workspace.read().tasks[&f.first].target_gate);
    // a question about the gate belongs to the task it was asked for.
    f.click("gate-off");
    f.shell.frame(2.0 + f.epoch);
    assert!(f.shell.state.ui.gate_confirm);
    f.click(&format!("task-{}", f.second));
    assert!(!f.shell.state.ui.gate_confirm);
    // the second task is behind its gate and has no warning of its own.
    assert!(f.app.workspace.read().tasks[&f.second].target_gate);
}

#[test]
fn a_count_that_cannot_be_read_is_reported_and_never_shown_as_zero() {
    use std::time::{Duration, Instant};
    let mut f = fixture(TaskPhase::Ready);
    // the operator turned the gate of one task off, so there is a warning.
    let review = f.app.workspace.read().task_review(f.first).unwrap();
    f.app.set_target_gate(review, false).unwrap();
    f.shell.update(|desktop, _| desktop.sync_from_runtime());
    f.click("ws-0");
    let warns = |shown: &str| {
        shown.contains(
            "1 unfinished tasks without a target gate, 1 of them by the operator's choice",
        )
    };
    let shown = f.rendered().join("\n");
    assert!(warns(&shown), "{shown}");
    // the desktop has been polling: the stored tasks were read a moment ago.
    assert!(!f.shell.update_if(|desktop, _| desktop.poll_step()));
    // another process changes the stored tasks. nothing refreshes the desktop
    // until the count is read again.
    let other = acedia_runtime::AppRuntime::open_with(
        f.home.path(),
        std::sync::Arc::new(acedia_llm::MockTransport::default()),
    )
    .unwrap();
    let review = other.workspace.read().task_review(f.first).unwrap();
    other.set_target_gate(review, true).unwrap();
    drop(other);
    assert!(!f.shell.update_if(|desktop, _| desktop.poll_step()));
    let shown = f.rendered().join("\n");
    assert!(warns(&shown), "{shown}");
    // fifteen seconds later the count is read again. the read fails, so the
    // panel says that the count is unavailable. it does not show a zero,
    // and it keeps no count from before.
    f.shell.update(|desktop, _| {
        desktop.posture_synced_at = Some(Instant::now() - Duration::from_secs(16))
    });
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    let shown = f.rendered().join("\n");
    assert!(
        shown.contains("the target gate posture is unavailable"),
        "{shown}"
    );
    assert!(!shown.contains("unfinished tasks without"), "{shown}");
    // within fifteen seconds nothing is read again.
    assert!(!f.shell.update_if(|desktop, _| desktop.poll_step()));
}

#[test]
fn the_tasks_panel_turns_turbo_mode_on_in_two_steps_and_off_at_once() {
    let mut f = fixture(TaskPhase::Ready);
    f.shell.update(|desktop, _| desktop.sync_from_runtime());
    f.shell.frame(2.0 + f.epoch);
    let shown = f.rendered().join("\n");
    assert!(
        shown.contains("off. each request of this task waits for an operator"),
        "{shown}"
    );
    assert!(!shown.contains("run in turbo"), "{shown}");
    // turning turbo mode on lets the task act without an operator. the first
    // click only asks, and the mode is still off.
    f.click("turbo-on");
    f.shell.frame(2.0 + f.epoch);
    assert!(f.shell.state.ui.turbo_confirm);
    assert!(f.shell.find("turbo-confirm").is_some() && f.shell.find("turbo-keep").is_some());
    assert!(!f.app.workspace.read().tasks[&f.first].turbo);
    f.click("turbo-keep");
    f.shell.frame(2.0 + f.epoch);
    assert!(!f.shell.state.ui.turbo_confirm);
    assert!(!f.app.workspace.read().tasks[&f.first].turbo);
    // the second click switches the mode on. the warning counts the task.
    f.click("turbo-on");
    f.shell.frame(2.0 + f.epoch);
    f.click("turbo-confirm");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    f.shell.frame(2.0 + f.epoch);
    let shown = f.rendered().join("\n");
    assert!(
        shown.contains(
            "on. a request of this task is accepted without an operator, except one marked for an operator"
        ),
        "{shown}"
    );
    assert!(shown.contains("1 unfinished tasks run in turbo"), "{shown}");
    assert!(f.app.workspace.read().tasks[&f.first].turbo);
    // the question is not kept for another task.
    f.click(&format!("task-{}", f.second));
    f.shell.frame(2.0 + f.epoch);
    f.click("turbo-on");
    f.shell.frame(2.0 + f.epoch);
    assert!(f.shell.state.ui.turbo_confirm);
    f.click(&format!("task-{}", f.first));
    assert!(!f.shell.state.ui.turbo_confirm);
    // turning the mode off happens at once, and the warning goes with it.
    f.shell.frame(2.0 + f.epoch);
    f.click("turbo-off");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    f.shell.frame(2.0 + f.epoch);
    let shown = f.rendered().join("\n");
    assert!(!shown.contains("run in turbo"), "{shown}");
    assert!(!f.app.workspace.read().tasks[&f.first].turbo);
}

#[test]
fn the_models_panel_names_a_judge_in_two_steps_and_removes_it_at_once() {
    let mut f = fixture(TaskPhase::Ready);
    f.enter_profile();
    f.type_field("profile-key", "env:FIXTURE_AI_KEY");
    f.click("profile-save");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    f.shell.frame(2.0 + f.epoch);
    assert_eq!(f.app.judge(), None);
    let shown = f.rendered().join("\n");
    assert!(shown.contains("use as judge"), "{shown}");
    // naming a judge lets commands run without an operator. the first click
    // only asks.
    f.click("profile-judge-local");
    f.shell.frame(2.0 + f.epoch);
    assert_eq!(f.shell.state.ui.judge_confirm.as_deref(), Some("local"));
    assert_eq!(f.app.judge(), None);
    f.click("judge-keep-local");
    f.shell.frame(2.0 + f.epoch);
    assert_eq!(f.app.judge(), None);
    assert!(f.shell.state.ui.judge_confirm.is_none());
    // the second click names the judge, and the panel marks the profile.
    f.click("profile-judge-local");
    f.shell.frame(2.0 + f.epoch);
    f.click("judge-confirm-local");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    f.shell.frame(2.0 + f.epoch);
    assert_eq!(f.app.judge(), Some("local".to_owned()));
    let shown = f.rendered().join("\n");
    assert!(shown.contains("no judge"), "{shown}");
    assert!(!shown.contains("use as judge"), "{shown}");
    // the choice is kept with the home.
    let other = acedia_runtime::AppRuntime::open_with(
        f.home.path(),
        std::sync::Arc::new(acedia_llm::MockTransport::default()),
    )
    .unwrap();
    assert_eq!(other.judge(), Some("local".to_owned()));
    drop(other);
    // removing the judge happens at once.
    f.click("profile-judge-local");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    f.shell.frame(2.0 + f.epoch);
    assert_eq!(f.app.judge(), None);
    let shown = f.rendered().join("\n");
    assert!(shown.contains("use as judge"), "{shown}");
}

#[test]
fn the_approvals_panel_lists_recent_decisions_and_counts_command_results() {
    use acedia_core::guard::{AuditAction, AuditEntry};
    let mut f = fixture(TaskPhase::Ready);
    // two commands ran: one went well and one was refused by the target.
    f.app.runtime().attribute("ok");
    f.app.runtime().attribute("blocked");
    f.shell.update(|desktop, _| desktop.sync_engine());
    f.click("ws-4");
    assert!(f.shell.find("approvals-decisions").is_some());
    f.click("approvals-decisions");
    f.shell.frame(2.0 + f.epoch);
    let shown = f.rendered().join("\n");
    assert!(shown.contains("command results"), "{shown}");
    assert!(shown.contains("ok 1, error 0, blocked 1"), "{shown}");
    assert!(shown.contains("no decision on a tool call yet"), "{shown}");
    // the newest decisions are listed for the selected task. a command that
    // may hold a secret is withheld.
    let entry = |action, command: &str, reason: &str| AuditEntry {
        at: 10,
        task_id: Some(f.first),
        tool: "bash".to_owned(),
        action,
        reason: reason.to_owned(),
        command: command.to_owned(),
    };
    f.shell.update(|desktop, _| {
        desktop.ui.decisions = vec![
            entry(
                AuditAction::Block,
                "curl -H 'authorization: bearer fixture-secret-token' http://127.0.0.1/",
                "an intercept rule denies this command",
            ),
            entry(AuditAction::Allow, "cat /etc/hostname", ""),
            entry(
                AuditAction::Block,
                "printf http://blocked.test/",
                "blocked.test is denied by a scope rule",
            ),
        ];
    });
    f.shell.frame(2.0 + f.epoch);
    let shown = f.rendered().join("\n");
    assert!(shown.contains("allow"), "{shown}");
    assert!(shown.contains("bash cat /etc/hostname"), "{shown}");
    assert!(shown.contains("block"), "{shown}");
    assert!(
        shown.contains("an intercept rule denies this command"),
        "{shown}"
    );
    assert!(shown.contains("bash withheld"), "{shown}");
    assert!(!shown.contains("fixture-secret-token"), "{shown}");
    assert!(shown.contains("printf http://blocked.test/"), "{shown}");
    // a decision of another task is not listed under this task.
    f.shell.update(|desktop, _| {
        let foreign = desktop.ui.decisions[1].clone();
        desktop.ui.decisions = vec![AuditEntry {
            task_id: Some(acedia_core::Id::new_v4()),
            ..foreign
        }];
    });
    f.shell.frame(2.0 + f.epoch);
    let shown = f.rendered().join("\n");
    assert!(!shown.contains("cat /etc/hostname"), "{shown}");
    // the requests come back with the other chip.
    f.click("approvals-decisions");
    f.shell.frame(2.0 + f.epoch);
    let shown = f.rendered().join("\n");
    assert!(!shown.contains("command results"), "{shown}");
}

#[test]
fn the_task_form_names_why_a_target_rule_was_refused_and_keeps_the_form_of_a_rule() {
    let mut f = fixture(TaskPhase::Ready);
    // a single label would match nothing as a host. the form names the rule
    // and the reason, and keeps what was typed.
    f.fill_task_form("rule fixture", "com");
    f.click("task-save");
    f.shell.frame(2.0 + f.epoch);
    assert!(f.shell.state.ui.pending_ops.is_empty());
    let shown = f.rendered().join("\n");
    assert!(
        shown.contains("the rule \"com\" was refused: is a single label"),
        "{shown}"
    );
    assert!(f.shell.state.ui.task_form.open);
    // the operator erases the rule and writes another, in another writing.
    // it is accepted and stored in one form.
    f.click("task-targets");
    for _ in 0.."com".len() {
        f.shell.key(KeyEvent {
            key: rune::Key::Backspace,
            mods: Default::default(),
        });
    }
    f.type_field("task-targets", "*.Example.TEST.");
    f.click("task-save");
    assert_eq!(f.shell.state.ui.pending_ops.len(), 1);
    assert!(f.shell.state.poll_step());
    let created = f.shell.state.ui.selected_task.unwrap();
    let task = f.app.task(created).unwrap();
    assert!(
        task.scope
            .contains(&acedia_core::ScopeRule::allow("*.example.test"))
    );
    assert!(f.shell.state.ui.task_error.is_none());
}

#[test]
fn the_approvals_panel_sets_how_fast_requests_are_sent() {
    let mut f = fixture(TaskPhase::Ready);
    f.shell.update(|desktop, _| desktop.sync_from_runtime());
    f.click("ws-4");
    f.shell.frame(2.0 + f.epoch);
    let shown = f.rendered().join("\n");
    assert!(shown.contains("noise"), "{shown}");
    assert!(f.shell.find("noise-quiet").is_some());
    assert_eq!(f.app.noise(), acedia_runtime::NoiseProfile::Off);
    // the operator chooses a profile. it applies at once and is kept.
    f.click("noise-quiet");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    f.shell.frame(2.0 + f.epoch);
    assert_eq!(f.app.noise(), acedia_runtime::NoiseProfile::Quiet);
    // turning it off is as simple.
    f.click("noise-off");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    f.shell.frame(2.0 + f.epoch);
    assert_eq!(f.app.noise(), acedia_runtime::NoiseProfile::Off);
}

#[test]
fn the_chat_panel_holds_a_real_conversation_on_the_engine_thread() {
    use acedia_llm::Usage;
    let home = tempfile::tempdir().unwrap();
    let transport = Arc::new(MockTransport::default());
    transport.succeed(
        "mock",
        "the goal is open.",
        Usage {
            input_tokens: 5,
            output_tokens: 2,
            cache_read_tokens: 0,
            cache_write_tokens: 0,
            turns: 1,
        },
    );
    let app = AppRuntime::open_with(home.path(), transport.clone()).unwrap();
    app.database()
        .put_json(
            "llm_profiles",
            "mock",
            &serde_json::to_value(acedia_llm::Profile::openai(
                "mock",
                "local",
                "http://127.0.0.1:9/v1",
                "UNUSED",
            ))
            .unwrap(),
        )
        .unwrap();
    app.pool().upsert(acedia_llm::Profile::openai(
        "mock",
        "local",
        "http://127.0.0.1:9/v1",
        "UNUSED",
    ));
    let mut ws = Workspace::default();
    let company = ws.add_company("chat fixture", vec![ScopeRule::allow("127.0.0.1")]);
    let mut task = Task::new(company, "conversation", vec![ScopeRule::allow("127.0.0.1")]);
    task.authorized = true;
    task.llm_profile_ids = vec!["mock".into()];
    let id = ws.create_task(task).unwrap();
    let mut state = AppState::basic(ws.clone());
    state.selected_task = Some(id);
    app.replace_workspace(ws).unwrap();
    app.save("operator", "fixture").unwrap();
    let desktop = DesktopShell::autonomous(state, Some(app.clone()));
    let mut shell = Runtime::new(
        desktop,
        render_shell,
        (VIEWPORT_W, VIEWPORT_H),
        Env::new(true, 1.0),
    );
    shell.frame(0.0);
    shell.frame(0.016);
    assert!(
        shell
            .elements()
            .iter()
            .filter_map(|el| el.text.clone())
            .any(|line| line.contains("no messages yet"))
    );
    assert!(!shell.state.ui.engine_on);
    // the operator writes to the main agent of the selected task.
    let (x, y) = shell.find("chat-open").unwrap();
    shell.pointer_move(x, y);
    shell.pointer_down(x, y);
    shell.pointer_up(x, y);
    shell.frame(2.0);
    assert!(shell.state.ui.chat_form.open);
    let (x, y) = shell.find("chat-message").unwrap();
    shell.pointer_move(x, y);
    shell.pointer_down(x, y);
    shell.pointer_up(x, y);
    for step in 0..16 {
        shell.frame(3.0 + step as f64 / 60.0);
    }
    // the letters h, l and t are in the message: none may fire a shortcut.
    let text = "where does this really stand?";
    for c in text.chars() {
        let event = KeyEvent {
            key: rune::Key::Text(c.to_string()),
            mods: Default::default(),
        };
        assert!(
            !shell.state.ui.handle_key_event(&event),
            "shortcut stole {c}"
        );
        shell.key(event);
    }
    shell.frame(5.0);
    let (x, y) = shell.find("chat-send").unwrap();
    shell.pointer_move(x, y);
    shell.pointer_down(x, y);
    shell.pointer_up(x, y);
    for step in 0..16 {
        shell.frame(5.5 + step as f64 / 60.0);
    }
    assert!(shell.update_if(|desktop, _| desktop.poll_step()));
    assert!(shell.state.ui.engine_on);
    assert!(!shell.state.ui.chat_form.open);
    assert!(shell.state.ui.dark);
    assert!(shell.state.ui.panels_locked);
    assert_eq!(shell.state.ui.active_workspace, 0);
    // the answer arrives from the engine's thread without a click.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        assert!(std::time::Instant::now() < deadline, "no answer arrived");
        let _ = shell.update_if(|desktop, _| desktop.poll_step());
        shell.frame(6.0);
        if shell
            .state
            .ui
            .project
            .conversation_of(id)
            .iter()
            .any(|message| message.role == acedia_core::model::ConversationRole::Assistant)
        {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    shell.frame(7.0);
    let shown: Vec<_> = shell
        .elements()
        .iter()
        .filter_map(|el| el.text.clone())
        .collect();
    assert!(shown.iter().any(|line| line.contains(text)));
    assert!(shown.iter().any(|line| line.contains("the goal is open.")));
    assert!(shown.iter().any(|line| line.contains("main agent")));
    // the text of the exchange stays out of the activity log.
    let workspace = app.workspace.read();
    assert!(
        workspace
            .activities
            .iter()
            .any(|activity| activity.event == "chat_turn")
    );
    assert!(
        !workspace
            .activities
            .iter()
            .any(|activity| activity.detail.contains("really"))
    );
    drop(workspace);
    shell.update(|desktop, _| desktop.set_engine(false));
}

#[test]
fn the_desktop_engine_advances_a_started_task_until_it_is_stopped() {
    use acedia_llm::{Completion, Usage};
    let home = tempfile::tempdir().unwrap();
    let transport = Arc::new(MockTransport::default());
    let app = AppRuntime::open_with(home.path(), transport.clone()).unwrap();
    app.database()
        .put_json(
            "llm_profiles",
            "mock",
            &serde_json::to_value(acedia_llm::Profile::openai(
                "mock",
                "local",
                "http://127.0.0.1:9/v1",
                "UNUSED",
            ))
            .unwrap(),
        )
        .unwrap();
    app.pool().upsert(acedia_llm::Profile::openai(
        "mock",
        "local",
        "http://127.0.0.1:9/v1",
        "UNUSED",
    ));
    let mut ws = Workspace::default();
    let company = ws.add_company("engine fixture", vec![ScopeRule::allow("127.0.0.1")]);
    let mut task = Task::new(company, "unattended", vec![ScopeRule::allow("127.0.0.1")]);
    task.authorized = true;
    task.llm_profile_ids = vec!["mock".into()];
    let id = ws.create_task(task).unwrap();
    let goal = ws
        .insert_node(acedia_core::ExplorationNode::new(
            id,
            acedia_core::NodeKind::Goal,
            "record one observation",
            "the worker answers",
        ))
        .unwrap();
    let intent = ws
        .insert_node(acedia_core::ExplorationNode::new(
            id,
            acedia_core::NodeKind::Intent,
            "inspect the fixture",
            "read it",
        ))
        .unwrap();
    ws.connect(goal, intent, acedia_core::EdgeKind::Spawns)
        .unwrap();
    let mut state = AppState::basic(ws.clone());
    state.selected_task = Some(id);
    app.replace_workspace(ws).unwrap();
    app.save("operator", "fixture").unwrap();
    transport.script(
        "mock",
        (0..8)
            .map(|_| {
                Ok(Completion {
                    content: "the fixture answered with a status line".into(),
                    tool_calls: vec![],
                    model: "mock model".into(),
                    usage: Usage {
                        input_tokens: 5,
                        output_tokens: 2,
                        cache_read_tokens: 0,
                        cache_write_tokens: 0,
                        turns: 1,
                    },
                    provider_response: serde_json::json!({"mock": true}),
                })
            })
            .collect(),
    );
    let desktop = DesktopShell::autonomous(state, Some(app.clone()));
    let mut shell = Runtime::new(
        desktop,
        render_shell,
        (VIEWPORT_W, VIEWPORT_H),
        Env::new(true, 1.0),
    );
    shell.frame(0.0);
    shell.frame(0.016);
    assert!(!shell.state.ui.engine_on);
    // an opened desktop makes no model request on its own.
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert!(transport.requests("mock").is_empty());
    // starting the task is the explicit go.
    let (x, y) = shell.find("task-start").unwrap();
    shell.pointer_move(x, y);
    shell.pointer_down(x, y);
    shell.pointer_up(x, y);
    for step in 0..16 {
        shell.frame(1.0 + step as f64 / 60.0);
    }
    assert!(
        shell.update_if(|desktop, _| desktop.poll_step()),
        "ops {:?} error {:?} start {:?}",
        shell.state.ui.pending_ops,
        shell.state.ui.task_error,
        shell.find("task-start")
    );
    assert!(shell.state.ui.engine_on, "{:?}", shell.state.ui.task_error);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while transport.requests("mock").is_empty() {
        assert!(
            std::time::Instant::now() < deadline,
            "the engine did not step"
        );
        // a poll is often not dirty while a step is still running.
        let _ = shell.update_if(|desktop, _| desktop.poll_step());
        shell.frame(2.0);
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    // the interface shows what the engine did without a manual refresh.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        assert!(
            std::time::Instant::now() < deadline,
            "the worker did not finish"
        );
        let _ = shell.update_if(|desktop, _| desktop.poll_step());
        shell.frame(2.0);
        if shell
            .state
            .ui
            .project
            .nodes
            .get(&intent)
            .is_some_and(|node| node.status == acedia_core::NodeStatus::Done)
        {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(
        shell
            .state
            .ui
            .project
            .activities
            .iter()
            .any(|activity| { activity.event == "worker_finished" })
    );
    // the switch stops it for this session.
    let (x, y) = shell.find("engine-toggle").unwrap();
    shell.pointer_move(x, y);
    shell.pointer_down(x, y);
    shell.pointer_up(x, y);
    shell.frame(3.0);
    assert!(shell.update_if(|desktop, _| desktop.poll_step()));
    assert!(!shell.state.ui.engine_on);
    assert!(app.task(id).unwrap().phase == TaskPhase::Running);
    shell.frame(4.0);
    let text: Vec<_> = shell
        .elements()
        .iter()
        .filter_map(|el| el.text.clone())
        .collect();
    assert!(text.iter().any(|s| s.contains("engine idle")));
}

#[test]
fn a_refused_task_form_keeps_its_text_and_shows_the_reason() {
    let mut f = fixture(TaskPhase::Running);
    f.fill_task_form("named task", "https://127.0.0.1/admin");
    f.click("task-save");
    // a url is not a host rule: nothing is queued and the form stays.
    assert!(f.shell.state.ui.pending_ops.is_empty());
    assert!(f.shell.state.ui.task_form.open);
    let notice = f.shell.state.ui.task_form.notice.clone().unwrap();
    // the notice names the rule and the reason, and says how to write a URL.
    assert!(
        notice.contains("the rule \"https://127.0.0.1/admin\" was refused")
            && notice.contains("or url:https://host/path for a URL"),
        "{notice}"
    );
    assert_eq!(
        f.shell.state.ui.task_form.fields[2].text,
        "https://127.0.0.1/admin"
    );
    // escape closes the form and clears what it held.
    // escape closes the form and forgets what it held.
    let escape = KeyEvent {
        key: rune::Key::Escape,
        mods: Default::default(),
    };
    assert!(f.shell.state.ui.handle_key_event(&escape));
    assert!(!f.shell.state.ui.task_form.open);
    assert!(f.shell.state.ui.pending_ops.is_empty());
    assert_eq!(f.app.workspace.read().tasks.len(), 2);
}

#[test]
fn export_click_does_not_write_either_task_after_a_switch() {
    switched(TaskPhase::Running, "report-export");
}

#[test]
fn an_intent_form_does_not_follow_the_selection_or_survive_switching_back() {
    let mut f = fixture(TaskPhase::Running);
    f.click("task-queue-intent");
    assert!(f.shell.state.ui.intent_form.form.open);
    f.click(&format!("task-{}", f.second));
    f.click(&format!("task-{}", f.first));
    assert_eq!(f.shell.state.ui.selected_task, Some(f.first));
    // the form belonged to the earlier selection: it closed and queued nothing.
    assert!(!f.shell.state.ui.intent_form.form.open);
    assert!(f.shell.state.ui.pending_ops.is_empty());
    assert!(!f.shell.state.poll_step());
    assert!(f.app.workspace.read().nodes.is_empty());
    assert_eq!(f.app.database().audit_events(None).unwrap().len(), 1);
    // a typed direction is bound to the task it was typed for.
    f.type_intent("first direction");
    f.click(&format!("task-{}", f.second));
    assert!(f.shell.state.poll_step());
    assert!(f.app.workspace.read().nodes.is_empty());
    assert!(f.shell.state.ui.task_error.is_some());
    assert_eq!(f.app.database().audit_events(None).unwrap().len(), 1);
    // queued and committed for its own task, with the text that was typed.
    f.click(&format!("task-{}", f.first));
    f.type_intent("probe the login form");
    assert!(f.shell.state.poll_step());
    let saved = f.app.database().load_workspace("local").unwrap().unwrap();
    assert_eq!(saved.nodes.len(), 1);
    let node = saved.nodes.values().next().unwrap();
    assert_eq!(node.task_id, f.first);
    assert_eq!(node.title, "probe the login form");
    assert_eq!(node.status, acedia_core::NodeStatus::Queued);
    assert!(!f.shell.state.ui.intent_form.form.open);
    assert!(f.shell.state.ui.task_error.is_none());
}

#[test]
fn a_new_task_changes_selection_before_the_rest_of_the_batch_runs() {
    let mut f = fixture(TaskPhase::Ready);
    f.fill_task_form("fresh work", "127.0.0.1");
    f.click("task-save");
    f.click("task-start");
    f.type_intent("for the first task");
    f.click("ws-4");
    f.click("report-export");
    // CreateTask, Control, Engine, QueueDirectedIntent, ExportReport.
    assert_eq!(f.shell.state.ui.pending_ops.len(), 5);
    assert!(f.shell.state.poll_step());
    let saved = f.app.database().load_workspace("local").unwrap().unwrap();
    assert_eq!(saved.tasks.len(), 3);
    let created = f.shell.state.ui.selected_task.unwrap();
    let task = &saved.tasks[&created];
    assert!(task.authorized && task.phase == TaskPhase::Ready);
    assert_eq!(task.title, "fresh work");
    assert_eq!(task.company_id, saved.tasks[&f.first].company_id);
    // the rest of the batch named the first task and was cancelled when the
    // selection moved to the new one.
    assert_eq!(saved.tasks[&f.first].phase, TaskPhase::Ready);
    assert_eq!(saved.tasks[&f.second].phase, TaskPhase::Ready);
    assert!(saved.nodes.is_empty());
    assert_eq!(f.app.database().audit_events(None).unwrap().len(), 2);
    assert!(
        f.shell
            .state
            .ui
            .report_notice
            .as_deref()
            .is_some_and(|notice| notice.contains("cancelled"))
    );
    f.no_reports();
}

#[test]
fn rune_disables_invalid_phases_and_missing_selection_without_falling_back() {
    let mut f = fixture(TaskPhase::Done);
    for key in [
        "task-start",
        "task-pause",
        "task-resume",
        "task-queue-intent",
    ] {
        f.click(key);
        assert!(f.shell.state.ui.pending_ops.is_empty(), "{key}");
    }
    f.app.workspace.write().tasks.remove(&f.first);
    f.shell.update(|desktop, _| desktop.sync_from_runtime());
    assert!(f.shell.state.ui.selected_task.is_none());
    f.shell.frame(2.0);
    f.click("new-task");
    f.click("ws-4");
    f.click("report-export");
    assert!(
        f.shell.state.ui.pending_ops.is_empty(),
        "{:?}",
        f.shell.state.ui.pending_ops
    );
    assert!(f.shell.state.ui.selected_task.is_none());
    assert_eq!(f.app.database().audit_events(None).unwrap().len(), 1);
    f.no_reports();
}

#[test]
fn task_buttons_distinguish_owners_and_persist_only_the_clicked_row() {
    let mut f = fixture(TaskPhase::Ready);
    for name in ["fixture one", "fixture two"] {
        assert!(
            f.shell
                .elements()
                .iter()
                .any(|e| e.text.as_deref().is_some_and(|s| s.contains(name)))
        );
    }
    for (index, (key, phase)) in [
        ("task-start", TaskPhase::Running),
        ("task-pause", TaskPhase::Paused),
        ("task-resume", TaskPhase::Running),
    ]
    .into_iter()
    .enumerate()
    {
        f.queue(key);
        assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
        let (revision, saved) = f
            .app
            .database()
            .load_workspace_at("local")
            .unwrap()
            .unwrap();
        assert_eq!(revision, index as u64 + 2);
        assert_eq!(saved.tasks[&f.first].phase, phase);
        assert_eq!(saved.tasks[&f.second].phase, TaskPhase::Ready);
        assert_eq!(saved, f.shell.state.ui.project);
        assert!(f.shell.state.ui.task_error.is_none());
        f.shell.frame(2.0 + index as f64);
    }
}

#[cfg(unix)]
#[test]
fn export_uses_newer_saved_activity_and_never_uses_the_desktop_copy() {
    let mut f = fixture(TaskPhase::Running);
    f.queue("report-export");
    assert!(
        f.shell
            .elements()
            .iter()
            .any(|e| e.text.as_deref().is_some_and(|s| s.contains("fixture one")))
    );
    f.shell
        .state
        .ui
        .project
        .activity(Some(f.first), "operator", "fixture", "cache only");
    f.app
        .workspace
        .write()
        .activity(Some(f.first), "operator", "fixture", "saved later");
    f.app.save("operator", "fixture").unwrap();
    assert!(f.shell.state.poll_step());
    let name = format!("reports/{}.md", f.first);
    let report = fs::read_to_string(f.home.path().join(&name)).unwrap();
    assert!(report.contains("first only") && report.contains("saved later"));
    assert!(!report.contains("second only") && !report.contains("cache only"));
    assert!(
        f.shell
            .state
            .ui
            .report_notice
            .as_deref()
            .unwrap()
            .contains(&name)
    );
    assert_eq!(f.shell.state.ui.project, *f.app.workspace.read());
    assert_eq!(
        fs::read_dir(f.home.path().join("reports")).unwrap().count(),
        1
    );
    f.click("ws-0");
    f.click(&format!("task-{}", f.second));
    assert!(f.shell.state.ui.report_notice.is_none());
}

#[cfg(unix)]
fn finding_fixture() -> (Fixture, Id) {
    let mut f = fixture(TaskPhase::Paused);
    let local = Id::from_u128(1);
    for (task, id, note) in [
        (f.first, local, "private-first"),
        (f.first, Id::from_u128(2), "private-second"),
        (f.second, Id::from_u128(3), "private-other"),
    ] {
        let row = serde_json::from_value(serde_json::json!({
            "id":id, "task_id":task,"node_id":Id::new_v4(),"title":"same title", "class":"test",
            "status":"fixed", "poe":1,"severity":"info","confidence":0.1,"verification_note":"",
            "asset_ids":[],"evidence_ids":[],"quotes":["private-initial"],"original_evidence_preserved":true,
            "report":format!("{note} {}end", "q".repeat(10000)),"evidence_version":2,
            "report_evidence_version":1,"report_quotes":["private-claim"]
        }))
        .unwrap();
        f.app.workspace.write().findings.insert(id, row);
    }
    f.app.save("operator", "fixture").unwrap();
    f.shell.update(|s, _| s.sync_from_runtime());
    f.shell.frame(2.0);
    f.click("ws-1");
    (f, local)
}

#[cfg(unix)]
#[test]
fn finding_ids_distinguish_identical_titles_and_desktop_save_preserves_the_hidden_fields() {
    let (mut f, id) = finding_fixture();
    let before = f.app.workspace.read().findings.clone();
    let (initial, runtime) = live_state(f.home.path());
    assert!(runtime.is_some());
    assert!(!format!("{initial:?}").contains("private-"));
    assert_eq!(
        initial.report_label(&initial.project.findings[&id]),
        "stale"
    );
    drop(runtime);
    let rendered = f
        .shell
        .elements()
        .iter()
        .filter_map(|el| el.text.clone())
        .collect::<Vec<_>>();
    assert!(rendered.contains(&id.to_string()));
    assert!(rendered.contains(&Id::from_u128(2).to_string()));
    assert!(!rendered.contains(&Id::from_u128(3).to_string()));
    assert!(!rendered.contains(&before[&id].node_id.to_string()));
    assert!(rendered.contains(&"fixed".to_owned()));
    assert!(!rendered.iter().any(|label| label.contains("private-")));
    let layout = serde_json::to_string(&f.shell.state.ui.layout()).unwrap();
    assert!(!layout.contains("private-") && !layout.contains(&id.to_string()));
    f.queue("save-project");
    assert!(f.shell.update_if(|s, _| s.poll_step()));
    f.shell.frame(3.0);
    assert!(f.shell.state.ui.task_error.is_none());
    assert!(!format!("{:?}", f.shell.state.ui).contains("private-"));
    let (revision, saved) = f
        .app
        .database()
        .load_workspace_at("local")
        .unwrap()
        .unwrap();
    assert_eq!(revision, 3);
    assert_eq!(saved.findings, before);
    assert_eq!(saved.findings[&id].quotes, ["private-initial"]);
    assert_eq!(saved.findings[&id].verification_quotes(), ["private-claim"]);
    f.no_reports();
}

#[cfg(unix)]
#[test]
fn finding_click_exports_one_full_record_and_keeps_body_and_claims_out_of_desktop_state() {
    let (mut f, id) = finding_fixture();
    let key = format!("export-finding-{id}");
    assert!(
        f.shell
            .find(&format!("export-finding-{}", Id::from_u128(3)))
            .is_none()
    );
    f.queue(&key);
    assert!(!format!("{:?}", f.shell.state.ui).contains("private-"));
    let audit = f.app.database().audit_events(None).unwrap();
    assert!(f.shell.update_if(|s, _| s.poll_step()));
    f.shell.frame(3.0);
    let path = format!("reports/finding-{id}.md");
    let text = fs::read_to_string(f.home.path().join(&path)).unwrap();
    assert!(
        text.contains("private-first")
            && text.contains("qqqend")
            && text.contains("the evidence has changed")
    );
    assert!(
        !text.contains("private-second")
            && !text.contains("private-other")
            && !text.contains("private-claim")
    );
    assert!(!format!("{:?}", f.shell.state.ui).contains("private-"));
    assert!(
        f.shell
            .state
            .ui
            .report_notice
            .as_deref()
            .unwrap()
            .contains(&path)
    );
    assert_eq!(
        fs::read_dir(f.home.path().join("reports")).unwrap().count(),
        1
    );
    assert_eq!(f.app.database().audit_events(None).unwrap(), audit);
    f.click("ws-0");
    f.click(&format!("task-{}", f.second));
    assert!(f.shell.state.ui.report_notice.is_none());
}

#[cfg(unix)]
#[test]
fn a_queued_finding_export_cannot_follow_a_switch_or_a_replacement_with_the_same_version() {
    for case in 0..5 {
        let (mut f, id) = finding_fixture();
        f.queue(&format!("export-finding-{id}"));
        match case {
            0 => {
                f.switch();
                f.no_reports();
                continue;
            }
            1 => {
                f.shell.state.ui.selected_task = Some(f.second);
            }
            2 => {
                f.app
                    .workspace
                    .write()
                    .findings
                    .get_mut(&id)
                    .unwrap()
                    .report = "new text".into();
                f.app.save("operator", "replacement").unwrap();
            }
            3 => {
                f.app
                    .workspace
                    .write()
                    .findings
                    .get_mut(&id)
                    .unwrap()
                    .node_id = Id::new_v4();
            }
            _ => {
                f.app.workspace.write().findings.remove(&id);
            }
        }
        assert!(f.shell.state.poll_step());
        assert!(f.shell.state.ui.report_notice.is_some());
        f.no_reports();
    }
}

#[test]
fn an_embedder_switch_after_queueing_cannot_retarget_a_control() {
    let mut f = fixture(TaskPhase::Ready);
    f.queue("task-start");
    f.shell.state.ui.selected_task = Some(f.second);
    assert!(f.shell.state.poll_step());
    assert!(f.shell.state.ui.task_error.is_some());
    assert_eq!(f.app.task(f.first).unwrap().phase, TaskPhase::Ready);
    assert_eq!(f.app.task(f.second).unwrap().phase, TaskPhase::Ready);
    assert_eq!(f.app.database().audit_events(None).unwrap().len(), 1);
}

#[test]
fn links_open_the_moved_panel_and_a_new_task_finds_its_panel() {
    let mut f = fixture(TaskPhase::Ready);
    f.shell.update(|desktop, _| {
        let ui = &mut desktop.ui;
        ui.panel_mut(PanelKind::Reports).workspace = 5;
        ui.toggle_minimize(PanelKind::Reports);
        ui.panel_mut(PanelKind::Tasks).workspace = 4;
        ui.toggle_minimize(PanelKind::Tasks);
        ui.switch_workspace(3);
    });
    f.shell.frame(2.0);
    f.click("workspace-reports");
    let ui = &f.shell.state.ui;
    assert_eq!(ui.active_workspace, 5);
    assert_eq!(ui.focused_panel, PanelKind::Reports);
    assert!(!ui.panel(PanelKind::Reports).minimized);
    assert!(ui.pending_ops.is_empty());
    assert_eq!(ui.selected_task, Some(f.first));
    // "new task" reveals the tasks panel wherever it was moved to.
    f.click("new-task");
    let ui = &f.shell.state.ui;
    assert_eq!(ui.active_workspace, 4);
    assert_eq!(ui.focused_panel, PanelKind::Tasks);
    assert!(!ui.panel(PanelKind::Tasks).minimized);
    assert!(ui.task_form.open);
    assert!(ui.pending_ops.is_empty());
    // the form is filled in its own panel. a reflowed tile can be shorter
    // than the form, which then scrolls: give the panel room first.
    f.shell.update(|desktop, _| {
        let ui = &mut desktop.ui;
        ui.toggle_panels_locked();
        ui.panel_mut(PanelKind::Tasks).h = 700.0;
    });
    f.shell.frame(2.5);
    f.type_field("task-title", "panel test");
    f.type_field("task-targets", "10.0.0.1");
    f.click("task-authorized");
    f.click("task-save");
    assert!(
        f.shell.state.poll_step(),
        "notice {:?} fields {:?}",
        f.shell.state.ui.task_form.notice,
        f.shell
            .state
            .ui
            .task_form
            .fields
            .iter()
            .map(|edit| edit.text.clone())
            .collect::<Vec<_>>()
    );
    let ui = &f.shell.state.ui;
    assert_eq!(ui.active_workspace, 4);
    assert_eq!(
        f.app.task(ui.selected_task.unwrap()).unwrap().phase,
        TaskPhase::Ready
    );
    f.no_reports();
}

#[test]
fn a_competing_save_prevents_a_stale_report() {
    let mut f = fixture(TaskPhase::Running);
    f.queue("report-export");
    let other = AppRuntime::open_with(f.home.path(), Arc::new(MockTransport::default())).unwrap();
    other.pause(f.first).unwrap();
    assert!(f.shell.state.poll_step());
    f.no_reports();
    assert_eq!(other.task(f.first).unwrap().phase, TaskPhase::Paused);
    assert!(
        f.shell
            .state
            .ui
            .report_notice
            .as_deref()
            .unwrap()
            .contains("reopen")
    );
}

#[test]
fn a_refused_export_does_not_restore_superseded_approval_controls() {
    let mut f = fixture(TaskPhase::Running);
    let id = f
        .app
        .workspace
        .write()
        .request_scope(f.first, "task scope", "127.0.0.1", "fixture");
    f.app.save("operator", "fixture").unwrap();
    f.shell.state.sync_from_runtime();
    assert_eq!(f.shell.state.ui.approval_views.len(), 1);
    f.queue("report-export");
    let other = AppRuntime::open_with(f.home.path(), Arc::new(MockTransport::default())).unwrap();
    other.decide(id, false, None, "operator").unwrap();
    assert!(f.shell.state.poll_step());
    assert!(f.shell.state.ui.approval_views.is_empty());
    assert!(
        f.shell
            .state
            .ui
            .approval_error
            .as_deref()
            .unwrap()
            .contains("reopen")
    );
    f.no_reports();
}

#[test]
fn a_refused_save_withdraws_stale_controls_and_preserves_the_other_decision() {
    let mut f = fixture(TaskPhase::Running);
    let id = f
        .app
        .workspace
        .write()
        .request_scope(f.first, "task scope", "127.0.0.1", "fixture");
    f.app.save("operator", "fixture").unwrap();
    f.shell.update(|s, _| s.sync_from_runtime());
    f.shell.frame(2.0);
    assert_eq!(f.shell.state.ui.approval_views.len(), 1);
    f.queue("save-project");
    let other = AppRuntime::open_with(f.home.path(), Arc::new(MockTransport::default())).unwrap();
    other.decide(id, false, None, "operator").unwrap();
    assert!(f.shell.update_if(|s, _| s.poll_step()));
    f.shell.frame(3.0);
    assert!(
        f.shell
            .state
            .ui
            .workspace_error
            .as_deref()
            .unwrap()
            .contains("reopen")
    );
    assert!(f.shell.state.ui.approval_views.is_empty());
    for key in [
        "task-pause",
        "task-queue-intent",
        "save-project",
        "new-task",
        "ws-4",
        "report-export",
    ] {
        f.click(key);
        assert!(f.shell.state.ui.pending_ops.is_empty(), "{key}");
    }
    let (version, saved) = f
        .app
        .database()
        .load_workspace_at("local")
        .unwrap()
        .unwrap();
    assert_eq!(version, 3);
    assert_eq!(
        saved.approvals[&id].decision,
        acedia_core::ApprovalDecision::Denied
    );
    f.no_reports();
}

fn recorded(task: Option<Id>, status: u16) -> acedia_net::Exchange {
    use acedia_net::traffic::CapturedBody;
    acedia_net::Exchange {
        id: Id::new_v4(),
        task_id: task,
        session_id: Some("private-session".into()),
        source: "private-source".into(),
        created_at: 1,
        method: "GET".into(),
        url: concat!(
            "http://private-user:private-password@localhost/",
            "private-path?private-query#private-fragment"
        )
        .into(),
        request_headers: vec![("authorization".into(), "private-header".into())],
        request_body: CapturedBody::new(b"private-request".to_vec()),
        response_status: Some(status),
        response_headers: vec![("content-type".into(), "private-type".into())],
        response_body: CapturedBody {
            bytes: b"private-response".to_vec(),
            original_len: 970031,
            complete: false,
        },
        duration_ms: 19,
        parent_id: None,
        labels: Default::default(),
        sequence: 0,
    }
}

#[test]
fn startup_does_not_copy_global_payloads_or_a_fixture_transcript_into_live_views() {
    let f = fixture(TaskPhase::Running);
    let book = f.app.runtime().traffic.as_ref().unwrap();
    for (task, status) in [(Some(f.first), 201), (Some(f.second), 202), (None, 203)] {
        book.insert(recorded(task, status)).unwrap();
    }
    let (ui, runtime) = live_state(f.home.path());
    assert!(runtime.is_some());
    assert!(!format!("{:?}", ui.traffic).contains("private-"));
    assert!(ui.traffic.is_none());
    assert!(f.shell.find("chat-send").is_none());
    let text: Vec<_> = f
        .shell
        .elements()
        .iter()
        .filter_map(|el| el.text.clone())
        .collect();
    // a live task has a real conversation: none of its messages exist yet,
    // and the sample conversation of the fixture scene is not shown.
    assert!(text.iter().any(|s| s.contains("no messages yet")));
    assert!(!text.iter().any(|s| s.contains("loopback service")));
    assert!(
        !text
            .iter()
            .any(|s| s.contains("no network call was needed"))
    );
}

#[test]
fn traffic_is_task_local_and_only_refreshes_public_metadata_on_demand() {
    let mut f = fixture(TaskPhase::Running);
    let book = f.app.runtime().traffic.as_ref().unwrap().clone();
    let first = book.insert(recorded(Some(f.first), 201)).unwrap();
    let second = book.insert(recorded(Some(f.second), 202)).unwrap();
    book.insert(recorded(None, 203)).unwrap();
    let poll = |f: &mut Fixture| {
        assert!(f.shell.update_if(|s, _| s.poll_step()));
        f.shell.frame(2.0);
        assert!(!f.shell.state.poll_step());
    };
    let visible = |f: &Fixture| {
        f.shell
            .elements()
            .iter()
            .flat_map(|el| [el.text.clone(), el.label.clone()])
            .flatten()
            .collect::<Vec<_>>()
            .join("\n")
    };
    let ids = |f: &Fixture| {
        f.shell
            .state
            .ui
            .traffic
            .as_ref()
            .unwrap()
            .rows
            .as_ref()
            .unwrap()
            .iter()
            .map(|r| r.id)
            .collect::<Vec<_>>()
    };
    assert!(f.shell.state.ui.traffic.is_none());
    f.click("ws-1");
    poll(&mut f);
    assert_eq!(ids(&f), [first]);
    let view = visible(&f);
    assert!(
        view.contains("response body") && view.contains("preview only") && view.contains("970031")
    );
    assert!(!view.contains("private-") && !view.contains("request body"));
    for key in ["traffic-har", "traffic-retain"] {
        assert!(f.shell.find(key).is_none());
    }
    let later = book.insert(recorded(Some(f.first), 204)).unwrap();
    assert!(!f.shell.state.poll_step());
    assert_eq!(ids(&f), [first]);
    f.click(&format!("traffic-{first}"));
    f.click("traffic-refresh");
    poll(&mut f);
    assert_eq!(ids(&f), [later, first]);
    assert_eq!(f.shell.state.ui.selected_traffic, Some(first));
    let layout = serde_json::to_string(&f.shell.state.ui.layout()).unwrap();
    assert!(!layout.contains(&first.to_string()) && !layout.contains("private-"));
    book.remove(first).unwrap();
    f.click("traffic-refresh");
    poll(&mut f);
    assert_eq!(ids(&f), [later]);
    assert!(f.shell.state.ui.selected_traffic.is_none());
    f.click("ws-0");
    poll(&mut f);
    assert!(f.shell.state.ui.traffic.is_none());
    f.click(&format!("task-{}", f.second));
    f.click("ws-1");
    poll(&mut f);
    assert_eq!(ids(&f), [second]);
    assert!(!visible(&f).contains("private-"));
    f.shell.update(|s, _| s.ui.selected_task = None);
    f.shell.frame(3.0);
    assert!(!visible(&f).contains("970031"));
    poll(&mut f);
    assert!(f.shell.state.ui.traffic.is_none());
    assert_eq!(f.app.database().audit_events(None).unwrap().len(), 1);
}

#[test]
fn a_stale_desktop_cannot_restore_capture_summaries_with_refresh() {
    let mut f = fixture(TaskPhase::Running);
    f.app
        .runtime()
        .traffic
        .as_ref()
        .unwrap()
        .insert(recorded(Some(f.first), 206))
        .unwrap();
    f.click("ws-1");
    assert!(f.shell.update_if(|s, _| s.poll_step()));
    f.shell.frame(2.0);
    let other = AppRuntime::open_with(f.home.path(), Arc::new(MockTransport::default())).unwrap();
    other.pause(f.first).unwrap();
    f.click("traffic-refresh");
    assert!(f.shell.state.poll_step());
    assert!(
        f.shell
            .state
            .ui
            .workspace_error
            .as_deref()
            .unwrap()
            .contains("reopen")
    );
    assert!(f.shell.state.ui.traffic.is_none());
    assert!(!f.shell.state.poll_step());
}

#[test]
fn a_resume_cannot_accept_scope_added_after_the_click() {
    let mut f = fixture(TaskPhase::Paused);
    f.queue("task-resume");
    let id = f
        .app
        .workspace
        .write()
        .request_scope(f.first, "task scope", "127.0.0.1", "fixture");
    f.app
        .decide_reviewed(f.app.approval(id).unwrap().review(), true, None)
        .unwrap();
    let before = f.app.database().load_workspace_at("local").unwrap();
    assert!(f.shell.state.poll_step());
    assert_eq!(f.app.task(f.first).unwrap().phase, TaskPhase::Paused);
    assert_eq!(f.app.database().load_workspace_at("local").unwrap(), before);
    assert_eq!(f.shell.state.ui.project, *f.app.workspace.read());
}

#[test]
fn a_stale_resume_cannot_release_a_later_pause_in_the_same_second() {
    let mut f = fixture(TaskPhase::Paused);
    f.queue("task-resume");
    let stamp = f.app.task(f.first).unwrap().updated_at;
    f.app.resume(f.first).unwrap();
    f.app.pause(f.first).unwrap();
    f.app
        .workspace
        .write()
        .tasks
        .get_mut(&f.first)
        .unwrap()
        .updated_at = stamp;
    f.app.save("operator", "fixture").unwrap();
    let before = f.app.database().load_workspace_at("local").unwrap();
    assert!(f.shell.state.poll_step());
    assert_eq!(f.app.task(f.first).unwrap().phase, TaskPhase::Paused);
    assert_eq!(f.app.database().load_workspace_at("local").unwrap(), before);
}

#[test]
fn missing_runtime_never_exports_a_fixture_document() {
    let mut f = fixture(TaskPhase::Running);
    f.shell.state.runtime = None;
    f.queue("report-export");
    assert!(f.shell.state.poll_step());
    f.no_reports();
}

#[test]
fn profile_pointer_and_keyboard_save_and_reopen_offline() {
    let mut f = fixture(TaskPhase::Paused);
    let before = f.app.database().load_workspace_at("local").unwrap();
    f.enter_profile();
    f.type_field("profile-key", "env:FIXTURE_AI_KEY");
    f.queue("profile-save");
    assert!(!format!("{:?}", f.shell.state.ui).contains("FIXTURE_AI_KEY"));
    assert!(
        !serde_json::to_string(&f.shell.state.ui.layout())
            .unwrap()
            .contains("FIXTURE_AI_KEY")
    );
    assert!(f.shell.update_if(|s, _| s.poll_step()));
    f.shell.frame(3.0);
    assert!(!f.shell.state.ui.profile_form.open);
    assert_eq!(f.shell.state.ui.models.len(), 1);
    assert_eq!(f.shell.state.ui.models[0].health, "not tested");
    f.queue("models-check");
    assert!(f.shell.state.poll_step());
    assert!(
        f.shell
            .state
            .ui
            .profile_form
            .notice
            .unwrap()
            .contains("settings match")
    );
    let (state, reopened) = live_state(f.home.path());
    assert_eq!(state.models, f.shell.state.ui.models);
    let profiles = reopened.unwrap().pool().profiles();
    assert_eq!(profiles.len(), 1);
    let profile = &profiles[0];
    assert_eq!(profile.id, "local");
    assert_eq!(profile.provider, acedia_llm::ProviderKind::OpenAiResponses);
    assert_eq!(profile.model, "Chat/Test:1");
    assert_eq!(profile.base_url, "https://fixture.invalid/V1");
    assert_eq!(
        profile.api_key_ref,
        Some(acedia_llm::SecretRef::Environment("FIXTURE_AI_KEY".into()))
    );
    assert!(f.app.pool().records().is_empty());
    assert_eq!(f.app.database().load_workspace_at("local").unwrap(), before);
}

#[test]
fn profile_api_key_is_masked_sealed_in_vault_and_supports_input_output_context() {
    let mut f = fixture(TaskPhase::Paused);
    f.enter_profile();
    f.type_field("profile-key", "fixture-secret");
    f.type_field("profile-window", "128000");
    f.type_field("profile-output-tokens", "16384");
    f.click("profile-effort-extra-high");
    // raw api key stays masked in rendered elements, debug output, and layout json.
    assert!(!format!("{:?}", f.shell.elements()).contains("fixture-secret"));
    assert!(!format!("{:?}", f.shell.state.ui).contains("fixture-secret"));
    assert!(
        !serde_json::to_string(&f.shell.state.ui.layout())
            .unwrap()
            .contains("fixture-secret")
    );
    f.queue("profile-save");
    assert!(f.shell.update_if(|s, _| s.poll_step()));
    f.shell.frame(3.0);
    assert!(!f.shell.state.ui.profile_form.open);

    // profile JSON stores only vault:profile.local, never plaintext, while vault resolves the key.
    let raw_doc = f
        .app
        .database()
        .get_json("llm_profiles", "local")
        .unwrap()
        .unwrap()
        .to_string();
    assert!(!raw_doc.contains("fixture-secret"), "{raw_doc}");
    assert!(raw_doc.contains("profile.local"), "{raw_doc}");
    let saved = f.app.pool().profiles()[0].clone();
    assert_eq!(saved.context_window, Some(128_000));
    assert_eq!(saved.max_output_tokens, Some(16_384));
    assert_eq!(
        saved.reasoning_effort,
        Some(acedia_llm::ReasoningEffort::ExtraHigh)
    );
    assert_eq!(
        saved.api_key_ref,
        Some(acedia_llm::SecretRef::Vault("profile.local".into()))
    );
    assert_eq!(
        f.app
            .credentials_resolver()
            .resolve(saved.api_key_ref.as_ref().unwrap())
            .unwrap(),
        "fixture-secret"
    );
    // rendered card shows input/output context limits and reasoning effort.
    let shown = f.rendered();
    assert!(
        shown
            .iter()
            .any(|line| line.contains("128000 tokens (16384 out)")),
        "{shown:?}"
    );
    assert!(shown.iter().any(|line| line == "extra-high"), "{shown:?}");
    // editing reloads input/output limits + effort, lets the user change effort to max, and validates errors.
    f.click("ws-2");
    f.click("profile-edit-local");
    assert_eq!(f.shell.state.ui.profile_form.value(5), "128000");
    assert_eq!(f.shell.state.ui.profile_form.value(6), "16384");
    f.click("profile-effort-max");
    f.queue("profile-save");
    assert!(f.shell.update_if(|s, _| s.poll_step()));
    f.shell.frame(3.0);
    assert_eq!(
        f.app.pool().profiles()[0].reasoning_effort,
        Some(acedia_llm::ReasoningEffort::Max)
    );
    assert!(f.rendered().iter().any(|line| line == "max"));
    f.click("profile-edit-local");
    f.shell
        .update(|desktop, _| desktop.ui.profile_form.clear(6));
    f.type_field("profile-output-tokens", "200000");
    f.click("profile-save");
    assert!(!f.shell.update_if(|s, _| s.poll_step()));
    assert!(
        f.shell
            .state
            .ui
            .profile_form
            .notice
            .unwrap()
            .contains("cannot exceed")
    );
    f.shell.update(|desktop, _| {
        desktop.ui.profile_form.clear(6);
        desktop.ui.profile_form.clear(3);
    });
    f.type_field("profile-key", "env:1BAD");
    f.click("profile-save");
    assert!(!f.shell.update_if(|s, _| s.poll_step()));
    assert!(
        f.shell
            .state
            .ui
            .profile_form
            .notice
            .unwrap()
            .contains("api key")
    );
}

#[test]
fn profile_cancel_or_change_before_poll_prevents_save() {
    let mut f = fixture(TaskPhase::Paused);
    f.enter_profile();
    f.queue("profile-save");
    f.click("profile-anthropic");
    assert!(f.shell.state.poll_step());
    assert!(
        f.shell
            .state
            .ui
            .profile_form
            .notice
            .unwrap()
            .contains("changed")
    );
    f.queue("profile-save");
    f.click("profile-cancel");
    f.shell.state.poll_step();
    assert!(f.app.pool().profiles().is_empty());
    assert!(
        f.app
            .database()
            .list_json("llm_profiles")
            .unwrap()
            .is_empty()
    );
}

#[cfg(unix)]
#[test]
fn fixed_temporary_names_cannot_redirect_a_layout_write() {
    let dir = tempfile::tempdir().unwrap();
    let layout = dir.path().join("layout.json");
    let other = dir.path().join("other");
    fs::write(&other, "unchanged").unwrap();
    std::os::unix::fs::symlink(&other, layout.with_extension("tmp")).unwrap();
    atomic_write(&layout, b"new layout").unwrap();
    assert_eq!(fs::read_to_string(other).unwrap(), "unchanged");
    assert!(!layout.is_symlink());
    assert_eq!(fs::read_to_string(layout).unwrap(), "new layout");
}

#[test]
fn intent_form_accepts_scoped_target_quick_picks_and_refuses_out_of_scope_targets() {
    let mut f = fixture(TaskPhase::Running);
    // clicking add intent toggles open and closed cleanly.
    f.click("task-queue-intent");
    assert!(f.shell.state.ui.intent_form.form.open);
    f.click("task-queue-intent");
    assert!(!f.shell.state.ui.intent_form.form.open);
    // reopen and attempt an out-of-scope target: refused cleanly and text is preserved.
    f.epoch = 10.0;
    f.click("task-queue-intent");
    f.type_field("intent-summary", "check api health");
    f.type_field("intent-target", "https://outside.invalid/health");
    f.type_field("intent-details", "send one get request");
    f.click("intent-save");
    assert!(f.shell.state.ui.pending_ops.is_empty());
    assert!(
        f.shell
            .state
            .ui
            .intent_form
            .form
            .notice
            .as_deref()
            .is_some_and(|n| n.contains("outside the task scope")),
        "{:?}",
        f.shell.state.ui.intent_form.form.notice
    );
    // clicking a scope target quick-pick fills the target field and clears the refusal.
    assert!(f.shell.find("intent-pick-0").is_some());
    f.click("intent-pick-0");
    assert_eq!(
        f.shell.state.ui.intent_form.form.fields[1].text,
        "localhost"
    );
    assert!(f.shell.state.ui.intent_form.form.notice.is_none());
    f.click("intent-save");
    assert_eq!(f.shell.state.ui.pending_ops.len(), 1);
    assert!(f.shell.state.poll_step());
    assert!(!f.shell.state.ui.intent_form.form.open);
    let saved = f.app.database().load_workspace("local").unwrap().unwrap();
    let intent = saved
        .nodes
        .values()
        .find(|node| node.task_id == f.first && node.kind == acedia_core::NodeKind::Intent)
        .expect("intent stored");
    assert_eq!(intent.title, "check api health");
    assert!(intent.body.contains("target: localhost"), "{}", intent.body);
    assert!(
        intent.body.contains("send one get request"),
        "{}",
        intent.body
    );
    assert!(
        saved.anchors.iter().any(|(node_id, asset_id)| {
            *node_id == intent.id
                && saved
                    .assets
                    .get(asset_id)
                    .is_some_and(|asset| asset.value == "localhost")
        }),
        "intent must be anchored to its target asset"
    );
}

#[test]
fn settings_noise_buttons_capture_toggle_and_live_state_sync_work() {
    let mut f = fixture(TaskPhase::Ready);
    f.shell.update(|desktop, _| desktop.sync_from_runtime());
    // settings panel noise controls actually change the runtime noise profile.
    f.click("ws-5");
    assert!(f.shell.find("settings-noise-balanced").is_some());
    let shown = f.rendered().join("\n");
    assert!(!shown.contains("off in this build"), "{shown}");
    f.click("settings-noise-balanced");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    assert_eq!(f.app.noise(), acedia_runtime::NoiseProfile::Balanced);
    // live_state picks up persisted noise immediately on a fresh launch.
    let (reopened, _rt) = live_state(f.home.path());
    assert_eq!(reopened.noise, acedia_runtime::NoiseProfile::Balanced);
    // capture can be toggled directly from the tasks panel on workspace 1.
    f.click("ws-0");
    assert!(f.shell.find("task-capture").is_some());
    f.click("task-capture");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    assert!(f.shell.state.ui.capture_enabled);
    assert!(f.shell.state.ui.capture_proxy.is_some());
    f.epoch = 20.0;
    f.click("task-capture");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    assert!(!f.shell.state.ui.capture_enabled);
}

#[test]
fn approvals_tabs_command_label_and_operator_question_answer_work() {
    let mut f = fixture(TaskPhase::Running);
    // create an operator question and a bash command approval on the first task.
    let target = f.app.workspace.read().task_target(f.first).unwrap();
    let intent_id = f
        .app
        .queue_directed_intent(target, "ask operator direction", "check admin route")
        .unwrap();
    let (question_id, command_id) = {
        let mut ws = f.app.workspace.write();
        let q = ws.ask_operator(intent_id, "proceed against the admin route?");
        let cmd =
            acedia_core::Approval::pending(f.first, "bash", "curl http://localhost/admin", 20);
        let cid = cmd.id;
        ws.approvals.insert(cid, cmd);
        (q, cid)
    };
    f.app.save("operator", "fixture_approvals").unwrap();
    f.shell.update(|desktop, _| desktop.sync_from_runtime());
    f.click("ws-4");
    let shown = f.rendered().join("\n");
    // bash command approval says "allow once", never "add to task scope".
    assert!(shown.contains("allow once"), "{shown}");
    assert!(!shown.contains("add to task scope"), "{shown}");
    // switching from decisions back to pending actually leaves decisions view.
    f.click("approvals-decisions");
    assert!(f.shell.state.ui.approval_decisions);
    f.click("approvals-pending");
    assert!(!f.shell.state.ui.approval_decisions);
    assert!(!f.shell.state.ui.approval_history);
    // typing an answer into the operator question field releases the intent with the answer.
    let answer_key = format!("question-answer-{question_id}");
    assert!(f.shell.find(&answer_key).is_some());
    f.type_field(&answer_key, "yes check read only headers");
    f.click(&format!("approval-allow-{question_id}"));
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    let saved = f.app.database().load_workspace("local").unwrap().unwrap();
    let node = &saved.nodes[&intent_id];
    assert_eq!(node.status, acedia_core::NodeStatus::Queued);
    assert!(
        node.body
            .contains("[operator answer] yes check read only headers"),
        "{}",
        node.body
    );
    // allowing the bash command once marks it allowed.
    assert!(f.app.approval(command_id).unwrap().is_pending());
    f.click(&format!("approval-allow-{command_id}"));
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    assert_eq!(
        f.app.approval(command_id).unwrap().decision,
        acedia_core::ApprovalDecision::Allowed
    );
}

#[test]
fn assets_panel_queues_two_phase_nuclei_scan_when_configured() {
    let mut f = fixture(TaskPhase::Running);
    let tmp = tempfile::tempdir().unwrap();
    let prog = tmp.path().join("nuclei");
    let tpl = tmp.path().join("templates");
    std::fs::write(&prog, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::create_dir_all(&tpl).unwrap();
    f.app
        .set_nuclei_config(Some(acedia_runtime::NucleiConfig {
            program: prog,
            templates: tpl,
            rate_limit: 25,
            concurrency: 8,
        }))
        .unwrap();
    f.shell.update(|desktop, _| desktop.sync_from_runtime());
    // settings panel displays detect button and configured limits.
    f.click("ws-5");
    assert!(f.shell.find("nuclei-detect").is_some());
    let settings_text = f.rendered().join("\n");
    assert!(
        settings_text.contains("25 req/s, 8 concurrent"),
        "{settings_text}"
    );
    // assets panel displays "queue nuclei scan" when nuclei is configured.
    f.click("ws-3");
    assert!(f.shell.find("assets-nuclei-scan").is_some());
    f.click("assets-nuclei-scan");
    assert!(f.shell.update_if(|desktop, _| desktop.poll_step()));
    let saved = f.app.database().load_workspace("local").unwrap().unwrap();
    let intents = saved.task_nodes(f.first, acedia_core::NodeKind::Intent);
    assert!(
        intents
            .iter()
            .any(|node| node.title == "nuclei scan on in-scope assets"
                && node.body.contains("mode: \"tech\"")
                && node.body.contains("auto_tags: true")),
        "{intents:?}"
    );
}
