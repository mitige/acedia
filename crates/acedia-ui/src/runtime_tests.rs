#![forbid(unsafe_code)]
//! the desktop drives the shared application runtime: panel actions call the
//! same pause, resume and approval handlers as the cli.

use crate::host::{DesktopShell, mask_proxy_url};
use crate::state::{AppState, UiOp};
use acedia_core::Workspace;
use acedia_core::model::{ApprovalDecision, ExplorationNode, NodeKind, ScopeRule, Task, TaskPhase};
use acedia_llm::MockTransport;
use acedia_runtime::AppRuntime;
use std::sync::Arc;

fn seeded(home: &std::path::Path) -> (AppRuntime, acedia_core::Id) {
    let app = AppRuntime::open_with(home, Arc::new(MockTransport::default())).unwrap();
    let mut workspace = Workspace::default();
    let company = workspace.add_company("local laboratory", vec![ScopeRule::allow("localhost")]);
    let mut task = Task::new(
        company,
        "desktop fixture",
        vec![ScopeRule::allow("127.0.0.1")],
    );
    task.authorized = true;
    let task_id = workspace.create_task(task).unwrap();
    workspace.tasks.get_mut(&task_id).unwrap().phase = TaskPhase::Running;
    workspace
        .insert_node(ExplorationNode::new(
            task_id,
            NodeKind::Intent,
            "inspect the fixture",
            "read it",
        ))
        .unwrap();
    app.replace_workspace(workspace).unwrap();
    app.save("operator", "task_created").unwrap();
    (app, task_id)
}

#[test]
fn desktop_actions_run_the_shared_runtime_handlers() {
    let home = tempfile::tempdir().unwrap();
    let (app, task_id) = seeded(home.path());
    let mut shell = DesktopShell::with_runtime(
        AppState::basic(app.workspace.read().clone()),
        Some(app.clone()),
    );
    shell.ui.selected_task = Some(task_id);

    let review = shell
        .ui
        .project
        .task_review(shell.ui.selected_task.unwrap())
        .unwrap();
    shell.ui.pending_ops.push(UiOp::Control {
        review,
        action: acedia_runtime::TaskControl::Pause,
    });
    assert!(shell.poll_step());
    assert_eq!(app.task(task_id).unwrap().phase, TaskPhase::Paused);
    // the panel state follows the runtime's document.
    assert_eq!(shell.ui.project.tasks[&task_id].phase, TaskPhase::Paused);

    let review = shell.ui.project.task_review(task_id).unwrap();
    shell.ui.pending_ops.push(UiOp::Control {
        review,
        action: acedia_runtime::TaskControl::Resume,
    });
    assert!(shell.poll_step());
    assert_eq!(app.task(task_id).unwrap().phase, TaskPhase::Running);

    // an approval button decides the pending request and applies the scope.
    let allowed =
        app.workspace
            .write()
            .request_scope(task_id, "network access", "10.7.7.7", "agent asked");
    shell.ui.pending_ops.push(UiOp::RefreshApprovals);
    assert!(shell.poll_step());
    shell.ui.pending_ops.push(UiOp::Decide {
        review: shell.ui.project.approvals[&allowed].review(),
        allow: true,
    });
    assert!(shell.poll_step());
    assert_eq!(
        app.approval(allowed).unwrap().decision,
        ApprovalDecision::Allowed
    );
    assert!(
        app.task(task_id)
            .unwrap()
            .scope
            .iter()
            .any(|rule| rule.pattern == "10.7.7.7")
    );
    assert!(
        shell
            .ui
            .approval_views
            .iter()
            .any(|view| view.decided_by == "operator")
    );

    // a denial leaves the scope untouched.
    let denied =
        app.workspace
            .write()
            .request_scope(task_id, "network access", "10.8.8.8", "agent asked");
    shell.ui.pending_ops.push(UiOp::RefreshApprovals);
    assert!(shell.poll_step());
    shell.ui.pending_ops.push(UiOp::Decide {
        review: shell.ui.project.approvals[&denied].review(),
        allow: false,
    });
    assert!(shell.poll_step());
    assert_eq!(
        app.approval(denied).unwrap().decision,
        ApprovalDecision::Denied
    );
    assert!(
        !app.task(task_id)
            .unwrap()
            .scope
            .iter()
            .any(|rule| rule.pattern == "10.8.8.8")
    );
}

#[test]
fn desktop_save_cannot_resurrect_a_paused_task_or_erase_new_decisions() {
    let home = tempfile::tempdir().unwrap();
    let (app, task) = seeded(home.path());
    let mut shell = DesktopShell::with_runtime(
        AppState::basic(app.workspace.read().clone()),
        Some(app.clone()),
    );
    app.pause(task).unwrap();
    let id = app
        .workspace
        .write()
        .request_scope(task, "task scope", "127.0.0.2", "fixture");
    app.decide(id, false, None, "operator").unwrap();
    shell.ui.pending_ops.push(UiOp::Save);
    assert!(shell.poll_step());
    for project in [
        app.workspace.read().clone(),
        app.database().load_workspace("local").unwrap().unwrap(),
        shell.ui.project,
    ] {
        assert_eq!(project.tasks[&task].phase, TaskPhase::Paused);
        assert_eq!(project.approvals[&id].decision, ApprovalDecision::Denied);
    }
}

#[test]
fn a_stale_click_never_moves_to_an_identical_pending_request() {
    let home = tempfile::tempdir().unwrap();
    let (app, task) = seeded(home.path());
    let request = || {
        app.workspace
            .write()
            .request_scope(task, "task scope", "127.0.0.2", "fixture")
    };
    let original = request();
    let mut shell = DesktopShell::with_runtime(
        AppState::basic(app.workspace.read().clone()),
        Some(app.clone()),
    );
    app.decide(original, false, None, "operator").unwrap();
    let other = request();
    shell.ui.pending_ops.push(UiOp::Decide {
        review: shell.ui.project.approvals[&original].review(),
        allow: true,
    });
    assert!(shell.poll_step());
    assert_eq!(
        app.approval(other).unwrap().decision,
        ApprovalDecision::Pending
    );
    assert!(
        !app.task(task)
            .unwrap()
            .scope
            .iter()
            .any(|rule| rule.pattern == "127.0.0.2")
    );
}

#[test]
fn narrow_desktop_edits_keep_newer_work_and_reject_a_switched_task() {
    let home = tempfile::tempdir().unwrap();
    let (app, task) = seeded(home.path());
    let id =
        app.workspace
            .write()
            .request_scope(task, "task scope", "fixture.localhost", "fixture");
    let mut shell = DesktopShell::with_runtime(
        AppState::basic(app.workspace.read().clone()),
        Some(app.clone()),
    );
    let review = shell.ui.project.approvals[&id].review();
    app.pause(task).unwrap();
    let target = shell.ui.project.task_target(task).unwrap();
    let draft_target = shell.ui.project.draft_target(Some(task)).unwrap();
    shell.ui.pending_ops.push(UiOp::QueueIntent(target));
    shell.ui.pending_ops.push(UiOp::NewTask(draft_target));
    assert!(shell.poll_step());
    let draft = shell.ui.selected_task.unwrap();
    assert_ne!(draft, task);
    let ws = app.workspace.read().clone();
    assert_eq!(ws.tasks[&draft].phase, TaskPhase::Draft);
    assert!(!ws.tasks[&draft].authorized);
    assert_eq!(ws.tasks[&task].phase, TaskPhase::Paused);
    assert_eq!(ws.task_nodes(task, NodeKind::Intent).len(), 2);
    shell.ui.pending_ops.push(UiOp::QueueIntent(target));
    shell.ui.pending_ops.push(UiOp::Decide {
        review,
        allow: true,
    });
    assert!(shell.poll_step());
    assert!(shell.ui.approval_error.is_some());
    assert_eq!(*app.workspace.read(), ws);
    assert_eq!(app.database().load_workspace("local").unwrap().unwrap(), ws);
    assert!(ws.approvals[&id].is_pending());
}

#[test]
fn stale_desktop_refresh_withdraws_buttons_after_a_competing_write() {
    let home = tempfile::tempdir().unwrap();
    let (app, task) = seeded(home.path());
    let id =
        app.workspace
            .write()
            .request_scope(task, "task scope", "fixture.localhost", "fixture");
    app.save("operator", "fixture").unwrap();
    let mut shell = DesktopShell::with_runtime(
        AppState::basic(app.workspace.read().clone()),
        Some(app.clone()),
    );
    let review = shell.ui.project.approvals[&id].review();
    let other = AppRuntime::open_with(home.path(), Arc::new(MockTransport::default())).unwrap();
    other.decide(id, false, None, "operator").unwrap();
    shell.ui.pending_ops.push(UiOp::Decide {
        review,
        allow: true,
    });
    assert!(shell.poll_step());
    assert!(shell.ui.approval_views.is_empty());
    assert!(shell.ui.approval_error.unwrap().contains("reopen"));
    assert_eq!(
        app.database()
            .load_workspace("local")
            .unwrap()
            .unwrap()
            .approvals[&id]
            .decision,
        ApprovalDecision::Denied
    );
}

#[test]
fn desktop_pages_local_receipts_only_for_the_visible_task() {
    use crate::state::ReceiptView;
    use acedia_core::{Id, ToolEvent, store::PageDirection};
    let home = tempfile::tempdir().unwrap();
    let (app, task) = seeded(home.path());
    let append = |task_id| {
        app.database()
            .append_tool_event(
                ToolEvent {
                    id: Id::new_v4(),
                    task_id,
                    intent_id: None,
                    worker: "fixture".into(),
                    sequence: 0,
                    tool: "list_goals".into(),
                    input: serde_json::Value::Null,
                    output: "private".into(),
                    success: true,
                    created_at: 0,
                },
                "fixture",
                0,
            )
            .unwrap();
    };
    for _ in 0..21 {
        append(task);
    }
    let other = Id::new_v4();
    append(other);
    let mut shell = DesktopShell::with_runtime(
        AppState::basic(app.workspace.read().clone()),
        Some(app.clone()),
    );
    assert!(!shell.poll_step());
    assert!(shell.ui.receipts.is_none());
    shell.ui.switch_workspace(5);
    assert!(shell.poll_step());
    let visible = |s: &DesktopShell| {
        let Some(ReceiptView::Page(page, _)) = &s.ui.receipts else {
            panic!("missing receipts")
        };
        assert_eq!(page.task_id, task);
        assert!(!format!("{page:?}").contains("private"));
        page.entries.iter().map(|e| e.cursor).collect::<Vec<_>>()
    };
    assert!(visible(&shell).into_iter().eq(2..=21));
    shell.ui.pending_ops.push(UiOp::LoadActivity {
        task,
        direction: PageDirection::Before(2),
    });
    shell.poll_step();
    assert_eq!(visible(&shell), [1]);
    append(task);
    assert!(!shell.poll_step());
    assert_eq!(visible(&shell), [1]);
    shell.ui.pending_ops.push(UiOp::LoadActivity {
        task,
        direction: PageDirection::After(1),
    });
    shell.poll_step();
    assert!(visible(&shell).into_iter().eq(2..=21));
    shell.ui.pending_ops.push(UiOp::LoadActivity {
        task: other,
        direction: PageDirection::Latest,
    });
    shell.poll_step();
    assert_eq!(visible(&shell).last(), Some(&21));
    shell.ui.pending_ops.push(UiOp::LoadActivity {
        task,
        direction: PageDirection::Latest,
    });
    shell.poll_step();
    assert_eq!(visible(&shell).last(), Some(&23));
    shell.ui.switch_workspace(0);
    assert!(shell.poll_step());
    assert!(shell.ui.receipts.is_none());
}

#[test]
fn without_a_runtime_panel_actions_only_report() {
    // the demo scene has a selected task but no live runtime behind it.
    let mut shell = DesktopShell::with_runtime(AppState::demo(), None);
    let review = shell
        .ui
        .project
        .task_review(shell.ui.selected_task.unwrap())
        .unwrap();
    shell.ui.pending_ops.push(UiOp::Control {
        review,
        action: acedia_runtime::TaskControl::Pause,
    });
    assert!(shell.poll_step());
    assert!(
        shell
            .ui
            .project
            .activities
            .iter()
            .any(|activity| activity.event == "runtime_unavailable")
    );
}

#[test]
fn reviewing_requests_does_not_probe_saved_addresses_or_issue_credentials() {
    let home = tempfile::tempdir().unwrap();
    let (app, task) = seeded(home.path());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = serde_json::json!(listener.local_addr().unwrap().to_string());
    for key in ["capture_listener", "capture_socks_listener"] {
        app.database().put_json("settings", key, &address).unwrap();
    }
    let id =
        app.workspace
            .write()
            .request_scope(task, "task scope", "fixture.localhost", "fixture");
    let mut shell = DesktopShell::with_runtime(
        AppState::basic(app.workspace.read().clone()),
        Some(app.clone()),
    );
    shell.ui.pending_ops.push(UiOp::RefreshApprovals);
    shell.ui.pending_ops.push(UiOp::Decide {
        review: shell.ui.project.approvals[&id].review(),
        allow: false,
    });
    assert!(shell.poll_step());
    assert_eq!(app.approval(id).unwrap().decision, ApprovalDecision::Denied);
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert!(!shell.ui.capture_enabled);
    assert!(shell.ui.socks5_proxy.is_none() && shell.ui.proxy_hint.is_none());
    assert!(
        app.database()
            .unseal("proxy_tokens", &task.to_string())
            .unwrap()
            .is_none()
    );
}

#[test]
fn the_capture_switch_runs_the_recording_proxy_of_the_runtime() {
    let home = tempfile::tempdir().unwrap();
    let (app, task_id) = seeded(home.path());
    app.workspace.write().tasks.get_mut(&task_id).unwrap().phase = TaskPhase::Ready;
    let mut shell = DesktopShell::with_runtime(
        AppState::basic(app.workspace.read().clone()),
        Some(app.clone()),
    );
    shell.ui.selected_task = Some(task_id);
    assert!(!shell.ui.capture_enabled);

    shell.ui.pending_ops.push(UiOp::SwitchCapture(true));
    assert!(shell.poll_step());
    assert!(shell.ui.capture_enabled);
    let address = shell.ui.capture_proxy.expect("the listener address");
    assert!(address.ip().is_loopback());
    // the desktop starts the opt-in socks5 listener next to the proxy.
    let socks = shell.ui.socks5_proxy.expect("the socks5 listener");
    assert!(socks.ip().is_loopback());
    assert_ne!(socks, address);
    assert!(shell.ui.proxy_hint.is_none());
    // a ready task has no proxy url yet.
    assert!(shell.ui.proxy_hint.is_none());

    let review = shell.ui.project.task_review(task_id).unwrap();
    shell.ui.pending_ops.push(UiOp::Control {
        review,
        action: acedia_runtime::TaskControl::Start,
    });
    assert!(shell.poll_step());
    assert_eq!(app.task(task_id).unwrap().phase, TaskPhase::Running);
    let hint = shell
        .ui
        .proxy_hint
        .clone()
        .expect("a running task has a proxy url");
    assert!(hint.contains("://****@"), "{hint}");
    let url = app.proxy_url(task_id).unwrap();
    let token = url
        .strip_prefix("http://")
        .and_then(|rest| rest.split('@').next())
        .and_then(|credentials| credentials.split_once(':'))
        .map(|(_, token)| token)
        .unwrap();
    assert!(token.len() >= 32, "the token is random and long");
    assert!(!hint.contains(token), "the token is masked");

    shell.ui.pending_ops.push(UiOp::SwitchCapture(false));
    assert!(shell.poll_step());
    assert!(!shell.ui.capture_enabled);
    assert!(app.capture_address().is_none());
    assert!(shell.ui.socks5_proxy.is_none());
    assert!(app.socks5_address().is_none());
    assert!(mask_proxy_url("http://task:secret@127.0.0.1:80").contains("://****@127.0.0.1:80"));
}
