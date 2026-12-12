#![forbid(unsafe_code)]

use super::*;

fn fixture(home: &Home) -> (AppRuntime, Id) {
    let app = seeded(home);
    let task = *app.workspace.read().tasks.keys().next().unwrap();
    app.save("operator", "fixture").unwrap();
    (app, task)
}

#[test]
fn reviewed_pause_survives_restart_and_a_second_reviewer_cannot_resume_twice() {
    let home = home();
    let (app, task) = fixture(&home);
    app.start(task).unwrap();
    let review = app.workspace.read().task_review(task).unwrap();
    app.workspace
        .write()
        .tasks
        .get_mut(&task)
        .unwrap()
        .budget
        .record(10, 1);
    app.control_reviewed(review, TaskControl::Pause).unwrap();
    assert!(!app.access.has_task(task));
    drop(app);
    let reopen = || AppRuntime::open_with(home.directory.path(), home.transport.clone()).unwrap();
    let left = reopen();
    let right = reopen();
    let paused = left.task(task).unwrap();
    assert_eq!(paused.phase, TaskPhase::Paused);
    assert_eq!(paused.budget.used_tokens, 10);
    assert!(!left.access.has_task(task));
    let review = left.workspace.read().task_review(task).unwrap();
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let threads = [left, right].map(|app| {
        let barrier = barrier.clone();
        std::thread::spawn(move || {
            barrier.wait();
            let result = app.control_reviewed(review, TaskControl::Resume);
            (
                result,
                app.task(task).unwrap().phase,
                app.access.has_task(task),
            )
        })
    });
    let results = threads.map(|t| t.join().unwrap());
    assert!(
        results
            .iter()
            .any(|r| matches!(r, (Ok(()), TaskPhase::Running, true)))
    );
    assert!(results.iter().any(|r| matches!(
        r,
        (
            Err(RuntimeError::Store(acedia_core::StoreError::StaleWorkspace)),
            TaskPhase::Paused,
            false
        )
    )));
    let check = reopen();
    assert_eq!(check.task(task).unwrap().phase, TaskPhase::Running);
    assert_eq!(
        check
            .database
            .load_workspace_at("local")
            .unwrap()
            .unwrap()
            .0,
        4
    );
    let audit = check.database.audit_events(None).unwrap();
    assert_eq!(
        audit.iter().map(|r| r.event.as_str()).collect::<Vec<_>>(),
        ["task_resumed", "task_paused", "task_started", "fixture"]
    );
    assert!(check.database.verify_audit().unwrap());
    assert!(home.transport.requests("mock").is_empty());
}

#[test]
fn failed_stop_keeps_local_pause_but_never_claims_a_durable_pause() {
    let home = home();
    let (app, id) = fixture(&home);
    app.start(id).unwrap();
    assert!(app.access.has_task(id));
    let before = app.database.load_workspace_at("local").unwrap();
    let audit = app.database.audit_events(None).unwrap();
    let sql = rusqlite::Connection::open(home.directory.path().join("acedia.db")).unwrap();
    sql.execute_batch("create trigger interrupt before insert on audit_events when new.event='task_paused' begin select raise(ignore); end").unwrap();
    let review = app.workspace.read().task_review(id).unwrap();
    let err = app
        .control_reviewed(review, TaskControl::Pause)
        .unwrap_err();
    assert!(err.to_string().contains("paused locally"));
    assert_eq!(app.task(id).unwrap().phase, TaskPhase::Paused);
    assert!(!app.access.has_task(id));
    assert_eq!(app.database.load_workspace_at("local").unwrap(), before);
    assert_eq!(app.database.audit_events(None).unwrap(), audit);
    assert!(app.control_reviewed(review, TaskControl::Pause).is_err());
    sql.execute_batch("drop trigger interrupt").unwrap();
    app.save("operator", "project_saved").unwrap();
    assert_eq!(
        app.database.load_workspace("local").unwrap().unwrap().tasks[&id].phase,
        TaskPhase::Paused
    );
    assert!(home.transport.requests("mock").is_empty());
}

#[test]
fn changed_identity_owner_or_configuration_invalidates_the_original_review() {
    let home = home();
    let (app, id) = fixture(&home);
    let base = app.workspace.read().clone();
    let review = base.task_review(id).unwrap();
    let draft = base.draft_target(Some(id)).unwrap();
    let company = base.tasks[&id].company_id;
    for case in 0..10 {
        let mut ws = base.clone();
        let row = ws.tasks.get_mut(&id).unwrap();
        match case {
            0 => row.id = Id::new_v4(),
            1 => row.company_id = Id::new_v4(),
            2 => row.created_at += 1,
            3 => row.title.push('!'),
            4 => ws.companies.get_mut(&company).unwrap().id = Id::new_v4(),
            5 => ws
                .companies
                .get_mut(&company)
                .unwrap()
                .scope
                .push(ScopeRule::deny("localhost")),
            6 => row.turbo = true,
            7 => row.scope.push(ScopeRule::allow("127.0.0.2")),
            8 => row.constraints.push("private restriction".into()),
            _ => row.llm_profile_ids.push("private profile".into()),
        }
        *app.workspace.write() = ws.clone();
        assert!(matches!(
            app.control_reviewed(review, TaskControl::Start),
            Err(RuntimeError::SelectionChanged)
        ));
        assert!(!format!("{:?}", ws.task_review(id)).contains("private"));
        if case < 6 {
            assert!(app.queue_reviewed_intent(review.target).is_err());
            assert!(app.create_reviewed_draft(draft).is_err());
            assert!(app.export_report(review.target).is_err());
        }
        assert_eq!(*app.workspace.read(), ws);
    }
    assert_eq!(
        app.database.load_workspace_at("local").unwrap(),
        Some((1, base))
    );
    assert!(!app.access.has_task(id));
    assert!(home.transport.requests("mock").is_empty());
}

#[test]
fn an_empty_home_accepts_one_unauthorized_draft_without_a_model_or_scope() {
    let home = home();
    let app = AppRuntime::open_with(home.directory.path(), home.transport.clone()).unwrap();
    let target = app.workspace.read().draft_target(None).unwrap();
    let id = app.create_reviewed_draft(target).unwrap();
    assert!(app.create_reviewed_draft(target).is_err());
    let (version, saved) = app.database.load_workspace_at("local").unwrap().unwrap();
    assert_eq!(version, 1);
    assert_eq!(saved.companies.len(), 1);
    assert_eq!(saved.tasks.len(), 1);
    let task = &saved.tasks[&id];
    assert_eq!(task.phase, TaskPhase::Draft);
    assert!(saved.companies.contains_key(&task.company_id));
    assert!(task.scope.is_empty() && !task.authorized && task.llm_profile_ids.is_empty());
    assert!(!app.access.has_task(id));
    assert!(home.transport.requests("mock").is_empty());
}

#[test]
fn the_first_draft_cannot_inherit_an_unseen_company_or_choose_between_owners() {
    let home = home();
    let app = AppRuntime::open_with(home.directory.path(), home.transport.clone()).unwrap();
    let empty = app.workspace.read().draft_target(None).unwrap();
    let company = app
        .workspace
        .write()
        .add_company("first", vec![ScopeRule::allow("localhost")]);
    assert!(app.create_reviewed_draft(empty).is_err());
    let first = app.workspace.read().draft_target(None).unwrap();
    let other = app.workspace.write().add_company("first", vec![]);
    assert!(app.workspace.read().draft_target(None).is_none());
    assert!(app.create_reviewed_draft(first).is_err());
    assert!(app.database.load_workspace("local").unwrap().is_none());
    app.workspace.write().companies.remove(&other);
    let id = app.create_reviewed_draft(first).unwrap();
    let draft = app.task(id).unwrap();
    assert_eq!(draft.company_id, company);
    assert_eq!(draft.phase, TaskPhase::Draft);
    assert!(!draft.authorized);
    assert!(app.create_reviewed_draft(first).is_err());
    assert!(app.start(id).is_err());
    assert!(app.resume(id).is_err());
}
