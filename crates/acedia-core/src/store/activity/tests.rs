#![forbid(unsafe_code)]

use super::*;
use crate::Workspace;
use std::sync::{Arc, Barrier};

fn keyed() -> Database {
    Database::in_memory()
        .unwrap()
        .with_workspace_key(SecretBox::new([7; 32]))
}

fn sample(task: Id, worker: &str) -> ToolEvent {
    ToolEvent {
        id: Id::new_v4(),
        task_id: task,
        intent_id: Some(Id::new_v4()),
        worker: worker.into(),
        sequence: 999,
        tool: "list_goals".into(),
        input: json!({"value":"private-input-93"}),
        output: "private-output-73".into(),
        success: true,
        created_at: 1712345678,
    }
}

fn inject(db: &Database, sql: &str) {
    db.connection.lock().execute_batch(sql).unwrap();
}

fn page(db: &Database, task: Id) -> ActivityPage {
    db.activity_page(task, None, None, PageDirection::Latest, 200)
        .unwrap()
}

#[test]
fn independent_writers_serialize_counters_and_audit_chain() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("local.db");
    let open = || {
        Database::open(&path)
            .unwrap()
            .with_workspace_key(SecretBox::new([2; 32]))
    };
    let task = Id::new_v4();
    let writers: Vec<_> = (0..4).map(|_| open()).collect();
    let start = Arc::new(Barrier::new(writers.len()));
    std::thread::scope(|scope| {
        for (writer, db) in writers.into_iter().enumerate() {
            let start = start.clone();
            scope.spawn(move || {
                start.wait();
                for i in 0..15 {
                    db.append_tool_event(sample(task, "shared"), "worker:shared", 7)
                        .unwrap();
                    db.audit("operator", "marker", &json!([writer, i])).unwrap();
                }
            });
        }
    });
    let db = open();
    assert!(db.verify_audit().unwrap());
    let entries = page(&db, task).entries;
    assert_eq!(entries.len(), 60);
    let audit = db.audit_events(None).unwrap();
    assert_eq!(audit.len(), 120);
    for (i, step) in entries.iter().enumerate() {
        assert_eq!(step.sequence, i as u64 + 1);
        assert_eq!(step.cursor, step.sequence);
        let receipts: Vec<_> = audit
            .iter()
            .filter(|a| a.payload["event_id"] == json!(step.id))
            .collect();
        assert_eq!(receipts.len(), 1);
        let receipt = receipts[0];
        assert_eq!(receipt.actor, "worker:shared");
        assert_eq!(receipt.payload["cursor"], step.cursor);
        assert_eq!(receipt.payload["sequence"], step.sequence);
        assert_eq!(receipt.payload["duration_ms"], 7);
        assert!(!receipt.payload.to_string().contains("private-"));
    }
    assert_eq!(
        db.append_tool_event(sample(task, "other"), "worker:other", 0)
            .unwrap(),
        1
    );
    assert_eq!(
        db.append_tool_event(sample(Id::new_v4(), "shared"), "worker:shared", 0)
            .unwrap(),
        1
    );
    for file in [path.clone(), root.path().join("local.db-wal")] {
        if file.exists() {
            assert!(!String::from_utf8_lossy(&std::fs::read(file).unwrap()).contains("private-"));
        }
    }
}

#[test]
fn ignored_or_aborted_publication_defers_both_halves_and_replays_once() {
    for table in ["tool_events", "activity_log", "audit_events"] {
        for failure in ["ignore", "abort,'private-diagnostic'"] {
            let db = keyed();
            let task = Id::new_v4();
            let mut first = sample(task, "fixture");
            first.success = false;
            inject(
                &db,
                &format!(
                    "create trigger fail before insert on {table} begin select raise({failure}); end;"
                ),
            );
            assert!(matches!(
                db.append_tool_event(first.clone(), "test", 19),
                Err(StoreError::ActivityQueued)
            ));
            let snapshot = page(&db, task);
            assert!(snapshot.held && snapshot.entries.is_empty());
            assert_eq!(snapshot.pending, 1);
            assert!(db.tool_events(task, None).unwrap().is_empty());
            assert!(db.audit_events(None).unwrap().is_empty());
            let sealed: String = db
                .connection
                .lock()
                .query_row("select sealed from activity_outbox", [], |row| row.get(0))
                .unwrap();
            assert!(sealed.starts_with("enc:v1:") && !sealed.contains("private-"));
            inject(&db, "drop trigger fail;");
            assert_eq!(
                db.append_tool_event(sample(task, "fixture"), "test", 0)
                    .unwrap(),
                2
            );
            let seen = page(&db, task).entries[0].cursor;
            assert_eq!(db.flush_activity(task).unwrap().recovered, 1);
            assert_eq!(
                db.flush_activity(task).unwrap(),
                ActivityRecovery::default()
            );
            let rest = db
                .activity_page(task, None, None, PageDirection::After(seen), 50)
                .unwrap();
            assert_eq!(rest.entries.len(), 1);
            first.sequence = 1;
            assert_eq!(
                db.activity_detail(task, rest.entries[0].cursor).unwrap(),
                Some(first.clone())
            );
            assert!(rest.held);
            assert!(db.append_tool_event(first, "test", 0).is_err());
            let rows = db.audit_events(None).unwrap();
            assert_eq!(rows.len(), 2);
            assert_eq!(rows[0].event, "tool_error");
            assert_eq!(rows[0].payload["recovered"], true);
            assert_eq!(rows[0].payload["duration_ms"], 19);
            assert!(db.verify_audit().unwrap());
        }
    }
}

#[test]
fn failed_dequeue_rolls_back_recovery_and_wrong_key_never_consumes_attempts() {
    let db = keyed();
    let task = Id::new_v4();
    inject(
        &db,
        "create trigger fail before insert on tool_events begin select raise(ignore); end;",
    );
    assert!(matches!(
        db.append_tool_event(sample(task, "fixture"), "test", 0),
        Err(StoreError::ActivityQueued)
    ));
    inject(
        &db,
        "drop trigger fail; create trigger keep before delete on activity_outbox begin select raise(ignore); end;",
    );
    let wrong = db.clone().with_workspace_key(SecretBox::new([8; 32]));
    assert!(matches!(
        wrong.flush_activity(task),
        Err(StoreError::ActivityProtection)
    ));
    assert!(db.flush_activity(task).is_err());
    assert!(db.tool_events(task, None).unwrap().is_empty());
    assert!(db.audit_events(None).unwrap().is_empty());
    assert_eq!(page(&db, task).pending, 1);
    inject(&db, "drop trigger keep;");
    assert_eq!(db.flush_activity(task).unwrap().recovered, 1);
    assert_eq!(page(&db, task).entries.len(), 1);
}

#[test]
fn bad_and_stuck_receipts_do_not_block_later_rows_or_other_tasks() {
    let db = keyed();
    let task = Id::new_v4();
    let other = Id::new_v4();
    inject(
        &db,
        "create trigger fail before insert on audit_events begin select raise(ignore); end;",
    );
    for id in [task, task, other, task] {
        assert!(matches!(
            db.append_tool_event(sample(id, "fixture"), "test", 0),
            Err(StoreError::ActivityQueued)
        ));
    }
    inject(&db,"drop trigger fail; update activity_outbox set sealed='bad' where ticket=1;
        create trigger stuck before insert on tool_events when new.sequence=2 begin select raise(abort,'fixture'); end;");
    for attempt in 1..=5 {
        let status = db.flush_activity(task).unwrap();
        assert_eq!(status.recovered, usize::from(attempt == 1));
        assert_eq!(status.pending, usize::from(attempt < 5));
        assert_eq!(status.quarantined, 1 + usize::from(attempt == 5));
    }
    inject(&db, "drop trigger stuck;");
    assert_eq!(db.flush_activity(task).unwrap().quarantined, 2);
    assert_eq!(page(&db, task).entries[0].sequence, 3);
    assert_eq!(page(&db, other).pending, 1);
    assert_eq!(db.flush_activity(other).unwrap().recovered, 1);
    assert_eq!(db.audit_events(None).unwrap().len(), 2);
}

#[test]
fn page_and_catch_up_use_exclusive_task_cursors_and_lazy_details() {
    let db = keyed();
    let task = Id::new_v4();
    let other = Id::new_v4();
    let intent = Id::new_v4();
    for (id, worker) in [
        (task, "a"),
        (other, "a"),
        (task, "b"),
        (task, "a"),
        (task, "b"),
        (task, "a"),
    ] {
        let mut event = sample(id, worker);
        if worker == "a" {
            event.intent_id = Some(intent);
        }
        db.append_tool_event(event, "actor", 1).unwrap();
    }
    let latest = db
        .activity_page(task, Some(intent), Some("a"), PageDirection::Latest, 2)
        .unwrap();
    assert!(latest.has_more);
    assert_eq!(
        latest.entries.iter().map(|r| r.cursor).collect::<Vec<_>>(),
        [4, 6]
    );
    let previous = db
        .activity_page(task, Some(intent), None, PageDirection::Before(4), 2)
        .unwrap();
    assert_eq!(previous.entries.len(), 1);
    assert!(!previous.has_more);
    assert_eq!(previous.entries[0].cursor, 1);
    let next = db
        .activity_page(task, None, None, PageDirection::After(1), 2)
        .unwrap();
    assert!(next.has_more);
    assert_eq!(
        next.entries.iter().map(|r| r.cursor).collect::<Vec<_>>(),
        [3, 4]
    );
    assert!(db.activity_detail(task, 2).unwrap().is_none());
    assert!(db.activity_detail(other, 1).unwrap().is_none());
    assert!(!serde_json::to_string(&latest).unwrap().contains("private-"));
    inject(&db, "update tool_events set sealed='bad' where rowid=1;");
    assert_eq!(page(&db, task).entries.len(), 5);
    assert!(db.activity_detail(task, 1).is_err());
    assert!(db.tool_events(task, None).is_err());
    let recent = db.recent_tool_events(task, 1).unwrap();
    assert_eq!(recent.len(), 2);
    assert!(recent.iter().all(|e| e.sequence >= 2));
    inject(&db, "update tool_events set success=0 where rowid=6;");
    assert!(db.recent_tool_events(task, 1).is_err());
    inject(
        &db,
        "update tool_events set sealed=null,input='{}' where rowid=3;",
    );
    assert!(db.activity_detail(task, 3).is_err());
}

#[test]
fn legacy_ties_survive_atomic_migration_and_limits_do_not_wrap() {
    let connection = Connection::open_in_memory().unwrap();
    connection.execute_batch(super::super::SCHEMA).unwrap();
    connection.execute_batch(super::super::MIGRATION_2).unwrap();
    connection
        .execute_batch("insert into schema_migrations(version,sha256) values (1,'a'),(2,'b')")
        .unwrap();
    let task = Id::new_v4();
    for id in [1, 3, 2] {
        connection
            .execute(
                "insert into tool_events values(?1,?2,null,'a',5,'list_goals','{}','prior',1,5)",
                params![Id::from_u128(id).to_string(), task.to_string()],
            )
            .unwrap();
    }
    let db = Database::from_connection(connection).unwrap();
    let rows = page(&db, task).entries;
    assert_eq!(
        rows.iter().map(|row| row.id.as_u128()).collect::<Vec<_>>(),
        [1, 3, 2]
    );
    assert_eq!(
        db.recent_tool_events(task, 1).unwrap()[0].id,
        Id::from_u128(3)
    );
    let mut huge = sample(task, "b");
    huge.sequence = u64::MAX;
    assert!(db.record_tool_event(&huge).is_err());
    huge.sequence = i64::MAX as u64;
    db.record_tool_event(&huge).unwrap();
    let keyed = db.clone().with_workspace_key(SecretBox::new([6; 32]));
    assert_eq!(
        keyed
            .append_tool_event(sample(task, "a"), "actor", 1)
            .unwrap(),
        6
    );
    assert!(matches!(
        db.record_tool_event(&sample(task, "c")),
        Err(StoreError::ActivityProtection)
    ));
    assert!(matches!(
        keyed.append_tool_event(sample(task, "b"), "actor", 1),
        Err(StoreError::SequenceExhausted)
    ));
    assert_eq!(page(&db, task).pending, 0);
    assert_eq!(page(&db, task).entries.len(), 5);
}

#[test]
fn migration_failure_preserves_version_two_and_read_only_inspection_never_upgrades() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("v2.db");
    let conn = Connection::open(&path).unwrap();
    conn.execute_batch(super::super::SCHEMA).unwrap();
    conn.execute_batch(super::super::MIGRATION_2).unwrap();
    conn.execute_batch(
        "insert into schema_migrations(version,sha256) values (1,'a'),(2,'b');
        create trigger refuse before insert on schema_migrations begin select raise(ignore); end;",
    )
    .unwrap();
    assert!(Database::open_activity_reader(&path).is_err());
    assert!(matches!(
        Database::open(&path),
        Err(StoreError::Publication)
    ));
    let count = |sql| {
        conn.query_row(sql, [], |row| row.get::<_, usize>(0))
            .unwrap()
    };
    assert_eq!(count("select max(version) from schema_migrations"), 2);
    assert_eq!(
        count("select count(*) from sqlite_schema where name like 'activity_%'"),
        0
    );
    assert_eq!(
        count("select count(*) from pragma_table_info('tool_events') where name='sealed'"),
        0
    );
    conn.execute_batch("drop trigger refuse;").unwrap();
    Database::open(&path).unwrap();
    assert_eq!(count("select max(version) from schema_migrations"), 3);
    Database::open_activity_reader(&path).unwrap();
}

#[test]
fn concurrent_recovery_publishes_once_and_new_holds_invalidate_old_acknowledgements() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("local.db");
    let open = || {
        Database::open(&path)
            .unwrap()
            .with_workspace_key(SecretBox::new([2; 32]))
    };
    let db = open();
    let mut ws = Workspace::demo();
    let task = *ws.tasks.keys().next().unwrap();
    ws.tasks.get_mut(&task).unwrap().phase = crate::TaskPhase::Running;
    db.save_workspace_at("local", &ws, 0, "operator", "fixture")
        .unwrap();
    let defer = || {
        inject(
            &db,
            "create trigger fail before insert on tool_events begin select raise(ignore); end;",
        );
        assert!(matches!(
            db.append_tool_event(sample(task, "worker"), "worker", 1),
            Err(StoreError::ActivityQueued)
        ));
        inject(&db, "drop trigger fail;");
        db.activity_hold(task).unwrap().unwrap()
    };
    let old = defer();
    assert!(matches!(
        db.save_workspace_at("local", &ws, 1, "operator", "bypass"),
        Err(StoreError::ActivityHold)
    ));
    let newer = defer();
    assert_ne!(old, newer);
    let readers = [open(), open(), open()];
    let barrier = Barrier::new(readers.len());
    let recovered = std::thread::scope(|scope| {
        let handles: Vec<_> = readers
            .iter()
            .map(|reader| {
                scope.spawn(|| {
                    barrier.wait();
                    reader.flush_activity(task).unwrap().recovered
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .sum::<usize>()
    });
    assert_eq!(recovered, 2);
    assert_eq!(page(&db, task).entries.len(), 2);
    for token in [None, Some(old)] {
        assert!(matches!(
            db.resume_workspace_at("local", &ws, 1, task, token),
            Err(StoreError::ActivityHold)
        ));
    }
    assert_eq!(db.activity_hold(task).unwrap(), Some(newer));
    assert_eq!(
        db.resume_workspace_at("local", &ws, 1, task, Some(newer))
            .unwrap(),
        2
    );
    assert!(!page(&db, task).held);
    assert_eq!(db.audit_events(None).unwrap().len(), 4);
    assert!(db.verify_audit().unwrap());
}

#[test]
fn audited_workspace_saves_compare_revisions_and_reject_silent_writes() {
    let db = keyed();
    let original = Workspace::demo();
    let empty = Workspace::default();
    assert_eq!(
        db.save_workspace_at("local", &original, 0, "operator", "created")
            .unwrap(),
        1
    );
    assert!(matches!(
        db.save_workspace_at("local", &empty, 0, "operator", "old"),
        Err(StoreError::StaleWorkspace)
    ));
    for (table, action) in [
        ("workspace_snapshots", "update"),
        ("sealed_values", "update"),
        ("audit_events", "insert"),
    ] {
        inject(
            &db,
            &format!(
                "create trigger skip before {action} on {table} begin select raise(ignore); end;"
            ),
        );
        assert!(
            db.save_workspace_at("local", &empty, 1, "operator", "new")
                .is_err()
        );
        inject(&db, "drop trigger skip;");
        let (revision, doc) = db.load_workspace_at("local").unwrap().unwrap();
        assert_eq!(revision, 1);
        assert_eq!(doc.tasks, original.tasks);
        assert_eq!(db.audit_events(None).unwrap().len(), 1);
    }
    assert_eq!(
        db.save_workspace_at("local", &empty, 1, "operator", "new")
            .unwrap(),
        2
    );
    assert_eq!(db.audit_events(None).unwrap()[0].payload["revision"], 2);
    assert!(db.verify_audit().unwrap());
}
