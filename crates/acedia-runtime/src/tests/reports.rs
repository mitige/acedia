#![forbid(unsafe_code)]

use super::*;
use acedia_core::TaskTarget;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

fn fixture(home: &Home) -> (AppRuntime, TaskTarget, PathBuf) {
    let app = seeded(home);
    let id = *app.workspace.read().tasks.keys().next().unwrap();
    let target = app.workspace.read().task_target(id).unwrap();
    let report = app.home().join("reports").join(format!("{id}.md"));
    app.save("operator", "fixture").unwrap();
    (app, target, report)
}

#[test]
fn reports_replace_privately_and_never_follow_task_or_temporary_links() {
    let home = home();
    let (app, target, path) = fixture(&home);
    let other = tempfile::tempdir().unwrap();
    symlink(other.path(), app.home().join("tasks")).unwrap();
    let audit = app.database.audit_events(None).unwrap();
    app.export_report(target).unwrap();
    assert_eq!(app.database.audit_events(None).unwrap(), audit);
    let dir = path.parent().unwrap();
    assert_eq!(dir.metadata().unwrap().mode() & 0o777, 0o700);
    assert_eq!(path.metadata().unwrap().mode() & 0o777, 0o600);
    let first = fs::File::open(&path).unwrap();
    let first_ino = first.metadata().unwrap().ino();
    let link = path.with_extension("tmp");
    symlink(other.path().join("private"), &link).unwrap();
    app.workspace
        .write()
        .activity(Some(target.id), "operator", "fixture", "newly saved");
    app.save("operator", "fixture").unwrap();
    app.export_report(target).unwrap();
    assert!(link.is_symlink());
    assert_ne!(path.metadata().unwrap().ino(), first_ino);
    assert_eq!(path.metadata().unwrap().mode() & 0o777, 0o600);
    assert!(fs::read_to_string(&path).unwrap().contains("newly saved"));
    assert_eq!(fs::read_dir(dir).unwrap().count(), 2);
    assert_eq!(fs::read_dir(other.path()).unwrap().count(), 0);
    assert!(home.transport.requests("mock").is_empty());
}

#[test]
fn links_nonregular_destinations_and_shared_directories_refuse_publication() {
    for case in 0..5 {
        let home = home();
        let (app, target, path) = fixture(&home);
        let other = tempfile::tempdir().unwrap();
        let untouched = other.path().join("private");
        fs::write(&untouched, "unchanged").unwrap();
        let dir = path.parent().unwrap();
        if case == 0 {
            symlink(other.path(), dir).unwrap();
        } else {
            fs::create_dir(dir).unwrap();
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
            match case {
                1 => symlink(&untouched, &path).unwrap(),
                2 => fs::hard_link(&untouched, &path).unwrap(),
                3 => fs::create_dir(&path).unwrap(),
                _ => fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).unwrap(),
            }
        }
        let before = fs::read_dir(dir).unwrap().count();
        assert!(matches!(
            app.export_report(target),
            Err(RuntimeError::ReportPublication)
        ));
        assert_eq!(fs::read_to_string(&untouched).unwrap(), "unchanged");
        assert_eq!(fs::read_dir(dir).unwrap().count(), before);
        match case {
            0 => assert!(dir.is_symlink()),
            1 => assert!(path.is_symlink()),
            2 => assert_eq!(path.metadata().unwrap().nlink(), 2),
            3 => assert!(path.is_dir()),
            _ => assert!(!path.exists()),
        }
    }
}

#[test]
fn unsaved_stale_and_corrupt_snapshots_preserve_the_last_report() {
    let home = home();
    let (app, target, path) = fixture(&home);
    app.export_report(target).unwrap();
    let original = fs::read(&path).unwrap();
    let inode = path.metadata().unwrap().ino();
    app.workspace
        .write()
        .activity(Some(target.id), "operator", "fixture", "unsaved");
    assert!(
        app.export_report(target)
            .unwrap_err()
            .to_string()
            .contains("save")
    );
    let current = AppRuntime::open_with(home.directory.path(), home.transport.clone()).unwrap();
    current.pause(target.id).unwrap();
    assert!(matches!(
        app.export_report(target),
        Err(RuntimeError::Store(acedia_core::StoreError::StaleWorkspace))
    ));
    current
        .database
        .seal("workspace_snapshots", "local", "broken")
        .unwrap();
    assert!(matches!(
        current.export_report(target),
        Err(RuntimeError::Store(
            acedia_core::StoreError::WorkspaceProtection
        ))
    ));
    assert_eq!(fs::read(&path).unwrap(), original);
    assert_eq!(path.metadata().unwrap().ino(), inode);
    assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
}

#[test]
fn a_substituted_or_shared_home_is_not_a_report_destination() {
    let home = home();
    let (mut app, target, original) = fixture(&home);
    let replacement = tempfile::tempdir().unwrap();
    let real_path = app.home().to_owned();
    // Simulate resolving the path to another directory while the original
    // home descriptor and sqlite connection are still open.
    app.home = replacement.path().to_owned();
    assert!(matches!(
        app.export_report(target),
        Err(RuntimeError::ReportPublication)
    ));
    assert_eq!(fs::read_dir(replacement.path()).unwrap().count(), 0);
    app.home = real_path;
    fs::set_permissions(app.home(), fs::Permissions::from_mode(0o770)).unwrap();
    assert!(matches!(
        app.export_report(target),
        Err(RuntimeError::ReportPublication)
    ));
    assert!(!original.parent().unwrap().exists());
}

#[test]
fn a_runtime_opened_through_a_link_cannot_publish_through_it() {
    let home = home();
    let (_, target, path) = fixture(&home);
    let parent = tempfile::tempdir().unwrap();
    let link = parent.path().join("linked");
    symlink(home.directory.path(), &link).unwrap();
    let linked = AppRuntime::open_with(&link, home.transport.clone()).unwrap();
    assert!(matches!(
        linked.export_report(target),
        Err(RuntimeError::ReportPublication)
    ));
    assert!(!path.parent().unwrap().exists());
}
