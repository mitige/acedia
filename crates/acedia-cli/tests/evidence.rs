#![forbid(unsafe_code)]

use acedia_core::evidence::new_evidence;
use acedia_core::{EvidenceStore, SecretBox};
use serde_json::json;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn run(home: &Path, command: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_acedia"))
        .arg("--home")
        .arg(home)
        .args(["evidence", command])
        .output()
        .unwrap()
}

#[test]
fn offline_check_uses_only_existing_keys_and_sealed_storage() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path();
    assert!(!run(home, "check").status.success());
    assert_eq!(fs::read_dir(home).unwrap().count(), 0);
    let secrets = SecretBox::load_or_create(&home.join("keys")).unwrap();
    assert!(!run(home, "check").status.success());
    assert!(!home.join("evidence").exists());
    let evidence = EvidenceStore::with_secrets(home.join("evidence"), secrets).unwrap();
    let item = new_evidence(200, "text/plain", None, b"private fixture".to_vec());
    let path = evidence.put(&item).unwrap();
    let index = home.join("evidence/index.json");
    let before = fs::read(&index).unwrap();
    for action in ["check", "collect"] {
        let output = run(home, action);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
            json!({"records":1,"snapshots":1,"staged":0,"unindexed":0,"removed":0})
        );
        assert!(output.stderr.is_empty());
        assert_eq!(fs::read(&index).unwrap(), before);
        assert_eq!(fs::read_dir(home).unwrap().count(), 2);
    }
    fs::write(&path, b"private fixture").unwrap();
    let failed = run(home, "check");
    assert_eq!(failed.status.code(), Some(1));
    assert!(failed.stdout.is_empty());
    let error = String::from_utf8(failed.stderr).unwrap();
    assert!(error.contains("evidence digest"));
    assert!(!error.contains("private fixture"));
    assert_eq!(fs::read(path).unwrap(), b"private fixture");
    assert_eq!(fs::read_dir(home).unwrap().count(), 2);
}

#[test]
fn verify_archive_bypasses_rune_database_keys_and_providers() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let home = root.join("no-workspace");
    let path = root.join("--snap");
    let files: [(&[u8], i32, &str); 3] = [
        (
            include_bytes!("../../acedia-evidence-verify/tests/fixtures/synthetic.zip"),
            0,
            "pass",
        ),
        (
            include_bytes!("../../acedia-evidence-verify/tests/fixtures/altered.zip"),
            1,
            "fail",
        ),
        (
            include_bytes!("../../acedia-evidence-verify/tests/fixtures/report.zip"),
            3,
            "no-bound-traffic",
        ),
    ];
    for (fixture, status, expected) in files {
        fs::write(&path, fixture).unwrap();
        for explicit_home in [true, false] {
            let mut command = Command::new(env!("CARGO_BIN_EXE_acedia"));
            if explicit_home {
                command.arg("--home").arg(&home);
            }
            let output = command
                .current_dir(root)
                .env("ACEDIA_HOME", &home)
                .env("ACEDIA_LLM_CONFIG", root.join("no-profiles"))
                .env("ACEDIA_UI_LAYOUT", root.join("no-ui"))
                .env_remove("DISPLAY")
                .env_remove("WAYLAND_DISPLAY")
                .args([
                    "evidence",
                    "verify",
                    "--require-bindings",
                    "--json",
                    "--",
                    "--snap",
                ])
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(status), "{output:?}");
            assert!(output.stderr.is_empty());
            let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(report["outcome"], expected);
            assert_eq!(report["pin"], "absent");
            assert_eq!(fs::read(&path).unwrap(), fixture);
            assert_eq!(fs::read_dir(root).unwrap().count(), 1);
        }
    }
    let output = Command::new(env!("CARGO_BIN_EXE_acedia"))
        .current_dir(root)
        .arg("--home")
        .arg(&home)
        .args(["evidence", "verify", "--sha256", "abc", "missing.zip"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(!home.exists());
}
