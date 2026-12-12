#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn run(root: &Path, args: &[&str]) -> Output {
    let output = Command::new(env!("CARGO_BIN_EXE_acedia"))
        .current_dir(root)
        .env("ACEDIA_HOME", root.join("unused"))
        .arg("citations")
        .args(args)
        .output()
        .unwrap();
    assert!(!root.join("unused").exists());
    output
}

#[test]
fn offline_citations_count_each_record_once_per_id() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("a"), r#"{"template-id":"cve-2025-1111","info":{"classification":{"cve-id":["CVE-2025-1111","CVE-2025-1111","cve-2025-22222"]}},"host":"private"}
{"template-id":"other","info":{"classification":{"cve-id":"CVE-2025-1111"}}}
{"template-id":"CVE-2025-3333-extra","info":{"name":"CVE-2025-4444"}}"#).unwrap();
    fs::write(root.join("b"),r#"{"version":"2.1.0","runs":[{"results":[{"ruleId":"CVE-2025-22222","message":{"text":"private"}},{"ruleId":"CVE-2025-123"}]}]}"#).unwrap();
    let out = run(root, &["--nuclei", "a", "--sarif", "b"]);
    assert!(out.status.success(), "{out:?}");
    assert!(out.stderr.is_empty());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap(),
        serde_json::json!({"records":5,"without_citation":2,"unverified_citations":{"cve-2025-1111":2,"cve-2025-22222":2}})
    );
}

#[test]
fn bad_reports_do_not_leak_content_or_partial_counts() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(
        root.join("a"),
        "{\"template-id\":\"cve-2025-4444\",\"info\":{}}\nprivate",
    )
    .unwrap();
    fs::write(root.join("b"), r#"{"version":"private","runs":[]}"#).unwrap();
    fs::write(root.join("large"), vec![b' '; 8 * 1024 * 1024 + 1]).unwrap();
    for args in [
        &[][..],
        &["--nuclei", "a"],
        &["--sarif", "b"],
        &["--sarif", "large"],
        &["--nuclei", "."],
    ] {
        let out = run(root, args);
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&out.stderr).contains("private"));
    }
}
