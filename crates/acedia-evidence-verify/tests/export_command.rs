#![forbid(unsafe_code)]

use serde_json::{Value, json};
use std::fs;
use std::process::Command;

const PIN: &str = "5b4c4cde59aa4d98812ebc2f7d4f085f2661b2319b610313b92968af97794001";
const GOOD: &[u8] = include_bytes!("fixtures/synthetic.zip");
const REPORT: &[u8] = include_bytes!("fixtures/report.zip");
const BAD: &[u8] = include_bytes!("fixtures/altered.zip");

fn run(args: &[&str], data: Option<&[u8]>, code: i32) -> String {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    let archive = dir.join("bundle.zip");
    if let Some(bytes) = data {
        fs::write(&archive, bytes).unwrap();
    }
    let output = Command::new(env!("CARGO_BIN_EXE_acedia-evidence-verify"))
        .current_dir(dir)
        .env("HOME", dir)
        .env("ACEDIA_HOME", dir.join("untouched"))
        .env("ACEDIA_LLM_CONFIG", dir.join("profiles.json"))
        .env("ACEDIA_UI_LAYOUT", dir.join("layout.json"))
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .args(args)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(code), "{args:?} {output:?}");
    assert_eq!(
        fs::read_dir(dir).unwrap().count(),
        usize::from(data.is_some())
    );
    if let Some(bytes) = data {
        assert_eq!(fs::read(archive).unwrap(), bytes);
    }
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    for private in [
        "target.test",
        "user=synthetic",
        "welcome",
        "synthetic-secret",
        "private-note",
    ] {
        assert!(!stdout.contains(private) && !stderr.contains(private));
    }
    if code == 2 {
        assert!(stdout.is_empty() && !stderr.is_empty());
    } else {
        assert!(stderr.is_empty(), "{stderr}");
    }
    stdout
}

#[test]
fn standalone_verification_is_read_only_and_returns_machine_results() {
    let json_output = run(
        &["-json", "-sha256", PIN, "-require-bindings", "bundle.zip"],
        Some(GOOD),
        0,
    );
    let r: Value = serde_json::from_str(&json_output).unwrap();
    assert_eq!(
        r,
        json!({"outcome":"pass","pin":"matched","sha256":PIN,"archive_bytes":GOOD.len(),
        "entries":12,"other_entries":2,"bindings_checked":2,"bindings_consistent":2,"identity_not_recomputed":0,"failures":[]})
    );
    let altered = run(&["--json", "--sha256", PIN, "bundle.zip"], Some(BAD), 1);
    let r: Value = serde_json::from_str(&altered).unwrap();
    assert_eq!(r["pin"], "mismatched");
    assert_eq!(r["failures"][0]["check"], "raw-body-sha256");
    assert_eq!(r["failures"][0]["entry"], "response.bin");
    let report = run(
        &["--require-bindings", "--json", "bundle.zip"],
        Some(REPORT),
        3,
    );
    let r: Value = serde_json::from_str(&report).unwrap();
    assert_eq!(r["outcome"], "no-bound-traffic");
    assert_eq!(r["bindings_checked"], 0);
    assert_eq!(r["failures"], json!([]));
    assert_eq!(r["pin"], "absent");
}

#[test]
fn text_distinguishes_unpinned_mismatch_refusal_and_no_bindings() {
    let result = run(&["bundle.zip"], Some(GOOD), 0);
    for phrase in [
        "result: pass",
        "independent digest: absent",
        "completeness",
        "authenticity",
        "truth",
    ] {
        assert!(result.contains(phrase));
    }
    assert_eq!(result, result.to_lowercase());
    let matched = run(&[&format!("-sha256={PIN}"), "bundle.zip"], Some(GOOD), 0);
    assert!(matched.contains("independent digest: matched"));
    let changed = run(&["bundle.zip"], Some(BAD), 1);
    assert!(changed.contains("finding 7 binding 11 response.bin"));
    let none = run(&["bundle.zip"], Some(REPORT), 0);
    assert!(none.contains("result: no-bound-traffic"));
    assert_eq!(
        none,
        run(&["-require-bindings", "bundle.zip"], Some(REPORT), 3)
    );
    let mismatch = run(
        &["--require-bindings", "--sha256", PIN, "bundle.zip"],
        Some(REPORT),
        1,
    );
    assert!(
        mismatch.contains("independent digest: mismatched") && mismatch.contains("result: fail")
    );
    assert!(run(&["bundle.zip"], None, 1).contains("refused: cannot open"));
    let invalid = run(&["bundle.zip"], Some(b"synthetic-secret"), 1);
    assert!(invalid.contains("refused: not a zip archive") && invalid.contains("archive sha256:"));
    let over = run(&["-max-archive-bytes", "10", "bundle.zip"], Some(GOOD), 1);
    assert!(over.contains("byte limit") && !over.contains("archive sha256:"));
}

#[test]
fn unknown_snapshot_field_warns_in_text_and_json() {
    let data = include_bytes!("fixtures/future.zip");
    let text = run(&["bundle.zip"], Some(data), 0);
    assert!(text.contains("snapshot identity not recomputed for 1 binding"));
    let output: Value =
        serde_json::from_str(&run(&["--json", "bundle.zip"], Some(data), 0)).unwrap();
    assert_eq!(output["identity_not_recomputed"], 1);
    assert_eq!(output["bindings_consistent"], 2);
    assert_eq!(output["outcome"], "pass");
}

#[test]
fn usage_errors_stay_on_stderr_before_opening_any_input() {
    for args in [
        &[][..],
        &["-json", "-sha256", "synthetic-secret", "missing.zip"],
        &["-extract", "bundle.zip"],
        &["bundle.zip", "extra"],
        &["--max-entries", "n", "bundle.zip"],
    ] {
        run(args, None, 2);
    }
}

#[test]
fn explicit_boolean_and_numeric_flags_honor_the_pinned_outcomes() {
    let r: Value = serde_json::from_str(&run(
        &["-json=true", "-require-bindings=false", "bundle.zip"],
        Some(REPORT),
        0,
    ))
    .unwrap();
    assert_eq!(r["outcome"], "no-bound-traffic");
    for key in [
        "-max-expanded-bytes",
        "-max-manifest-bytes",
        "--max-entries",
        "--max-archive-bytes",
    ] {
        let r: Value =
            serde_json::from_str(&run(&["-json", key, "-1", "bundle.zip"], Some(GOOD), 1)).unwrap();
        assert_eq!(r["outcome"], "refused");
        assert!(r.get("sha256").is_none());
    }
    let r: Value = serde_json::from_str(&run(
        &["-json", "-max-manifest-bytes=24", "bundle.zip"],
        Some(GOOD),
        1,
    ))
    .unwrap();
    assert_eq!(r["outcome"], "fail");
    assert_eq!(r["failures"][0]["check"], "manifest-size");
}

#[cfg(unix)]
#[test]
fn non_regular_archive_and_input_links_are_refused_without_opening_them() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().unwrap();
    let bundle = dir.path().join("bundle.zip");
    let link = dir.path().join("link");
    fs::write(&bundle, GOOD).unwrap();
    symlink(bundle, &link).unwrap();
    for path in [dir.path(), link.as_path()] {
        let output = Command::new(env!("CARGO_BIN_EXE_acedia-evidence-verify"))
            .args(["-json"])
            .arg(path)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        let r: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(r["refusal"].as_str().unwrap().contains("regular file"));
        assert!(r.get("sha256").is_none());
    }
}
