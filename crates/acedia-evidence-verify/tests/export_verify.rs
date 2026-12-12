#![forbid(unsafe_code)]

use acedia_evidence_verify::{
    Limits, Outcome, Pin, Report, parse_pin, snapshot_identity, verify_file,
};
use flate2::{Compression, Crc, write::DeflateEncoder};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::io::Write;
use tempfile::NamedTempFile;

// Independently packed, CRC-checked fixtures. Expected archive and canonical
// snapshot hashes are from sha256sum, not from the verifier under test.
const BUNDLE: &[u8] = include_bytes!("fixtures/synthetic.zip");
const PIN: &str = "5b4c4cde59aa4d98812ebc2f7d4f085f2661b2319b610313b92968af97794001";
const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const SNAP: &str = "19a41468192791f8b48c17f38d4cd170086747d19d1d4bf6abee1d1d0b91affe";

fn check(raw: &[u8], pin: &str, limits: Limits) -> Report {
    let mut file = NamedTempFile::new().unwrap();
    file.write_all(raw).unwrap();
    let r = verify_file(file.path(), pin, limits);
    let result = serde_json::to_string(&r).unwrap();
    for private in [
        "target.test",
        "user=synthetic",
        "welcome",
        "synthetic-secret",
        "private-note",
    ] {
        assert!(!result.contains(private), "private content in report");
    }
    r
}

fn verify(raw: &[u8]) -> Report {
    check(raw, "", Limits::default())
}

fn only_error(r: &Report, category: &str) {
    assert_eq!(r.outcome, Outcome::Fail, "{r:?}");
    assert_eq!(r.failures.len(), 1, "{r:?}");
    assert_eq!(r.failures[0].check, category, "{r:?}");
}

// Minimal test encoder. Store without descriptors, or DEFLATE with the
// streaming writer's 16-byte data descriptor. No production writer involved.
type Files = Vec<(String, Vec<u8>)>;
fn archive(files: &Files, compress: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let mut dir = Vec::new();
    for (name, data) in files {
        let offset = out.len() as u32;
        let packed = if compress {
            let mut deflater = DeflateEncoder::new(Vec::new(), Compression::fast());
            deflater.write_all(data).unwrap();
            deflater.finish().unwrap()
        } else {
            data.clone()
        };
        let mut crc = Crc::new();
        crc.update(data);
        let sizes: Vec<u8> = [crc.sum(), packed.len() as u32, data.len() as u32]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect();
        let method = if compress { 8 } else { 0 };
        let header = [20, 0, method, 0, method, 0, 0, 0, 0, 0];
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&header);
        out.extend_from_slice(if compress { &[0; 12] } else { &sizes });
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&[0; 2]);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&packed);
        if compress {
            out.extend_from_slice(b"PK\x07\x08");
            out.extend_from_slice(&sizes);
        }
        dir.extend_from_slice(b"PK\x01\x02\x14\x00");
        dir.extend_from_slice(&header);
        dir.extend_from_slice(&sizes);
        dir.extend_from_slice(&(name.len() as u16).to_le_bytes());
        dir.extend_from_slice(&[0; 12]);
        dir.extend_from_slice(&offset.to_le_bytes());
        dir.extend_from_slice(name.as_bytes());
    }
    let start = out.len() as u32;
    out.extend_from_slice(&dir);
    out.extend_from_slice(b"PK\x05\x06\0\0\0\0");
    for _ in 0..2 {
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    }
    out.extend_from_slice(&(dir.len() as u32).to_le_bytes());
    out.extend_from_slice(&start.to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    out
}

fn directory(raw: &[u8]) -> usize {
    let at = raw.len() - 6;
    u32::from_le_bytes(raw[at..at + 4].try_into().unwrap()) as usize
}

fn manifest() -> Value {
    json!({"id":"11", "finding_id":"7", "snapshot_id":SNAP, "note":"private-note",
        "snapshot":{"id":SNAP,"req_hash":EMPTY,"resp_hash":EMPTY,"req_len":0,"resp_len":0}})
}

fn files(m: &Value) -> Files {
    [
        ("manifest.json", serde_json::to_vec(m).unwrap()),
        ("request.http", b"\n\n".to_vec()),
        ("request.bin", vec![]),
        ("response.http", b"\n\n".to_vec()),
        ("response.bin", vec![]),
    ]
    .into_iter()
    .map(|(name, data)| (format!("evidence/7/11/{name}"), data))
    .collect()
}

fn evaluate(m: &Value) -> Report {
    verify(&archive(&files(m), false))
}

#[test]
fn independent_deflated_binary_and_empty_binding_fixtures() {
    for pin in [
        String::new(),
        PIN.into(),
        PIN.to_uppercase(),
        format!("  SHA256:{PIN}\n"),
    ] {
        let r = check(BUNDLE, &pin, Limits::default());
        assert_eq!(r.outcome, Outcome::Pass, "{r:?}");
        assert_eq!(
            r.pin,
            if pin.is_empty() {
                Pin::Absent
            } else {
                Pin::Matched
            }
        );
        assert_eq!(r.sha256, PIN);
        assert_eq!(
            (
                r.entries,
                r.other_entries,
                r.bindings_checked,
                r.bindings_consistent,
                r.identity_not_recomputed
            ),
            (12, 2, 2, 2, 0)
        );
        assert_eq!(r.archive_bytes, BUNDLE.len() as u64);
        assert!(r.failures.is_empty());
    }
    for bad in [
        "sha256:",
        "no",
        &"a".repeat(65),
        &"g".repeat(64),
        &format!("sha256: {PIN}"),
    ] {
        assert!(parse_pin(bad).is_err());
        assert!(check(BUNDLE, bad, Limits::default()).sha256.is_empty());
    }
}

#[test]
fn pin_and_binding_integrity_are_independent() {
    let altered = include_bytes!("fixtures/altered.zip");
    let altered_sum = "e50c6a9618c8bbdceb45715c29c79e05b3be907287f6751f9409698f7e7f68bb";
    for (pin, expected) in [
        ("", Pin::Absent),
        (PIN, Pin::Mismatched),
        (altered_sum, Pin::Matched),
    ] {
        let r = check(altered, pin, Limits::default());
        only_error(&r, "raw-body-sha256");
        let f = &r.failures[0];
        assert_eq!(
            (&*f.finding_id, &*f.binding_id, &*f.entry),
            ("7", "11", "response.bin")
        );
        assert_eq!((r.pin, r.bindings_consistent), (expected, 1));
    }
    let edited = include_bytes!("fixtures/reworded.zip");
    assert_eq!(verify(edited).outcome, Outcome::Pass);
    let r = check(edited, PIN, Limits::default());
    assert_eq!(
        (r.outcome, r.pin, r.bindings_consistent),
        (Outcome::Fail, Pin::Mismatched, 2)
    );
    assert!(r.failures.is_empty());
    let report = include_bytes!("fixtures/report.zip");
    let r = check(
        report,
        "a68a76a3db26c8ba12e1570318f8b0165ebae9588747aaf469a5297247d0c7dc",
        Limits::default(),
    );
    assert_eq!(
        (r.outcome, r.pin, r.bindings_checked),
        (Outcome::NoBoundTraffic, Pin::Matched, 0)
    );
    assert_eq!(check(report, PIN, Limits::default()).outcome, Outcome::Fail);
}

#[test]
fn identity_matches_order_escaping_zero_time_and_normalized_text() {
    let mut s = json!({"source_traffic_id":"t-1","captured_at":1700000000,"url":"https://target.test/?q=<a>&b=\u{2028}",
        "method":"GET","status":302,"content_type":"text/html","req_head":"GET / HTTP/1.1\r\nHost: target.test\r\n\r\n",
        "resp_head":"HTTP/1.1 302 Found\r\nLocation: /next\r\n\r\n","req_hash":"a".repeat(64),"resp_hash":"b".repeat(64),"req_len":0,"resp_len":12});
    let identity = |s: &Value| snapshot_identity(&serde_json::to_vec_pretty(s).unwrap()).unwrap();
    let base = "2d0b0b6c37547f7617a54351fbd59f511d64625555dec57b49832caec04980d3";
    assert_eq!(identity(&s), (base.into(), true));
    s["id"] = json!("ignored");
    s["rewritten"] = json!(true);
    s["rewrite_rule_ids"] = json!([9, 20]);
    s["created_at"] = json!("2030-01-01T22:04:03.123456789+05:00");
    s["req_head"] = json!("GET / HTTP/1.1\r\nHo\0st: target.test\r\n\r\n");
    assert_eq!(identity(&s), (base.into(), true));
    s["status"] = json!(0);
    s["resp_head"] = json!("x: \u{2029}\u{1}\u{8}\u{c}\t\n\r\"\\<&>�");
    assert_eq!(
        identity(&s).0,
        "2d06fb2452eea1399f1457f4524af8d6ec347f2b44a1d0923de709f5e9eaed18"
    );
    s["req_head"] = json!("");
    s["resp_head"] = json!("\0");
    assert_eq!(
        identity(&s).0,
        "c812a2a45baa637fea0774bcc941a7ebc43384b15c7530e1538ebd72e0987011"
    );
    s["future"] = json!(true);
    assert!(!identity(&s).1);
}

#[test]
fn raw_and_rendered_attachments_checked_separately_across_blocks() {
    let request = (0..100_000u32)
        .flat_map(|i| i.wrapping_mul(0x9e3779b9).to_be_bytes())
        .collect::<Vec<_>>();
    let response = b"welcome\0\xff".to_vec();
    let mut m = manifest();
    let s = &mut m["snapshot"];
    let head = format!("Authorization: synthetic-secret\r\n{}", "x".repeat(80_000));
    s["req_head"] = json!(format!("{head}\r\n\n\r"));
    s["req_hash"] = json!(format!("{:x}", Sha256::digest(&request)));
    s["req_len"] = json!(request.len());
    s["resp_hash"] = json!(format!("{:x}", Sha256::digest(&response)));
    s["resp_len"] = json!(response.len());
    let (id, known) = snapshot_identity(&serde_json::to_vec(s).unwrap()).unwrap();
    assert!(known);
    s["id"] = json!(id);
    m["snapshot_id"] = json!(id);
    let mut original = files(&m);
    original[1].1 = [head.as_bytes(), b"\n\n", &request].concat();
    original[2].1 = request;
    original[3].1 = [b"\n\n".as_slice(), &response].concat();
    original[4].1 = response;
    for compressed in [true, false] {
        let raw = archive(&original, compressed);
        assert!(raw.len() > 65_536);
        let r = verify(&raw);
        assert_eq!(r.outcome, Outcome::Pass, "{r:?}");
    }
    for (slot, operation, label) in [
        (1, 0, "rendered-head"),
        (1, 1, "rendered-body-sha256"),
        (1, 2, "rendered-body-length"),
        (2, 1, "raw-body-sha256"),
        (2, 2, "raw-body-length"),
        (3, 3, "rendered-head"),
        (3, 1, "rendered-body-sha256"),
        (3, 2, "rendered-body-length"),
        (4, 1, "raw-body-sha256"),
        (4, 2, "raw-body-length"),
    ] {
        let mut edited = original.clone();
        let data = &mut edited[slot].1;
        match operation {
            0 => data[0] ^= 1,
            1 => *data.last_mut().unwrap() ^= 1,
            2 => data.push(1),
            _ => data.clear(),
        }
        let r = verify(&archive(&edited, false));
        only_error(&r, label);
        assert_eq!(r.bindings_consistent, 0);
        assert!(edited[slot].0.ends_with(&r.failures[0].entry));
    }
}

#[test]
fn paths_groups_missing_files_and_duplicates_do_not_merge_bindings() {
    let mut grouped = vec![
        ("asset_a/".into(), vec![]),
        ("asset_a/readme.md".into(), b"local".to_vec()),
    ];
    for prefix in ["asset_a", "asset_b/subgroup"] {
        grouped.extend(
            files(&manifest())
                .into_iter()
                .map(|(name, data)| (format!("{prefix}/{name}"), data)),
        );
    }
    let r = verify(&archive(&grouped, true));
    assert_eq!(
        (r.outcome, r.other_entries, r.bindings_consistent),
        (Outcome::Pass, 2, 2)
    );
    grouped.push(grouped[5].clone());
    let r = verify(&archive(&grouped, false));
    only_error(&r, "duplicate-entry");
    assert_eq!((r.bindings_checked, r.bindings_consistent), (2, 1));
    for slot in 0..5 {
        let mut input = files(&manifest());
        let (name, _) = input.remove(slot);
        let r = verify(&archive(&input, false));
        only_error(&r, "incomplete-binding");
        assert!(name.ends_with(&r.failures[0].entry));
    }
    for (path, label) in [("8/11", "finding-id"), ("7/99", "binding-id")] {
        let mut input = files(&manifest());
        for (name, _) in &mut input {
            *name = name.replace("7/11", path);
        }
        only_error(&verify(&archive(&input, false)), label);
    }
    for name in [
        "evidence/7/11/foo",
        "evidence/07/11/manifest.json",
        "evidence/7/manifest.json",
        "evidence/7/0/request.bin",
        "evidence/7/+1/request.bin",
        "evidence/7/9223372036854775808/manifest.json",
    ] {
        only_error(
            &verify(&archive(&vec![(name.into(), vec![])], false)),
            "evidence-layout",
        );
    }
}

#[test]
fn manifest_recognition_skips_only_recomputation_for_future_snapshots() {
    let mut m = manifest();
    assert_eq!(evaluate(&m).outcome, Outcome::Pass);
    m["extra"] = json!({"id":99, "snapshot":{"Req_Hash":30}});
    m["snapshot"]["rewritten"] = json!(true);
    m["snapshot"]["rewrite_rule_ids"] = json!([3, 5]);
    m["snapshot"]["created_at"] = json!("2030-01-01T00:00:00Z");
    let r = evaluate(&m);
    assert_eq!((r.outcome, r.identity_not_recomputed), (Outcome::Pass, 0));
    m["snapshot"]["status"] = json!(500);
    only_error(&evaluate(&m), "snapshot-identity");
    m["snapshot"]["future"] = json!([{"nested":true}]);
    let r = evaluate(&m);
    assert_eq!(
        (r.outcome, r.identity_not_recomputed, r.bindings_consistent),
        (Outcome::Pass, 1, 1)
    );
    let mut changed = files(&m);
    changed[4].1 = vec![1];
    only_error(&verify(&archive(&changed, false)), "raw-body-length");
    changed = files(&m);
    changed[1].1 = vec![1];
    only_error(&verify(&archive(&changed, false)), "rendered-head");
    m["snapshot_id"] = json!("a".repeat(64));
    only_error(&evaluate(&m), "snapshot-id");
    m["snapshot"]["Req_Hash"] = json!(EMPTY);
    only_error(&evaluate(&m), "manifest-format");
}

#[test]
fn ambiguous_missing_null_or_mistyped_manifest_fields_fail_closed() {
    for (location, keys) in [
        ("", &["snapshot", "id", "finding_id", "snapshot_id"][..]),
        (
            "/snapshot",
            &["id", "req_len", "resp_len", "req_hash", "resp_hash"][..],
        ),
    ] {
        for key in keys {
            for null in [false, true] {
                let mut m = manifest();
                let obj = m.pointer_mut(location).unwrap().as_object_mut().unwrap();
                if null {
                    obj.insert((*key).into(), Value::Null);
                } else {
                    obj.remove(*key);
                }
                only_error(&evaluate(&m), "manifest-format");
            }
        }
    }
    for (field, value) in [
        ("id", json!(11)),
        ("snapshot", json!([])),
        ("Snapshot", json!(1)),
        ("ID", json!(3)),
        ("snapshot_id", json!("A".repeat(64))),
    ] {
        let mut m = manifest();
        m[field] = value;
        only_error(&evaluate(&m), "manifest-format");
    }
    for (field, value) in [
        ("Resp_len", json!(0)),
        ("ſtatus", json!(400)),
        ("status", json!("bad")),
        ("created_at", json!("bad")),
        ("resp_len", json!(-1)),
        ("req_hash", json!(EMPTY.to_uppercase())),
        ("req_len", json!(0.0)),
        ("rewrite_rule_ids", json!(["x"])),
        ("rewritten", json!(1)),
        ("captured_at", json!(u64::MAX)),
    ] {
        let mut m = manifest();
        m["snapshot"][field] = value;
        only_error(&evaluate(&m), "manifest-format");
    }
    let mut m = manifest();
    m["snapshot_id"] = json!("b".repeat(64));
    only_error(&evaluate(&m), "snapshot-id");
    for field in ["url", "method", "source_traffic_id", "content_type"] {
        let mut m = manifest();
        m["snapshot"][field] = json!("private-note");
        only_error(&evaluate(&m), "snapshot-identity");
    }
}

#[test]
fn duplicate_keys_and_depth_limits_apply_inside_extensions_without_recursion() {
    let mut input = files(&manifest());
    let original = String::from_utf8(input[0].1.clone()).unwrap();
    for extra in [
        r#""\u0069d":"11""#,
        r#""extension":[{"k":1,"\u006b":2}]"#,
        r#""extension":{"a":[1,]}"#,
        r#""extension":01"#,
    ] {
        input[0].1 = format!("{{{extra},{}", &original[1..]).into_bytes();
        only_error(&verify(&archive(&input, false)), "manifest-format");
    }
    input[0].1 = format!("{original} {{}}").into_bytes();
    only_error(&verify(&archive(&input, false)), "manifest-format");
    for (n, outcome) in [(9_999, Outcome::Pass), (10_000, Outcome::Fail)] {
        input[0].1 = format!(
            "{{\"extension\":{}0{},{}",
            "[".repeat(n),
            "]".repeat(n),
            &original[1..]
        )
        .into_bytes();
        let r = verify(&archive(&input, true));
        assert_eq!(r.outcome, outcome, "{r:?}");
        if outcome == Outcome::Fail {
            only_error(&r, "manifest-format");
            assert!(r.failures[0].reason.contains("json nesting limit"));
        }
    }
}

#[test]
fn zip_crc_stream_completion_lengths_and_local_headers_are_enforced() {
    for compressed in [false, true] {
        let bytes = archive(&vec![("report.md".into(), vec![b'x'; 800_000])], compressed);
        let dir = directory(&bytes);
        let offset = 30 + "report.md".len();
        let mut bad = bytes.clone();
        bad[offset] ^= 0xff;
        let r = verify(&bad);
        only_error(&r, "zip-entry");
        if !compressed {
            assert!(r.failures[0].reason.contains("crc-32"));
        }
        for at in [0, 6, 8, 26, 30, dir + 16, dir + 10, dir + 8, dir - 1] {
            let mut bad = bytes.clone();
            bad[at] ^= 1;
            only_error(&verify(&bad), "zip-entry");
        }
        for size in [0u32, 1, 799_999, 800_001] {
            let mut bad = bytes.clone();
            bad[dir + 24..dir + 28].copy_from_slice(&size.to_le_bytes());
            let other = if compressed { dir - 4 } else { 22 };
            bad[other..other + 4].copy_from_slice(&size.to_le_bytes());
            only_error(&verify(&bad), "zip-entry");
        }
        if compressed {
            // Correct declared sizes, descriptor, CRC and output but an extra
            // byte after the raw deflate stream must still not be accepted.
            let mut trailing = bytes.clone();
            let packed = (dir - 16 - offset) as u32 + 1;
            trailing[dir - 8..dir - 4].copy_from_slice(&packed.to_le_bytes());
            trailing[dir + 20..dir + 24].copy_from_slice(&packed.to_le_bytes());
            let ptr = trailing.len() - 6;
            trailing[ptr..ptr + 4].copy_from_slice(&(dir as u32 + 1).to_le_bytes());
            trailing.insert(dir - 16, 0);
            only_error(&verify(&trailing), "zip-entry");
        }
    }
}

#[test]
fn preflight_rejects_bad_directories_before_opening_members() {
    let end = BUNDLE.len() - 22;
    let dir = directory(BUNDLE);
    for bad in [
        BUNDLE[..end - 1].to_vec(),
        [BUNDLE, b"more"].concat(),
        [b"prefix", BUNDLE].concat(),
        b"synthetic-secret".repeat(20),
    ] {
        let r = verify(&bad);
        assert_eq!(r.outcome, Outcome::Refused);
        assert_eq!(r.bindings_checked, 0);
        assert_eq!(r.sha256, format!("{:x}", Sha256::digest(&bad)));
    }
    for (at, value) in [
        (end + 4, 1),
        (end + 8, 1),
        (end + 10, 1),
        (end + 12, 1),
        (end + 16, 1),
        (dir, 0),
        (dir + 34, 1),
        (dir + 42, 1),
    ] {
        let mut bad = BUNDLE.to_vec();
        bad[at] = value;
        assert_eq!(verify(&bad).outcome, Outcome::Refused, "offset {at}");
    }
    for value in [0u16, 5, 13, 65_535] {
        let mut bad = BUNDLE.to_vec();
        bad[end + 8..end + 10].copy_from_slice(&value.to_le_bytes());
        bad[end + 10..end + 12].copy_from_slice(&value.to_le_bytes());
        assert_eq!(verify(&bad).outcome, Outcome::Refused);
    }
    let huge = archive(&vec![("x".repeat(467), Vec::new())], false);
    assert_eq!(verify(&huge).outcome, Outcome::Refused);
    let mut overlap = archive(&files(&manifest()), false);
    let second = directory(&overlap) + 46 + "evidence/7/11/manifest.json".len();
    overlap[second + 42..second + 46].fill(0);
    assert_eq!(verify(&overlap).outcome, Outcome::Refused);
}

#[test]
fn limits_distinguish_early_refusal_from_a_binding_failure() {
    let f = files(&manifest());
    let bytes = archive(&f, true);
    let limits = Limits {
        max_archive_bytes: bytes.len() as i64,
        max_entries: 5,
        max_manifest_bytes: f[0].1.len() as i64,
        max_expanded_bytes: f.iter().map(|(_, data)| data.len() as i64).sum(),
    };
    assert_eq!(check(&bytes, "", limits).outcome, Outcome::Pass);
    let r = check(
        &bytes,
        "",
        Limits {
            max_manifest_bytes: limits.max_manifest_bytes - 1,
            ..limits
        },
    );
    only_error(&r, "manifest-size");
    for l in [
        Limits {
            max_archive_bytes: limits.max_archive_bytes - 1,
            ..limits
        },
        Limits {
            max_archive_bytes: 4_294_967_295,
            ..limits
        },
        Limits {
            max_entries: 65_535,
            ..limits
        },
        Limits {
            max_entries: 0,
            ..limits
        },
        Limits {
            max_expanded_bytes: 0,
            ..limits
        },
        Limits {
            max_manifest_bytes: -1,
            ..limits
        },
    ] {
        let r = check(&bytes, "", l);
        assert_eq!((r.outcome, r.entries), (Outcome::Refused, 0));
        assert!(r.sha256.is_empty());
    }
    for l in [
        Limits {
            max_expanded_bytes: limits.max_expanded_bytes - 1,
            ..limits
        },
        Limits {
            max_entries: 4,
            ..limits
        },
    ] {
        let r = check(&bytes, PIN, l);
        assert_eq!(
            (r.outcome, r.bindings_checked, r.pin),
            (Outcome::Refused, 0, Pin::Mismatched)
        );
        assert_eq!(r.sha256, format!("{:x}", Sha256::digest(&bytes)));
    }
}

#[test]
fn unsafe_names_special_files_and_unbounded_diagnostics_are_rejected() {
    for name in [
        "",
        "../report.md",
        "./report.md",
        "b//report.md",
        "/report.md",
        "a\\b",
        "a\nb",
        "\u{1b}[41m",
        "a\0b",
    ] {
        let r = verify(&archive(&vec![(name.into(), vec![])], false));
        only_error(&r, "entry-name");
        assert!(!r.failures[0].entry.chars().any(char::is_control));
    }
    for (name, mode, expected) in [
        ("file", 0o100644u32, true),
        ("folder/", 0o040755, true),
        ("file", 0o120777, false),
        ("folder/", 0o120777, false),
        ("pipe", 0o010600, false),
    ] {
        let mut raw = archive(&vec![(name.into(), vec![])], false);
        let dir = directory(&raw);
        raw[dir + 5] = 3;
        raw[dir + 38..dir + 42].copy_from_slice(&(mode << 16).to_le_bytes());
        let r = verify(&raw);
        if expected {
            assert_eq!(r.outcome, Outcome::NoBoundTraffic);
        } else {
            only_error(&r, "entry-type");
        }
    }
    only_error(
        &verify(&archive(&vec![("group/".into(), vec![1])], false)),
        "entry-name",
    );
    let mut bad: Files = (0..125)
        .map(|i| (format!("evidence/1/{i}/extra.txt"), vec![]))
        .collect();
    let r = verify(&archive(&bad, false));
    assert_eq!(
        (r.outcome, r.failures.len(), r.failures_omitted),
        (Outcome::Fail, 100, 25)
    );
    bad.extend(files(&manifest()));
    bad.pop();
    let r = verify(&archive(&bad, false));
    assert_eq!(
        (
            r.bindings_checked,
            r.bindings_consistent,
            r.failures_omitted
        ),
        (1, 0, 26)
    );
}
