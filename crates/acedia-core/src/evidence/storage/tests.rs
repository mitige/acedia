#![forbid(unsafe_code)]

use super::*;
use crate::evidence::{EvidenceSource, new_evidence};

fn fixture() -> (tempfile::TempDir, EvidenceStore) {
    let root = tempfile::tempdir().unwrap();
    let store = EvidenceStore::with_secrets(root.path(), SecretBox::new([2; 32])).unwrap();
    (root, store)
}

fn sample(body: &[u8]) -> Evidence {
    new_evidence(200, "text/plain", None, body.to_vec())
}

#[test]
fn aliases_have_independent_ids_and_times_without_rewriting_the_blob() {
    let (root, store) = fixture();
    let one = sample(b"same bytes");
    let mut two = sample(b"same bytes");
    two.captured_at = one.captured_at + 20;
    let path = store.put(&one).unwrap();
    let original = fs::read(&path).unwrap();
    assert_eq!(path, store.put(&two).unwrap());
    assert_eq!(fs::read(path).unwrap(), original);
    let index = fs::read_to_string(root.path().join("index.json")).unwrap();
    assert!(index.starts_with("enc:v1:"));
    assert!(!index.contains(&two.id.to_string()));
    let reopened = EvidenceStore::open_existing(root.path(), SecretBox::new([2; 32])).unwrap();
    assert_eq!(reopened.get_by_id(one.id).unwrap(), one);
    assert_eq!(reopened.get_by_id(two.id).unwrap(), two);
    assert_eq!(reopened.get(&one.sha256).unwrap(), one);
    let report = reopened.check().unwrap();
    assert_eq!((report.records, report.snapshots), (2, 1));
    let mut conflict = sample(b"a different response");
    conflict.id = two.id;
    assert!(matches!(store.put(&conflict), Err(EvidenceError::Conflict)));
    two.captured_at += 1;
    assert!(matches!(store.put(&two), Err(EvidenceError::Conflict)));
    assert_eq!(
        fs::read_to_string(root.path().join("index.json")).unwrap(),
        index
    );
}

#[test]
fn batch_limits_include_aliases_and_headers_before_returning_any_records() {
    let (_root, store) = fixture();
    let mut first = sample(b"first");
    first.request_headers.push(("test".into(), "x".repeat(256)));
    first.sha256 = evidence_digest(&first);
    let mut second = first.clone();
    second.id = Id::new_v4();
    store.put_batch(&[first.clone(), second.clone()]).unwrap();
    let size = first.capture_size();
    assert!(size > 256);
    let ids = [first.id, second.id];
    assert!(matches!(
        store.read_batch(&ids, 2 * size - 1),
        Err(EvidenceError::TooLarge)
    ));
    assert_eq!(
        store.read_batch(&ids, 2 * size).unwrap(),
        [first.clone(), second]
    );
    assert!(matches!(
        store.get_many_by_id(&[first.id; MAX_BATCH_RECORDS + 1]),
        Err(EvidenceError::TooLarge)
    ));
    assert!(matches!(
        store.put_batch(&vec![first; MAX_BATCH_RECORDS + 1]),
        Err(EvidenceError::TooLarge)
    ));
}

#[test]
fn snapshot_binds_request_metadata_and_bytes_before_provenance() {
    let (_root, store) = fixture();
    let mut snap = sample(b"local fixture");
    snap.source = Some(EvidenceSource {
        task_id: Id::new_v4(),
        exchange_id: Id::new_v4(),
        method: "get".into(),
        url: "http://localhost/one?value=private-fixture".into(),
        rewritten: false,
        rewrite_rule_ids: vec![],
    });
    snap.request_headers
        .push(("cookie".into(), "private-fixture".into()));
    snap.sha256 = evidence_digest(&snap);
    let directory = tempfile::tempdir().unwrap();
    let plain = EvidenceStore::new(directory.path()).unwrap();
    assert!(matches!(
        plain.put(&snap),
        Err(EvidenceError::SealingRequired)
    ));
    assert_eq!(plain.check().unwrap(), EvidenceAudit::default());
    let path = store.put(&snap).unwrap();
    assert!(!format!("{snap:?}").contains("private-fixture"));
    assert!(
        !fs::read_to_string(&path)
            .unwrap()
            .contains("private-fixture")
    );
    let mut other = snap.clone();
    other.source.as_mut().unwrap().rewritten = true;
    other.source.as_mut().unwrap().rewrite_rule_ids = vec![1, 7];
    assert_eq!(evidence_digest(&other), snap.sha256);
    assert!(matches!(store.put(&other), Err(EvidenceError::Conflict)));
    let edits: [fn(&mut Evidence); 9] = [
        |e| e.source.as_mut().unwrap().url.push('x'),
        |e| e.source.as_mut().unwrap().method = "head".into(),
        |e| e.source.as_mut().unwrap().task_id = Id::new_v4(),
        |e| e.source.as_mut().unwrap().exchange_id = Id::new_v4(),
        |e| e.captured_at += 1,
        |e| e.request_headers.clear(),
        |e| e.response_status += 1,
        |e| e.request_body.push(0),
        |e| e.response_body.push(0),
    ];
    for edit in edits {
        let mut other = snap.clone();
        edit(&mut other);
        assert_ne!(evidence_digest(&other), snap.sha256);
        assert!(store.put(&other).is_err());
    }
    assert_eq!(store.get_by_id(snap.id).unwrap(), snap);
}

#[test]
fn corrupt_reuse_or_a_bad_batch_does_not_replace_or_publish_records() {
    let (root, store) = fixture();
    let one = sample(b"one");
    let two = sample(b"two");
    let mut bad = sample(b"three");
    bad.response_body.clear();
    assert!(store.put_batch(&[one.clone(), bad]).is_err());
    assert_eq!(store.check().unwrap(), EvidenceAudit::default());
    let path = store.put(&one).unwrap();
    let index_path = root.path().join("index.json");
    let index = fs::read(&index_path).unwrap();
    let bad_bytes = b"enc:v1:AQ==:AA==";
    fs::write(&path, bad_bytes).unwrap();
    assert!(store.put_batch(&[two.clone(), one.clone()]).is_err());
    assert!(store.check().is_err());
    assert!(store.get_by_id(one.id).is_err());
    assert_eq!(fs::read(path).unwrap(), bad_bytes);
    assert_eq!(fs::read(&index_path).unwrap(), index);
    assert!(!store.blob_path(&two.sha256).exists());
    assert!(matches!(
        store.get_by_id(two.id),
        Err(EvidenceError::Missing)
    ));
}

#[test]
fn wrong_key_invalid_index_and_missing_index_are_not_empty_stores() {
    let (root, store) = fixture();
    let item = sample(b"one");
    store.put(&item).unwrap();
    let index = root.path().join("index.json");
    let wrong = EvidenceStore::open_existing(root.path(), SecretBox::new([4; 32])).unwrap();
    assert!(wrong.check().is_err());
    assert!(wrong.put(&sample(b"another")).is_err());
    assert_eq!(store.get_by_id(item.id).unwrap(), item);
    fs::remove_file(&index).unwrap();
    assert!(matches!(store.check(), Err(EvidenceError::InvalidIndex)));
    for data in ["{", "{}", "enc:v1::", "{\"version\":2,\"records\":[]}"] {
        fs::write(&index, data).unwrap();
        assert!(matches!(store.put(&item), Err(EvidenceError::InvalidIndex)));
        assert!(store.collect_unindexed().is_err());
        assert_eq!(fs::read_to_string(&index).unwrap(), data);
    }
}

#[test]
fn legacy_index_is_validated_and_upgraded_without_changing_original_bytes() {
    let (root, store) = fixture();
    let item = sample(b"ok");
    assert_eq!(
        item.sha256,
        "309abbebc84e298eb871fc525a89170a3e1500a4b34cda768e56a9240322044a"
    );
    let old = serde_json::to_vec(&item).unwrap();
    assert!(!String::from_utf8_lossy(&old).contains("source"));
    let blob = SecretBox::new([2; 32])
        .seal(&format!("evidence.snapshot.v1.{}", item.sha256), &old)
        .unwrap();
    let path = store.blob_path(&item.sha256);
    fs::write(&path, &blob).unwrap();
    let index_path = root.path().join("index.json");
    let index = format!("{{\"{}\":\"{}\"}}", item.id, item.sha256);
    for bad in [
        format!("{{\"{0}\":\"{1}\",\"{0}\":\"{1}\"}}", item.id, item.sha256),
        format!("{{\"{}\":\"{}\"}}", Id::new_v4(), item.sha256),
    ] {
        fs::write(&index_path, &bad).unwrap();
        assert!(matches!(store.check(), Err(EvidenceError::InvalidIndex)));
        assert!(store.put(&sample(b"other")).is_err());
        assert_eq!(fs::read_to_string(&index_path).unwrap(), bad);
    }
    fs::write(&index_path, &index).unwrap();
    assert_eq!(store.get_by_id(item.id).unwrap(), item);
    assert_eq!(fs::read_to_string(&index_path).unwrap(), index);
    let replacement = sample(b"ok");
    store.put(&replacement).unwrap();
    assert_eq!(store.get_by_id(item.id).unwrap(), item);
    assert_eq!(store.get_by_id(replacement.id).unwrap(), replacement);
    assert_eq!(fs::read_to_string(path).unwrap(), blob);
    assert!(
        fs::read_to_string(index_path)
            .unwrap()
            .starts_with("enc:v1:")
    );
}

#[test]
fn concurrent_independent_stores_preserve_every_index_entry() {
    let (root, store) = fixture();
    let barrier = std::sync::Barrier::new(8);
    let data: Vec<_> = (0..8).map(|i| sample(&[i % 4])).collect();
    std::thread::scope(|scope| {
        for item in &data {
            scope.spawn(|| {
                let other =
                    EvidenceStore::open_existing(root.path(), SecretBox::new([2; 32])).unwrap();
                barrier.wait();
                other.put(item).unwrap();
                assert_eq!(other.get_by_id(item.id).unwrap(), *item);
                assert_eq!(other.collect_unindexed().unwrap().removed, 0);
            });
        }
    });
    let report = store.check().unwrap();
    assert_eq!(
        (report.records, report.snapshots, report.unindexed),
        (8, 4, 0)
    );
    let ids = data.iter().map(|item| item.id).collect::<Vec<_>>();
    assert_eq!(store.get_many_by_id(&ids).unwrap(), data);
}

#[test]
fn cleanup_validates_every_blob_before_removing_expired_files() {
    let (root, store) = fixture();
    let item = sample(b"live");
    let path = store.put(&item).unwrap();
    let stage = root.path().join(format!("{STAGE}0123456789abcdef.tmp"));
    fs::write(&stage, b"unfinished").unwrap();
    let future = SystemTime::now() + GRACE + Duration::from_secs(2);
    let invalid = store.blob_path(&"0".repeat(64));
    fs::write(&invalid, b"damaged").unwrap();
    assert!(store.inspect(Some(future)).is_err());
    assert!(stage.exists() && path.exists() && invalid.exists());
    fs::remove_file(&path).unwrap();
    assert!(store.put(&item).is_err());
    assert!(store.inspect(Some(future)).is_err());
    assert!(stage.exists() && !path.exists());
}

#[test]
fn cleanup_respects_full_day_grace_and_never_touches_indexed_or_unrelated_files() {
    let (root, store) = fixture();
    let live = sample(b"indexed");
    let live_path = store.put(&live).unwrap();
    let index_path = root.path().join("index.json");
    let before = fs::read(&index_path).unwrap();
    let orphan = store.put(&sample(b"pending")).unwrap();
    // simulate interruption after syncing the blob but before publishing its id.
    fs::write(&index_path, before).unwrap();
    let temp = root.path().join(format!("{STAGE}0123456789abcdef.tmp"));
    let unrelated = root.path().join("blobs").join("someone-else.tmp");
    fs::write(&temp, b"unfinished").unwrap();
    fs::write(&unrelated, b"untouched").unwrap();
    let start = SystemTime::UNIX_EPOCH + Duration::from_secs(10_000_000);
    for path in [&temp, &orphan, &live_path, &unrelated] {
        File::open(path).unwrap().set_modified(start).unwrap();
    }
    let check = store.check().unwrap();
    assert_eq!((check.unindexed, check.staged, check.removed), (1, 1, 0));
    assert_eq!(
        store
            .inspect(Some(start + GRACE - Duration::from_secs(1)))
            .unwrap()
            .removed,
        0
    );
    assert_eq!(store.inspect(Some(start + GRACE)).unwrap().removed, 2);
    assert!(!temp.exists() && !orphan.exists());
    assert!(live_path.exists() && unrelated.exists());
    assert_eq!(store.get_by_id(live.id).unwrap(), live);
    assert_eq!(store.collect_unindexed().unwrap().removed, 0);
}

#[cfg(unix)]
#[test]
fn storage_refuses_links_oversize_and_noncanonical_names() {
    let (root, store) = fixture();
    let item = sample(b"private");
    let external = root.path().join("external");
    fs::write(&external, b"do not touch").unwrap();
    let path = store.blob_path(&item.sha256);
    std::os::unix::fs::symlink(&external, &path).unwrap();
    assert!(matches!(
        store.get(&item.sha256),
        Err(EvidenceError::UnsafePath)
    ));
    assert!(store.put(&item).is_err());
    assert_eq!(fs::read(&external).unwrap(), b"do not touch");
    fs::remove_file(&path).unwrap();
    fs::hard_link(&external, &path).unwrap();
    assert!(matches!(
        store.get(&item.sha256),
        Err(EvidenceError::UnsafePath)
    ));
    fs::remove_file(&path).unwrap();
    File::create(path).unwrap().set_len(MAX_FILE + 1).unwrap();
    assert!(matches!(
        store.get(&item.sha256),
        Err(EvidenceError::TooLarge)
    ));
    for digest in ["../external", &item.sha256.to_uppercase(), &"f".repeat(63)] {
        assert!(matches!(
            store.get(digest),
            Err(EvidenceError::DigestMismatch)
        ));
    }
}
