#![forbid(unsafe_code)]
//! immutable snapshots. the id index is published last, so a failed batch
//! can leave an orphan blob, but cannot leave a partial set of ids.

use super::{Evidence, EvidenceError, MAX_BATCH_BYTES, MAX_BATCH_RECORDS, evidence_digest};
use crate::{Id, SecretBox};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

#[cfg(test)]
mod tests;

const MAX_FILE: u64 = 16 * 1024 * 1024;
const INDEX_AAD: &str = "evidence.index.v2";
const GRACE: Duration = Duration::from_secs(24 * 60 * 60);
const STAGE: &str = ".acedia-evidence-";

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    id: Id,
    digest: String,
    // only v1 entries lack a timestamp. these must match the blob id itself.
    captured_at: Option<i64>,
}

type Index = BTreeMap<Id, Record>;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    version: u8,
    records: Vec<Record>,
}

/// aggregate counts only. no credentials, headers, urls, body data or ids.
#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub struct EvidenceAudit {
    pub records: usize,
    pub snapshots: usize,
    pub unindexed: usize,
    pub staged: usize,
    pub removed: usize,
}

#[derive(Clone)]
pub struct EvidenceStore {
    root: PathBuf,
    secrets: Option<SecretBox>,
}

impl std::fmt::Debug for EvidenceStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EvidenceStore")
            .field("root", &self.root)
            .field("secrets", &self.secrets.as_ref().map(|_| "[sealed]"))
            .finish()
    }
}

fn valid_digest(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn digest_name(name: &str) -> Option<&str> {
    name.strip_suffix(".json")
        .filter(|digest| valid_digest(digest))
}

fn staging_name(name: &str) -> bool {
    name.strip_prefix(STAGE)
        .and_then(|s| s.strip_suffix(".tmp"))
        .is_some_and(|s| s.len() == 16 && s.bytes().all(|b| b.is_ascii_alphanumeric()))
}

fn ensure_directory(path: &Path) -> Result<(), EvidenceError> {
    if !path.symlink_metadata()?.is_dir() {
        return Err(EvidenceError::UnsafePath);
    }
    Ok(())
}

fn check_file(meta: &fs::Metadata) -> Result<(), EvidenceError> {
    if !meta.is_file() {
        return Err(EvidenceError::UnsafePath);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() != 1 {
            return Err(EvidenceError::UnsafePath);
        }
    }
    Ok(())
}

fn read_file(path: &Path) -> Result<Vec<u8>, EvidenceError> {
    check_file(&path.symlink_metadata()?)?;
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use rustix::fs::OFlags;
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32);
    }
    let file = options.open(path)?;
    let meta = file.metadata()?;
    check_file(&meta)?;
    if meta.len() > MAX_FILE {
        return Err(EvidenceError::TooLarge);
    }
    let mut data = Vec::new();
    file.take(MAX_FILE + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MAX_FILE {
        return Err(EvidenceError::TooLarge);
    }
    Ok(data)
}

fn sync_dir(directory: &Path) -> io::Result<()> {
    #[cfg(unix)]
    File::open(directory)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = directory;
    Ok(())
}

/// exclusive temporary creation, file sync, atomic publication, directory sync.
/// only the index can replace an existing file, never a content address.
fn publish(path: &Path, bytes: &[u8], replace_index: bool) -> Result<(), EvidenceError> {
    if bytes.len() as u64 > MAX_FILE {
        return Err(EvidenceError::TooLarge);
    }
    let directory = path.parent().ok_or(EvidenceError::UnsafePath)?;
    let mut file = tempfile::Builder::new()
        .prefix(STAGE)
        .rand_bytes(16)
        .suffix(".tmp")
        .tempfile_in(directory)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    if replace_index {
        file.persist(path)
    } else {
        file.persist_noclobber(path)
    }
    .map_err(|error| error.error)?;
    sync_dir(directory)?;
    Ok(())
}

impl EvidenceStore {
    pub fn new(root: impl Into<PathBuf>) -> Result<Self, EvidenceError> {
        let root = root.into();
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&root)?;
        ensure_directory(&root)?;
        builder.create(root.join("blobs"))?;
        ensure_directory(&root.join("blobs"))?;
        #[cfg(not(unix))]
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(root.join(".lock"))?;
        sync_dir(&root)?;
        Ok(Self {
            root,
            secrets: None,
        })
    }

    pub fn with_secrets(
        root: impl Into<PathBuf>,
        secrets: SecretBox,
    ) -> Result<Self, EvidenceError> {
        let mut store = Self::new(root)?;
        store.secrets = Some(secrets);
        Ok(store)
    }

    /// for offline operators: do not create an empty store over missing data.
    pub fn open_existing(
        root: impl Into<PathBuf>,
        secrets: SecretBox,
    ) -> Result<Self, EvidenceError> {
        let root = root.into();
        ensure_directory(&root)?;
        ensure_directory(&root.join("blobs"))?;
        Ok(Self {
            root,
            secrets: Some(secrets),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    // a fresh file description per operation coordinates threads, independent
    // store instances and processes, even as the index inode is replaced.
    fn lock(&self, exclusive: bool) -> Result<File, EvidenceError> {
        ensure_directory(&self.root)?;
        #[cfg(unix)]
        let file = File::open(&self.root)?;
        #[cfg(not(unix))]
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(self.root.join(".lock"))?;
        if exclusive {
            file.lock()?;
        } else {
            file.lock_shared()?;
        }
        ensure_directory(&self.root.join("blobs"))?;
        Ok(file)
    }

    fn encode(&self, aad: &str, data: Vec<u8>) -> Result<Vec<u8>, EvidenceError> {
        match &self.secrets {
            None => Ok(data),
            Some(secrets) => secrets
                .seal(aad, &data)
                .map(String::into_bytes)
                .map_err(|_| EvidenceError::DigestMismatch),
        }
    }

    fn decode(&self, aad: &str, data: Vec<u8>) -> Result<Vec<u8>, EvidenceError> {
        match &self.secrets {
            None => Ok(data),
            Some(secrets) => {
                let sealed =
                    std::str::from_utf8(&data).map_err(|_| EvidenceError::DigestMismatch)?;
                secrets
                    .open(aad, sealed)
                    .map_err(|_| EvidenceError::DigestMismatch)
            }
        }
    }

    fn read_index(&self) -> Result<Index, EvidenceError> {
        let data = match read_file(&self.root.join("index.json")) {
            Ok(data) => data,
            Err(EvidenceError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
                for entry in fs::read_dir(self.root.join("blobs"))? {
                    if entry?.file_name().to_str().and_then(digest_name).is_some() {
                        return Err(EvidenceError::InvalidIndex);
                    }
                }
                return Ok(Index::new());
            }
            Err(e) => return Err(e),
        };
        // v1 was a plain uuid -> hash map, even in encrypted stores. accept
        // only exact v1 ids; a forged plaintext map must not alias v2 blobs.
        if data.starts_with(b"{") && !data.starts_with(b"{\"version\":") {
            let records: BTreeMap<Id, String> =
                serde_json::from_slice(&data).map_err(|_| EvidenceError::InvalidIndex)?;
            // the old writer always emitted a nonempty, ordered map. refuse
            // duplicate keys, incomplete maps and plaintext downgrades.
            if records.is_empty()
                || serde_json::to_vec(&records).map_err(|_| EvidenceError::InvalidIndex)? != data
            {
                return Err(EvidenceError::InvalidIndex);
            }
            let known: BTreeSet<_> = records.values().map(String::as_str).collect();
            for entry in fs::read_dir(self.root.join("blobs"))? {
                if let Some(digest) = entry?.file_name().to_str().and_then(digest_name)
                    && !known.contains(digest)
                {
                    return Err(EvidenceError::InvalidIndex);
                }
            }
            let mut index = Index::new();
            for (id, digest) in records {
                let item = self.read_blob(&digest)?;
                if item.id != id || item.source.is_some() {
                    return Err(EvidenceError::InvalidIndex);
                }
                index.insert(
                    id,
                    Record {
                        id,
                        digest,
                        captured_at: None,
                    },
                );
            }
            return Ok(index);
        }
        let data = self
            .decode(INDEX_AAD, data)
            .map_err(|_| EvidenceError::InvalidIndex)?;
        let document: Document =
            serde_json::from_slice(&data).map_err(|_| EvidenceError::InvalidIndex)?;
        if document.version != 2 {
            return Err(EvidenceError::InvalidIndex);
        }
        let mut index = Index::new();
        for record in document.records {
            if !valid_digest(&record.digest) || index.insert(record.id, record).is_some() {
                return Err(EvidenceError::InvalidIndex);
            }
        }
        Ok(index)
    }

    fn write_index(&self, index: &Index) -> Result<(), EvidenceError> {
        let document = Document {
            version: 2,
            records: index.values().cloned().collect(),
        };
        let bytes = serde_json::to_vec(&document).map_err(|_| EvidenceError::InvalidIndex)?;
        publish(
            &self.root.join("index.json"),
            &self.encode(INDEX_AAD, bytes)?,
            true,
        )
    }

    fn blob_path(&self, digest: &str) -> PathBuf {
        self.root.join("blobs").join(format!("{digest}.json"))
    }

    fn read_blob(&self, digest: &str) -> Result<Evidence, EvidenceError> {
        if !valid_digest(digest) {
            return Err(EvidenceError::DigestMismatch);
        }
        let bytes = read_file(&self.blob_path(digest))?;
        let bytes = self.decode(&format!("evidence.snapshot.v1.{digest}"), bytes)?;
        let evidence: Evidence =
            serde_json::from_slice(&bytes).map_err(|_| EvidenceError::DigestMismatch)?;
        if evidence.source.is_some() && self.secrets.is_none() {
            return Err(EvidenceError::SealingRequired);
        }
        if evidence.sha256 != digest || evidence_digest(&evidence) != digest {
            return Err(EvidenceError::DigestMismatch);
        }
        Ok(evidence)
    }

    fn validate_record(record: &Record, item: &Evidence) -> Result<(), EvidenceError> {
        if record.digest != item.sha256
            || (record.captured_at.is_none() && record.id != item.id)
            || ((item.source.is_some() || item.id == record.id)
                && record.captured_at.is_some_and(|at| at != item.captured_at))
        {
            return Err(EvidenceError::DigestMismatch);
        }
        Ok(())
    }

    fn resolve(&self, record: &Record) -> Result<Evidence, EvidenceError> {
        let mut item = self.read_blob(&record.digest)?;
        Self::validate_record(record, &item)?;
        item.id = record.id;
        if let Some(at) = record.captured_at {
            item.captured_at = at;
        }
        Ok(item)
    }

    pub fn put(&self, evidence: &Evidence) -> Result<PathBuf, EvidenceError> {
        self.put_batch(std::slice::from_ref(evidence))?;
        Ok(self.blob_path(&evidence.sha256))
    }

    /// validate the entire batch and any existing blobs before writing. publish
    /// one authenticated index for all ids after every blob is durable.
    pub fn put_batch(&self, batch: &[Evidence]) -> Result<(), EvidenceError> {
        if batch.is_empty() {
            return Ok(());
        }
        if batch.len() > MAX_BATCH_RECORDS
            || batch.iter().map(Evidence::capture_size).sum::<usize>() > MAX_BATCH_BYTES
        {
            return Err(EvidenceError::TooLarge);
        }
        if self.secrets.is_none() && batch.iter().any(|item| item.source.is_some()) {
            return Err(EvidenceError::SealingRequired);
        }
        let _lock = self.lock(true)?;
        let mut index = self.read_index()?;
        let indexed: BTreeSet<_> = index.values().map(|r| r.digest.clone()).collect();
        // migrate the complete validated v1 index before any new blobs can
        // appear; even a crash during publication leaves the old ids readable.
        if index.values().any(|record| record.captured_at.is_none()) {
            for record in index
                .values_mut()
                .filter(|record| record.captured_at.is_none())
            {
                record.captured_at = Some(self.resolve(record)?.captured_at);
            }
            self.write_index(&index)?;
        }
        let mut pending = BTreeMap::<&String, &Evidence>::new();
        let mut changed = false;
        for item in batch {
            let digest = &item.sha256;
            if !valid_digest(digest) || evidence_digest(item) != *digest {
                return Err(EvidenceError::DigestMismatch);
            }
            let record = Record {
                id: item.id,
                digest: digest.clone(),
                captured_at: Some(item.captured_at),
            };
            if let Some(old) = index.get(&item.id) {
                if old.digest != *digest || old.captured_at.is_some_and(|at| at != item.captured_at)
                {
                    return Err(EvidenceError::Conflict);
                }
            } else {
                index.insert(item.id, record);
                changed = true;
            }
            if let Some(previous) = pending.get(digest) {
                if previous.source != item.source {
                    return Err(EvidenceError::Conflict);
                }
                continue;
            }
            match self.read_blob(digest) {
                Ok(original) => {
                    if original.source != item.source
                        || (original.id == item.id && original.captured_at != item.captured_at)
                    {
                        return Err(EvidenceError::Conflict);
                    }
                }
                Err(EvidenceError::Io(e))
                    if e.kind() == io::ErrorKind::NotFound && !indexed.contains(digest) =>
                {
                    pending.insert(digest, item);
                }
                Err(e) => return Err(e),
            }
        }
        if !changed {
            return Ok(());
        }
        // distinguish an interrupted first publication from a lost index.
        if !self.root.join("index.json").try_exists()? {
            self.write_index(&Index::new())?;
        }
        for (digest, item) in pending {
            let bytes = serde_json::to_vec(item).map_err(|_| EvidenceError::DigestMismatch)?;
            let bytes = self.encode(&format!("evidence.snapshot.v1.{digest}"), bytes)?;
            publish(&self.blob_path(digest), &bytes, false)?;
        }
        self.write_index(&index)
    }

    /// compatibility lookup. integrity-sensitive paths use get_many_by_id,
    /// which distinguishes missing ids from corruption and checks each blob.
    pub fn digest_of(&self, id: Id) -> Option<String> {
        let _lock = self.lock(false).ok()?;
        self.read_index()
            .ok()?
            .get(&id)
            .map(|record| record.digest.clone())
    }

    pub fn get_by_id(&self, id: Id) -> Result<Evidence, EvidenceError> {
        let _lock = self.lock(false)?;
        self.resolve(self.read_index()?.get(&id).ok_or(EvidenceError::Missing)?)
    }

    pub fn get_many_by_id(&self, ids: &[Id]) -> Result<Vec<Evidence>, EvidenceError> {
        self.read_batch(ids, MAX_BATCH_BYTES)
    }

    fn read_batch(&self, ids: &[Id], mut remaining: usize) -> Result<Vec<Evidence>, EvidenceError> {
        if ids.len() > MAX_BATCH_RECORDS {
            return Err(EvidenceError::TooLarge);
        }
        let _lock = self.lock(false)?;
        let index = self.read_index()?;
        let mut items = Vec::with_capacity(ids.len());
        for id in ids {
            let item = self.resolve(index.get(id).ok_or(EvidenceError::Missing)?)?;
            remaining = remaining
                .checked_sub(item.capture_size())
                .ok_or(EvidenceError::TooLarge)?;
            items.push(item);
        }
        Ok(items)
    }

    /// reads the snapshot as first published. get_by_id resolves aliases.
    pub fn get(&self, digest: &str) -> Result<Evidence, EvidenceError> {
        let _lock = self.lock(false)?;
        self.read_blob(digest)
    }

    pub fn check(&self) -> Result<EvidenceAudit, EvidenceError> {
        self.inspect(None)
    }

    /// cleanup is explicit. indexed records are always roots, even if a
    /// workspace has not yet committed its references in another process.
    pub fn collect_unindexed(&self) -> Result<EvidenceAudit, EvidenceError> {
        self.inspect(Some(SystemTime::now()))
    }

    fn inspect(&self, collect_at: Option<SystemTime>) -> Result<EvidenceAudit, EvidenceError> {
        let _lock = self.lock(collect_at.is_some())?;
        let index = self.read_index()?;
        let mut groups = BTreeMap::<&str, Vec<&Record>>::new();
        for record in index.values() {
            groups.entry(&record.digest).or_default().push(record);
        }
        let mut report = EvidenceAudit {
            records: index.len(),
            snapshots: groups.len(),
            ..Default::default()
        };
        for (digest, records) in &groups {
            let item = self.read_blob(digest)?;
            for record in records {
                Self::validate_record(record, &item)?;
            }
        }
        let blobs = self.root.join("blobs");
        let mut expired = Vec::new();
        for directory in [&self.root, &blobs] {
            for entry in fs::read_dir(directory)? {
                let entry = entry?;
                let name = entry.file_name();
                let Some(name) = name.to_str() else { continue };
                if staging_name(name) {
                    report.staged += 1;
                } else if directory == &blobs
                    && let Some(digest) = digest_name(name)
                    && !groups.contains_key(digest)
                {
                    self.read_blob(digest)?;
                    report.unindexed += 1;
                } else {
                    continue;
                }
                let meta = entry.path().symlink_metadata()?;
                check_file(&meta)?;
                if let Some(now) = collect_at
                    && now
                        .duration_since(meta.modified()?)
                        .is_ok_and(|age| age >= GRACE)
                {
                    expired.push(entry.path());
                }
            }
        }
        if !expired.is_empty() {
            // v1 plaintext indexes cannot authorize destructive cleanup.
            if self.secrets.is_some()
                && !read_file(&self.root.join("index.json"))?.starts_with(b"enc:v1:")
            {
                return Err(EvidenceError::InvalidIndex);
            }
            for path in expired {
                check_file(&path.symlink_metadata()?)?;
                fs::remove_file(path)?;
                report.removed += 1;
            }
            sync_dir(&blobs)?;
            sync_dir(&self.root)?;
        }
        Ok(report)
    }
}
