#![forbid(unsafe_code)]
//! a portable archive of recorded traffic.
//!
//! the traffic of a home is sealed with the key of that home, so its files
//! cannot be read in another one. a har document travels, but it holds neither
//! the raw values of sensitive headers nor the labels that keep the trace of a
//! rewritten request, and it decodes bodies in a form of its own.
//!
//! an archive is a directory. `traffic.json` holds the manifest: every
//! exchange as it is stored, with its labels, and the raw values of its
//! headers. the bodies are written beside it in `blobs`, each under the hash
//! of its content, so that two exchanges with one body share one file and
//! nothing is expanded into the manifest. the files are plain on disk: they
//! hold what was recorded, and an operator keeps them where they keep the
//! home.
//!
//! on import an exchange that the home already holds is left as it is. a
//! repeated restore is safe after a failure, and nothing of a live home is
//! replaced by an older copy.

use crate::TrafficBook;
use crate::traffic::Exchange;
use acedia_core::Id;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// the only version of the manifest this build reads and writes.
pub const ARCHIVE_VERSION: u32 = 1;
/// the most exchanges one archive holds.
pub const MAX_ARCHIVE_ENTRIES: usize = 10_000;
/// the most bytes of bodies one archive holds.
pub const MAX_ARCHIVE_BYTES: u64 = 1 << 30;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArchiveOptions {
    pub max_entries: usize,
    pub max_total_bytes: u64,
}

impl ArchiveOptions {
    pub fn bounded() -> Self {
        Self {
            max_entries: MAX_ARCHIVE_ENTRIES,
            max_total_bytes: MAX_ARCHIVE_BYTES,
        }
    }
}

/// one exchange of an archive. the bodies are named by the hash of their
/// content and lie in `blobs`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ArchivedExchange {
    /// the exchange as the home stores it: the labels included, the
    /// sensitive headers masked.
    pub exchange: Exchange,
    /// the original header values of each side, as they were recorded.
    pub request_headers: Vec<(String, String)>,
    pub response_headers: Vec<(String, String)>,
    pub request_body: Option<String>,
    pub response_body: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TrafficArchive {
    pub version: u32,
    pub exchanges: Vec<ArchivedExchange>,
    /// every body of the archive, by the hash of its content, in order.
    pub blobs: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArchiveExport {
    pub exported: usize,
    pub total_matched: usize,
    pub total_bytes: u64,
    pub truncated: bool,
    pub truncated_reason: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArchiveImport {
    pub imported: usize,
    /// exchanges the home already holds. they are left as they are.
    pub skipped: usize,
    pub failed: usize,
    pub errors: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum ArchiveError {
    #[error("invalid traffic archive: {0}")]
    Invalid(String),
    #[error("traffic storage failed: {0}")]
    Traffic(#[from] crate::traffic::TrafficError),
    #[error("{0}")]
    Io(String),
}

fn io(error: std::io::Error) -> ArchiveError {
    ArchiveError::Io(error.to_string())
}

/// the host an exchange went to, in lower case, when its URL names one.
fn host_of(exchange: &Exchange) -> Option<String> {
    url::Url::parse(&exchange.url).ok().and_then(|url| {
        url.host_str()
            .map(|host| host.trim_matches(['[', ']']).to_lowercase())
    })
}

/// the hosts of an export: trimmed, in lower case, without the dot that marks
/// a name as fully qualified, without duplicates and in order, so that two
/// exports of the same hosts hold the same exchanges.
fn unique_hosts(hosts: &[String]) -> Vec<String> {
    let mut unique: Vec<String> = hosts
        .iter()
        .map(|host| host.trim().trim_end_matches('.').to_lowercase())
        .filter(|host| !host.is_empty())
        .collect();
    unique.sort();
    unique.dedup();
    unique
}

/// the hash of a body, as the name of its file.
fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn body_name(hash: &str) -> PathBuf {
    Path::new("blobs").join(format!("{hash}.bin"))
}

/// writes a file only its owner may read. elsewhere the default permissions
/// of the directory apply.
fn write_private(path: &Path, bytes: &[u8]) -> Result<(), ArchiveError> {
    std::fs::write(path, bytes).map_err(io)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(io)?;
    }
    Ok(())
}

impl TrafficBook {
    /// writes the recorded exchanges with exactly these hosts to `dir`.
    ///
    /// the exchanges are read under the one lock of the book, so each body,
    /// its headers and its record come from one point in time. they are
    /// written in order of time and arrival. the bodies are written by the
    /// hash of their content and shared between exchanges. each limit stops
    /// the export and is reported.
    pub fn export_archive(
        &self,
        hosts: &[String],
        task: Option<Id>,
        dir: &Path,
        options: ArchiveOptions,
    ) -> Result<ArchiveExport, ArchiveError> {
        let hosts = unique_hosts(hosts);
        if hosts.is_empty() {
            return Err(ArchiveError::Invalid(
                "name at least one host to export".to_owned(),
            ));
        }
        std::fs::create_dir_all(dir.join("blobs")).map_err(io)?;
        // the record of each exchange, its masked form, comes from the book.
        // the raw headers are opened beside it, under the same lock.
        let matched: Vec<Exchange> = {
            let mut matched: Vec<Exchange> = self.with_entries(|entries| {
                entries
                    .values()
                    .filter(|exchange| task.is_none_or(|task| exchange.task_id == Some(task)))
                    .filter(|exchange| host_of(exchange).is_some_and(|host| hosts.contains(&host)))
                    .cloned()
                    .collect::<Vec<_>>()
            });
            matched.sort_by(|left, right| {
                (left.created_at, left.sequence, left.id).cmp(&(
                    right.created_at,
                    right.sequence,
                    right.id,
                ))
            });
            matched
        };
        let mut export = ArchiveExport {
            total_matched: matched.len(),
            ..ArchiveExport::default()
        };
        let mut archive = TrafficArchive {
            version: ARCHIVE_VERSION,
            exchanges: Vec::new(),
            blobs: Vec::new(),
        };
        let mut blobs: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for mut exchange in matched {
            if archive.exchanges.len() >= options.max_entries {
                export.truncated = true;
                export.truncated_reason = "max_entries".to_owned();
                break;
            }
            let bytes =
                (exchange.request_body.bytes.len() + exchange.response_body.bytes.len()) as u64;
            if export.total_bytes + bytes > options.max_total_bytes {
                export.truncated = true;
                export.truncated_reason = "max_bytes".to_owned();
                break;
            }
            // the raw header values of each side. an exchange whose sealed
            // headers cannot be opened is exported with what its record holds.
            let request_headers = self
                .sealed_headers(exchange.id, "request")
                .unwrap_or_else(|_| exchange.request_headers.clone());
            let response_headers = self
                .sealed_headers(exchange.id, "response")
                .unwrap_or_else(|_| exchange.response_headers.clone());
            let request_body = (!exchange.request_body.bytes.is_empty()).then(|| {
                let hash = digest(&exchange.request_body.bytes);
                blobs.insert(
                    hash.clone(),
                    std::mem::take(&mut exchange.request_body.bytes),
                );
                hash
            });
            let response_body = (!exchange.response_body.bytes.is_empty()).then(|| {
                let hash = digest(&exchange.response_body.bytes);
                blobs.insert(
                    hash.clone(),
                    std::mem::take(&mut exchange.response_body.bytes),
                );
                hash
            });
            export.total_bytes += bytes;
            archive.exchanges.push(ArchivedExchange {
                exchange,
                request_headers,
                response_headers,
                request_body,
                response_body,
            });
        }
        export.exported = archive.exchanges.len();
        archive.blobs = blobs.keys().cloned().collect();
        for (hash, bytes) in &blobs {
            write_private(&dir.join(body_name(hash)), bytes)?;
        }
        let manifest = serde_json::to_vec_pretty(&archive)
            .map_err(|error| ArchiveError::Io(error.to_string()))?;
        write_private(&dir.join("traffic.json"), &manifest)?;
        Ok(export)
    }

    /// reads an archive and adds the exchanges the home does not hold yet.
    ///
    /// an exchange the home already holds is left as it is, whatever the
    /// archive holds: a repeated restore is safe, and nothing of a live home
    /// is replaced by an older copy. every body is checked against its hash
    /// before anything is stored, and a manifest of another version is
    /// refused. an exchange that cannot be stored is counted and named, and
    /// the others are still imported.
    pub fn import_archive(&self, dir: &Path) -> Result<ArchiveImport, ArchiveError> {
        let raw = match std::fs::read(dir.join("traffic.json")) {
            Ok(raw) => raw,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(ArchiveError::Invalid(
                    "the directory holds no traffic.json".to_owned(),
                ));
            }
            Err(error) => {
                return Err(ArchiveError::Invalid(error.to_string()));
            }
        };
        let archive: TrafficArchive = match serde_json::from_slice(&raw) {
            Ok(archive) => archive,
            Err(error) => {
                return Err(ArchiveError::Invalid(format!(
                    "the manifest is not a traffic archive: {error}"
                )));
            }
        };
        if archive.version != ARCHIVE_VERSION {
            return Err(ArchiveError::Invalid(format!(
                "unsupported traffic archive version {}",
                archive.version
            )));
        }
        // every body is read and checked before anything is stored.
        let mut bodies: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for hash in &archive.blobs {
            if hash.len() != 64
                || !hash
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            {
                return Err(ArchiveError::Invalid(format!(
                    "invalid archived traffic blob {hash:?}"
                )));
            }
            let bytes = std::fs::read(dir.join(body_name(hash))).map_err(|error| {
                ArchiveError::Invalid(format!("the body {hash} is missing: {error}"))
            })?;
            if digest(&bytes) != *hash {
                return Err(ArchiveError::Invalid(format!(
                    "traffic blob checksum mismatch: {hash}"
                )));
            }
            bodies.insert(hash.clone(), bytes);
        }
        let mut result = ArchiveImport::default();
        for archived in archive.exchanges {
            if self.contains(archived.exchange.id) {
                result.skipped += 1;
                continue;
            }
            let take = |hash: &Option<String>| -> Result<Vec<u8>, String> {
                match hash {
                    None => Ok(Vec::new()),
                    Some(hash) => bodies
                        .get(hash)
                        .cloned()
                        .ok_or_else(|| format!("the body {hash} of the archive is missing")),
                }
            };
            let imported = take(&archived.request_body).and_then(|request| {
                take(&archived.response_body).and_then(|response| {
                    self.insert_archived(archived.clone(), request, response)
                        .map_err(|error| error.to_string())
                })
            });
            match imported {
                Ok(()) => result.imported += 1,
                Err(reason) => {
                    result.failed += 1;
                    if result.errors.len() < 20 {
                        result.errors.push(reason);
                    }
                }
            }
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traffic::{CapturedBody, TrafficBook};
    use acedia_core::SecretBox;

    fn exchange(url: &str, body: &[u8], at: i64) -> Exchange {
        let mut exchange = Exchange {
            id: Id::new_v4(),
            task_id: None,
            session_id: None,
            source: "test".into(),
            created_at: 0,
            method: String::new(),
            url: String::new(),
            request_headers: Vec::new(),
            request_body: CapturedBody::new(Vec::new()),
            response_status: None,
            response_headers: Vec::new(),
            response_body: CapturedBody::new(Vec::new()),
            duration_ms: 0,
            parent_id: None,
            labels: BTreeMap::new(),
            sequence: 0,
        };
        exchange.method = "GET".into();
        exchange.url = url.into();
        exchange.created_at = at;
        exchange.request_headers = vec![("authorization".into(), "Bearer local-fixture".into())];
        exchange.response_status = Some(200);
        exchange.response_body = CapturedBody::new(body.to_vec());
        exchange
    }

    fn book(root: &Path, key: u8) -> TrafficBook {
        TrafficBook::new(root, SecretBox::new([key; 32])).unwrap()
    }

    #[test]
    fn an_archive_holds_whole_exchanges_and_travels_to_another_home() {
        let source_root = tempfile::tempdir().unwrap();
        let source = book(source_root.path(), 7);
        let first = source
            .insert(exchange("https://app.example.test/one", b"first body", 100))
            .unwrap();
        let second = source
            .insert(exchange("https://app.example.test/two", b"second body", 90))
            .unwrap();
        // a third exchange with the body of the first, on another host.
        let mut shared = exchange("https://other.example.test/x", b"first body", 80);
        shared
            .request_headers
            .push(("x-rewrite-proof".into(), "rewritten".into()));
        shared.labels.insert("rewrite_rules".into(), "3".to_owned());
        let third = source.insert(shared).unwrap();
        // a rewritten exchange carries its trace in its labels.
        source
            .set_labels(first, |labels| {
                labels.insert(
                    "rewrite_trace".into(),
                    "1: request header x-proof".to_owned(),
                );
            })
            .unwrap();

        let dir = source_root.path().join("archive");
        let export = source
            .export_archive(
                &["APP.example.test.".into(), " app.example.test ".into()],
                None,
                &dir,
                ArchiveOptions::bounded(),
            )
            .unwrap();
        assert_eq!((export.exported, export.total_matched), (2, 2));
        assert!(!export.truncated);
        // the manifest holds the exchanges in order of time, with their raw
        // headers and the names of their bodies. the shared body is one file.
        let manifest: TrafficArchive =
            serde_json::from_slice(&std::fs::read(dir.join("traffic.json")).unwrap()).unwrap();
        assert_eq!(manifest.version, ARCHIVE_VERSION);
        assert_eq!(manifest.exchanges.len(), 2);
        assert_eq!(manifest.exchanges[0].exchange.id, second);
        assert_eq!(manifest.exchanges[1].exchange.id, first);
        assert!(manifest.exchanges[0].exchange.request_body.bytes.is_empty());
        assert_eq!(manifest.blobs.len(), 2);
        for hash in &manifest.blobs {
            assert!(dir.join(body_name(hash)).is_file());
        }
        let raw = manifest.exchanges[1].request_headers.clone();
        assert!(raw.contains(&(
            "authorization".to_owned(),
            "Bearer local-fixture".to_owned()
        )));
        assert_eq!(
            manifest.exchanges[1].exchange.labels.get("rewrite_trace"),
            Some(&"1: request header x-proof".to_owned())
        );
        // the manifest is plain text with nothing expanded into it.
        let text = String::from_utf8(std::fs::read(dir.join("traffic.json")).unwrap()).unwrap();
        assert!(!text.contains("first body"));

        // another home, with another key, restores the archive. every
        // exchange is whole again: its raw headers can be opened and its
        // body is back.
        let target_root = tempfile::tempdir().unwrap();
        let target = book(target_root.path(), 9);
        let imported = target.import_archive(&dir).unwrap();
        assert_eq!(
            (imported.imported, imported.skipped, imported.failed),
            (2, 0, 0)
        );
        let restored = target.get(first).unwrap();
        assert_eq!(restored.url, "https://app.example.test/one");
        assert_eq!(restored.response_body.bytes, b"first body");
        assert_eq!(
            target.raw_request_headers(first).unwrap(),
            vec![(
                "authorization".to_owned(),
                "Bearer local-fixture".to_owned()
            )]
        );
        assert_eq!(
            restored.labels.get("rewrite_trace"),
            Some(&"1: request header x-proof".to_owned())
        );
        // the sensitive header is masked in the ordinary view of the restored
        // exchange, as it was in the source.
        assert_eq!(restored.request_headers[0].1, "[sealed]");
        // the exchange the host filter left out is not here.
        assert!(!target.contains(third));
        // a second restore changes nothing: the home already holds them.
        let again = target.import_archive(&dir).unwrap();
        assert_eq!((again.imported, again.skipped), (0, 2));
        // an exchange that is restored keeps its time and arrival order.
        assert_eq!(restored.created_at, 100);
        // and the book goes on numbering after it.
        let later = target
            .insert(exchange("https://later.example.test/", b"", 200))
            .unwrap();
        assert!(target.get(later).unwrap().sequence > restored.sequence);
    }

    #[test]
    fn a_home_keeps_what_it_holds_and_a_damaged_archive_is_refused() {
        let source_root = tempfile::tempdir().unwrap();
        let source = book(source_root.path(), 7);
        let id = source
            .insert(exchange(
                "https://app.example.test/keep",
                b"archived body",
                10,
            ))
            .unwrap();
        let dir = source_root.path().join("archive");
        source
            .export_archive(
                &["app.example.test".into()],
                None,
                &dir,
                ArchiveOptions::bounded(),
            )
            .unwrap();
        // the home already holds the exchange, with another body. the archive
        // does not replace it.
        let target_root = tempfile::tempdir().unwrap();
        let target = book(target_root.path(), 9);
        let mut mine = exchange("https://app.example.test/keep", b"my own body", 10);
        mine.id = id;
        target.insert(mine).unwrap();
        let imported = target.import_archive(&dir).unwrap();
        assert_eq!((imported.imported, imported.skipped), (0, 1));
        assert_eq!(target.get(id).unwrap().response_body.bytes, b"my own body");
        // the export of one host leaves the other hosts out.
        source
            .insert(exchange("https://elsewhere.example.test/", b"x", 20))
            .unwrap();
        let export = source
            .export_archive(
                &["elsewhere.example.test".into()],
                None,
                &dir,
                ArchiveOptions::bounded(),
            )
            .unwrap();
        assert_eq!(export.exported, 1);
        // a limit stops the export and is reported.
        let limited = source
            .export_archive(
                &["app.example.test".into(), "elsewhere.example.test".into()],
                None,
                &dir,
                ArchiveOptions {
                    max_entries: 1,
                    max_total_bytes: 1 << 20,
                },
            )
            .unwrap();
        assert_eq!(limited.exported, 1);
        assert!(limited.truncated);
        assert_eq!(limited.truncated_reason, "max_entries");
        // a manifest of another version, a damaged body and a missing body are refused.
        let manifest_path = dir.join("traffic.json");
        let mut manifest: TrafficArchive =
            serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
        manifest.version = 2;
        std::fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        let refused = target.import_archive(&dir).unwrap_err();
        assert!(
            refused
                .to_string()
                .contains("unsupported traffic archive version 2")
        );
        manifest.version = ARCHIVE_VERSION;
        std::fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        let hash = manifest.blobs[0].clone();
        std::fs::write(dir.join(body_name(&hash)), b"damaged").unwrap();
        let refused = target.import_archive(&dir).unwrap_err();
        assert!(refused.to_string().contains("checksum mismatch"));
        std::fs::remove_file(dir.join(body_name(&hash))).unwrap();
        let refused = target.import_archive(&dir).unwrap_err();
        assert!(refused.to_string().contains("is missing"));
        // a directory with no manifest is refused too.
        let empty = tempfile::tempdir().unwrap();
        let refused = target.import_archive(empty.path()).unwrap_err();
        assert!(refused.to_string().contains("no traffic.json"));
        // and no host names nothing.
        assert!(
            source
                .export_archive(&[" ".into()], None, &dir, ArchiveOptions::bounded())
                .is_err()
        );
    }
}
