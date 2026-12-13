#![forbid(unsafe_code)]

use crate::guard::SecretBox;
use crate::model::{Id, Workspace};
use parking_lot::Mutex;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::Arc;
use thiserror::Error;

const SCHEMA: &str = r#"
create table if not exists schema_migrations (
    version integer primary key,
    sha256 text not null,
    applied_at integer not null default (unixepoch())
) strict;
create table if not exists workspace_snapshots (
    id text primary key,
    revision integer not null,
    document text not null,
    updated_at integer not null
) strict;
create table if not exists audit_events (
    sequence integer primary key autoincrement,
    at integer not null,
    actor text not null,
    event text not null,
    payload text not null,
    previous_hash text not null,
    hash text not null unique
) strict;
create table if not exists sealed_values (
    namespace text not null,
    name text not null,
    ciphertext text not null,
    updated_at integer not null,
    primary key (namespace, name)
) strict;
create table if not exists key_value (
    namespace text not null,
    key text not null,
    document text not null,
    updated_at integer not null,
    primary key (namespace, key)
) strict;
create index if not exists audit_events_at on audit_events(at);
"#;

/// one row of the hash-chained audit trail.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub sequence: i64,
    pub at: i64,
    pub actor: String,
    pub event: String,
    pub payload: serde_json::Value,
}

/// migration 2: durable, append-only worker tool activity. inputs are stored
/// as the agent runtime redacted them; no sealed value is ever written here.
const MIGRATION_2: &str = r#"
create table if not exists tool_events (
    id text primary key,
    task_id text not null,
    intent_id text,
    worker text not null,
    sequence integer not null,
    tool text not null,
    input text not null,
    output text not null,
    success integer not null,
    created_at integer not null
) strict;
create index if not exists tool_events_task on tool_events(task_id, intent_id, sequence);
"#;

mod activity;
mod approvals;
pub use activity::{ActivityPage, ActivityRecovery, ActivitySummary, PageDirection};
pub use approvals::ApprovalChange;

const SUPPORTED_SCHEMA_VERSION: i64 = 3;

/// one recorded tool invocation; the shared worker trace is this sequence.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ToolEvent {
    pub id: Id,
    pub task_id: Id,
    pub intent_id: Option<Id>,
    pub worker: String,
    pub sequence: u64,
    pub tool: String,
    pub input: serde_json::Value,
    pub output: String,
    pub success: bool,
    pub created_at: i64,
}

#[derive(Debug, Error)]
pub enum StoreError {
    // sql diagnostics and malformed values can contain private payloads. keep
    // the typed cause for callers without interpolating it into display text.
    #[error("database operation failed")]
    Sql(#[from] rusqlite::Error),
    #[error("state encoding error")]
    Json(#[from] serde_json::Error),
    #[error("database migration is newer than this binary: {0}")]
    FutureMigration(i64),
    #[error("workspace protection requires the original key and an intact snapshot")]
    WorkspaceProtection,
    #[error("workspace changed since it was loaded; reopen before saving")]
    StaleWorkspace,
    #[error("approval history changed; reopen and review the request")]
    ApprovalConflict,
    #[error("tool activity requires the original key and intact records")]
    ActivityProtection,
    #[error("tool activity sequence exhausted")]
    SequenceExhausted,
    #[error("tool activity was queued for recovery")]
    ActivityQueued,
    #[error(
        "activity needs review; recover pending receipts and reopen the workspace before resuming"
    )]
    ActivityHold,
    #[error("the database did not publish the expected row")]
    Publication,
}

#[derive(Clone)]
pub struct Database {
    connection: Arc<Mutex<Connection>>,
    workspace_key: Option<SecretBox>,
}

// older readers must fail rather than opening an empty workspace. keep the
// revision in its original row and the authenticated document in sealed_values.
const PROTECTED: &str = "sealed:workspace:v1";
// Earlier schema-3 writers silently discard unknown finding fields. Once a
// report has been written, refuse those writers without migrating other homes.
const WITH_REPORTS: &str = "sealed:workspace:v2";
const WORKSPACES: &str = "workspace_snapshots";

fn workspace_aad(id: &str, revision: u64, marker: &str) -> String {
    let version = if marker == WITH_REPORTS { "v2" } else { "v1" };
    format!("workspace_snapshots.document.{version}.{revision}.{id}")
}

// A trigger can silently ignore a write instead of returning an error.
fn published(rows: usize) -> Result<(), StoreError> {
    if rows == 1 {
        Ok(())
    } else {
        Err(StoreError::Publication)
    }
}

impl Database {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let connection = Connection::open(path)?;
        connection.execute_batch(
            "pragma journal_mode=wal; pragma foreign_keys=on; pragma synchronous=normal; pragma busy_timeout=5000;",
        )?;
        Self::from_connection(connection)
    }

    pub fn in_memory() -> Result<Self, StoreError> {
        Self::from_connection(Connection::open_in_memory()?)
    }

    fn from_connection(mut connection: Connection) -> Result<Self, StoreError> {
        // Two processes may open the same home at startup. Inspect and migrate
        // under a single writer lock, including the schema version markers.
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(SCHEMA)?;
        let latest: i64 = tx.query_row(
            "select coalesce(max(version),0) from schema_migrations",
            [],
            |row| row.get(0),
        )?;
        if latest > SUPPORTED_SCHEMA_VERSION {
            return Err(StoreError::FutureMigration(latest));
        }
        for (version, sql) in [(1, SCHEMA), (2, MIGRATION_2), (3, activity::MIGRATION_3)] {
            if latest < version {
                if version != 1 {
                    tx.execute_batch(sql)?;
                }
                published(tx.execute(
                    "insert into schema_migrations(version, sha256) values(?1, ?2)",
                    params![version, format!("{:x}", Sha256::digest(sql.as_bytes()))],
                )?)?;
            }
        }
        tx.commit()?;
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
            workspace_key: None,
        })
    }

    pub fn with_workspace_key(mut self, key: SecretBox) -> Self {
        self.workspace_key = Some(key);
        self
    }

    pub fn requires_existing_key(&self) -> Result<bool, StoreError> {
        Self::protected_storage(&self.connection.lock())
    }

    fn protected_storage(connection: &Connection) -> Result<bool, StoreError> {
        Ok(connection.query_row(
            "select exists(select 1 from sealed_values) or exists(select 1 from workspace_snapshots where document in (?1,?2))
             or exists(select 1 from activity_outbox) or exists(select 1 from tool_events where sealed is not null)",
            [PROTECTED, WITH_REPORTS], |row| row.get(0),
        )?)
    }

    /// read the marker and ciphertext in the same sqlite snapshot. a missing
    /// half, a stale revision or a plaintext replacement is not a new workspace.
    fn read_workspace(
        &self,
        connection: &Connection,
        id: &str,
    ) -> Result<Option<(u64, Vec<u8>)>, StoreError> {
        let (revision, document, ciphertext): (Option<u64>, Option<String>, Option<String>) =
            connection.query_row(
                "select w.revision, w.document, s.ciphertext from (select ?1 as id) as wanted
             left join workspace_snapshots w on w.id=wanted.id
             left join sealed_values s on s.name=wanted.id and s.namespace=?2",
                params![id, WORKSPACES],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )?;
        match (revision, document, ciphertext) {
            (None, None, None) => Ok(None),
            (Some(rev), Some(doc), Some(sealed))
                if matches!(doc.as_str(), PROTECTED | WITH_REPORTS) =>
            {
                let key = self
                    .workspace_key
                    .as_ref()
                    .ok_or(StoreError::WorkspaceProtection)?;
                let bytes = key
                    .open(&workspace_aad(id, rev, &doc), &sealed)
                    .map_err(|_| StoreError::WorkspaceProtection)?;
                Ok(Some((rev, bytes)))
            }
            (Some(rev), Some(doc), None) if !doc.starts_with("sealed:") => {
                Ok(Some((rev, doc.into_bytes())))
            }
            _ => Err(StoreError::WorkspaceProtection),
        }
    }

    /// runtime saves protect the entire document, including free text copied
    /// into notes, quotes, node outputs and activity. the keyless compatibility
    /// path cannot publish findings or approvals, or replace a sealed document.
    pub fn save_workspace(&self, id: &str, workspace: &Workspace) -> Result<u64, StoreError> {
        self.publish_workspace(id, workspace, None, None, None)
    }

    /// The shared runtime must not overwrite a newer revision or publish the
    /// snapshot and lose its audit row. Revision zero means no row was loaded.
    pub fn save_workspace_at(
        &self,
        id: &str,
        workspace: &Workspace,
        expected: u64,
        actor: &str,
        event: &str,
    ) -> Result<u64, StoreError> {
        self.publish_workspace(id, workspace, Some((expected, actor, event)), None, None)
    }

    /// acknowledge the exact hold observed by the operator. a newer failure
    /// or any outstanding receipt prevents the transition to running.
    pub fn resume_workspace_at(
        &self,
        id: &str,
        workspace: &Workspace,
        expected: u64,
        task: Id,
        hold: Option<Id>,
    ) -> Result<u64, StoreError> {
        self.publish_workspace(
            id,
            workspace,
            Some((expected, "operator", "task_resumed")),
            Some((task, hold)),
            None,
        )
    }

    fn publish_workspace(
        &self,
        id: &str,
        workspace: &Workspace,
        audit: Option<(u64, &str, &str)>,
        resume: Option<(Id, Option<Id>)>,
        approval: Option<ApprovalChange>,
    ) -> Result<u64, StoreError> {
        if self.workspace_key.is_none()
            && (!workspace.findings.is_empty()
                || !workspace.approvals.is_empty()
                || audit.is_some())
        {
            return Err(StoreError::WorkspaceProtection);
        }
        let document = serde_json::to_string(workspace)?;
        let mut connection = self.connection.lock();
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let snapshot = self.read_workspace(&tx, id)?;
        let previous = snapshot.as_ref().map_or(0, |(rev, _)| *rev);
        if audit.is_some_and(|(expected, _, _)| previous != expected) {
            return Err(StoreError::StaleWorkspace);
        }
        approvals::check_history(
            snapshot.as_ref().map(|(_, bytes)| bytes.as_slice()),
            workspace,
            approval,
        )?;
        if let Some((task_id, hold)) = resume {
            let task = task_id.to_string();
            if let Some(token) = hold {
                published(tx.execute(
                    "delete from activity_holds where task_id=?1 and event_id=?2
                    and not exists(select 1 from activity_outbox where task_id=?1)",
                    params![task, token.to_string()],
                )?)
                .map_err(|_| StoreError::ActivityHold)?;
            }
            if tx.query_row(
                "select exists(select 1 from activity_holds where task_id=?1)
                or exists(select 1 from activity_outbox where task_id=?1)",
                [&task],
                |row| row.get::<_, bool>(0),
            )? {
                return Err(StoreError::ActivityHold);
            }
        }
        if audit.is_some() {
            let mut holds = tx.prepare("select task_id from activity_holds")?;
            let mut rows = holds.query([])?;
            while let Some(row) = rows.next()? {
                let task: Id = row
                    .get::<_, String>(0)?
                    .parse()
                    .map_err(|_| StoreError::ActivityProtection)?;
                if workspace
                    .tasks
                    .get(&task)
                    .is_some_and(|t| t.phase == crate::TaskPhase::Running)
                {
                    return Err(StoreError::ActivityHold);
                }
            }
        }
        let revision = previous
            .checked_add(1)
            .ok_or(StoreError::WorkspaceProtection)?;
        let stored = if let Some(key) = &self.workspace_key {
            let marker = if workspace.findings.values().any(|f| {
                !f.report.is_empty() || f.report_quotes.is_some() || f.report_evidence_version != 0
            }) {
                WITH_REPORTS
            } else {
                PROTECTED
            };
            let sealed = key
                .seal(&workspace_aad(id, revision, marker), document.as_bytes())
                .map_err(|_| StoreError::WorkspaceProtection)?;
            published(tx.execute(
                "insert into sealed_values(namespace, name, ciphertext, updated_at) values(?1, ?2, ?3, unixepoch())
                 on conflict(namespace, name) do update set ciphertext=excluded.ciphertext, updated_at=excluded.updated_at",
                params![WORKSPACES, id, sealed],
            )?)?;
            marker
        } else {
            &document
        };
        published(tx.execute(
            "insert into workspace_snapshots(id, revision, document, updated_at) values(?1, ?2, ?3, unixepoch())
             on conflict(id) do update set revision=excluded.revision, document=excluded.document, updated_at=excluded.updated_at",
            params![id, revision, stored],
        )?)?;
        if let Some(change) = approval {
            change.audit(&tx, id, workspace, revision)?;
        }
        if let Some((_, actor, event)) = audit {
            Self::append_audit(
                &tx,
                actor,
                event,
                &serde_json::json!({"workspace": id, "revision": revision}),
            )?;
        }
        tx.commit()?;
        Ok(revision)
    }

    /// Keep a second sqlite writer from replacing a checked snapshot during
    /// local publication. The callback must not reenter this database. No sql
    /// is written here; the file itself is not part of a sqlite transaction.
    pub fn with_current_workspace<T>(
        &self,
        id: &str,
        expected: u64,
        publish: impl FnOnce(&Workspace) -> T,
    ) -> Result<T, StoreError> {
        let mut connection = self.connection.lock();
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some((revision, document)) = self.read_workspace(&tx, id)? else {
            return Err(StoreError::StaleWorkspace);
        };
        if revision != expected {
            return Err(StoreError::StaleWorkspace);
        }
        if self.workspace_key.is_none()
            || !tx.query_row(
                "select exists(select 1 from workspace_snapshots where id=?1 and document in (?2,?3))",
                params![id, PROTECTED, WITH_REPORTS],
                |r| r.get::<_, bool>(0),
            )?
        {
            return Err(StoreError::WorkspaceProtection);
        }
        let saved: Workspace = serde_json::from_slice(&document)?;
        let result = publish(&saved);
        drop(tx);
        Ok(result)
    }

    pub fn check_workspace_revision(&self, id: &str, expected: u64) -> Result<(), StoreError> {
        let current = self
            .read_workspace(&self.connection.lock(), id)?
            .map_or(0, |(revision, _)| revision);
        if current == expected {
            Ok(())
        } else {
            Err(StoreError::StaleWorkspace)
        }
    }

    pub fn load_workspace_at(&self, id: &str) -> Result<Option<(u64, Workspace)>, StoreError> {
        self.read_workspace(&self.connection.lock(), id)?
            .map(|(rev, bytes)| Ok((rev, serde_json::from_slice(&bytes)?)))
            .transpose()
    }

    pub fn load_workspace(&self, id: &str) -> Result<Option<Workspace>, StoreError> {
        Ok(self.load_workspace_at(id)?.map(|(_, workspace)| workspace))
    }

    /// A desktop add must never replace a profile (including an endpoint or
    /// key reference added by another process). Publish the audit together.
    pub fn insert_profile(
        &self,
        id: &str,
        document: &serde_json::Value,
    ) -> Result<bool, StoreError> {
        let mut connection = self.connection.lock();
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let exists: bool = tx.query_row(
            "select exists(select 1 from key_value where namespace='llm_profiles' and key=?1 collate nocase)",
            [id], |row| row.get(0),
        )?;
        if exists {
            return Ok(false);
        }
        published(tx.execute(
            "insert into key_value(namespace,key,document,updated_at) values('llm_profiles',?1,?2,unixepoch())",
            params![id, serde_json::to_string(document)?],
        )?)?;
        Self::append_audit(
            &tx,
            "desktop",
            "profile_created",
            &serde_json::json!({"id":id}),
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// A desktop edit replaces only the row it has just re-read, so a change
    /// made by another process in between is not overwritten. `false` means
    /// the row is gone or differs from `expected`. the audit commits with it.
    pub fn replace_profile(
        &self,
        id: &str,
        expected: &serde_json::Value,
        document: &serde_json::Value,
    ) -> Result<bool, StoreError> {
        let mut connection = self.connection.lock();
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if Self::profile_row(&tx, id)? != Some(expected.clone()) {
            return Ok(false);
        }
        published(tx.execute(
            "update key_value set document=?2, updated_at=unixepoch() where namespace='llm_profiles' and key=?1 collate nocase",
            params![id, serde_json::to_string(document)?],
        )?)?;
        Self::append_audit(
            &tx,
            "desktop",
            "profile_changed",
            &serde_json::json!({"id":id}),
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// removes a profile the caller has just re-read. the audit commits with
    /// the removal, so a deleted profile never leaves no trace.
    pub fn delete_profile(
        &self,
        id: &str,
        expected: &serde_json::Value,
    ) -> Result<bool, StoreError> {
        let mut connection = self.connection.lock();
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if Self::profile_row(&tx, id)? != Some(expected.clone()) {
            return Ok(false);
        }
        published(tx.execute(
            "delete from key_value where namespace='llm_profiles' and key=?1 collate nocase",
            params![id],
        )?)?;
        Self::append_audit(
            &tx,
            "desktop",
            "profile_removed",
            &serde_json::json!({"id":id}),
        )?;
        tx.commit()?;
        Ok(true)
    }

    fn profile_row(
        tx: &rusqlite::Transaction<'_>,
        id: &str,
    ) -> Result<Option<serde_json::Value>, StoreError> {
        let current: Option<String> = tx
            .query_row(
                "select document from key_value where namespace='llm_profiles' and key=?1 collate nocase",
                params![id],
                |row| row.get(0),
            )
            .optional()?;
        current
            .map(|document| serde_json::from_str(&document))
            .transpose()
            .map_err(Into::into)
    }

    pub fn put_json(
        &self,
        namespace: &str,
        key: &str,
        value: &serde_json::Value,
    ) -> Result<(), StoreError> {
        let connection = self.connection.lock();
        connection.execute(
            "insert into key_value(namespace, key, document, updated_at) values(?1, ?2, ?3, unixepoch())
             on conflict(namespace, key) do update set document=excluded.document, updated_at=excluded.updated_at",
            params![namespace, key, serde_json::to_string(value)?],
        )?;
        Ok(())
    }

    pub fn list_json(
        &self,
        namespace: &str,
    ) -> Result<Vec<(String, serde_json::Value)>, StoreError> {
        let connection = self.connection.lock();
        let mut statement = connection
            .prepare("select key, document from key_value where namespace=?1 order by key")?;
        let rows = statement.query_map([namespace], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut entries = Vec::new();
        for row in rows {
            let (key, document) = row?;
            entries.push((key, serde_json::from_str(&document)?));
        }
        Ok(entries)
    }

    /// removes one stored row. a missing key is not an error.
    pub fn remove_json(&self, namespace: &str, key: &str) -> Result<(), StoreError> {
        let connection = self.connection.lock();
        connection.execute(
            "delete from key_value where namespace=?1 and key=?2",
            params![namespace, key],
        )?;
        Ok(())
    }

    pub fn get_json(
        &self,
        namespace: &str,
        key: &str,
    ) -> Result<Option<serde_json::Value>, StoreError> {
        let connection = self.connection.lock();
        let document: Option<String> = connection
            .query_row(
                "select document from key_value where namespace=?1 and key=?2",
                params![namespace, key],
                |row| row.get(0),
            )
            .optional()?;
        document
            .map(|value| serde_json::from_str(&value).map_err(StoreError::from))
            .transpose()
    }

    pub fn seal(&self, namespace: &str, name: &str, ciphertext: &str) -> Result<(), StoreError> {
        let connection = self.connection.lock();
        connection.execute(
            "insert into sealed_values(namespace, name, ciphertext, updated_at) values(?1, ?2, ?3, unixepoch())
             on conflict(namespace, name) do update set ciphertext=excluded.ciphertext, updated_at=excluded.updated_at",
            params![namespace, name, ciphertext],
        )?;
        Ok(())
    }

    pub fn unseal(&self, namespace: &str, name: &str) -> Result<Option<String>, StoreError> {
        let connection = self.connection.lock();
        Ok(connection
            .query_row(
                "select ciphertext from sealed_values where namespace=?1 and name=?2",
                params![namespace, name],
                |row| row.get(0),
            )
            .optional()?)
    }

    pub fn delete_sealed(&self, namespace: &str, name: &str) -> Result<(), StoreError> {
        let connection = self.connection.lock();
        connection.execute(
            "delete from sealed_values where namespace=?1 and name=?2",
            params![namespace, name],
        )?;
        Ok(())
    }

    // tool event storage and replay live in store::activity.

    /// the names of sealed values in a namespace; ciphertext is never returned.
    pub fn sealed_names(&self, namespace: &str) -> Result<Vec<String>, StoreError> {
        let connection = self.connection.lock();
        let mut statement = connection
            .prepare("select name from sealed_values where namespace=?1 order by name")?;
        let rows = statement.query_map([namespace], |row| row.get::<_, String>(0))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// the newest audit rows first, at most `limit` of them.
    pub fn audit_events(&self, limit: Option<usize>) -> Result<Vec<AuditRecord>, StoreError> {
        let connection = self.connection.lock();
        let mut statement = connection.prepare(
            "select sequence, at, actor, event, payload from audit_events
             order by sequence desc limit ?1",
        )?;
        let rows = statement.query_map([limit.unwrap_or(200)], |row| {
            Ok(AuditRecord {
                sequence: row.get(0)?,
                at: row.get(1)?,
                actor: row.get(2)?,
                event: row.get(3)?,
                payload: serde_json::from_str(&row.get::<_, String>(4)?).map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        4,
                        rusqlite::types::Type::Text,
                        Box::new(error),
                    )
                })?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn audit(
        &self,
        actor: &str,
        event: &str,
        payload: &serde_json::Value,
    ) -> Result<String, StoreError> {
        let mut connection = self.connection.lock();
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let hash = Self::append_audit(&tx, actor, event, payload)?;
        tx.commit()?;
        Ok(hash)
    }

    // always called under an immediate writer transaction, including for
    // standalone audits: a second connection must not fork the chain.
    fn append_audit(
        connection: &Connection,
        actor: &str,
        event: &str,
        payload: &serde_json::Value,
    ) -> Result<String, StoreError> {
        let previous: String = connection
            .query_row(
                "select hash from audit_events order by sequence desc limit 1",
                [],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or_else(|| "0".repeat(64));
        let at = crate::model::now();
        let payload = serde_json::to_string(payload)?;
        let mut hasher = Sha256::new();
        hasher.update(previous.as_bytes());
        hasher.update(at.to_le_bytes());
        hasher.update(actor.as_bytes());
        hasher.update(event.as_bytes());
        hasher.update(payload.as_bytes());
        let hash = format!("{:x}", hasher.finalize());
        published(connection.execute(
            "insert into audit_events(at, actor, event, payload, previous_hash, hash) values(?1, ?2, ?3, ?4, ?5, ?6)",
            params![at, actor, event, payload, previous, hash],
        )?)?;
        Ok(hash)
    }

    pub fn verify_audit(&self) -> Result<bool, StoreError> {
        let connection = self.connection.lock();
        let mut statement = connection.prepare("select at, actor, event, payload, previous_hash, hash from audit_events order by sequence")?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
            ))
        })?;
        let mut previous = "0".repeat(64);
        for row in rows {
            let (at, actor, event, payload, recorded_previous, hash) = row?;
            if recorded_previous != previous {
                return Ok(false);
            }
            let mut hasher = Sha256::new();
            hasher.update(previous.as_bytes());
            hasher.update(at.to_le_bytes());
            hasher.update(actor.as_bytes());
            hasher.update(event.as_bytes());
            hasher.update(payload.as_bytes());
            if format!("{:x}", hasher.finalize()) != hash {
                return Ok(false);
            }
            previous = hash;
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn workspace_round_trip_increments_revision() {
        let db = Database::in_memory().unwrap();
        let workspace = Workspace::demo();
        assert_eq!(db.save_workspace("local", &workspace).unwrap(), 1);
        assert_eq!(db.save_workspace("local", &workspace).unwrap(), 2);
        let restored = db.load_workspace("local").unwrap().unwrap();
        assert_eq!(restored.tasks.len(), workspace.tasks.len());
        assert_eq!(restored.edges.len(), workspace.edges.len());
    }

    #[test]
    fn publication_requires_a_current_authenticated_revision_and_excludes_another_writer() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("fixture.db");
        let db = Database::open(&path).unwrap();
        let keyed = db.clone().with_workspace_key(SecretBox::new([1; 32]));
        let wrong = db.clone().with_workspace_key(SecretBox::new([2; 32]));
        let ws = Workspace::demo();
        let denied = |db: &Database, version| {
            assert!(
                db.with_current_workspace("local", version, |_| panic!("unexpected publication"))
                    .is_err()
            );
        };
        denied(&keyed, 0);
        db.save_workspace("local", &ws).unwrap();
        denied(&keyed, 1);
        keyed
            .save_workspace_at("local", &ws, 1, "operator", "fixture")
            .unwrap();
        denied(&keyed, 1);
        denied(&wrong, 2);
        denied(&db, 2);
        let mut other = Connection::open(path).unwrap();
        other.busy_timeout(std::time::Duration::ZERO).unwrap();
        keyed
            .with_current_workspace("local", 2, |saved| {
                assert_eq!(saved.tasks, ws.tasks);
                let conflict = other
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .unwrap_err();
                assert_eq!(
                    conflict.sqlite_error_code(),
                    Some(rusqlite::ErrorCode::DatabaseBusy)
                );
            })
            .unwrap();
        other
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap()
            .rollback()
            .unwrap();
        assert_eq!(keyed.audit_events(None).unwrap().len(), 1);
        keyed.seal(WORKSPACES, "local", "bad").unwrap();
        denied(&keyed, 2);
    }

    #[test]
    fn protected_workspace_imports_legacy_json_and_refuses_wrong_key_or_downgrade() {
        let db = Database::in_memory().unwrap();
        let workspace = Workspace::demo();
        db.save_workspace("fixture", &workspace).unwrap();
        assert!(!db.requires_existing_key().unwrap());
        let keyed = db.clone().with_workspace_key(SecretBox::new([1; 32]));
        let old = keyed.load_workspace("fixture").unwrap().unwrap();
        assert_eq!(old.tasks, workspace.tasks);
        assert!(!db.requires_existing_key().unwrap());
        assert_eq!(keyed.save_workspace("fixture", &old).unwrap(), 2);
        assert!(db.requires_existing_key().unwrap());
        let wrong = db.clone().with_workspace_key(SecretBox::new([2; 32]));
        for reader in [&db, &wrong] {
            assert!(matches!(
                reader.load_workspace("fixture"),
                Err(StoreError::WorkspaceProtection)
            ));
            assert!(matches!(
                reader.save_workspace("fixture", &old),
                Err(StoreError::WorkspaceProtection)
            ));
        }
        assert_eq!(
            keyed.load_workspace("fixture").unwrap().unwrap().tasks,
            workspace.tasks
        );
        let sealed = db.unseal(WORKSPACES, "fixture").unwrap().unwrap();
        assert!(sealed.starts_with("enc:v1:"));
        keyed.save_workspace("second", &workspace).unwrap();
        keyed.save_workspace("second", &workspace).unwrap();
        db.seal(WORKSPACES, "second", &sealed).unwrap();
        assert!(matches!(
            keyed.load_workspace("second"),
            Err(StoreError::WorkspaceProtection)
        ));
        assert_eq!(keyed.save_workspace("fixture", &old).unwrap(), 3);
        db.seal(WORKSPACES, "fixture", &sealed).unwrap();
        assert!(matches!(
            keyed.load_workspace("fixture"),
            Err(StoreError::WorkspaceProtection)
        ));
        db.connection
            .lock()
            .execute(
                "update workspace_snapshots set document=?1 where id='fixture'",
                [serde_json::to_string(&workspace).unwrap()],
            )
            .unwrap();
        assert!(matches!(
            keyed.load_workspace("fixture"),
            Err(StoreError::WorkspaceProtection)
        ));
        db.connection
            .lock()
            .execute("delete from workspace_snapshots where id='fixture'", [])
            .unwrap();
        assert!(matches!(
            keyed.load_workspace("fixture"),
            Err(StoreError::WorkspaceProtection)
        ));
    }

    #[test]
    fn report_format_is_authenticated_and_v1_readers_cannot_discard_report_fields() {
        let key = SecretBox::new([2; 32]);
        let db = Database::in_memory()
            .unwrap()
            .with_workspace_key(key.clone());
        let mut ws = Workspace::demo();
        let id = Id::new_v4();
        let task = *ws.tasks.keys().next().unwrap();
        let finding = serde_json::from_value(json!({
            "id":id,"node_id":Id::new_v4(),"task_id":task,"title":"local","class":"test",
            "severity":"info","confidence":0.5,"poe":0,"status":"suspected","verification_note":"",
            "asset_ids":[],"evidence_ids":[],"quotes":[],"original_evidence_preserved":true
        }))
        .unwrap();
        ws.findings.insert(id, finding);
        let marker = || {
            db.connection
                .lock()
                .query_row(
                    "select document from workspace_snapshots where id='local'",
                    [],
                    |r| r.get::<_, String>(0),
                )
                .unwrap()
        };
        db.save_workspace("local", &ws).unwrap();
        assert_eq!(marker(), PROTECTED);
        let row = ws.findings.get_mut(&id).unwrap();
        row.report = "local markdown".into();
        row.report_quotes = Some(vec![]);
        db.save_workspace("local", &ws).unwrap();
        assert_eq!(marker(), WITH_REPORTS);
        let sealed = db.unseal(WORKSPACES, "local").unwrap().unwrap();
        assert!(
            key.open("workspace_snapshots.document.v1.2.local", &sealed)
                .is_err()
        );
        db.with_current_workspace("local", 2, |saved| assert_eq!(saved.findings, ws.findings))
            .unwrap();
        ws.findings.get_mut(&id).unwrap().report.clear();
        db.save_workspace("local", &ws).unwrap();
        assert_eq!(marker(), WITH_REPORTS);
        db.connection
            .lock()
            .execute("update workspace_snapshots set document=?1", [PROTECTED])
            .unwrap();
        assert!(matches!(
            db.load_workspace("local"),
            Err(StoreError::WorkspaceProtection)
        ));
        assert!(matches!(
            db.save_workspace("local", &ws),
            Err(StoreError::WorkspaceProtection)
        ));
        db.connection
            .lock()
            .execute("update workspace_snapshots set document=?1", [WITH_REPORTS])
            .unwrap();
        db.connection
            .lock()
            .execute("delete from sealed_values", [])
            .unwrap();
        assert!(db.requires_existing_key().unwrap());
        assert!(matches!(
            db.load_workspace("local"),
            Err(StoreError::WorkspaceProtection)
        ));
    }

    #[test]
    fn failed_workspace_publication_preserves_the_previous_sealed_revision() {
        let db = Database::in_memory()
            .unwrap()
            .with_workspace_key(SecretBox::generate());
        let workspace = Workspace::demo();
        db.save_workspace("fixture", &workspace).unwrap();
        let before = db.unseal(WORKSPACES, "fixture").unwrap().unwrap();
        db.connection.lock().execute_batch("create trigger fail_update before update on workspace_snapshots begin select raise(abort, 'fixture failure'); end;").unwrap();
        assert!(db.save_workspace("fixture", &Workspace::default()).is_err());
        assert_eq!(db.unseal(WORKSPACES, "fixture").unwrap().unwrap(), before);
        assert_eq!(
            db.load_workspace("fixture").unwrap().unwrap().tasks,
            workspace.tasks
        );
        db.connection
            .lock()
            .execute("delete from sealed_values where namespace=?1", [WORKSPACES])
            .unwrap();
        assert!(db.requires_existing_key().unwrap());
        assert!(matches!(
            db.load_workspace("fixture"),
            Err(StoreError::WorkspaceProtection)
        ));
    }

    #[test]
    fn tool_events_are_durable_and_filter_by_intent() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.db");
        let db = Database::open(&path).unwrap();
        let task = Id::new_v4();
        let intent = Id::new_v4();
        for (sequence, intent_id) in [(1, Some(intent)), (2, None)] {
            db.record_tool_event(&ToolEvent {
                id: Id::new_v4(),
                task_id: task,
                intent_id,
                worker: "worker-0".into(),
                sequence,
                tool: "list_goals".into(),
                input: serde_json::json!({}),
                output: "[]".into(),
                success: true,
                created_at: sequence as i64,
            })
            .unwrap();
        }
        // reopening applies no further migration and keeps the recorded rows.
        drop(db);
        let db = Database::open(&path).unwrap();
        assert_eq!(db.tool_events(task, None).unwrap().len(), 2);
        let trace = db.tool_events(task, Some(intent)).unwrap();
        assert_eq!(trace.len(), 1);
        assert_eq!(trace[0].sequence, 1);
        assert!(
            Database::in_memory()
                .unwrap()
                .tool_events(task, None)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn audit_is_hash_chained() {
        let db = Database::in_memory().unwrap();
        db.audit("operator", "scope", &json!({"allow": "localhost"}))
            .unwrap();
        db.audit("system", "fact", &json!({"id": 1})).unwrap();
        assert!(db.verify_audit().unwrap());
    }

    #[test]
    fn encrypted_values_are_not_plaintext() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.db");
        let db = Database::open(&path).unwrap();
        db.seal("llm", "lore", "enc:v1:nonce:ciphertext").unwrap();
        db.put_json("settings", "noise", &json!("quiet")).unwrap();
        drop(db);
        let raw = String::from_utf8_lossy(&std::fs::read(&path).unwrap()).into_owned();
        assert!(!raw.contains("localhost-password"));
        let db = Database::open(path).unwrap();
        assert_eq!(
            db.unseal("llm", "lore").unwrap().as_deref(),
            Some("enc:v1:nonce:ciphertext")
        );
        assert_eq!(
            db.get_json("settings", "noise").unwrap(),
            Some(json!("quiet"))
        );
    }
}
