#![forbid(unsafe_code)]
//! durable tool receipts. worker sequence is reserved even on deferral;
//! cursor is assigned only on publication, so late recovery is visible to a
//! reader that already saw a later sequence. replay never invokes a handler.

use super::{Database, Id, SecretBox, StoreError, ToolEvent, published};
use rusqlite::{Connection, OptionalExtension, Row, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::json;

mod history;
pub use history::{ActivityPage, ActivitySummary, PageDirection};
#[cfg(test)]
mod tests;

// v2 may already have duplicate worker sequences: never renumber or discard
// those rows. backfill the stable cursor in original sqlite insertion order.
pub(super) const MIGRATION_3: &str = r#"
alter table tool_events add column sealed text;
create index tool_events_worker on tool_events(task_id, worker, sequence desc, created_at desc, id desc);
create table activity_log (
    cursor integer primary key autoincrement,
    task_id text not null,
    event_id text not null unique references tool_events(id),
    protected integer not null default 0 check(protected in (0,1))
) strict;
create index activity_log_task on activity_log(task_id, cursor);
insert into activity_log(task_id,event_id) select task_id,id from tool_events order by rowid;
create table activity_outbox (
    ticket integer primary key autoincrement,
    event_id text not null unique,
    task_id text not null,
    worker text not null,
    sequence integer not null check(sequence > 0),
    sealed text not null,
    attempts integer not null default 0 check(attempts between 0 and 5),
    unique(task_id, worker, sequence)
) strict;
create index activity_pending on activity_outbox(task_id, ticket);
create table activity_holds (
    task_id text primary key,
    event_id text not null
) strict;
"#;

const MARKER: &str = "sealed:activity:v1";
const MAX_ATTEMPTS: u32 = 5;

// authenticate the database key before changing any queue state. a different
// key would otherwise look like a whole queue of individually damaged rows.
fn activity_key(
    connection: &Connection,
    key: &SecretBox,
    initialize: bool,
) -> Result<(), StoreError> {
    let check: Option<String> = connection
        .query_row(
            "select ciphertext from sealed_values where namespace='activity' and name='key_check'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(check) = check {
        if key
            .open(MARKER, &check)
            .is_ok_and(|bytes| bytes == MARKER.as_bytes())
        {
            return Ok(());
        }
        return Err(StoreError::ActivityProtection);
    }
    let protected: bool = connection.query_row(
        "select exists(select 1 from activity_log where protected=1) or exists(select 1 from activity_outbox)",
        [], |row| row.get(0),
    )?;
    if protected {
        return Err(StoreError::ActivityProtection);
    }
    if initialize {
        let check = key
            .seal(MARKER, MARKER.as_bytes())
            .map_err(|_| StoreError::ActivityProtection)?;
        published(connection.execute("insert into sealed_values(namespace,name,ciphertext,updated_at) values('activity','key_check',?1,unixepoch())", [check])?)?;
    }
    Ok(())
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ActivityRecovery {
    pub recovered: usize,
    pub pending: usize,
    pub quarantined: usize,
}

#[derive(Serialize, Deserialize)]
struct Receipt {
    event: ToolEvent,
    actor: String,
    duration_ms: u64,
}

fn aad(task: Id, event: Id) -> String {
    format!("tool_events.v1.{task}.{event}")
}

fn decode(key: &SecretBox, task: Id, id: Id, sealed: &str) -> Result<Receipt, StoreError> {
    let raw = key
        .open(&aad(task, id), sealed)
        .map_err(|_| StoreError::ActivityProtection)?;
    let receipt: Receipt =
        serde_json::from_slice(&raw).map_err(|_| StoreError::ActivityProtection)?;
    if receipt.event.task_id != task || receipt.event.id != id {
        return Err(StoreError::ActivityProtection);
    }
    Ok(receipt)
}

fn reserve(connection: &Connection, event: &ToolEvent) -> Result<u64, StoreError> {
    let duplicate: bool = connection.query_row(
        "select exists(select 1 from tool_events where id=?1) or exists(select 1 from activity_outbox where event_id=?1)",
        [event.id.to_string()], |row| row.get(0),
    )?;
    if duplicate {
        return Err(StoreError::Publication);
    }
    let previous: i64 = connection.query_row(
        "select max(coalesce((select max(sequence) from tool_events where task_id=?1 and worker=?2),0),
                    coalesce((select max(sequence) from activity_outbox where task_id=?1 and worker=?2),0))",
        params![event.task_id.to_string(), event.worker], |row| row.get(0),
    )?;
    Ok(previous
        .checked_add(1)
        .ok_or(StoreError::SequenceExhausted)? as u64)
}

fn insert_event(
    connection: &Connection,
    event: &ToolEvent,
    sealed: Option<&str>,
) -> Result<i64, StoreError> {
    let task = event.task_id.to_string();
    let id = event.id.to_string();
    let (input, output) = if sealed.is_some() {
        (MARKER.to_owned(), "")
    } else {
        (serde_json::to_string(&event.input)?, event.output.as_str())
    };
    published(connection.execute(
        "insert into tool_events(id, task_id, intent_id, worker, sequence, tool, input, output, success, created_at, sealed)
         values(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![id, task, event.intent_id.map(|intent| intent.to_string()), event.worker, event.sequence, event.tool,
            input, output, event.success, event.created_at, sealed],
    )?)?;
    published(connection.execute(
        "insert into activity_log(task_id,event_id,protected) values(?1,?2,?3)",
        params![task, id, sealed.is_some()],
    )?)?;
    Ok(connection.last_insert_rowid())
}

fn publish(
    connection: &Connection,
    receipt: &Receipt,
    sealed: &str,
    recovered: bool,
) -> Result<(), StoreError> {
    let event = &receipt.event;
    let cursor = insert_event(connection, event, Some(sealed))?;
    Database::append_audit(
        connection,
        &receipt.actor,
        if event.success {
            "tool_call"
        } else {
            "tool_error"
        },
        &json!({"task_id":event.task_id, "intent_id":event.intent_id, "event_id":event.id,
            "sequence":event.sequence, "cursor":cursor, "tool":event.tool, "ok":event.success,
            "duration_ms":receipt.duration_ms, "recovered":recovered}),
    )?;
    Ok(())
}

impl Database {
    /// compatibility import for pre-numbered, unprotected history only. the
    /// runtime uses append_tool_event and never takes a caller's sequence.
    pub fn record_tool_event(&self, event: &ToolEvent) -> Result<(), StoreError> {
        if self.workspace_key.is_some() {
            return Err(StoreError::ActivityProtection);
        }
        let mut connection = self.connection.lock();
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // a second, keyless connection must not bypass a protected home.
        if Self::protected_storage(&tx)? {
            return Err(StoreError::ActivityProtection);
        }
        if event.sequence < reserve(&tx, event)? {
            return Err(StoreError::Publication);
        }
        insert_event(&tx, event, None)?;
        tx.commit()?;
        Ok(())
    }

    /// seal once. a failed insert or audit rolls back the entire publication
    /// before the same writer can reserve the number in the outbox instead.
    pub fn append_tool_event(
        &self,
        mut event: ToolEvent,
        actor: &str,
        duration_ms: u64,
    ) -> Result<u64, StoreError> {
        let key = self
            .workspace_key
            .as_ref()
            .ok_or(StoreError::ActivityProtection)?;
        let mut connection = self.connection.lock();
        let mut tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        activity_key(&tx, key, true)?;
        event.sequence = reserve(&tx, &event)?;
        let receipt = Receipt {
            event,
            actor: actor.to_owned(),
            duration_ms,
        };
        let event = &receipt.event;
        let sealed = key
            .seal(
                &aad(event.task_id, event.id),
                &serde_json::to_vec(&receipt)?,
            )
            .map_err(|_| StoreError::ActivityProtection)?;
        let attempt = tx.savepoint()?;
        if publish(&attempt, &receipt, &sealed, false).is_ok() {
            attempt.commit()?;
            tx.commit()?;
            return Ok(event.sequence);
        }
        attempt.finish()?;
        let task = event.task_id.to_string();
        let id = event.id.to_string();
        published(tx.execute(
            "insert into activity_outbox(event_id,task_id,worker,sequence,sealed) values(?1,?2,?3,?4,?5)",
            params![id, task, event.worker, event.sequence, sealed],
        )?)?;
        // even if the workspace save subsequently fails, a restart must not
        // silently resume the task whose handler may already have run.
        published(tx.execute(
            "insert into activity_holds(task_id,event_id) values(?1,?2)
            on conflict(task_id) do update set event_id=excluded.event_id",
            params![task, id],
        )?)?;
        tx.commit()?;
        Err(StoreError::ActivityQueued)
    }

    pub fn activity_hold(&self, task_id: Id) -> Result<Option<Id>, StoreError> {
        let value: Option<String> = self
            .connection
            .lock()
            .query_row(
                "select event_id from activity_holds where task_id=?1",
                [task_id.to_string()],
                |row| row.get(0),
            )
            .optional()?;
        value
            .map(|s| s.parse().map_err(|_| StoreError::ActivityProtection))
            .transpose()
    }

    /// restore in ticket order, at most once per ticket per flush. exhausted
    /// or unreadable rows are quarantined instead of destroying evidence.
    pub fn flush_activity(&self, task_id: Id) -> Result<ActivityRecovery, StoreError> {
        let key = self
            .workspace_key
            .as_ref()
            .ok_or(StoreError::ActivityProtection)?;
        let task = task_id.to_string();
        let mut connection = self.connection.lock();
        let last: i64 = connection.query_row(
            "select coalesce(max(ticket),0) from activity_outbox where task_id=?1 and attempts<?2",
            params![task, MAX_ATTEMPTS],
            |row| row.get(0),
        )?;
        if last > 0 {
            activity_key(&connection, key, false)?;
        }
        let mut cursor = 0;
        let mut recovered = 0;
        while cursor < last {
            let mut tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let Some(item) = tx.query_row(
                "select ticket,event_id,worker,sequence,sealed,attempts from activity_outbox
                 where task_id=?1 and ticket>?2 and ticket<=?3 and attempts<?4 order by ticket limit 1",
                params![task,cursor,last,MAX_ATTEMPTS], Queued::read,
            ).optional()? else { break; };
            cursor = item.ticket;
            let attempts = match item.open(key, task_id) {
                Ok(receipt) => {
                    let attempt = tx.savepoint()?;
                    if publish(&attempt, &receipt, &item.sealed, true).is_ok() {
                        attempt.commit()?;
                        published(
                            tx.execute("delete from activity_outbox where ticket=?1", [cursor])?,
                        )?;
                        tx.commit()?;
                        recovered += 1;
                        continue;
                    }
                    attempt.finish()?;
                    item.attempts + 1
                }
                Err(_) => MAX_ATTEMPTS,
            };
            published(tx.execute(
                "update activity_outbox set attempts=?1 where ticket=?2",
                params![attempts, cursor],
            )?)?;
            tx.commit()?;
        }
        recovery_status(&connection, &task, recovered)
    }
}

fn recovery_status(
    connection: &Connection,
    task: &str,
    recovered: usize,
) -> Result<ActivityRecovery, StoreError> {
    Ok(connection.query_row(
        "select count(*) filter(where attempts<?2), count(*) filter(where attempts=?2) from activity_outbox where task_id=?1",
        params![task,MAX_ATTEMPTS], |row| Ok(ActivityRecovery { recovered, pending:row.get(0)?, quarantined:row.get(1)? }),
    )?)
}

struct Queued {
    ticket: i64,
    event_id: String,
    worker: String,
    sequence: u64,
    sealed: String,
    attempts: u32,
}

impl Queued {
    fn read(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            ticket: row.get(0)?,
            event_id: row.get(1)?,
            worker: row.get(2)?,
            sequence: row.get(3)?,
            sealed: row.get(4)?,
            attempts: row.get(5)?,
        })
    }

    fn open(&self, key: &SecretBox, task: Id) -> Result<Receipt, StoreError> {
        let id = self
            .event_id
            .parse()
            .map_err(|_| StoreError::ActivityProtection)?;
        let receipt = decode(key, task, id, &self.sealed)?;
        if self.worker != receipt.event.worker || self.sequence != receipt.event.sequence {
            return Err(StoreError::ActivityProtection);
        }
        Ok(receipt)
    }
}
