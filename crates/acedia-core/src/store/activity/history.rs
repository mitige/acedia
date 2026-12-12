#![forbid(unsafe_code)]
//! summary reads do not decrypt tool arguments or output. the stable cursor
//! is a publication id, not a timestamp or a per-worker sequence.

use super::{Database, Id, MARKER, StoreError, ToolEvent, decode, recovery_status};
use rusqlite::{Connection, OpenFlags, Params, Row, params};
use serde::Serialize;
use std::path::Path;

const MAX_PAGE: usize = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageDirection {
    Latest,
    Before(u64),
    After(u64),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ActivitySummary {
    pub cursor: u64,
    pub id: Id,
    pub intent_id: Option<Id>,
    pub worker: String,
    pub sequence: u64,
    pub tool: String,
    pub success: bool,
    pub created_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ActivityPage {
    pub task_id: Id,
    pub entries: Vec<ActivitySummary>,
    pub has_more: bool,
    pub pending: usize,
    pub quarantined: usize,
    pub held: bool,
}

fn parse_id(text: String) -> Result<Id, StoreError> {
    text.parse().map_err(|_| StoreError::ActivityProtection)
}

impl ActivitySummary {
    fn read(row: &Row<'_>) -> Result<Self, StoreError> {
        let success = match row.get::<_, i64>(6)? {
            0 => false,
            1 => true,
            _ => return Err(StoreError::ActivityProtection),
        };
        Ok(Self {
            cursor: row.get(0)?,
            id: parse_id(row.get(1)?)?,
            intent_id: row.get::<_, Option<String>>(2)?.map(parse_id).transpose()?,
            worker: row.get(3)?,
            sequence: row.get(4)?,
            tool: row.get(5)?,
            success,
            created_at: row.get(7)?,
        })
    }

    fn matches(&self, event: &ToolEvent) -> bool {
        self.worker == event.worker
            && self.intent_id == event.intent_id
            && self.sequence == event.sequence
            && self.tool == event.tool
            && self.success == event.success
            && self.created_at == event.created_at
    }
}

const SUMMARY: &str =
    "l.cursor, e.id, e.intent_id, e.worker, e.sequence, e.tool, e.success, e.created_at";
const DETAIL: &str = "e.input, e.output, e.sealed, l.protected";

impl Database {
    fn details(
        &self,
        task_id: Id,
        sql: &str,
        values: impl Params,
    ) -> Result<Vec<ToolEvent>, StoreError> {
        let connection = self.connection.lock();
        let mut statement = connection.prepare(sql)?;
        let mut rows = statement.query(values)?;
        let mut events = Vec::new();
        while let Some(row) = rows.next()? {
            let summary = ActivitySummary::read(row)?;
            let input: String = row.get(8)?;
            let output: String = row.get(9)?;
            let event = match (row.get::<_, Option<String>>(10)?, row.get::<_, i64>(11)?) {
                (Some(sealed), 1) if input == MARKER && output.is_empty() => {
                    let key = self
                        .workspace_key
                        .as_ref()
                        .ok_or(StoreError::ActivityProtection)?;
                    let event = decode(key, task_id, summary.id, &sealed)?.event;
                    if !summary.matches(&event) {
                        return Err(StoreError::ActivityProtection);
                    }
                    event
                }
                (None, 0) if input != MARKER => ToolEvent {
                    id: summary.id,
                    task_id,
                    intent_id: summary.intent_id,
                    worker: summary.worker,
                    sequence: summary.sequence,
                    tool: summary.tool,
                    input: serde_json::from_str(&input)
                        .map_err(|_| StoreError::ActivityProtection)?,
                    output,
                    success: summary.success,
                    created_at: summary.created_at,
                },
                _ => return Err(StoreError::ActivityProtection),
            };
            events.push(event);
        }
        Ok(events)
    }

    /// explicit full export for callers that need all rows; not used at startup.
    pub fn tool_events(
        &self,
        task_id: Id,
        intent_id: Option<Id>,
    ) -> Result<Vec<ToolEvent>, StoreError> {
        self.details(
            task_id,
            &format!(
                "select {SUMMARY}, {DETAIL} from tool_events e
            left join activity_log l on l.event_id=e.id and l.task_id=e.task_id
            where e.task_id=?1 and (?2 is null or e.intent_id=?2) order by l.cursor"
            ),
            params![task_id.to_string(), intent_id.map(|id| id.to_string())],
        )
    }

    /// rank only the covering index. older bodies aren't loaded or decoded.
    pub fn recent_tool_events(
        &self,
        task_id: Id,
        per_worker: usize,
    ) -> Result<Vec<ToolEvent>, StoreError> {
        self.details(task_id, &format!("with ranked as (
                select id, row_number() over (partition by worker order by sequence desc, created_at desc, id desc) as position
                from tool_events where task_id=?1
            ) select {SUMMARY}, {DETAIL} from ranked r join tool_events e on e.id=r.id
              left join activity_log l on l.event_id=e.id and l.task_id=e.task_id
              where r.position<=?2 and e.task_id=?1"), params![task_id.to_string(),per_worker.min(MAX_PAGE)])
    }

    pub fn activity_detail(
        &self,
        task_id: Id,
        cursor: u64,
    ) -> Result<Option<ToolEvent>, StoreError> {
        Ok(self.details(task_id, &format!("select {SUMMARY}, {DETAIL} from activity_log l
            join tool_events e on e.id=l.event_id and e.task_id=l.task_id where l.task_id=?1 and l.cursor=?2"),
            params![task_id.to_string(),cursor])?.pop())
    }

    /// open an existing activity database without creating a home, running
    /// migrations, loading keys or flushing the queue. for summary reads only.
    pub fn open_activity_reader(path: &Path) -> Result<Self, StoreError> {
        let connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        let version: i64 =
            connection.query_row("select max(version) from schema_migrations", [], |row| {
                row.get(0)
            })?;
        if version != super::super::SUPPORTED_SCHEMA_VERSION {
            return Err(StoreError::ActivityProtection);
        }
        Ok(Self {
            connection: std::sync::Arc::new(parking_lot::Mutex::new(connection)),
            workspace_key: None,
        })
    }

    /// both directions use exclusive cursors. entries are always ascending;
    /// has_more means at least one more match in the requested direction.
    pub fn activity_page(
        &self,
        task_id: Id,
        intent_id: Option<Id>,
        worker: Option<&str>,
        direction: PageDirection,
        limit: usize,
    ) -> Result<ActivityPage, StoreError> {
        let (bound, order, cursor) = match direction {
            PageDirection::Latest | PageDirection::Before(0) => ("l.cursor>?4", "desc", 0),
            PageDirection::Before(id) => ("l.cursor<?4", "desc", id),
            PageDirection::After(id) => ("l.cursor>?4", "asc", id),
        };
        let limit = if limit == 0 {
            MAX_PAGE
        } else {
            limit.min(MAX_PAGE)
        };
        let task = task_id.to_string();
        let mut connection = self.connection.lock();
        let tx = connection.transaction()?;
        let mut statement = tx.prepare(&format!(
            "select {SUMMARY} from activity_log l
            join tool_events e on l.event_id=e.id and l.task_id=e.task_id
            where l.task_id=?1 and (?2 is null or e.intent_id=?2) and (?3 is null or e.worker=?3)
            and {bound} order by l.cursor {order} limit ?5"
        ))?;
        let mut rows = statement.query(params![
            task,
            intent_id.map(|id| id.to_string()),
            worker,
            cursor,
            limit + 1
        ])?;
        let mut entries = Vec::new();
        while let Some(row) = rows.next()? {
            entries.push(ActivitySummary::read(row)?);
        }
        let has_more = entries.len() > limit;
        entries.truncate(limit);
        if order == "desc" {
            entries.reverse();
        }
        let status = recovery_status(&tx, &task, 0)?;
        let held = tx.query_row(
            "select exists(select 1 from activity_holds where task_id=?1)",
            [&task],
            |row| row.get(0),
        )?;
        Ok(ActivityPage {
            task_id,
            entries,
            has_more,
            pending: status.pending,
            quarantined: status.quarantined,
            held,
        })
    }
}
