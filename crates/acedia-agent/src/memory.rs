#![forbid(unsafe_code)]

use acedia_core::Id;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MemoryEntry {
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

impl From<MemoryEntry> for acedia_core::ToolEvent {
    fn from(entry: MemoryEntry) -> Self {
        Self {
            id: entry.id,
            task_id: entry.task_id,
            intent_id: entry.intent_id,
            worker: entry.worker,
            sequence: entry.sequence,
            tool: entry.tool,
            input: entry.input,
            output: entry.output.chars().take(16 * 1024).collect(),
            success: entry.success,
            created_at: entry.created_at,
        }
    }
}

impl From<acedia_core::ToolEvent> for MemoryEntry {
    fn from(event: acedia_core::ToolEvent) -> Self {
        Self {
            id: event.id,
            task_id: event.task_id,
            intent_id: event.intent_id,
            worker: event.worker,
            sequence: event.sequence,
            tool: event.tool,
            input: event.input,
            output: event.output,
            success: event.success,
            created_at: event.created_at,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct MemoryBook {
    entries: BTreeMap<Id, MemoryEntry>,
}

impl MemoryBook {
    pub fn record(&mut self, mut entry: MemoryEntry, per_worker_limit: usize) {
        entry.output = entry.output.chars().take(128 * 1024).collect();
        let task = entry.task_id;
        let worker = entry.worker.clone();
        self.entries.entry(entry.id).or_insert(entry);
        let mut keys: Vec<_> = self
            .entries
            .values()
            .filter(|e| e.task_id == task && e.worker == worker)
            .map(|e| (e.sequence, e.created_at, e.id))
            .collect();
        if keys.len() > per_worker_limit {
            keys.sort_unstable();
            for (_, _, id) in &keys[..keys.len() - per_worker_limit] {
                self.entries.remove(id);
            }
        }
    }

    /// isolated runtimes allocate and insert under one write lock.
    pub(crate) fn append(
        &mut self,
        mut entry: MemoryEntry,
        limit: usize,
    ) -> Result<(), acedia_core::StoreError> {
        entry.sequence = self
            .entries
            .values()
            .filter(|e| e.task_id == entry.task_id && e.worker == entry.worker)
            .map(|e| e.sequence)
            .max()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(acedia_core::StoreError::SequenceExhausted)?;
        self.record(entry, limit);
        Ok(())
    }

    pub fn list_worker_traces(&self, task_id: Id) -> Vec<(String, u64, u64)> {
        let mut counts: BTreeMap<String, (u64, u64)> = BTreeMap::new();
        for entry in self
            .entries
            .values()
            .filter(|entry| entry.task_id == task_id)
        {
            let counter = counts.entry(entry.worker.clone()).or_default();
            counter.0 += 1;
            counter.1 = counter.1.max(entry.sequence);
        }
        counts
            .into_iter()
            .map(|(worker, (calls, last))| (worker, calls, last))
            .collect()
    }

    pub fn get_worker_trace(&self, task_id: Id, worker: &str) -> Vec<&MemoryEntry> {
        let mut entries: Vec<_> = self
            .entries
            .values()
            .filter(|entry| entry.task_id == task_id && entry.worker == worker)
            .collect();
        entries.sort_by_key(|entry| (entry.sequence, entry.created_at, entry.id));
        entries
    }

    /// every recorded step of one intent, in execution order.
    pub fn intent_trace(&self, task_id: Id, intent_id: Id) -> Vec<MemoryEntry> {
        let mut entries: Vec<MemoryEntry> = self
            .entries
            .values()
            .filter(|entry| entry.task_id == task_id && entry.intent_id == Some(intent_id))
            .cloned()
            .collect();
        entries.sort_by_key(|entry| (entry.sequence, entry.created_at, entry.id));
        entries
    }

    pub fn search_all_worker_traces(
        &self,
        task_id: Id,
        query: &str,
        limit: usize,
    ) -> Vec<&MemoryEntry> {
        let needles: Vec<String> = query
            .split_whitespace()
            .map(str::to_lowercase)
            .filter(|needle| !needle.is_empty())
            .collect();
        let mut scored: Vec<(usize, &MemoryEntry)> = self
            .entries
            .values()
            .filter(|entry| entry.task_id == task_id)
            .filter_map(|entry| {
                let haystack = format!(
                    "{} {} {} {}",
                    entry.tool, entry.input, entry.output, entry.worker
                )
                .to_lowercase();
                let score = needles
                    .iter()
                    .filter(|needle| haystack.contains(needle.as_str()))
                    .count();
                (!needles.is_empty() && score > 0).then_some((score, entry))
            })
            .collect();
        scored.sort_by(|(a_score, a), (b_score, b)| {
            b_score.cmp(a_score).then(b.sequence.cmp(&a.sequence))
        });
        scored
            .into_iter()
            .map(|(_, entry)| entry)
            .take(limit)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retention_is_per_task_and_worker_and_keeps_late_sequences() {
        let task = Id::new_v4();
        let other = Id::new_v4();
        let mut book = MemoryBook::default();
        let entry = |task_id, worker: &str, id, sequence| MemoryEntry {
            id: Id::from_u128(id),
            task_id,
            worker: worker.into(),
            sequence,
            intent_id: None,
            tool: "list_goals".into(),
            input: serde_json::json!({}),
            output: String::new(),
            success: true,
            created_at: 4,
        };
        book.record(entry(other, "planner", 1, 21), 2);
        book.record(entry(task, "worker-0", 2, 1), 2);
        for (id, seq) in [(3, 10), (6, 8), (5, 9), (4, 7), (3, 10)] {
            book.record(entry(task, "planner", id, seq), 2);
        }
        assert_eq!(book.list_worker_traces(other), [("planner".into(), 1, 21)]);
        assert_eq!(
            book.get_worker_trace(task, "planner")
                .iter()
                .map(|e| e.sequence)
                .collect::<Vec<_>>(),
            [9, 10]
        );
        assert_eq!(
            book.list_worker_traces(task),
            [("planner".into(), 2, 10), ("worker-0".into(), 1, 1)]
        );
        book.record(entry(task, "planner", 7, 11), 0);
        assert!(book.get_worker_trace(task, "planner").is_empty());
        assert_eq!(book.list_worker_traces(other), [("planner".into(), 1, 21)]);
    }

    #[test]
    fn trace_search_recovers_an_informal_observation() {
        let task = Id::new_v4();
        let mut memory = MemoryBook::default();
        memory.record(
            MemoryEntry {
                id: Id::new_v4(),
                task_id: task,
                intent_id: None,
                worker: "worker-a".into(),
                sequence: 1,
                tool: "http".into(),
                input: serde_json::json!({"url": "http://localhost"}),
                output: "response mentions hidden_return_to".into(),
                success: true,
                created_at: 0,
            },
            20,
        );
        assert_eq!(
            memory
                .search_all_worker_traces(task, "hidden_return", 3)
                .len(),
            1
        );
        assert_eq!(
            memory.list_worker_traces(task),
            vec![("worker-a".into(), 1, 1)]
        );
        assert_eq!(memory.get_worker_trace(task, "worker-a").len(), 1);
    }
}
