#![forbid(unsafe_code)]

use crate::transport::Transport;
use crate::types::*;
use parking_lot::RwLock;
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

const CALL_HISTORY_LIMIT: usize = 512;
const BREAKER_FAILURES: u32 = 3;
const BREAKER_COOLDOWN: Duration = Duration::from_secs(30);

#[derive(Clone, Debug, Default)]
pub struct ProfileHealth {
    pub failures: u32,
    pub successes: u64,
    pub open_until: Option<Instant>,
    pub last_error: Option<String>,
}

impl ProfileHealth {
    pub fn available(&self, now: Instant) -> bool {
        self.open_until.is_none_or(|until| now >= until)
    }

    pub fn label(&self, now: Instant) -> &'static str {
        if self.available(now) {
            if self.failures == 0 {
                "ready"
            } else {
                "degraded"
            }
        } else {
            "cooldown"
        }
    }
}

#[derive(Clone, Debug)]
pub struct ChainState {
    pub profile_ids: Vec<String>,
    pub rotate: bool,
    pub cursor: usize,
}

impl ChainState {
    pub fn candidates(&self, intent_assigned: bool, assignment_rotation: bool) -> Vec<String> {
        if self.profile_ids.is_empty() {
            return Vec::new();
        }
        let start = if self.rotate && intent_assigned && assignment_rotation {
            self.cursor % self.profile_ids.len()
        } else {
            0
        };
        (0..self.profile_ids.len())
            .map(|offset| self.profile_ids[(start + offset) % self.profile_ids.len()].clone())
            .collect()
    }
}

#[derive(Clone)]
pub struct Pool {
    transport: Arc<dyn Transport>,
    profiles: Arc<RwLock<BTreeMap<String, Profile>>>,
    chains: Arc<RwLock<BTreeMap<String, ChainState>>>,
    pinned: Arc<RwLock<BTreeMap<uuid::Uuid, String>>>,
    health: Arc<RwLock<BTreeMap<String, ProfileHealth>>>,
    records: Arc<RwLock<VecDeque<CallRecord>>>,
    capture_raw: bool,
}

impl Pool {
    pub fn new(transport: Arc<dyn Transport>) -> Self {
        Self {
            transport,
            profiles: Arc::new(RwLock::new(BTreeMap::new())),
            chains: Arc::new(RwLock::new(BTreeMap::new())),
            pinned: Arc::new(RwLock::new(BTreeMap::new())),
            health: Arc::new(RwLock::new(BTreeMap::new())),
            records: Arc::new(RwLock::new(VecDeque::new())),
            capture_raw: false,
        }
    }

    pub fn with_raw_capture(mut self, enabled: bool) -> Self {
        self.capture_raw = enabled;
        self
    }

    pub fn upsert(&self, profile: Profile) {
        if profile.id.trim().is_empty()
            || profile.model.trim().is_empty()
            || profile.base_url.trim().is_empty()
        {
            return;
        }
        self.profiles.write().insert(profile.id.clone(), profile);
    }

    pub fn remove(&self, id: &str) -> Option<Profile> {
        self.profiles.write().remove(id)
    }

    pub fn profiles(&self) -> Vec<Profile> {
        self.profiles.read().values().cloned().collect()
    }

    pub fn set_chain(&self, id: &str, profile_ids: Vec<String>, rotate: bool) {
        let available = self.profiles.read();
        let valid: Vec<String> = profile_ids
            .into_iter()
            .filter(|id| available.contains_key(id))
            .fold(Vec::new(), |mut list, id| {
                if !list.contains(&id) {
                    list.push(id);
                }
                list
            });
        drop(available);
        for profile in valid.iter() {
            self.health
                .write()
                .insert(profile.clone(), ProfileHealth::default());
        }
        self.chains.write().insert(
            id.to_owned(),
            ChainState {
                profile_ids: valid,
                rotate,
                cursor: 0,
            },
        );
    }

    pub fn health(&self, profile_id: &str) -> ProfileHealth {
        self.health
            .read()
            .get(profile_id)
            .cloned()
            .unwrap_or_default()
    }

    pub fn records(&self) -> Vec<CallRecord> {
        self.records.read().iter().cloned().collect()
    }

    pub fn total_usage(&self) -> Usage {
        self.records
            .read()
            .iter()
            .filter(|record| record.success)
            .fold(Usage::default(), |mut total, record| {
                total.input_tokens = total.input_tokens.saturating_add(record.usage.input_tokens);
                total.output_tokens = total
                    .output_tokens
                    .saturating_add(record.usage.output_tokens);
                total.cache_read_tokens = total
                    .cache_read_tokens
                    .saturating_add(record.usage.cache_read_tokens);
                total.cache_write_tokens = total
                    .cache_write_tokens
                    .saturating_add(record.usage.cache_write_tokens);
                total.turns = total.turns.saturating_add(1);
                total
            })
    }

    fn candidates(&self, assignment: &Assignment) -> Vec<String> {
        if let Some(intent) = assignment.intent_id
            && let Some(pinned) = self.pinned.read().get(&intent)
        {
            let mut profiles = vec![pinned.clone()];
            if let Some(chain) = self.chains.read().get(&assignment.chain_id) {
                profiles.extend(
                    chain
                        .candidates(true, assignment.rotate)
                        .into_iter()
                        .filter(|id| id != pinned),
                );
            }
            return profiles;
        }
        self.chains
            .read()
            .get(&assignment.chain_id)
            .map(|chain| chain.candidates(assignment.intent_id.is_some(), assignment.rotate))
            .unwrap_or_default()
    }

    fn commit_pin(&self, assignment: &Assignment) {
        let Some(intent) = assignment.intent_id else {
            return;
        };
        let mut chains = self.chains.write();
        let Some(chain) = chains.get_mut(&assignment.chain_id) else {
            return;
        };
        let mut pinned = self.pinned.write();
        if pinned.contains_key(&intent)
            || !chain.rotate
            || !assignment.rotate
            || chain.profile_ids.is_empty()
        {
            return;
        }
        if let Some(profile) = chain.candidates(true, true).first() {
            pinned.insert(intent, profile.clone());
            chain.cursor = (chain.cursor + 1) % chain.profile_ids.len();
        }
    }

    pub async fn complete(
        &self,
        assignment: &Assignment,
        request: &CompletionRequest,
    ) -> Result<Completion, LlmError> {
        if assignment.intent_id.is_some() && assignment.rotate {
            self.commit_pin(assignment);
        }
        let candidates = self.candidates(assignment);
        if candidates.is_empty() {
            return Err(LlmError::PoolEmpty);
        }
        let profiles = self.profiles.read().clone();
        let started = time::OffsetDateTime::now_utc().unix_timestamp();
        let mut attempt = 0;
        let mut last_error = None;
        let skipped_cooling = candidates
            .iter()
            .all(|id| !self.health(id).available(Instant::now()));
        for profile_id in candidates {
            let Some(profile) = profiles.get(&profile_id) else {
                continue;
            };
            if !skipped_cooling && !self.health(&profile_id).available(Instant::now()) {
                continue;
            }
            attempt += 1;
            let timer = Instant::now();
            match self.transport.complete(profile, request).await {
                Ok(completion) => {
                    let successes = self.health(&profile_id).successes.saturating_add(1);
                    self.health.write().insert(
                        profile_id.clone(),
                        ProfileHealth {
                            failures: 0,
                            successes,
                            open_until: None,
                            last_error: None,
                        },
                    );
                    self.record(
                        assignment,
                        profile,
                        started,
                        timer.elapsed(),
                        true,
                        attempt,
                        &completion,
                        None,
                    );
                    return Ok(completion);
                }
                Err(error) => {
                    let mut health = self.health(&profile_id);
                    if error.retryable() {
                        health.failures = health.failures.saturating_add(1);
                        if health.failures >= BREAKER_FAILURES {
                            health.open_until = Some(Instant::now() + BREAKER_COOLDOWN);
                        }
                    }
                    health.last_error = Some(error.to_string());
                    self.health.write().insert(profile_id.clone(), health);
                    self.record(
                        assignment,
                        profile,
                        started,
                        timer.elapsed(),
                        false,
                        attempt,
                        &Completion {
                            content: String::new(),
                            tool_calls: Vec::new(),
                            usage: Usage::default(),
                            model: profile.model.clone(),
                            provider_response: serde_json::Value::Null,
                        },
                        Some(error.to_string()),
                    );
                    last_error = Some(error);
                }
            }
        }
        Err(last_error.unwrap_or(LlmError::PoolExhausted))
    }

    #[allow(clippy::too_many_arguments)]
    fn record(
        &self,
        assignment: &Assignment,
        profile: &Profile,
        started_at: i64,
        duration: Duration,
        success: bool,
        attempt: u32,
        completion: &Completion,
        error: Option<String>,
    ) {
        let pricing = profile.pricing;
        let cost = completion.usage.input_tokens as f64 / 1_000_000.0 * pricing.input_per_million
            + completion.usage.cache_read_tokens as f64 / 1_000_000.0
                * pricing.cached_input_per_million
            + completion.usage.output_tokens as f64 / 1_000_000.0 * pricing.output_per_million;
        let record = CallRecord {
            id: uuid::Uuid::new_v4(),
            chain_id: assignment.chain_id.clone(),
            task_id: assignment.task_id,
            session_id: assignment.session_id,
            intent_id: assignment.intent_id,
            role: assignment.role.clone(),
            profile_id: profile.id.clone(),
            model: completion.model.clone(),
            started_at,
            duration_ms: duration.as_millis() as u64,
            success,
            attempt,
            error,
            usage: completion.usage,
            cost,
            raw_wire: self
                .capture_raw
                .then(|| completion.provider_response.clone()),
        };
        let mut records = self.records.write();
        if records.len() >= CALL_HISTORY_LIMIT {
            records.pop_front();
        }
        records.push_back(record);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::MockTransport;
    use uuid::Uuid;

    fn profile(id: &str) -> Profile {
        Profile::openai(id, "test", "http://localhost/v1", "TEST_UNUSED")
    }

    fn assignment(intent: Uuid) -> Assignment {
        Assignment::for_intent("task", Uuid::new_v4(), intent)
    }

    fn usage() -> Usage {
        Usage {
            input_tokens: 10,
            output_tokens: 2,
            cache_read_tokens: 3,
            cache_write_tokens: 0,
            turns: 1,
        }
    }

    #[tokio::test]
    async fn intents_are_pinned_and_rotation_is_assignment_order() {
        let transport = Arc::new(MockTransport::default());
        transport.succeed("a", "a", usage());
        transport.succeed("b", "b", usage());
        let pool = Pool::new(transport);
        pool.upsert(profile("a"));
        pool.upsert(profile("b"));
        pool.set_chain("task", vec!["a".into(), "b".into()], true);
        let first = assignment(Uuid::new_v4());
        let second = assignment(Uuid::new_v4());
        let request = CompletionRequest::text(vec![Message::user("local test")]);
        assert_eq!(pool.complete(&first, &request).await.unwrap().content, "a");
        assert_eq!(pool.complete(&second, &request).await.unwrap().content, "b");
        assert_eq!(pool.complete(&first, &request).await.unwrap().content, "a");
        assert_eq!(pool.complete(&second, &request).await.unwrap().content, "b");
        assert_eq!(pool.total_usage().input_tokens, 40);
    }

    #[tokio::test]
    async fn excluded_profile_falls_back_and_records_error() {
        let transport = Arc::new(MockTransport::default());
        transport.fail(
            "a",
            LlmError::Http {
                status: 429,
                message: "limited".into(),
            },
        );
        transport.succeed("b", "fallback", usage());
        let pool = Pool::new(transport);
        pool.upsert(profile("a"));
        pool.upsert(profile("b"));
        pool.set_chain("task", vec!["a".into(), "b".into()], false);
        let assignment = Assignment {
            chain_id: "task".into(),
            task_id: None,
            intent_id: None,
            session_id: None,
            role: "planner".into(),
            rotate: false,
        };
        let request = CompletionRequest::text(vec![Message::user("local test")]);
        assert_eq!(
            pool.complete(&assignment, &request).await.unwrap().content,
            "fallback"
        );
        assert_eq!(pool.records().len(), 2);
        assert_eq!(pool.health("a").failures, 1);
    }

    #[tokio::test]
    async fn breaker_opens_after_three_retryable_failures() {
        let transport = Arc::new(MockTransport::default());
        transport.fail("a", LlmError::Transport("offline".into()));
        let pool = Pool::new(transport);
        pool.upsert(profile("a"));
        for _ in 0..3 {
            pool.set_chain("other", vec![], false);
            pool.chains.write().insert(
                "task".into(),
                ChainState {
                    profile_ids: vec!["a".into()],
                    rotate: false,
                    cursor: 0,
                },
            );
            let assignment = Assignment {
                chain_id: "task".into(),
                task_id: None,
                intent_id: None,
                session_id: None,
                role: "worker".into(),
                rotate: false,
            };
            let _ = pool
                .complete(&assignment, &CompletionRequest::text(vec![]))
                .await;
        }
        assert!(pool.health("a").open_until.is_some());
    }
}
