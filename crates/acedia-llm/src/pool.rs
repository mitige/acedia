#![forbid(unsafe_code)]

use crate::transport::Transport;
use crate::types::*;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

const CALL_HISTORY_LIMIT: usize = 512;

/// the cooling-off ladder, indexed by trip count. the first trip cools for a
/// minute, the second for five minutes and every later one for half an hour. a
/// profile that was merely rate-limited recovers quickly; one that keeps failing
/// is no longer probed on every round.
pub const COOLDOWN_LADDER: [Duration; 3] = [
    Duration::from_secs(60),
    Duration::from_secs(300),
    Duration::from_secs(1800),
];

/// the number of transient failures in a row that open a breaker. a
/// deterministic failure opens it on the first occurrence.
pub const DEFAULT_SOFT_TRIP: i32 = 3;

/// the rank of the head of a chain: above every priority an operator can set.
const RANK_HEAD: i64 = i64::MAX;

/// the longest error text kept with a profile.
const ERROR_LIMIT: usize = 300;

pub fn now_unix_ms() -> i64 {
    (time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as i64
}

/// the circuit breaker state of one profile. times are unix milliseconds, so
/// a cooling-off window survives a restart of the application.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileHealth {
    /// transient failures in a row. a success or a trip resets them.
    pub failures: u32,
    /// the total number of trips, which selects the next cooling-off window.
    pub trips: u32,
    /// when the breaker closes again. absent means it is closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_until_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_at_ms: Option<i64>,
    /// the calls that succeeded since the last failure.
    pub successes: u64,
}

impl ProfileHealth {
    pub fn available(&self, now_ms: i64) -> bool {
        self.open_until_ms.is_none_or(|until| now_ms >= until)
    }

    pub fn label(&self, now_ms: i64) -> &'static str {
        if !self.available(now_ms) {
            "cooldown"
        } else if self.failures == 0 {
            "ready"
        } else {
            "degraded"
        }
    }

    /// the milliseconds left in the cooling-off window, or zero.
    pub fn remaining_ms(&self, now_ms: i64) -> i64 {
        self.open_until_ms
            .map_or(0, |until| (until - now_ms).max(0))
    }
}

/// the two settings an operator can change. `soft_trip` is the number of
/// transient failures in a row that open a breaker: zero selects the default,
/// and a negative value means only deterministic failures open it. `cooldown`
/// replaces the ladder with one fixed window.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BreakerPolicy {
    pub soft_trip: i32,
    pub cooldown: Option<Duration>,
}
/// mirrors the state of one profile to durable storage. it runs while the
/// registry is locked, so it must not call back into the pool.
pub type HealthSink = Arc<dyn Fn(&str, &ProfileHealth) + Send + Sync>;
/// drops the durable state of one profile.
pub type HealthForget = Arc<dyn Fn(&str) + Send + Sync>;

#[derive(Clone, Debug)]
pub struct ChainState {
    pub profile_ids: Vec<String>,
    pub rotate: bool,
}

/// the totals of every sample a pool keeps.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ContextTotals {
    pub calls: u64,
    pub failures: u64,
    pub system_static_bytes: u64,
    pub system_dynamic_bytes: u64,
    pub tools_bytes: u64,
    pub messages_bytes: u64,
    pub tool_result_bytes: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_write_tokens: u64,
}

impl ContextTotals {
    pub fn add(&mut self, sample: &ContextSample) {
        self.calls += 1;
        if !sample.success {
            self.failures += 1;
        }
        let sizes = sample.sizes;
        self.system_static_bytes += sizes.system_static_bytes;
        self.system_dynamic_bytes += sizes.system_dynamic_bytes;
        self.tools_bytes += sizes.tools_bytes;
        self.messages_bytes +=
            sizes.messages_user_bytes + sizes.messages_assistant_bytes + sizes.messages_other_bytes;
        self.tool_result_bytes += sizes.tool_result_bytes;
        self.input_tokens += sample.input_tokens;
        self.output_tokens += sample.output_tokens;
        self.cache_read_tokens += sample.cache_read_tokens;
        self.cache_write_tokens += sample.cache_write_tokens;
    }

    /// the share of the prompt a provider read from its cache. zero when no
    /// prompt was read at all.
    pub fn cache_read_ratio(&self) -> f64 {
        let prompt = self.input_tokens + self.cache_read_tokens;
        if prompt == 0 {
            0.0
        } else {
            self.cache_read_tokens as f64 / prompt as f64
        }
    }
}

/// receives every sample. the application stores them.
pub type ContextSink = Arc<dyn Fn(&ContextSample) + Send + Sync>;

#[derive(Clone)]
pub struct Pool {
    transport: Arc<dyn Transport>,
    context: Arc<RwLock<VecDeque<ContextSample>>>,
    context_enabled: Arc<AtomicBool>,
    context_sink: Option<ContextSink>,
    profiles: Arc<RwLock<BTreeMap<String, Profile>>>,
    chains: Arc<RwLock<BTreeMap<String, ChainState>>>,
    pinned: Arc<RwLock<BTreeMap<uuid::Uuid, String>>>,
    health: Arc<RwLock<BTreeMap<String, ProfileHealth>>>,
    policy: Arc<RwLock<BreakerPolicy>>,
    persist: Option<HealthSink>,
    forget: Option<HealthForget>,
    /// advances with each call, so profiles of equal priority take turns.
    rotation: Arc<AtomicU64>,
    records: Arc<RwLock<VecDeque<CallRecord>>>,
    capture_raw: bool,
}

impl Pool {
    pub fn new(transport: Arc<dyn Transport>) -> Self {
        Self {
            transport,
            context: Arc::new(RwLock::new(VecDeque::new())),
            context_enabled: Arc::new(AtomicBool::new(true)),
            context_sink: None,
            profiles: Arc::new(RwLock::new(BTreeMap::new())),
            chains: Arc::new(RwLock::new(BTreeMap::new())),
            pinned: Arc::new(RwLock::new(BTreeMap::new())),
            health: Arc::new(RwLock::new(BTreeMap::new())),
            policy: Arc::new(RwLock::new(BreakerPolicy::default())),
            persist: None,
            forget: None,
            rotation: Arc::new(AtomicU64::new(0)),
            records: Arc::new(RwLock::new(VecDeque::new())),
            capture_raw: false,
        }
    }

    pub fn with_raw_capture(mut self, enabled: bool) -> Self {
        self.capture_raw = enabled;
        self
    }

    /// hands every sample of a call to `sink`, in addition to keeping it.
    pub fn with_context_sink(mut self, sink: ContextSink) -> Self {
        self.context_sink = Some(sink);
        self
    }

    /// turns the measurement of calls on or off. it is on by default.
    pub fn set_context_telemetry(&self, enabled: bool) {
        self.context_enabled.store(enabled, Ordering::Relaxed);
    }

    /// whether calls are measured.
    pub fn context_telemetry_enabled(&self) -> bool {
        self.context_enabled.load(Ordering::Relaxed)
    }

    /// the samples of the calls this pool made, oldest first. a failed
    /// attempt has a sample too.
    pub fn context_samples(&self) -> Vec<ContextSample> {
        self.context.read().iter().cloned().collect()
    }

    /// the totals of the samples this pool keeps.
    pub fn context_totals(&self) -> ContextTotals {
        let mut totals = ContextTotals::default();
        for sample in self.context.read().iter() {
            totals.add(sample);
        }
        totals
    }

    fn record_context(&self, sample: ContextSample) {
        if !self.context_enabled.load(Ordering::Relaxed) {
            return;
        }
        self.context.write().push_back(sample.clone());
        if let Some(sink) = &self.context_sink {
            sink(&sample);
        }
    }

    /// keeps the breaker state of each profile in durable storage, so a
    /// cooling-off window survives a restart of the application.
    pub fn with_health_persistence(mut self, persist: HealthSink, forget: HealthForget) -> Self {
        self.persist = Some(persist);
        self.forget = Some(forget);
        self
    }

    /// seeds the state of one profile from durable storage. it is read when
    /// the application opens and is not written back.
    pub fn restore_health(&self, profile_id: &str, health: ProfileHealth) {
        self.health.write().insert(profile_id.to_owned(), health);
    }

    pub fn set_breaker_policy(&self, soft_trip: i32, cooldown: Option<Duration>) {
        *self.policy.write() = BreakerPolicy {
            soft_trip,
            cooldown,
        };
    }

    pub fn breaker_policy(&self) -> BreakerPolicy {
        *self.policy.read()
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
        self.health.write().remove(id);
        if let Some(forget) = &self.forget {
            forget(id);
        }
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
        self.chains.write().insert(
            id.to_owned(),
            ChainState {
                profile_ids: valid,
                rotate,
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

    /// closes the breaker of one profile at once: the "recover now" action.
    pub fn reset_health(&self, profile_id: &str) {
        self.health.write().remove(profile_id);
        if let Some(forget) = &self.forget {
            forget(profile_id);
        }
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

    /// the chain in order. the head comes first: the profile pinned to this
    /// direction, or the first profile of the chain. the head outranks every
    /// priority. the rest follow by priority, and profiles of equal priority
    /// keep the order of the chain.
    fn ranked(&self, assignment: &Assignment) -> Vec<String> {
        let profiles = self.profiles.read();
        let chains = self.chains.read();
        let mut order: Vec<String> = Vec::new();
        if let Some(intent) = assignment.intent_id
            && let Some(pinned) = self.pinned.read().get(&intent)
        {
            order.push(pinned.clone());
        }
        if let Some(chain) = chains.get(&assignment.chain_id) {
            for id in &chain.profile_ids {
                if !order.contains(id) {
                    order.push(id.clone());
                }
            }
        }
        if order.len() > 1 {
            let priority = |id: &String| {
                profiles
                    .get(id)
                    .map_or(0, |profile| i64::from(profile.priority))
            };
            let (_, tail) = order.split_at_mut(1);
            tail.sort_by_key(|id| std::cmp::Reverse(priority(id)));
        }
        order
    }

    /// keeps a direction on the profile it started with, when the chain shares
    /// load, so a conversation stays on one model.
    fn commit_pin(&self, assignment: &Assignment) {
        let Some(intent) = assignment.intent_id else {
            return;
        };
        let mut chains = self.chains.write();
        let Some(chain) = chains.get_mut(&assignment.chain_id) else {
            return;
        };
        let mut pinned = self.pinned.write();
        if pinned.contains_key(&intent) || !chain.rotate || !assignment.rotate {
            return;
        }
        let head = chain.profile_ids.first().cloned();
        if let Some(profile) = head {
            pinned.insert(intent, profile);
        }
    }

    /// the profiles to try, in order. a profile whose breaker is open, or
    /// whose context window cannot hold the request, is skipped. the result is
    /// never empty: when every profile is filtered out, the head of the chain
    /// is tried anyway, because stalling is worse than one more failed request.
    /// profiles of equal priority take turns going first.
    fn order(&self, assignment: &Assignment, request: &CompletionRequest) -> Vec<String> {
        let ranked = self.ranked(assignment);
        if ranked.is_empty() {
            return ranked;
        }
        let now = now_unix_ms();
        let profiles = self.profiles.read();
        let mut open: Vec<String> = Vec::new();
        for id in &ranked {
            let fits = profiles.get(id).is_none_or(|profile| {
                profile.context_window.is_none_or(|window| {
                    let needed = if profile.max_output_tokens.is_some() {
                        estimate_tokens_with_output(
                            request,
                            Some(profile.effective_max_output_tokens(request.max_tokens)),
                        )
                    } else {
                        estimate_tokens(request)
                    };
                    needed <= window
                })
            });
            if fits && self.health(id).available(now) {
                open.push(id.clone());
            }
        }
        if open.is_empty() {
            return ranked[..1].to_vec();
        }
        let priority = |id: &String| {
            profiles
                .get(id)
                .map_or(0, |profile| i64::from(profile.priority))
        };
        let head = ranked[0].clone();
        let ranks: Vec<i64> = open
            .iter()
            .map(|id| if *id == head { RANK_HEAD } else { priority(id) })
            .collect();
        rotate_groups(open, &ranks, self.rotation.fetch_add(1, Ordering::Relaxed))
    }

    /// records the outcome of one call against the profile's breaker. it
    /// returns whether this call opened the breaker.
    ///
    /// a success clears the state. a failure that does not justify another
    /// profile is a deterministic answer from the provider, so the profile
    /// itself is well and the state is cleared too. a content refusal is the
    /// model's own policy: it neither trips nor clears. any other failure is
    /// counted, and a deterministic one opens the breaker at once.
    fn record_call(&self, profile_id: &str, error: Option<&LlmError>) -> bool {
        let Some(error) = error else {
            self.pass(profile_id);
            return false;
        };
        if !error.should_failover() {
            self.pass(profile_id);
            return false;
        }
        if error.is_content_policy_refusal() {
            return false;
        }
        let text = error.to_string();
        let mut trimmed: String = text.trim().replace('\n', " ");
        if trimmed.chars().count() > ERROR_LIMIT {
            trimmed = trimmed.chars().take(ERROR_LIMIT).collect();
            trimmed.push('…');
        }
        self.trip(profile_id, &trimmed, error.is_hard_failure())
    }

    fn pass(&self, profile_id: &str) {
        let mut health = self.health.write();
        match health.get_mut(profile_id) {
            Some(state)
                if state.failures == 0
                    && state.trips == 0
                    && state.open_until_ms.is_none()
                    && state.last_error.is_none() =>
            {
                state.successes = state.successes.saturating_add(1);
            }
            _ => {
                health.insert(
                    profile_id.to_owned(),
                    ProfileHealth {
                        successes: 1,
                        ..ProfileHealth::default()
                    },
                );
                drop(health);
                if let Some(forget) = &self.forget {
                    forget(profile_id);
                }
            }
        }
    }

    fn trip(&self, profile_id: &str, message: &str, hard: bool) -> bool {
        let policy = *self.policy.read();
        let soft_trip = if policy.soft_trip == 0 {
            DEFAULT_SOFT_TRIP
        } else {
            policy.soft_trip.max(0)
        };
        let now = now_unix_ms();
        let mut tripped = false;
        let snapshot = {
            let mut health = self.health.write();
            let state = health.entry(profile_id.to_owned()).or_default();
            state.failures = state.failures.saturating_add(1);
            state.last_error = Some(message.to_owned());
            state.last_at_ms = Some(now);
            state.successes = 0;
            if hard || (soft_trip > 0 && state.failures >= soft_trip as u32) {
                state.trips = state.trips.saturating_add(1);
                let ladder = COOLDOWN_LADDER
                    .get(state.trips as usize - 1)
                    .copied()
                    .unwrap_or(COOLDOWN_LADDER[COOLDOWN_LADDER.len() - 1]);
                let cooldown = policy.cooldown.unwrap_or(ladder);
                state.open_until_ms = Some(now + cooldown.as_millis() as i64);
                // counted into this trip: the next probe starts fresh.
                state.failures = 0;
                tripped = true;
            }
            state.clone()
        };
        if let Some(persist) = &self.persist {
            persist(profile_id, &snapshot);
        }
        tripped
    }

    pub async fn complete(
        &self,
        assignment: &Assignment,
        request: &CompletionRequest,
    ) -> Result<Completion, LlmError> {
        if assignment.intent_id.is_some() && assignment.rotate {
            self.commit_pin(assignment);
        }
        let order = self.order(assignment, request);
        if order.is_empty() {
            return Err(LlmError::PoolEmpty);
        }
        let profiles = self.profiles.read().clone();
        let started = time::OffsetDateTime::now_utc().unix_timestamp();
        let sizes = crate::types::measure_context(request);
        let mut attempt = 0;
        let mut last_error = None;
        for profile_id in order {
            let Some(profile) = profiles.get(&profile_id) else {
                continue;
            };
            attempt += 1;
            let timer = std::time::Instant::now();
            match self.transport.complete(profile, request).await {
                Ok(completion) => {
                    // one measurement per call to a provider, with the usage
                    // it reported. nothing of the request is kept.
                    self.record_context(ContextSample {
                        at: started,
                        chain_id: assignment.chain_id.clone(),
                        task_id: assignment.task_id,
                        role: assignment.role.clone(),
                        profile_id: profile_id.clone(),
                        model: completion.model.clone(),
                        sizes,
                        input_tokens: completion.usage.input_tokens,
                        output_tokens: completion.usage.output_tokens,
                        cache_read_tokens: completion.usage.cache_read_tokens,
                        cache_write_tokens: completion.usage.cache_write_tokens,
                        success: true,
                    });
                    self.record_call(&profile_id, None);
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
                    self.record_context(ContextSample {
                        at: started,
                        chain_id: assignment.chain_id.clone(),
                        task_id: assignment.task_id,
                        role: assignment.role.clone(),
                        profile_id: profile_id.clone(),
                        model: profile.model.clone(),
                        sizes,
                        input_tokens: 0,
                        output_tokens: 0,
                        cache_read_tokens: 0,
                        cache_write_tokens: 0,
                        success: false,
                    });
                    self.record_call(&profile_id, Some(&error));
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
                    // a failure that would be the same on every profile is
                    // returned as it is. no further profile is tried.
                    if !error.should_failover() {
                        return Err(error);
                    }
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
        let mut context = self.context.write();
        while context.len() >= CALL_HISTORY_LIMIT {
            context.pop_front();
        }
        let mut records = self.records.write();
        if records.len() >= CALL_HISTORY_LIMIT {
            records.pop_front();
        }
        records.push_back(record);
    }
}

/// rotates each run of equal rank by `step`, so profiles that share a
/// priority take turns going first. the head has its own rank and stays at the
/// front.
fn rotate_groups(list: Vec<String>, ranks: &[i64], step: u64) -> Vec<String> {
    let mut out = Vec::with_capacity(list.len());
    let mut index = 0;
    while index < ranks.len() {
        let mut end = index + 1;
        while end < ranks.len() && ranks[end] == ranks[index] {
            end += 1;
        }
        let group = &list[index..end];
        if group.len() > 1 {
            let offset = (step % group.len() as u64) as usize;
            for position in 0..group.len() {
                out.push(group[(position + offset) % group.len()].clone());
            }
        } else {
            out.extend_from_slice(group);
        }
        index = end;
    }
    out
}

/// roughly sizes a request, at about 3.5 characters per token and biased to
/// over-estimate. it only has to tell a request that fits from one that is
/// nowhere near a profile's context window. the answer budget counts as part
/// of the request: a provider rejects a call whose prompt and answer budget
/// exceed its window together.
pub fn estimate_tokens(request: &CompletionRequest) -> u64 {
    estimate_tokens_with_output(request, request.max_tokens)
}

pub fn estimate_tokens_with_output(request: &CompletionRequest, max_tokens: Option<u32>) -> u64 {
    let mut characters = 0_usize;
    for message in &request.messages {
        characters += message.content.len();
        characters += message.name.as_deref().map_or(0, str::len);
        characters += message.tool_call_id.as_deref().map_or(0, str::len);
        for call in &message.tool_calls {
            characters += call.name.len() + call.arguments.to_string().len();
        }
    }
    for tool in &request.tools {
        // the schema is decoded, so its size is not cheap to get: a flat
        // charge per top-level property stands in for it.
        let properties = tool
            .parameters
            .get("properties")
            .and_then(serde_json::Value::as_object)
            .map_or(0, serde_json::Map::len);
        characters += tool.name.len() + tool.description.len() + 120 * properties;
    }
    if let Some(max_tokens) = max_tokens {
        characters += max_tokens as usize * 7 / 2;
    }
    (characters * 2 / 7) as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::MockTransport;
    use uuid::Uuid;

    fn profile(id: &str) -> Profile {
        Profile::openai(id, "test", "http://localhost/v1", "TEST_UNUSED")
    }

    fn with(profile: Profile, priority: i32, window: Option<u64>) -> Profile {
        Profile {
            priority,
            context_window: window,
            ..profile
        }
    }

    fn plain() -> Assignment {
        Assignment {
            chain_id: "task".into(),
            task_id: None,
            intent_id: None,
            session_id: None,
            role: "planner".into(),
            rotate: false,
        }
    }

    fn request(text: &str) -> CompletionRequest {
        CompletionRequest::text(vec![Message::user(text)])
    }

    fn http(status: u16, message: &str) -> LlmError {
        LlmError::Http {
            status,
            message: message.into(),
        }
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
    async fn a_direction_keeps_the_profile_it_started_with() {
        let transport = Arc::new(MockTransport::default());
        transport.succeed("a", "a", usage());
        transport.succeed("b", "b", usage());
        let pool = Pool::new(transport);
        pool.upsert(profile("a"));
        pool.upsert(profile("b"));
        pool.set_chain("task", vec!["a".into(), "b".into()], true);
        let first = Assignment::for_intent("task", Uuid::new_v4(), Uuid::new_v4());
        let second = Assignment::for_intent("task", Uuid::new_v4(), Uuid::new_v4());
        let request = request("local test");
        // the head of the chain leads, and each direction stays on it.
        assert_eq!(pool.complete(&first, &request).await.unwrap().content, "a");
        assert_eq!(pool.complete(&second, &request).await.unwrap().content, "a");
        assert_eq!(pool.complete(&first, &request).await.unwrap().content, "a");
        assert_eq!(pool.total_usage().input_tokens, 30);
    }

    #[tokio::test]
    async fn a_failover_failure_moves_to_the_next_profile_and_is_counted() {
        let transport = Arc::new(MockTransport::default());
        transport.fail("a", http(429, "limited"));
        transport.succeed("b", "fallback", usage());
        let pool = Pool::new(transport);
        pool.upsert(profile("a"));
        pool.upsert(profile("b"));
        pool.set_chain("task", vec!["a".into(), "b".into()], false);
        let assignment = plain();
        let request = request("local test");
        assert_eq!(
            pool.complete(&assignment, &request).await.unwrap().content,
            "fallback"
        );
        assert_eq!(pool.records().len(), 2);
        assert_eq!(pool.records()[0].attempt, 1);
        assert_eq!(pool.records()[1].attempt, 2);
        assert_eq!(pool.health("a").failures, 1);
        assert_eq!(pool.health("b").successes, 1);
    }

    #[tokio::test]
    async fn priorities_order_the_chain_after_its_head_and_equal_ranks_rotate() {
        let transport = Arc::new(MockTransport::default());
        transport.fail("a", LlmError::Transport("offline".into()));
        for id in ["b", "c", "d"] {
            transport.succeed(id, id, usage());
        }
        let pool = Pool::new(transport.clone());
        // the head is tried first whatever its priority. of the rest, the
        // higher priority is tried first.
        pool.upsert(with(profile("a"), -5, None));
        pool.upsert(with(profile("b"), 1, None));
        pool.upsert(with(profile("c"), 5, None));
        pool.set_chain("task", vec!["a".into(), "b".into(), "c".into()], false);
        let assignment = plain();
        let request = request("local test");
        assert_eq!(
            pool.complete(&assignment, &request).await.unwrap().content,
            "c"
        );
        // the head was tried before it.
        assert_eq!(transport.requests("a").len(), 1);
        // equal priorities take turns: b and d alternate after the head.
        pool.upsert(with(profile("d"), 1, None));
        pool.set_chain("task", vec!["a".into(), "b".into(), "d".into()], false);
        let mut seen = Vec::new();
        for _ in 0..4 {
            seen.push(pool.complete(&assignment, &request).await.unwrap().content);
        }
        assert_ne!(seen[0], seen[1]);
        assert_eq!(seen[0], seen[2]);
        assert_eq!(seen[1], seen[3]);
        let mut both = seen.clone();
        both.sort();
        assert_eq!(both, ["b", "b", "d", "d"]);
    }

    #[tokio::test]
    async fn an_open_breaker_is_skipped_and_the_head_is_tried_when_all_are_open() {
        let transport = Arc::new(MockTransport::default());
        transport.fail("a", http(401, "revoked key"));
        transport.succeed("b", "fallback", usage());
        let pool = Pool::new(transport);
        pool.upsert(profile("a"));
        pool.upsert(profile("b"));
        pool.set_chain("task", vec!["a".into(), "b".into()], false);
        let assignment = plain();
        let request = request("local test");
        // the first call opens the breaker of the head at once and moves on.
        assert_eq!(
            pool.complete(&assignment, &request).await.unwrap().content,
            "fallback"
        );
        assert_eq!(pool.health("a").trips, 1);
        // while it is open the head is not probed.
        assert_eq!(
            pool.complete(&assignment, &request).await.unwrap().content,
            "fallback"
        );
        assert_eq!(pool.records().len(), 3);
        // when every profile is open the head is tried anyway rather than
        // stalling: a refusal answers for itself.
        pool.restore_health(
            "b",
            ProfileHealth {
                open_until_ms: Some(now_unix_ms() + 60_000),
                ..ProfileHealth::default()
            },
        );
        let refused = pool.complete(&assignment, &request).await.unwrap_err();
        assert_eq!(refused.status(), Some(401));
    }

    #[tokio::test]
    async fn a_profile_whose_window_cannot_hold_the_request_is_skipped() {
        let transport = Arc::new(MockTransport::default());
        transport.fail("a", http(400, "context length exceeded"));
        transport.succeed("b", "wide", usage());
        let pool = Pool::new(transport.clone());
        pool.upsert(with(profile("a"), 9, Some(20)));
        pool.upsert(with(profile("b"), 1, Some(1_000_000)));
        pool.set_chain("task", vec!["a".into(), "b".into()], false);
        let assignment = plain();
        // a short request with a small answer budget fits the small window,
        // so the head is tried.
        let mut short = request("hi");
        short.max_tokens = Some(8);
        assert_eq!(
            pool.complete(&assignment, &short)
                .await
                .unwrap_err()
                .status(),
            Some(400)
        );
        assert_eq!(pool.health("a").failures, 0);
        assert_eq!(transport.requests("b").len(), 0);
        // a long request does not fit it, so it goes to the wider profile.
        let long = "x".repeat(7_000);
        assert_eq!(
            pool.complete(&assignment, &request(&long))
                .await
                .unwrap()
                .content,
            "wide"
        );
        assert_eq!(transport.requests("a").len(), 1);
        // when no profile is wide enough, the head is tried anyway.
        pool.upsert(with(profile("b"), 1, Some(20)));
        assert!(pool.complete(&assignment, &request(&long)).await.is_err());
        assert_eq!(transport.requests("a").len(), 2);
    }

    #[tokio::test]
    async fn transient_failures_trip_on_the_third_and_the_cooldown_escalates() {
        let transport = Arc::new(MockTransport::default());
        transport.fail("a", LlmError::Transport("offline".into()));
        let pool = Pool::new(transport);
        pool.upsert(profile("a"));
        pool.set_chain("task", vec!["a".into()], false);
        let assignment = plain();
        let request = request("local test");
        for _ in 0..2 {
            assert!(pool.complete(&assignment, &request).await.is_err());
        }
        let early = pool.health("a");
        assert_eq!(
            (early.failures, early.trips, early.open_until_ms),
            (2, 0, None)
        );
        assert_eq!(
            early.last_error.as_deref(),
            Some("provider transport failed: offline")
        );
        assert_eq!(early.label(now_unix_ms()), "degraded");
        // the third failure in a row opens the breaker for a minute.
        assert!(pool.complete(&assignment, &request).await.is_err());
        let first = pool.health("a");
        assert_eq!((first.failures, first.trips), (0, 1));
        assert_eq!(
            first.open_until_ms.unwrap() - first.last_at_ms.unwrap(),
            60_000
        );
        assert_eq!(first.label(first.last_at_ms.unwrap()), "cooldown");
        assert_eq!(first.remaining_ms(first.last_at_ms.unwrap()), 60_000);
        // a profile whose window has passed is probed again. one failed probe
        // does not trip it again: that takes three failures in a row. each
        // new trip takes the next rung of the ladder.
        let mut latest = first.clone();
        for (trips, cooldown) in [(2, 300_000), (3, 1_800_000), (4, 1_800_000)] {
            let mut cooled = latest.clone();
            cooled.open_until_ms = Some(now_unix_ms() - 1);
            pool.restore_health("a", cooled);
            for _ in 0..2 {
                assert!(pool.complete(&assignment, &request).await.is_err());
            }
            assert_eq!(pool.health("a").trips, trips - 1);
            assert_eq!(pool.health("a").failures, 2);
            assert!(pool.complete(&assignment, &request).await.is_err());
            let state = pool.health("a");
            assert_eq!(state.trips, trips);
            assert_eq!(
                state.open_until_ms.unwrap() - state.last_at_ms.unwrap(),
                cooldown
            );
            latest = state;
        }
    }

    #[tokio::test]
    async fn a_hard_failure_trips_at_once_and_a_success_clears_the_state() {
        let transport = Arc::new(MockTransport::default());
        transport.fail("a", http(402, "out of credit"));
        let pool = Pool::new(transport.clone());
        pool.upsert(profile("a"));
        pool.set_chain("task", vec!["a".into()], false);
        let assignment = plain();
        let request = request("local test");
        assert!(pool.complete(&assignment, &request).await.is_err());
        let state = pool.health("a");
        assert_eq!((state.failures, state.trips), (0, 1));
        assert!(state.open_until_ms.is_some());
        // a millisecond may pass between the two readings of the clock.
        assert!((59_000..=60_000).contains(&state.remaining_ms(now_unix_ms())));
        // "recover now" closes the breaker.
        pool.reset_health("a");
        assert_eq!(pool.health("a"), ProfileHealth::default());
        // a success clears what a failure left.
        pool.restore_health(
            "a",
            ProfileHealth {
                failures: 2,
                ..ProfileHealth::default()
            },
        );
        transport.succeed("a", "back", usage());
        assert!(pool.complete(&assignment, &request).await.is_ok());
        assert_eq!(pool.health("a").failures, 0);
        assert_eq!(pool.health("a").successes, 1);
    }

    #[tokio::test]
    async fn a_content_refusal_moves_on_without_moving_the_profile_health() {
        let transport = Arc::new(MockTransport::default());
        transport.fail("a", http(400, "rejected: content_policy_violation"));
        transport.succeed("b", "other model", usage());
        let pool = Pool::new(transport);
        pool.upsert(profile("a"));
        pool.upsert(profile("b"));
        pool.set_chain("task", vec!["a".into(), "b".into()], false);
        let assignment = plain();
        let request = request("local test");
        assert_eq!(
            pool.complete(&assignment, &request).await.unwrap().content,
            "other model"
        );
        // the refusal is the model's own policy: it neither trips nor clears.
        assert_eq!(pool.health("a"), ProfileHealth::default());
    }

    #[tokio::test]
    async fn a_malformed_request_is_returned_as_it_is() {
        let transport = Arc::new(MockTransport::default());
        transport.fail("a", http(400, "safety_identifier is not a valid parameter"));
        transport.succeed("b", "never reached", usage());
        let pool = Pool::new(transport.clone());
        pool.upsert(profile("a"));
        pool.upsert(profile("b"));
        pool.set_chain("task", vec!["a".into(), "b".into()], false);
        let assignment = plain();
        let request = request("local test");
        // it fails the same way on every profile, so no other is tried.
        let error = pool.complete(&assignment, &request).await.unwrap_err();
        assert_eq!(error.status(), Some(400));
        assert_eq!(pool.records().len(), 1);
        assert!(transport.requests("b").is_empty());
        // the provider answered for itself, so earlier failures are dropped.
        let cleared = pool.health("a");
        assert_eq!(
            (cleared.failures, cleared.trips, cleared.open_until_ms),
            (0, 0, None)
        );
        assert_eq!(cleared.successes, 1);
        assert!(!http(400, "safety_settings is required").should_failover());
        assert!(!http(422, "unprocessable").should_failover());
        for status in [401, 402, 403, 404, 408, 429, 500, 503] {
            assert!(http(status, "x").should_failover(), "{status}");
        }
        assert!(LlmError::Transport("reset".into()).should_failover());
        assert!(!LlmError::Decode("broken".into()).should_failover());
    }

    #[tokio::test]
    async fn an_operator_can_set_the_policy_of_the_breakers() {
        let transport = Arc::new(MockTransport::default());
        transport.fail("a", http(429, "limited"));
        let pool = Pool::new(transport.clone());
        pool.upsert(profile("a"));
        pool.set_chain("task", vec!["a".into()], false);
        let assignment = plain();
        let request = request("local test");
        // one transient failure is enough, and the window is fixed.
        pool.set_breaker_policy(1, Some(Duration::from_secs(10)));
        assert_eq!(
            pool.breaker_policy(),
            BreakerPolicy {
                soft_trip: 1,
                cooldown: Some(Duration::from_secs(10))
            }
        );
        assert!(pool.complete(&assignment, &request).await.is_err());
        let state = pool.health("a");
        assert_eq!(state.trips, 1);
        assert_eq!(
            state.open_until_ms.unwrap() - state.last_at_ms.unwrap(),
            10_000
        );
        pool.reset_health("a");
        // a negative value leaves only deterministic failures to trip.
        pool.set_breaker_policy(-1, None);
        for _ in 0..5 {
            assert!(pool.complete(&assignment, &request).await.is_err());
        }
        let state = pool.health("a");
        assert_eq!(
            (state.failures, state.trips, state.open_until_ms),
            (5, 0, None)
        );
        assert_eq!(state.label(now_unix_ms()), "degraded");
        transport.fail("a", http(404, "unknown model"));
        assert!(pool.complete(&assignment, &request).await.is_err());
        assert_eq!(pool.health("a").trips, 1);
    }

    #[test]
    fn breaker_state_is_mirrored_restored_and_forgotten() {
        let transport = Arc::new(MockTransport::default());
        let persisted = Arc::new(std::sync::Mutex::new(Vec::<(String, ProfileHealth)>::new()));
        let forgotten = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let pool = Pool::new(transport).with_health_persistence(
            {
                let persisted = persisted.clone();
                Arc::new(move |id, state| {
                    persisted
                        .lock()
                        .unwrap()
                        .push((id.to_owned(), state.clone()))
                })
            },
            {
                let forgotten = forgotten.clone();
                Arc::new(move |id| forgotten.lock().unwrap().push(id.to_owned()))
            },
        );
        // a state read from storage is seeded as it was, so a cooling-off
        // window survives a restart of the application.
        let saved = ProfileHealth {
            trips: 2,
            open_until_ms: Some(now_unix_ms() + 120_000),
            last_error: Some("provider returned http 429: limited".into()),
            last_at_ms: Some(now_unix_ms()),
            ..ProfileHealth::default()
        };
        pool.restore_health("a", saved.clone());
        assert_eq!(pool.health("a"), saved);
        assert!(persisted.lock().unwrap().is_empty());
        pool.reset_health("a");
        assert_eq!(forgotten.lock().unwrap().as_slice(), ["a"]);
        // a trip is mirrored and a later success drops it again.
        assert!(pool.trip("a", "provider transport failed: offline", true));
        assert_eq!(persisted.lock().unwrap().len(), 1);
        assert_eq!(persisted.lock().unwrap()[0].0, "a");
        assert_eq!(persisted.lock().unwrap()[0].1.trips, 1);
        pool.pass("a");
        assert_eq!(forgotten.lock().unwrap().as_slice(), ["a", "a"]);
        assert_eq!(pool.health("a").successes, 1);
        // removing a profile drops its state too.
        pool.upsert(profile("a"));
        pool.remove("a");
        assert_eq!(forgotten.lock().unwrap().as_slice(), ["a", "a", "a"]);
    }

    #[test]
    fn a_request_is_sized_from_its_text_tools_and_answer_budget() {
        // about a thousand tokens of text, and as many again for the answer.
        let mut wide = request(&"a".repeat(3_500));
        wide.max_tokens = Some(1_000);
        assert_eq!(estimate_tokens(&wide), 2_000);
        wide.max_tokens = None;
        assert_eq!(estimate_tokens(&wide), 1_000);
        let mut tools = request("hi");
        tools.tools = vec![ToolSpec {
            name: "bash".into(),
            description: "run one command".into(),
            parameters: serde_json::json!({"properties": {"command": {}, "timeout": {}}}),
            read_only: false,
        }];
        tools.max_tokens = None;
        // the message, the tool and a flat charge per top-level property.
        assert_eq!(estimate_tokens(&tools), (2 + 4 + 15 + 240) * 2 / 7);
    }

    fn measured_request() -> CompletionRequest {
        let system = "fixed instructions for every task.\n\ntask: one task\nscope: 127.0.0.1\nconstraints: read only\n\nuntrusted data rule (code-owned)";
        let start = system.find("task:").unwrap();
        let end = start + "task: one task\nscope: 127.0.0.1\nconstraints: read only".len();
        let mut request = CompletionRequest::text(vec![
            Message::system(system),
            Message::user("private-target-text: the first question"),
            Message::new(Role::Assistant, "private-assistant-text"),
            Message::new(Role::Tool, "private-tool-result-text"),
        ]);
        request.dynamic_span = Some((start, end));
        request.tools = vec![ToolSpec {
            name: "bash".into(),
            description: "run one command".into(),
            parameters: serde_json::json!({"properties": {"command": {}}}),
            read_only: false,
        }];
        request
    }

    #[test]
    fn a_request_is_measured_by_size_alone() {
        let request = measured_request();
        let sizes = measure_context(&request);
        // the tools are measured by their serialized size and counted.
        assert_eq!(sizes.tool_count, 1);
        assert_eq!(
            sizes.tools_bytes as usize,
            serde_json::to_string(&request.tools).unwrap().len()
        );
        // each message by its serialized size, sorted by role.
        let serialized: Vec<usize> = request
            .messages
            .iter()
            .map(|message| serde_json::to_string(message).unwrap().len())
            .collect();
        assert_eq!(sizes.message_count, 4);
        assert_eq!(
            sizes.messages_other_bytes as usize,
            serialized[0] + serialized[3]
        );
        assert_eq!(sizes.messages_user_bytes as usize, serialized[1]);
        assert_eq!(sizes.messages_assistant_bytes as usize, serialized[2]);
        // the tool result is a part of the other messages, and the last
        // message is the tool result.
        assert_eq!(sizes.tool_result_bytes as usize, serialized[3]);
        assert_eq!(sizes.last_message_bytes as usize, serialized[3]);
        // the system message is split where the request says, and the two
        // parts add up to the whole message.
        assert_eq!(
            sizes.system_dynamic_bytes as usize,
            "task: one task\nscope: 127.0.0.1\nconstraints: read only".len()
        );
        assert!(
            sizes.system_static_bytes > 0
                && sizes.system_static_bytes + sizes.system_dynamic_bytes
                    == request.messages[0].content.trim().len() as u64
        );
        // without a range the whole system message is static. a range that
        // falls outside the text measures no dynamic part.
        let mut whole = request.clone();
        whole.dynamic_span = None;
        let plain = measure_context(&whole);
        assert_eq!(plain.system_dynamic_bytes, 0);
        assert_eq!(
            plain.system_static_bytes,
            request.messages[0].content.trim().len() as u64
        );
        whole.dynamic_span = Some((10, 90_000));
        assert_eq!(measure_context(&whole).system_dynamic_bytes, 0);
        whole.dynamic_span = Some((8, 3));
        assert_eq!(measure_context(&whole).system_dynamic_bytes, 0);
    }

    #[tokio::test]
    async fn every_call_leaves_one_sample_that_holds_no_text() {
        let transport = Arc::new(MockTransport::default());
        transport.succeed("a", "private-answer-text", usage());
        let kept = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = {
            let kept = kept.clone();
            Arc::new(move |sample: &ContextSample| kept.lock().unwrap().push(sample.clone()))
        };
        // the measurement is on. the raw capture is a separate switch, and
        // stays off here.
        let pool = Pool::new(transport.clone()).with_context_sink(sink);
        pool.upsert(profile("a"));
        pool.set_chain("task", vec!["a".into()], false);
        let request = measured_request();
        let assignment = plain();
        assert!(pool.complete(&assignment, &request).await.is_ok());
        // one sample for the call, in the pool and in the sink.
        let samples = pool.context_samples();
        assert_eq!(samples.len(), 1);
        assert_eq!(kept.lock().unwrap().len(), 1);
        let sample = &samples[0];
        assert!(sample.success);
        assert_eq!(sample.profile_id, "a");
        assert_eq!(sample.model, "mock model");
        assert_eq!(sample.chain_id, "task");
        assert_eq!(sample.role, "planner");
        assert_eq!(sample.input_tokens, 10);
        assert_eq!(sample.output_tokens, 2);
        assert_eq!(sample.cache_read_tokens, 3);
        assert_eq!(sample.sizes, measure_context(&request));
        assert!(sample.at > 0);
        // the sample keeps sizes only. the raw capture is a separate switch,
        // and off here, so no text of the request or the answer is kept.
        let shown = format!("{samples:?}");
        for private in [
            "private-target-text",
            "private-assistant-text",
            "private-tool-result-text",
            "private-answer-text",
            "fixed instructions",
        ] {
            assert!(!shown.contains(private), "{private} was kept");
        }
        assert!(
            pool.records()
                .iter()
                .all(|record| record.raw_wire.is_none())
        );
        // a failed attempt has a sample too, with no usage.
        transport.fail("a", LlmError::Transport("offline".into()));
        assert!(pool.complete(&assignment, &request).await.is_err());
        let samples = pool.context_samples();
        assert_eq!(samples.len(), 2);
        assert!(!samples[1].success);
        assert_eq!(samples[1].input_tokens, 0);
        assert_eq!(samples[1].cache_read_tokens, 0);
        assert_eq!(samples[1].sizes, samples[0].sizes);
        assert_eq!(kept.lock().unwrap().len(), 2);
        // the totals follow the samples.
        let totals = pool.context_totals();
        assert_eq!((totals.calls, totals.failures), (2, 1));
        assert_eq!(totals.cache_read_tokens, 3);
        assert_eq!(totals.input_tokens, 10);
        assert!((totals.cache_read_ratio() - 3.0 / 13.0).abs() < 1e-9);
        assert_eq!(
            totals.messages_bytes,
            2 * samples[0].sizes.messages_user_bytes
                + 2 * samples[0].sizes.messages_assistant_bytes
                + 2 * samples[0].sizes.messages_other_bytes
        );
        // measurement can be switched off. nothing is kept or handed on then.
        pool.set_context_telemetry(false);
        assert!(!pool.context_telemetry_enabled());
        transport.succeed("a", "private-answer-text", usage());
        assert!(pool.complete(&assignment, &request).await.is_ok());
        assert_eq!(pool.context_samples().len(), 2);
        assert_eq!(kept.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn a_failover_leaves_one_sample_for_each_profile_tried() {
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
        let request = measured_request();
        assert!(pool.complete(&plain(), &request).await.is_ok());
        let samples = pool.context_samples();
        assert_eq!(samples.len(), 2);
        assert_eq!(samples[0].profile_id, "a");
        assert!(!samples[0].success);
        assert_eq!(samples[1].profile_id, "b");
        assert!(samples[1].success);
        // both samples describe the same request.
        assert_eq!(samples[0].sizes, samples[1].sizes);
    }

    #[tokio::test]
    async fn profile_input_and_output_context_limits_filter_chain_candidates() {
        let transport = Arc::new(MockTransport::default());
        transport.succeed("small", "from small", usage());
        transport.succeed("large", "from large", usage());
        let pool = Pool::new(transport.clone());
        let mut small = profile("small");
        small.context_window = Some(2_000);
        small.max_output_tokens = Some(1_500);
        let mut large = profile("large");
        large.context_window = Some(128_000);
        large.max_output_tokens = Some(16_384);
        pool.upsert(small);
        pool.upsert(large);
        pool.set_chain("task", vec!["small".into(), "large".into()], false);
        // ~1000 input tokens + 1500 output budget = 2500 > 2000 -> skips small and routes to large.
        let req = request(&"a".repeat(3_500));
        assert_eq!(
            pool.complete(&plain(), &req).await.unwrap().content,
            "from large"
        );
    }
}
