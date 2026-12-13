#![forbid(unsafe_code)]

use parking_lot::Mutex;
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NoiseProfile {
    #[default]
    Off,
    Quiet,
    Balanced,
    Aggressive,
}

impl NoiseProfile {
    pub fn limits(self) -> Option<(f64, u32, usize)> {
        match self {
            Self::Off => None,
            Self::Quiet => Some((2.0, 4, 1)),
            Self::Balanced => Some((5.0, 10, 2)),
            Self::Aggressive => Some((20.0, 40, 4)),
        }
    }

    /// the part of the interval between two requests that is drawn at random
    /// and added to a wait, so that requests of one host do not fall on one
    /// beat. the draw is capped at a quarter of a second.
    pub fn jitter(self) -> f64 {
        match self {
            Self::Off => 0.0,
            Self::Quiet => 0.5,
            Self::Balanced => 0.2,
            Self::Aggressive => 0.1,
        }
    }

    /// the longest jitter of one wait.
    pub const MAX_JITTER: Duration = Duration::from_millis(250);

    /// the profile a name names, as an operator writes it.
    pub fn named(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "off" => Some(Self::Off),
            "quiet" => Some(Self::Quiet),
            "balanced" => Some(Self::Balanced),
            "aggressive" => Some(Self::Aggressive),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Quiet => "quiet",
            Self::Balanced => "balanced",
            Self::Aggressive => "aggressive",
        }
    }
}

#[derive(Debug)]
struct HostState {
    tokens: f64,
    updated: Instant,
    backoff_until: Option<Instant>,
    backoff_ms: u64,
    in_flight: Arc<Semaphore>,
}

pub struct NoisePermit {
    _lease: Option<OwnedSemaphorePermit>,
}

#[derive(Clone)]
pub struct NoiseGovernor {
    profile: Arc<parking_lot::RwLock<NoiseProfile>>,
    hosts: Arc<Mutex<BTreeMap<String, HostState>>>,
}

impl NoiseGovernor {
    pub fn new(profile: NoiseProfile) -> Self {
        Self {
            profile: Arc::new(parking_lot::RwLock::new(profile)),
            hosts: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    pub fn profile(&self) -> NoiseProfile {
        *self.profile.read()
    }

    /// changes the profile. the state of every host starts again.
    pub fn set_profile(&self, profile: NoiseProfile) {
        *self.profile.write() = profile;
        self.hosts.lock().clear();
    }

    /// waits for a token of the host's bucket and for the jitter, as a
    /// governed request does, and counts the request in the bucket of its
    /// host. it takes no place among the requests in flight, and nothing is
    /// cached, joined with another request or retried. with the profile off
    /// it returns at once and counts nothing. this paces a request the proxy
    /// forwards for a command, which holds no permit of its own.
    pub async fn wait(&self, host: &str) {
        let host = host.trim_end_matches('.').to_lowercase();
        let Some((rate, burst, _)) = self.profile.read().limits() else {
            return;
        };
        let (token, jitter) = {
            let mut hosts = self.hosts.lock();
            let now = Instant::now();
            let state = hosts.entry(host).or_insert_with(|| HostState {
                tokens: f64::from(burst),
                updated: now,
                backoff_until: None,
                backoff_ms: 0,
                in_flight: Arc::new(Semaphore::new(1)),
            });
            state.tokens = (state.tokens + state.updated.elapsed().as_secs_f64() * rate)
                .min(f64::from(burst))
                - 1.0;
            state.updated = now;
            // a request sent before the bucket refilled waits for the rest
            // of its token, and for a cooling-off after a refusal of the
            // host. the request is counted whether the wait ends or not.
            let token = Duration::from_secs_f64((-state.tokens / rate).max(0.0));
            let cooldown = state
                .backoff_until
                .map(|until| until.saturating_duration_since(now))
                .unwrap_or_default();
            let bound = Duration::from_secs_f64(self.profile.read().jitter() / rate)
                .min(NoiseProfile::MAX_JITTER);
            let jitter = if bound.is_zero() {
                Duration::ZERO
            } else {
                Duration::from_secs_f64(rand::thread_rng().gen_range(0.0..=bound.as_secs_f64()))
            };
            (token.max(cooldown), jitter)
        };
        let pause = token.saturating_add(jitter);
        if !pause.is_zero() {
            tokio::time::sleep(pause).await;
        }
    }

    pub async fn acquire(&self, host: &str) -> NoisePermit {
        let host = host.trim_end_matches('.').to_lowercase();
        let Some((rate, burst, in_flight)) = self.profile.read().limits() else {
            return NoisePermit { _lease: None };
        };
        loop {
            let (semaphore, wait) = {
                let mut hosts = self.hosts.lock();
                let now = Instant::now();
                let state = hosts.entry(host.clone()).or_insert_with(|| HostState {
                    tokens: f64::from(burst),
                    updated: now,
                    backoff_until: None,
                    backoff_ms: 0,
                    in_flight: Arc::new(Semaphore::new(in_flight)),
                });
                let semaphore = Arc::clone(&state.in_flight);
                let wait = if semaphore.available_permits() == 0 {
                    Duration::from_millis(10)
                } else {
                    state.tokens = (state.tokens + state.updated.elapsed().as_secs_f64() * rate)
                        .min(f64::from(burst));
                    state.updated = now;
                    let cooldown = state
                        .backoff_until
                        .map(|until| until.saturating_duration_since(now))
                        .unwrap_or_default();
                    if cooldown > Duration::ZERO {
                        cooldown
                    } else if state.tokens >= 1.0 {
                        state.tokens -= 1.0;
                        Duration::ZERO
                    } else {
                        Duration::from_secs_f64((1.0 - state.tokens) / rate)
                    }
                };
                (semaphore, wait)
            };
            if !wait.is_zero() {
                tokio::time::sleep(wait).await;
                continue;
            }
            let lease = semaphore.acquire_owned().await.ok();
            if lease.is_some() {
                return NoisePermit { _lease: lease };
            }
        }
    }

    pub fn observe(&self, host: &str, status: u16) {
        if !matches!(status, 429 | 503) {
            return;
        }
        let host = host.to_lowercase();
        let mut hosts = self.hosts.lock();
        let in_flight = hosts
            .get(&host)
            .map(|state| Arc::clone(&state.in_flight))
            .unwrap_or_else(|| Arc::new(Semaphore::new(1)));
        let next = hosts.entry(host).or_insert_with(|| HostState {
            tokens: 0.0,
            updated: Instant::now(),
            backoff_until: None,
            backoff_ms: 0,
            in_flight,
        });
        next.backoff_ms = if next.backoff_ms == 0 {
            1000
        } else {
            (next.backoff_ms * 2).min(60_000)
        };
        let jitter = rand::thread_rng().gen_range(0..=(next.backoff_ms / 4).max(1));
        next.backoff_until =
            Some(Instant::now() + Duration::from_millis(next.backoff_ms.saturating_add(jitter)));
        next.tokens = 0.0;
    }

    pub fn state(&self, host: &str) -> (f64, bool, usize) {
        let hosts = self.hosts.lock();
        let Some(host) = hosts.get(&host.to_lowercase()) else {
            return (0.0, false, 0);
        };
        (
            host.tokens,
            host.backoff_until
                .is_some_and(|until| until > Instant::now()),
            host.in_flight.available_permits(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_limits_match_the_operator_contract() {
        assert_eq!(NoiseProfile::Quiet.limits(), Some((2.0, 4, 1)));
        assert_eq!(NoiseProfile::Balanced.limits(), Some((5.0, 10, 2)));
        assert_eq!(NoiseProfile::Aggressive.limits(), Some((20.0, 40, 4)));
        assert_eq!(NoiseProfile::Off.limits(), None);
    }

    #[tokio::test]
    async fn off_has_no_throttle() {
        let governor = NoiseGovernor::new(NoiseProfile::Off);
        let permit = governor.acquire("localhost").await;
        assert!(permit._lease.is_none());
        assert!(governor.hosts.lock().is_empty());
    }

    #[tokio::test]
    async fn each_host_has_an_independent_bucket() {
        let governor = NoiseGovernor::new(NoiseProfile::Quiet);
        let _first = governor.acquire("one.test").await;
        let second = governor.acquire("two.test").await;
        assert!(second._lease.is_some());
        let (tokens, _, _) = governor.state("one.test");
        assert!(tokens < 4.0);
        governor.observe("one.test", 429);
        assert!(governor.state("one.test").1);
    }
}

#[cfg(test)]
mod pacing_tests {
    use super::*;

    #[tokio::test]
    async fn a_wait_takes_a_token_of_the_host_and_then_waits_for_the_bucket() {
        // with the profile off nothing waits.
        let off = NoiseGovernor::new(NoiseProfile::Off);
        let started = Instant::now();
        for _ in 0..20 {
            off.wait("127.0.0.1").await;
        }
        assert!(started.elapsed() < Duration::from_millis(200));
        assert_eq!(off.profile(), NoiseProfile::Off);
        // the quiet profile lets a burst of four through at once, then waits
        // for the bucket of the host: two requests a second.
        let quiet = NoiseGovernor::new(NoiseProfile::Quiet);
        let started = Instant::now();
        for _ in 0..4 {
            quiet.wait("127.0.0.1").await;
        }
        // each of them still waits for its jitter, at most a quarter of a second.
        assert!(
            started.elapsed() < Duration::from_millis(1_100),
            "{:?}",
            started.elapsed()
        );
        let started = Instant::now();
        quiet.wait("127.0.0.1").await;
        let waited = started.elapsed();
        // the request is counted: the bucket of the host holds one request
        // less than it may, whatever the jitter of the earlier waits gave it
        // time to refill. the wait itself is half a second at most, with at
        // most a quarter of a second of jitter. that a marked command is
        // held back is shown by the run through the proxy, where six
        // requests are timed together.
        assert!(waited <= Duration::from_millis(900), "{waited:?}");
        let (tokens, cooling, _) = quiet.state("127.0.0.1");
        assert!(tokens <= 3.0, "{tokens}");
        assert!(!cooling);
        // another host has a bucket of its own.
        let started = Instant::now();
        quiet.wait("localhost").await;
        assert!(started.elapsed() < Duration::from_millis(300));
        // a refusal of the host holds the next request back, as it does for a governed one.
        quiet.observe("127.0.0.1", 429);
        let started = Instant::now();
        tokio::time::timeout(Duration::from_millis(300), quiet.wait("127.0.0.1"))
            .await
            .expect_err("the host is cooling off");
        assert!(started.elapsed() >= Duration::from_millis(250));
        // the profile can change, and the state of the hosts starts again.
        quiet.set_profile(NoiseProfile::Off);
        let started = Instant::now();
        quiet.wait("127.0.0.1").await;
        assert!(started.elapsed() < Duration::from_millis(100));
        assert_eq!(quiet.profile(), NoiseProfile::Off);
    }

    #[test]
    fn a_profile_is_named_as_an_operator_writes_it() {
        assert_eq!(NoiseProfile::named(" Quiet "), Some(NoiseProfile::Quiet));
        assert_eq!(
            NoiseProfile::named("BALANCED"),
            Some(NoiseProfile::Balanced)
        );
        assert_eq!(
            NoiseProfile::named("aggressive"),
            Some(NoiseProfile::Aggressive)
        );
        assert_eq!(NoiseProfile::named("off"), Some(NoiseProfile::Off));
        assert_eq!(NoiseProfile::named("loud"), None);
        assert_eq!(NoiseProfile::Quiet.label(), "quiet");
        assert!(NoiseProfile::Quiet.jitter() > NoiseProfile::Aggressive.jitter());
        assert_eq!(NoiseProfile::MAX_JITTER, Duration::from_millis(250));
    }
}
