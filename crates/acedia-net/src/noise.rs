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
    profile: NoiseProfile,
    hosts: Arc<Mutex<BTreeMap<String, HostState>>>,
}

impl NoiseGovernor {
    pub fn new(profile: NoiseProfile) -> Self {
        Self {
            profile,
            hosts: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    pub fn set_profile(&mut self, profile: NoiseProfile) {
        self.profile = profile;
        self.hosts.lock().clear();
    }

    pub async fn acquire(&self, host: &str) -> NoisePermit {
        let host = host.trim_end_matches('.').to_lowercase();
        let Some((rate, burst, in_flight)) = self.profile.limits() else {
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
