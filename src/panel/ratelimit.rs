//! Small in-process rate limiter for panel authentication.
//!
//! A single panel process handles all login traffic in the current deployment
//! model, so an in-memory limiter is enough to stop password spraying. The
//! state is intentionally per-process: a restart clears blocks, which is safer
//! than persisting attacker-controlled timers in the database.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
struct Bucket {
    attempts: Vec<Instant>,
    blocked_until: Option<Instant>,
}

impl Bucket {
    fn prune(&mut self, now: Instant, window: Duration) {
        self.attempts.retain(|at| now.duration_since(*at) <= window);
        if self.blocked_until.is_some_and(|until| until <= now) {
            self.blocked_until = None;
        }
    }

    fn empty(&self) -> bool {
        self.attempts.is_empty() && self.blocked_until.is_none()
    }
}

#[derive(Debug, Clone)]
pub struct LoginLimiter {
    window: Duration,
    max_attempts: u32,
    block_for: Duration,
    buckets: BTreeMap<String, Bucket>,
}

impl LoginLimiter {
    pub fn new(window: Duration, max_attempts: u32, block_for: Duration) -> Self {
        Self {
            window,
            max_attempts: max_attempts.max(1),
            block_for,
            buckets: BTreeMap::new(),
        }
    }

    pub fn from_env() -> Self {
        Self::from_env_named(
            "SHEED_LOGIN_WINDOW_SECS",
            "SHEED_LOGIN_MAX_ATTEMPTS",
            "SHEED_LOGIN_BLOCK_SECS",
            300,
            10,
            900,
        )
    }

    /// Build a limiter from explicitly named environment variables.
    pub fn from_env_named(
        window_var: &str,
        max_var: &str,
        block_var: &str,
        default_window_secs: u64,
        default_max_attempts: u32,
        default_block_secs: u64,
    ) -> Self {
        let window = env_duration(window_var, default_window_secs);
        let block = env_duration(block_var, default_block_secs);
        let max = std::env::var(max_var)
            .ok()
            .and_then(|value| value.parse::<u32>().ok())
            .filter(|value| *value > 0)
            .unwrap_or(default_max_attempts);
        Self::new(window, max, block)
    }

    /// Configured `(window, max_attempts, block)` policy, used to mirror the
    /// same limits into the shared database voucher limiter.
    pub fn policy(&self) -> (Duration, u32, Duration) {
        (self.window, self.max_attempts, self.block_for)
    }

    /// Check all keys. If any key is blocked, return the longest remaining
    /// block. Expired windows are pruned first.
    pub fn check(&mut self, keys: &[String]) -> Option<Duration> {
        let now = Instant::now();
        let mut blocked: Option<Duration> = None;
        for key in keys {
            if let Some(bucket) = self.buckets.get_mut(key) {
                bucket.prune(now, self.window);
                if let Some(until) = bucket.blocked_until {
                    let remaining = until.saturating_duration_since(now);
                    blocked = Some(blocked.map_or(remaining, |value| value.max(remaining)));
                }
            }
        }
        self.buckets.retain(|_, bucket| !bucket.empty());
        blocked
    }

    /// Atomically check blocks and consume one attempt for every key. Returns
    /// the longest remaining block without consuming attempts when blocked.
    pub fn try_acquire(&mut self, keys: &[String]) -> Option<Duration> {
        let now = Instant::now();
        let mut blocked: Option<Duration> = None;
        for key in keys {
            if let Some(bucket) = self.buckets.get_mut(key) {
                bucket.prune(now, self.window);
                if let Some(until) = bucket.blocked_until {
                    let remaining = until.saturating_duration_since(now);
                    blocked = Some(blocked.map_or(remaining, |value| value.max(remaining)));
                }
            }
        }
        self.buckets.retain(|_, bucket| !bucket.empty());
        if blocked.is_some() {
            return blocked;
        }
        for key in keys {
            let bucket = self.buckets.entry(key.clone()).or_insert_with(|| Bucket {
                attempts: Vec::new(),
                blocked_until: None,
            });
            bucket.prune(now, self.window);
            bucket.attempts.push(now);
            if bucket.attempts.len() >= self.max_attempts as usize {
                bucket.blocked_until = Some(now + self.block_for);
                bucket.attempts.clear();
            }
        }
        None
    }

    /// Record a failed attempt for every key and block when any key exceeds
    /// the configured threshold.
    pub fn record_failure(&mut self, keys: &[String]) {
        let now = Instant::now();
        for key in keys {
            let bucket = self.buckets.entry(key.clone()).or_insert_with(|| Bucket {
                attempts: Vec::new(),
                blocked_until: None,
            });
            bucket.prune(now, self.window);
            bucket.attempts.push(now);
            if bucket.attempts.len() >= self.max_attempts as usize {
                bucket.blocked_until = Some(now + self.block_for);
                bucket.attempts.clear();
            }
        }
        self.buckets.retain(|_, bucket| !bucket.empty());
    }

    /// Clear both the attempt history and any block for the keys. Called after
    /// a successful login.
    pub fn record_success(&mut self, keys: &[String]) {
        for key in keys {
            self.buckets.remove(key);
        }
    }
}

impl Default for LoginLimiter {
    fn default() -> Self {
        Self::from_env()
    }
}

fn env_duration(name: &str, default_secs: u64) -> Duration {
    let secs = std::env::var(name)
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(default_secs);
    Duration::from_secs(secs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> Vec<String> {
        vec!["ip:127.0.0.1".into(), "user:root".into()]
    }

    #[test]
    fn blocks_after_the_configured_failure_count() {
        let mut limiter = LoginLimiter::new(Duration::from_secs(60), 3, Duration::from_secs(120));
        let keys = keys();
        limiter.record_failure(&keys);
        limiter.record_failure(&keys);
        assert!(limiter.check(&keys).is_none());
        limiter.record_failure(&keys);
        let remaining = limiter.check(&keys).expect("blocked");
        assert!(remaining.as_secs() >= 100, "{remaining:?}");
    }

    #[test]
    fn success_clears_attempts_and_blocks() {
        let mut limiter = LoginLimiter::new(Duration::from_secs(60), 1, Duration::from_secs(120));
        let keys = keys();
        limiter.record_failure(&keys);
        assert!(limiter.check(&keys).is_some());
        limiter.record_success(&keys);
        assert!(limiter.check(&keys).is_none());
    }

    #[test]
    fn unrelated_keys_are_not_blocked() {
        let mut limiter = LoginLimiter::new(Duration::from_secs(60), 1, Duration::from_secs(120));
        limiter.record_failure(&keys());
        assert!(
            limiter
                .check(&["ip:192.0.2.10".into(), "user:other".into()])
                .is_none()
        );
    }
}
