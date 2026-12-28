//! Bounded rate limiters: per-session command token buckets and per-profile
//! new-cold-key windows.
//!
//! Entries are explicitly bounded in cardinality. Buckets refreshed by ordinary
//! traffic are evicted by oldest/last-refill rather than refusing newcomers
//! forever. Every check takes an explicit `now`.

use std::time::Duration;

use dashmap::DashMap;
use tokio::time::Instant;

use super::types::{ProfileId, SessionId, elapsed_since};

/// Commands per second allowed per session.
pub const COMMAND_RATE_PER_SECOND: f64 = 30.0;

/// Burst capacity per session (60 commands).
pub const COMMAND_BURST: f64 = 60.0;

/// Idle command-bucket eviction age.
pub const COMMAND_BUCKET_IDLE_TTL: Duration = Duration::from_secs(5 * 60);

/// Default maximum command buckets tracked.
pub const MAX_COMMAND_BUCKETS: usize = 1024;

/// New cold-fetch keys allowed per profile per minute.
pub const NEW_COLD_KEYS_PER_MINUTE: u32 = 10;

/// Cold-key rate window.
pub const COLD_KEY_WINDOW: Duration = Duration::from_secs(60);

/// Cold-key profile entry idle eviction age.
pub const COLD_KEY_PROFILE_IDLE_TTL: Duration = Duration::from_secs(5 * 60);

/// Default maximum profile cold-key entries tracked.
pub const MAX_COLD_KEY_PROFILES: usize = 1024;

/// HTTP status used for saturated requests.
pub const TOO_MANY_REQUESTS_STATUS: u16 = 429;

/// Maximum unauthenticated WebSocket frame before reassembly.
pub const MAX_UNAUTHENTICATED_FRAME_BYTES: usize = 2 * 1024;

/// Maximum authenticated control message after reassembly.
pub const MAX_AUTHENTICATED_CONTROL_MESSAGE_BYTES: usize = 64 * 1024;

/// Deadline for the first authentication frame after upgrade.
pub const AUTH_FRAME_DEADLINE: Duration = Duration::from_secs(5);

/// 429 metadata for HTTP saturation responses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RateLimitMeta {
    pub status: u16,
    pub retry_after_secs: u64,
}

/// Rejection with the wait time before the next unit is available.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RateLimitRejection {
    retry_after: Duration,
}

impl RateLimitRejection {
    pub fn new(retry_after: Duration) -> Self {
        Self { retry_after }
    }

    pub fn retry_after(&self) -> Duration {
        self.retry_after
    }

    pub fn retry_after_secs(&self) -> u64 {
        let secs = self.retry_after.as_secs_f64().ceil() as u64;
        secs.max(1)
    }

    /// Emit 429 semantics metadata (`Retry-After` seconds rounded up, min 1).
    pub fn metadata(&self) -> RateLimitMeta {
        RateLimitMeta {
            status: TOO_MANY_REQUESTS_STATUS,
            retry_after_secs: self.retry_after_secs(),
        }
    }
}

impl std::fmt::Display for RateLimitRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "rate limit exceeded; retry after {}s",
            self.retry_after_secs()
        )
    }
}

impl std::error::Error for RateLimitRejection {}

struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
}

struct ColdKeyWindow {
    window_start: Instant,
    count: u32,
    last_seen: Instant,
}

/// Bounded token-bucket command limiter plus new-cold-key limiter.
pub struct RateLimiter {
    buckets: DashMap<SessionId, TokenBucket>,
    cold_profiles: DashMap<ProfileId, ColdKeyWindow>,
    rate_per_second: f64,
    burst: f64,
    max_buckets: usize,
    max_cold_profiles: usize,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl RateLimiter {
    pub fn new() -> Self {
        Self::with_capacities(MAX_COMMAND_BUCKETS, MAX_COLD_KEY_PROFILES)
    }

    pub fn with_capacities(max_buckets: usize, max_cold_profiles: usize) -> Self {
        Self {
            buckets: DashMap::new(),
            cold_profiles: DashMap::new(),
            rate_per_second: COMMAND_RATE_PER_SECOND,
            burst: COMMAND_BURST,
            max_buckets,
            max_cold_profiles,
        }
    }

    /// Charge one command to `session_id`. Returns a 429 rejection when no
    /// token is available; tokens refill continuously up to the burst cap.
    pub fn check_command(
        &self,
        session_id: SessionId,
        now: Instant,
    ) -> Result<(), RateLimitRejection> {
        if !self.buckets.contains_key(&session_id) {
            if self.buckets.len() >= self.max_buckets {
                self.evict_idle_buckets(now);
                if self.buckets.len() >= self.max_buckets {
                    self.evict_oldest_bucket();
                }
            }
            if self.buckets.len() >= self.max_buckets {
                return Err(RateLimitRejection::new(Duration::from_secs(1)));
            }
        }

        let mut bucket = self
            .buckets
            .entry(session_id)
            .or_insert_with(|| TokenBucket {
                tokens: self.burst,
                last_refill: now,
            });
        let elapsed = elapsed_since(now, bucket.last_refill);
        if elapsed > Duration::ZERO {
            bucket.tokens =
                (bucket.tokens + elapsed.as_secs_f64() * self.rate_per_second).min(self.burst);
            bucket.last_refill = now;
        }
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            Ok(())
        } else {
            let wait = ((1.0 - bucket.tokens) / self.rate_per_second).max(0.0);
            Err(RateLimitRejection::new(Duration::from_secs_f64(wait)))
        }
    }

    /// Charge one new cold key to `profile` (10/min). Callers charge only keys
    /// they have not already seen in this minute.
    pub fn check_new_cold_key(
        &self,
        profile: &ProfileId,
        now: Instant,
    ) -> Result<(), RateLimitRejection> {
        if !self.cold_profiles.contains_key(profile) {
            if self.cold_profiles.len() >= self.max_cold_profiles {
                self.evict_idle(now);
                if self.cold_profiles.len() >= self.max_cold_profiles {
                    self.evict_oldest_cold_profile();
                }
            }
            if self.cold_profiles.len() >= self.max_cold_profiles {
                return Err(RateLimitRejection::new(COLD_KEY_WINDOW));
            }
        }

        let mut window = self
            .cold_profiles
            .entry(profile.clone())
            .or_insert_with(|| ColdKeyWindow {
                window_start: now,
                count: 0,
                last_seen: now,
            });
        if now >= window.window_start + COLD_KEY_WINDOW {
            window.window_start = now;
            window.count = 0;
        }
        window.last_seen = now;
        if window.count < NEW_COLD_KEYS_PER_MINUTE {
            window.count += 1;
            Ok(())
        } else {
            let retry = (window.window_start + COLD_KEY_WINDOW) - now;
            Err(RateLimitRejection::new(retry))
        }
    }

    /// Remove idle command buckets and cold-key profile entries.
    pub fn evict_idle(&self, now: Instant) -> usize {
        let buckets = self.evict_idle_buckets(now);
        let profiles = self.evict_idle_cold_profiles(now);
        buckets + profiles
    }

    fn evict_idle_buckets(&self, now: Instant) -> usize {
        let keys: Vec<SessionId> = self
            .buckets
            .iter()
            .filter(|entry| {
                elapsed_since(now, entry.value().last_refill) >= COMMAND_BUCKET_IDLE_TTL
            })
            .map(|entry| *entry.key())
            .collect();
        let count = keys.len();
        for key in keys {
            self.buckets.remove(&key);
        }
        count
    }

    fn evict_idle_cold_profiles(&self, now: Instant) -> usize {
        let keys: Vec<ProfileId> = self
            .cold_profiles
            .iter()
            .filter(|entry| {
                elapsed_since(now, entry.value().last_seen) >= COLD_KEY_PROFILE_IDLE_TTL
            })
            .map(|entry| entry.key().clone())
            .collect();
        let count = keys.len();
        for key in keys {
            self.cold_profiles.remove(&key);
        }
        count
    }

    fn evict_oldest_bucket(&self) {
        let victim = self
            .buckets
            .iter()
            .min_by_key(|entry| entry.value().last_refill)
            .map(|entry| *entry.key());
        if let Some(key) = victim {
            self.buckets.remove(&key);
        }
    }

    fn evict_oldest_cold_profile(&self) {
        let victim = self
            .cold_profiles
            .iter()
            .min_by_key(|entry| entry.value().last_seen)
            .map(|entry| entry.key().clone());
        if let Some(key) = victim {
            self.cold_profiles.remove(&key);
        }
    }

    pub fn bucket_count(&self) -> usize {
        self.buckets.len()
    }

    pub fn cold_profile_count(&self) -> usize {
        self.cold_profiles.len()
    }
}
