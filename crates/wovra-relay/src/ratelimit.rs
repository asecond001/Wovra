//! Multi-dimensional token-bucket rate limiting for `wovra-relay` (ADR-002 §3.2).
//!
//! Covers all four required scopes without trusting relay peer IP alone:
//! 1. Pre-handshake (per source/peer key before auth)
//! 2. Global (across the entire relay)
//! 3. Per-`home_route_id`
//! 4. Per-`pairing_route_ticket` (strict tight limit for QR v2 pairing tickets)

use crate::error::{RelayError, Result};
use std::{collections::HashMap, sync::Mutex};
use tokio::time::Instant;

const MAX_TRACKED_BUCKETS: usize = 4096;

/// Token bucket parameters (capacity + sustained refill rate per second).
#[derive(Debug, Clone, Copy)]
pub struct BucketSpec {
    pub capacity: f64,
    pub refill_per_sec: f64,
}

impl BucketSpec {
    pub const fn new(capacity: f64, refill_per_sec: f64) -> Self {
        Self {
            capacity,
            refill_per_sec,
        }
    }
}

/// Rate limit configuration across all four dimensions.
#[derive(Debug, Clone)]
pub struct RelayRateLimitConfig {
    pub pre_handshake: BucketSpec,
    pub global: BucketSpec,
    pub per_home_route: BucketSpec,
    pub per_pairing_ticket: BucketSpec,
}

impl Default for RelayRateLimitConfig {
    fn default() -> Self {
        Self {
            pre_handshake: BucketSpec::new(60.0, 20.0),
            global: BucketSpec::new(2000.0, 1000.0),
            per_home_route: BucketSpec::new(256.0, 128.0),
            per_pairing_ticket: BucketSpec::new(8.0, 2.0),
        }
    }
}

#[derive(Debug, Clone)]
struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
}

impl TokenBucket {
    fn new(spec: BucketSpec, now: Instant) -> Self {
        Self {
            tokens: spec.capacity,
            last_refill: now,
        }
    }

    fn try_consume(&mut self, spec: BucketSpec, cost: f64, now: Instant) -> bool {
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * spec.refill_per_sec).min(spec.capacity);
            self.last_refill = now;
        }
        if self.tokens >= cost {
            self.tokens -= cost;
            true
        } else {
            false
        }
    }
}

struct LimiterInner {
    global: TokenBucket,
    pre_handshake: HashMap<String, TokenBucket>,
    per_home_route: HashMap<String, TokenBucket>,
    per_pairing_ticket: HashMap<String, TokenBucket>,
}

/// Thread-safe multi-scope token-bucket rate limiter.
pub struct RelayRateLimiter {
    cfg: RelayRateLimitConfig,
    inner: Mutex<LimiterInner>,
}

impl RelayRateLimiter {
    pub fn new(cfg: RelayRateLimitConfig) -> Self {
        let now = Instant::now();
        let global = TokenBucket::new(cfg.global, now);
        Self {
            cfg,
            inner: Mutex::new(LimiterInner {
                global,
                pre_handshake: HashMap::new(),
                per_home_route: HashMap::new(),
                per_pairing_ticket: HashMap::new(),
            }),
        }
    }

    /// Check pre-handshake + global limits (before WebSocket upgrade / auth).
    pub fn check_pre_handshake(&self, peer_key: &str) -> Result<()> {
        let now = Instant::now();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !inner.global.try_consume(self.cfg.global, 1.0, now) {
            return Err(RelayError::RateLimited { scope: "global" });
        }
        if !consume_keyed(
            &mut inner.pre_handshake,
            peer_key,
            self.cfg.pre_handshake,
            1.0,
            now,
        ) {
            return Err(RelayError::RateLimited {
                scope: "pre_handshake",
            });
        }
        Ok(())
    }

    /// Check global + per-`home_route_id` limits.
    pub fn check_home_route(&self, home_route_id: &str) -> Result<()> {
        let now = Instant::now();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !inner.global.try_consume(self.cfg.global, 1.0, now) {
            return Err(RelayError::RateLimited { scope: "global" });
        }
        if !consume_keyed(
            &mut inner.per_home_route,
            home_route_id,
            self.cfg.per_home_route,
            1.0,
            now,
        ) {
            return Err(RelayError::RateLimited {
                scope: "home_route_id",
            });
        }
        Ok(())
    }

    /// Check per-`pairing_route_ticket` limit (keyed by ticket_id / hash, never raw secret).
    pub fn check_pairing_ticket(&self, ticket_key: &str) -> Result<()> {
        let now = Instant::now();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !inner.global.try_consume(self.cfg.global, 1.0, now) {
            return Err(RelayError::RateLimited { scope: "global" });
        }
        if !consume_keyed(
            &mut inner.per_pairing_ticket,
            ticket_key,
            self.cfg.per_pairing_ticket,
            1.0,
            now,
        ) {
            return Err(RelayError::RateLimited {
                scope: "pairing_route_ticket",
            });
        }
        Ok(())
    }
}

fn consume_keyed(
    map: &mut HashMap<String, TokenBucket>,
    key: &str,
    spec: BucketSpec,
    cost: f64,
    now: Instant,
) -> bool {
    if !map.contains_key(key) && map.len() >= MAX_TRACKED_BUCKETS {
        // Evict the stalest bucket so unbounded random keys cannot exhaust memory.
        if let Some(oldest) = map
            .iter()
            .min_by_key(|(_, b)| b.last_refill)
            .map(|(k, _)| k.clone())
        {
            map.remove(&oldest);
        }
    }
    let bucket = map
        .entry(key.to_string())
        .or_insert_with(|| TokenBucket::new(spec, now));
    bucket.try_consume(spec, cost, now)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairing_ticket_bucket_enforced_independently_of_ip() {
        let limiter = RelayRateLimiter::new(RelayRateLimitConfig {
            pre_handshake: BucketSpec::new(100.0, 0.0),
            global: BucketSpec::new(100.0, 0.0),
            per_home_route: BucketSpec::new(100.0, 0.0),
            per_pairing_ticket: BucketSpec::new(2.0, 0.0),
        });

        assert!(limiter.check_pairing_ticket("pair-1").is_ok());
        assert!(limiter.check_pairing_ticket("pair-1").is_ok());
        assert!(matches!(
            limiter.check_pairing_ticket("pair-1"),
            Err(RelayError::RateLimited {
                scope: "pairing_route_ticket"
            })
        ));
        // Another pairing ticket still has its own independent bucket.
        assert!(limiter.check_pairing_ticket("pair-2").is_ok());
    }
}
