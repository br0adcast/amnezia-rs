//! Per-source IP handshake rate limiter (`ratelimiter/ratelimiter.go`).

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// Sustained handshake packet rate allowed per source IP (`packetsPerSecond`).
pub const PACKETS_PER_SECOND: u64 = 20;
/// Maximum immediate burst allowed per source IP (`packetsBurstable`).
pub const PACKETS_BURSTABLE: u64 = 5;
/// Idle entry eviction timeout (`garbageCollectTime`).
pub const GARBAGE_COLLECT_TIME: Duration = Duration::from_secs(1);

const PACKET_COST_NS: u64 = 1_000_000_000 / PACKETS_PER_SECOND;
const MAX_TOKENS: u64 = PACKET_COST_NS * PACKETS_BURSTABLE;

#[derive(Debug, Clone, Copy)]
struct Bucket {
    last_time: Instant,
    tokens: u64,
}

/// Token-bucket per-source IP rate limiter for handshake initiation and response
/// messages under load.
///
/// Mirrors `ratelimiter.Ratelimiter` in `third_party/amneziawg-go/ratelimiter`:
/// allows bursts up to [`PACKETS_BURSTABLE`] packets and refills at
/// [`PACKETS_PER_SECOND`] packets/sec per source IP, evicting entries idle
/// beyond [`GARBAGE_COLLECT_TIME`].
#[derive(Debug, Default)]
pub struct RateLimiter {
    buckets: HashMap<IpAddr, Bucket>,
    last_gc: Option<Instant>,
}

impl RateLimiter {
    /// Creates an empty rate limiter.
    pub fn new() -> Self {
        Self::default()
    }

    /// Consumes one token for `ip` at `now`, returning whether the packet is
    /// allowed.
    ///
    /// Also performs lazy garbage collection when at least
    /// [`GARBAGE_COLLECT_TIME`] has elapsed since the previous sweep.
    pub fn allow(&mut self, ip: IpAddr, now: Instant) -> bool {
        match self.last_gc {
            Some(last) if now.saturating_duration_since(last) >= GARBAGE_COLLECT_TIME => {
                self.gc(now);
            }
            None => {
                self.last_gc = Some(now);
            }
            _ => {}
        }

        match self.buckets.get_mut(&ip) {
            Some(bucket) => {
                let elapsed = now.saturating_duration_since(bucket.last_time);
                let added = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX);
                bucket.tokens = bucket.tokens.saturating_add(added).min(MAX_TOKENS);
                if now > bucket.last_time {
                    bucket.last_time = now;
                }
                if bucket.tokens >= PACKET_COST_NS {
                    bucket.tokens -= PACKET_COST_NS;
                    true
                } else {
                    false
                }
            }
            None => {
                self.buckets.insert(
                    ip,
                    Bucket {
                        last_time: now,
                        tokens: MAX_TOKENS - PACKET_COST_NS,
                    },
                );
                true
            }
        }
    }

    /// Evicts entries that have been idle beyond [`GARBAGE_COLLECT_TIME`].
    pub fn gc(&mut self, now: Instant) {
        self.last_gc = Some(self.last_gc.map_or(now, |prev| prev.max(now)));
        if self.buckets.is_empty() {
            return;
        }
        self.buckets.retain(|_, bucket| {
            now.saturating_duration_since(bucket.last_time) <= GARBAGE_COLLECT_TIME
        });
        if self.buckets.is_empty() && self.buckets.capacity() > 64 {
            self.buckets.shrink_to(0);
        } else if self.buckets.capacity() > 1024 && self.buckets.len() * 4 < self.buckets.capacity()
        {
            self.buckets.shrink_to(self.buckets.len().max(64));
        }
    }

    /// Runs [`RateLimiter::gc`] if the table is non-empty and at least
    /// [`GARBAGE_COLLECT_TIME`] has elapsed since the previous sweep.
    pub(super) fn gc_if_due(&mut self, now: Instant) {
        if !self.buckets.is_empty()
            && self
                .last_gc
                .is_some_and(|last| now.saturating_duration_since(last) >= GARBAGE_COLLECT_TIME)
        {
            self.gc(now);
        }
    }

    /// Next housekeeping deadline when the table is non-empty, or `None` when
    /// idle so the epoll loop needs no periodic wakeup.
    pub(super) fn next_gc_deadline(&self) -> Option<Instant> {
        if self.buckets.is_empty() {
            return None;
        }
        // Wake 2 ms past `GARBAGE_COLLECT_TIME` so `epoll_wait`'s truncated ms
        // timeout fires once entries are strictly beyond `GARBAGE_COLLECT_TIME`.
        self.last_gc
            .and_then(|last| last.checked_add(GARBAGE_COLLECT_TIME + Duration::from_millis(2)))
    }

    /// Number of tracked source IP buckets.
    pub fn len(&self) -> usize {
        self.buckets.len()
    }

    /// Whether no source IP buckets are currently tracked.
    pub fn is_empty(&self) -> bool {
        self.buckets.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn v4(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn v6(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn burst_allows_five_then_drops_sixth() {
        let mut limiter = RateLimiter::new();
        let ip = v4("198.51.100.1");
        let now = Instant::now();

        for i in 0..PACKETS_BURSTABLE {
            assert!(limiter.allow(ip, now), "burst packet {i} should be allowed");
        }
        assert!(!limiter.allow(ip, now), "6th packet should be dropped");
        assert!(!limiter.allow(ip, now), "7th packet should be dropped");
        assert_eq!(limiter.len(), 1);
    }

    #[test]
    fn refills_at_twenty_packets_per_second() {
        let mut limiter = RateLimiter::new();
        let ip = v4("198.51.100.1");
        let mut now = Instant::now();

        for _ in 0..PACKETS_BURSTABLE {
            assert!(limiter.allow(ip, now));
        }
        assert!(!limiter.allow(ip, now));

        // 49 ms is just shy of one 50 ms token at 20 pkt/s.
        now += Duration::from_millis(49);
        assert!(!limiter.allow(ip, now));

        // Advancing the final 1 ms completes 50 ms -> 1 token refilled.
        now += Duration::from_millis(1);
        assert!(limiter.allow(ip, now));
        assert!(!limiter.allow(ip, now));

        // 250 ms refills a full burst of 5 tokens.
        now += Duration::from_millis(250);
        for i in 0..PACKETS_BURSTABLE {
            assert!(
                limiter.allow(ip, now),
                "refilled packet {i} should be allowed"
            );
        }
        assert!(!limiter.allow(ip, now));

        // Idle for longer than 250 ms still caps tokens at PACKETS_BURSTABLE (5).
        now += Duration::from_millis(500);
        for i in 0..PACKETS_BURSTABLE {
            assert!(
                limiter.allow(ip, now),
                "capped packet {i} should be allowed"
            );
        }
        assert!(!limiter.allow(ip, now));
    }

    #[test]
    fn independent_buckets_per_ip_v4_and_v6() {
        let mut limiter = RateLimiter::new();
        let ip_a = v4("198.51.100.1");
        let ip_b = v4("198.51.100.2");
        let ip_v6 = v6("2001:db8::1");
        let now = Instant::now();

        for _ in 0..PACKETS_BURSTABLE {
            assert!(limiter.allow(ip_a, now));
        }
        assert!(!limiter.allow(ip_a, now));

        for i in 0..PACKETS_BURSTABLE {
            assert!(
                limiter.allow(ip_b, now),
                "v4 peer {i} should not be blocked by ip_a"
            );
        }
        assert!(!limiter.allow(ip_b, now));

        for i in 0..PACKETS_BURSTABLE {
            assert!(
                limiter.allow(ip_v6, now),
                "v6 peer {i} should not be blocked by ip_a"
            );
        }
        assert!(!limiter.allow(ip_v6, now));

        assert_eq!(limiter.len(), 3);
    }

    #[test]
    fn gc_removes_idle_entries() {
        let mut limiter = RateLimiter::new();
        let t0 = Instant::now();

        for i in 0u16..1000 {
            let ip = IpAddr::V4(Ipv4Addr::new(198, 51, (i >> 8) as u8, (i & 0xff) as u8));
            assert!(limiter.allow(ip, t0));
        }
        assert_eq!(limiter.len(), 1000);

        let active = v4("192.0.2.1");
        let t_active = t0 + Duration::from_millis(600);
        assert!(limiter.allow(active, t_active));
        assert_eq!(limiter.len(), 1001);

        // Exactly GARBAGE_COLLECT_TIME is not beyond the idle bound.
        limiter.gc(t0 + GARBAGE_COLLECT_TIME);
        assert_eq!(limiter.len(), 1001);

        // Beyond GARBAGE_COLLECT_TIME: t0 entries are evicted, active remains.
        limiter.gc(t0 + GARBAGE_COLLECT_TIME + Duration::from_millis(1));
        assert_eq!(limiter.len(), 1);

        // Active entry also evicted once idle beyond GARBAGE_COLLECT_TIME.
        limiter.gc(t_active + GARBAGE_COLLECT_TIME + Duration::from_millis(1));
        assert_eq!(limiter.len(), 0);
        assert!(limiter.is_empty());

        // Lazy GC inside `allow` bounds table growth even without explicit `gc`.
        let t1 = t_active + Duration::from_secs(2);
        for i in 0u16..200 {
            let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, i as u8));
            assert!(limiter.allow(ip, t1));
        }
        assert_eq!(limiter.len(), 200);
        assert!(limiter.allow(active, t1 + GARBAGE_COLLECT_TIME + Duration::from_millis(1)));
        assert_eq!(limiter.len(), 1);
    }
}
