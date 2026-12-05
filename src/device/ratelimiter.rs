//! Per-source IP handshake rate limiter (`ratelimiter/ratelimiter.go`).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

/// Sustained handshake packet rate allowed per source IP (`packetsPerSecond`).
pub const PACKETS_PER_SECOND: u64 = 20;
/// Maximum immediate burst allowed per source IP (`packetsBurstable`).
pub const PACKETS_BURSTABLE: u64 = 5;
/// Idle entry eviction timeout (`garbageCollectTime`).
pub const GARBAGE_COLLECT_TIME: Duration = Duration::from_secs(1);
/// Hard cap on tracked source buckets to bound memory and GC latency under
/// spoofed/distributed floods.
pub const MAX_ENTRIES: usize = 8192;

/// Sustained cookie-reply egress rate allowed globally across all sources.
pub const GLOBAL_COOKIE_BYTES_PER_SEC: u64 = 256 * 1024;
/// Maximum immediate global cookie-reply burst allowed across all sources.
pub const GLOBAL_COOKIE_BURST_BYTES: u64 = 256 * 1024;
/// Sustained cookie-reply egress rate allowed per source IPv4 `/32` or IPv6 `/64`.
pub const PER_IP_COOKIE_BYTES_PER_SEC: u64 = 16 * 1024;
/// Maximum immediate cookie-reply burst allowed per source IPv4 `/32` or IPv6 `/64`.
pub const PER_IP_COOKIE_BURST_BYTES: u64 = 16 * 1024;
/// Idle entry eviction timeout for [`CookieByteBudget`] (exceeds the ~4 s
/// refill window of a max-sized 65 KiB cookie reply at 16 KiB/s).
pub const COOKIE_BYTE_GC_TIME: Duration = Duration::from_secs(5);

const NS_PER_SEC: u128 = 1_000_000_000;

/// Minimum spacing between emergency GC sweeps triggered when the bucket table
/// is at [`MAX_ENTRIES`], preventing per-packet `O(MAX_ENTRIES)` scans under a
/// sustained flood of fresh sources.
const EMERGENCY_GC_INTERVAL: Duration = Duration::from_millis(50);

const PACKET_COST_NS: u64 = 1_000_000_000 / PACKETS_PER_SECOND;
const MAX_TOKENS: u64 = PACKET_COST_NS * PACKETS_BURSTABLE;

/// Normalized rate-limit key: full IPv4 address or IPv6 `/64` prefix (matching
/// Linux kernel WireGuard so an attacker with a single `/64` cannot bypass
/// per-source limits or fill the bucket table across `2^64` `/128`s).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum RateLimitKey {
    V4(Ipv4Addr),
    V6([u8; 8]),
}

impl RateLimitKey {
    fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self::V4(v4),
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => Self::V4(v4),
                None => {
                    let octets = v6.octets();
                    Self::V6([
                        octets[0], octets[1], octets[2], octets[3], octets[4], octets[5],
                        octets[6], octets[7],
                    ])
                }
            },
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    last_time: Instant,
    tokens: u64,
}

/// Token-bucket per-source rate limiter for handshake messages under load.
///
/// Allows bursts up to [`PACKETS_BURSTABLE`] packets and refills at
/// [`PACKETS_PER_SECOND`] packets/sec per IPv4 `/32` or IPv6 `/64` prefix,
/// evicting entries idle beyond [`GARBAGE_COLLECT_TIME`], and failing closed
/// once [`MAX_ENTRIES`] live buckets are tracked.
#[derive(Debug)]
pub struct RateLimiter {
    buckets: HashMap<RateLimitKey, Bucket>,
    last_gc: Option<Instant>,
    max_entries: usize,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self {
            buckets: HashMap::new(),
            last_gc: None,
            max_entries: MAX_ENTRIES,
        }
    }
}

impl RateLimiter {
    /// Creates an empty rate limiter capped at [`MAX_ENTRIES`] buckets.
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg(test)]
    pub(crate) fn with_max_entries(max_entries: usize) -> Self {
        Self {
            buckets: HashMap::new(),
            last_gc: None,
            max_entries,
        }
    }

    /// Consumes one token for `ip` (IPv4 `/32` or IPv6 `/64`) at `now`,
    /// returning whether the packet is allowed.
    ///
    /// Performs lazy garbage collection when at least [`GARBAGE_COLLECT_TIME`]
    /// has elapsed since the previous sweep, and an immediate GC sweep (subject
    /// to a short cooldown) when the table reaches capacity. Fails closed
    /// (`false`) if the table remains full after GC.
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

        let key = RateLimitKey::from_ip(ip);
        match self.buckets.get_mut(&key) {
            Some(bucket) => {
                let elapsed = now.saturating_duration_since(bucket.last_time);
                let added = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX);
                let available = bucket.tokens.saturating_add(added).min(MAX_TOKENS);
                if available >= PACKET_COST_NS {
                    bucket.tokens = available - PACKET_COST_NS;
                    if now > bucket.last_time {
                        bucket.last_time = now;
                    }
                    true
                } else {
                    // Do not bump `last_time` on rejected packets: since
                    // `available < PACKET_COST_NS <= MAX_TOKENS` cannot saturate,
                    // keeping `last_time` and `tokens` untouched preserves exact
                    // token accounting while preventing rejected flood traffic
                    // from extending an entry's lifetime past GC eviction.
                    false
                }
            }
            None => {
                if self.buckets.len() >= self.max_entries {
                    let can_sweep = self.last_gc.is_none_or(|last| {
                        now.saturating_duration_since(last) >= EMERGENCY_GC_INTERVAL
                    });
                    if can_sweep {
                        self.gc(now);
                    }
                    if self.buckets.len() >= self.max_entries {
                        return false;
                    }
                }
                self.buckets.insert(
                    key,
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

/// Dual per-source and global byte-rate token bucket governing outbound
/// unauthenticated cookie replies.
///
/// Caps per-source cookie-reply egress to [`PER_IP_COOKIE_BYTES_PER_SEC`]
/// (burst [`PER_IP_COOKIE_BURST_BYTES`], or `reply_len` for the first reply so
/// even extreme valid `s3` profiles complete a single client handshake) and
/// caps aggregate cookie-reply egress across all sources to
/// [`GLOBAL_COOKIE_BYTES_PER_SEC`] (burst [`GLOBAL_COOKIE_BURST_BYTES`]).
#[derive(Debug)]
pub struct CookieByteBudget {
    global_tokens: u64,
    global_last_time: Option<Instant>,
    buckets: HashMap<RateLimitKey, Bucket>,
    last_gc: Option<Instant>,
    max_entries: usize,
}

impl Default for CookieByteBudget {
    fn default() -> Self {
        Self {
            global_tokens: (GLOBAL_COOKIE_BURST_BYTES as u128 * NS_PER_SEC) as u64,
            global_last_time: None,
            buckets: HashMap::new(),
            last_gc: None,
            max_entries: MAX_ENTRIES,
        }
    }
}

impl CookieByteBudget {
    /// Creates a new cookie byte budget capped at [`MAX_ENTRIES`] per-source buckets.
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg(test)]
    pub(crate) fn with_max_entries(max_entries: usize) -> Self {
        Self {
            max_entries,
            ..Self::default()
        }
    }

    /// Charges `reply_len` bytes against both the per-source bucket for `ip` and
    /// the global cookie-reply bucket atomically. Returns `false` (without
    /// debiting either bucket) if either limit would be exceeded or the per-IP
    /// table is full after GC.
    pub fn allow_bytes(&mut self, ip: IpAddr, reply_len: usize, now: Instant) -> bool {
        match self.last_gc {
            Some(last) if now.saturating_duration_since(last) >= COOKIE_BYTE_GC_TIME => {
                self.gc(now);
            }
            None => {
                self.last_gc = Some(now);
            }
            _ => {}
        }

        let cost = (reply_len as u64).max(1);
        let cost_scaled = (cost as u128).saturating_mul(NS_PER_SEC);

        let global_cap_scaled = (GLOBAL_COOKIE_BURST_BYTES as u128) * NS_PER_SEC;
        let global_avail = match self.global_last_time {
            Some(last) => {
                let elapsed = now.saturating_duration_since(last);
                let added = elapsed
                    .as_nanos()
                    .saturating_mul(GLOBAL_COOKIE_BYTES_PER_SEC as u128);
                (self.global_tokens as u128)
                    .saturating_add(added)
                    .min(global_cap_scaled)
            }
            None => global_cap_scaled,
        };
        if global_avail < cost_scaled {
            return false;
        }

        let key = RateLimitKey::from_ip(ip);
        let ip_cap_bytes = PER_IP_COOKIE_BURST_BYTES.max(cost);
        let ip_cap_scaled = (ip_cap_bytes as u128).saturating_mul(NS_PER_SEC);
        match self.buckets.get_mut(&key) {
            Some(bucket) => {
                let elapsed = now.saturating_duration_since(bucket.last_time);
                let added = elapsed
                    .as_nanos()
                    .saturating_mul(PER_IP_COOKIE_BYTES_PER_SEC as u128);
                let avail = (bucket.tokens as u128)
                    .saturating_add(added)
                    .min(ip_cap_scaled);
                if avail < cost_scaled {
                    return false;
                }
                bucket.tokens = u64::try_from(avail - cost_scaled).unwrap_or(u64::MAX);
                if now > bucket.last_time {
                    bucket.last_time = now;
                }
            }
            None => {
                if self.buckets.len() >= self.max_entries {
                    let can_sweep = self.last_gc.is_none_or(|last| {
                        now.saturating_duration_since(last) >= EMERGENCY_GC_INTERVAL
                    });
                    if can_sweep {
                        self.gc(now);
                    }
                    if self.buckets.len() >= self.max_entries {
                        return false;
                    }
                }
                let initial_tokens = u64::try_from(ip_cap_scaled - cost_scaled).unwrap_or(u64::MAX);
                self.buckets.insert(
                    key,
                    Bucket {
                        last_time: now,
                        tokens: initial_tokens,
                    },
                );
            }
        }

        self.global_tokens = u64::try_from(global_avail - cost_scaled).unwrap_or(u64::MAX);
        self.global_last_time = Some(self.global_last_time.map_or(now, |prev| prev.max(now)));
        true
    }

    /// Evicts per-source entries that have been idle beyond [`COOKIE_BYTE_GC_TIME`].
    pub fn gc(&mut self, now: Instant) {
        self.last_gc = Some(self.last_gc.map_or(now, |prev| prev.max(now)));
        if self.buckets.is_empty() {
            return;
        }
        self.buckets.retain(|_, bucket| {
            now.saturating_duration_since(bucket.last_time) <= COOKIE_BYTE_GC_TIME
        });
        if self.buckets.is_empty() && self.buckets.capacity() > 64 {
            self.buckets.shrink_to(0);
        } else if self.buckets.capacity() > 1024 && self.buckets.len() * 4 < self.buckets.capacity()
        {
            self.buckets.shrink_to(self.buckets.len().max(64));
        }
    }

    /// Runs [`CookieByteBudget::gc`] if the table is non-empty and at least
    /// [`COOKIE_BYTE_GC_TIME`] has elapsed since the previous sweep.
    pub(super) fn gc_if_due(&mut self, now: Instant) {
        if !self.buckets.is_empty()
            && self
                .last_gc
                .is_some_and(|last| now.saturating_duration_since(last) >= COOKIE_BYTE_GC_TIME)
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
        self.last_gc
            .and_then(|last| last.checked_add(COOKIE_BYTE_GC_TIME + Duration::from_millis(2)))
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

    #[test]
    fn ipv6_addresses_in_same_slash_64_share_bucket() {
        let mut limiter = RateLimiter::new();
        let now = Instant::now();

        // Five distinct /128 addresses within the same /64 exhaust one shared burst.
        for host in 1u16..=PACKETS_BURSTABLE as u16 {
            let ip = v6(&format!("2001:db8:abcd:1::{host:x}"));
            assert!(
                limiter.allow(ip, now),
                "burst host {host} in /64 should be allowed"
            );
        }
        assert_eq!(limiter.len(), 1, "all /128s in one /64 share one bucket");
        assert!(
            !limiter.allow(v6("2001:db8:abcd:1:ffff:ffff:ffff:ffff"), now),
            "6th /128 in the same /64 must be rate-limited"
        );

        // A different /64 prefix gets an independent bucket.
        assert!(limiter.allow(v6("2001:db8:abcd:2::1"), now));
        assert_eq!(limiter.len(), 2);

        // IPv4-mapped IPv6 normalizes to the same bucket as plain IPv4.
        let v4_ip = v4("198.51.100.7");
        let mapped_ip = v6("::ffff:198.51.100.7");
        for _ in 0..PACKETS_BURSTABLE {
            assert!(limiter.allow(v4_ip, now));
        }
        assert!(
            !limiter.allow(mapped_ip, now),
            "IPv4-mapped IPv6 must share bucket with IPv4"
        );
        assert_eq!(limiter.len(), 3);
    }

    #[test]
    fn max_entries_cap_sweeps_stale_and_fails_closed_when_full() {
        let mut limiter = RateLimiter::with_max_entries(8);
        let t0 = Instant::now();

        for i in 1u8..=8 {
            assert!(limiter.allow(IpAddr::V4(Ipv4Addr::new(198, 51, 100, i)), t0));
        }
        assert_eq!(limiter.len(), 8);

        // Fresh source while all 8 buckets are live must fail closed without growing.
        assert!(!limiter.allow(v4("198.51.100.99"), t0));
        assert_eq!(limiter.len(), 8);
        assert!(!limiter.allow(v4("198.51.100.100"), t0 + Duration::from_millis(10)));
        assert_eq!(limiter.len(), 8);

        // Existing tracked sources still operate normally within their token budget.
        assert!(limiter.allow(v4("198.51.100.1"), t0));

        // Even if an earlier GC ran before expiry, emergency GC sweeps expired
        // entries once they cross GARBAGE_COLLECT_TIME and admits new sources.
        let t_mid = t0 + Duration::from_millis(800);
        limiter.gc(t_mid);
        assert_eq!(limiter.len(), 8);

        let t_expired = t0 + GARBAGE_COLLECT_TIME + Duration::from_millis(1);
        assert!(
            limiter.allow(v4("198.51.100.99"), t_expired),
            "emergency GC should evict expired buckets and admit fresh IP"
        );
        assert_eq!(limiter.len(), 1);
    }

    #[test]
    fn rejected_packets_do_not_extend_eviction_lifetime() {
        let mut limiter = RateLimiter::new();
        let ip = v4("198.51.100.42");
        let t0 = Instant::now();

        for _ in 0..PACKETS_BURSTABLE {
            assert!(limiter.allow(ip, t0));
        }
        // Flood of rejected packets before the next 50 ms token refills.
        for ms in [10, 20, 30, 40, 45] {
            assert!(!limiter.allow(ip, t0 + Duration::from_millis(ms)));
        }

        // At t0 + GARBAGE_COLLECT_TIME + 1 ms, the bucket must be evicted even
        // though rejected packets arrived at t0 + 45 ms.
        limiter.gc(t0 + GARBAGE_COLLECT_TIME + Duration::from_millis(1));
        assert!(
            limiter.is_empty(),
            "rejected packets must not refresh bucket.last_time past GC eviction"
        );
    }

    #[test]
    fn cookie_byte_budget_allows_large_single_reply_and_limits_repeat_and_global_floods() {
        let mut budget = CookieByteBudget::new();
        let now = Instant::now();
        let client_ip = v4("198.51.100.10");

        // Extreme valid S3=65000 => reply_len=65064: first reply succeeds so a
        // legitimate client can still complete its cookie handshake.
        let large_reply = 65_064usize;
        assert!(budget.allow_bytes(client_ip, large_reply, now));
        // Second immediate large reply from the same IP is rejected (0 tokens left).
        assert!(!budget.allow_bytes(client_ip, large_reply, now));
        // After 2 s (~32 KiB refilled at 16 KiB/s), still insufficient for 65,064 B.
        assert!(!budget.allow_bytes(client_ip, large_reply, now + Duration::from_secs(2)));
        // After 4 s (64 KiB refilled? 4 * 16384 = 65536 >= 65064), next reply succeeds.
        assert!(budget.allow_bytes(client_ip, large_reply, now + Duration::from_secs(4)));

        // Fresh budget: across many spoofed /24 IPs sending 65,064-byte replies at
        // the same instant, total allowed bytes never exceed GLOBAL_COOKIE_BURST_BYTES (256 KiB).
        let mut flood_budget = CookieByteBudget::new();
        let mut allowed_bytes = 0usize;
        for i in 1u8..=20 {
            let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, i));
            if flood_budget.allow_bytes(ip, large_reply, now) {
                allowed_bytes += large_reply;
            }
        }
        assert_eq!(allowed_bytes, 4 * large_reply);
        assert!(allowed_bytes as u64 <= GLOBAL_COOKIE_BURST_BYTES);

        // Smaller legitimate S3=100 (reply_len=164) allows sustained bursts within
        // 16 KiB/s per-IP and 256 KiB/s global.
        let mut small_budget = CookieByteBudget::new();
        for i in 0..5 {
            assert!(
                small_budget.allow_bytes(client_ip, 164, now),
                "reply {i} within 16 KiB burst should be allowed"
            );
        }
    }

    #[test]
    fn cookie_byte_budget_checks_per_ip_and_global_atomically_and_bounds_entries() {
        // 1. When global bucket rejects, per-IP bucket is neither created nor debited.
        let mut budget = CookieByteBudget::new();
        let now = Instant::now();
        for i in 1u8..=16 {
            let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, i));
            assert!(budget.allow_bytes(ip, 16 * 1024, now));
        }
        // Global 256 KiB burst is now exhausted (16 * 16 KiB = 256 KiB).
        let fresh_ip = v4("198.51.100.99");
        assert!(!budget.allow_bytes(fresh_ip, 164, now));
        assert_eq!(budget.len(), 16, "rejected global check must not insert IP");

        // Once global refills (100 ms -> 25.6 KiB), fresh_ip still has its full 16 KiB burst.
        let later = now + Duration::from_millis(100);
        assert!(budget.allow_bytes(fresh_ip, 16 * 1024, later));

        // 2. When per-IP rejects, global bucket is NOT debited.
        let mut atomic = CookieByteBudget::new();
        let saturated_ip = v4("198.51.100.1");
        assert!(atomic.allow_bytes(saturated_ip, 16 * 1024, now));
        // Repeated rejections on saturated_ip must not drain the global 256 KiB bucket.
        for _ in 0..50 {
            assert!(!atomic.allow_bytes(saturated_ip, 16 * 1024, now));
        }
        // Another 15 IPs can still consume the remaining 240 KiB of the global 256 KiB burst.
        for i in 2u8..=16 {
            let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, i));
            assert!(
                atomic.allow_bytes(ip, 16 * 1024, now),
                "per-IP rejections must not debit global bucket (ip {i})"
            );
        }

        // 3. Table capacity cap fails closed without debiting global.
        let mut capped = CookieByteBudget::with_max_entries(2);
        assert!(capped.allow_bytes(v4("198.51.100.1"), 164, now));
        assert!(capped.allow_bytes(v4("198.51.100.2"), 164, now));
        assert!(!capped.allow_bytes(v4("198.51.100.3"), 164, now));
        assert_eq!(capped.len(), 2);
        capped.gc(now + COOKIE_BYTE_GC_TIME + Duration::from_millis(1));
        assert!(capped.is_empty());
        assert!(capped.allow_bytes(
            v4("198.51.100.3"),
            164,
            now + COOKIE_BYTE_GC_TIME + Duration::from_millis(2)
        ));
    }
}
