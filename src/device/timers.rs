//! Timer engine and Go timer semantics (`timers.go`).
//!
//! Ownership (T1.11 architecture): [`Timers`] is a plain data structure owned by
//! the single-threaded [`Device`](super::device::Device). It keeps a min-heap of
//! absolute [`Deadline`]s plus a `(peer_key, kind) -> handle` map for O(1)
//! replace/disarm. The event loop computes its `epoll_wait` timeout from
//! [`Timers::next_deadline`].
//!
//! v1 deliberately has **no `timerfd`**: the core is single-threaded, so the loop
//! already knows the next absolute deadline and can bound `epoll_wait` directly.
//! That is simpler than Go's per-peer `*time.Timer` goroutine and needs no extra
//! file descriptor.
//!
//! All time-dependent methods take `now: Instant` (or an explicit Unix-nanos
//! value) so tests drive a synthetic clock; the engine never calls
//! `Instant::now()` itself.

use std::cmp::Ordering;
use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, Instant};

use crate::crypto::PublicKey;
use crate::util;

use super::device::Device;
use super::peer::{ClearSrcReason, PeerName};

/// Go's `RekeyTimeoutJitterMaxMs` (`constants.go`).
pub const REKEY_TIMEOUT_JITTER_MAX_MS: u32 = 334;

/// The exactly five per-peer timers of `timers.go:205-211`.
///
/// Rekey/Reject/CookieRefresh are **not** timers: Go checks them lazily at
/// `send.go:292`, `receive.go:64`, `cookie.go:90/127/240`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TimerKind {
    RetransmitHandshake,
    SendKeepalive,
    NewHandshake,
    ZeroKeyMaterial,
    PersistentKeepalive,
}

impl TimerKind {
    /// All kinds, in Go's initialization order (`timers.go:205-211`).
    pub const ALL: [TimerKind; 5] = [
        TimerKind::RetransmitHandshake,
        TimerKind::SendKeepalive,
        TimerKind::NewHandshake,
        TimerKind::ZeroKeyMaterial,
        TimerKind::PersistentKeepalive,
    ];
}

/// One absolute deadline for a `(peer, kind)` pair.
///
/// Ordering is `(when, peer_key bytes, kind, insertion seq)`: deterministic even
/// for equal `when`, and the monotonic `seq` makes stale heap entries from an
/// earlier arm unambiguous.
#[derive(Debug, Clone, Copy)]
pub struct Deadline {
    pub peer_key: PublicKey,
    pub kind: TimerKind,
    pub when: Instant,
    seq: u64,
}

impl PartialEq for Deadline {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Deadline {}

impl PartialOrd for Deadline {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Deadline {
    fn cmp(&self, other: &Self) -> Ordering {
        self.when
            .cmp(&other.when)
            .then_with(|| self.peer_key.as_bytes().cmp(other.peer_key.as_bytes()))
            .then_with(|| self.kind.cmp(&other.kind))
            .then_with(|| self.seq.cmp(&other.seq))
    }
}

#[derive(Debug, Clone, Copy)]
struct Slot {
    when: Instant,
    seq: u64,
    /// How far ahead of its arming it was due: Go hands this to the expiry
    /// function, whose lines log it in seconds (`timers.go:36-44`, `:80-131`).
    armed_for: Duration,
}

/// What one report of transport activity does to a peer's timers: when its
/// last message went, when its first data message went, and, for received
/// activity, whether a second data message came.
#[derive(Debug, Clone, Copy)]
pub struct Activity {
    pub last: Instant,
    pub first_data: Option<Instant>,
    pub more_data: bool,
}

/// The latest activity of each direction applied to a peer's timers.
#[derive(Debug, Default)]
struct Applied {
    received: Option<Activity>,
    sent: Option<Activity>,
}

/// Ordered set of per-peer deadlines, keyed for O(log N) replace/disarm.
#[derive(Debug, Default)]
pub struct Timers {
    deadlines: BTreeSet<Deadline>,
    pending: HashMap<(PublicKey, TimerKind), Slot>,
    next_seq: u64,
    /// See [`Timers::note_received`].
    applied: HashMap<PublicKey, Applied>,
}

impl Timers {
    /// Empty engine.
    pub fn new() -> Self {
        Timers::default()
    }

    /// Replacement semantics of Go's `Timer.Mod`: replaces any existing
    /// deadline for `(peer_key, kind)`.
    pub fn arm(&mut self, peer_key: PublicKey, kind: TimerKind, when: Instant) {
        self.arm_slot(peer_key, kind, when, Duration::ZERO);
    }

    /// [`Timers::arm`] for `after` from `now`, which the expiry is told.
    pub fn arm_after(
        &mut self,
        peer_key: PublicKey,
        kind: TimerKind,
        now: Instant,
        after: Duration,
    ) {
        self.arm_slot(peer_key, kind, now + after, after);
    }

    fn arm_slot(
        &mut self,
        peer_key: PublicKey,
        kind: TimerKind,
        when: Instant,
        armed_for: Duration,
    ) {
        self.next_seq = self.next_seq.wrapping_add(1);
        let seq = self.next_seq;
        if let Some(old) = self.pending.insert(
            (peer_key, kind),
            Slot {
                when,
                seq,
                armed_for,
            },
        ) {
            self.deadlines.remove(&Deadline {
                peer_key,
                kind,
                when: old.when,
                seq: old.seq,
            });
        }
        self.deadlines.insert(Deadline {
            peer_key,
            kind,
            when,
            seq,
        });
    }

    /// Go's `Timer.Del`: removes the deadline if present (no-op otherwise).
    pub fn disarm(&mut self, peer_key: &PublicKey, kind: TimerKind) {
        if let Some(old) = self.pending.remove(&(*peer_key, kind)) {
            self.deadlines.remove(&Deadline {
                peer_key: *peer_key,
                kind,
                when: old.when,
                seq: old.seq,
            });
        }
    }

    /// Go's `timersStop`: removes all five deadlines for a peer, and forgets
    /// the activity applied to them.
    pub fn disarm_all(&mut self, peer_key: &PublicKey) {
        for kind in TimerKind::ALL {
            self.disarm(peer_key, kind);
        }
        self.applied.remove(peer_key);
    }

    /// Go's `Timer.IsPending`.
    pub fn is_pending(&self, peer_key: &PublicKey, kind: TimerKind) -> bool {
        self.pending.contains_key(&(*peer_key, kind))
    }

    /// The armed `when` for `(peer_key, kind)`, if any.
    pub fn deadline(&self, peer_key: &PublicKey, kind: TimerKind) -> Option<Instant> {
        self.pending.get(&(*peer_key, kind)).map(|slot| slot.when)
    }

    /// Notes activity received from `peer_key` as applied to its timers, and
    /// returns the sent activity already applied that happened after it, if
    /// any. The data threads report the two directions separately, each up
    /// to a millisecond late, so such a report can reach the timers first.
    pub fn note_received(&mut self, peer_key: &PublicKey, activity: Activity) -> Option<Activity> {
        let applied = self.applied.entry(*peer_key).or_default();
        if applied
            .received
            .is_none_or(|seen| seen.last <= activity.last)
        {
            applied.received = Some(activity);
        }
        applied.sent.filter(|sent| sent.last > activity.last)
    }

    /// [`Timers::note_received`] for activity sent to `peer_key`: returns the
    /// received activity already applied that happened after it, if any.
    pub fn note_sent(&mut self, peer_key: &PublicKey, activity: Activity) -> Option<Activity> {
        let applied = self.applied.entry(*peer_key).or_default();
        if applied.sent.is_none_or(|seen| seen.last <= activity.last) {
            applied.sent = Some(activity);
        }
        applied
            .received
            .filter(|received| received.last > activity.last)
    }

    /// Smallest live deadline.
    pub fn next_deadline(&mut self) -> Option<Instant> {
        self.deadlines.first().map(|entry| entry.when)
    }

    /// Pops the earliest deadline `<= now` whose insertion `seq <= max_seq`.
    fn pop_next_due_armed_up_to(
        &mut self,
        now: Instant,
        max_seq: u64,
    ) -> Option<(PublicKey, TimerKind, Duration)> {
        let entry = self
            .deadlines
            .iter()
            .take_while(|entry| entry.when <= now)
            .find(|entry| entry.seq <= max_seq)
            .copied()?;
        self.deadlines.remove(&entry);
        let armed_for = self
            .pending
            .remove(&(entry.peer_key, entry.kind))
            .map_or(Duration::ZERO, |slot| slot.armed_for);
        Some((entry.peer_key, entry.kind, armed_for))
    }

    /// Pops every deadline `<= now` in `(when, peer_key, kind)` order.
    pub fn fire_due(&mut self, now: Instant) -> Vec<(PublicKey, TimerKind)> {
        self.fire_due_armed(now)
            .into_iter()
            .map(|(peer_key, kind, _)| (peer_key, kind))
            .collect()
    }

    /// [`Timers::fire_due`] with how far ahead each deadline was armed (zero
    /// for one armed by [`Timers::arm`]).
    pub fn fire_due_armed(&mut self, now: Instant) -> Vec<(PublicKey, TimerKind, Duration)> {
        let mut due = Vec::new();
        while let Some(&entry) = self.deadlines.first() {
            if entry.when > now {
                break;
            }
            self.deadlines.pop_first();
            let armed_for = self
                .pending
                .remove(&(entry.peer_key, entry.kind))
                .map_or(Duration::ZERO, |slot| slot.armed_for);
            due.push((entry.peer_key, entry.kind, armed_for));
        }
        due
    }
}

impl Device {
    /// `timersActive`: running peer on an up device (`timers.go:76`).
    pub fn timers_active(&self, peer_key: &PublicKey) -> bool {
        self.is_up()
            && self
                .lookup_peer(peer_key)
                .is_some_and(|peer| peer.is_running())
    }

    /// `timersDataSent` (`timers.go:141`).
    ///
    /// Should be called after an authenticated data packet is sent.
    pub fn timers_data_sent(&mut self, peer_key: &PublicKey, now: Instant) {
        let jitter = util::fastrandn(REKEY_TIMEOUT_JITTER_MAX_MS);
        self.timers_data_sent_with_jitter(peer_key, now, jitter);
    }

    /// Test seam for [`Device::timers_data_sent`] with a fixed jitter draw.
    pub(crate) fn timers_data_sent_with_jitter(
        &mut self,
        peer_key: &PublicKey,
        now: Instant,
        jitter_ms: u32,
    ) {
        if !self.timers_active(peer_key)
            || self.timers.is_pending(peer_key, TimerKind::NewHandshake)
        {
            return;
        }
        let base = match self.lookup_peer(peer_key) {
            Some(peer) => peer.new_handshake_timeout(self.params()),
            None => return,
        };
        let after = base + Duration::from_millis(u64::from(jitter_ms));
        self.timers
            .arm_after(*peer_key, TimerKind::NewHandshake, now, after);
    }

    /// `timersDataReceived` (`timers.go:148`).
    ///
    /// Should be called after an authenticated data packet is received.
    pub fn timers_data_received(&mut self, peer_key: &PublicKey, now: Instant) {
        if !self.timers_active(peer_key) {
            return;
        }
        if !self.timers.is_pending(peer_key, TimerKind::SendKeepalive) {
            let timeout = match self.lookup_peer(peer_key) {
                Some(peer) => peer.send_keepalive_timeout(self.params()),
                None => return,
            };
            self.timers
                .arm(*peer_key, TimerKind::SendKeepalive, now + timeout);
        } else if let Some(peer) = self.lookup_peer(peer_key) {
            peer.set_need_another_keepalive(true);
        }
    }

    /// `timersAnyAuthenticatedPacketSent` (`timers.go:159`).
    ///
    /// Should be called after any authenticated packet is sent -- keepalive,
    /// data, or handshake.
    pub fn timers_any_authenticated_packet_sent(&mut self, peer_key: &PublicKey) {
        if self.timers_active(peer_key) {
            self.timers.disarm(peer_key, TimerKind::SendKeepalive);
        }
    }

    /// `timersAnyAuthenticatedPacketReceived` (`timers.go:166`).
    ///
    /// Should be called after any authenticated packet is received -- keepalive,
    /// data, or handshake.
    pub fn timers_any_authenticated_packet_received(&mut self, peer_key: &PublicKey) {
        if self.timers_active(peer_key) {
            self.timers.disarm(peer_key, TimerKind::NewHandshake);
        }
    }

    /// `timersHandshakeInitiated` (`timers.go:173`).
    ///
    /// Should be called after a handshake initiation message is sent.
    pub fn timers_handshake_initiated(&mut self, peer_key: &PublicKey, now: Instant) {
        let jitter = util::fastrandn(REKEY_TIMEOUT_JITTER_MAX_MS);
        self.timers_handshake_initiated_with_jitter(peer_key, now, jitter);
    }

    /// Test seam for [`Device::timers_handshake_initiated`] with a fixed jitter
    /// draw.
    pub(crate) fn timers_handshake_initiated_with_jitter(
        &mut self,
        peer_key: &PublicKey,
        now: Instant,
        jitter_ms: u32,
    ) {
        if !self.timers_active(peer_key) {
            return;
        }
        let base = match self.lookup_peer(peer_key) {
            Some(peer) => peer.retransmit_handshake_timeout(self.params()),
            None => return,
        };
        let after = base + Duration::from_millis(u64::from(jitter_ms));
        self.timers
            .arm_after(*peer_key, TimerKind::RetransmitHandshake, now, after);
    }

    /// `timersHandshakeComplete` (`timers.go:180`).
    ///
    /// Should be called after a handshake response message is received and
    /// processed or when getting key confirmation via the first data message.
    pub fn timers_handshake_complete(&mut self, peer_key: &PublicKey, unix_nanos: i64) {
        if self.timers_active(peer_key) {
            self.timers.disarm(peer_key, TimerKind::RetransmitHandshake);
        }
        let max_attempts = self.params().max_handshake_attempts();
        if let Some(peer) = self.lookup_peer(peer_key) {
            peer.set_handshake_attempts(0);
            peer.set_max_handshake_attempts(max_attempts);
            peer.set_sent_last_minute_handshake(false);
            peer.set_last_handshake_nanos(unix_nanos);
        }
    }

    /// `timersSessionDerived` (`timers.go:191`).
    ///
    /// Should be called after an ephemeral key is created, which is before
    /// sending a handshake response or after receiving a handshake response.
    pub fn timers_session_derived(&mut self, peer_key: &PublicKey, now: Instant) {
        if !self.timers_active(peer_key) {
            return;
        }
        let timeout = self.params().keychain_expire_time() * 3;
        self.timers
            .arm_after(*peer_key, TimerKind::ZeroKeyMaterial, now, timeout);
    }

    /// `timersAnyAuthenticatedPacketTraversal` (`timers.go:198`).
    ///
    /// Should be called before a packet with authentication -- keepalive, data,
    /// or handshake -- is sent, or after one is received.
    pub fn timers_any_authenticated_packet_traversal(
        &mut self,
        peer_key: &PublicKey,
        now: Instant,
    ) {
        let keepalive = match self.lookup_peer(peer_key) {
            Some(peer) => peer.persistent_keepalive_interval(),
            None => return,
        };
        if !keepalive.is_zero() && self.timers_active(peer_key) {
            let timeout = Duration::from_secs(u64::from(keepalive.pick_one_random()));
            self.timers
                .arm(*peer_key, TimerKind::PersistentKeepalive, now + timeout);
        }
    }

    /// `timersStart` (`timers.go:213`).
    pub fn timers_start(&mut self, peer_key: &PublicKey) {
        let max_attempts = self.params().max_handshake_attempts();
        if let Some(peer) = self.lookup_peer(peer_key) {
            peer.set_handshake_attempts(0);
            peer.set_max_handshake_attempts(max_attempts);
            peer.set_sent_last_minute_handshake(false);
            peer.set_need_another_keepalive(false);
        }
    }

    /// `timersStop` (`timers.go:220`): `DelSync` on all five timers.
    pub fn timers_stop(&mut self, peer_key: &PublicKey) {
        self.timers.disarm_all(peer_key);
    }

    /// Borrow the raw engine (tests/T1.12 inspection).
    pub fn timers(&self) -> &Timers {
        &self.timers
    }

    /// `epoll_wait` timeout input (T1.12).
    pub fn next_timer_deadline(&mut self) -> Option<Instant> {
        self.timers.next_deadline()
    }

    /// Pops due deadlines one by one and runs their expiration actions so
    /// disarms inside an expiry (e.g. `SendKeepalive` after giving up) take
    /// effect within the same tick.
    ///
    /// Returns how many deadlines fired, in order. T1.12 calls this once per
    /// loop iteration instead of using a `timerfd`.
    pub fn fire_due_timers(&mut self, now: Instant) -> usize {
        let max_seq = self.timers.next_seq;
        let mut fired = 0usize;
        while let Some((peer_key, kind, armed_for)) =
            self.timers.pop_next_due_armed_up_to(now, max_seq)
        {
            self.expire_timer_armed(peer_key, kind, now, armed_for);
            fired += 1;
        }
        fired
    }

    /// Runs one `expired*` action (`timers.go:80-138`) for a deadline whose
    /// arming is not known: its lines log zero seconds.
    pub fn expire_timer(&mut self, peer_key: PublicKey, kind: TimerKind, now: Instant) {
        self.expire_timer_armed(peer_key, kind, now, Duration::ZERO);
    }

    /// Runs one `expired*` action (`timers.go:80-138`). `armed_for` is how far
    /// ahead the deadline was armed, Go's `d`, which its lines log.
    fn expire_timer_armed(
        &mut self,
        peer_key: PublicKey,
        kind: TimerKind,
        now: Instant,
        armed_for: Duration,
    ) {
        match kind {
            TimerKind::RetransmitHandshake => {
                self.expired_retransmit_handshake(&peer_key, now, armed_for)
            }
            TimerKind::SendKeepalive => self.expired_send_keepalive(&peer_key, now),
            TimerKind::NewHandshake => self.expired_new_handshake(&peer_key, armed_for),
            TimerKind::ZeroKeyMaterial => self.expired_zero_key_material(&peer_key, armed_for),
            TimerKind::PersistentKeepalive => self.expired_persistent_keepalive(&peer_key),
        }
    }

    /// `expiredRetransmitHandshake` (`timers.go:80`).
    fn expired_retransmit_handshake(
        &mut self,
        peer_key: &PublicKey,
        now: Instant,
        armed_for: Duration,
    ) {
        let (attempts, max_attempts) = match self.lookup_peer(peer_key) {
            Some(peer) => (peer.handshake_attempts(), peer.max_handshake_attempts()),
            None => return,
        };

        if attempts > max_attempts {
            // Go's count here is `maxAttempts+2`, in its `uint32` (`timers.go:84`).
            self.logger.verbosef(format_args!(
                "{} - Handshake did not complete after {} attempts, giving up",
                PeerName(peer_key),
                max_attempts.wrapping_add(2)
            ));
            if self.timers_active(peer_key) {
                self.timers.disarm(peer_key, TimerKind::SendKeepalive);
            }
            self.flush_staged_packets(peer_key);
            if self.timers_active(peer_key)
                && !self.timers.is_pending(peer_key, TimerKind::ZeroKeyMaterial)
            {
                let timeout = self.params().keychain_expire_time() * 3;
                self.timers
                    .arm_after(*peer_key, TimerKind::ZeroKeyMaterial, now, timeout);
            }
        } else {
            if let Some(peer) = self.lookup_peer(peer_key) {
                peer.set_handshake_attempts(attempts.wrapping_add(1));
                peer.mark_endpoint_src_for_clearing(ClearSrcReason::HandshakeRetry);
            }
            // Go numbers the try from the count it has just raised
            // (`timers.go:102-103`).
            self.logger.verbosef(format_args!(
                "{} - Handshake did not complete after {} seconds, retrying (try {})",
                PeerName(peer_key),
                armed_for.as_secs(),
                attempts.wrapping_add(2)
            ));
            // Real SendHandshakeInitiation(true); it calls
            // timers_handshake_initiated() after the send.
            self.send_handshake_initiation(peer_key, true);
        }
    }

    /// `expiredSendKeepalive` (`timers.go:112`).
    fn expired_send_keepalive(&mut self, peer_key: &PublicKey, now: Instant) {
        // Real SendKeepalive (builds an empty transport message).
        self.send_keepalive(peer_key);
        if self
            .lookup_peer(peer_key)
            .is_some_and(|peer| peer.need_another_keepalive())
        {
            if let Some(peer) = self.lookup_peer(peer_key) {
                peer.set_need_another_keepalive(false);
            }
            if self.timers_active(peer_key) {
                let timeout = match self.lookup_peer(peer_key) {
                    Some(peer) => peer.send_keepalive_timeout(self.params()),
                    None => return,
                };
                self.timers
                    .arm(*peer_key, TimerKind::SendKeepalive, now + timeout);
            }
        }
    }

    /// `expiredNewHandshake` (`timers.go:122`).
    fn expired_new_handshake(&mut self, peer_key: &PublicKey, armed_for: Duration) {
        self.logger.verbosef(format_args!(
            "{} - Retrying handshake because we stopped hearing back after {} seconds",
            PeerName(peer_key),
            armed_for.as_secs()
        ));
        if let Some(peer) = self.lookup_peer(peer_key) {
            peer.mark_endpoint_src_for_clearing(ClearSrcReason::NewHandshake);
        }
        // Real SendHandshakeInitiation(false); it calls
        // timers_handshake_initiated() after the send.
        self.send_handshake_initiation(peer_key, false);
    }

    /// `expiredZeroKeyMaterial` (`timers.go:129`).
    fn expired_zero_key_material(&mut self, peer_key: &PublicKey, armed_for: Duration) {
        self.logger.verbosef(format_args!(
            "{} - Removing all keys, since we haven't received a new one in {} seconds",
            PeerName(peer_key),
            armed_for.as_secs()
        ));
        let removed = match self.lookup_peer(peer_key) {
            Some(peer) => peer.zero_and_flush_all(),
            None => return,
        };
        for index in removed {
            self.delete_index(index);
        }
    }

    /// `expiredPersistentKeepalive` (`timers.go:134`).
    fn expired_persistent_keepalive(&mut self, peer_key: &PublicKey) {
        let configured = self
            .lookup_peer(peer_key)
            .is_some_and(|peer| !peer.persistent_keepalive_interval().is_zero());
        if configured {
            self.send_keepalive(peer_key);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use crate::conn::Endpoint;
    use crate::crypto::PublicKey;
    use crate::device::device::{Device, Logger};
    use crate::device::noise::DerivedKeypair;
    use crate::device::peer::Keypair;
    use crate::util::UintRange;

    use super::*;

    fn key(byte: u8) -> PublicKey {
        PublicKey::from_bytes([byte; 32])
    }

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    fn empty_device() -> Device {
        Device::new(None, None, Logger::new())
    }

    fn device_with_peer() -> (Device, PublicKey) {
        let mut device = empty_device();
        let pk = key(7);
        device.new_peer(pk).unwrap();
        device.up().unwrap();
        (device, pk)
    }

    fn derived(index: u32) -> Keypair {
        Keypair::from_derived(
            &DerivedKeypair {
                send_key: [0u8; 32],
                recv_key: [0u8; 32],
                is_initiator: true,
            },
            Instant::now(),
            index,
            0,
        )
    }

    // ------------------------------------------------------------------
    // Heap engine
    // ------------------------------------------------------------------

    #[test]
    fn fire_due_returns_in_deadline_order() {
        let mut timers = Timers::new();
        let base = Instant::now();
        timers.arm(key(1), TimerKind::NewHandshake, base + ms(30));
        timers.arm(key(2), TimerKind::SendKeepalive, base + ms(10));
        timers.arm(key(3), TimerKind::NewHandshake, base + ms(20));

        assert!(timers.fire_due(base).is_empty());
        assert_eq!(
            timers.fire_due(base + ms(10)),
            vec![(key(2), TimerKind::SendKeepalive)]
        );
        assert_eq!(
            timers.fire_due(base + ms(100)),
            vec![
                (key(3), TimerKind::NewHandshake),
                (key(1), TimerKind::NewHandshake)
            ]
        );
    }

    #[test]
    fn equal_deadlines_tie_break_by_peer_then_kind() {
        let mut timers = Timers::new();
        let base = Instant::now();
        timers.arm(key(5), TimerKind::NewHandshake, base + ms(10));
        timers.arm(key(2), TimerKind::SendKeepalive, base + ms(10));
        timers.arm(key(2), TimerKind::NewHandshake, base + ms(10));

        assert_eq!(
            timers.fire_due(base + ms(10)),
            vec![
                (key(2), TimerKind::SendKeepalive),
                (key(2), TimerKind::NewHandshake),
                (key(5), TimerKind::NewHandshake),
            ]
        );
    }

    #[test]
    fn rearm_replaces_old_deadline() {
        let mut timers = Timers::new();
        let base = Instant::now();
        timers.arm(key(1), TimerKind::NewHandshake, base + ms(10));
        timers.arm(key(1), TimerKind::NewHandshake, base + ms(50));
        assert!(timers.is_pending(&key(1), TimerKind::NewHandshake));
        assert_eq!(
            timers.deadline(&key(1), TimerKind::NewHandshake),
            Some(base + ms(50))
        );

        assert!(timers.fire_due(base + ms(10)).is_empty());
        assert_eq!(
            timers.fire_due(base + ms(50)),
            vec![(key(1), TimerKind::NewHandshake)]
        );
    }

    #[test]
    fn rearm_to_same_instant_fires_once() {
        let mut timers = Timers::new();
        let base = Instant::now();
        timers.arm(key(1), TimerKind::NewHandshake, base + ms(10));
        timers.arm(key(1), TimerKind::NewHandshake, base + ms(10));

        assert_eq!(
            timers.fire_due(base + ms(10)),
            vec![(key(1), TimerKind::NewHandshake)]
        );
        assert!(timers.fire_due(base + ms(10)).is_empty());
    }

    #[test]
    fn disarm_removes_and_is_idempotent() {
        let mut timers = Timers::new();
        let base = Instant::now();
        timers.arm(key(1), TimerKind::RetransmitHandshake, base + ms(10));
        assert!(timers.is_pending(&key(1), TimerKind::RetransmitHandshake));

        timers.disarm(&key(1), TimerKind::RetransmitHandshake);
        assert!(!timers.is_pending(&key(1), TimerKind::RetransmitHandshake));
        assert!(timers.fire_due(base + ms(100)).is_empty());
        // No-op on an absent deadline.
        timers.disarm(&key(1), TimerKind::RetransmitHandshake);
        assert!(timers
            .deadline(&key(1), TimerKind::RetransmitHandshake)
            .is_none());
    }

    #[test]
    fn disarm_all_clears_only_that_peer() {
        let mut timers = Timers::new();
        let base = Instant::now();
        for kind in TimerKind::ALL {
            timers.arm(key(1), kind, base + ms(10));
            timers.arm(key(2), kind, base + ms(10));
        }
        timers.disarm_all(&key(1));
        for kind in TimerKind::ALL {
            assert!(!timers.is_pending(&key(1), kind));
            assert!(timers.is_pending(&key(2), kind));
        }
        assert_eq!(timers.fire_due(base + ms(10)).len(), 5);
    }

    #[test]
    fn next_deadline_is_min_and_none_when_empty() {
        let mut timers = Timers::new();
        let base = Instant::now();
        assert_eq!(timers.next_deadline(), None);

        timers.arm(key(2), TimerKind::NewHandshake, base + ms(30));
        timers.arm(key(1), TimerKind::NewHandshake, base + ms(10));
        assert_eq!(timers.next_deadline(), Some(base + ms(10)));

        // Disarming the minimum promotes the next live entry.
        timers.disarm(&key(1), TimerKind::NewHandshake);
        assert_eq!(timers.next_deadline(), Some(base + ms(30)));
        timers.fire_due(base + ms(30));
        assert_eq!(timers.next_deadline(), None);
    }

    /// The expiries Go logs (`timers.go:80-131`), each with how long its timer
    /// ran, in whole seconds: silence after data, a retransmission, the last
    /// attempt given up, and the keys removed after that.
    #[test]
    fn expiries_are_logged_like_go() {
        use crate::device::device::log_capture;

        let mut device = Device::new(None, None, Logger::verbose());
        let pk = key(7);
        device.new_peer(pk).unwrap();
        device.up().unwrap();
        let t0 = Instant::now();
        let secs = Duration::from_secs;
        let lines = log_capture::capture(|| {
            // The new-handshake timer after data runs 10 s + 5 s.
            device.timers_data_sent_with_jitter(&pk, t0, 0);
            device.fire_due_timers(t0 + secs(15));
            // The retransmit timer runs 5 s and its jitter.
            device.timers_handshake_initiated_with_jitter(&pk, t0, 250);
            device.fire_due_timers(t0 + secs(30));
            // Past the attempts allowed: given up, and 3 × 180 s later the
            // keys go.
            device.lookup_peer(&pk).unwrap().set_handshake_attempts(19);
            device.timers_handshake_initiated_with_jitter(&pk, t0 + secs(30), 0);
            device.fire_due_timers(t0 + secs(35));
            device.fire_due_timers(t0 + secs(35 + 540));
        });

        let name = PeerName(&pk);
        let expiries: Vec<&str> = lines
            .iter()
            .map(|(_, message)| message.as_str())
            .filter(|message| !message.ends_with(" - Sending handshake initiation"))
            .collect();
        let expected = [
            format!("{name} - Retrying handshake because we stopped hearing back after 15 seconds"),
            format!("{name} - Handshake did not complete after 5 seconds, retrying (try 2)"),
            format!("{name} - Handshake did not complete after 20 attempts, giving up"),
            format!(
                "{name} - Removing all keys, since we haven't received a new one in 540 seconds"
            ),
        ];
        assert_eq!(expiries, expected);
    }

    // ------------------------------------------------------------------
    // Modulation / timeout formulas
    // ------------------------------------------------------------------

    #[test]
    fn data_sent_arms_new_handshake_with_default_timeout_and_jitter() {
        let (mut device, pk) = device_with_peer();
        let t0 = Instant::now();

        device.timers_data_sent_with_jitter(&pk, t0, 0);
        assert_eq!(
            device.timers().deadline(&pk, TimerKind::NewHandshake),
            Some(t0 + Duration::from_secs(15))
        );

        // Real jitter is in [0, RekeyTimeoutJitterMaxMs).
        let (mut device, pk) = device_with_peer();
        let t0 = Instant::now();
        device.timers_data_sent(&pk, t0);
        let delta = device
            .timers()
            .deadline(&pk, TimerKind::NewHandshake)
            .unwrap()
            - t0;
        assert!(delta >= Duration::from_secs(15));
        assert!(delta < Duration::from_secs(15) + ms(334));
    }

    #[test]
    fn data_sent_does_not_rearm_pending_new_handshake() {
        let (mut device, pk) = device_with_peer();
        let t0 = Instant::now();
        device.timers_data_sent_with_jitter(&pk, t0, 0);

        device.timers_data_sent_with_jitter(&pk, t0 + ms(1_000), 333);
        assert_eq!(
            device.timers().deadline(&pk, TimerKind::NewHandshake),
            Some(t0 + Duration::from_secs(15))
        );
    }

    #[test]
    fn data_received_arms_keepalive_or_flags_another() {
        let (mut device, pk) = device_with_peer();
        let t0 = Instant::now();

        device.timers_data_received(&pk, t0);
        assert_eq!(
            device.timers().deadline(&pk, TimerKind::SendKeepalive),
            Some(t0 + Duration::from_secs(10))
        );
        assert!(!device.lookup_peer(&pk).unwrap().need_another_keepalive());

        device.timers_data_received(&pk, t0 + ms(1));
        let peer = device.lookup_peer(&pk).unwrap();
        assert!(peer.need_another_keepalive());
        assert_eq!(
            device.timers().deadline(&pk, TimerKind::SendKeepalive),
            Some(t0 + Duration::from_secs(10))
        );
    }

    #[test]
    fn any_authenticated_packet_sent_disarms_keepalive() {
        let (mut device, pk) = device_with_peer();
        let t0 = Instant::now();
        device.timers_data_received(&pk, t0);
        assert!(device.timers().is_pending(&pk, TimerKind::SendKeepalive));

        device.timers_any_authenticated_packet_sent(&pk);
        assert!(!device.timers().is_pending(&pk, TimerKind::SendKeepalive));
    }

    #[test]
    fn any_authenticated_packet_received_disarms_new_handshake() {
        let (mut device, pk) = device_with_peer();
        let t0 = Instant::now();
        device.timers_data_sent_with_jitter(&pk, t0, 0);
        assert!(device.timers().is_pending(&pk, TimerKind::NewHandshake));

        device.timers_any_authenticated_packet_received(&pk);
        assert!(!device.timers().is_pending(&pk, TimerKind::NewHandshake));
    }

    #[test]
    fn handshake_initiated_arms_retransmit_with_jitter() {
        let (mut device, pk) = device_with_peer();
        let t0 = Instant::now();
        device.timers_handshake_initiated_with_jitter(&pk, t0, 0);
        assert_eq!(
            device
                .timers()
                .deadline(&pk, TimerKind::RetransmitHandshake),
            Some(t0 + Duration::from_secs(5))
        );

        let (mut device, pk) = device_with_peer();
        let t0 = Instant::now();
        device.timers_handshake_initiated(&pk, t0);
        let delta = device
            .timers()
            .deadline(&pk, TimerKind::RetransmitHandshake)
            .unwrap()
            - t0;
        assert!(delta >= Duration::from_secs(5));
        assert!(delta < Duration::from_secs(5) + ms(334));
    }

    #[test]
    fn handshake_complete_disarms_retransmit_and_resets_flags() {
        let (mut device, pk) = device_with_peer();
        let t0 = Instant::now();
        device.timers_handshake_initiated_with_jitter(&pk, t0, 0);
        {
            let peer = device.lookup_peer(&pk).unwrap();
            peer.set_handshake_attempts(5);
            peer.set_need_another_keepalive(true);
            peer.set_sent_last_minute_handshake(true);
        }

        device.timers_handshake_complete(&pk, 12_345);

        assert!(!device
            .timers()
            .is_pending(&pk, TimerKind::RetransmitHandshake));
        let peer = device.lookup_peer(&pk).unwrap();
        assert_eq!(peer.handshake_attempts(), 0);
        assert_eq!(peer.max_handshake_attempts(), 18);
        assert!(peer.need_another_keepalive()); // untouched by handshake complete
        assert!(!peer.sent_last_minute_handshake());
        assert_eq!(peer.last_handshake_nanos(), 12_345);
    }

    #[test]
    fn session_derived_arms_zero_key_material() {
        let (mut device, pk) = device_with_peer();
        let t0 = Instant::now();
        device.timers_session_derived(&pk, t0);
        assert_eq!(
            device.timers().deadline(&pk, TimerKind::ZeroKeyMaterial),
            Some(t0 + Duration::from_secs(180 * 3))
        );
    }

    #[test]
    fn authenticated_traversal_arms_persistent_keepalive() {
        let (mut device, pk) = device_with_peer();
        let t0 = Instant::now();

        // Zero interval: disabled, no deadline.
        device.timers_any_authenticated_packet_traversal(&pk, t0);
        assert!(!device
            .timers()
            .is_pending(&pk, TimerKind::PersistentKeepalive));

        // Fixed interval is deterministic (PickOne == lo == hi).
        device
            .lookup_peer(&pk)
            .unwrap()
            .set_persistent_keepalive_interval(UintRange::from_u32(20, 20));
        device.timers_any_authenticated_packet_traversal(&pk, t0);
        assert_eq!(
            device
                .timers()
                .deadline(&pk, TimerKind::PersistentKeepalive),
            Some(t0 + Duration::from_secs(20))
        );
    }

    #[test]
    fn timers_start_resets_flags() {
        let (mut device, pk) = device_with_peer();
        {
            let peer = device.lookup_peer(&pk).unwrap();
            peer.set_handshake_attempts(5);
            peer.set_max_handshake_attempts(1);
            peer.set_sent_last_minute_handshake(true);
            peer.set_need_another_keepalive(true);
        }
        device.timers_start(&pk);
        let peer = device.lookup_peer(&pk).unwrap();
        assert_eq!(peer.handshake_attempts(), 0);
        assert_eq!(peer.max_handshake_attempts(), 18);
        assert!(!peer.sent_last_minute_handshake());
        assert!(!peer.need_another_keepalive());
    }

    #[test]
    fn timers_stop_disarms_all_kinds() {
        let (mut device, pk) = device_with_peer();
        let t0 = Instant::now();
        for kind in TimerKind::ALL {
            device.timers.arm(pk, kind, t0 + ms(10));
        }
        device.timers_stop(&pk);
        for kind in TimerKind::ALL {
            assert!(!device.timers().is_pending(&pk, kind));
        }
    }

    #[test]
    fn modulation_is_inert_when_device_down() {
        let (mut device, pk) = device_with_peer();
        let t0 = Instant::now();
        device.down().unwrap();

        device.timers_data_sent_with_jitter(&pk, t0, 0);
        device.timers_data_received(&pk, t0);
        device.timers_handshake_initiated_with_jitter(&pk, t0, 0);
        device.timers_session_derived(&pk, t0);
        device.timers_any_authenticated_packet_traversal(&pk, t0);

        assert!(!device.timers().is_pending(&pk, TimerKind::NewHandshake));
        assert!(!device.timers().is_pending(&pk, TimerKind::SendKeepalive));
        assert!(!device
            .timers()
            .is_pending(&pk, TimerKind::RetransmitHandshake));
        assert!(!device.timers().is_pending(&pk, TimerKind::ZeroKeyMaterial));
        assert!(!device
            .timers()
            .is_pending(&pk, TimerKind::PersistentKeepalive));
    }

    // ------------------------------------------------------------------
    // Expiration actions
    // ------------------------------------------------------------------

    #[test]
    fn expired_new_handshake_clears_src_and_resends() {
        let (mut device, pk) = device_with_peer();
        let now = Instant::now();
        device
            .lookup_peer(&pk)
            .unwrap()
            .set_endpoint(Endpoint::parse("1.2.3.4:5").unwrap());
        device.timers.arm(pk, TimerKind::NewHandshake, now);

        assert_eq!(device.fire_due_timers(now), 1);

        // H3 fix round 1 (important finding): the mark records why, so the
        // "Clearing sticky source" log line can name the true cause instead
        // of a fixed guess. `clear_src_if_marked` also consumes it, which is
        // fine here: nothing below depends on it staying set.
        assert_eq!(
            device.lookup_peer(&pk).unwrap().clear_src_if_marked(),
            Some(ClearSrcReason::NewHandshake)
        );
        // The real send path ran: the initiation stamp advanced and the
        // retransmit timer re-armed (`send.go:181`).
        assert!(device
            .lookup_peer(&pk)
            .unwrap()
            .last_sent_handshake()
            .is_some());
        assert!(device
            .timers()
            .is_pending(&pk, TimerKind::RetransmitHandshake));
    }

    #[test]
    fn expired_retransmit_retries_before_max() {
        let (mut device, pk) = device_with_peer();
        let now = Instant::now();
        // An endpoint is needed for the mark to take (a no-op without one);
        // `mark_endpoint_src_for_clearing` doesn't require a cached source.
        device
            .lookup_peer(&pk)
            .unwrap()
            .set_endpoint(Endpoint::parse("1.2.3.4:5").unwrap());
        device.timers.arm(pk, TimerKind::RetransmitHandshake, now);

        assert_eq!(device.fire_due_timers(now), 1);

        assert_eq!(device.lookup_peer(&pk).unwrap().handshake_attempts(), 1);
        // H3 fix round 1: distinct from `expired_new_handshake`'s reason,
        // even though both timers share the same underlying mark mechanism.
        assert_eq!(
            device.lookup_peer(&pk).unwrap().clear_src_if_marked(),
            Some(ClearSrcReason::HandshakeRetry)
        );
        assert!(device
            .timers()
            .is_pending(&pk, TimerKind::RetransmitHandshake));
    }

    #[test]
    fn expired_retransmit_gives_up_after_max() {
        let (mut device, pk) = device_with_peer();
        let now = Instant::now();
        {
            let peer = device.lookup_peer(&pk).unwrap();
            peer.set_max_handshake_attempts(18);
            peer.set_handshake_attempts(19);
        }
        device.timers.arm(pk, TimerKind::RetransmitHandshake, now);
        device.timers.arm(pk, TimerKind::SendKeepalive, now + ms(1));

        assert_eq!(device.fire_due_timers(now), 1);

        // sendKeepalive deleted, zero-key-material scheduled, no handshake sent.
        assert!(!device.timers().is_pending(&pk, TimerKind::SendKeepalive));
        assert!(device.timers().is_pending(&pk, TimerKind::ZeroKeyMaterial));
        assert_eq!(device.lookup_peer(&pk).unwrap().handshake_attempts(), 19);
        device.drain_events();
        assert!(device.pop_event().is_none());
    }

    #[test]
    fn expired_send_keepalive_reschedules_when_needed() {
        let (mut device, pk) = device_with_peer();
        let now = Instant::now();
        device
            .lookup_peer(&pk)
            .unwrap()
            .set_need_another_keepalive(true);
        device.timers.arm(pk, TimerKind::SendKeepalive, now);

        assert_eq!(device.fire_due_timers(now), 1);

        assert!(!device.lookup_peer(&pk).unwrap().need_another_keepalive());
        assert_eq!(
            device.timers().deadline(&pk, TimerKind::SendKeepalive),
            Some(now + Duration::from_secs(10))
        );
        // The real send path staged the keepalive (no keypair yet, so a
        // handshake was triggered and the packet remains staged).
        assert!(!device.lookup_peer(&pk).unwrap().staged_is_empty());
    }

    #[test]
    fn expired_zero_key_material_flushes_everything() {
        let (mut device, pk) = device_with_peer();
        let now = Instant::now();
        let handshake_index = device.new_handshake_index(pk).unwrap();
        let keypair_index = device.new_keypair_index(pk).unwrap();
        {
            let peer = device.lookup_peer(&pk).unwrap();
            peer.handshake_mut().local_index = handshake_index;
            peer.keypairs_mut().rotate(derived(keypair_index), true);
        }
        device.timers.arm(pk, TimerKind::ZeroKeyMaterial, now);

        assert_eq!(device.fire_due_timers(now), 1);

        assert!(device.lookup_index(handshake_index).is_none());
        assert!(device.lookup_index(keypair_index).is_none());
        assert!(device
            .lookup_peer(&pk)
            .unwrap()
            .keypairs()
            .current()
            .is_none());
        assert!(device.lookup_peer(&pk).unwrap().is_running());
    }

    #[test]
    fn expired_persistent_keepalive_only_when_configured() {
        let (mut device, pk) = device_with_peer();
        let now = Instant::now();
        device.timers.arm(pk, TimerKind::PersistentKeepalive, now);
        assert_eq!(device.fire_due_timers(now), 1);
        device.drain_events();
        assert!(device.pop_event().is_none());

        device
            .lookup_peer(&pk)
            .unwrap()
            .set_persistent_keepalive_interval(UintRange::from_u32(20, 20));
        device
            .timers
            .arm(pk, TimerKind::PersistentKeepalive, now + ms(1));
        assert_eq!(device.fire_due_timers(now + ms(1)), 1);
        // The configured persistent keepalive staged a keepalive packet.
        assert!(!device.lookup_peer(&pk).unwrap().staged_is_empty());
    }

    #[test]
    fn fire_due_timers_dispatches_in_order() {
        let (mut device, pk1) = device_with_peer();
        let pk2 = key(8);
        device.new_peer(pk2).unwrap();
        let now = Instant::now();
        device.timers.arm(pk1, TimerKind::NewHandshake, now + ms(5));
        device.timers.arm(pk2, TimerKind::NewHandshake, now + ms(1));
        device.timers.arm(pk1, TimerKind::NewHandshake, now + ms(9));

        assert_eq!(device.fire_due_timers(now), 0);
        assert_eq!(device.fire_due_timers(now + ms(10)), 2);
    }

    #[test]
    fn timer_expiry_clears_duration_before_rearm() {
        // 1. At the engine level, firing clears the pending slot and returns
        //    its armed duration before any re-arm, so re-arming during expiry
        //    preserves the new duration instead of zeroing or dropping it.
        let mut timers = Timers::new();
        let pk = key(19);
        let t0 = Instant::now();
        timers.arm_after(
            pk,
            TimerKind::RetransmitHandshake,
            t0,
            Duration::from_secs(5),
        );
        let due = timers.fire_due_armed(t0 + Duration::from_secs(5));
        assert_eq!(
            due,
            vec![(pk, TimerKind::RetransmitHandshake, Duration::from_secs(5))]
        );
        assert!(!timers.is_pending(&pk, TimerKind::RetransmitHandshake));

        // Re-arm with a new duration; next expiry must observe the new duration.
        let t1 = t0 + Duration::from_secs(5);
        timers.arm_after(
            pk,
            TimerKind::RetransmitHandshake,
            t1,
            Duration::from_secs(7),
        );
        let due2 = timers.fire_due_armed(t1 + Duration::from_secs(7));
        assert_eq!(
            due2,
            vec![(pk, TimerKind::RetransmitHandshake, Duration::from_secs(7))]
        );

        // 2. End-to-end Device expiry: updating rekey_timeout before expiry
        //    causes RetransmitHandshake's re-arm inside send_handshake_initiation
        //    to keep the updated duration, and the following expiry logs it.
        use crate::device::device::{log_capture, LogLevel};
        let mut device = Device::new(None, None, Logger::verbose());
        device.new_peer(pk).unwrap();
        device
            .lookup_peer(&pk)
            .unwrap()
            .set_endpoint(Endpoint::parse("127.0.0.1:51820").unwrap());
        device.up().unwrap();
        device.ipc_set("rekey_timeout=5\n\n").unwrap();

        device.timers.arm_after(
            pk,
            TimerKind::RetransmitHandshake,
            t0,
            Duration::from_secs(5),
        );
        device.ipc_set("rekey_timeout=7\n\n").unwrap();
        {
            let peer = device.lookup_peer(&pk).unwrap();
            match t0.checked_sub(Duration::from_secs(10)) {
                Some(past) => peer.set_last_sent_handshake(past),
                None => peer.clear_last_sent_handshake(),
            }
        }

        let lines1 = log_capture::capture(|| {
            assert_eq!(device.fire_due_timers(t0 + Duration::from_secs(5)), 1);
        });
        assert!(
            lines1.iter().any(|(lvl, msg)| *lvl == LogLevel::Verbose
                && msg.contains("Handshake did not complete after 5 seconds")),
            "first expiry should log 5s: {lines1:?}"
        );
        assert!(
            device
                .timers()
                .is_pending(&pk, TimerKind::RetransmitHandshake),
            "re-armed during expiry"
        );
        let next_deadline = device
            .timers()
            .deadline(&pk, TimerKind::RetransmitHandshake)
            .unwrap();
        {
            let peer = device.lookup_peer(&pk).unwrap();
            match t0.checked_sub(Duration::from_secs(10)) {
                Some(past) => peer.set_last_sent_handshake(past),
                None => peer.clear_last_sent_handshake(),
            }
        }

        let lines2 = log_capture::capture(|| {
            assert_eq!(device.fire_due_timers(next_deadline), 1);
        });
        assert!(
            lines2.iter().any(|(lvl, msg)| *lvl == LogLevel::Verbose
                && msg.contains("Handshake did not complete after 7 seconds")),
            "second expiry must carry the re-armed 7s duration, not 0: {lines2:?}"
        );

        // 3. SendKeepalive re-armed via need_another_keepalive during expiry
        //    stays pending with a valid deadline and fires on schedule.
        device.timers.disarm(&pk, TimerKind::RetransmitHandshake);
        device.ipc_set("keepalive_timeout=11\n\n").unwrap();
        device
            .lookup_peer(&pk)
            .unwrap()
            .set_need_another_keepalive(true);
        device
            .timers
            .arm_after(pk, TimerKind::SendKeepalive, t0, Duration::from_secs(10));
        assert_eq!(device.fire_due_timers(t0 + Duration::from_secs(10)), 1);
        assert!(
            device.timers().is_pending(&pk, TimerKind::SendKeepalive),
            "SendKeepalive re-armed when need_another_keepalive was set"
        );
    }

    #[test]
    fn rearming_does_not_grow_deadlines_unboundedly() {
        let mut timers = Timers::new();
        let pk = key(31);
        let t0 = Instant::now();
        for i in 0..5_000u64 {
            timers.arm(pk, TimerKind::NewHandshake, t0 + Duration::from_millis(i));
        }
        assert_eq!(timers.pending.len(), 1);
        assert_eq!(
            timers.deadlines.len(),
            1,
            "stale entries must not accumulate in Timers"
        );
    }

    #[test]
    fn fire_due_timers_disarms_send_keepalive_within_same_tick() {
        let mut device = Device::new(None, None, Logger::new());
        let pk = key(32);
        device.new_peer(pk).unwrap();
        device.up().unwrap();
        // Force RetransmitHandshake into the "give up" branch which disarms
        // SendKeepalive (`attempts > max_attempts`).
        {
            let peer = device.lookup_peer(&pk).unwrap();
            peer.set_max_handshake_attempts(0);
            peer.set_handshake_attempts(1);
        }
        let t0 = Instant::now();
        device.timers.arm(pk, TimerKind::RetransmitHandshake, t0);
        device.timers.arm(pk, TimerKind::SendKeepalive, t0);
        // Only RetransmitHandshake should fire; SendKeepalive was disarmed in
        // the same tick.
        assert_eq!(device.fire_due_timers(t0), 1);
        assert!(!device.timers().is_pending(&pk, TimerKind::SendKeepalive));
    }
}
