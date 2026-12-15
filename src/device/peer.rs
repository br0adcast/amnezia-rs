//! Per-peer state (`peer.go`).
//!
//! T1.10 delivers the structure and the pure rotation/expiry/time logic. The
//! data path (T1.12) and the timer heap (T1.11) consume this; `send_handshake`
//! and `send_keepalive` are event-pushing stubs until then.
//!
//! Ownership: a `Peer` never holds a back-pointer to `Device` or `Rc<RefCell>`.
//! To mutate device-owned tables (the index table, allowed-IPs) it returns the
//! affected local indices to its caller. Cross-thread/loop communication uses
//! its own clone of the device event [`EventSender`].

use std::collections::VecDeque;
use std::sync::atomic::{
    AtomicBool, AtomicI64, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering,
};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

/// Message for the peer's own mutexes. None of them is held across code that
/// can panic, so a poisoned one would mean memory corruption, not a bug to
/// recover from.
const PEER_LOCK_POISONED: &str = "peer state locks are never poisoned: no holder can panic";
use std::time::{Duration, Instant};

use crate::conn::{Endpoint, Source};
use crate::crypto::{ChaCha20Poly1305Cipher, PresharedKey, PrivateKey, PublicKey, KEY_SIZE};
use crate::util::{AtomicUintRange, CachePadded, UintRange};

use super::cookie::CookieGenerator;
use super::device::AwgParams;
use super::noise::{DerivedKeypair, Handshake};
use super::queue::{EventSender, QUEUE_STAGED_SIZE};
use super::replay::Filter;

/* Protocol constants, mirrored from `constants.go`. */

/// `RekeyAfterMessages`.
pub const REKEY_AFTER_MESSAGES: u64 = 1 << 60;
/// `RejectAfterMessages` = `(1 << 64) - (1 << 13) - 1` in Go's `uint64`.
pub const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13);
/// `RekeyAfterTime` (seconds).
pub const REKEY_AFTER_TIME_SECS: u64 = 120;
/// `RekeyAttemptTime` (seconds).
pub const REKEY_ATTEMPT_TIME_SECS: u64 = 90;
/// `RekeyTimeout` (seconds).
pub const REKEY_TIMEOUT_SECS: u64 = 5;
/// `MaxTimerHandshakes` = `RekeyAttemptTime / RekeyTimeout`.
pub const MAX_TIMER_HANDSHAKES: u32 = (REKEY_ATTEMPT_TIME_SECS / REKEY_TIMEOUT_SECS) as u32;
/// `RejectAfterTime` (seconds).
pub const REJECT_AFTER_TIME_SECS: u64 = 180;
/// `KeepaliveTimeout` (seconds).
pub const KEEPALIVE_TIMEOUT_SECS: u64 = 10;
/// `DefaultUdpWindow`.
pub const DEFAULT_UDP_WINDOW: u32 = 500;
/// Hard ceiling for `peer.udp_window` so an oversized keepalive or jumbo
/// datagram cannot latch random trailers/padding to ~60 KiB and cause path-MTU
/// blackholing or bandwidth amplification.
pub const MAX_UDP_WINDOW: u32 = 2048;

/// Safe upper bound for `peer.udp_window` given the attached TUN MTU (if any)
/// and current `AwgParams`.
///
/// Always at least [`DEFAULT_UDP_WINDOW`] and never above [`MAX_UDP_WINDOW`].
pub(crate) fn max_udp_window(tun_mtu: Option<u32>, params: &AwgParams) -> u32 {
    // When no TUN is attached (tests/headless), fall back to the standard
    // WireGuard TUN MTU (1420) so realistic payloads grow normally while
    // oversized keepalives/datagrams stay tightly bounded.
    let eff_mtu = tun_mtu.unwrap_or(1420);
    let wire_overhead = (super::noise::MESSAGE_TRANSPORT_SIZE as u32).saturating_add(params.s4);
    eff_mtu
        .saturating_add(wire_overhead)
        .clamp(DEFAULT_UDP_WINDOW, MAX_UDP_WINDOW)
}

/// A symmetric session keypair (`Keypair` in `keypair.go`).
///
/// Pre-builds and caches the outbound/inbound [`ChaCha20Poly1305Cipher`]s so the
/// data path avoids reconstructing and wiping cipher structs per packet.
pub struct Keypair {
    /// Cached cipher for encrypting outbound transport data.
    send_cipher: ChaCha20Poly1305Cipher,
    /// Cached cipher for decrypting inbound transport data.
    recv_cipher: ChaCha20Poly1305Cipher,
    /// Creation time (used by rekey/expiry decisions).
    created: Instant,
    /// Local index occupying the device index table for this pair.
    local_index: u32,
    /// Peer's index used in outbound transport headers.
    remote_index: u32,
    /// Whether we initiated the handshake that produced this pair.
    is_initiator: bool,
    /// Outbound nonce; set to [`REJECT_AFTER_MESSAGES`] to expire the pair.
    ///
    /// Claimed atomically: a pool of senders must never hand the same counter
    /// to two packets, and the saturation at the reject limit has to hold no
    /// matter how many of them race. Padded to its own cache line so TX nonce
    /// increments do not false-share with RX replay checks or hot immutable fields.
    send_nonce: CachePadded<AtomicU64>,
    /// Inbound replay filter, locked per keypair rather than per peer so the
    /// two directions of a tunnel never wait on each other. Padded to its own
    /// cache line so RX filter updates do not false-share with TX nonce claims.
    replay_filter: CachePadded<Mutex<Filter>>,
}

impl Keypair {
    /// Builds a keypair from the keys derived by the noise layer.
    pub fn from_derived(
        derived: &DerivedKeypair,
        created: Instant,
        local_index: u32,
        remote_index: u32,
    ) -> Self {
        Keypair {
            send_cipher: ChaCha20Poly1305Cipher::new(&derived.send_key),
            recv_cipher: ChaCha20Poly1305Cipher::new(&derived.recv_key),
            created,
            local_index,
            remote_index,
            is_initiator: derived.is_initiator,
            send_nonce: CachePadded::new(AtomicU64::new(0)),
            replay_filter: CachePadded::new(Mutex::new(Filter::new())),
        }
    }

    /// Outbound transport key (T1.12).
    pub fn send_key(&self) -> &[u8; KEY_SIZE] {
        self.send_cipher.key()
    }

    /// Inbound transport key (T1.12).
    pub fn recv_key(&self) -> &[u8; KEY_SIZE] {
        self.recv_cipher.key()
    }

    /// Cached outbound AEAD cipher.
    pub fn send_cipher(&self) -> &ChaCha20Poly1305Cipher {
        &self.send_cipher
    }

    /// Cached inbound AEAD cipher.
    pub fn recv_cipher(&self) -> &ChaCha20Poly1305Cipher {
        &self.recv_cipher
    }

    /// Acquires the replay filter guard so batch callers can validate a
    /// contiguous run of counters on this keypair under a single lock.
    pub(crate) fn replay_filter(&self) -> MutexGuard<'_, Filter> {
        self.replay_filter
            .lock()
            .expect("the replay filter mutex is never poisoned: `validate_counter` cannot panic")
    }

    /// Accept `counter` unless the replay window has already seen it.
    ///
    /// The lock lives inside the keypair, so this needs only a shared
    /// reference and callers on different threads contend only when they are
    /// working on the same session.
    pub fn validate_counter(&self, counter: u64, limit: u64) -> bool {
        self.replay_filter().validate_counter(counter, limit)
    }

    /// Current outbound nonce.
    pub fn send_nonce(&self) -> u64 {
        self.send_nonce.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(super) fn set_send_nonce(&self, nonce: u64) {
        self.send_nonce.store(nonce, Ordering::Relaxed);
    }

    /// Whether we initiated the handshake for this pair.
    pub fn is_initiator(&self) -> bool {
        self.is_initiator
    }

    /// Creation time.
    pub fn created(&self) -> Instant {
        self.created
    }

    /// Local index in the device index table.
    pub fn local_index(&self) -> u32 {
        self.local_index
    }

    /// Peer's index used in outbound headers.
    pub fn remote_index(&self) -> u32 {
        self.remote_index
    }

    /// Marks the pair expired by pushing its nonce past the reject limit
    /// (`ExpireCurrentKeypairs` sets `sendNonce = RejectAfterMessages`).
    pub fn expire(&self) {
        self.send_nonce
            .store(REJECT_AFTER_MESSAGES, Ordering::Relaxed);
    }

    /// Allocates the next outbound nonce (`sendNonce.Add(1) - 1`, T1.12).
    ///
    /// The returned value is the nonce for the packet about to be encrypted.
    /// The stored nonce saturates at [`REJECT_AFTER_MESSAGES`] so an expired
    /// pair never wraps back into the valid range.
    pub fn allocate_nonce(&self) -> u64 {
        // `try_update` keeps the saturation and the claim in one step: two
        // senders can never leave with the same nonce, and neither can push the
        // stored value past the reject limit.
        match self
            .send_nonce
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |nonce| {
                if nonce < REJECT_AFTER_MESSAGES {
                    Some(nonce + 1)
                } else {
                    None
                }
            }) {
            Ok(nonce) => nonce,
            Err(nonce) => nonce,
        }
    }

    /// Claims `count` consecutive nonces in one step and returns the first with
    /// how many were granted: fewer near the reject limit, none past it. A
    /// batch's nonces stay contiguous however many threads send with the pair.
    pub fn allocate_nonces(&self, count: usize) -> (u64, usize) {
        let want = count as u64;
        match self
            .send_nonce
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |nonce| {
                if nonce < REJECT_AFTER_MESSAGES {
                    Some(nonce.saturating_add(want).min(REJECT_AFTER_MESSAGES))
                } else {
                    None
                }
            }) {
            Ok(first) => (first, want.min(REJECT_AFTER_MESSAGES - first) as usize),
            Err(first) => (first, 0),
        }
    }

    /// Whether the pair must not be used for sending as of `now`: its nonce has
    /// reached the reject limit or it is older than `keychain_expire`.
    pub fn is_expired_for_sending(&self, keychain_expire: Duration, now: Instant) -> bool {
        self.send_nonce() >= REJECT_AFTER_MESSAGES
            || now.saturating_duration_since(self.created) >= keychain_expire
    }
}

/// The three keypair slots (`Keypairs` in `keypair.go`).
///
/// `incoming` is Go's `next` (a keypair derived from a received initiation,
/// awaiting confirmation); `current` is the established pair; `previous` is the
/// retained old pair for a short grace period.
#[derive(Default)]
pub struct Keypairs {
    // Shared ownership: a packet in flight keeps the pair it was encrypted or
    // decrypted with alive even if a rekey rotates the slot underneath it,
    // the same guarantee Go gets from its atomic keypair pointers.
    current: Option<Arc<Keypair>>,
    previous: Option<Arc<Keypair>>,
    incoming: Option<Arc<Keypair>>,
    /// A promotion can displace only the old previous slot. Keep its index
    /// under the same lock until the control thread acts. A second promotion
    /// requires a rotation, which also takes this index, as does teardown.
    displaced: Option<u32>,
}

impl Keypairs {
    /// Empty set.
    pub fn new() -> Self {
        Keypairs::default()
    }

    /// The established keypair, if any.
    pub fn current(&self) -> Option<&Arc<Keypair>> {
        self.current.as_ref()
    }

    /// The retained previous keypair, if any.
    pub fn previous(&self) -> Option<&Arc<Keypair>> {
        self.previous.as_ref()
    }

    /// The incoming (Go `next`) keypair, if any.
    pub fn incoming(&self) -> Option<&Arc<Keypair>> {
        self.incoming.as_ref()
    }

    /// Finds a keypair slot by its local index (T1.12 receive-path resolution:
    /// an `IndexEntry` gives the peer, this then maps `local_index` to a pair).
    pub fn find_by_local_index(&self, local_index: u32) -> Option<&Arc<Keypair>> {
        [
            self.current.as_ref(),
            self.previous.as_ref(),
            self.incoming.as_ref(),
        ]
        .into_iter()
        .flatten()
        .find(|keypair| keypair.local_index == local_index)
    }

    /// Installs a freshly derived keypair and rotates the slots exactly like
    /// `BeginSymmetricSession` (`noise-protocol.go:589-608`).
    ///
    /// Returns the local indices that must be deleted from the device index
    /// table. The caller reconstructs the index entry for the new pair's own
    /// local index (the entry's peer key is preserved).
    pub fn rotate(&mut self, keypair: Keypair, is_initiator: bool) -> Vec<u32> {
        let keypair = Arc::new(keypair);
        let mut removed = Vec::new();
        removed.extend(self.displaced.take());
        let old_previous = self.previous.take();

        if is_initiator {
            if let Some(next) = self.incoming.take() {
                self.previous = Some(next);
                if let Some(current) = self.current.take() {
                    removed.push(current.local_index);
                }
            } else {
                self.previous = self.current.take();
            }
            if let Some(previous) = old_previous {
                removed.push(previous.local_index);
            }
            self.current = Some(keypair);
        } else {
            if let Some(next) = self.incoming.replace(keypair) {
                removed.push(next.local_index);
            }
            if let Some(previous) = old_previous {
                removed.push(previous.local_index);
            }
        }

        removed
    }

    /// Expires `current` and `incoming` by pushing their nonces past the reject
    /// limit (`ExpireCurrentKeypairs`).
    pub fn expire(&self) {
        // The nonce is atomic, so expiring needs no exclusive access and a
        // reader may hold the set while it happens.
        if let Some(current) = self.current.as_ref() {
            current.expire();
        }
        if let Some(incoming) = self.incoming.as_ref() {
            incoming.expire();
        }
    }

    /// Ports `ReceivedWithKeypair` (`noise-protocol.go:613-630`).
    ///
    /// When a transport message arrives using the incoming (Go `next`)
    /// keypair identified by `local_index`, promote it to `current`, demote the
    /// old `current` to `previous`, and drop the old `previous`. Returns
    /// `Some(indices)` on promotion — the indices are the old previous's local
    /// index (if any) and must be deleted from the device index table. Returns
    /// `None` when no incoming keypair matches (a no-op, like Go's pointer
    /// comparison guard).
    pub fn received_with_keypair(&mut self, local_index: u32) -> Option<Vec<u32>> {
        self.confirm_incoming(local_index)
            .then(|| self.take_displaced().into_iter().collect())
    }

    fn confirm_incoming(&mut self, local_index: u32) -> bool {
        if self.incoming.as_ref().map(|keypair| keypair.local_index) != Some(local_index) {
            return false;
        }
        debug_assert!(self.displaced.is_none());
        self.displaced = self.previous.take().map(|previous| previous.local_index);
        self.previous = self.current.take();
        self.current = self.incoming.take();
        true
    }

    pub(super) fn take_displaced(&mut self) -> Option<u32> {
        self.displaced.take()
    }

    /// Drops all three slots and returns their local indices for deletion
    /// (`ZeroAndFlushAll`).
    pub fn clear(&mut self) -> Vec<u32> {
        let mut removed = Vec::new();
        removed.extend(self.displaced.take());
        for keypair in [
            self.previous.take(),
            self.current.take(),
            self.incoming.take(),
        ]
        .into_iter()
        .flatten()
        {
            removed.push(keypair.local_index);
        }
        removed
    }
}

/// Why a peer's cached source is due to be cleared (H3 fix round 1). Go's own
/// `markEndpointSrcForClearing` (`peer.go:296-303`) is called from four kinds
/// of places and logs nothing, so it carries no provenance; ours logs one
/// line when the source is actually dropped (`send.rs`'s
/// `log_cleared_sticky_source`), and that line must name the cause that was
/// really true, not a guess. Each marking site records its own reason so the
/// line can report it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum ClearSrcReason {
    /// The peer's route now leaves by another interface
    /// (`device/route.rs`, Go's route listener, `sticky_linux.go:101-124`).
    RouteChanged = 1,
    /// A handshake retry timer fired: "We clear the endpoint address src
    /// address, in case this is the cause of trouble" (`timers.go:105`,
    /// `expiredRetransmitHandshake`).
    HandshakeRetry = 2,
    /// The "we stopped hearing back" timer fired, the same comment applying
    /// (`timers.go:124`, `expiredNewHandshake`).
    NewHandshake = 3,
    /// The device's sockets were rebound: a new `fwmark`, a new listen port,
    /// or `up` after `down` ("clear cached source addresses",
    /// `device.go:515-520`, `:565-570`, Go's `BindSetMark`/`BindUpdate`).
    SocketsRebound = 4,
}

impl ClearSrcReason {
    /// The word H3's log line names it by.
    pub(crate) fn word(self) -> &'static str {
        match self {
            ClearSrcReason::RouteChanged => "route changed",
            ClearSrcReason::HandshakeRetry => "handshake retry",
            ClearSrcReason::NewHandshake => "new handshake",
            ClearSrcReason::SocketsRebound => "sockets rebound",
        }
    }

    /// Recovers a reason from what [`Peer::clear_src_on_tx`] stored; `0`
    /// ("not marked") never reaches here, since callers check that first.
    fn from_mark(mark: u8) -> ClearSrcReason {
        match mark {
            1 => ClearSrcReason::RouteChanged,
            2 => ClearSrcReason::HandshakeRetry,
            3 => ClearSrcReason::NewHandshake,
            4 => ClearSrcReason::SocketsRebound,
            _ => unreachable!(
                "clear_src_on_tx is only ever written as one of ClearSrcReason's values"
            ),
        }
    }
}

/// A configured peer (`Peer` in `peer.go`).
pub struct Peer {
    public_key: PublicKey,
    /// Gates the data path, so it is read on every packet.
    is_running: AtomicBool,
    /// Read on every packet, written only when keys change.
    keypairs: RwLock<Keypairs>,
    /// Read on every packet, written only when the peer roams. Its source is
    /// the sticky one replies leave from.
    endpoint: RwLock<Option<Endpoint>>,
    /// Set when the endpoint's source must be dropped before the next
    /// transmit (`clearSrcOnTx`); both directions touch it. `0` means "not
    /// marked"; any other value is a [`ClearSrcReason`] recording why, so the
    /// log line H3 adds can report the real cause instead of a guess. If more
    /// than one site marks before the next send, the last one to store wins
    /// (Go's own flag has no such notion of "why" at all).
    clear_src_on_tx: AtomicU8,
    /// Padding window, read on every packet and grown from both directions.
    udp_window: AtomicU32,
    /// Packets awaiting a usable keypair (`peer.queue.staged`), FIFO. Each inner
    /// vector is one TUN read batch; the queue is capped at
    /// [`QUEUE_STAGED_SIZE`] batches and drops the oldest when full. Locked so
    /// the send path can be split across workers.
    staged: Mutex<VecDeque<Vec<Vec<u8>>>>,
    /// Atomic mirror of `staged.len()` maintained under the `staged` mutex so
    /// steady-state TX can skip locking `staged` when empty.
    staged_count: AtomicUsize,
    tx_bytes: CachePadded<AtomicU64>,
    rx_bytes: CachePadded<AtomicU64>,
    /// Noise handshake state. Touched by handshake traffic and timers only,
    /// never per data packet.
    handshake: Mutex<Handshake>,
    event_tx: EventSender,
    last_sent_handshake: Mutex<Option<Instant>>,
    last_handshake_nanos: AtomicI64,
    persistent_keepalive_interval: AtomicUintRange,
    cookie_generator: Mutex<CookieGenerator>,
    handshake_attempts: AtomicU32,
    max_handshake_attempts: AtomicU32,
    need_another_keepalive: AtomicBool,
    sent_last_minute_handshake: AtomicBool,
    /// Coalesces handshake requests on `awg-tun` until the control thread
    /// takes the pending action for this peer.
    handshake_needed_queued: AtomicBool,
    /// Coalesces control-thread staged-drain wakeups to `awg-tun` to at most
    /// one pending entry per peer.
    staged_drain_queued: AtomicBool,
}

impl Peer {
    /// Creates a peer for `public_key` (`NewPeer`).
    ///
    /// `precomputed_static_static` is `local_private · public_key` and is
    /// computed by the device (the peer never sees the private key at
    /// construction).
    pub fn new(
        public_key: PublicKey,
        precomputed_static_static: [u8; KEY_SIZE],
        event_tx: EventSender,
    ) -> Self {
        Self::with_handshake(
            public_key,
            Handshake::new(
                PresharedKey::from_bytes([0u8; KEY_SIZE]),
                public_key,
                precomputed_static_static,
            ),
            event_tx,
        )
    }

    /// Creates a peer whose static-static DH secret is computed lazily on its
    /// first handshake rather than eagerly at creation time.
    pub(crate) fn new_lazy(public_key: PublicKey, event_tx: EventSender) -> Self {
        Self::with_handshake(public_key, Handshake::new_lazy(public_key), event_tx)
    }

    fn with_handshake(public_key: PublicKey, handshake: Handshake, event_tx: EventSender) -> Self {
        Peer {
            public_key,
            is_running: AtomicBool::new(false),
            keypairs: RwLock::new(Keypairs::new()),
            endpoint: RwLock::new(None),
            clear_src_on_tx: AtomicU8::new(0),
            udp_window: AtomicU32::new(DEFAULT_UDP_WINDOW),
            staged: Mutex::new(VecDeque::new()),
            staged_count: AtomicUsize::new(0),
            tx_bytes: CachePadded::new(AtomicU64::new(0)),
            rx_bytes: CachePadded::new(AtomicU64::new(0)),
            handshake: Mutex::new(handshake),
            event_tx,
            last_sent_handshake: Mutex::new(None),
            last_handshake_nanos: AtomicI64::new(0),
            persistent_keepalive_interval: AtomicUintRange::new(UintRange::from_u32(0, 0)),
            cookie_generator: Mutex::new(CookieGenerator::new(&public_key)),
            handshake_attempts: AtomicU32::new(0),
            max_handshake_attempts: AtomicU32::new(MAX_TIMER_HANDSHAKES),
            need_another_keepalive: AtomicBool::new(false),
            sent_last_minute_handshake: AtomicBool::new(false),
            handshake_needed_queued: AtomicBool::new(false),
            staged_drain_queued: AtomicBool::new(false),
        }
    }

    /// The peer's own static public key.
    pub fn public_key(&self) -> PublicKey {
        self.public_key
    }

    /// Clone of the event sender this peer was created with (T1.13 IPC).
    pub fn event_sender(&self) -> EventSender {
        self.event_tx.clone()
    }

    /// The peer's static public key as stored in the handshake (remote static).
    pub fn remote_static(&self) -> PublicKey {
        self.handshake().remote_static
    }

    /// Lock the noise handshake state.
    ///
    /// Keep the guard inside one expression: the mutex is not re-entrant, so a
    /// second `handshake()` on the same thread while a guard is alive
    /// deadlocks. The only lock ever taken while this one is held is the
    /// cookie generator's, which fixes the order at handshake, then cookie.
    pub fn handshake(&self) -> MutexGuard<'_, Handshake> {
        self.handshake.lock().expect(PEER_LOCK_POISONED)
    }

    /// Same lock as [`Peer::handshake`]; the name marks the call sites that write.
    pub fn handshake_mut(&self) -> MutexGuard<'_, Handshake> {
        self.handshake()
    }

    /// Read the keypair slots.
    ///
    /// The guard holds the lock: keep it inside one expression. `RwLock` is not
    /// re-entrant, so taking [`Peer::keypairs_mut`] on the same thread while a
    /// read guard is alive deadlocks. The per-packet paths should use
    /// [`Peer::current_keypair`] / [`Peer::keypair_by_local_index`], which
    /// release the lock before returning.
    pub fn keypairs(&self) -> RwLockReadGuard<'_, Keypairs> {
        self.keypairs
            .read()
            .expect("the keypair lock is never poisoned: no holder can panic")
    }

    /// Write the keypair slots. Same scoping rule as [`Peer::keypairs`].
    pub fn keypairs_mut(&self) -> RwLockWriteGuard<'_, Keypairs> {
        self.keypairs
            .write()
            .expect("the keypair lock is never poisoned: no holder can panic")
    }

    /// The established keypair, if any, with the lock already released.
    pub fn current_keypair(&self) -> Option<Arc<Keypair>> {
        self.keypairs().current().cloned()
    }

    /// Resolves a local index to one of this peer's keypairs (T1.12 receive
    /// path), with the lock already released.
    pub fn keypair_by_local_index(&self, local_index: u32) -> Option<Arc<Keypair>> {
        self.keypairs().find_by_local_index(local_index).cloned()
    }

    /// Whether the peer is started.
    pub fn is_running(&self) -> bool {
        // Acquire pairs with the Release in `start`: a thread that sees the
        // peer running also sees the handshake stamp `start` rewound first.
        self.is_running.load(Ordering::Acquire)
    }

    /// Sets the pre-shared key used by future handshakes (`SetPeer`).
    pub fn set_preshared_key(&self, psk: PresharedKey) {
        let mut handshake = self.handshake();
        handshake.preshared_key.clear();
        handshake.preshared_key = psk;
    }

    /// Recomputes `static_private · remote_static` after the device key changes
    /// (`SetPrivateKey`).
    pub fn recompute_static_static(&self, private_key: &PrivateKey) {
        let mut handshake = self.handshake();
        crate::util::volatile_zero(&mut handshake.precomputed_static_static);
        handshake.precomputed_static_static = private_key
            .shared_secret(&handshake.remote_static)
            .unwrap_or([0u8; KEY_SIZE]);
        handshake.static_static_ready = true;
    }

    /// Invalidates cached `static_private · remote_static` in O(1) without an
    /// X25519 operation (recomputed lazily on the next handshake).
    pub(crate) fn invalidate_static_static(&self) {
        let mut handshake = self.handshake();
        crate::util::volatile_zero(&mut handshake.precomputed_static_static);
        handshake.static_static_ready = false;
    }

    /// Ensures `precomputed_static_static` is populated for `private_key`,
    /// computing and caching it on first use.
    pub(crate) fn ensure_static_static(&self, private_key: &PrivateKey) {
        let mut handshake = self.handshake();
        if handshake.static_static_ready {
            return;
        }
        handshake.precomputed_static_static = private_key
            .shared_secret(&handshake.remote_static)
            .unwrap_or([0u8; KEY_SIZE]);
        handshake.static_static_ready = true;
    }

    /// Starts the peer (`Peer.Start`): rewinds the last-sent-handshake stamp.
    /// The Go `timersStart` flag resets live in [`Device::timers_start`]
    /// (`device/timers.rs`), which the caller invokes; queue flushing and worker
    /// routines land in T1.12.
    ///
    /// The "never start on a closed device" guard lives in the caller
    /// (`Device::transition`, per `Peer.Start`'s `device.isClosed()` check):
    /// the peer has no device back-pointer in the single-threaded model.
    pub fn start(&self, params: &AwgParams) {
        if self.is_running() {
            return;
        }
        // Rewind first, publish second: nothing that sees the peer running may
        // see the stale stamp.
        let rewind = params.rekey_min_timeout() + Duration::from_secs(1);
        *self.last_sent_handshake.lock().expect(PEER_LOCK_POISONED) =
            Instant::now().checked_sub(rewind);
        self.is_running.store(true, Ordering::Release);
    }

    /// Stops the peer (`Peer.Stop`), clearing handshake/keypair state and
    /// returning the local indices the device must delete from its index
    /// table.
    pub fn stop(&self) -> Vec<u32> {
        if !self.is_running.swap(false, Ordering::AcqRel) {
            return Vec::new();
        }
        self.clear_handshake_needed();
        self.zero_and_flush_all()
    }

    /// `ZeroAndFlushAll` (`peer.go:218`): clears the handshake and all keypair
    /// slots without changing the peer's running state, returning the local
    /// indices the device must delete. Staged packets are dropped
    /// (`peer.FlushStagedPackets`).
    pub fn zero_and_flush_all(&self) -> Vec<u32> {
        let mut removed = Vec::new();
        {
            let mut handshake = self.handshake();
            if handshake.local_index != 0 {
                removed.push(handshake.local_index);
            }
            handshake.clear();
        }
        removed.extend(self.keypairs_mut().clear());
        self.flush_staged();
        removed
    }

    fn staged(&self) -> MutexGuard<'_, VecDeque<Vec<Vec<u8>>>> {
        self.staged.lock().expect(PEER_LOCK_POISONED)
    }

    /// `peer.queue.staged` depth (containers).
    pub fn staged_len(&self) -> usize {
        self.staged().len()
    }

    /// Whether anything is staged for this peer.
    pub fn staged_is_empty(&self) -> bool {
        self.staged().is_empty()
    }

    /// Lock-free emptiness check for the steady-state TX fast path.
    pub(crate) fn staged_is_empty_fast(&self) -> bool {
        self.staged_count.load(Ordering::Acquire) == 0
    }

    /// `StagePackets` (`send.go:412`): append a batch, dropping the oldest
    /// container when the queue is at [`QUEUE_STAGED_SIZE`].
    pub fn stage_packets(&self, container: Vec<Vec<u8>>) {
        let mut staged = self.staged();
        while staged.len() >= QUEUE_STAGED_SIZE {
            staged.pop_front();
        }
        staged.push_back(container);
        self.staged_count.store(staged.len(), Ordering::Release);
    }

    /// Re-stages ungranted tail packets back at the front of the staged queue,
    /// preserving FIFO order ahead of any batches staged after it.
    pub(crate) fn restage_front(&self, container: Vec<Vec<u8>>) {
        if container.is_empty() {
            return;
        }
        let mut staged = self.staged();
        while staged.len() >= QUEUE_STAGED_SIZE {
            staged.pop_back();
        }
        staged.push_front(container);
        self.staged_count.store(staged.len(), Ordering::Release);
    }

    /// Pop the oldest staged batch (`<-peer.queue.staged`).
    pub fn pop_staged(&self) -> Option<Vec<Vec<u8>>> {
        let mut staged = self.staged();
        let batch = staged.pop_front();
        self.staged_count.store(staged.len(), Ordering::Release);
        batch
    }

    /// `FlushStagedPackets` (`send.go:498`): drop every staged batch.
    pub fn flush_staged(&self) {
        let mut staged = self.staged();
        staged.clear();
        self.staged_count.store(0, Ordering::Release);
    }

    /// `SetHandshakeSentStamp`: records that a handshake was just transmitted
    /// (`peer.handshake.lastSentHandshake = time.Now()`).
    pub fn set_last_sent_handshake(&self, at: Instant) {
        *self.last_sent_handshake.lock().expect(PEER_LOCK_POISONED) = Some(at);
    }

    /// Clears the last-sent handshake timestamp so the next initiation is not
    /// rate-limited.
    #[cfg(test)]
    pub(crate) fn clear_last_sent_handshake(&self) {
        *self.last_sent_handshake.lock().expect(PEER_LOCK_POISONED) = None;
    }

    /// `ExpireCurrentKeypairs`: clears the handshake, rewinds the send stamp
    /// to `now - (rekeyMinTimeout + 1s)` (`peer.go:249`) and expires
    /// `current`/`incoming`. Returns the handshake's local index for deletion
    /// from the device index table (if any).
    pub fn expire_current_keypairs(&self, params: &AwgParams) -> Option<u32> {
        let local_index = {
            let mut handshake = self.handshake();
            let local_index = handshake.local_index;
            handshake.clear();
            local_index
        };
        let rewind = params.rekey_min_timeout() + Duration::from_secs(1);
        *self.last_sent_handshake.lock().expect(PEER_LOCK_POISONED) =
            Instant::now().checked_sub(rewind);
        self.keypairs().expire();
        if local_index != 0 {
            Some(local_index)
        } else {
            None
        }
    }

    /// Ports `ReceivedWithKeypair` via [`Keypairs::received_with_keypair`].
    ///
    /// Returns `Some(old-previous indices)` when the incoming keypair was
    /// promoted, `None` when no incoming keypair matches.
    pub fn received_with_keypair(&self, local_index: u32) -> Option<Vec<u32>> {
        self.incoming_for_promotion(local_index)?
            .received_with_keypair(local_index)
    }

    /// Promote after authenticated transport, retaining cleanup responsibility
    /// on the peer even if it stops before the worker reports confirmation.
    pub(super) fn confirm_incoming(&self, local_index: u32) -> bool {
        self.incoming_for_promotion(local_index)
            .is_some_and(|mut pairs| pairs.confirm_incoming(local_index))
    }

    fn incoming_for_promotion(&self, local_index: u32) -> Option<RwLockWriteGuard<'_, Keypairs>> {
        // Common steady-state packets arrive on `current`, not `incoming`.
        // Checking under a read lock keeps inbound packets from contending
        // with outbound `current_keypair()` readers via exclusive write locks.
        if self
            .keypairs()
            .incoming()
            .map(|keypair| keypair.local_index)
            != Some(local_index)
        {
            return None;
        }
        Some(self.keypairs_mut())
    }

    /// Marks the cached endpoint source for clearing on the next transmit
    /// (`markEndpointSrcForClearing`, `peer.go:296-303`); a no-op without an
    /// endpoint. `reason` is recorded so the log line H3 adds names the true
    /// cause; if another site had already marked it, the last one to call
    /// this wins.
    pub(crate) fn mark_endpoint_src_for_clearing(&self, reason: ClearSrcReason) {
        let slot = self
            .endpoint
            .write()
            .expect("the endpoint lock is never poisoned: no writer can panic");
        if slot.is_none() {
            return;
        }
        // Serialized under the endpoint write lock along with every reset of
        // `clear_src_on_tx`, so a concurrent hot-path RX reader cannot drop a
        // fresh RouteChanged/SocketsRebound mark.
        self.clear_src_on_tx.store(reason as u8, Ordering::Release);
    }

    /// The step `SendBuffers` takes before every send (`peer.go:134-137`):
    /// a source marked for clearing is dropped from the stored endpoint, and
    /// the reason it was marked tells the send about to go to leave its copy
    /// out too, and lets the caller log why. One atomic load while nothing is
    /// marked.
    pub(crate) fn clear_src_if_marked(&self) -> Option<ClearSrcReason> {
        let mark = self.clear_src_on_tx.load(Ordering::Acquire);
        if mark == 0 {
            return None;
        }
        let mut slot = self
            .endpoint
            .write()
            .expect("the endpoint lock is never poisoned: no writer can panic");
        // A new endpoint since the load has cancelled the mark.
        let mark = self.clear_src_on_tx.swap(0, Ordering::AcqRel);
        if mark == 0 {
            return None;
        }
        if let Some(endpoint) = slot.as_mut() {
            endpoint.clear_src();
        }
        Some(ClearSrcReason::from_mark(mark))
    }

    /// Drops `refused` from the stored endpoint once the kernel would not
    /// send from it (see [`UdpBind::send_grouped`]); a source learned since
    /// stays. Returns whether it was actually dropped, so the caller can log
    /// it (H3).
    ///
    /// [`UdpBind::send_grouped`]: crate::conn::UdpBind::send_grouped
    pub fn drop_refused_src(&self, refused: Source) -> bool {
        let mut slot = self
            .endpoint
            .write()
            .expect("the endpoint lock is never poisoned: no writer can panic");
        match slot
            .as_mut()
            .filter(|endpoint| endpoint.src() == Some(refused))
        {
            Some(endpoint) => {
                endpoint.clear_src();
                true
            }
            None => false,
        }
    }

    /// Records the peer endpoint (`SetEndpointFromPacket`, `peer.go:283-303`):
    /// a genuinely new endpoint resets the UDP window to
    /// [`DEFAULT_UDP_WINDOW`], and the "clear source on next tx" flag is always
    /// cleared.
    ///
    /// A new destination is a new endpoint; a new source for the same one is
    /// not, so the window fares as it did before sources were kept.
    pub fn set_endpoint(&self, endpoint: Endpoint) {
        if self.set_endpoint_unchanged(&endpoint) {
            return;
        }
        self.write_endpoint(endpoint);
    }

    /// Borrowed counterpart of [`Peer::set_endpoint`] for hot receive paths
    /// so steady-state packets never clone `Endpoint` unless it changed.
    pub(crate) fn set_endpoint_ref(&self, endpoint: &Endpoint) {
        if self.set_endpoint_unchanged(endpoint) {
            return;
        }
        self.write_endpoint(endpoint.clone());
    }

    fn set_endpoint_unchanged(&self, endpoint: &Endpoint) -> bool {
        let slot = self
            .endpoint
            .read()
            .expect("the endpoint lock is never poisoned: no reader can panic");
        // Only fast-path under the shared read lock when nothing needs to be
        // mutated; clearing a pending `clear_src_on_tx` falls through to
        // `write_endpoint` so every write is serialized under `.write()`.
        slot.as_ref() == Some(endpoint) && self.clear_src_on_tx.load(Ordering::Acquire) == 0
    }

    fn write_endpoint(&self, endpoint: Endpoint) {
        let mut slot = self
            .endpoint
            .write()
            .expect("the endpoint lock is never poisoned: no writer can panic");
        if slot.as_ref().map(Endpoint::to_socket_addr) != Some(endpoint.to_socket_addr()) {
            self.udp_window.store(DEFAULT_UDP_WINDOW, Ordering::Relaxed);
        }
        self.clear_src_on_tx.store(0, Ordering::Release);
        *slot = Some(endpoint);
    }

    /// The peer endpoint, if known.
    ///
    /// Returns a copy rather than a borrow: the value lives behind a lock that
    /// must not be held while a packet is sent.
    pub fn endpoint(&self) -> Option<Endpoint> {
        self.endpoint
            .read()
            .expect("the endpoint lock is never poisoned: no reader can panic")
            .clone()
    }

    /// `retransmitHandshakeTimeout` (`timers.go:228`).
    pub fn retransmit_handshake_timeout(&self, params: &AwgParams) -> Duration {
        let secs = if params.rekey_timeout.is_zero() {
            REKEY_TIMEOUT_SECS
        } else {
            params.rekey_timeout.pick_one_random() as u64
        };
        Duration::from_secs(secs)
    }

    /// `newHandshakeTimeout` (`timers.go:248`).
    pub fn new_handshake_timeout(&self, params: &AwgParams) -> Duration {
        let keepalive = if params.keepalive_timeout.is_zero() {
            KEEPALIVE_TIMEOUT_SECS
        } else {
            params.keepalive_timeout.hi() as u64
        };
        let rekey = if params.rekey_timeout.is_zero() {
            REKEY_TIMEOUT_SECS
        } else {
            params.rekey_timeout.pick_one_random() as u64
        };
        Duration::from_secs(keepalive + rekey)
    }

    /// `sendKeepaliveTimeout` (`timers.go:238`).
    pub fn send_keepalive_timeout(&self, params: &AwgParams) -> Duration {
        let secs = if params.keepalive_timeout.is_zero() {
            KEEPALIVE_TIMEOUT_SECS
        } else {
            params.keepalive_timeout.pick_one_random() as u64
        };
        Duration::from_secs(secs)
    }

    /// The configured persistent-keepalive interval (zero = disabled).
    pub fn persistent_keepalive_interval(&self) -> UintRange {
        self.persistent_keepalive_interval.load()
    }

    /// Sets the persistent-keepalive interval.
    pub fn set_persistent_keepalive_interval(&self, interval: UintRange) {
        self.persistent_keepalive_interval.store(interval);
    }

    /// Bytes sent to the peer.
    pub fn tx_bytes(&self) -> u64 {
        self.tx_bytes.load(Ordering::Relaxed)
    }

    /// Bytes received from the peer.
    pub fn rx_bytes(&self) -> u64 {
        self.rx_bytes.load(Ordering::Relaxed)
    }

    /// Adds to the transmit byte counter (UAPI snapshot).
    pub fn add_tx_bytes(&self, bytes: u64) {
        self.tx_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Adds to the receive byte counter (UAPI snapshot).
    pub fn add_rx_bytes(&self, bytes: u64) {
        self.rx_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Nanoseconds since the Unix epoch of the last completed handshake (zero
    /// if none).
    pub fn last_handshake_nanos(&self) -> i64 {
        self.last_handshake_nanos.load(Ordering::Relaxed)
    }

    /// Sets the last-handshake timestamp (`timersHandshakeComplete`).
    pub fn set_last_handshake_nanos(&self, nanos: i64) {
        self.last_handshake_nanos.store(nanos, Ordering::Relaxed);
    }

    /// The negotiated UDP window size.
    pub fn udp_window(&self) -> u32 {
        self.udp_window.load(Ordering::Relaxed)
    }

    /// Sets the UDP window size, clamped to [`MAX_UDP_WINDOW`].
    pub fn set_udp_window(&self, window: u32) {
        self.udp_window
            .store(window.min(MAX_UDP_WINDOW), Ordering::Relaxed);
    }

    /// Grows the UDP window to at least `window` (`udpWindow.Store` under a
    /// `Load() < udpWindow` guard in `send.go:585` / `receive.go:519`),
    /// clamped to [`MAX_UDP_WINDOW`].
    ///
    /// `fetch_max` keeps the "only ever grows" rule under concurrent senders:
    /// a load-compare-store pair could let a smaller value win a race.
    pub fn grow_udp_window(&self, window: u32) {
        self.grow_udp_window_bounded(window, MAX_UDP_WINDOW);
    }

    /// Grows the UDP window to at least `window`, clamped to
    /// `cap.min(MAX_UDP_WINDOW)`.
    pub(crate) fn grow_udp_window_bounded(&self, window: u32, cap: u32) {
        let clamped = window.min(cap).min(MAX_UDP_WINDOW);
        self.udp_window.fetch_max(clamped, Ordering::Relaxed);
    }

    /// Lock the cookie generator (T1.12). May be taken while the handshake lock
    /// is held, never the other way round.
    pub fn cookie_generator(&self) -> MutexGuard<'_, CookieGenerator> {
        self.cookie_generator.lock().expect(PEER_LOCK_POISONED)
    }

    /// Number of handshake attempts made so far.
    pub fn handshake_attempts(&self) -> u32 {
        self.handshake_attempts.load(Ordering::Relaxed)
    }

    /// Resets the handshake-attempt counter.
    pub fn set_handshake_attempts(&self, attempts: u32) {
        self.handshake_attempts.store(attempts, Ordering::Relaxed);
    }

    /// Sets the maximum handshake attempts (`timersStart`/`timersHandshakeComplete`).
    pub fn set_max_handshake_attempts(&self, attempts: u32) {
        self.max_handshake_attempts
            .store(attempts, Ordering::Relaxed);
    }

    /// Sets the "last minute handshake sent" flag (`timersHandshakeComplete`).
    pub fn set_sent_last_minute_handshake(&self, value: bool) {
        self.sent_last_minute_handshake
            .store(value, Ordering::Relaxed);
    }

    /// Maximum handshake attempts before giving up.
    pub fn max_handshake_attempts(&self) -> u32 {
        self.max_handshake_attempts.load(Ordering::Relaxed)
    }

    /// Whether another keepalive was requested while one was pending.
    pub fn need_another_keepalive(&self) -> bool {
        self.need_another_keepalive.load(Ordering::Relaxed)
    }

    /// Sets the "another keepalive needed" flag.
    pub fn set_need_another_keepalive(&self, value: bool) {
        self.need_another_keepalive.store(value, Ordering::Relaxed);
    }

    /// Whether the endpoint source must be cleared before the next transmit
    /// (test seam: whatever the reason, `0` or not is all most tests need).
    pub fn clear_src_on_tx(&self) -> bool {
        self.clear_src_on_tx.load(Ordering::Acquire) != 0
    }

    /// Claims the per-peer `HandshakeNeeded` queue slot. Returns `true` if the
    /// caller should request a handshake, or `false` if one is already queued.
    pub(crate) fn claim_handshake_needed(&self) -> bool {
        !self.handshake_needed_queued.swap(true, Ordering::AcqRel)
    }

    /// Releases the per-peer `HandshakeNeeded` queue slot once the control
    /// thread handles (or discards) the event.
    pub(crate) fn clear_handshake_needed(&self) {
        self.handshake_needed_queued.store(false, Ordering::Release);
    }

    /// Claims the per-peer staged-drain wakeup slot for `awg-tun`. Returns
    /// `true` if the caller should push this peer onto `staged_drains`.
    pub(crate) fn claim_staged_drain(&self) -> bool {
        !self.staged_drain_queued.swap(true, Ordering::AcqRel)
    }

    /// Releases the per-peer staged-drain wakeup slot before `awg-tun` drains
    /// `peer.staged`.
    pub(crate) fn clear_staged_drain(&self) {
        self.staged_drain_queued.store(false, Ordering::Release);
    }

    /// The rewound last-sent-handshake stamp (T1.12 rate limiting).
    pub fn last_sent_handshake(&self) -> Option<Instant> {
        *self.last_sent_handshake.lock().expect(PEER_LOCK_POISONED)
    }

    /// Whether a "last minute" handshake was already sent.
    pub fn sent_last_minute_handshake(&self) -> bool {
        self.sent_last_minute_handshake.load(Ordering::Relaxed)
    }
}

/// How Go prints a peer in its log (`Peer.String`, `peer.go:151-175`): `peer(`
/// and the first and last four characters of the base64 public key. It is
/// formatted only when a line is written, so a line the level hides costs
/// nothing.
#[derive(Clone, Copy)]
pub(crate) struct PeerName<'a>(pub(crate) &'a PublicKey);

impl std::fmt::Display for PeerName<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut b64 = [0u8; 43];
        crate::util::base64_raw_encode(&mut b64, self.0.as_bytes());
        // The alphabet is ASCII, so both slices are valid UTF-8.
        write!(
            f,
            "peer({}…{})",
            std::str::from_utf8(&b64[..4]).unwrap_or("?"),
            std::str::from_utf8(&b64[39..]).unwrap_or("?")
        )
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::Receiver;
    use std::time::{Duration, Instant};

    use crate::conn::Endpoint;
    use crate::crypto::{PrivateKey, PublicKey};
    use crate::device::device::AwgParams;
    use crate::device::noise::DerivedKeypair;
    use crate::device::queue::{event_channel, Event};
    use crate::util::UintRange;

    use super::*;

    fn peer_with_channel() -> (Peer, Receiver<Event>) {
        let (tx, rx) = event_channel();
        let peer = Peer::new(PublicKey::from_bytes([7u8; 32]), [0u8; 32], tx);
        (peer, rx)
    }

    fn kp(index: u32, is_initiator: bool) -> Keypair {
        Keypair::from_derived(
            &DerivedKeypair {
                send_key: [0u8; 32],
                recv_key: [0u8; 32],
                is_initiator,
            },
            Instant::now(),
            index,
            0,
        )
    }

    #[test]
    fn peer_starts_stopped() {
        let (peer, _rx) = peer_with_channel();
        assert!(!peer.is_running());
        assert_eq!(peer.remote_static(), PublicKey::from_bytes([7u8; 32]));
    }

    #[test]
    fn start_stop_toggles_running() {
        let (peer, _rx) = peer_with_channel();
        let params = AwgParams::default();
        peer.start(&params);
        assert!(peer.is_running());
        peer.start(&params);
        assert!(peer.is_running());
        let _ = peer.stop();
        assert!(!peer.is_running());
        let _ = peer.stop();
        assert!(!peer.is_running());
    }

    #[test]
    fn keypair_rotation_matches_go() {
        let mut kps = Keypairs::new();

        assert!(kps.rotate(kp(1, true), true).is_empty());
        assert_eq!(kps.current().unwrap().local_index(), 1);

        assert!(kps.rotate(kp(2, true), true).is_empty());
        assert_eq!(kps.current().unwrap().local_index(), 2);
        assert_eq!(kps.previous().unwrap().local_index(), 1);

        assert_eq!(kps.rotate(kp(3, false), false), vec![1]);
        assert_eq!(kps.incoming().unwrap().local_index(), 3);
        assert_eq!(kps.current().unwrap().local_index(), 2);
        assert!(kps.previous().is_none());

        assert_eq!(kps.rotate(kp(4, true), true), vec![2]);
        assert_eq!(kps.current().unwrap().local_index(), 4);
        assert_eq!(kps.previous().unwrap().local_index(), 3);
        assert!(kps.incoming().is_none());
    }

    #[test]
    fn keypair_from_derived_preserves_material() {
        let derived = DerivedKeypair {
            send_key: [1u8; 32],
            recv_key: [2u8; 32],
            is_initiator: true,
        };
        let keypair = Keypair::from_derived(&derived, Instant::now(), 7, 9);
        assert_eq!(keypair.send_key(), &[1u8; 32]);
        assert_eq!(keypair.recv_key(), &[2u8; 32]);
        assert!(keypair.is_initiator());
        assert_eq!(keypair.local_index(), 7);
        assert_eq!(keypair.remote_index(), 9);
        assert_eq!(keypair.send_nonce(), 0);
    }

    #[test]
    fn expire_sets_reject_nonce_on_current_and_incoming() {
        let mut kps = Keypairs::new();
        kps.rotate(kp(1, true), true);
        kps.rotate(kp(2, false), false);
        kps.expire();
        assert_eq!(kps.current().unwrap().send_nonce(), REJECT_AFTER_MESSAGES);
        assert_eq!(kps.incoming().unwrap().send_nonce(), REJECT_AFTER_MESSAGES);
    }

    #[test]
    fn clear_returns_all_local_indices() {
        let mut kps = Keypairs::new();
        kps.rotate(kp(1, true), true);
        kps.rotate(kp(2, true), true);
        kps.rotate(kp(3, false), false);
        let mut removed = kps.clear();
        removed.sort_unstable();
        assert_eq!(removed, vec![2, 3]);
        assert!(kps.current().is_none());
        assert!(kps.previous().is_none());
        assert!(kps.incoming().is_none());
    }

    #[test]
    fn timeout_defaults_match_protocol_constants() {
        let (peer, _rx) = peer_with_channel();
        let params = AwgParams::default();
        assert_eq!(
            peer.retransmit_handshake_timeout(&params),
            Duration::from_secs(5)
        );
        assert_eq!(peer.new_handshake_timeout(&params), Duration::from_secs(15));
        assert_eq!(
            peer.send_keepalive_timeout(&params),
            Duration::from_secs(10)
        );
    }

    #[test]
    fn timeouts_use_configured_ranges() {
        let (peer, _rx) = peer_with_channel();
        let mut params = AwgParams::default();
        params.rekey_timeout = UintRange::from_u32(3, 3);
        params.keepalive_timeout = UintRange::from_u32(7, 7);
        assert_eq!(
            peer.retransmit_handshake_timeout(&params),
            Duration::from_secs(3)
        );
        assert_eq!(peer.new_handshake_timeout(&params), Duration::from_secs(10));
        assert_eq!(peer.send_keepalive_timeout(&params), Duration::from_secs(7));
    }

    #[test]
    fn persistent_keepalive_interval_roundtrip() {
        let (peer, _rx) = peer_with_channel();
        assert!(peer.persistent_keepalive_interval().is_zero());
        peer.set_persistent_keepalive_interval(UintRange::from_u32(20, 20));
        assert_eq!(
            peer.persistent_keepalive_interval(),
            UintRange::from_u32(20, 20)
        );
    }

    #[test]
    fn endpoint_and_src_clearing() {
        let (peer, _rx) = peer_with_channel();
        let endpoint = Endpoint::parse("1.2.3.4:5").unwrap();
        peer.set_endpoint(endpoint.clone());
        assert_eq!(peer.endpoint(), Some(endpoint.clone()));
        assert!(!peer.clear_src_on_tx());
        peer.mark_endpoint_src_for_clearing(ClearSrcReason::RouteChanged);
        assert!(peer.clear_src_on_tx());
    }

    #[test]
    fn set_endpoint_resets_udp_window_and_clear_flag() {
        let (peer, _rx) = peer_with_channel();

        peer.set_udp_window(1234);
        peer.set_endpoint(Endpoint::parse("1.2.3.4:5").unwrap());
        assert_eq!(peer.udp_window(), DEFAULT_UDP_WINDOW);

        // Re-setting the same endpoint does not reset the window.
        peer.set_udp_window(7);
        peer.set_endpoint(Endpoint::parse("1.2.3.4:5").unwrap());
        assert_eq!(peer.udp_window(), 7);

        // But it always clears the "clear source on tx" flag.
        peer.mark_endpoint_src_for_clearing(ClearSrcReason::RouteChanged);
        assert!(peer.clear_src_on_tx());
        peer.set_endpoint(Endpoint::parse("1.2.3.4:5").unwrap());
        assert!(!peer.clear_src_on_tx());
    }

    /// `dst`, with `src` (on interface 2) as its source when given.
    fn endpoint_from(dst: &str, src: Option<&str>) -> Endpoint {
        let mut endpoint = Endpoint::parse(dst).unwrap();
        if let Some(src) = src {
            endpoint.set_src(Source::new(src.parse().unwrap(), 2));
        }
        endpoint
    }

    /// Go's `SendBuffers` (`peer.go:134-137`): a source marked for clearing
    /// is dropped from the stored endpoint before the next send, once, and
    /// the mark goes with it; an unmarked source stays. The reason it was
    /// marked comes back too (H3 fix round 1), so the caller can log it.
    #[test]
    fn a_marked_source_is_dropped_before_the_next_send() {
        let (peer, _rx) = peer_with_channel();
        assert_eq!(peer.clear_src_if_marked(), None, "no endpoint, no mark");
        peer.set_endpoint(endpoint_from("1.2.3.4:5", Some("10.0.0.2")));
        assert_eq!(peer.clear_src_if_marked(), None);
        assert!(
            peer.endpoint().unwrap().src().is_some(),
            "an unmarked source stays"
        );
        peer.mark_endpoint_src_for_clearing(ClearSrcReason::HandshakeRetry);
        assert_eq!(
            peer.clear_src_if_marked(),
            Some(ClearSrcReason::HandshakeRetry)
        );
        assert_eq!(peer.endpoint(), Some(endpoint_from("1.2.3.4:5", None)));
        assert!(!peer.clear_src_on_tx());
        assert_eq!(peer.clear_src_if_marked(), None, "once");
    }

    /// If more than one site marks a source before the next send, the last
    /// reason to be stored is the one reported (documented on
    /// `Peer::clear_src_on_tx`).
    #[test]
    fn the_last_reason_to_mark_wins() {
        let (peer, _rx) = peer_with_channel();
        peer.set_endpoint(endpoint_from("1.2.3.4:5", Some("10.0.0.2")));
        peer.mark_endpoint_src_for_clearing(ClearSrcReason::RouteChanged);
        peer.mark_endpoint_src_for_clearing(ClearSrcReason::SocketsRebound);
        assert_eq!(
            peer.clear_src_if_marked(),
            Some(ClearSrcReason::SocketsRebound)
        );
    }

    /// A packet that arrives after the mark brings a source that stands
    /// (`SetEndpointFromPacket` resets `clearSrcOnTx`, `peer.go:292`).
    #[test]
    fn a_new_endpoint_cancels_the_mark() {
        let (peer, _rx) = peer_with_channel();
        peer.set_endpoint(endpoint_from("1.2.3.4:5", Some("10.0.0.2")));
        peer.mark_endpoint_src_for_clearing(ClearSrcReason::RouteChanged);
        peer.set_endpoint(endpoint_from("1.2.3.4:5", Some("10.0.0.3")));
        assert_eq!(peer.clear_src_if_marked(), None);
        assert_eq!(
            peer.endpoint(),
            Some(endpoint_from("1.2.3.4:5", Some("10.0.0.3")))
        );
    }

    /// The UDP window resets for a new destination only: the same peer seen
    /// on another local address keeps it, and the new source is taken in.
    #[test]
    fn a_new_source_alone_keeps_the_udp_window() {
        let (peer, _rx) = peer_with_channel();
        peer.set_endpoint(endpoint_from("1.2.3.4:5", None));
        peer.set_udp_window(1234);
        peer.set_endpoint(endpoint_from("1.2.3.4:5", Some("10.0.0.2")));
        assert_eq!(peer.udp_window(), 1234);
        assert_eq!(
            peer.endpoint(),
            Some(endpoint_from("1.2.3.4:5", Some("10.0.0.2")))
        );
        peer.set_endpoint(endpoint_from("1.2.3.4:6", Some("10.0.0.2")));
        assert_eq!(peer.udp_window(), DEFAULT_UDP_WINDOW);
    }

    /// A source the kernel refused is dropped from the stored endpoint; a
    /// source learned since is not.
    #[test]
    fn only_the_refused_source_is_dropped() {
        let (peer, _rx) = peer_with_channel();
        let refused = Source::new("10.0.0.2".parse().unwrap(), 2);
        peer.drop_refused_src(refused);
        assert!(peer.endpoint().is_none());
        peer.set_endpoint(endpoint_from("1.2.3.4:5", Some("10.0.0.3")));
        peer.drop_refused_src(refused);
        assert_eq!(
            peer.endpoint(),
            Some(endpoint_from("1.2.3.4:5", Some("10.0.0.3")))
        );
        peer.set_endpoint(endpoint_from("1.2.3.4:5", Some("10.0.0.2")));
        peer.drop_refused_src(refused);
        assert_eq!(peer.endpoint(), Some(endpoint_from("1.2.3.4:5", None)));
    }

    #[test]
    fn tx_rx_counters_accumulate() {
        let (peer, _rx) = peer_with_channel();
        assert_eq!(peer.tx_bytes(), 0);
        assert_eq!(peer.rx_bytes(), 0);
        peer.add_tx_bytes(5);
        peer.add_rx_bytes(7);
        assert_eq!(peer.tx_bytes(), 5);
        assert_eq!(peer.rx_bytes(), 7);
    }

    #[test]
    fn last_handshake_nanos_roundtrip() {
        let (peer, _rx) = peer_with_channel();
        assert_eq!(peer.last_handshake_nanos(), 0);
        peer.set_last_handshake_nanos(12_345);
        assert_eq!(peer.last_handshake_nanos(), 12_345);
    }

    #[test]
    fn recompute_static_static_updates_handshake() {
        let (peer, _rx) = peer_with_channel();
        let private = PrivateKey::from_bytes([9u8; 32]);
        peer.recompute_static_static(&private);
        let expected = private
            .shared_secret(&PublicKey::from_bytes([7u8; 32]))
            .unwrap();
        assert_eq!(peer.handshake().precomputed_static_static, expected);
    }

    #[test]
    fn expire_current_keypairs_returns_handshake_index_and_rewinds_stamp() {
        let (peer, _rx) = peer_with_channel();
        peer.handshake().local_index = 0xABCD;
        let params = AwgParams::default();
        let expired = peer.expire_current_keypairs(&params);
        assert_eq!(expired, Some(0xABCD));
        assert_eq!(peer.handshake().local_index, 0);
        // Go rewinds the stamp rather than clearing it (`peer.go:249`).
        assert!(peer.last_sent_handshake().is_some());
    }

    #[test]
    fn received_with_keypair_promotes_incoming() {
        let mut kps = Keypairs::new();
        kps.rotate(kp(10, true), true);
        kps.rotate(kp(20, false), false);
        assert_eq!(kps.incoming().unwrap().local_index(), 20);

        assert_eq!(kps.received_with_keypair(20), Some(Vec::new()));
        assert_eq!(kps.current().unwrap().local_index(), 20);
        assert_eq!(kps.previous().unwrap().local_index(), 10);
        assert!(kps.incoming().is_none());
    }

    /// A packet that picked up a pair before a rekey keeps using that pair:
    /// shared ownership means rotation can drop the slot without pulling the
    /// keys out from under a packet already being processed.
    #[test]
    fn a_held_keypair_outlives_its_slot() {
        let (peer, _rx) = peer_with_channel();
        peer.keypairs_mut().rotate(kp(10, true), true);
        let held = peer.current_keypair().expect("current after rotate");
        assert_eq!(held.allocate_nonce(), 0);

        // Two more initiator rotations push index 10 out of every slot.
        peer.keypairs_mut().rotate(kp(20, true), true);
        peer.keypairs_mut().rotate(kp(30, true), true);
        assert!(
            peer.keypair_by_local_index(10).is_none(),
            "the slot must be gone"
        );

        // The held pair is still whole: its counter carries on and its replay
        // window still works.
        assert_eq!(held.local_index(), 10);
        assert_eq!(held.allocate_nonce(), 1);
        assert!(held.validate_counter(5, REJECT_AFTER_MESSAGES));
        assert!(!held.validate_counter(5, REJECT_AFTER_MESSAGES));
    }

    /// The per-packet accessors must hand back the pair with the lock already
    /// released. If they returned while still holding the read lock, taking the
    /// write lock next on the same thread would deadlock here.
    #[test]
    fn keypair_accessors_release_the_lock_before_returning() {
        let (peer, _rx) = peer_with_channel();
        peer.keypairs_mut().rotate(kp(10, true), true);

        let current = peer.current_keypair();
        let by_index = peer.keypair_by_local_index(10);
        // Both values are alive and a writer can still get in.
        let removed = peer.keypairs_mut().rotate(kp(20, true), true);
        assert!(removed.is_empty(), "the first pair moves to previous");
        assert_eq!(current.expect("current").local_index(), 10);
        assert_eq!(by_index.expect("by index").local_index(), 10);
        assert_eq!(
            peer.current_keypair().expect("new current").local_index(),
            20
        );
    }

    #[test]
    fn received_with_keypair_removes_old_previous() {
        // A responder rotation clears `previous`, so both `previous` and
        // `incoming` can only coexist transiently; construct that state
        // directly to exercise the old-previous removal path.
        let mut kps = Keypairs {
            current: Some(Arc::new(kp(20, true))),
            previous: Some(Arc::new(kp(10, true))),
            incoming: Some(Arc::new(kp(30, false))),
            displaced: None,
        };

        assert_eq!(kps.received_with_keypair(30), Some(vec![10]));
        assert_eq!(kps.current().unwrap().local_index(), 30);
        assert_eq!(kps.previous().unwrap().local_index(), 20);
        assert!(kps.incoming().is_none());
    }

    #[test]
    fn displaced_index_survives_until_confirmation_rotation_or_teardown() {
        use crate::device::device::{Device, Logger};
        use crate::device::sink::Sink;

        for outcome in ["confirm", "rotate", "remove", "down", "close"] {
            let mut device = Device::new(None, None, Logger::new());
            let key = PublicKey::from_bytes([7; 32]);
            device.new_peer(key).unwrap();
            device.up().unwrap();
            let peer = device.peer_handle(&key).unwrap();
            let index = device.new_keypair_index(key).unwrap();
            let incoming = device.new_keypair_index(key).unwrap();
            // Exercise the same transient slot layout as the promotion test.
            {
                let mut pairs = peer.keypairs_mut();
                pairs.previous = Some(Arc::new(kp(index, true)));
                pairs.incoming = Some(Arc::new(kp(incoming, false)));
            }
            assert!(peer.confirm_incoming(incoming));
            assert!(!peer.confirm_incoming(incoming));
            // Stop/rotation can win the race with a worker still holding an
            // old snapshot between promotion and notification.
            match outcome {
                "confirm" => device.keypair_confirmed(&peer, 42),
                "rotate" => {
                    let removed = peer.keypairs_mut().rotate(kp(30, false), false);
                    assert_eq!(removed, [index]);
                    for retired in removed {
                        device.index_table.delete(retired);
                    }
                }
                "remove" => assert!(device.remove_peer(&key)),
                "down" => device.down().unwrap(),
                "close" => device.close(),
                _ => unreachable!(),
            }
            assert!(device.index_table.lookup(index).is_none(), "{outcome}");
            assert!(peer.keypairs_mut().take_displaced().is_none());
        }
    }

    #[test]
    fn received_with_keypair_missing_incoming_is_noop() {
        let mut kps = Keypairs::new();
        kps.rotate(kp(10, true), true);
        kps.rotate(kp(20, false), false);

        assert_eq!(kps.received_with_keypair(999), None);
        assert_eq!(kps.current().unwrap().local_index(), 10);
        assert_eq!(kps.incoming().unwrap().local_index(), 20);
    }

    #[test]
    fn peer_received_with_keypair_delegates_to_keypairs() {
        let (peer, _rx) = peer_with_channel();
        peer.keypairs_mut().rotate(kp(10, true), true);
        peer.keypairs_mut().rotate(kp(20, false), false);

        assert_eq!(peer.received_with_keypair(20), Some(Vec::new()));
        assert_eq!(peer.keypairs().current().unwrap().local_index(), 20);
    }

    #[test]
    fn keypairs_lookup_by_local_index() {
        let (peer, _rx) = peer_with_channel();
        peer.keypairs_mut().rotate(kp(10, true), true);
        peer.keypairs_mut().rotate(kp(20, false), false);

        assert_eq!(peer.keypair_by_local_index(10).unwrap().local_index(), 10);
        assert_eq!(peer.keypair_by_local_index(20).unwrap().local_index(), 20);
        assert!(peer.keypair_by_local_index(999).is_none());
    }

    /// The whole point of the atomic counter: several senders may claim nonces
    /// at once and no value may be issued twice, because a repeated nonce with
    /// the same key destroys the cipher's guarantees.
    #[test]
    fn allocate_nonce_issues_every_value_exactly_once_across_threads() {
        use std::sync::Arc;

        let keypair = Arc::new(kp(1, true));
        let per_thread = 5_000usize;
        let threads: Vec<_> = (0..4)
            .map(|_| {
                let keypair = Arc::clone(&keypair);
                std::thread::spawn(move || {
                    (0..per_thread)
                        .map(|_| keypair.allocate_nonce())
                        .collect::<Vec<u64>>()
                })
            })
            .collect();

        let mut issued: Vec<u64> = threads
            .into_iter()
            .flat_map(|handle| handle.join().expect("worker panicked"))
            .collect();
        let total = issued.len();
        assert_eq!(total, 4 * per_thread);
        issued.sort_unstable();
        issued.dedup();
        assert_eq!(issued.len(), total, "a nonce was handed out more than once");
        assert_eq!(issued[0], 0, "counting must start at zero");
        assert_eq!(
            issued[total - 1],
            total as u64 - 1,
            "the issued nonces must be contiguous"
        );
        assert_eq!(keypair.send_nonce(), total as u64);
    }

    /// Saturation has to survive the race too: no thread may push the stored
    /// counter past the reject limit or wrap it back into the valid range.
    #[test]
    fn allocate_nonce_saturation_holds_across_threads() {
        use std::sync::Arc;

        let keypair = Arc::new(kp(2, true));
        // Two below the limit, then four threads all trying to claim.
        for _ in 0..2 {
            assert!(keypair.allocate_nonce() < REJECT_AFTER_MESSAGES);
        }
        keypair.send_nonce.store(
            REJECT_AFTER_MESSAGES - 2,
            std::sync::atomic::Ordering::Relaxed,
        );

        let threads: Vec<_> = (0..4)
            .map(|_| {
                let keypair = Arc::clone(&keypair);
                std::thread::spawn(move || {
                    (0..100)
                        .map(|_| keypair.allocate_nonce())
                        .collect::<Vec<u64>>()
                })
            })
            .collect();
        let issued: Vec<u64> = threads
            .into_iter()
            .flat_map(|handle| handle.join().expect("worker panicked"))
            .collect();

        assert_eq!(
            keypair.send_nonce(),
            REJECT_AFTER_MESSAGES,
            "stored counter"
        );
        let below: Vec<u64> = issued
            .iter()
            .copied()
            .filter(|nonce| *nonce < REJECT_AFTER_MESSAGES)
            .collect();
        assert_eq!(below.len(), 2, "exactly the two usable nonces are issued");
        assert!(
            issued.iter().all(|nonce| *nonce <= REJECT_AFTER_MESSAGES),
            "no nonce may exceed the reject limit"
        );
    }

    /// The replay filter locks itself, so concurrent receivers on one session
    /// still accept each counter exactly once.
    #[test]
    fn validate_counter_accepts_each_counter_once_across_threads() {
        use std::sync::Arc;

        let keypair = Arc::new(kp(3, false));
        let threads: Vec<_> = (0..4)
            .map(|_| {
                let keypair = Arc::clone(&keypair);
                std::thread::spawn(move || {
                    (0..500u64)
                        .filter(|counter| keypair.validate_counter(*counter, REJECT_AFTER_MESSAGES))
                        .count()
                })
            })
            .collect();
        let accepted: usize = threads
            .into_iter()
            .map(|handle| handle.join().expect("worker panicked"))
            .sum();
        assert_eq!(accepted, 500, "each counter must be accepted exactly once");
    }

    #[test]
    fn allocate_nonce_advances_and_saturates() {
        let keypair = kp(1, true);
        assert_eq!(keypair.send_nonce(), 0);
        assert_eq!(keypair.allocate_nonce(), 0);
        assert_eq!(keypair.allocate_nonce(), 1);
        assert_eq!(keypair.send_nonce(), 2);

        keypair.expire();
        assert_eq!(keypair.send_nonce(), REJECT_AFTER_MESSAGES);
        assert!(keypair.is_expired_for_sending(Duration::from_secs(180), Instant::now()));
    }

    #[test]
    fn stage_packets_is_fifo_and_drops_oldest() {
        let (peer, _rx) = peer_with_channel();
        assert!(peer.staged_is_empty());

        peer.stage_packets(vec![vec![1]]);
        peer.stage_packets(vec![vec![2]]);
        assert_eq!(peer.staged_len(), 2);
        assert_eq!(peer.pop_staged(), Some(vec![vec![1]]));
        assert_eq!(peer.pop_staged(), Some(vec![vec![2]]));
        assert_eq!(peer.pop_staged(), None);

        for i in 0..(QUEUE_STAGED_SIZE + 5) {
            peer.stage_packets(vec![vec![i as u8]]);
        }
        assert_eq!(peer.staged_len(), QUEUE_STAGED_SIZE);
        peer.flush_staged();
        assert!(peer.staged_is_empty());
    }

    #[test]
    fn a_peer_is_labelled_as_go_labels_it() {
        let key = PublicKey::from_bytes(std::array::from_fn(|i| i as u8));
        // base64 of bytes 0..32 is "AAECAwQF…GxwdHh8=".
        assert_eq!(super::PeerName(&key).to_string(), "peer(AAEC…dHh8)");
        // Go's placeholder peer (`&Peer{}`) has the all-zero key.
        let zero = PublicKey::from_bytes([0u8; 32]);
        assert_eq!(super::PeerName(&zero).to_string(), "peer(AAAA…AAAA)");
    }

    #[test]
    fn a_batch_of_nonces_is_contiguous_and_stops_at_the_limit() {
        let keypair = super::Keypair::from_derived(
            &crate::device::noise::DerivedKeypair {
                send_key: [1u8; 32],
                recv_key: [2u8; 32],
                is_initiator: true,
            },
            Instant::now(),
            1,
            2,
        );
        assert_eq!(keypair.allocate_nonces(16), (0, 16));
        assert_eq!(
            keypair.allocate_nonce(),
            16,
            "a single claim goes on after the batch"
        );
        let limit = super::REJECT_AFTER_MESSAGES;
        keypair
            .send_nonce
            .store(limit - 3, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(
            keypair.allocate_nonces(16),
            (limit - 3, 3),
            "only what is left"
        );
        assert_eq!(keypair.allocate_nonces(16).1, 0, "nothing past the limit");
        assert_eq!(keypair.send_nonce(), limit);
    }

    #[test]
    fn mark_endpoint_src_for_clearing_serializes_with_endpoint_readers() {
        use std::sync::{Arc, Barrier};

        let (peer, _rx) = peer_with_channel();
        let peer = Arc::new(peer);
        let mut ep = Endpoint::parse("192.0.2.1:51820").unwrap();
        ep.set_src(Source::new("10.0.0.2".parse().unwrap(), 1));
        peer.set_endpoint(ep.clone());

        // Hold `endpoint.read()` on this thread and verify that
        // `mark_endpoint_src_for_clearing` waits for the exclusive write lock
        // rather than writing `clear_src_on_tx` concurrently with readers.
        let started = Arc::new(Barrier::new(2));
        let done = Arc::new(AtomicBool::new(false));
        let peer_t = Arc::clone(&peer);
        let started_t = Arc::clone(&started);
        let done_t = Arc::clone(&done);

        let guard = peer.endpoint.read().unwrap();
        let handle = std::thread::spawn(move || {
            started_t.wait();
            peer_t.mark_endpoint_src_for_clearing(ClearSrcReason::RouteChanged);
            done_t.store(true, Ordering::Release);
        });
        started.wait();
        // Give the spawned thread time to block on `endpoint.write()`.
        std::thread::sleep(Duration::from_millis(15));
        assert!(
            !done.load(Ordering::Acquire),
            "mark_endpoint_src_for_clearing must acquire write lock, not race readers"
        );
        assert!(
            !peer.clear_src_on_tx(),
            "mark must not be stored while a read guard is still held"
        );
        drop(guard);
        handle.join().unwrap();
        assert!(done.load(Ordering::Acquire));
        assert!(peer.clear_src_on_tx());

        // `set_endpoint_ref` with unchanged endpoint must take the write lock
        // when `clear_src_on_tx` is non-zero and clear it cleanly.
        let guard = peer.endpoint.read().unwrap();
        let started2 = Arc::new(Barrier::new(2));
        let done2 = Arc::new(AtomicBool::new(false));
        let peer_t2 = Arc::clone(&peer);
        let started2_t = Arc::clone(&started2);
        let done2_t = Arc::clone(&done2);
        let ep_t = ep.clone();
        let handle2 = std::thread::spawn(move || {
            started2_t.wait();
            peer_t2.set_endpoint_ref(&ep_t);
            done2_t.store(true, Ordering::Release);
        });
        started2.wait();
        std::thread::sleep(Duration::from_millis(15));
        assert!(
            !done2.load(Ordering::Acquire),
            "set_endpoint_ref must not clear clear_src_on_tx under a shared read lock"
        );
        assert!(peer.clear_src_on_tx());
        drop(guard);
        handle2.join().unwrap();
        assert!(done2.load(Ordering::Acquire));
        assert!(!peer.clear_src_on_tx());

        // Steady-state `set_endpoint_ref` when `clear_src_on_tx == 0` stays on
        // the shared read lock and completes even while another reader holds it.
        let _guard = peer.endpoint.read().unwrap();
        peer.set_endpoint_ref(&ep);
        assert!(!peer.clear_src_on_tx());
    }

    #[test]
    fn udp_window_is_bounded_by_mtu_and_max_cap() {
        let mut params = AwgParams::default();
        assert_eq!(max_udp_window(Some(1280), &params), 1280 + 32);
        assert_eq!(max_udp_window(Some(1420), &params), 1420 + 32);
        assert_eq!(max_udp_window(Some(68), &params), DEFAULT_UDP_WINDOW);
        assert_eq!(max_udp_window(Some(9000), &params), MAX_UDP_WINDOW);

        params.s4 = 128;
        assert_eq!(max_udp_window(Some(1280), &params), 1280 + 32 + 128);
        params.s4 = 4096;
        assert_eq!(max_udp_window(Some(1280), &params), MAX_UDP_WINDOW);

        let (peer, _rx) = peer_with_channel();
        peer.grow_udp_window(60_000);
        assert_eq!(peer.udp_window(), MAX_UDP_WINDOW);
        peer.set_udp_window(60_000);
        assert_eq!(peer.udp_window(), MAX_UDP_WINDOW);

        let (peer2, _rx2) = peer_with_channel();
        peer2.grow_udp_window_bounded(60_000, 1312);
        assert_eq!(peer2.udp_window(), 1312);
    }

    #[test]
    fn staged_is_empty_fast_stays_in_sync_and_hot_counters_are_cache_isolated() {
        let (peer, _rx) = peer_with_channel();
        assert!(peer.staged_is_empty());
        assert!(peer.staged_is_empty_fast());

        peer.stage_packets(vec![vec![1]]);
        assert!(!peer.staged_is_empty());
        assert!(!peer.staged_is_empty_fast());

        peer.restage_front(Vec::new());
        assert_eq!(peer.staged_len(), 1);
        assert!(!peer.staged_is_empty_fast());

        peer.restage_front(vec![vec![0]]);
        assert_eq!(peer.staged_len(), 2);
        assert!(!peer.staged_is_empty_fast());

        assert_eq!(peer.pop_staged(), Some(vec![vec![0]]));
        assert!(!peer.staged_is_empty());
        assert!(!peer.staged_is_empty_fast());

        assert_eq!(peer.pop_staged(), Some(vec![vec![1]]));
        assert!(peer.staged_is_empty());
        assert!(peer.staged_is_empty_fast());
        assert_eq!(peer.pop_staged(), None);
        assert!(peer.staged_is_empty_fast());

        for i in 0..(QUEUE_STAGED_SIZE + 4) {
            peer.stage_packets(vec![vec![i as u8]]);
            assert!(!peer.staged_is_empty());
            assert!(!peer.staged_is_empty_fast());
        }
        assert_eq!(peer.staged_len(), QUEUE_STAGED_SIZE);
        peer.restage_front(vec![vec![0xff]]);
        assert_eq!(peer.staged_len(), QUEUE_STAGED_SIZE);
        assert!(!peer.staged_is_empty_fast());

        peer.flush_staged();
        assert!(peer.staged_is_empty());
        assert!(peer.staged_is_empty_fast());

        // Cache-line separation assertions on `Keypair` and `Peer`.
        assert_eq!(core::mem::align_of::<Keypair>(), 64);
        let kp_nonce_off = core::mem::offset_of!(Keypair, send_nonce);
        let kp_replay_off = core::mem::offset_of!(Keypair, replay_filter);
        assert_eq!(kp_nonce_off % 64, 0);
        assert_eq!(kp_replay_off % 64, 0);
        assert_ne!(kp_nonce_off / 64, kp_replay_off / 64);
        assert_ne!(
            kp_nonce_off / 64,
            core::mem::offset_of!(Keypair, send_cipher) / 64
        );
        assert_ne!(
            kp_replay_off / 64,
            core::mem::offset_of!(Keypair, recv_cipher) / 64
        );

        assert_eq!(core::mem::align_of::<Peer>(), 64);
        let peer_tx_off = core::mem::offset_of!(Peer, tx_bytes);
        let peer_rx_off = core::mem::offset_of!(Peer, rx_bytes);
        assert_eq!(peer_tx_off % 64, 0);
        assert_eq!(peer_rx_off % 64, 0);
        assert_ne!(peer_tx_off / 64, peer_rx_off / 64);
        for hot_off in [
            core::mem::offset_of!(Peer, is_running),
            core::mem::offset_of!(Peer, keypairs),
            core::mem::offset_of!(Peer, endpoint),
            core::mem::offset_of!(Peer, clear_src_on_tx),
            core::mem::offset_of!(Peer, udp_window),
        ] {
            assert_ne!(hot_off / 64, peer_tx_off / 64);
            assert_ne!(hot_off / 64, peer_rx_off / 64);
        }
    }
}

#[cfg(test)]
mod thread_bounds {
    use super::{Keypair, Peer};

    /// The data path is being split across threads; this stops compiling the
    /// moment a field makes the peer or its keypairs unshareable again.
    const _: fn() = || {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Peer>();
        assert_send_sync::<Keypair>();
    };
}
