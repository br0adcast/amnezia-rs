//! The data plane's worker-thread side.
//!
//! The per-packet path (`send.rs`, `receive.rs`) reaches the control plane only
//! through [`Sink`]. On the device's own thread the device itself is the sink.
//! On a worker thread it is a [`WorkerSink`]: it reads what the control thread
//! publishes in [`DataShared`]. Required peer actions live there until the
//! control thread takes them. The bounded event channel carries handshake
//! datagrams and optional activity reports, folded per peer and direction.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::mpsc::TrySendError;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::conn::{Endpoint, IpFamily, UdpBind};
use crate::crypto::PublicKey;
use crate::tun::Tun;

use super::cookie::verify_mac1;
use super::device::{Device, DeviceState, Logger, QUEUE_HANDSHAKE_SIZE};
use super::noise::{MESSAGE_COOKIE_REPLY_TYPE, MESSAGE_INITIATION_TYPE, MESSAGE_RESPONSE_TYPE};
use super::peer::Peer;
use super::pool::Pool;
use super::queue::{DataEvent, Event, EventSender, QUEUE_BATCH_SIZE};
use super::receive::{recv_pipelined, RxIo, RxLine, RxReader, RxWriter, RX_PARK_LIMIT};
use super::run::{
    close_raw, drain_eventfd, epoll_add, epoll_add_ignore, epoll_create1, epoll_del_ignore,
    eventfd_create,
};
use super::send::{read_tun_batch, send_staged, Pipeline, Transmit, TxIo, MAX_MESSAGE_SIZE};
use super::sink::{RecvFailure, RxBackoffState, Sink};
use super::snapshot::Snapshot;

/// One outstanding request per peer. A confirmation also makes the peer's
/// staged packets eligible for sending, even if its activity report is lost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PeerAction {
    HandshakeNeeded,
    KeypairConfirmed(i64),
}

/// Keep FIFO order across control-loop iterations, including under continuous
/// traffic from a small subset of peers.
#[derive(Default)]
struct PeerActions {
    pending: HashMap<PublicKey, PeerAction>,
    order: VecDeque<PublicKey>,
}

/// What the control thread shares with the data threads.
pub(super) struct DataShared {
    /// The routing view the control thread published last, paired with its
    /// monotonically increasing generation number.
    snapshot: Mutex<(u64, Arc<Snapshot>)>,
    /// Atomic mirror of the published snapshot generation so worker threads
    /// only acquire [`Self::snapshot`] when a new snapshot was actually
    /// published (eliminating mutex contention on unknown-receiver floods).
    snapshot_gen: AtomicU64,
    #[cfg(test)]
    snapshot_locks: AtomicU64,
    /// The device state, mirrored on every transition.
    state: AtomicU8,
    /// Raised while the control thread stops the data threads, so that a
    /// batch in flight ends early.
    stopping: AtomicBool,
    /// TUN reads that arrived pre-segmented, the segments they carried, and
    /// buffers dropped because their header could not be honoured. Whether the
    /// first two ever move depends on what feeds the interface.
    split_reads: AtomicU64,
    split_segments: AtomicU64,
    split_errors: AtomicU64,
    /// Set once the first segmented read is logged, so the notice is a notice.
    split_noticed: AtomicBool,
    /// Handshake messages the data threads handed to the control thread and it
    /// has not taken yet: Go's handshake queue, bounded the same way.
    handshakes_waiting: AtomicUsize,
    /// Independent of both the bounded event channel and worker lifetimes.
    /// Each live peer can contribute one fixed-size entry, even across rebind.
    actions: Mutex<PeerActions>,
    /// Peers whose `staged` queues the control thread asked `awg-tun` to drain
    /// through its single ordered `Pipeline` (at most one entry per peer,
    /// coalesced via `Peer::staged_drain_queued`).
    staged_drains: Mutex<VecDeque<Arc<Peer>>>,
}

fn encode_state(state: DeviceState) -> u8 {
    match state {
        DeviceState::Down => 0,
        DeviceState::Up => 1,
        DeviceState::Closed => 2,
    }
}

fn decode_state(value: u8) -> DeviceState {
    match value {
        1 => DeviceState::Up,
        2 => DeviceState::Closed,
        _ => DeviceState::Down,
    }
}

impl DataShared {
    pub(super) fn new() -> DataShared {
        DataShared {
            snapshot: Mutex::new((0, Arc::new(Snapshot::empty()))),
            snapshot_gen: AtomicU64::new(0),
            #[cfg(test)]
            snapshot_locks: AtomicU64::new(0),
            state: AtomicU8::new(encode_state(DeviceState::Down)),
            stopping: AtomicBool::new(false),
            split_reads: AtomicU64::new(0),
            split_segments: AtomicU64::new(0),
            split_errors: AtomicU64::new(0),
            split_noticed: AtomicBool::new(false),
            handshakes_waiting: AtomicUsize::new(0),
            actions: Mutex::default(),
            staged_drains: Mutex::new(VecDeque::new()),
        }
    }

    pub(super) fn state(&self) -> DeviceState {
        decode_state(self.state.load(Ordering::Acquire))
    }

    pub(super) fn set_state(&self, state: DeviceState) {
        self.state.store(encode_state(state), Ordering::Release);
    }

    pub(super) fn stopping(&self) -> bool {
        self.stopping.load(Ordering::Acquire)
    }

    pub(super) fn set_stopping(&self, stopping: bool) {
        self.stopping.store(stopping, Ordering::Release);
    }

    /// Replaces the published view and advances [`Self::snapshot_gen`].
    pub(super) fn publish(&self, snapshot: Arc<Snapshot>) {
        // Swapping an `Arc` cannot leave the slot half-written, so a lock
        // poisoned by a panic elsewhere still holds a usable value.
        let mut guard = self.snapshot.lock().unwrap_or_else(PoisonError::into_inner);
        let next_gen = guard.0.wrapping_add(1);
        *guard = (next_gen, snapshot);
        self.snapshot_gen.store(next_gen, Ordering::Release);
    }

    /// Current published snapshot generation (lock-free).
    pub(super) fn snapshot_gen(&self) -> u64 {
        self.snapshot_gen.load(Ordering::Acquire)
    }

    /// The published view and its generation. The lock is held only to clone
    /// the `Arc`.
    pub(super) fn snapshot_with_gen(&self) -> (u64, Arc<Snapshot>) {
        #[cfg(test)]
        self.snapshot_locks.fetch_add(1, Ordering::Relaxed);
        let guard = self.snapshot.lock().unwrap_or_else(PoisonError::into_inner);
        (guard.0, Arc::clone(&guard.1))
    }

    /// The published view. The lock is held only to clone the `Arc`.
    #[cfg(test)]
    pub(super) fn snapshot(&self) -> Arc<Snapshot> {
        self.snapshot_with_gen().1
    }

    #[cfg(test)]
    pub(super) fn snapshot_lock_count(&self) -> u64 {
        self.snapshot_locks.load(Ordering::Relaxed)
    }

    /// Accounts a TUN read that carried a segmentation-offload packet, split
    /// into `segments`.
    pub(super) fn note_split(&self, segments: usize, logger: Logger) {
        self.split_reads.fetch_add(1, Ordering::Relaxed);
        self.split_segments
            .fetch_add(segments as u64, Ordering::Relaxed);
        if segments > 1 && !self.split_noticed.swap(true, Ordering::Relaxed) {
            // Whether anything ever feeds this interface segmented packets is a
            // property of the host, not of this build, so it is worth one line
            // in the log when it happens. Nothing is wrong, so the line is
            // verbose: Go has no level between that and error.
            logger.verbosef(format_args!(
                "TUN segmentation offload is live: a read carried {segments} segments"
            ));
        }
    }

    /// Accounts a segmentation-offload packet that could not be split.
    pub(super) fn note_split_failed(&self) {
        self.split_errors.fetch_add(1, Ordering::Relaxed);
    }

    /// Segmented TUN reads, the segments they carried, and buffers dropped for
    /// an unusable header.
    pub(super) fn split_stats(&self) -> (u64, u64, u64) {
        (
            self.split_reads.load(Ordering::Relaxed),
            self.split_segments.load(Ordering::Relaxed),
            self.split_errors.load(Ordering::Relaxed),
        )
    }

    /// Counts a handshake message for the control thread; `false`, with
    /// nothing counted, when [`QUEUE_HANDSHAKE_SIZE`] wait already: then the
    /// message is dropped, as Go drops what does not fit its handshake queue.
    pub(super) fn admit_handshake(&self) -> bool {
        self.handshakes_waiting
            .try_update(Ordering::AcqRel, Ordering::Acquire, |waiting| {
                (waiting < QUEUE_HANDSHAKE_SIZE).then_some(waiting + 1)
            })
            .is_ok()
    }

    /// A counted handshake message was taken, or never will be; returns how
    /// many still wait, the queue depth the load check looks at.
    pub(super) fn handshake_taken(&self) -> usize {
        let before = self
            .handshakes_waiting
            .try_update(Ordering::AcqRel, Ordering::Acquire, |waiting| {
                Some(waiting.saturating_sub(1))
            })
            .unwrap_or(0);
        before.saturating_sub(1)
    }

    /// Handshake messages waiting for the control thread.
    #[cfg(test)]
    pub(super) fn handshakes_waiting(&self) -> usize {
        self.handshakes_waiting.load(Ordering::Acquire)
    }

    /// Workers never wait for channel capacity. Test liveness while holding
    /// the queue lock so removal either cancels this request or prevents it
    /// from being inserted by a worker still using an old snapshot.
    fn request_action(&self, peer: &Peer, action: PeerAction) -> bool {
        let mut actions = self.actions.lock().unwrap_or_else(PoisonError::into_inner);
        if !peer.is_running() || self.state() != DeviceState::Up {
            if action == PeerAction::HandshakeNeeded {
                peer.clear_handshake_needed();
            }
            return false;
        }
        let key = peer.public_key();
        let PeerActions { order, pending } = &mut *actions;
        let wake = order.is_empty();
        let slot = pending.entry(key).or_insert_with(|| {
            order.push_back(key);
            action
        });
        // Both actions recheck the staged queue. A confirmation also owns
        // timer and index cleanup, so a later TX request cannot overwrite it.
        if matches!(action, PeerAction::KeypairConfirmed(_)) {
            *slot = action;
        }
        wake
    }

    pub(super) fn cancel_action(&self, key: &PublicKey) {
        let mut actions = self.actions.lock().unwrap_or_else(PoisonError::into_inner);
        if actions.pending.remove(key).is_some() {
            actions.order.retain(|other| other != key);
        }
    }

    pub(super) fn clear_actions(&self) {
        *self.actions.lock().unwrap_or_else(PoisonError::into_inner) = PeerActions::default();
    }

    /// Take a bounded batch, releasing the lock before running any action.
    fn take_actions(&self) -> (Vec<(PublicKey, PeerAction)>, bool) {
        let mut actions = self.actions.lock().unwrap_or_else(PoisonError::into_inner);
        let PeerActions { order, pending } = &mut *actions;
        let batch = order
            .drain(..order.len().min(QUEUE_BATCH_SIZE))
            .map(|key| (key, pending.remove(&key).expect("queued peer action")))
            .collect();
        (batch, !order.is_empty())
    }

    /// Enqueues `peer` for `awg-tun` to drain its staged queue, coalescing
    /// repeated requests for the same peer. Returns `true` if the peer was
    /// newly queued and `awg-tun` should be woken.
    pub(super) fn queue_staged_drain(&self, peer: Arc<Peer>) -> bool {
        if !peer.claim_staged_drain() {
            return false;
        }
        self.staged_drains
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push_back(peer);
        true
    }

    /// Takes all peers currently queued for staged draining on `awg-tun`.
    pub(super) fn take_staged_drains(&self) -> Vec<Arc<Peer>> {
        self.staged_drains
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain(..)
            .collect()
    }

    /// Whether any peer is waiting for `awg-tun` to drain its staged queue.
    pub(super) fn has_staged_drains(&self) -> bool {
        !self
            .staged_drains
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
    }

    /// Drops any pending staged-drain requests and resets their per-peer flags
    /// (called on `down`/`close` once `awg-tun` has stopped).
    pub(super) fn clear_staged_drains(&self) {
        for peer in self.take_staged_drains() {
            peer.clear_staged_drain();
        }
    }
}

/// Wakes the control thread's loop after events were queued. It owns a
/// duplicate of the loop's eventfd, so the loop closing its own copy can never
/// turn a wake into a write on an unrelated, reused descriptor.
pub(super) struct Waker {
    fd: RawFd,
}

impl Waker {
    /// A waker with no loop to wake.
    pub(super) fn none() -> Waker {
        Waker { fd: -1 }
    }

    /// A waker for the loop behind `fd`, holding its own duplicate of the
    /// descriptor.
    pub(super) fn duplicate(fd: RawFd) -> io::Result<Waker> {
        if fd < 0 {
            return Ok(Waker::none());
        }
        // SAFETY: plain syscall on the loop's eventfd, open for the call.
        let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
        if copy < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Waker { fd: copy })
    }

    pub(super) fn wake(&self) {
        if self.fd < 0 {
            return;
        }
        let one: u64 = 1;
        // SAFETY: `fd` is an eventfd owned by this waker and `one` is a valid
        // 8-byte buffer. A saturated counter (EAGAIN) still leaves the loop
        // woken, so the result needs no handling.
        unsafe {
            libc::write(
                self.fd,
                &one as *const u64 as *const libc::c_void,
                std::mem::size_of::<u64>(),
            );
        }
    }
}

impl Drop for Waker {
    fn drop(&mut self) {
        if self.fd >= 0 {
            // SAFETY: the descriptor belongs to this waker and is closed once.
            unsafe {
                libc::close(self.fd);
            }
        }
    }
}

/// One batch's timer bookkeeping for one peer and direction, folded so that
/// applying it once leaves the timers where the per-packet calls would have:
/// the keepalive timers restart from the last packet, the data timer is armed
/// by the first data packet and a second one records that another keepalive
/// is owed, and the flags are OR-ed.
#[derive(Clone, Copy)]
struct Fold {
    last: Instant,
    first_data: Option<Instant>,
    more_data: bool,
    flag: bool,
}

impl Fold {
    fn new(now: Instant, data: bool, flag: bool) -> Fold {
        Fold {
            last: now,
            first_data: data.then_some(now),
            more_data: false,
            flag,
        }
    }

    fn add(&mut self, now: Instant, data: bool, flag: bool) {
        self.last = now;
        if data {
            if self.first_data.is_some() {
                self.more_data = true;
            } else {
                self.first_data = Some(now);
            }
        }
        self.flag |= flag;
    }
}

/// Number of distinct peers in a batch above which [`FoldMap`] promotes from
/// linear scan to a `HashMap` index.
const FOLD_MAP_PROMOTE_AT: usize = 16;

/// Per-peer folded activity map: linear scan for small batches (<= 16 peers),
/// automatically promoted to a `HashMap` index for larger peer counts.
struct FoldMap {
    entries: Vec<(PublicKey, Fold)>,
    index: Option<HashMap<PublicKey, usize>>,
}

impl FoldMap {
    fn new() -> Self {
        Self {
            entries: Vec::new(),
            index: None,
        }
    }

    fn insert(&mut self, peer: &PublicKey, now: Instant, data: bool, flag: bool) {
        if let Some(index) = self.index.as_mut() {
            if let Some(&pos) = index.get(peer) {
                self.entries[pos].1.add(now, data, flag);
                return;
            }
            let pos = self.entries.len();
            self.entries.push((*peer, Fold::new(now, data, flag)));
            index.insert(*peer, pos);
            return;
        }
        if let Some((_, fold)) = self.entries.iter_mut().find(|(key, _)| key == peer) {
            fold.add(now, data, flag);
            return;
        }
        if self.entries.len() == FOLD_MAP_PROMOTE_AT {
            let mut index = HashMap::with_capacity(FOLD_MAP_PROMOTE_AT + 1);
            for (pos, (key, _)) in self.entries.iter().enumerate() {
                index.insert(*key, pos);
            }
            let pos = self.entries.len();
            self.entries.push((*peer, Fold::new(now, data, flag)));
            index.insert(*peer, pos);
            self.index = Some(index);
        } else {
            self.entries.push((*peer, Fold::new(now, data, flag)));
        }
    }

    fn drain(&mut self) -> std::vec::Drain<'_, (PublicKey, Fold)> {
        self.index = None;
        self.entries.drain(..)
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Longest a worker holds folded packet activity back. Handing it over wakes
/// the control thread, so under load that happens about once per interval
/// rather than once per batch; the timers it feeds count in seconds.
const ACTIVITY_INTERVAL: Duration = Duration::from_millis(1);

/// The [`Sink`] a worker thread runs the per-packet path with.
pub(super) struct WorkerSink {
    shared: Arc<DataShared>,
    /// Thread-local cached snapshot paired with its published generation so
    /// lookups never acquire `DataShared::snapshot` unless a newer generation
    /// was actually published.
    cached_snapshot: Arc<Snapshot>,
    cached_snapshot_gen: u64,
    events: EventSender,
    waker: Waker,
    logger: Logger,
    /// Events that go out as they are, in the order they happened.
    pending: Vec<DataEvent>,
    received: FoldMap,
    sent: FoldMap,
    /// When the oldest folded activity not handed over yet came in.
    held_since: Option<Instant>,
    /// Socket families that failed permanently while their descriptor stayed
    /// alive; the receive thread stops polling them, as the device's own loop
    /// would.
    failed: Vec<IpFamily>,
    /// Socket families that hit a transient RX error (`ENOBUFS`/`ENOMEM`) and
    /// should be paused with exponential backoff.
    transient: Vec<IpFamily>,
    /// Families that had a successful receive since the last drain.
    ok_families: [bool; 2],
    /// A failure that ends the device was reported; the thread stops.
    fatal: bool,
    #[cfg(test)]
    tun_writes: Vec<Vec<u8>>,
}

impl WorkerSink {
    pub(super) fn new(
        shared: Arc<DataShared>,
        events: EventSender,
        waker: Waker,
        logger: Logger,
    ) -> WorkerSink {
        let (cached_snapshot_gen, cached_snapshot) = shared.snapshot_with_gen();
        WorkerSink {
            shared,
            cached_snapshot,
            cached_snapshot_gen,
            events,
            waker,
            logger,
            pending: Vec::new(),
            received: FoldMap::new(),
            sent: FoldMap::new(),
            held_since: None,
            failed: Vec::new(),
            transient: Vec::new(),
            ok_families: [false; 2],
            fatal: false,
            #[cfg(test)]
            tun_writes: Vec::new(),
        }
    }

    /// Updates the cached snapshot iff `DataShared::snapshot_gen` moved.
    fn sync_cached_snapshot(&mut self) -> bool {
        let current_gen = self.shared.snapshot_gen();
        if current_gen == self.cached_snapshot_gen {
            return false;
        }
        let (gen, snap) = self.shared.snapshot_with_gen();
        self.cached_snapshot_gen = gen;
        self.cached_snapshot = snap;
        true
    }

    /// Pre-filters handshake/cookie datagrams on the RX worker thread before
    /// admitting them to `handshakes_waiting` or copying bytes:
    /// - Initiation/Response must carry a valid `MAC1` for the device's
    ///   public key (retried once if the device key rotated).
    /// - Cookie replies must reference a live local receiver index in
    ///   `index_table` (retried once if a newer snapshot was published).
    fn handshake_precheck(&mut self, msg_type: u32, message: &[u8]) -> bool {
        self.sync_cached_snapshot();
        match msg_type {
            MESSAGE_INITIATION_TYPE | MESSAGE_RESPONSE_TYPE => {
                let Some(mac1_key) = self.cached_snapshot.mac1_key() else {
                    // Synthetic test sinks on `Snapshot::empty()` have no key.
                    return true;
                };
                if verify_mac1(mac1_key, message) {
                    return true;
                }
                if self.sync_cached_snapshot() {
                    if let Some(mac1_key) = self.cached_snapshot.mac1_key() {
                        return verify_mac1(mac1_key, message);
                    }
                }
                false
            }
            MESSAGE_COOKIE_REPLY_TYPE => {
                if self.cached_snapshot.mac1_key().is_none() {
                    return true;
                }
                let Some(raw_recv) = message.get(4..8) else {
                    return false;
                };
                let receiver = u32::from_le_bytes(raw_recv.try_into().unwrap());
                if self.cached_snapshot.lookup_index(receiver).is_some() {
                    return true;
                }
                if self.sync_cached_snapshot() {
                    return self.cached_snapshot.lookup_index(receiver).is_some();
                }
                false
            }
            _ => false,
        }
    }

    /// Hands what the batch produced to the control thread: the events in the
    /// order they happened, then one folded entry per peer and direction, then
    /// a single wake. Uses non-blocking `try_send` so a lagging control thread
    /// never deadlocks or stalls worker threads. Returns whether anything was
    /// queued.
    pub(super) fn flush(&mut self) -> bool {
        let mut queued = false;
        for event in std::mem::take(&mut self.pending) {
            match self.events.try_send(Event::Data(event)) {
                Ok(()) => {
                    queued = true;
                }
                Err(TrySendError::Full(Event::Data(event))) => match event {
                    DataEvent::HandshakeMessage { .. } => {
                        self.shared.handshake_taken();
                    }
                    DataEvent::Fatal => {
                        // Wake the control loop and retry delivering Fatal
                        // until space opens or the device begins stopping/closing
                        // (so `stop_data_threads().join()` can never deadlock).
                        self.waker.wake();
                        let mut fatal_event = Event::Data(DataEvent::Fatal);
                        while !self.closing() {
                            match self.events.try_send(fatal_event) {
                                Ok(()) => {
                                    queued = true;
                                    break;
                                }
                                Err(TrySendError::Full(ev)) => {
                                    fatal_event = ev;
                                    std::thread::sleep(Duration::from_millis(1));
                                }
                                Err(TrySendError::Disconnected(_)) => break,
                            }
                        }
                    }
                    _ => unreachable!("only handshake messages and fatal errors are batched"),
                },
                Err(TrySendError::Disconnected(Event::Data(event))) => {
                    if matches!(event, DataEvent::HandshakeMessage { .. }) {
                        self.shared.handshake_taken();
                    }
                }
                Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => unreachable!(),
            }
        }
        for (peer, fold) in self.received.drain() {
            let event = DataEvent::Received {
                peer,
                last: fold.last,
                first_data: fold.first_data,
                more_data: fold.more_data,
                confirmed: fold.flag,
            };
            if self.events.try_send(Event::Data(event)).is_ok() {
                queued = true;
            }
        }
        for (peer, fold) in self.sent.drain() {
            let event = DataEvent::Sent {
                peer,
                last: fold.last,
                first_data: fold.first_data,
                sent: fold.flag,
            };
            if self.events.try_send(Event::Data(event)).is_ok() {
                queued = true;
            }
        }
        self.held_since = None;
        if queued {
            self.waker.wake();
        }
        queued
    }

    /// Hands events over when they cannot wait: at once when anything but
    /// folded activity is queued, else once the oldest held-back activity is
    /// [`ACTIVITY_INTERVAL`] old. Returns whether anything was queued.
    pub(super) fn flush_due(&mut self, now: Instant) -> bool {
        let due = !self.pending.is_empty()
            || self
                .held_since
                .is_some_and(|since| now.saturating_duration_since(since) >= ACTIVITY_INTERVAL);
        due && self.flush()
    }

    /// How long the thread may sleep before held-back activity falls due, in
    /// milliseconds for `epoll_wait`: `-1` when nothing is held back.
    pub(super) fn wait_timeout_ms(&self, now: Instant) -> libc::c_int {
        let Some(since) = self.held_since else {
            return -1;
        };
        let left = ACTIVITY_INTERVAL.saturating_sub(now.saturating_duration_since(since));
        // Rounded up: a wait cut short to zero would spin.
        left.as_micros().div_ceil(1000) as libc::c_int
    }

    /// The socket families that failed permanently since the last call.
    pub(super) fn take_failed(&mut self) -> Vec<IpFamily> {
        std::mem::take(&mut self.failed)
    }

    /// The socket families that failed transiently (`ENOBUFS`/`ENOMEM`) since
    /// the last call.
    pub(super) fn take_transient(&mut self) -> Vec<IpFamily> {
        std::mem::take(&mut self.transient)
    }

    /// The socket families (`[V4, V6]`) that observed a successful receive
    /// since the last call.
    pub(super) fn take_ok_families(&mut self) -> [bool; 2] {
        std::mem::take(&mut self.ok_families)
    }

    /// Reports a failure that ends the device.
    pub(super) fn report_fatal(&mut self) {
        self.pending.push(DataEvent::Fatal);
        self.fatal = true;
    }

    /// Whether this worker reported a failure that ends the device; it has
    /// nothing left to do and stops.
    pub(super) fn failed_for_good(&self) -> bool {
        self.fatal
    }
}

impl Drop for WorkerSink {
    /// Release counts for handshake messages never handed over.
    fn drop(&mut self) {
        for event in &self.pending {
            if matches!(event, DataEvent::HandshakeMessage { .. }) {
                self.shared.handshake_taken();
            }
        }
    }
}

impl Sink for WorkerSink {
    fn current_snapshot(&mut self) -> Arc<Snapshot> {
        self.sync_cached_snapshot();
        Arc::clone(&self.cached_snapshot)
    }

    fn newer_snapshot(&mut self, current: &Arc<Snapshot>) -> Option<Arc<Snapshot>> {
        if !self.sync_cached_snapshot() && Arc::ptr_eq(&self.cached_snapshot, current) {
            return None;
        }
        (!Arc::ptr_eq(&self.cached_snapshot, current)).then(|| Arc::clone(&self.cached_snapshot))
    }

    fn handshake_message(
        &mut self,
        msg_type: u32,
        message: &[u8],
        wire_len: usize,
        endpoint: Endpoint,
        now: Instant,
    ) {
        if !self.handshake_precheck(msg_type, message) {
            return;
        }
        // Bounded, as Go's handshake queue is: a flood the control thread
        // cannot keep up with is dropped here, before anything is copied.
        if !self.shared.admit_handshake() {
            return;
        }
        self.pending.push(DataEvent::HandshakeMessage {
            msg_type,
            packet: message.to_vec(),
            wire_len,
            endpoint,
            now,
        });
    }

    fn keypair_confirmed(&mut self, peer: &Peer, unix_nanos: i64) {
        if self
            .shared
            .request_action(peer, PeerAction::KeypairConfirmed(unix_nanos))
        {
            self.waker.wake();
        }
    }

    fn transport_received(&mut self, peer: &PublicKey, now: Instant, data: bool, _confirmed: bool) {
        // Confirmation already requested a drain independently of this report.
        self.received.insert(peer, now, data, false);
        self.held_since.get_or_insert(now);
    }

    fn receive_failed(&mut self, family: IpFamily, failure: RecvFailure) {
        // Same split as the device's own loop: a dead descriptor (or a device
        // already closing) ends the device; transient ENOBUFS/ENOMEM triggers
        // backoff; any other error stops polling that family.
        if failure == RecvFailure::FatalFd || self.shared.state() == DeviceState::Closed {
            self.report_fatal();
            return;
        }
        let idx = match family {
            IpFamily::V4 => 0,
            IpFamily::V6 => 1,
        };
        match failure {
            RecvFailure::Transient => {
                self.ok_families[idx] = false;
                if !self.failed.contains(&family) && !self.transient.contains(&family) {
                    self.transient.push(family);
                }
            }
            RecvFailure::PermanentFamily => {
                self.ok_families[idx] = false;
                self.transient.retain(|&f| f != family);
                if !self.failed.contains(&family) {
                    self.failed.push(family);
                }
            }
            RecvFailure::FatalFd => unreachable!(),
        }
    }

    fn receive_ok(&mut self, family: IpFamily) {
        let idx = match family {
            IpFamily::V4 => 0,
            IpFamily::V6 => 1,
        };
        self.ok_families[idx] = true;
        self.transient.retain(|&f| f != family);
    }

    fn closing(&self) -> bool {
        self.shared.state() == DeviceState::Closed || self.shared.stopping()
    }

    fn closed(&self) -> bool {
        self.shared.state() == DeviceState::Closed
    }

    fn device_up(&self) -> bool {
        self.shared.state() == DeviceState::Up
    }

    fn handshake_needed(&mut self, peer: &Peer) {
        // Avoid contending on the shared queue for every packet of a burst.
        if peer.claim_handshake_needed()
            && self
                .shared
                .request_action(peer, PeerAction::HandshakeNeeded)
        {
            self.waker.wake();
        }
    }

    fn transport_sent(&mut self, peer: &PublicKey, now: Instant, data: bool, sent: bool) {
        self.sent.insert(peer, now, data, sent);
        self.held_since.get_or_insert(now);
    }

    fn tun_split(&mut self, segments: usize) {
        self.shared.note_split(segments, self.logger);
    }

    fn tun_split_failed(&mut self) {
        self.shared.note_split_failed();
    }

    fn tun_read_failed(&mut self) {
        self.report_fatal();
    }

    #[cfg(test)]
    fn record_tun_write(&mut self, data: &[u8]) {
        self.tun_writes.push(data.to_vec());
    }
}

impl Device {
    /// Run required work even when no ordinary event was admitted. Recheck
    /// the staged queue and key because either can change before this turn.
    pub(super) fn process_peer_actions(&mut self) -> bool {
        let (actions, more) = self.data.take_actions();
        for (key, action) in actions {
            let Some(peer) = self.peer_handle(&key) else {
                continue;
            };
            peer.clear_handshake_needed();
            if !self.is_up() || !peer.is_running() {
                continue;
            }
            if let PeerAction::KeypairConfirmed(at) = action {
                self.keypair_confirmed(&peer, at);
            }
            if peer.staged_is_empty_fast() {
                continue;
            }
            let expire = self.params().keychain_expire_time();
            if peer
                .keypairs()
                .current()
                .is_some_and(|kp| !kp.is_expired_for_sending(expire, Instant::now()))
            {
                self.send_staged_packets(&key);
            } else {
                self.send_handshake_initiation(&key, false);
            }
        }
        more
    }

    /// Applies what a data thread reported: the worker-thread half of the
    /// device's own [`Sink`], through the same functions.
    pub(super) fn apply_data_event(&mut self, event: DataEvent) {
        // Every handshake message handed over was counted; it leaves the count
        // here, whatever becomes of it, and those still waiting behind it are
        // the backlog the load check reads, as Go reads the length of its
        // handshake queue.
        if matches!(event, DataEvent::HandshakeMessage { .. }) {
            self.handshake_backlog = self.data.handshake_taken();
        }
        if let DataEvent::HandshakeNeeded { peer } = &event {
            if let Some(p) = self.peers.get(peer) {
                p.clear_handshake_needed();
            }
        }
        // Reports from threads that a `down` just stopped can arrive after it.
        // The inline path does nothing while the device is down, so neither
        // does this, except for a failure that has to close the device.
        if !self.is_up() && !matches!(event, DataEvent::Fatal) {
            return;
        }
        match event {
            DataEvent::HandshakeMessage {
                msg_type,
                packet,
                wire_len,
                endpoint,
                now,
            } => self.handle_handshake_message(msg_type, &packet, wire_len, endpoint, now),
            DataEvent::KeypairConfirmed {
                peer,
                removed,
                unix_nanos,
            } => {
                for index in removed {
                    self.index_table.delete(index);
                }
                self.timers_handshake_complete(&peer, unix_nanos);
            }
            DataEvent::Received {
                peer,
                last,
                first_data,
                more_data,
                confirmed,
            } => self.after_transport_received(&peer, last, first_data, more_data, confirmed, true),
            DataEvent::Sent {
                peer,
                last,
                first_data,
                sent,
            } => self.after_transport_sent(&peer, last, first_data, sent, true),
            DataEvent::HandshakeNeeded { peer } => self.send_handshake_initiation(&peer, false),
            DataEvent::Fatal => self.close(),
        }
    }

    /// Hands the data threads the current routing view if it moved since the
    /// last hand-over. Nothing to do while the data path runs inline.
    pub(crate) fn publish_snapshot(&mut self) {
        if self.threads.is_none() && self.workers <= 1 {
            return;
        }
        let snapshot = self.snapshot();
        if self
            .published
            .as_ref()
            .is_some_and(|last| Arc::ptr_eq(last, &snapshot))
        {
            return;
        }
        self.data.publish(Arc::clone(&snapshot));
        self.published = Some(snapshot);
    }
}

/// A thread's own epoll set over a few descriptors, level-triggered.
struct Poller {
    fd: RawFd,
}

impl Poller {
    fn new(fds: &[RawFd]) -> io::Result<Poller> {
        let poller = Poller {
            fd: epoll_create1()?,
        };
        for &fd in fds {
            epoll_add(poller.fd, fd)?;
        }
        Ok(poller)
    }

    /// Waits up to `timeout_ms` (-1: as long as it takes) for something to be
    /// readable and returns how many entries of `ready` were filled. An
    /// interrupted wait is simply retried.
    fn wait(&self, ready: &mut [libc::epoll_event], timeout_ms: libc::c_int) -> io::Result<usize> {
        loop {
            // SAFETY: `fd` is an open epoll descriptor and `ready` a valid
            // output array of the length passed.
            let count = unsafe {
                libc::epoll_wait(
                    self.fd,
                    ready.as_mut_ptr(),
                    ready.len() as libc::c_int,
                    timeout_ms,
                )
            };
            if count >= 0 {
                return Ok(count as usize);
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }

    fn add(&self, fd: RawFd) {
        epoll_add_ignore(self.fd, fd);
    }

    fn remove(&self, fd: RawFd) {
        epoll_del_ignore(self.fd, fd);
    }
}

fn min_wait_timeout_ms(a: libc::c_int, b: libc::c_int) -> libc::c_int {
    if a < 0 {
        b
    } else if b < 0 {
        a
    } else {
        a.min(b)
    }
}

impl Drop for Poller {
    fn drop(&mut self) {
        close_raw(self.fd);
    }
}

/// Whether `stop_fd` is among the ready descriptors.
fn stop_requested(ready: &[libc::epoll_event], stop_fd: RawFd) -> bool {
    // Read by value: the struct is packed on some targets, so its fields
    // cannot be borrowed.
    ready.iter().any(|slot| slot.u64 as RawFd == stop_fd)
}

/// Signals an eventfd by writing `1`; ignores saturation (`EAGAIN`).
fn write_eventfd(fd: RawFd) {
    if fd < 0 {
        return;
    }
    let one: u64 = 1;
    // SAFETY: `fd` is an open eventfd owned by the caller and `one` is a valid
    // 8-byte buffer.
    unsafe {
        libc::write(
            fd,
            &one as *const u64 as *const libc::c_void,
            std::mem::size_of::<u64>(),
        );
    }
}

/// Drains every peer whose staged queue the control thread asked `awg-tun` to
/// flush, through `awg-tun`'s single ordered [`Pipeline`].
fn drain_staged_peers(sink: &mut WorkerSink, pipeline: &mut Pipeline, io: TxIo<'_>) {
    let peers = sink.shared.take_staged_drains();
    if peers.is_empty() {
        return;
    }
    let snapshot = sink.current_snapshot();
    for peer in peers {
        // Clear before draining so a concurrent wakeup from the control thread
        // re-enqueues the peer instead of being lost.
        peer.clear_staged_drain();
        send_staged(sink, pipeline, &snapshot, io, &peer.public_key());
    }
}

/// The TUN thread: reads the TUN and drains control-thread staged wakeups until
/// told to stop, sealing on the pool behind a single ordered [`Pipeline`].
fn run_tx(
    mut sink: WorkerSink,
    poller: Poller,
    pool: Arc<Pool>,
    tun: Option<Arc<Tun>>,
    bind: Option<Arc<UdpBind>>,
    stop_fd: RawFd,
    wake_fd: RawFd,
) {
    // `RoutineReadFromTUN` (`send.go:297-304`).
    let _routine = super::device::Routine::start(sink.logger, "TUN reader", None);
    let tun_fd = tun.as_ref().map_or(-1, |t| t.fd());
    let io = TxIo {
        tun: tun.as_deref(),
        bind: bind.as_deref(),
        logger: sink.logger,
    };
    let mut pipeline = Pipeline::new(pool);
    let mut buffer = vec![0u8; MAX_MESSAGE_SIZE];
    let mut ready = [libc::epoll_event { events: 0, u64: 0 }; 3];
    loop {
        // With containers still sealing, only look: if there is nothing to
        // read, finishing them is the thing to do, not sleeping on them.
        // Otherwise sleep no longer than held-back activity may wait.
        let timeout = if pipeline.is_empty() {
            sink.wait_timeout_ms(Instant::now())
        } else {
            0
        };
        let count = match poller.wait(&mut ready, timeout) {
            Ok(count) => count,
            Err(err) => {
                sink.logger
                    .errorf(format_args!("TUN thread cannot wait for packets: {err}"));
                sink.report_fatal();
                sink.flush();
                return;
            }
        };
        if stop_requested(&ready[..count], stop_fd) || sink.closing() {
            // What is sealing already still leaves, in order.
            pipeline.send_all(&mut sink, io);
            sink.flush();
            return;
        }
        let woke_staged = ready[..count]
            .iter()
            .any(|slot| slot.u64 as RawFd == wake_fd);
        let tun_ready = tun_fd >= 0
            && ready[..count]
                .iter()
                .any(|slot| slot.u64 as RawFd == tun_fd);
        if woke_staged {
            drain_eventfd(wake_fd);
            drain_staged_peers(&mut sink, &mut pipeline, io);
        }
        let dry = if tun_ready {
            read_tun_batch(&mut sink, &mut pipeline, io, &mut buffer)
        } else {
            true
        };
        // The read is over, and with it the batch it was filling.
        pipeline.close_batch();
        if dry {
            // The TUN is dry: nothing will come along to push the rest out.
            pipeline.send_all(&mut sink, io);
        } else {
            pipeline.send_ready(&mut sink, io);
        }
        sink.flush_due(Instant::now());
        if sink.failed_for_good() {
            return;
        }
    }
}

/// The socket thread: receives, has the pool open the transport messages and
/// hands each batch on to the TUN writer, until told to stop.
fn run_rx(
    mut sink: WorkerSink,
    poller: Poller,
    pool: Arc<Pool>,
    bind: Arc<UdpBind>,
    line: Arc<RxLine>,
    stop_fd: RawFd,
) {
    line.set_reader(std::thread::current());
    // However this thread ends, dropping its end closes the line, which stops
    // the writer.
    let mut reader = RxReader::new(pool, line);
    let logger = sink.logger;
    // Go runs one `RoutineReceiveIncoming` per address family
    // (`receive.go:75-87`); this thread reads both, and each family's routine
    // lines mark when it starts and stops being read.
    let routine = |name| Some(super::device::Routine::start(logger, name, None));
    let mut incoming = [
        if bind.has_v4() {
            routine("receive incoming v4")
        } else {
            None
        },
        if bind.has_v6() {
            routine("receive incoming v6")
        } else {
            None
        },
    ];
    let mut rx_retry = RxBackoffState::new();
    let mut ready = [libc::epoll_event { events: 0, u64: 0 }; 3];
    loop {
        let now = Instant::now();
        let timeout = min_wait_timeout_ms(sink.wait_timeout_ms(now), rx_retry.wait_timeout_ms(now));
        let count = match poller.wait(&mut ready, timeout) {
            Ok(count) => count,
            Err(err) => {
                sink.logger
                    .errorf(format_args!("Socket thread cannot wait for packets: {err}"));
                sink.report_fatal();
                sink.flush();
                return;
            }
        };
        if stop_requested(&ready[..count], stop_fd) || sink.closing() {
            sink.flush();
            return;
        }
        let now = Instant::now();
        for family in rx_retry.take_due(now) {
            let (idx, fd) = match family {
                IpFamily::V4 => (0, bind.fd4()),
                IpFamily::V6 => (1, bind.fd6()),
            };
            if incoming[idx].is_some() && fd >= 0 {
                poller.add(fd);
            }
        }
        for slot in &ready[..count] {
            if sink.closing() {
                sink.flush();
                return;
            }
            let fd = slot.u64 as RawFd;
            let family = if fd == bind.fd4() {
                IpFamily::V4
            } else if fd == bind.fd6() {
                IpFamily::V6
            } else {
                continue;
            };
            recv_pipelined(&mut sink, &mut reader, &bind, logger, family);
        }
        let ok_families = sink.take_ok_families();
        if ok_families[0] {
            rx_retry.mark_ok(IpFamily::V4);
        }
        if ok_families[1] {
            rx_retry.mark_ok(IpFamily::V6);
        }
        let now = Instant::now();
        for family in sink.take_transient() {
            let fd = match family {
                IpFamily::V4 => bind.fd4(),
                IpFamily::V6 => bind.fd6(),
            };
            poller.remove(fd);
            rx_retry.pause(family, now);
        }
        for family in sink.take_failed() {
            poller.remove(match family {
                IpFamily::V4 => bind.fd4(),
                IpFamily::V6 => bind.fd6(),
            });
            rx_retry.clear(family);
            // That family is no longer read: its routine stops.
            match family {
                IpFamily::V4 => incoming[0] = None,
                IpFamily::V6 => incoming[1] = None,
            }
        }
        sink.flush_due(now);
        if sink.failed_for_good() {
            sink.flush();
            return;
        }
    }
}

/// How long the TUN writer still waits, once the socket thread is gone, for
/// what it was handed; bounds shutdown/rebind delay if a crypto job stalls.
const WRITER_CLOSE_LIMIT: Duration = Duration::from_secs(2);

/// Maximum number of dataplane worker threads allowed by [`Device::set_workers`].
pub const MAX_WORKERS: usize = 64;

/// The TUN writer: finishes what the socket thread hands over, in arrival
/// order, and writes it to the TUN (`RoutineSequentialReceiver`). Once the
/// socket thread goes, it finishes what it was handed and stops; it returns
/// its sink, which the tests look into.
fn run_rx_writer(mut sink: WorkerSink, mut writer: RxWriter, tun: Option<Arc<Tun>>) -> WorkerSink {
    // Go's per-peer `RoutineSequentialReceiver` writes to the TUN
    // (`receive.go:479-488`); here one thread writes for every peer.
    let _routine = super::device::Routine::start(sink.logger, "TUN writer", None);
    let io = RxIo {
        tun: tun.as_deref(),
        logger: sink.logger,
        wait_on_tun_wouldblock: true,
    };
    loop {
        if writer.finish_ready(&mut sink, io) {
            sink.flush_due(Instant::now());
            continue;
        }
        if writer.closed() {
            writer.finish_all(&mut sink, io, Instant::now() + WRITER_CLOSE_LIMIT);
            break;
        }
        if writer.help() {
            continue;
        }
        // Nothing to finish: write out the held run, then sleep until a job is
        // through, a batch comes in or held-back activity falls due.
        writer.flush_run(&mut sink, io);
        sink.flush_due(Instant::now());
        if writer.ask_for_wake_up() {
            let limit = match sink.wait_timeout_ms(Instant::now()) {
                -1 => RX_PARK_LIMIT,
                ms => Duration::from_millis(ms as u64).min(RX_PARK_LIMIT),
            };
            std::thread::park_timeout(limit);
        }
        writer.woke_up();
    }
    writer.flush_run(&mut sink, io);
    sink.flush();
    sink
}

/// The running data threads and the eventfds that control them.
pub(super) struct DataThreads {
    stop_fd: RawFd,
    /// Eventfd polled by `awg-tun` to drain staged queues on control-thread
    /// wakeups (`-1` when no `awg-tun` thread was spawned).
    tx_wake_fd: RawFd,
    handles: Vec<JoinHandle<()>>,
    /// The crypto threads the data threads share.
    pool: Option<Arc<Pool>>,
    shared: Arc<DataShared>,
}

impl DataThreads {
    /// Tells every thread to stop, waits until each has, and releases the
    /// control descriptors.
    fn stop(mut self, logger: Logger) {
        self.stop_inner(Some(logger));
    }

    fn stop_inner(&mut self, logger: Option<Logger>) {
        if self.stop_fd < 0 {
            return;
        }
        self.shared.set_stopping(true);
        write_eventfd(self.stop_fd);
        for handle in self.handles.drain(..) {
            if handle.join().is_err() {
                if let Some(logger) = logger {
                    logger.errorf(format_args!("A data thread panicked"));
                }
            }
        }
        // Nothing submits to the pool any more; let its threads go too.
        if let Some(pool) = self.pool.take() {
            if pool.shutdown() > 0 {
                if let Some(logger) = logger {
                    logger.errorf(format_args!("A crypto pool thread panicked"));
                }
            }
        }
        close_raw(self.stop_fd);
        self.stop_fd = -1;
        close_raw(self.tx_wake_fd);
        self.tx_wake_fd = -1;
        self.shared.set_stopping(false);
    }
}

impl Drop for DataThreads {
    fn drop(&mut self) {
        self.stop_inner(None);
    }
}

impl Device {
    /// Sets how many threads run the data path, clamped to `1..=MAX_WORKERS`;
    /// 1 keeps it inline on the device's own thread. It applies from the next
    /// time the loop takes the device's descriptors (at `run`, `up` or a socket
    /// change).
    pub fn set_workers(&mut self, workers: usize) {
        self.workers = workers.clamp(1, MAX_WORKERS);
    }

    /// Starts the data threads if they should run and do not yet: threads are
    /// configured, the loop runs and the device is up. When a thread cannot be
    /// started, the data path falls back to running inline, for good.
    pub(super) fn start_data_threads(&mut self) {
        if self.threads.is_some() || self.workers <= 1 || self.poll_fd < 0 || !self.is_up() {
            return;
        }
        // The threads look everything up in the published view, so it has to
        // be current before the first of them runs.
        self.publish_snapshot();
        match self.spawn_data_threads() {
            Ok(threads) => {
                self.logger.verbosef(format_args!(
                    "Data path running on {} threads, crypto on {}",
                    threads.handles.len(),
                    threads.pool.as_ref().map_or(0, |pool| pool.size())
                ));
                self.threads = Some(threads);
            }
            Err(err) => {
                self.logger.errorf(format_args!(
                    "Failed to start the data threads, running the data path inline: {err}"
                ));
                self.workers = 1;
                self.data.clear_staged_drains();
            }
        }
    }

    /// Stops the data threads, if any run, and waits until they have let go
    /// of the TUN and the sockets.
    pub(super) fn stop_data_threads(&mut self) {
        if let Some(threads) = self.threads.take() {
            threads.stop(self.logger);
        }
    }

    fn spawn_data_threads(&self) -> io::Result<DataThreads> {
        let mut threads = DataThreads {
            stop_fd: eventfd_create()?,
            tx_wake_fd: -1,
            handles: Vec::new(),
            pool: None,
            shared: Arc::clone(&self.data),
        };
        match self.spawn_into(&mut threads) {
            Ok(()) => Ok(threads),
            Err(err) => {
                threads.stop(self.logger);
                Err(err)
            }
        }
    }

    /// Wakes `awg-tun` to drain `peer_key`'s staged queue through its single
    /// ordered `Pipeline`, avoiding concurrent `Inline` vs `Pipeline` TX races.
    /// Returns `true` when `awg-tun` owns staged draining, or `false` when the
    /// caller should drain inline.
    pub(super) fn wake_tx_for_staged(&mut self, peer_key: &PublicKey) -> bool {
        let Some(tx_wake_fd) = self
            .threads
            .as_ref()
            .map(|threads| threads.tx_wake_fd)
            .filter(|&fd| fd >= 0)
        else {
            return false;
        };
        let Some(peer) = self.peers.get(peer_key).cloned() else {
            return true;
        };
        self.publish_snapshot();
        if self.data.queue_staged_drain(peer) {
            write_eventfd(tx_wake_fd);
        }
        true
    }

    /// A thread reading the TUN; for the sockets, a thread reading them and one
    /// writing what they bring to the TUN; whichever exist, all doing their
    /// crypto on one pool of `workers` threads.
    fn spawn_into(&self, threads: &mut DataThreads) -> io::Result<()> {
        let stop_fd = threads.stop_fd;
        let pool = Arc::new(Pool::with_logger(self.workers, self.logger)?);
        threads.pool = Some(Arc::clone(&pool));
        if let Some(tun) = self.tun.clone() {
            let tx_wake_fd = eventfd_create()?;
            threads.tx_wake_fd = tx_wake_fd;
            if self.data.has_staged_drains() {
                write_eventfd(tx_wake_fd);
            }
            let pool = Arc::clone(&pool);
            let poller = Poller::new(&[tun.fd(), stop_fd, tx_wake_fd])?;
            let sink = self.worker_sink()?;
            let bind = self.bind.clone();
            let handle = std::thread::Builder::new()
                .name("awg-tun".to_string())
                .spawn(move || run_tx(sink, poller, pool, Some(tun), bind, stop_fd, tx_wake_fd))?;
            threads.handles.push(handle);
        }
        if let Some(bind) = self.bind.clone() {
            let mut fds = Vec::with_capacity(3);
            if bind.has_v4() {
                fds.push(bind.fd4());
            }
            if bind.has_v6() {
                fds.push(bind.fd6());
            }
            fds.push(stop_fd);
            let poller = Poller::new(&fds)?;
            let reader_sink = self.worker_sink()?;
            let writer_sink = self.worker_sink()?;
            // The TUN writer first: the socket thread wakes it from its very
            // first batch on.
            let line = RxLine::new();
            let writer = RxWriter::new(Arc::clone(&pool), Arc::clone(&line));
            let tun = self.tun.clone();
            let handle = std::thread::Builder::new()
                .name("awg-tun-write".to_string())
                .spawn(move || {
                    run_rx_writer(writer_sink, writer, tun);
                })?;
            line.set_writer(handle.thread().clone());
            threads.handles.push(handle);
            let pool = Arc::clone(&pool);
            let reader_line = Arc::clone(&line);
            let spawned = std::thread::Builder::new()
                .name("awg-udp".to_string())
                .spawn(move || run_rx(reader_sink, poller, pool, bind, reader_line, stop_fd));
            match spawned {
                Ok(handle) => threads.handles.push(handle),
                Err(err) => {
                    // Without the socket thread nothing would stop the writer.
                    line.close();
                    return Err(err);
                }
            }
        }
        Ok(())
    }

    fn worker_sink(&self) -> io::Result<WorkerSink> {
        Ok(WorkerSink::new(
            Arc::clone(&self.data),
            self.event_sender(),
            Waker::duplicate(self.wake_fd)?,
            self.logger,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    use crate::conn::RecvBatch;
    use crate::crypto::PrivateKey;
    use crate::device::allowedips::IpPrefix;
    use crate::device::queue::{event_channel, EventQueue};
    use crate::device::receive::{end_drain, recv_batched, RxScratch};
    use crate::device::timers::TimerKind;

    fn key(byte: u8) -> PublicKey {
        PublicKey::from_bytes([byte; 32])
    }

    fn sink_with_queue() -> (WorkerSink, EventQueue) {
        let (tx, rx) = event_channel();
        let sink = WorkerSink::new(
            Arc::new(DataShared::new()),
            tx,
            Waker::none(),
            Logger::new(),
        );
        (sink, EventQueue::new(rx))
    }

    fn drained(queue: &mut EventQueue) -> Vec<DataEvent> {
        queue.drain_batch();
        let mut events = Vec::new();
        while let Some(event) = queue.pop() {
            match event {
                Event::Data(event) => events.push(event),
                _ => panic!("a worker only queues data events"),
            }
        }
        events
    }

    /// N per-packet calls become one event per peer and direction that leaves
    /// the timers where the N calls would.
    #[test]
    fn a_batch_of_transport_calls_folds_into_one_event_per_peer_and_direction() {
        let (mut sink, mut queue) = sink_with_queue();
        let (a, b) = (key(1), key(2));
        let t0 = Instant::now();
        let at = |ms: u64| t0 + Duration::from_millis(ms);

        sink.transport_received(&a, at(0), false, false);
        sink.transport_received(&b, at(1), true, false);
        sink.transport_received(&a, at(2), true, false);
        sink.transport_received(&a, at(3), true, true);
        sink.transport_sent(&a, at(4), true, false);
        sink.transport_sent(&a, at(5), false, true);
        assert!(sink.flush());

        let events = drained(&mut queue);
        assert_eq!(events.len(), 3);
        match &events[0] {
            DataEvent::Received {
                peer,
                last,
                first_data,
                more_data,
                confirmed,
            } => {
                assert_eq!(*peer, a);
                assert_eq!(*last, at(3), "keepalives restart from the last packet");
                assert_eq!(
                    *first_data,
                    Some(at(2)),
                    "the data timer from the first data"
                );
                assert!(*more_data, "a second data packet was seen");
                assert!(!*confirmed, "confirmation travels separately");
            }
            _ => panic!("expected the folded receive for the first peer"),
        }
        match &events[1] {
            DataEvent::Received {
                peer,
                first_data,
                more_data,
                confirmed,
                ..
            } => {
                assert_eq!(*peer, b);
                assert_eq!(*first_data, Some(at(1)));
                assert!(!*more_data);
                assert!(!*confirmed);
            }
            _ => panic!("expected the folded receive for the second peer"),
        }
        match &events[2] {
            DataEvent::Sent {
                peer,
                last,
                first_data,
                sent,
            } => {
                assert_eq!(*peer, a);
                assert_eq!(*last, at(5));
                assert_eq!(*first_data, Some(at(4)));
                assert!(*sent, "one batch went out whole");
            }
            _ => panic!("expected the folded send"),
        }

        assert!(!sink.flush(), "a flush empties the batch");
        assert!(drained(&mut queue).is_empty());
    }

    #[test]
    fn events_keep_their_order_ahead_of_the_folded_activity() {
        let (mut sink, mut queue) = sink_with_queue();
        let a = key(1);
        let now = Instant::now();

        sink.transport_received(&a, now, true, true);
        sink.handshake_message(
            1,
            &[1, 2, 3],
            3,
            Endpoint::parse("127.0.0.1:1").unwrap(),
            now,
        );
        sink.tun_read_failed();
        assert!(sink.flush());

        let events = drained(&mut queue);
        assert_eq!(events.len(), 3);
        assert!(matches!(
            &events[0],
            DataEvent::HandshakeMessage { msg_type: 1, packet, .. } if packet.as_slice() == [1, 2, 3]
        ));
        assert!(matches!(&events[1], DataEvent::Fatal));
        assert!(matches!(
            &events[2],
            DataEvent::Received { peer, confirmed: false, .. } if *peer == a
        ));
    }

    /// Folded activity waits up to [`ACTIVITY_INTERVAL`], so the control
    /// thread is not woken per batch; anything else leaves at once and takes
    /// the held-back activity with it.
    #[test]
    fn activity_waits_until_due_and_anything_else_goes_at_once() {
        let (mut sink, mut queue) = sink_with_queue();
        let a = key(1);
        let t0 = Instant::now();

        assert_eq!(
            sink.wait_timeout_ms(t0),
            -1,
            "nothing held back: sleep freely"
        );
        sink.transport_received(&a, t0, true, false);
        sink.transport_sent(&a, t0, true, true);
        assert!(!sink.flush_due(t0), "activity alone waits");
        assert!(drained(&mut queue).is_empty());
        assert_eq!(sink.wait_timeout_ms(t0), 1);
        assert_eq!(sink.wait_timeout_ms(t0 + ACTIVITY_INTERVAL), 0, "due now");
        assert!(sink.flush_due(t0 + ACTIVITY_INTERVAL));
        assert_eq!(drained(&mut queue).len(), 2);
        assert_eq!(sink.wait_timeout_ms(t0), -1, "a flush ends the hold");

        sink.transport_received(&a, t0, true, false);
        sink.handshake_message(
            1,
            &[1, 2, 3],
            3,
            Endpoint::parse("127.0.0.1:1").unwrap(),
            t0,
        );
        assert!(sink.flush_due(t0), "a handshake message cannot wait");
        let events = drained(&mut queue);
        assert_eq!(events.len(), 2);
        assert!(matches!(&events[0], DataEvent::HandshakeMessage { .. }));
        assert!(matches!(&events[1], DataEvent::Received { peer, .. } if *peer == a));
    }

    #[test]
    fn a_socket_error_stops_polling_that_family_and_a_dead_descriptor_closes() {
        let (mut sink, mut queue) = sink_with_queue();

        sink.receive_failed(IpFamily::V6, RecvFailure::PermanentFamily);
        sink.receive_failed(IpFamily::V6, RecvFailure::PermanentFamily);
        assert_eq!(sink.take_failed(), vec![IpFamily::V6]);
        assert!(!sink.flush(), "a permanent error is handled on the worker");

        sink.receive_failed(IpFamily::V4, RecvFailure::Transient);
        sink.receive_failed(IpFamily::V4, RecvFailure::Transient);
        assert_eq!(sink.take_transient(), vec![IpFamily::V4]);
        assert!(!sink.flush(), "a transient error is handled on the worker");

        sink.receive_failed(IpFamily::V4, RecvFailure::FatalFd);
        assert!(sink.flush());
        assert!(matches!(drained(&mut queue).as_slice(), [DataEvent::Fatal]));
        assert!(sink.take_failed().is_empty());
    }

    #[test]
    fn workers_see_every_state_change_and_a_stop_request() {
        let mut device = Device::new(None, None, Logger::new());
        let (tx, _rx) = event_channel();
        let sink = WorkerSink::new(Arc::clone(&device.data), tx, Waker::none(), Logger::new());
        assert!(!sink.device_up() && !sink.closing());

        device.up().unwrap();
        assert!(sink.device_up() && !sink.closing());

        device.data.set_stopping(true);
        assert!(sink.closing(), "a stop request ends a batch early");
        device.data.set_stopping(false);

        device.down().unwrap();
        assert!(!sink.device_up() && !sink.closing());

        device.close();
        assert!(!sink.device_up() && sink.closing());
    }

    /// A segmented TUN read is a notice, not an error: one line at the verbose
    /// level the first time a read carries several segments, and nothing at
    /// the default (error) level.
    #[test]
    fn the_first_segmented_read_is_a_verbose_notice_logged_once() {
        use crate::device::device::{log_capture, LogLevel};

        let quiet = log_capture::capture(|| {
            DataShared::new().note_split(3, Logger::with_level(LogLevel::Error, ""));
        });
        assert!(quiet.is_empty(), "logged at the default level: {quiet:?}");

        let shared = DataShared::new();
        let lines = log_capture::capture(|| {
            shared.note_split(1, Logger::verbose());
            shared.note_split(3, Logger::verbose());
            shared.note_split(5, Logger::verbose());
        });
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0].0, LogLevel::Verbose);
        assert!(
            lines[0].1.ends_with("a read carried 3 segments"),
            "{lines:?}"
        );
        assert_eq!(
            shared.split_stats(),
            (3, 9, 0),
            "every read is still counted"
        );
    }

    /// Each data thread logs Go's routine lines as it starts and as it stops
    /// (`Routine: <name> - started` / `- stopped`), the socket thread one pair
    /// for each address family it reads, as Go runs one receive routine per
    /// family (`receive.go:75-87`).
    #[test]
    fn the_data_threads_log_gos_routine_lines() {
        use crate::device::device::{log_capture, LogLevel};

        let (bind, _) = UdpBind::open(0).unwrap();
        let families: Vec<&str> = [(bind.has_v4(), "v4"), (bind.has_v6(), "v6")]
            .into_iter()
            .filter_map(|(has, family)| has.then_some(family))
            .collect();
        let logger = Logger::with_level(LogLevel::Verbose, "(routine-test) ");
        let mut device = Device::new(None, Some(bind), logger);
        device.set_workers(2);
        device.up().unwrap();
        device.event_sender().send(Event::Close).unwrap();
        let lines = log_capture::capture_prefix("(routine-test) ", || device.run().unwrap());

        let mut routines: Vec<&str> = lines
            .iter()
            .map(|(_, message)| message.as_str())
            .filter(|message| message.starts_with("Routine: "))
            .collect();
        routines.sort_unstable();
        let mut expected = Vec::new();
        for state in ["started", "stopped"] {
            expected.push(format!("Routine: TUN writer - {state}"));
            for family in &families {
                expected.push(format!("Routine: receive incoming {family} - {state}"));
            }
            for worker in 1..=2 {
                expected.push(format!("Routine: crypto worker {worker} - {state}"));
            }
        }
        expected.sort_unstable();
        assert_eq!(routines, expected);
    }

    #[test]
    fn the_view_is_published_only_while_threaded_and_only_when_it_moved() {
        let mut device = Device::new(None, None, Logger::new());
        device.new_peer(key(1)).unwrap();
        let initial = device.data.snapshot();
        device.publish_snapshot();
        assert!(
            Arc::ptr_eq(&initial, &device.data.snapshot()),
            "inline, there is nobody to publish to"
        );

        device.workers = 2;
        device.publish_snapshot();
        let first = device.data.snapshot();
        assert!(first.peer(&key(1)).is_some());
        device.publish_snapshot();
        assert!(
            Arc::ptr_eq(&first, &device.data.snapshot()),
            "an unchanged view is not swapped"
        );

        device.new_peer(key(2)).unwrap();
        device.publish_snapshot();
        assert!(device.data.snapshot().peer(&key(2)).is_some());
    }

    fn loopback(private: PrivateKey) -> Device {
        let (bind, _port) = UdpBind::open(0).unwrap();
        let mut device = Device::new(None, Some(bind), Logger::new());
        device.set_private_key(private);
        device
    }

    fn port(device: &Device) -> u16 {
        device.bind.as_ref().unwrap().port()
    }

    fn configure(device: &mut Device, peer_private: &PrivateKey, port: u16, allowed: &str) {
        let peer = peer_private.public_key();
        device.new_peer(peer).unwrap();
        device.add_allowed_ip(&peer, IpPrefix::from_addr(allowed.parse().unwrap(), 32));
        device
            .lookup_peer(&peer)
            .unwrap()
            .set_endpoint(Endpoint::parse(&format!("127.0.0.1:{port}")).unwrap());
    }

    fn wait_until(mut check: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if check() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        false
    }

    fn data_packet(src: [u8; 4], dst: [u8; 4], length: usize) -> Vec<u8> {
        let mut packet = vec![0u8; length];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(length as u16).to_be_bytes());
        packet[9] = 17;
        packet[12..16].copy_from_slice(&src);
        packet[16..20].copy_from_slice(&dst);
        packet
    }

    /// A receive worker over a device's socket, driven by hand.
    struct WorkerRx {
        sink: WorkerSink,
        bind: Arc<UdpBind>,
        batch: RecvBatch,
        scratch: RxScratch,
    }

    impl WorkerRx {
        /// One worker pass, then the control thread applies what it reported:
        /// the round trip every threaded batch makes.
        fn pass(&mut self, device: &mut Device) {
            device.publish_snapshot();
            let io = RxIo {
                tun: None,
                logger: Logger::new(),
                wait_on_tun_wouldblock: false,
            };
            recv_batched(
                &mut self.sink,
                &self.bind,
                io,
                IpFamily::V4,
                &mut self.batch,
                &mut self.scratch,
            );
            end_drain(&mut self.sink, io, &mut self.scratch);
            self.sink.flush();
            device.process_events();
        }
    }

    /// B's receive path runs as a worker would: its sink only queues events and
    /// B's control thread applies them. The handshake, the keypair
    /// confirmation, the data and the data timer must all come out as they do
    /// with the path inline.
    #[test]
    fn a_worker_driven_receive_path_completes_a_session() {
        let a_private = PrivateKey::from_bytes([1u8; 32]);
        let b_private = PrivateKey::from_bytes([2u8; 32]);
        let a_public = a_private.public_key();
        let b_public = b_private.public_key();

        let mut a = loopback(a_private);
        let mut b = loopback(b_private);
        let (a_port, b_port) = (port(&a), port(&b));
        configure(&mut a, &b_private, b_port, "10.0.0.2");
        configure(&mut b, &a_private, a_port, "10.0.0.1");
        a.up().unwrap();
        b.up().unwrap();

        b.workers = 2;
        let mut rx = WorkerRx {
            sink: WorkerSink::new(
                Arc::clone(&b.data),
                b.event_sender(),
                Waker::none(),
                Logger::new(),
            ),
            bind: b.bind.clone().unwrap(),
            batch: RecvBatch::default(),
            scratch: RxScratch::default(),
        };

        // The initiation reaches B's control thread as an event; B answers.
        a.send_handshake_initiation(&b_public, false);
        assert!(
            wait_until(|| {
                rx.pass(&mut b);
                b.lookup_peer(&a_public)
                    .unwrap()
                    .keypairs()
                    .incoming()
                    .is_some()
            }),
            "B's control thread did not take the initiation"
        );

        // A consumes the response inline and sends its first keepalive.
        assert!(
            wait_until(|| {
                a.recv_from_bind(IpFamily::V4);
                a.lookup_peer(&b_public)
                    .unwrap()
                    .keypairs()
                    .current()
                    .is_some()
            }),
            "A did not derive its keypair"
        );

        // The keepalive confirms B's keypair on the worker; the index clean-up
        // and the handshake-complete timers follow on the control thread.
        assert!(
            wait_until(|| {
                rx.pass(&mut b);
                b.lookup_peer(&a_public)
                    .unwrap()
                    .keypairs()
                    .current()
                    .is_some()
            }),
            "B did not confirm its keypair"
        );

        // Data: decrypted on the worker, and the data timer armed by the
        // control thread from the folded event.
        let before = b.lookup_peer(&a_public).unwrap().rx_bytes();
        a.handle_tun_packet(&data_packet([10, 0, 0, 1], [10, 0, 0, 2], 24));
        assert!(
            wait_until(|| {
                rx.pass(&mut b);
                b.lookup_peer(&a_public).unwrap().rx_bytes() > before
            }),
            "B did not receive the data packet"
        );
        assert_eq!(rx.sink.tun_writes.len(), 1);
        assert_eq!(&rx.sink.tun_writes[0][12..16], &[10, 0, 0, 1]);
        assert!(
            b.timers.is_pending(&a_public, TimerKind::SendKeepalive),
            "the data timer runs on the control thread"
        );
    }

    /// The real thing: B runs its loop with data threads while A stays
    /// inline. B's socket thread takes A's initiation to B's control thread,
    /// which answers; A's data then arrives through the thread, and a close
    /// stops and joins the threads.
    #[test]
    fn a_threaded_device_completes_a_session_and_shuts_down() {
        let a_private = PrivateKey::from_bytes([3u8; 32]);
        let b_private = PrivateKey::from_bytes([4u8; 32]);
        let a_public = a_private.public_key();
        let b_public = b_private.public_key();

        let mut a = loopback(a_private);
        let mut b = loopback(b_private);
        let (a_port, b_port) = (port(&a), port(&b));
        configure(&mut a, &b_private, b_port, "10.0.0.2");
        configure(&mut b, &a_private, a_port, "10.0.0.1");
        a.up().unwrap();
        b.up().unwrap();
        b.set_workers(2);
        let peer_a = b.peer_handle(&a_public).unwrap();
        let control = b.event_sender();
        let running = std::thread::spawn(move || {
            let result = b.run();
            (b, result)
        });

        a.send_handshake_initiation(&b_public, false);
        assert!(
            wait_until(|| {
                a.recv_from_bind(IpFamily::V4);
                a.lookup_peer(&b_public)
                    .unwrap()
                    .keypairs()
                    .current()
                    .is_some()
            }),
            "B did not answer the initiation"
        );
        assert!(
            wait_until(|| peer_a.keypairs().current().is_some()),
            "B did not confirm the keypair"
        );

        let packet = data_packet([10, 0, 0, 1], [10, 0, 0, 2], 24);
        let before = peer_a.rx_bytes();
        a.handle_tun_packet(&packet);
        assert!(
            wait_until(|| peer_a.rx_bytes() > before),
            "B's socket thread did not take the data"
        );

        // The close waits in the queue; the report of the next packet wakes the
        // control thread, which finds it there.
        control.send(Event::Close).unwrap();
        assert!(
            wait_until(|| {
                a.handle_tun_packet(&packet);
                running.is_finished()
            }),
            "B did not shut down"
        );
        let (b, result) = running.join().unwrap();
        result.unwrap();
        assert!(b.is_closed());
        assert!(b.threads.is_none(), "the threads were stopped and joined");
    }

    /// Containers sealed on the pool leave strictly in the order they were
    /// handed over, so the receiver gets every packet, in order.
    #[test]
    fn pipelined_containers_leave_in_the_order_they_were_handed_over() {
        use crate::device::send::send_staged;

        let a_private = PrivateKey::from_bytes([5u8; 32]);
        let b_private = PrivateKey::from_bytes([6u8; 32]);
        let a_public = a_private.public_key();
        let b_public = b_private.public_key();
        let mut a = loopback(a_private);
        let mut b = loopback(b_private);
        let (a_port, b_port) = (port(&a), port(&b));
        configure(&mut a, &b_private, b_port, "10.0.0.2");
        configure(&mut b, &a_private, a_port, "10.0.0.1");
        a.up().unwrap();
        b.up().unwrap();

        // A handshake with both data paths inline.
        a.send_handshake_initiation(&b_public, false);
        assert!(wait_until(|| {
            b.recv_from_bind(IpFamily::V4);
            b.lookup_peer(&a_public)
                .unwrap()
                .keypairs()
                .incoming()
                .is_some()
        }));
        assert!(wait_until(|| {
            a.recv_from_bind(IpFamily::V4);
            a.lookup_peer(&b_public)
                .unwrap()
                .keypairs()
                .current()
                .is_some()
        }));
        assert!(wait_until(|| {
            b.recv_from_bind(IpFamily::V4);
            b.lookup_peer(&a_public)
                .unwrap()
                .keypairs()
                .current()
                .is_some()
        }));
        let written = b.tun_writes.len();

        // Three containers through the pipeline, sealed on three threads.
        let pool = Arc::new(Pool::new(3).unwrap());
        let mut pipeline = Pipeline::new(Arc::clone(&pool));
        let snapshot = a.snapshot();
        let bind = a.bind.clone().unwrap();
        let io = TxIo {
            tun: None,
            bind: Some(&bind),
            logger: Logger::new(),
        };
        let peer = Arc::clone(snapshot.peer(&b_public).unwrap());
        let lengths: Vec<usize> = (0..48).map(|i| 100 + i).collect();
        for chunk in lengths.chunks(16) {
            peer.stage_packets(
                chunk
                    .iter()
                    .map(|&len| data_packet([10, 0, 0, 1], [10, 0, 0, 2], len))
                    .collect(),
            );
            send_staged(&mut a, &mut pipeline, &snapshot, io, &b_public);
        }
        pipeline.send_all(&mut a, io);
        assert!(pipeline.is_empty());

        assert!(
            wait_until(|| {
                b.recv_from_bind(IpFamily::V4);
                b.tun_writes.len() >= written + lengths.len()
            }),
            "B did not get every packet"
        );
        let got: Vec<usize> = b.tun_writes[written..]
            .iter()
            .map(|packet| packet.len())
            .collect();
        assert_eq!(
            got, lengths,
            "packets arrive in the order they were handed over"
        );
    }

    /// Messages are finished in arrival order, however they are opened: every
    /// packet reaches the TUN, in the order it was sent. `jobs` sets the job
    /// size and the inline limit; `None` keeps the defaults, under which these
    /// small batches are opened inline.
    fn check_arrival_order(seeds: (u8, u8), jobs: Option<(usize, usize)>) {
        let (mut a, mut b, _, _) = handshaken_pair(seeds.0, seeds.1);
        let lengths: Vec<usize> = (0..64).map(|i| 100 + i).collect();
        // B receives with its path split as the data threads split it: the
        // socket half here, the TUN writer on its own thread, a pool of three.
        let pool = Arc::new(Pool::new(3).unwrap());
        let mut rx = SplitRx::start(&pool);
        if let Some((job_items, inline_up_to)) = jobs {
            rx.reader.set_jobs(job_items, inline_up_to);
        }
        let bind = b.bind.clone().unwrap();
        for chunk in lengths.chunks(16) {
            for &len in chunk {
                a.handle_tun_packet(&data_packet([10, 0, 0, 1], [10, 0, 0, 2], len));
            }
            recv_pipelined(&mut b, &mut rx.reader, &bind, Logger::new(), IpFamily::V4);
        }
        assert!(
            wait_until(|| {
                recv_pipelined(&mut b, &mut rx.reader, &bind, Logger::new(), IpFamily::V4);
                rx.reader.handed_over() >= lengths.len()
            }),
            "B did not read every packet"
        );
        let got: Vec<usize> = rx.stop().iter().map(|packet| packet.len()).collect();
        assert_eq!(
            got, lengths,
            "packets are finished in the order they arrived"
        );
    }

    #[test]
    fn pipelined_receives_finish_in_arrival_order() {
        check_arrival_order((7, 8), None);
    }

    /// Every batch through the pool in jobs of two: the writer waits on jobs
    /// still being opened and helps with queued ones.
    #[test]
    fn pool_opened_receives_finish_in_arrival_order() {
        check_arrival_order((15, 16), Some((2, 0)));
    }

    /// Batches of up to two messages opened inline, larger ones on the pool.
    #[test]
    fn mixed_receives_finish_in_arrival_order() {
        check_arrival_order((17, 18), Some((2, 2)));
    }

    /// Handshake messages waiting for the control thread are bounded, as Go's
    /// handshake queue is: past the bound they are dropped before anything is
    /// copied; each one the control thread takes makes room again, and a
    /// thread's sink gives back what it never handed over.
    #[test]
    fn handshake_messages_in_flight_are_bounded() {
        let (mut sink, mut queue) = sink_with_queue();
        let shared = Arc::clone(&sink.shared);
        let endpoint = Endpoint::parse("127.0.0.1:1").unwrap();
        let now = Instant::now();
        let count_handshakes = |queue: &mut EventQueue| {
            let mut count = 0;
            loop {
                let events = drained(queue);
                if events.is_empty() {
                    break count;
                }
                count += events
                    .iter()
                    .filter(|event| matches!(event, DataEvent::HandshakeMessage { .. }))
                    .count();
            }
        };
        for _ in 0..QUEUE_HANDSHAKE_SIZE + 10 {
            sink.handshake_message(1, &[1; 148], 148, endpoint.clone(), now);
        }
        sink.flush();
        assert_eq!(count_handshakes(&mut queue), QUEUE_HANDSHAKE_SIZE);
        assert_eq!(shared.handshakes_waiting(), QUEUE_HANDSHAKE_SIZE);

        // The control thread takes one: room for one more, and no more.
        assert_eq!(shared.handshake_taken(), QUEUE_HANDSHAKE_SIZE - 1);
        sink.handshake_message(1, &[1; 148], 148, endpoint.clone(), now);
        sink.handshake_message(1, &[1; 148], 148, endpoint.clone(), now);
        sink.flush();
        assert_eq!(count_handshakes(&mut queue), 1);

        // What a sink never handed over leaves the count with it.
        for _ in 0..QUEUE_HANDSHAKE_SIZE {
            shared.handshake_taken();
        }
        sink.handshake_message(1, &[1; 148], 148, endpoint.clone(), now);
        assert_eq!(shared.handshakes_waiting(), 1);
        drop(sink);
        assert_eq!(shared.handshakes_waiting(), 0);

        // A failed send on flush must also return the handshake count at once.
        let (mut disconnected_sink, disconnected_queue) = sink_with_queue();
        let disconnected_shared = Arc::clone(&disconnected_sink.shared);
        drop(disconnected_queue);
        disconnected_sink.handshake_message(1, &[1; 148], 148, endpoint, now);
        assert_eq!(disconnected_shared.handshakes_waiting(), 1);
        assert!(!disconnected_sink.flush());
        assert_eq!(disconnected_shared.handshakes_waiting(), 0);
    }

    /// The control thread takes every handshake message off the count, even
    /// one that arrives while the device is down.
    #[test]
    fn applying_a_handshake_message_makes_room_even_while_down() {
        let mut device = loopback(PrivateKey::from_bytes([23u8; 32]));
        assert!(device.data.admit_handshake());
        device.apply_data_event(DataEvent::HandshakeMessage {
            msg_type: 1,
            packet: vec![0; 148],
            wire_len: 148,
            endpoint: Endpoint::parse("127.0.0.1:1").unwrap(),
            now: Instant::now(),
        });
        assert_eq!(device.data.handshakes_waiting(), 0);
    }

    /// B's receive path split as the data threads split it: the socket half
    /// driven on the test thread, the TUN writer on a thread of its own, with
    /// a sink of its own.
    struct SplitRx {
        reader: RxReader,
        writer: JoinHandle<WorkerSink>,
    }

    impl SplitRx {
        fn start(pool: &Arc<Pool>) -> SplitRx {
            let line = RxLine::new();
            let writer = RxWriter::new(Arc::clone(pool), Arc::clone(&line));
            let (sink, _queue) = sink_with_queue();
            let writer = std::thread::spawn(move || run_rx_writer(sink, writer, None));
            line.set_writer(writer.thread().clone());
            line.set_reader(std::thread::current());
            SplitRx {
                reader: RxReader::new(Arc::clone(pool), line),
                writer,
            }
        }

        /// Closes the line, lets the writer finish what it was handed, and
        /// returns what it wrote to the TUN, one entry per write.
        fn stop(self) -> Vec<Vec<u8>> {
            drop(self.reader);
            let mut sink = self.writer.join().unwrap();
            std::mem::take(&mut sink.tun_writes)
        }
    }

    /// The TUN writer waits as long as the socket thread's end of the line is
    /// there, and stops once it goes.
    #[test]
    fn the_writer_stops_when_the_socket_thread_goes() {
        let pool = Arc::new(Pool::new(1).unwrap());
        let SplitRx { reader, writer } = SplitRx::start(&pool);
        std::thread::sleep(Duration::from_millis(20));
        assert!(
            !writer.is_finished(),
            "the writer stopped with the socket thread still there"
        );
        drop(reader);
        assert!(
            wait_until(|| writer.is_finished()),
            "the writer did not stop"
        );
        assert!(writer.join().unwrap().tun_writes.is_empty());
    }

    /// Two loopback devices that have finished a handshake with both data
    /// paths inline: `(a, b, a_public, b_public)`.
    fn handshaken_pair(a_seed: u8, b_seed: u8) -> (Device, Device, PublicKey, PublicKey) {
        let a_private = PrivateKey::from_bytes([a_seed; 32]);
        let b_private = PrivateKey::from_bytes([b_seed; 32]);
        let a_public = a_private.public_key();
        let b_public = b_private.public_key();
        let mut a = loopback(a_private);
        let mut b = loopback(b_private);
        let (a_port, b_port) = (port(&a), port(&b));
        configure(&mut a, &b_private, b_port, "10.0.0.2");
        configure(&mut b, &a_private, a_port, "10.0.0.1");
        a.up().unwrap();
        b.up().unwrap();
        a.send_handshake_initiation(&b_public, false);
        assert!(wait_until(|| {
            b.recv_from_bind(IpFamily::V4);
            b.lookup_peer(&a_public)
                .unwrap()
                .keypairs()
                .incoming()
                .is_some()
        }));
        assert!(wait_until(|| {
            a.recv_from_bind(IpFamily::V4);
            a.lookup_peer(&b_public)
                .unwrap()
                .keypairs()
                .current()
                .is_some()
        }));
        assert!(wait_until(|| {
            b.recv_from_bind(IpFamily::V4);
            b.lookup_peer(&a_public)
                .unwrap()
                .keypairs()
                .current()
                .is_some()
        }));
        (a, b, a_public, b_public)
    }

    /// A data packet from A to B whose payload bytes differ from their
    /// neighbours', so a stale byte left in a reused buffer shows.
    fn patterned_packet(length: usize, seed: u8) -> Vec<u8> {
        let mut packet = data_packet([10, 0, 0, 1], [10, 0, 0, 2], length);
        for (index, byte) in packet[20..].iter_mut().enumerate() {
            *byte = seed.wrapping_add(index as u8);
        }
        packet
    }

    /// Buffers the sending pipeline takes back and hands out again carry
    /// nothing of what they held: shorter packets after longer ones still
    /// arrive exactly as they were sent.
    #[test]
    fn reused_send_buffers_carry_nothing_over() {
        use crate::device::send::send_staged;

        let (mut a, mut b, _, b_public) = handshaken_pair(9, 10);
        let written = b.tun_writes.len();
        let pool = Arc::new(Pool::new(2).unwrap());
        let mut pipeline = Pipeline::new(Arc::clone(&pool));
        let snapshot = a.snapshot();
        let bind = a.bind.clone().unwrap();
        let io = TxIo {
            tun: None,
            bind: Some(&bind),
            logger: Logger::new(),
        };
        let peer = Arc::clone(snapshot.peer(&b_public).unwrap());
        let mut sent = Vec::new();
        for (round, length) in [(1u8, 1200usize), (2, 300), (3, 60)] {
            let container: Vec<Vec<u8>> = (0..16)
                .map(|index| patterned_packet(length + index, round * 50 + index as u8))
                .collect();
            sent.extend(container.iter().cloned());
            peer.stage_packets(container);
            send_staged(&mut a, &mut pipeline, &snapshot, io, &b_public);
            pipeline.send_all(&mut a, io);
        }
        assert!(
            wait_until(|| {
                b.recv_from_bind(IpFamily::V4);
                b.tun_writes.len() >= written + sent.len()
            }),
            "B did not get every packet"
        );
        assert_eq!(b.tun_writes[written..], sent[..]);
    }

    /// Containers of one peer holding more datagrams than one plain `sendmmsg`
    /// takes, in runs that each end in a shorter datagram, leave in order:
    /// every packet arrives as it was handed over.
    #[test]
    fn containers_sealed_together_leave_together_in_order() {
        use crate::device::send::send_staged;

        let (mut a, mut b, _, b_public) = handshaken_pair(13, 14);
        let written = b.tun_writes.len();
        let pool = Arc::new(Pool::new(2).unwrap());
        let mut pipeline = Pipeline::new(Arc::clone(&pool));
        let snapshot = a.snapshot();
        let bind = a.bind.clone().unwrap();
        let io = TxIo {
            tun: None,
            bind: Some(&bind),
            logger: Logger::new(),
        };
        let peer = Arc::clone(snapshot.peer(&b_public).unwrap());
        // Six containers of sixteen: more datagrams than one plain sendmmsg
        // takes, equal lengths in runs so that they coalesce, then one odd length.
        let mut sent = Vec::new();
        for container in 0..6u8 {
            let packets: Vec<Vec<u8>> = (0..16)
                .map(|index| {
                    let length = if index == 15 { 90 } else { 200 };
                    patterned_packet(length, container * 16 + index as u8)
                })
                .collect();
            sent.extend(packets.iter().cloned());
            peer.stage_packets(packets);
        }
        send_staged(&mut a, &mut pipeline, &snapshot, io, &b_public);
        pipeline.send_all(&mut a, io);
        assert!(pipeline.is_empty());
        assert!(
            wait_until(|| {
                b.recv_from_bind(IpFamily::V4);
                b.tun_writes.len() >= written + sent.len()
            }),
            "B did not get every packet"
        );
        assert_eq!(b.tun_writes[written..], sent[..]);
    }

    /// Containers leave by batch, as Go sends what one TUN read brought: no
    /// part of a batch leaves before all of it is sealed and the batch is
    /// closed, and then all of it leaves in one send.
    #[test]
    fn containers_of_one_batch_leave_in_one_send() {
        use crate::device::send::send_staged;

        let (mut a, mut b, _, b_public) = handshaken_pair(24, 25);
        let written = b.tun_writes.len();
        // No pool threads: a container is sealed only when this thread seals it.
        let pool = Arc::new(Pool::new(0).unwrap());
        let mut pipeline = Pipeline::new(Arc::clone(&pool));
        let snapshot = a.snapshot();
        let bind = a.bind.clone().unwrap();
        let io = TxIo {
            tun: None,
            bind: Some(&bind),
            logger: Logger::new(),
        };
        let peer = Arc::clone(snapshot.peer(&b_public).unwrap());
        let mut sent = Vec::new();
        for container in 0..3u8 {
            let packets: Vec<Vec<u8>> = (0..16)
                .map(|index| patterned_packet(200, container * 16 + index as u8))
                .collect();
            sent.extend(packets.iter().cloned());
            peer.stage_packets(packets);
        }
        send_staged(&mut a, &mut pipeline, &snapshot, io, &b_public);

        // Sealed all through but not closed: nothing leaves.
        assert!(pool.run_one() && pool.run_one() && pool.run_one());
        pipeline.send_ready(&mut a, io);
        assert_eq!(pipeline.sends(), 0, "an open batch left");
        pipeline.close_batch();
        pipeline.send_ready(&mut a, io);
        assert_eq!(pipeline.sends(), 1, "one send for the whole batch");
        assert!(pipeline.is_empty());

        // A closed batch waits for its last container.
        let more: Vec<Vec<u8>> = (0..32)
            .map(|index| patterned_packet(200, 100 + index as u8))
            .collect();
        sent.extend(more.iter().cloned());
        peer.stage_packets(more[..16].to_vec());
        peer.stage_packets(more[16..].to_vec());
        send_staged(&mut a, &mut pipeline, &snapshot, io, &b_public);
        pipeline.close_batch();
        assert!(pool.run_one());
        pipeline.send_ready(&mut a, io);
        assert_eq!(
            pipeline.sends(),
            1,
            "part of a batch left before the rest was sealed"
        );
        assert!(pool.run_one());
        pipeline.send_ready(&mut a, io);
        assert_eq!(pipeline.sends(), 2);

        assert!(
            wait_until(|| {
                b.recv_from_bind(IpFamily::V4);
                b.tun_writes.len() >= written + sent.len()
            }),
            "B did not get every packet"
        );
        assert_eq!(b.tun_writes[written..], sent[..]);
    }

    /// The batches behind the first join its send only whole and sealed, each
    /// starting a group of its own.
    #[test]
    fn whole_sealed_batches_join_a_send_in_groups_of_their_own() {
        use crate::device::send::send_staged;

        let (mut a, mut b, _, b_public) = handshaken_pair(26, 27);
        let written = b.tun_writes.len();
        // No pool threads: a container is sealed only when this thread seals it.
        let pool = Arc::new(Pool::new(0).unwrap());
        let mut pipeline = Pipeline::new(Arc::clone(&pool));
        let snapshot = a.snapshot();
        let bind = a.bind.clone().unwrap();
        let io = TxIo {
            tun: None,
            bind: Some(&bind),
            logger: Logger::new(),
        };
        let peer = Arc::clone(snapshot.peer(&b_public).unwrap());
        let mut sent = Vec::new();
        // Four batches of two containers of sixteen.
        for batch in 0..4u8 {
            for container in 0..2u8 {
                let packets: Vec<Vec<u8>> = (0..16u8)
                    .map(|index| patterned_packet(200, batch * 32 + container * 16 + index))
                    .collect();
                sent.extend(packets.iter().cloned());
                peer.stage_packets(packets);
            }
            send_staged(&mut a, &mut pipeline, &snapshot, io, &b_public);
            pipeline.close_batch();
        }

        // The first batch sealed, the second only in part: the first leaves
        // on its own.
        for _ in 0..3 {
            assert!(pool.run_one());
        }
        pipeline.send_ready(&mut a, io);
        assert_eq!(pipeline.sends(), 1);
        assert!(pipeline.last_group_starts().is_empty());

        // The rest sealed: the other three leave in one send, a group each.
        while pool.run_one() {}
        pipeline.send_ready(&mut a, io);
        assert_eq!(pipeline.sends(), 2);
        assert_eq!(pipeline.last_group_starts(), [32, 64]);
        assert!(pipeline.is_empty());

        assert!(
            wait_until(|| {
                b.recv_from_bind(IpFamily::V4);
                b.tun_writes.len() >= written + sent.len()
            }),
            "B did not get every packet"
        );
        assert_eq!(b.tun_writes[written..], sent[..]);
    }

    /// Within its batch a super-packet is a group of its own, and the batch
    /// does not end inside it, however long it is.
    #[test]
    fn a_super_packet_is_a_group_of_its_own_and_never_split() {
        use crate::device::send::send_staged;

        let (mut a, mut b, _, b_public) = handshaken_pair(28, 29);
        let written = b.tun_writes.len();
        // No pool threads: a container is sealed only when this thread seals it.
        let pool = Arc::new(Pool::new(0).unwrap());
        let mut pipeline = Pipeline::new(Arc::clone(&pool));
        let snapshot = a.snapshot();
        let bind = a.bind.clone().unwrap();
        let io = TxIo {
            tun: None,
            bind: Some(&bind),
            logger: Logger::new(),
        };
        let peer = Arc::clone(snapshot.peer(&b_public).unwrap());
        let mut sent = Vec::new();
        // Stages `containers` containers of sixteen packets.
        let stage = |sent: &mut Vec<Vec<u8>>, containers: usize| {
            for _ in 0..containers {
                let packets: Vec<Vec<u8>> = (0..16)
                    .map(|index| patterned_packet(200, (sent.len() + index) as u8))
                    .collect();
                sent.extend(packets.iter().cloned());
                peer.stage_packets(packets);
            }
        };

        // Plain packets, a super-packet of two containers, plain packets: one
        // batch, one send, three groups.
        stage(&mut sent, 1);
        send_staged(&mut a, &mut pipeline, &snapshot, io, &b_public);
        pipeline.start_group(true);
        stage(&mut sent, 2);
        send_staged(&mut a, &mut pipeline, &snapshot, io, &b_public);
        pipeline.start_group(false);
        stage(&mut sent, 1);
        send_staged(&mut a, &mut pipeline, &snapshot, io, &b_public);
        pipeline.close_batch();
        while pool.run_one() {}
        pipeline.send_ready(&mut a, io);
        assert_eq!(pipeline.sends(), 1);
        assert_eq!(pipeline.last_group_starts(), [16, 48]);

        // A super-packet longer than a batch stays in one batch.
        pipeline.start_group(true);
        stage(&mut sent, 10);
        send_staged(&mut a, &mut pipeline, &snapshot, io, &b_public);
        pipeline.start_group(false);
        pipeline.close_batch();
        while pool.run_one() {}
        pipeline.send_ready(&mut a, io);
        assert_eq!(pipeline.sends(), 2, "a batch ended inside the super-packet");
        assert!(pipeline.last_group_starts().is_empty());
        assert!(pipeline.is_empty());

        assert!(
            wait_until(|| {
                b.recv_from_bind(IpFamily::V4);
                b.tun_writes.len() >= written + sent.len()
            }),
            "B did not get every packet"
        );
        assert_eq!(b.tun_writes[written..], sent[..]);
    }

    /// What a drain hands on for each kind of TUN read: the packets before a
    /// super-packet go first, the super-packet goes as a group of its own, and
    /// single packets, plain or with a checksum that only needed finishing,
    /// share containers; a super-packet this build cannot split is dropped
    /// without a group.
    #[test]
    fn each_kind_of_tun_read_is_staged_as_it_should_be() {
        use crate::device::peer::Peer;
        use crate::device::send::TunDrain;
        use crate::tun::{VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_TCPV4, VNET_HDR_LEN};

        #[derive(Debug, PartialEq)]
        enum Step {
            Container(usize),
            StartGroup(bool),
        }

        #[derive(Default)]
        struct Recorder(Vec<Step>);

        impl Transmit for Recorder {
            fn transmit<S: Sink>(
                &mut self,
                _sink: &mut S,
                _snapshot: &Snapshot,
                _io: TxIo<'_>,
                _peer_key: &PublicKey,
                _peer: &Arc<Peer>,
                container: Vec<Vec<u8>>,
            ) -> bool {
                self.0.push(Step::Container(container.len()));
                true
            }

            fn start_group(&mut self, super_packet: bool) {
                self.0.push(Step::StartGroup(super_packet));
            }
        }

        // A TCP packet from 10.0.0.1 to 10.0.0.2 with `payload` bytes, under a
        // virtio header that asks for its checksum to be finished and, given
        // a `gso_size`, for it to be cut into segments of that size.
        let tcp = |payload: usize, gso_size: u16, csum_start: u16| {
            let mut packet = vec![0u8; 40 + payload];
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&((40 + payload) as u16).to_be_bytes());
            packet[8] = 64;
            packet[9] = 6;
            packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
            packet[16..20].copy_from_slice(&[10, 0, 0, 2]);
            packet[20..22].copy_from_slice(&1234u16.to_be_bytes());
            packet[22..24].copy_from_slice(&443u16.to_be_bytes());
            packet[32] = 5 << 4;
            packet[33] = 0x10;
            let mut hdr = [0u8; VNET_HDR_LEN];
            hdr[0] = VIRTIO_NET_HDR_F_NEEDS_CSUM;
            if gso_size > 0 {
                hdr[1] = VIRTIO_NET_HDR_GSO_TCPV4;
                hdr[2..4].copy_from_slice(&40u16.to_le_bytes());
                hdr[4..6].copy_from_slice(&gso_size.to_le_bytes());
            }
            hdr[6..8].copy_from_slice(&csum_start.to_le_bytes());
            hdr[8..10].copy_from_slice(&16u16.to_le_bytes());
            (hdr, packet)
        };

        let (mut a, _b, _, _) = handshaken_pair(30, 31);
        let snapshot = a.snapshot();
        let io = TxIo {
            tun: None,
            bind: None,
            logger: Logger::new(),
        };
        let mut tx = Recorder::default();
        let mut drain = TunDrain::default();
        let plain = [0u8; VNET_HDR_LEN];
        for seed in 0..3 {
            drain.stage_read(
                &mut a,
                &mut tx,
                &snapshot,
                io,
                &plain,
                &patterned_packet(200, seed),
            );
        }
        let (hdr, super_packet) = tcp(40 * 100, 100, 20);
        drain.stage_read(&mut a, &mut tx, &snapshot, io, &hdr, &super_packet);
        let (hdr, single) = tcp(200, 0, 20);
        drain.stage_read(&mut a, &mut tx, &snapshot, io, &hdr, &single);
        drain.stage_read(
            &mut a,
            &mut tx,
            &snapshot,
            io,
            &plain,
            &patterned_packet(200, 3),
        );
        // The checksum would start inside the IP header.
        let (hdr, malformed) = tcp(40 * 100, 100, 10);
        drain.stage_read(&mut a, &mut tx, &snapshot, io, &hdr, &malformed);
        drain.stage_read(
            &mut a,
            &mut tx,
            &snapshot,
            io,
            &plain,
            &patterned_packet(200, 4),
        );
        drain.flush(&mut a, &mut tx, &snapshot, io);

        assert_eq!(
            tx.0,
            [
                Step::Container(3),
                Step::StartGroup(true),
                Step::Container(16),
                Step::Container(16),
                Step::Container(8),
                Step::StartGroup(false),
                Step::Container(3),
            ]
        );
    }

    /// A batch of plain packets ends at the first container past
    /// `TX_BATCH_PACKETS`, and the batch after it joins the send only if the
    /// whole of it fits.
    #[test]
    fn plain_packets_end_a_batch_past_its_limit() {
        use crate::device::send::send_staged;

        let (mut a, mut b, _, b_public) = handshaken_pair(32, 33);
        let written = b.tun_writes.len();
        // No pool threads: a container is sealed only when this thread seals it.
        let pool = Arc::new(Pool::new(0).unwrap());
        let mut pipeline = Pipeline::new(Arc::clone(&pool));
        let snapshot = a.snapshot();
        let bind = a.bind.clone().unwrap();
        let io = TxIo {
            tun: None,
            bind: Some(&bind),
            logger: Logger::new(),
        };
        let peer = Arc::clone(snapshot.peer(&b_public).unwrap());
        let mut sent = Vec::new();
        // Nine containers of sixteen: 144 packets, one container past the limit.
        for container in 0..9u8 {
            let packets: Vec<Vec<u8>> = (0..16u8)
                .map(|index| patterned_packet(200, container * 16 + index))
                .collect();
            sent.extend(packets.iter().cloned());
            peer.stage_packets(packets);
        }
        send_staged(&mut a, &mut pipeline, &snapshot, io, &b_public);
        pipeline.close_batch();
        while pool.run_one() {}
        pipeline.send_ready(&mut a, io);
        // Eight containers make the first batch; the ninth, a batch of its
        // own, would take the send past the limit.
        assert_eq!(pipeline.sends(), 2);
        assert!(pipeline.is_empty());

        assert!(
            wait_until(|| {
                b.recv_from_bind(IpFamily::V4);
                b.tun_writes.len() >= written + sent.len()
            }),
            "B did not get every packet"
        );
        assert_eq!(b.tun_writes[written..], sent[..]);
    }

    /// A full batch of plain packets ends before a super-packet rather than
    /// taking it in.
    #[test]
    fn a_full_batch_ends_before_a_super_packet() {
        use crate::device::send::send_staged;

        let (mut a, mut b, _, b_public) = handshaken_pair(36, 37);
        let written = b.tun_writes.len();
        // No pool threads: a container is sealed only when this thread seals it.
        let pool = Arc::new(Pool::new(0).unwrap());
        let mut pipeline = Pipeline::new(Arc::clone(&pool));
        let snapshot = a.snapshot();
        let bind = a.bind.clone().unwrap();
        let io = TxIo {
            tun: None,
            bind: Some(&bind),
            logger: Logger::new(),
        };
        let peer = Arc::clone(snapshot.peer(&b_public).unwrap());
        let mut sent = Vec::new();
        // Stages `containers` containers of sixteen packets.
        let stage = |sent: &mut Vec<Vec<u8>>, containers: usize| {
            for _ in 0..containers {
                let packets: Vec<Vec<u8>> = (0..16)
                    .map(|index| patterned_packet(200, (sent.len() + index) as u8))
                    .collect();
                sent.extend(packets.iter().cloned());
                peer.stage_packets(packets);
            }
        };

        // Eight containers of plain packets fill a batch; a super-packet of
        // two containers follows.
        stage(&mut sent, 8);
        send_staged(&mut a, &mut pipeline, &snapshot, io, &b_public);
        pipeline.start_group(true);
        stage(&mut sent, 2);
        send_staged(&mut a, &mut pipeline, &snapshot, io, &b_public);
        pipeline.start_group(false);
        pipeline.close_batch();
        while pool.run_one() {}
        pipeline.send_ready(&mut a, io);
        // The plain packets leave on their own; the super-packet, a batch of
        // its own, would take their send past the limit.
        assert_eq!(pipeline.sends(), 2);
        assert!(pipeline.last_group_starts().is_empty());
        assert!(pipeline.is_empty());

        assert!(
            wait_until(|| {
                b.recv_from_bind(IpFamily::V4);
                b.tun_writes.len() >= written + sent.len()
            }),
            "B did not get every packet"
        );
        assert_eq!(b.tun_writes[written..], sent[..]);
    }

    /// The bound on what is in flight sends the oldest container of a batch
    /// still being filled with what of that batch is sealed already, and
    /// waits for nothing more.
    #[test]
    fn the_in_flight_bound_sends_an_open_batch_only_as_far_as_it_is_sealed() {
        use crate::device::send::send_staged;

        let (mut a, mut b, _, b_public) = handshaken_pair(34, 35);
        let written = b.tun_writes.len();
        // No pool threads: a container is sealed only when this thread seals it.
        let pool = Arc::new(Pool::new(0).unwrap());
        let mut pipeline = Pipeline::new(Arc::clone(&pool));
        let snapshot = a.snapshot();
        let bind = a.bind.clone().unwrap();
        let io = TxIo {
            tun: None,
            bind: Some(&bind),
            logger: Logger::new(),
        };
        let peer = Arc::clone(snapshot.peer(&b_public).unwrap());
        let mut sent = Vec::new();
        // Sixty-four containers of one packet: the last one reaches the bound.
        for index in 0..64u8 {
            let packet = patterned_packet(200, index);
            sent.push(packet.clone());
            peer.stage_packets(vec![packet]);
        }
        send_staged(&mut a, &mut pipeline, &snapshot, io, &b_public);
        assert_eq!(pipeline.sends(), 1, "the bound sends the oldest container");
        assert!(
            !pipeline.is_empty(),
            "the bound waited for the rest of the open batch"
        );

        pipeline.close_batch();
        while pool.run_one() {}
        pipeline.send_ready(&mut a, io);
        assert_eq!(pipeline.sends(), 2);
        assert!(pipeline.is_empty());

        assert!(
            wait_until(|| {
                b.recv_from_bind(IpFamily::V4);
                b.tun_writes.len() >= written + sent.len()
            }),
            "B did not get every packet"
        );
        assert_eq!(b.tun_writes[written..], sent[..]);
    }

    /// Each direction's activity reaches the control thread from its own data
    /// thread, up to a millisecond late, so a report can arrive after one from
    /// the other direction that happened later; the keepalive and handshake
    /// timers still end as the later one left them.
    #[test]
    fn activity_reported_out_of_order_leaves_the_timers_in_order() {
        let (mut a, _b, _, peer) = handshaken_pair(38, 39);
        let received = |last: Instant| DataEvent::Received {
            peer,
            last,
            first_data: Some(last),
            more_data: false,
            confirmed: false,
        };
        let sent = |last: Instant| DataEvent::Sent {
            peer,
            last,
            first_data: Some(last),
            sent: true,
        };
        let pending = |a: &Device, kind| a.timers().is_pending(&peer, kind);
        let half = Duration::from_micros(500);
        let t0 = Instant::now();

        // In order: our data, then the reply to it.
        a.apply_data_event(sent(t0));
        a.apply_data_event(received(t0 + half));
        assert!(!pending(&a, TimerKind::NewHandshake));
        assert!(pending(&a, TimerKind::SendKeepalive));

        // The reply's report first: our data was still answered, and the
        // reply still owes a keepalive.
        let t1 = t0 + Duration::from_millis(2);
        a.apply_data_event(received(t1 + half));
        a.apply_data_event(sent(t1));
        assert!(
            !pending(&a, TimerKind::NewHandshake),
            "a reply came after our data"
        );
        assert!(
            pending(&a, TimerKind::SendKeepalive),
            "the reply owes a keepalive"
        );

        // The report of our reply first: our data went last, is unanswered,
        // and did the keepalive's work.
        let t2 = t1 + Duration::from_millis(2);
        a.apply_data_event(sent(t2 + half));
        a.apply_data_event(received(t2));
        assert!(
            pending(&a, TimerKind::NewHandshake),
            "our data went out last"
        );
        assert!(
            !pending(&a, TimerKind::SendKeepalive),
            "our data reply was the keepalive"
        );
    }

    /// Plaintext buffers the TUN writer hands back and the socket thread hands
    /// out again carry nothing of what they held, however the messages are
    /// opened (`jobs` as in [`check_arrival_order`]).
    fn check_reused_receive_buffers(seeds: (u8, u8), jobs: Option<(usize, usize)>) {
        let (mut a, mut b, _, _) = handshaken_pair(seeds.0, seeds.1);
        let pool = Arc::new(Pool::new(2).unwrap());
        let mut rx = SplitRx::start(&pool);
        if let Some((job_items, inline_up_to)) = jobs {
            rx.reader.set_jobs(job_items, inline_up_to);
        }
        let bind = b.bind.clone().unwrap();
        let mut sent = Vec::new();
        for (round, length) in [(1u8, 1200usize), (2, 300), (3, 60)] {
            for index in 0..16 {
                let packet = patterned_packet(length + index, round * 50 + index as u8);
                a.handle_tun_packet(&packet);
                sent.push(packet);
            }
            let expected = sent.len();
            assert!(
                wait_until(|| {
                    recv_pipelined(&mut b, &mut rx.reader, &bind, Logger::new(), IpFamily::V4);
                    rx.reader.handed_over() >= expected
                }),
                "B did not read round {round}"
            );
            // Every buffer made so far comes back before the next round takes
            // any, so the next round is opened into them.
            assert!(
                wait_until(|| rx.reader.buffers_back() >= rx.reader.buffers_made()),
                "the writer did not hand round {round}'s buffers back"
            );
        }
        assert_eq!(rx.stop(), sent);
    }

    #[test]
    fn reused_receive_buffers_carry_nothing_over() {
        check_reused_receive_buffers((11, 12), None);
    }

    #[test]
    fn pool_opened_receive_buffers_carry_nothing_over() {
        check_reused_receive_buffers((19, 20), Some((2, 0)));
    }

    /// The view with a new keypair's index is published as the handshake
    /// completes, before the response leaves: the data threads know the index
    /// by the time the peer sends on it.
    #[test]
    fn a_finished_handshake_is_published_before_the_response_leaves() {
        use crate::device::device::IndexKind;

        let a_private = PrivateKey::from_bytes([21u8; 32]);
        let b_private = PrivateKey::from_bytes([22u8; 32]);
        let a_public = a_private.public_key();
        let b_public = b_private.public_key();
        let mut a = loopback(a_private);
        let mut b = loopback(b_private);
        let (a_port, b_port) = (port(&a), port(&b));
        configure(&mut a, &b_private, b_port, "10.0.0.2");
        configure(&mut b, &a_private, a_port, "10.0.0.1");
        a.up().unwrap();
        b.up().unwrap();
        // Threaded as far as the view goes; the run loop, which also publishes,
        // does not run.
        b.workers = 2;
        b.publish_snapshot();
        a.send_handshake_initiation(&b_public, false);
        assert!(wait_until(|| {
            b.recv_from_bind(IpFamily::V4);
            b.lookup_peer(&a_public)
                .unwrap()
                .keypairs()
                .incoming()
                .is_some()
        }));
        let index = b
            .lookup_peer(&a_public)
            .unwrap()
            .keypairs()
            .incoming()
            .unwrap()
            .local_index();
        let kind = b
            .data
            .snapshot()
            .lookup_index(index)
            .map(|entry| entry.kind);
        assert!(
            matches!(kind, Some(IndexKind::Keypair)),
            "the published view lacks the new keypair's index"
        );
    }

    #[test]
    fn dataplane_handles_live_s4_change_in_encryption_queue() {
        use crate::awg::HeaderProtectionCipher;
        use crate::crypto::{ChaCha20Poly1305Cipher, HeaderCipherKey, TAG_SIZE};
        use crate::device::noise::{
            DerivedKeypair, MESSAGE_TRANSPORT_HEADER_SIZE, MESSAGE_TRANSPORT_SIZE,
        };
        use crate::device::peer::Keypair;
        use crate::device::send::send_staged;

        let hp_bytes = [0x42u8; 32];
        let hp_hex: String = hp_bytes.iter().map(|b| format!("{b:02x}")).collect();
        let hp_key = HeaderCipherKey::from_bytes(hp_bytes);
        let send_key = [0x33u8; 32];

        let (bind, _) = UdpBind::open(0).unwrap();
        let (receiver, recv_port) = UdpBind::open(0).unwrap();
        let mut device = Device::new(None, Some(bind), Logger::new());
        device.set_workers(2);
        let peer_private = PrivateKey::from_bytes([41u8; 32]);
        let peer_public = peer_private.public_key();
        device.new_peer(peer_public).unwrap();
        device.add_allowed_ip(
            &peer_public,
            IpPrefix::from_addr("10.0.0.2".parse().unwrap(), 32),
        );
        device
            .lookup_peer(&peer_public)
            .unwrap()
            .set_endpoint(Endpoint::parse(&format!("127.0.0.1:{recv_port}")).unwrap());
        device
            .lookup_peer(&peer_public)
            .unwrap()
            .keypairs_mut()
            .rotate(
                Keypair::from_derived(
                    &DerivedKeypair {
                        send_key,
                        recv_key: [0x44u8; 32],
                        is_initiator: true,
                    },
                    Instant::now(),
                    0x1111,
                    0xBEEF,
                ),
                true,
            );
        device.up().unwrap();
        device
            .ipc_set(&format!(
                "h1=100-200\nh2=300-400\nh3=500-600\nh4=700-800\ns1=16\ns2=16\ns3=16\ns4=16\nheader_protection_key={hp_hex}\n\n"
            ))
            .unwrap();
        device.publish_snapshot();

        let decrypt_wire = |wire: &[u8], expected_s4: usize| -> (u64, Vec<u8>) {
            assert!(
                wire.len() >= expected_s4 + MESSAGE_TRANSPORT_SIZE,
                "wire len {} too small for s4={expected_s4}",
                wire.len()
            );
            let mut header =
                wire[expected_s4..expected_s4 + MESSAGE_TRANSPORT_HEADER_SIZE].to_vec();
            HeaderProtectionCipher::from_pad(&hp_key, &wire[..expected_s4])
                .unwrap()
                .apply(&mut header);
            let msg_type = u32::from_le_bytes(header[0..4].try_into().unwrap());
            assert!((700..=800).contains(&msg_type), "bad h4 type {msg_type}");
            let rcv = u32::from_le_bytes(header[4..8].try_into().unwrap());
            assert_eq!(rcv, 0xBEEF, "bad receiver index");
            let nonce = u64::from_le_bytes(header[8..16].try_into().unwrap());
            let body = &wire[expected_s4 + MESSAGE_TRANSPORT_HEADER_SIZE..];
            let mut plain = vec![0u8; body.len() - TAG_SIZE];
            let mut nonce12 = [0u8; 12];
            nonce12[4..].copy_from_slice(&nonce.to_le_bytes());
            ChaCha20Poly1305Cipher::new(&send_key)
                .open(&mut plain, &nonce12, &[], body)
                .expect("AEAD decryption failed");
            let ip_len = u16::from_be_bytes([plain[2], plain[3]]) as usize;
            (nonce, plain[..ip_len].to_vec())
        };

        let mut rx_batch = RecvBatch::default();
        let mut rx_queue: std::collections::VecDeque<Vec<u8>> = std::collections::VecDeque::new();
        let mut recv_one = |timeout: Duration| -> Option<Vec<u8>> {
            if let Some(pkt) = rx_queue.pop_front() {
                return Some(pkt);
            }
            let deadline = Instant::now() + timeout;
            loop {
                match receiver.recv_batch(IpFamily::V4, &mut rx_batch) {
                    Ok(count) => {
                        for idx in 0..count {
                            let seg = rx_batch.segment_size(idx);
                            if let Some(payload) = rx_batch.payload(idx) {
                                if seg == 0 {
                                    rx_queue.push_back(payload.to_vec());
                                } else {
                                    for chunk in payload.chunks(seg) {
                                        rx_queue.push_back(chunk.to_vec());
                                    }
                                }
                            }
                        }
                        if let Some(pkt) = rx_queue.pop_front() {
                            return Some(pkt);
                        }
                    }
                    Err(err)
                        if err.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => return None,
                    Err(err) => panic!("recv failed: {err}"),
                }
            }
        };

        let pool = Arc::new(Pool::new(3).unwrap());
        let mut pipeline = Pipeline::new(Arc::clone(&pool));
        let bind = device.bind.clone().unwrap();
        let io = TxIo {
            tun: None,
            bind: Some(&bind),
            logger: Logger::new(),
        };

        // Part A: Packets staged under s4=16; then s4 increases via UAPI to 64500
        // so the 1400-byte packet exceeds MAX_MESSAGE_SIZE (65932 > 65535) and must
        // be dropped cleanly while the 64-byte packet (64596 <= 65507) leaves cleanly.
        let oversized_pkt = patterned_packet(1400, 1);
        let fitting_pkt = patterned_packet(64, 2);
        device
            .lookup_peer(&peer_public)
            .unwrap()
            .stage_packets(vec![oversized_pkt, fitting_pkt.clone()]);

        device.ipc_set("s4=64500\n\n").unwrap();
        device.publish_snapshot();
        let snapshot = device.data.snapshot();
        send_staged(&mut device, &mut pipeline, &snapshot, io, &peer_public);
        pipeline.send_all(&mut device, io);

        assert!(
            device.lookup_peer(&peer_public).unwrap().udp_window() <= MAX_MESSAGE_SIZE as u32,
            "dropped oversized packet must not inflate peer udp_window past MAX_MESSAGE_SIZE"
        );
        let wire_fitting = recv_one(Duration::from_secs(2))
            .expect("the 64-byte packet must still transmit after oversized packet is dropped");
        assert!(wire_fitting.len() <= MAX_MESSAGE_SIZE);
        let (_, plain) = decrypt_wire(&wire_fitting, 64500);
        assert_eq!(plain, fitting_pkt);
        assert!(
            recv_one(Duration::from_millis(50)).is_none(),
            "no extra datagram"
        );

        // Part B: Shrink s4 back down and submit multiple batches concurrently
        // across increasing/shrinking s4 values while containers stay in flight.
        let phases: &[(u32, usize)] = &[(12, 1200), (48, 300), (16, 500), (128, 120), (12, 900)];
        let mut expected = Vec::new();
        for (phase_idx, &(s4_val, pkt_len)) in phases.iter().enumerate() {
            device.ipc_set(&format!("s4={s4_val}\n\n")).unwrap();
            device.publish_snapshot();
            let snapshot = device.data.snapshot();
            let peer = snapshot.peer(&peer_public).unwrap();
            let mut batch = Vec::new();
            for j in 0..4 {
                let pkt = patterned_packet(pkt_len + j, (phase_idx * 10 + j) as u8);
                expected.push((s4_val as usize, pkt.clone()));
                batch.push(pkt);
            }
            peer.stage_packets(batch);
            send_staged(&mut device, &mut pipeline, &snapshot, io, &peer_public);
            pipeline.close_batch();
        }
        pipeline.send_all(&mut device, io);

        let mut prev_nonce = None;
        for (idx, (exp_s4, exp_pkt)) in expected.iter().enumerate() {
            let wire = recv_one(Duration::from_secs(2))
                .unwrap_or_else(|| panic!("missing datagram {idx}"));
            let (nonce, plain) = decrypt_wire(&wire, *exp_s4);
            if let Some(prev) = prev_nonce {
                assert!(nonce > prev, "nonces out of order: {nonce} <= {prev}");
            }
            prev_nonce = Some(nonce);
            assert_eq!(&plain, exp_pkt, "payload mismatch at datagram {idx}");
        }
        assert!(recv_one(Duration::from_millis(50)).is_none());
    }

    fn unestablished_pair() -> (Device, Device, PublicKey, PublicKey) {
        let a_private = PrivateKey::from_bytes([61; 32]);
        let b_private = PrivateKey::from_bytes([62; 32]);
        let mut a = loopback(a_private);
        let mut b = loopback(b_private);
        configure(&mut a, &b_private, port(&b), "10.0.0.2");
        configure(&mut b, &a_private, port(&a), "10.0.0.1");
        a.up().unwrap();
        b.up().unwrap();
        (a, b, a_private.public_key(), b_private.public_key())
    }

    #[test]
    fn idle_update_is_quiet_and_explicit_keepalive_still_starts_a_handshake() {
        for workers in [1, 2] {
            let (mut a, _b, _, b_key) = unestablished_pair();
            a.set_workers(workers);
            if workers > 1 {
                // Drive the TX worker by hand so the idle case needs no timing assumption.
                a.threads = Some(DataThreads {
                    stop_fd: eventfd_create().unwrap(),
                    tx_wake_fd: eventfd_create().unwrap(),
                    handles: Vec::new(),
                    pool: None,
                    shared: Arc::clone(&a.data),
                });
            }
            let mut sink = a.worker_sink().unwrap();
            let mut pipeline = Pipeline::new(Arc::new(Pool::new(1).unwrap()));
            let drain = |a: &mut Device, sink: &mut WorkerSink, pipeline: &mut Pipeline| {
                let io = TxIo {
                    tun: None,
                    bind: a.bind.as_deref(),
                    logger: a.logger,
                };
                drain_staged_peers(sink, pipeline, io);
                sink.flush();
                a.process_events();
            };
            let update = format!("public_key={}\nupdate_only=true\n", b_key.to_hex());
            a.ipc_set(&format!("{update}\n")).unwrap();
            drain(&mut a, &mut sink, &mut pipeline);
            let peer = a.peer_handle(&b_key).unwrap();
            assert!(peer.staged_is_empty());
            assert_eq!(peer.tx_bytes(), 0, "workers={workers}");
            assert_eq!(peer.handshake().local_index, 0);
            assert!(!a.timers.is_pending(&b_key, TimerKind::RetransmitHandshake));

            a.ipc_set(&format!("{update}persistent_keepalive_interval=25\n\n"))
                .unwrap();
            drain(&mut a, &mut sink, &mut pipeline);
            assert_eq!(peer.staged_len(), 1);
            assert!(peer.tx_bytes() > 0, "workers={workers}");
            assert!(a.timers.is_pending(&b_key, TimerKind::RetransmitHandshake));
        }
    }

    fn capacity_one_sink(device: &mut Device, full: bool) -> WorkerSink {
        device.set_workers(2);
        device.publish_snapshot();
        let (tx, rx) = crate::device::queue::event_channel_with_capacity(1);
        device.queue = EventQueue::new(rx);
        if full {
            tx.try_send(Event::IpcSet { data: vec![] }).unwrap();
        }
        WorkerSink::new(Arc::clone(&device.data), tx, Waker::none(), device.logger)
    }

    #[test]
    fn single_packet_starts_handshake_despite_full_channel_and_rebind() {
        let (mut a, mut b, _, b_key) = unestablished_pair();
        let mut sink = capacity_one_sink(&mut a, true);
        let packet = patterned_packet(80, 3);
        a.stage_packets(&b_key, vec![packet.clone()]);
        let mut pipeline = Pipeline::new(Arc::new(Pool::new(1).unwrap()));
        let snapshot = a.snapshot();
        let io = TxIo {
            tun: None,
            bind: a.bind.as_deref(),
            logger: a.logger,
        };
        send_staged(&mut sink, &mut pipeline, &snapshot, io, &b_key);
        sink.flush();
        drop(sink);
        a.ipc_set_listen_port(0).unwrap();
        // Only the control loop runs now. No second TUN read or worker retry.
        a.process_events();
        assert!(a.timers.is_pending(&b_key, TimerKind::RetransmitHandshake));
        b.recv_from_bind(IpFamily::V4);
        a.recv_from_bind(IpFamily::V4);
        b.recv_from_bind(IpFamily::V4);
        assert_eq!(b.tun_writes, [packet]);
    }

    #[test]
    fn single_packet_drains_on_confirmation_with_zero_or_one_channel_slots() {
        for full in [false, true] {
            let (mut a, mut b, a_key, b_key) = unestablished_pair();
            a.send_handshake_initiation(&b_key, false);
            b.recv_from_bind(IpFamily::V4);
            a.recv_from_bind(IpFamily::V4);

            let packet = data_packet([10, 0, 0, 2], [10, 0, 0, 1], 48);
            b.stage_packets(&a_key, vec![packet.clone()]);
            let mut rx = WorkerRx {
                sink: capacity_one_sink(&mut b, full),
                bind: b.bind.clone().unwrap(),
                batch: RecvBatch::default(),
                scratch: RxScratch::default(),
            };
            // A's first keepalive promotes the incoming key. A full activity
            // queue must not strand B's only staged packet.
            rx.pass(&mut b);
            let peer = b.lookup_peer(&a_key).unwrap();
            assert!(peer.keypairs().current().is_some());
            assert!(peer.last_handshake_nanos() > 0);
            assert!(peer.staged_is_empty(), "full={full}");
            a.recv_from_bind(IpFamily::V4);
            assert_eq!(a.tun_writes, [packet]);
        }
    }

    #[test]
    fn required_actions_coalesce_and_only_the_live_peer_can_request_work() {
        let (mut device, _b, _, key) = unestablished_pair();
        let mut sink = capacity_one_sink(&mut device, true);
        let peer = device.peer_handle(&key).unwrap();
        for _ in 0..200 {
            sink.handshake_needed(&peer);
            sink.keypair_confirmed(&peer, 42);
            sink.flush();
        }
        {
            let actions = device.data.actions.lock().unwrap();
            assert_eq!(actions.pending.len(), 1);
            assert_eq!(actions.order.len(), 1);
            assert_eq!(actions.pending[&key], PeerAction::KeypairConfirmed(42));
        }
        // A stale request for a now-empty queue cannot send a handshake.
        device.process_events();
        assert_eq!(peer.tx_bytes(), 0);
        assert_eq!(peer.last_handshake_nanos(), 42);
        sink.handshake_needed(&peer);
        sink.keypair_confirmed(&peer, 43);
        assert!(device.remove_peer(&key));
        device.new_peer(key).unwrap();
        device.start_peer(&key);
        let replacement = device.peer_handle(&key).unwrap();
        replacement.stage_packets(vec![vec![1]]);
        sink.handshake_needed(&peer);
        sink.keypair_confirmed(&peer, 44);
        device.process_events();
        assert_eq!(replacement.last_handshake_nanos(), 0);
        assert_eq!(replacement.handshake().local_index, 0);
        sink.handshake_needed(&replacement);
        assert_eq!(device.data.actions.lock().unwrap().order.len(), 1);
        device.down().unwrap();
        device.up().unwrap();
        assert!(device.data.actions.lock().unwrap().order.is_empty());
        sink.handshake_needed(&replacement);
        assert_eq!(device.data.actions.lock().unwrap().order.len(), 1);
        device.close();
        assert!(device.data.actions.lock().unwrap().order.is_empty());
    }

    #[test]
    fn required_actions_wake_control_and_exceed_one_batch_without_loss() {
        let mut device = Device::new(None, None, Logger::new());
        device.up().unwrap();
        let mut sink = capacity_one_sink(&mut device, true);
        let fd = eventfd_create().unwrap();
        sink.waker = Waker { fd };
        let poller = Poller::new(&[fd]).unwrap();
        for n in 0..=QUEUE_BATCH_SIZE {
            let k = key(n as u8);
            device.new_peer(k).unwrap();
            device.start_peer(&k);
            let peer = device.lookup_peer(&k).unwrap();
            sink.keypair_confirmed(peer, 42);
        }
        let mut ready = [libc::epoll_event { events: 0, u64: 0 }];
        assert_eq!(poller.wait(&mut ready, 0).unwrap(), 1);
        drain_eventfd(fd);
        assert!(device.process_events());
        assert_eq!(
            device
                .lookup_peer(&key(QUEUE_BATCH_SIZE as u8))
                .unwrap()
                .last_handshake_nanos(),
            0
        );
        assert!(!device.process_events());
        assert!(device
            .peers
            .values()
            .all(|peer| peer.last_handshake_nanos() == 42));
    }

    #[test]
    fn worker_mode_wakes_tx_thread_to_drain_staged_packets_in_order() {
        let (mut a, mut b, _, b_public) = handshaken_pair(41, 42);
        a.workers = 2;
        a.publish_snapshot();

        // Spawn a real `run_tx` worker thread with its own stop_fd + tx_wake_fd
        // (without needing /dev/net/tun) and attach it to `a.threads`.
        let stop_fd = eventfd_create().unwrap();
        let tx_wake_fd = eventfd_create().unwrap();
        let pool = Arc::new(Pool::new(2).unwrap());
        let poller = Poller::new(&[stop_fd, tx_wake_fd]).unwrap();
        let sink = WorkerSink::new(
            Arc::clone(&a.data),
            a.event_sender(),
            Waker::none(),
            Logger::new(),
        );
        let bind = a.bind.clone();
        let pool_t = Arc::clone(&pool);
        let handle = std::thread::Builder::new()
            .name("awg-tun-test".to_string())
            .spawn(move || run_tx(sink, poller, pool_t, None, bind, stop_fd, tx_wake_fd))
            .unwrap();
        a.threads = Some(DataThreads {
            stop_fd,
            tx_wake_fd,
            handles: vec![handle],
            pool: Some(pool),
            shared: Arc::clone(&a.data),
        });

        let written = b.tun_writes.len();
        let lengths: Vec<usize> = (0..24).map(|i| 80 + i * 4).collect();
        let peer_b = a.peer_handle(&b_public).unwrap();
        for chunk in lengths.chunks(6) {
            peer_b.stage_packets(
                chunk
                    .iter()
                    .map(|&len| data_packet([10, 0, 0, 1], [10, 0, 0, 2], len))
                    .collect(),
            );
        }

        // Control thread delegates staged draining to `awg-tun` via wake_fd
        // rather than racing an Inline send.
        a.send_staged_packets(&b_public);
        // Repeated wakeups while already queued coalesce cleanly.
        a.send_staged_packets(&b_public);

        assert!(
            wait_until(|| {
                b.recv_from_bind(IpFamily::V4);
                b.tun_writes.len() >= written + lengths.len()
            }),
            "awg-tun did not drain staged packets on wakeup"
        );
        let got: Vec<usize> = b.tun_writes[written..]
            .iter()
            .map(|packet| packet.len())
            .collect();
        assert_eq!(
            got, lengths,
            "staged packets drained via awg-tun must arrive strictly in order"
        );

        // Keepalive staged from the control thread also leaves via `awg-tun`.
        let rx_before = b.lookup_peer(&a.device_public_key()).unwrap().rx_bytes();
        a.send_keepalive(&b_public);
        assert!(
            wait_until(|| {
                b.recv_from_bind(IpFamily::V4);
                b.lookup_peer(&a.device_public_key()).unwrap().rx_bytes() > rx_before
            }),
            "keepalive staged by control thread did not drain via awg-tun"
        );

        a.stop_data_threads();
        assert!(a.threads.is_none());
    }

    #[test]
    fn worker_sink_drops_invalid_mac1_and_unknown_cookie_before_admitting() {
        use crate::device::cookie::CookieGenerator;
        use crate::device::noise::{
            MESSAGE_COOKIE_REPLY_SIZE, MESSAGE_INITIATION_SIZE, MESSAGE_RESPONSE_SIZE,
        };

        let server_priv = PrivateKey::from_bytes([0x71u8; 32]);
        let server_pub = server_priv.public_key();
        let wrong_pub = PrivateKey::from_bytes([0x72u8; 32]).public_key();
        let peer_pub = PrivateKey::from_bytes([0x73u8; 32]).public_key();

        let mut device = Device::new(None, None, Logger::new());
        device.set_workers(2);
        device.set_private_key(server_priv);
        device.new_peer(peer_pub).unwrap();
        let hs_index = device.new_handshake_index(peer_pub).unwrap();
        device.publish_snapshot();

        let shared = Arc::clone(&device.data);
        let (tx, rx) = crate::device::queue::event_channel();
        let mut queue = EventQueue::new(rx);
        let mut sink = WorkerSink::new(Arc::clone(&shared), tx, Waker::none(), Logger::new());

        let now = Instant::now();
        let ep = Endpoint::parse("198.51.100.55:51820").unwrap();

        // Build invalid-MAC1 initiation/response (signed for wrong key) and
        // unknown-receiver cookie reply.
        let mut bad_init = vec![0xAAu8; MESSAGE_INITIATION_SIZE];
        bad_init[..4].copy_from_slice(&MESSAGE_INITIATION_TYPE.to_le_bytes());
        CookieGenerator::new(&wrong_pub)
            .add_macs(&mut bad_init, now)
            .unwrap();

        let mut bad_resp = vec![0xBBu8; MESSAGE_RESPONSE_SIZE];
        bad_resp[..4].copy_from_slice(&MESSAGE_RESPONSE_TYPE.to_le_bytes());
        CookieGenerator::new(&wrong_pub)
            .add_macs(&mut bad_resp, now)
            .unwrap();

        let mut bad_cookie = vec![0xCCu8; MESSAGE_COOKIE_REPLY_SIZE];
        bad_cookie[..4].copy_from_slice(&MESSAGE_COOKIE_REPLY_TYPE.to_le_bytes());
        bad_cookie[4..8].copy_from_slice(&(hs_index.wrapping_add(1)).to_le_bytes());

        // Flood well past QUEUE_HANDSHAKE_SIZE: none may enter handshakes_waiting.
        for _ in 0..QUEUE_HANDSHAKE_SIZE * 2 {
            sink.handshake_message(
                MESSAGE_INITIATION_TYPE,
                &bad_init,
                bad_init.len(),
                ep.clone(),
                now,
            );
            sink.handshake_message(
                MESSAGE_RESPONSE_TYPE,
                &bad_resp,
                bad_resp.len(),
                ep.clone(),
                now,
            );
            sink.handshake_message(
                MESSAGE_COOKIE_REPLY_TYPE,
                &bad_cookie,
                bad_cookie.len(),
                ep.clone(),
                now,
            );
        }
        assert_eq!(
            shared.handshakes_waiting(),
            0,
            "invalid MAC1 and unknown-receiver cookies must never consume handshake queue slots"
        );
        assert!(!sink.flush());
        assert!(drained(&mut queue).is_empty());

        // Legitimate MAC1-valid initiation/response and known-receiver cookie pass through.
        let mut good_init = vec![0x11u8; MESSAGE_INITIATION_SIZE];
        good_init[..4].copy_from_slice(&MESSAGE_INITIATION_TYPE.to_le_bytes());
        CookieGenerator::new(&server_pub)
            .add_macs(&mut good_init, now)
            .unwrap();

        let mut good_resp = vec![0x22u8; MESSAGE_RESPONSE_SIZE];
        good_resp[..4].copy_from_slice(&MESSAGE_RESPONSE_TYPE.to_le_bytes());
        CookieGenerator::new(&server_pub)
            .add_macs(&mut good_resp, now)
            .unwrap();

        let mut good_cookie = vec![0x33u8; MESSAGE_COOKIE_REPLY_SIZE];
        good_cookie[..4].copy_from_slice(&MESSAGE_COOKIE_REPLY_TYPE.to_le_bytes());
        good_cookie[4..8].copy_from_slice(&hs_index.to_le_bytes());

        sink.handshake_message(
            MESSAGE_INITIATION_TYPE,
            &good_init,
            good_init.len(),
            ep.clone(),
            now,
        );
        sink.handshake_message(
            MESSAGE_RESPONSE_TYPE,
            &good_resp,
            good_resp.len(),
            ep.clone(),
            now,
        );
        sink.handshake_message(
            MESSAGE_COOKIE_REPLY_TYPE,
            &good_cookie,
            good_cookie.len(),
            ep,
            now,
        );
        assert_eq!(shared.handshakes_waiting(), 3);
        assert!(sink.flush());
        assert_eq!(drained(&mut queue).len(), 3);
    }

    #[test]
    fn unknown_receiver_flood_does_not_lock_snapshot_mutex() {
        let mut device = Device::new(None, None, Logger::new());
        device.set_workers(2);
        device.set_private_key(PrivateKey::from_bytes([0x81u8; 32]));
        let peer_pub = PrivateKey::from_bytes([0x82u8; 32]).public_key();
        device.new_peer(peer_pub).unwrap();
        device.publish_snapshot();

        let shared = Arc::clone(&device.data);
        let (tx, _rx) = crate::device::queue::event_channel();
        let mut sink = WorkerSink::new(Arc::clone(&shared), tx, Waker::none(), Logger::new());
        let mut snapshot = sink.current_snapshot();
        let locks_before = shared.snapshot_lock_count();

        // Simulate 1,000 spoofed transport packets with unknown receiver indices
        // hitting the miss refresh path: snapshot_gen never moved, so 0 mutex locks.
        for _ in 0..1_000 {
            assert!(!sink.refresh_snapshot(&mut snapshot));
        }
        assert_eq!(
            shared.snapshot_lock_count(),
            locks_before,
            "unknown-receiver refreshes must not lock DataShared::snapshot when snapshot_gen is unchanged"
        );

        // Once the control thread publishes a new snapshot, a single lock
        // refreshes the worker's view and observes the new keypair index.
        let kp_index = device.new_keypair_index(peer_pub).unwrap();
        device.publish_snapshot();
        assert!(sink.refresh_snapshot(&mut snapshot));
        assert_eq!(shared.snapshot_lock_count(), locks_before + 1);
        assert!(snapshot.lookup_index(kp_index).is_some());
    }

    #[test]
    fn worker_sink_handshake_precheck_refreshes_on_live_key_rotation_and_new_handshake_index() {
        use crate::device::cookie::CookieGenerator;
        use crate::device::noise::{
            MESSAGE_COOKIE_REPLY_SIZE, MESSAGE_INITIATION_SIZE, MESSAGE_RESPONSE_SIZE,
        };

        let key1 = PrivateKey::from_bytes([0x91u8; 32]);
        let pub1 = key1.public_key();
        let key2 = PrivateKey::from_bytes([0x92u8; 32]);
        let pub2 = key2.public_key();
        let peer_pub = PrivateKey::from_bytes([0x93u8; 32]).public_key();

        let mut device = Device::new(None, None, Logger::new());
        device.set_workers(2);
        device.set_private_key(key1);
        device.new_peer(peer_pub).unwrap();
        let old_hs_index = device.new_handshake_index(peer_pub).unwrap();
        device.publish_snapshot();

        let shared = Arc::clone(&device.data);
        let (tx, rx) = event_channel();
        let mut queue = EventQueue::new(rx);
        let mut sink = WorkerSink::new(Arc::clone(&shared), tx, Waker::none(), Logger::new());
        let now = Instant::now();
        let ep = Endpoint::parse("198.51.100.88:51820").unwrap();

        let build_signed = |msg_type: u32, size: usize, target_pub: &PublicKey| {
            let mut pkt = vec![0x42u8; size];
            pkt[..4].copy_from_slice(&msg_type.to_le_bytes());
            CookieGenerator::new(target_pub)
                .add_macs(&mut pkt, now)
                .unwrap();
            pkt
        };
        let build_cookie = |receiver: u32| {
            let mut pkt = vec![0x33u8; MESSAGE_COOKIE_REPLY_SIZE];
            pkt[..4].copy_from_slice(&MESSAGE_COOKIE_REPLY_TYPE.to_le_bytes());
            pkt[4..8].copy_from_slice(&receiver.to_le_bytes());
            pkt
        };

        let init_k1 = build_signed(MESSAGE_INITIATION_TYPE, MESSAGE_INITIATION_SIZE, &pub1);
        let init_k2 = build_signed(MESSAGE_INITIATION_TYPE, MESSAGE_INITIATION_SIZE, &pub2);
        let resp_k2 = build_signed(MESSAGE_RESPONSE_TYPE, MESSAGE_RESPONSE_SIZE, &pub2);

        // Before rotation, key1 passes and key2 is rejected.
        assert!(sink.handshake_precheck(MESSAGE_INITIATION_TYPE, &init_k1));
        assert!(!sink.handshake_precheck(MESSAGE_INITIATION_TYPE, &init_k2));

        // Live private_key rotation: existing WorkerSink refreshes its cached snapshot
        // and immediately accepts key2 initiation/response while rejecting key1.
        device.set_private_key(key2);
        device.publish_snapshot();
        assert!(
            !sink.handshake_precheck(MESSAGE_INITIATION_TYPE, &init_k1),
            "old key1 initiation must be rejected after live private_key rotation"
        );
        sink.handshake_message(
            MESSAGE_INITIATION_TYPE,
            &init_k2,
            init_k2.len(),
            ep.clone(),
            now,
        );
        sink.handshake_message(
            MESSAGE_RESPONSE_TYPE,
            &resp_k2,
            resp_k2.len(),
            ep.clone(),
            now,
        );
        assert_eq!(shared.handshakes_waiting(), 2);
        assert!(sink.flush());
        assert_eq!(drained(&mut queue).len(), 2);

        // Fresh handshake index publication: cookie for an unallocated index fails,
        // then after allocating + publishing a new handshake index the existing
        // WorkerSink refreshes and accepts a cookie targeting the new index.
        let fresh_hs_index = device.new_handshake_index(peer_pub).unwrap();
        assert_ne!(fresh_hs_index, old_hs_index);
        let fresh_cookie = build_cookie(fresh_hs_index);
        assert!(
            !sink.handshake_precheck(MESSAGE_COOKIE_REPLY_TYPE, &fresh_cookie),
            "unpublished handshake index must be rejected before publish_snapshot"
        );
        device.publish_snapshot();
        sink.handshake_message(
            MESSAGE_COOKIE_REPLY_TYPE,
            &fresh_cookie,
            fresh_cookie.len(),
            ep,
            now,
        );
        assert!(sink.flush());
        assert_eq!(drained(&mut queue).len(), 1);

        // `send_handshake_initiation` publishes its freshly allocated index
        // automatically so an existing WorkerSink accepts a matching cookie.
        device.up().unwrap();
        device.send_handshake_initiation(&peer_pub, false);
        let init_hs_index = device
            .lookup_peer(&peer_pub)
            .unwrap()
            .handshake()
            .local_index;
        assert_ne!(init_hs_index, 0);
        let init_cookie = build_cookie(init_hs_index);
        assert!(
            sink.handshake_precheck(MESSAGE_COOKIE_REPLY_TYPE, &init_cookie),
            "send_handshake_initiation must publish its fresh handshake index for WorkerSink"
        );
    }

    #[test]
    fn clear_staged_drains_releases_queued_peers_and_flags() {
        let mut device = Device::new(None, None, Logger::new());
        let peer_pub = key(0x55);
        device.new_peer(peer_pub).unwrap();
        let peer = device.peer_handle(&peer_pub).unwrap();

        assert!(device.data.queue_staged_drain(Arc::clone(&peer)));
        assert!(!device.data.queue_staged_drain(Arc::clone(&peer)));
        assert!(device.data.has_staged_drains());

        device.data.clear_staged_drains();
        assert!(!device.data.has_staged_drains());
        // Flag cleared so the peer can be queued again cleanly.
        assert!(device.data.queue_staged_drain(peer));
        device.data.clear_staged_drains();
    }

    #[test]
    fn set_workers_clamps_to_valid_range() {
        let mut device = Device::new(None, None, Logger::new());
        device.set_workers(0);
        assert_eq!(device.workers, 1);
        device.set_workers(1000);
        assert_eq!(device.workers, MAX_WORKERS);
        device.set_workers(4);
        assert_eq!(device.workers, 4);
    }

    #[test]
    fn fold_map_merges_linear_and_promoted_hashmap_paths() {
        let mut map = FoldMap::new();
        assert!(map.is_empty());
        let t0 = Instant::now();
        let at = |ms: u64| t0 + Duration::from_millis(ms);

        // Linear path (< FOLD_MAP_PROMOTE_AT = 16 peers).
        for i in 0..8u8 {
            let p = key(i);
            map.insert(&p, at(i as u64), false, false);
            map.insert(&p, at(i as u64 + 10), true, i % 2 == 0);
            map.insert(&p, at(i as u64 + 20), true, false);
        }
        assert_eq!(map.len(), 8);
        assert!(map.index.is_none());

        // Promoted HashMap path (>= 16, up to 500 distinct peers).
        for i in 8..500u16 {
            let mut raw = [0u8; 32];
            raw[..2].copy_from_slice(&i.to_le_bytes());
            let p = PublicKey::from_bytes(raw);
            map.insert(&p, at(1), false, false);
            map.insert(&p, at(2), true, false);
            map.insert(&p, at(3), true, true);
        }
        assert_eq!(map.len(), 500);
        assert!(map.index.is_some());

        let drained: Vec<_> = map.drain().collect();
        assert_eq!(drained.len(), 500);
        assert!(map.is_empty());
        assert!(map.index.is_none());

        let (_, first) = drained[0];
        assert_eq!(first.last, at(20));
        assert_eq!(first.first_data, Some(at(10)));
        assert!(first.more_data);
        assert!(first.flag);

        let (_, promoted) = drained[200];
        assert_eq!(promoted.last, at(3));
        assert_eq!(promoted.first_data, Some(at(2)));
        assert!(promoted.more_data);
        assert!(promoted.flag);
    }

    #[test]
    fn worker_sink_flush_does_not_block_on_full_channel_and_releases_counters() {
        use crate::device::queue::event_channel_with_capacity;

        let mut device = Device::new(None, None, Logger::new());
        let peer_a = key(0x41);
        let peer_b = key(0x42);
        device.new_peer(peer_a).unwrap();
        device.new_peer(peer_b).unwrap();
        device.workers = 2;
        device.up().unwrap();
        device.publish_snapshot();

        let (tx, rx) = event_channel_with_capacity(2);
        let mut queue = EventQueue::new(rx);
        let mut sink = WorkerSink::new(Arc::clone(&device.data), tx, Waker::none(), Logger::new());

        // Pre-fill the bounded channel to capacity (2).
        sink.events.try_send(Event::Close).unwrap();
        sink.events.try_send(Event::Close).unwrap();

        let now = Instant::now();
        // A dropped datagram must release its backlog count. Activity may
        // also be dropped, while required actions bypass this channel.
        assert!(device.data.admit_handshake());
        sink.pending.push(DataEvent::HandshakeMessage {
            msg_type: 1,
            packet: vec![1, 2, 3],
            wire_len: 3,
            endpoint: Endpoint::parse("127.0.0.1:51820").unwrap(),
            now,
        });
        sink.handshake_needed(device.lookup_peer(&peer_a).unwrap());
        sink.keypair_confirmed(device.lookup_peer(&peer_b).unwrap(), 99);
        sink.transport_received(&peer_a, now, true, false);
        sink.transport_sent(&peer_b, now, true, true);
        assert!(!sink.flush());
        assert_eq!(device.data.handshakes_waiting(), 0);
        assert!(sink.pending.is_empty());
        assert!(sink.received.is_empty());
        assert!(sink.sent.is_empty());
        assert_eq!(queue.drain_batch(), 2);
        assert!(matches!(queue.pop(), Some(Event::Close)));
        assert!(matches!(queue.pop(), Some(Event::Close)));
        let (actions, more) = device.data.take_actions();
        assert!(!more);
        assert_eq!(actions.len(), 2);
        assert_eq!(actions[0].0, peer_a);
        assert_eq!(actions[1].0, peer_b);
        assert_eq!(actions[1].1, PeerAction::KeypairConfirmed(99));
    }

    #[test]
    fn publish_snapshot_continues_while_threads_running_even_after_set_workers_one() {
        let mut device = Device::new(None, None, Logger::new());
        device.set_workers(2);
        device.new_peer(key(1)).unwrap();

        let stop_fd = eventfd_create().unwrap();
        device.threads = Some(DataThreads {
            stop_fd,
            tx_wake_fd: -1,
            handles: Vec::new(),
            pool: None,
            shared: Arc::clone(&device.data),
        });

        device.set_workers(1);
        device.new_peer(key(2)).unwrap();
        device.publish_snapshot();
        assert!(
            device.data.snapshot().peer(&key(2)).is_some(),
            "publish_snapshot must continue updating running threads even after set_workers(1)"
        );

        device.stop_data_threads();
    }

    #[test]
    fn worker_run_rx_recovers_from_transient_enobufs_without_spinning() {
        let a_priv = PrivateKey::from_bytes([0x51u8; 32]);
        let b_priv = PrivateKey::from_bytes([0x52u8; 32]);
        let a_pub = a_priv.public_key();
        let b_pub = b_priv.public_key();

        let (bind_b, b_port) = UdpBind::open(0).unwrap();
        let mut b = Device::new(None, Some(bind_b), Logger::new());
        b.set_private_key(b_priv);
        b.set_workers(2);
        b.new_peer(a_pub).unwrap();
        b.up().unwrap();

        let bind_ref = b.bind.clone().unwrap();
        bind_ref.inject_recv_error_for_calls(libc::ENOBUFS, 2);

        let control = b.event_sender();
        let handle = std::thread::spawn(move || {
            b.run().unwrap();
            b
        });

        let mut a = loopback(a_priv);
        a.new_peer(b_pub).unwrap();
        a.lookup_peer(&b_pub)
            .unwrap()
            .set_endpoint(Endpoint::parse(&format!("127.0.0.1:{b_port}")).unwrap());
        a.up().unwrap();

        let start = Instant::now();
        a.send_handshake_initiation(&b_pub, false);
        assert!(
            wait_until(|| {
                a.recv_from_bind(IpFamily::V4);
                a.lookup_peer(&b_pub)
                    .unwrap()
                    .keypairs()
                    .current()
                    .is_some()
            }),
            "worker run_rx did not recover from ENOBUFS and complete handshake"
        );
        let elapsed = start.elapsed();
        assert!(
            elapsed >= Duration::from_millis(25),
            "expected >= 25ms exponential backoff, got {elapsed:?}"
        );
        assert!(
            bind_ref.recv_batch_call_count() <= 4,
            "run_rx spun during ENOBUFS backoff: recv_batch called {} times",
            bind_ref.recv_batch_call_count()
        );

        // With `workers = 2`, the socket fd belongs to `run_rx` (which drops
        // short garbage datagrams without waking the control loop). Send an
        // authenticated keepalive so `run_rx` reports to the control thread
        // via its wake eventfd and `b.run()` observes `Event::Close`.
        control.send(Event::Close).unwrap();
        assert!(
            wait_until(|| {
                a.send_keepalive(&b_pub);
                handle.is_finished()
            }),
            "B did not shut down after Event::Close"
        );
        let b = handle.join().unwrap();
        assert!(b.is_closed());
    }

    #[test]
    fn down_and_live_rebind_are_bounded_under_tx_wouldblock() {
        use crate::device::noise::DerivedKeypair;
        use crate::device::peer::Keypair;
        use std::net::{TcpListener, TcpStream};
        use std::os::fd::AsRawFd;

        // Build a saturated non-blocking AF_INET socket whose POLLOUT is unset
        // so sendmsg returns EAGAIN/WouldBlock and poll(POLLOUT) would stall.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let cli = TcpStream::connect(addr).unwrap();
        let _srv = listener.accept().unwrap();
        cli.set_nonblocking(true).unwrap();
        let filler = [0x42u8; 8192];
        loop {
            // SAFETY: `cli` is an open non-blocking socket; `filler` is a valid read buffer.
            let n = unsafe {
                libc::send(
                    cli.as_raw_fd(),
                    filler.as_ptr().cast(),
                    filler.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if n < 0 {
                assert_eq!(io::Error::last_os_error().kind(), io::ErrorKind::WouldBlock);
                break;
            }
        }

        let (bind, _port) = UdpBind::open(0).unwrap();
        // Replace bind's fd4 with a duplicate of the saturated socket so
        // send_buffers hits WouldBlock.
        // SAFETY: `cli` and `bind.fd4()` are valid open fds owned by this test.
        assert_eq!(
            unsafe { libc::dup2(cli.as_raw_fd(), bind.fd4()) },
            bind.fd4()
        );

        let mut device = Device::new(None, Some(bind), Logger::new());
        let peer_pub = key(0x61);
        device.new_peer(peer_pub).unwrap();
        device
            .lookup_peer(&peer_pub)
            .unwrap()
            .set_endpoint(Endpoint::parse(&format!("127.0.0.1:{}", addr.port())).unwrap());
        let kp = Keypair::from_derived(
            &DerivedKeypair {
                send_key: [0x77u8; 32],
                recv_key: [0x88u8; 32],
                is_initiator: true,
            },
            Instant::now(),
            0x1111,
            0xBEEF,
        );
        device
            .lookup_peer(&peer_pub)
            .unwrap()
            .keypairs_mut()
            .rotate(kp, true);
        device.set_workers(2);
        device.up().unwrap();
        device.publish_snapshot();

        // 1. Direct Pipeline::send_all with 24 in-flight containers while
        //    sink.closing() is true must exit immediately on first WouldBlock.
        let pool = Arc::new(Pool::new(2).unwrap());
        let mut pipeline = Pipeline::new(pool);
        let mut sink = WorkerSink::new(
            Arc::clone(&device.data),
            device.event_sender(),
            Waker::none(),
            Logger::new(),
        );
        let snapshot = device.snapshot();
        let peer = device.peer_handle(&peer_pub).unwrap();
        let bind_ref = device.bind.clone().unwrap();
        let tx_io = TxIo {
            tun: None,
            bind: Some(&bind_ref),
            logger: Logger::new(),
        };
        // Keep all 24 containers in one open super-packet batch so setup does
        // not flush before `set_stopping(true)`.
        pipeline.start_group(true);
        for _ in 0..24 {
            pipeline.transmit(
                &mut sink,
                &snapshot,
                tx_io,
                &peer_pub,
                &peer,
                vec![data_packet([10, 0, 0, 1], [10, 0, 0, 2], 64)],
            );
        }
        pipeline.close_batch();
        assert!(!pipeline.is_empty());
        device.data.set_stopping(true);
        let start = Instant::now();
        pipeline.send_all(&mut sink, tx_io);
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_millis(500),
            "Pipeline::send_all stalled for {elapsed:?} under WouldBlock during shutdown"
        );
        assert!(pipeline.is_empty());
        device.data.set_stopping(false);

        // 2. Real Device::down() and live listen_port rebind with running
        //    DataThreads attached must both complete strictly within < 500 ms.
        let attach_tx_thread = |dev: &mut Device| {
            let stop_fd = eventfd_create().unwrap();
            let tx_wake_fd = eventfd_create().unwrap();
            let pool = Arc::new(Pool::new(2).unwrap());
            let poller = Poller::new(&[stop_fd, tx_wake_fd]).unwrap();
            let sink = dev.worker_sink().unwrap();
            let bind = dev.bind.clone();
            let pool_t = Arc::clone(&pool);
            let handle = std::thread::Builder::new()
                .name("awg-tun-bp-test".to_string())
                .spawn(move || run_tx(sink, poller, pool_t, None, bind, stop_fd, tx_wake_fd))
                .unwrap();
            dev.threads = Some(DataThreads {
                stop_fd,
                tx_wake_fd,
                handles: vec![handle],
                pool: Some(pool),
                shared: Arc::clone(&dev.data),
            });
        };

        attach_tx_thread(&mut device);
        let start = Instant::now();
        device.ipc_set_listen_port(0).unwrap();
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "live listen_port rebind took {:?}",
            start.elapsed()
        );

        let rebound_fd4 = device.bind.as_ref().unwrap().fd4();
        // SAFETY: `cli` and `rebound_fd4` are valid open fds owned by this test.
        assert_eq!(
            unsafe { libc::dup2(cli.as_raw_fd(), rebound_fd4) },
            rebound_fd4
        );
        attach_tx_thread(&mut device);
        let start = Instant::now();
        device.down().unwrap();
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "Device::down() took {:?}",
            start.elapsed()
        );
    }
}
