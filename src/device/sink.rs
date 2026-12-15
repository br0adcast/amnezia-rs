//! The seam between the per-packet path and the control plane.
//!
//! The per-packet code never reaches into the device directly. Every point
//! where it used to call back into the device (a handshake message, a keypair
//! confirmed on the wire, the timer bookkeeping after a packet, a socket
//! failure) goes through this trait instead. The single-threaded device
//! implements it by calling exactly the functions it called before, in the same
//! order, so its behaviour does not change; worker threads implement it by
//! batching those calls into events for the control thread.

use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::conn::{Endpoint, IpFamily};
use crate::crypto::PublicKey;

use super::device::Device;
use super::noise::{MESSAGE_COOKIE_REPLY_TYPE, MESSAGE_INITIATION_TYPE, MESSAGE_RESPONSE_TYPE};
use super::peer::Peer;
use super::snapshot::Snapshot;
use super::timers::Activity;

/// Minimum backoff before re-arming a UDP socket after a transient RX error
/// (`ENOBUFS`/`ENOMEM`).
pub(super) const RX_RETRY_MIN: Duration = Duration::from_millis(10);
/// Maximum exponential backoff cap for transient RX socket errors.
pub(super) const RX_RETRY_MAX: Duration = Duration::from_millis(500);

/// Classification of non-`WouldBlock`/`Interrupted` UDP receive errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RecvFailure {
    /// Transient kernel buffer/memory exhaustion (`ENOBUFS`/`ENOMEM`); pause
    /// epoll interest briefly with exponential backoff and re-arm later.
    Transient,
    /// Permanent per-family socket failure; stop polling this address family.
    PermanentFamily,
    /// Dead descriptor (`EBADF`/`ENOTSOCK`); shut the device down.
    FatalFd,
}

/// Classifies an OS receive error returned by `recvmmsg(2)` / `recvfrom(2)`.
pub(super) fn classify_recv_error(err: &io::Error) -> RecvFailure {
    match err.raw_os_error() {
        Some(libc::ENOBUFS) | Some(libc::ENOMEM) => RecvFailure::Transient,
        Some(libc::EBADF) | Some(libc::ENOTSOCK) => RecvFailure::FatalFd,
        _ => RecvFailure::PermanentFamily,
    }
}

#[derive(Debug, Clone, Copy)]
struct RxFamilyRetry {
    paused_until: Option<Instant>,
    next_delay: Duration,
}

impl RxFamilyRetry {
    const fn new() -> Self {
        Self {
            paused_until: None,
            next_delay: RX_RETRY_MIN,
        }
    }
}

/// Per-address-family exponential backoff state for transient UDP RX errors.
///
/// While a family is paused (`paused_until.is_some()`), its descriptor is
/// removed from `epoll` so a level-triggered `EPOLLIN` or error condition does
/// not busy-spin while kernel buffers recover.
#[derive(Debug, Clone)]
pub(super) struct RxBackoffState {
    entries: [RxFamilyRetry; 2],
}

impl Default for RxBackoffState {
    fn default() -> Self {
        Self::new()
    }
}

impl RxBackoffState {
    const FAMILIES: [IpFamily; 2] = [IpFamily::V4, IpFamily::V6];

    pub(super) const fn new() -> Self {
        Self {
            entries: [RxFamilyRetry::new(), RxFamilyRetry::new()],
        }
    }

    const fn index(family: IpFamily) -> usize {
        match family {
            IpFamily::V4 => 0,
            IpFamily::V6 => 1,
        }
    }

    /// Pauses `family` from `now` for its current backoff delay and doubles the
    /// delay for consecutive transient failures up to [`RX_RETRY_MAX`].
    pub(super) fn pause(&mut self, family: IpFamily, now: Instant) {
        let entry = &mut self.entries[Self::index(family)];
        let delay = entry.next_delay;
        entry.paused_until = Some(now + delay);
        entry.next_delay = delay.saturating_mul(2).min(RX_RETRY_MAX);
    }

    /// Pops all families whose pause deadline has elapsed by `now`.
    ///
    /// Keeps `next_delay` elevated until [`Self::mark_ok`] observes a
    /// successful receive so repeated failures stay backed off.
    pub(super) fn take_due(&mut self, now: Instant) -> Vec<IpFamily> {
        let mut due = Vec::new();
        for (idx, family) in Self::FAMILIES.into_iter().enumerate() {
            let entry = &mut self.entries[idx];
            if entry.paused_until.is_some_and(|until| until <= now) {
                entry.paused_until = None;
                due.push(family);
            }
        }
        due
    }

    /// Earliest pause deadline across both families, if any.
    pub(super) fn next_deadline(&self) -> Option<Instant> {
        self.entries
            .iter()
            .filter_map(|entry| entry.paused_until)
            .min()
    }

    /// Wait timeout in milliseconds for `epoll_wait` (`-1` when nothing is
    /// paused, `0` when already due, `>= 1` when waiting on a future deadline).
    pub(super) fn wait_timeout_ms(&self, now: Instant) -> libc::c_int {
        let Some(deadline) = self.next_deadline() else {
            return -1;
        };
        let left = deadline.saturating_duration_since(now);
        if left.is_zero() {
            0
        } else {
            left.as_micros().div_ceil(1000).clamp(1, i32::MAX as u128) as libc::c_int
        }
    }

    /// Clears any pause on `family` and resets its backoff to [`RX_RETRY_MIN`].
    pub(super) fn mark_ok(&mut self, family: IpFamily) {
        self.clear(family);
    }

    /// Resets backoff state for `family`.
    pub(super) fn clear(&mut self, family: IpFamily) {
        self.entries[Self::index(family)] = RxFamilyRetry::new();
    }

    /// Resets backoff state for all families.
    pub(super) fn clear_all(&mut self) {
        self.entries = [RxFamilyRetry::new(), RxFamilyRetry::new()];
    }
}

pub(super) trait Sink {
    /// A current view of the routing state. Taken at the start of a batch and
    /// again when a lookup fails, because the control plane may have changed
    /// the index table since the last view.
    fn current_snapshot(&mut self) -> Arc<Snapshot>;

    /// Returns `Some(fresh)` iff a newer snapshot than `current` has been
    /// published. Worker sinks check an atomic generation counter first so
    /// unknown-receiver floods never contend on the snapshot mutex or bump
    /// `Arc` reference counts.
    fn newer_snapshot(&mut self, current: &Arc<Snapshot>) -> Option<Arc<Snapshot>> {
        let fresh = self.current_snapshot();
        (!Arc::ptr_eq(&fresh, current)).then_some(fresh)
    }

    /// Updates `current` in place if a newer snapshot has been published,
    /// returning `true` iff `current` changed.
    fn refresh_snapshot(&mut self, current: &mut Arc<Snapshot>) -> bool {
        if let Some(fresh) = self.newer_snapshot(current) {
            *current = fresh;
            true
        } else {
            false
        }
    }

    /// An initiation, response or cookie reply, already un-masked, together
    /// with the original on-wire datagram length `wire_len`.
    fn handshake_message(
        &mut self,
        msg_type: u32,
        message: &[u8],
        wire_len: usize,
        endpoint: Endpoint,
        now: Instant,
    );

    /// The peer's incoming keypair was just promoted by its first transport
    /// message. Its displaced index stays with the peer until cleanup.
    fn keypair_confirmed(&mut self, peer: &Peer, unix_nanos: i64);

    /// Bookkeeping after an authenticated transport message: the rekey check
    /// and the timers, then, if the message confirmed a keypair, the packets
    /// that were staged waiting for it.
    fn transport_received(&mut self, peer: &PublicKey, now: Instant, data: bool, confirmed: bool);

    /// The UDP socket for `family` failed with a classified receive error.
    fn receive_failed(&mut self, family: IpFamily, failure: RecvFailure);

    /// A UDP receive on `family` succeeded; resets any transient backoff state.
    fn receive_ok(&mut self, family: IpFamily) {
        let _ = family;
    }

    /// Whether the device is shutting down; batch loops stop early.
    fn closing(&self) -> bool;

    /// Whether the device is closed for good. Unlike [`Sink::closing`] it stays
    /// false while the data threads stop for a `down` or a new listen port, so
    /// what is sealed already still leaves.
    fn closed(&self) -> bool;

    /// Whether the device is up. Nothing is encrypted or sent while it is not.
    fn device_up(&self) -> bool;

    /// `peer` has packets waiting but no current keypair fit for sending.
    fn handshake_needed(&mut self, peer: &Peer);

    /// Bookkeeping after a batch of transport messages went out to `peer`: the
    /// timers, then, if the whole batch left, the rekey check. `data` when the
    /// batch carried more than keepalives.
    fn transport_sent(&mut self, peer: &PublicKey, now: Instant, data: bool, sent: bool);

    /// A TUN read carried a segmentation-offload packet, split into `segments`.
    fn tun_split(&mut self, segments: usize);

    /// A TUN read carried a segmentation-offload packet this build cannot
    /// split; it was dropped.
    fn tun_split_failed(&mut self);

    /// Reading the TUN failed for good; the device shuts down.
    fn tun_read_failed(&mut self);

    /// Test-only capture of what reached the TUN, so tests without a TUN can
    /// observe the receive path.
    #[cfg(test)]
    fn record_tun_write(&mut self, data: &[u8]);
}

/// The single-threaded device is its own control plane: every call the
/// per-packet path makes lands on exactly the function it used to call
/// directly, in the same order.
impl Sink for Device {
    fn current_snapshot(&mut self) -> Arc<Snapshot> {
        self.snapshot()
    }

    /// Inline there is no queue between reading a handshake message and
    /// handling it: what waits in Go's handshake queue waits in the socket
    /// here, where this thread cannot count it without reading it. A drain
    /// reads the socket until it runs dry, in at most `UDP_RECV_BATCH` = 128
    /// reads, so the handshake messages one drain has read piled up while the
    /// thread was busy with what came before them; their count stands for Go's
    /// queue depth. A read is one datagram or, with UDP GRO, a run of
    /// same-size datagrams from one sender, each of them counted. GRO is on by
    /// default from Linux 5.12 (`UDP_GRO_MIN_KERNEL` in `conn.rs`) and off
    /// below it, as on RouterOS 7 (Linux 5.6.3), where every read is one
    /// datagram. So the count reaches the threshold of 128 only when every read
    /// of a full drain is a handshake message, or when handshake messages come
    /// in such runs. It includes the message being handled, or a drain without
    /// GRO could never reach it. One handshake message per drain never loads
    /// the device, however many arrive in a second.
    fn handshake_message(
        &mut self,
        msg_type: u32,
        message: &[u8],
        wire_len: usize,
        endpoint: Endpoint,
        now: Instant,
    ) {
        self.handshake_backlog += 1;
        self.handle_handshake_message(msg_type, message, wire_len, endpoint, now);
    }

    fn keypair_confirmed(&mut self, peer: &Peer, unix_nanos: i64) {
        if let Some(index) = peer.keypairs_mut().take_displaced() {
            self.index_table.delete(index);
        }
        self.timers_handshake_complete(&peer.public_key(), unix_nanos);
    }

    fn transport_received(&mut self, peer: &PublicKey, now: Instant, data: bool, confirmed: bool) {
        self.after_transport_received(peer, now, data.then_some(now), false, confirmed, false);
    }

    fn receive_failed(&mut self, family: IpFamily, failure: RecvFailure) {
        // A non-transient error on a level-triggered fd would be reported by
        // epoll on every wait, hot-spinning the loop. A dead descriptor (or an
        // already-closing device) shuts the loop down; a transient ENOBUFS or
        // ENOMEM removes the fd temporarily with exponential backoff; any other
        // error drops the fd permanently from the interest set.
        if failure == RecvFailure::FatalFd || self.is_closed() {
            self.close();
        } else if failure == RecvFailure::Transient {
            self.deregister_bind_family(family);
            self.rx_retry.pause(family, Instant::now());
        } else {
            self.rx_retry.clear(family);
            self.deregister_bind_family(family);
        }
    }

    fn receive_ok(&mut self, family: IpFamily) {
        self.rx_retry.mark_ok(family);
    }

    fn closing(&self) -> bool {
        self.is_closed()
    }

    fn closed(&self) -> bool {
        self.is_closed()
    }

    fn device_up(&self) -> bool {
        self.is_up()
    }

    fn handshake_needed(&mut self, peer: &Peer) {
        self.send_handshake_initiation(&peer.public_key(), false);
    }

    fn transport_sent(&mut self, peer: &PublicKey, now: Instant, data: bool, sent: bool) {
        self.after_transport_sent(peer, now, data.then_some(now), sent, false);
    }

    fn tun_split(&mut self, segments: usize) {
        self.data.note_split(segments, self.logger);
    }

    fn tun_split_failed(&mut self) {
        self.data.note_split_failed();
    }

    fn tun_read_failed(&mut self) {
        self.close();
    }

    #[cfg(test)]
    fn record_tun_write(&mut self, data: &[u8]) {
        self.tun_writes.push(data.to_vec());
    }
}

impl Device {
    /// Handles an initiation, response or cookie reply, whichever path it came
    /// by; the caller has set the handshake backlog it came with.
    pub(super) fn handle_handshake_message(
        &mut self,
        msg_type: u32,
        message: &[u8],
        wire_len: usize,
        endpoint: Endpoint,
        now: Instant,
    ) {
        match msg_type {
            MESSAGE_INITIATION_TYPE => self.handle_initiation(message, wire_len, endpoint, now),
            MESSAGE_RESPONSE_TYPE => self.handle_response(message, wire_len, endpoint, now),
            MESSAGE_COOKIE_REPLY_TYPE => self.handle_cookie_reply(message, endpoint, now),
            _ => {}
        }
    }

    /// The control plane's share of transport messages received from `peer`:
    /// the rekey check, then the timers (the keepalives restart from `last`,
    /// the data timer from `first_data`, and `more_data` says a second data
    /// packet came), then, if a keypair was just confirmed, the packets that
    /// were staged waiting for it.
    ///
    /// `reorder` for what a data thread reported. The two directions reach
    /// this thread separately, each up to `ACTIVITY_INTERVAL` late, and their
    /// effects on the keepalive and handshake timers do not commute: a sent
    /// report applied already that happened after this one is applied again,
    /// so the timers end as that later send left them.
    pub(super) fn after_transport_received(
        &mut self,
        peer: &PublicKey,
        last: Instant,
        first_data: Option<Instant>,
        more_data: bool,
        confirmed: bool,
        reorder: bool,
    ) {
        self.keep_key_fresh_receiving(peer);
        self.timers_any_authenticated_packet_traversal(peer, last);
        let activity = Activity {
            last,
            first_data,
            more_data,
        };
        self.received_timers(peer, activity);
        if let Some(sent) = self
            .timers
            .note_received(peer, activity)
            .filter(|_| reorder)
        {
            self.sent_timers(peer, sent);
        }
        if confirmed {
            self.send_staged_packets(peer);
        }
    }

    /// The control plane's share of transport messages sent to `peer`: the
    /// timers, then, if a batch went out whole, the rekey check. `reorder` as
    /// for [`Device::after_transport_received`], the other way round.
    pub(super) fn after_transport_sent(
        &mut self,
        peer: &PublicKey,
        last: Instant,
        first_data: Option<Instant>,
        sent: bool,
        reorder: bool,
    ) {
        self.timers_any_authenticated_packet_traversal(peer, last);
        let activity = Activity {
            last,
            first_data,
            more_data: false,
        };
        self.sent_timers(peer, activity);
        if let Some(received) = self.timers.note_sent(peer, activity).filter(|_| reorder) {
            self.received_timers(peer, received);
        }
        if sent {
            self.keep_key_fresh_sending(peer);
        }
    }

    /// What received activity does to the keepalive and handshake timers.
    fn received_timers(&mut self, peer: &PublicKey, activity: Activity) {
        self.timers_any_authenticated_packet_received(peer);
        if let Some(at) = activity.first_data {
            self.timers_data_received(peer, at);
            if activity.more_data {
                // The second data packet finds the keepalive timer running and
                // records that another keepalive is owed, as it would have.
                self.timers_data_received(peer, activity.last);
            }
        }
    }

    /// What sent activity does to the keepalive and handshake timers.
    fn sent_timers(&mut self, peer: &PublicKey, activity: Activity) {
        self.timers_any_authenticated_packet_sent(peer);
        if let Some(at) = activity.first_data {
            self.timers_data_sent(peer, at);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_recv_error_splits_transient_permanent_and_fatal() {
        assert_eq!(
            classify_recv_error(&io::Error::from_raw_os_error(libc::ENOBUFS)),
            RecvFailure::Transient
        );
        assert_eq!(
            classify_recv_error(&io::Error::from_raw_os_error(libc::ENOMEM)),
            RecvFailure::Transient
        );
        assert_eq!(
            classify_recv_error(&io::Error::from_raw_os_error(libc::EBADF)),
            RecvFailure::FatalFd
        );
        assert_eq!(
            classify_recv_error(&io::Error::from_raw_os_error(libc::ENOTSOCK)),
            RecvFailure::FatalFd
        );
        assert_eq!(
            classify_recv_error(&io::Error::from_raw_os_error(libc::ECONNREFUSED)),
            RecvFailure::PermanentFamily
        );
        assert_eq!(
            classify_recv_error(&io::Error::from_raw_os_error(libc::EIO)),
            RecvFailure::PermanentFamily
        );
    }

    #[test]
    fn rx_backoff_state_exponential_cap_reset_and_non_spinning_timeout() {
        let mut backoff = RxBackoffState::new();
        let t0 = Instant::now();
        assert_eq!(backoff.next_deadline(), None);
        assert_eq!(backoff.wait_timeout_ms(t0), -1);

        let expected_delays_ms = [10u64, 20, 40, 80, 160, 320, 500, 500];
        let mut now = t0;
        for delay_ms in expected_delays_ms {
            backoff.pause(IpFamily::V4, now);
            let deadline = backoff.next_deadline().expect("V4 should be paused");
            assert_eq!(
                deadline.duration_since(now),
                Duration::from_millis(delay_ms)
            );
            // Sub-millisecond remaining wait must round up to >= 1ms (no spin).
            let almost_due = deadline - Duration::from_micros(100);
            assert_eq!(backoff.wait_timeout_ms(almost_due), 1);
            assert!(backoff.take_due(almost_due).is_empty());

            now = deadline;
            assert_eq!(backoff.wait_timeout_ms(now), 0);
            assert_eq!(backoff.take_due(now), vec![IpFamily::V4]);
            assert_eq!(backoff.next_deadline(), None);
        }

        // V6 remains independent and mark_ok resets V4 back to RX_RETRY_MIN.
        backoff.mark_ok(IpFamily::V4);
        backoff.pause(IpFamily::V4, now);
        assert_eq!(
            backoff.next_deadline().unwrap().duration_since(now),
            RX_RETRY_MIN
        );

        backoff.pause(IpFamily::V6, now);
        assert_eq!(
            backoff.take_due(now + RX_RETRY_MIN),
            vec![IpFamily::V4, IpFamily::V6]
        );
        backoff.clear_all();
        assert_eq!(backoff.next_deadline(), None);
    }
}
