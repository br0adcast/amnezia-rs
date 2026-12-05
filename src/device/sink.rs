//! The seam between the per-packet path and the control plane.
//!
//! The per-packet code never reaches into the device directly. Every point
//! where it used to call back into the device (a handshake message, a keypair
//! confirmed on the wire, the timer bookkeeping after a packet, a socket
//! failure) goes through this trait instead. The single-threaded device
//! implements it by calling exactly the functions it called before, in the same
//! order, so its behaviour does not change; worker threads implement it by
//! batching those calls into events for the control thread.

use std::sync::Arc;
use std::time::Instant;

use crate::conn::{Endpoint, IpFamily};
use crate::crypto::PublicKey;

use super::device::Device;
use super::noise::{MESSAGE_COOKIE_REPLY_TYPE, MESSAGE_INITIATION_TYPE, MESSAGE_RESPONSE_TYPE};
use super::snapshot::Snapshot;
use super::timers::Activity;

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
    /// message; `removed` are the index-table entries that promotion displaced.
    fn keypair_confirmed(&mut self, peer: &PublicKey, removed: Vec<u32>, unix_nanos: i64);

    /// Bookkeeping after an authenticated transport message: the rekey check
    /// and the timers, then, if the message confirmed a keypair, the packets
    /// that were staged waiting for it.
    fn transport_received(&mut self, peer: &PublicKey, now: Instant, data: bool, confirmed: bool);

    /// The UDP socket for `family` failed; `fd_gone` when the descriptor itself
    /// is dead rather than merely erroring.
    fn receive_failed(&mut self, family: IpFamily, fd_gone: bool);

    /// Whether the device is shutting down; batch loops stop early.
    fn closing(&self) -> bool;

    /// Whether the device is closed for good. Unlike [`Sink::closing`] it stays
    /// false while the data threads stop for a `down` or a new listen port, so
    /// what is sealed already still leaves.
    fn closed(&self) -> bool;

    /// Whether the device is up. Nothing is encrypted or sent while it is not.
    fn device_up(&self) -> bool;

    /// `peer` has packets waiting but no current keypair fit for sending.
    fn handshake_needed(&mut self, peer: &PublicKey);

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

    fn keypair_confirmed(&mut self, peer: &PublicKey, removed: Vec<u32>, unix_nanos: i64) {
        for index in removed {
            self.index_table.delete(index);
        }
        self.timers_handshake_complete(peer, unix_nanos);
    }

    fn transport_received(&mut self, peer: &PublicKey, now: Instant, data: bool, confirmed: bool) {
        self.after_transport_received(peer, now, data.then_some(now), false, confirmed, false);
    }

    fn receive_failed(&mut self, family: IpFamily, fd_gone: bool) {
        // A non-transient error on a level-triggered fd would be reported by
        // epoll on every wait, hot-spinning the loop. A dead descriptor (or an
        // already-closing device) shuts the loop down; any other error drops the
        // fd from the interest set, like Go's receive goroutine exiting.
        if fd_gone || self.is_closed() {
            self.close();
        } else {
            self.deregister_bind_family(family);
        }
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

    fn handshake_needed(&mut self, peer: &PublicKey) {
        self.send_handshake_initiation(peer, false);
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
