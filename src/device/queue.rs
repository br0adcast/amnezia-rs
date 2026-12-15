//! Single-threaded event queue for the device core.
//!
//! Architecture ruling (T1.10): the v1 core is owned by the epoll loop thread
//! (T1.12). External callers (UAPI/IPC, T1.13) never touch `Device` directly;
//! they push [`Event`]s onto an [`std::sync::mpsc`] channel and the loop drains
//! them in batches of at most [`QUEUE_BATCH_SIZE`].

use std::collections::VecDeque;
use std::sync::mpsc::{self, Receiver, Sender, SyncSender, TryRecvError};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use super::dataplane::Waker;

use crate::conn::{Endpoint, IpFamily};
use crate::crypto::PublicKey;

/// Maximum number of events drained from the channel into one batch
/// (`IdealBatchSize`-style processed batch, but sized for the control plane).
pub const QUEUE_BATCH_SIZE: usize = 64;

/// Capacity of the per-peer staged-packet queue before a handshake exists
/// (`QueueStagedSize`, `conn.IdealBatchSize`).
pub const QUEUE_STAGED_SIZE: usize = 128;

/// Per-peer timer identity carried by [`Event::TimerArm`]/[`Event::TimerFire`].
///
/// T1.11 owns the authoritative definition in [`super::timers`]; this re-export
/// keeps the T1.10 event API stable.
pub use super::timers::TimerKind;

/// A unit of work for the device event loop.
///
/// Variants carry owned data so the enum can cross the channel boundary.
/// Sender-side clones of the data path (`Peer`) push these; the loop drains
/// them via [`EventQueue`].
pub enum Event {
    /// An outbound handshake control packet (initiation/response/cookie) to
    /// transmit to `peer`'s endpoint. The packet bytes are produced by the
    /// noise/cookie layer (T1.12); T1.10 only defines the event.
    Handshake { peer: PublicKey, packet: Vec<u8> },
    /// Staged encrypted transport buffers to flush once a handshake exists
    /// (`peer.queue.staged`).
    Send {
        peer: PublicKey,
        buffers: Vec<Vec<u8>>,
    },
    /// A raw datagram received on the UDP bind; untrusted until the data path
    /// validates it (inbound handshakes also arrive this way).
    Recv {
        endpoint: Endpoint,
        family: IpFamily,
        packet: Vec<u8>,
    },
    /// One or more datagrams to transmit over the UDP bind.
    UdpSend {
        endpoint: Endpoint,
        packets: Vec<Vec<u8>>,
    },
    /// A decrypted packet to write to the TUN device.
    Write { packet: Vec<u8> },
    /// Arm a per-peer timer (T1.11).
    TimerArm {
        peer: PublicKey,
        kind: TimerKind,
        timeout: Duration,
    },
    /// A per-peer timer expired (T1.11).
    TimerFire { peer: PublicKey, kind: TimerKind },
    /// Apply a UAPI `set=1` request (T1.13).
    IpcSet { data: Vec<u8> },
    /// Answer a UAPI `get=1` request; the reply is written back on `reply`
    /// (T1.13).
    IpcGet { reply: EventReply },
    /// Shut the device down.
    Close,
    /// Something a data thread reported (see [`DataEvent`]).
    Data(DataEvent),
}

/// What a data thread reports to the control thread.
///
/// The single-threaded device does this bookkeeping inline through its `Sink`;
/// a worker thread queues it instead, one batch at a time, with the per-packet
/// timer calls folded into one entry per peer and direction.
pub enum DataEvent {
    /// An initiation, response or cookie reply, already un-masked.
    HandshakeMessage {
        msg_type: u32,
        packet: Vec<u8>,
        /// Original on-wire UDP datagram length (used to bound cookie replies
        /// against UDP reflection amplification).
        wire_len: usize,
        endpoint: Endpoint,
        now: Instant,
    },
    /// A keypair was confirmed by its first transport message; `removed` are
    /// the index entries the promotion displaced.
    KeypairConfirmed {
        peer: PublicKey,
        removed: Vec<u32>,
        unix_nanos: i64,
    },
    /// Authenticated transport messages arrived from `peer`: `last` is the
    /// latest, `first_data` the earliest that carried data, `more_data` whether
    /// more than one did, and `confirmed` whether one of them confirmed a
    /// keypair.
    Received {
        peer: PublicKey,
        last: Instant,
        first_data: Option<Instant>,
        more_data: bool,
        confirmed: bool,
    },
    /// Transport messages left for `peer`: `last` is the latest batch,
    /// `first_data` the earliest that carried data, and `sent` whether any
    /// batch went out whole.
    Sent {
        peer: PublicKey,
        last: Instant,
        first_data: Option<Instant>,
        sent: bool,
    },
    /// `peer` has packets waiting and no keypair fit for sending.
    HandshakeNeeded { peer: PublicKey },
    /// The TUN or a socket failed for good; the device has to close.
    Fatal,
}

/// Capacity of the bounded device event channel (`sync_channel`).
pub const EVENT_CHANNEL_CAPACITY: usize = 4096;

/// Reply channel for [`Event::IpcGet`]: the UAPI server waits for this.
pub type EventReply = Sender<Vec<u8>>;

/// Sending an event wakes the device after it enters the bounded queue.
/// Clones acquired before [`Device::run`](super::device::Device::run) share
/// the same wake target. Detaching it waits for any in-flight wake to finish.
#[derive(Clone, Debug)]
pub struct EventSender {
    tx: SyncSender<Event>,
    waker: Arc<Mutex<Waker>>,
}

impl EventSender {
    /// Queue an event, waiting for space if necessary.
    pub fn send(&self, event: Event) -> Result<(), mpsc::SendError<Event>> {
        self.tx.send(event)?;
        self.wake();
        Ok(())
    }

    /// Queue an event without waiting for space.
    pub fn try_send(&self, event: Event) -> Result<(), mpsc::TrySendError<Event>> {
        self.tx.try_send(event)?;
        self.wake();
        Ok(())
    }

    pub(super) fn set_waker(&self, waker: Waker) {
        *self.waker.lock().unwrap_or_else(PoisonError::into_inner) = waker;
    }

    pub(super) fn wake(&self) {
        self.waker
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .wake();
    }

    /// Workers own a separate waker and signal once per complete batch.
    pub(super) fn into_batch_sender(self) -> SyncSender<Event> {
        self.tx
    }
}

/// The receiving half of the device event channel.
pub type EventReceiver = Receiver<Event>;

/// Create a fresh bounded event channel with capacity [`EVENT_CHANNEL_CAPACITY`].
pub fn event_channel() -> (EventSender, EventReceiver) {
    event_channel_with_capacity(EVENT_CHANNEL_CAPACITY)
}

pub(crate) fn event_channel_with_capacity(cap: usize) -> (EventSender, EventReceiver) {
    let (tx, rx) = mpsc::sync_channel(cap);
    let sender = EventSender {
        tx,
        waker: Arc::new(Mutex::new(Waker::none())),
    };
    (sender, rx)
}

/// Receiver-side batched drain of the event channel.
///
/// Events drained from the channel are buffered in a [`VecDeque`] and handed
/// out FIFO by [`EventQueue::pop`]. Each [`EventQueue::drain_batch`] moves at
/// most [`QUEUE_BATCH_SIZE`] fresh events into the buffer.
pub struct EventQueue {
    rx: EventReceiver,
    pending: VecDeque<Event>,
}

impl EventQueue {
    /// Wraps a receiver; no events are drained until [`Self::drain_batch`].
    pub fn new(rx: EventReceiver) -> Self {
        EventQueue {
            rx,
            pending: VecDeque::new(),
        }
    }

    /// Move up to [`QUEUE_BATCH_SIZE`] pending channel events into the local
    /// buffer and return how many were moved.
    ///
    /// A disconnected channel simply yields fewer (possibly zero) events.
    pub fn drain_batch(&mut self) -> usize {
        let mut drained = 0;
        while drained < QUEUE_BATCH_SIZE {
            match self.rx.try_recv() {
                Ok(event) => {
                    self.pending.push_back(event);
                    drained += 1;
                }
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            }
        }
        drained
    }

    /// Pop the oldest buffered event, if any.
    pub fn pop(&mut self) -> Option<Event> {
        self.pending.pop_front()
    }

    /// Number of events currently buffered.
    pub fn len(&self) -> usize {
        self.pending.len()
    }

    /// Whether the local buffer is empty.
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    /// Drops all locally buffered events and drains any events already queued
    /// on the underlying receiver channel.
    pub fn clear(&mut self) {
        self.pending.clear();
        while self.rx.try_recv().is_ok() {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drain_batch_caps_at_64() {
        let (tx, rx) = event_channel();
        for _ in 0..100 {
            tx.send(Event::Close).unwrap();
        }
        let mut queue = EventQueue::new(rx);

        assert_eq!(queue.len(), 0);
        assert_eq!(queue.drain_batch(), 64);
        assert_eq!(queue.len(), 64);
        assert_eq!(queue.drain_batch(), 36);
        assert_eq!(queue.len(), 100);
        assert_eq!(queue.drain_batch(), 0);

        let mut popped = 0;
        while queue.pop().is_some() {
            popped += 1;
        }
        assert_eq!(popped, 100);
        assert!(queue.is_empty());
    }

    #[test]
    fn drain_empty_channel_is_zero() {
        let (_tx, rx) = event_channel();
        let mut queue = EventQueue::new(rx);
        assert_eq!(queue.drain_batch(), 0);
        assert!(queue.is_empty());
    }

    #[test]
    fn pop_is_fifo() {
        let (tx, rx) = event_channel();
        tx.send(Event::Write {
            packet: vec![1, 2, 3],
        })
        .unwrap();
        tx.send(Event::Close).unwrap();

        let mut queue = EventQueue::new(rx);
        assert_eq!(queue.drain_batch(), 2);
        match queue.pop() {
            Some(Event::Write { packet }) => assert_eq!(packet, vec![1, 2, 3]),
            other => panic!("expected first Write event, got {:?}", other.is_some()),
        }
        assert!(matches!(queue.pop(), Some(Event::Close)));
        assert!(queue.pop().is_none());
    }

    #[test]
    fn drain_after_sender_drop_is_clean() {
        let (tx, rx) = event_channel();
        tx.send(Event::Close).unwrap();
        drop(tx);

        let mut queue = EventQueue::new(rx);
        assert_eq!(queue.drain_batch(), 1);
        assert_eq!(queue.drain_batch(), 0);
        assert!(matches!(queue.pop(), Some(Event::Close)));
    }

    #[test]
    fn event_channel_is_bounded_and_try_send_reports_full() {
        let (tx, _rx) = event_channel_with_capacity(2);
        assert!(tx.try_send(Event::Close).is_ok());
        assert!(tx.try_send(Event::Close).is_ok());
        assert!(matches!(
            tx.try_send(Event::Close),
            Err(mpsc::TrySendError::Full(Event::Close))
        ));
    }
}
