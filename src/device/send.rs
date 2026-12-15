//! Outbound data path (`send.go`).
//!
//! The loop reads the TUN, routes by allowed-IP, stages packets while no usable
//! keypair exists, encrypts with the current keypair and sends in `sendmmsg`
//! batches. That per-packet half is free functions generic over [`Sink`], so
//! it does not depend on which thread runs it; `Device` keeps thin wrappers
//! that run it inline with itself as the sink. The handshake senders stay on
//! the device: they belong to the control plane.
//!
//! How a container gets sealed is up to a [`Transmit`]: on the spot, or, on the
//! TUN thread, through a [`Pipeline`] that seals on a crypto pool and still
//! sends containers in the order they were handed over.
//!
//! AmneziaWG obfuscation (junk `Jc`/`Jmin`/`Jmax`, `S1`-`S4` padding, H1-H4
//! type randomization, header protection, random trailers, `I1`-`I5` chains)
//! is wired in at the exact Go call sites (T2.5):
//!
//! * initiation — `I1`-`I5` + junk + `[S1][message][trailer]`, whole-message HP;
//! * response/cookie — `[S2|S3][message][trailer]`, whole-message HP;
//! * transport — `[S4][16-byte header][sealed content+tag]`, HP over the
//!   16-byte header only, content padding via `content_padding_addition` →
//!   `random_trailers` → `calculatePaddingSize`.

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::Thread;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use super::gso;
use crate::awg::{hdrprot, junk_packets_random, HeaderConfig, MessageKind};
use crate::conn::{Endpoint, Source, UdpBind};
use crate::crypto::{PublicKey, TAG_SIZE};
use crate::device::device::AwgParams;
use crate::device::peer::DEFAULT_UDP_WINDOW;
use crate::tun::{Tun, VNET_HDR_LEN};
use crate::util::fill_crypto_random;

use super::device::{
    Device, DeviceState, IndexEntry, IndexKind, Logger, MAX_UDP_PAYLOAD_V4, MAX_UDP_PAYLOAD_V6,
};
use super::noise::{
    MESSAGE_COOKIE_REPLY_SIZE, MESSAGE_INITIATION_SIZE, MESSAGE_RESPONSE_SIZE,
    MESSAGE_TRANSPORT_HEADER_SIZE, MESSAGE_TRANSPORT_SIZE,
};
use super::peer::{max_udp_window, Keypair, Peer, PeerName};
use super::pool::{Pool, Task};
use super::sink::Sink;
use super::snapshot::Snapshot;

/// IPv4 header length (`ipv4.HeaderLen`).
pub(super) const IPV4_HEADER_LEN: usize = 20;
/// IPv6 header length (`ipv6.HeaderLen`).
pub(super) const IPV6_HEADER_LEN: usize = 40;
/// IPv4 destination offset (`IPv4offsetDst`).
const IPV4_OFFSET_DST: usize = 16;
/// IPv6 destination offset (`IPv6offsetDst`).
const IPV6_OFFSET_DST: usize = 24;

/// `MaxMessageSize = MaxSegmentSize` (Go uses the max UDP payload).
pub(super) const MAX_MESSAGE_SIZE: usize = 65535;

/// `MaxContentSize` (`constants.go:33`): the most content one transport
/// message carries, and the largest TUN MTU the device takes on.
pub(super) const MAX_CONTENT_SIZE: usize = MAX_MESSAGE_SIZE - MESSAGE_TRANSPORT_SIZE;

/// `PaddingMultiple` (`constants.go:26`).
const PADDING_MULTIPLE: usize = 16;

/// Maximum packets drained from the TUN per loop wake.
const TUN_READ_BATCH: usize = 128;

/// `calculatePaddingSize` (`send.go:513`): pad the content to a multiple of
/// [`PADDING_MULTIPLE`], clamped to the MTU.
pub(super) fn calculate_padding_size(packet_size: usize, mtu: usize) -> usize {
    let round_up = |len: usize| (len + PADDING_MULTIPLE - 1) & !(PADDING_MULTIPLE - 1);
    if mtu == 0 {
        return round_up(packet_size) - packet_size;
    }
    let last_unit = if packet_size > mtu {
        packet_size % mtu
    } else {
        packet_size
    };
    let mut padded = round_up(last_unit);
    if padded > mtu {
        padded = mtu;
    }
    padded.saturating_sub(last_unit)
}

/// `Peer.randomPaddingAddition` (`send.go:528`): `-1` when
/// `ContentPaddingAddition` is zero (fall through to the trailer/RFC padding),
/// `0` when the peer window cannot fit `packet_size`, otherwise a random
/// addition clamped to the remaining window space.
fn random_padding_addition(params: &AwgParams, udp_window: u32, packet_size: usize) -> i64 {
    let addition = params.content_padding_addition;
    if addition.is_zero() {
        return -1;
    }
    if (udp_window as usize) < packet_size {
        return 0;
    }
    let add = addition.pick_one_random() as usize;
    let space = udp_window as usize - packet_size;
    if add > space {
        space as i64
    } else {
        add as i64
    }
}

/// Builds a handshake/cookie datagram `[S pad][message][trailer]` with
/// whole-message header protection (`send.go:149-176`, `:199-231`,
/// `:258-280`).
///
/// `message` already includes its MACs; the caller has run `AddMacs` (cookie
/// replies carry no MACs). The random pad is filled from the OS entropy source
/// and the header-protection nonce is its first 12 bytes.
fn build_handshake_datagram(
    params: &AwgParams,
    udp_window: u32,
    kind: MessageKind,
    message: &[u8],
) -> Vec<u8> {
    build_handshake_datagram_bounded(params, udp_window, kind, message, None, None)
}

/// [`build_handshake_datagram`] with an optional hard ceiling `max_wire_len` on
/// the resulting wire length from random trailers (used for unauthenticated
/// cookie replies so random trailers never amplify beyond the triggering
/// datagram). Initiations reserve the relay tail before drawing a random
/// trailer so the combined length respects both the UDP window and ceiling.
fn build_handshake_datagram_bounded(
    params: &AwgParams,
    udp_window: u32,
    kind: MessageKind,
    message: &[u8],
    max_wire_len: Option<usize>,
    relay: Option<&crate::awg::relay::Relay>,
) -> Vec<u8> {
    let cfg = HeaderConfig::with_udp_window(params, udp_window);
    let pad = cfg.padding_len(kind);
    let base_len = pad + message.len();
    let wire_cap = max_wire_len.map_or(MAX_UDP_PAYLOAD_V4, |cap| cap.min(MAX_UDP_PAYLOAD_V4));
    let tail_len = relay.map_or(0, |r| r.tail_len());
    let trailer_len = cfg.bounded_trailer_len_random(kind, message.len() + tail_len, wire_cap);

    let mut buf = vec![0u8; base_len + trailer_len + tail_len];
    fill_crypto_random(&mut buf[..pad]);
    buf[pad..base_len].copy_from_slice(message);

    if !params.header_protection_key.is_zero() {
        let (pad_slice, rest) = buf.split_at_mut(pad);
        hdrprot::apply_with_pad(
            &params.header_protection_key,
            pad_slice,
            &mut rest[..message.len()],
        );
    }
    fill_crypto_random(&mut buf[base_len..base_len + trailer_len]);
    if let Some(relay) = relay {
        relay.write_tail(&mut buf);
    }
    buf
}

/// Milliseconds since the Unix epoch (`tai64n`-adjacent wall clock used by the
/// handshake-complete timer).
pub(super) fn unix_now_nanos() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_nanos() as i64,
        Err(_) => 0,
    }
}

/// Destination address of a raw IPv4/IPv6 packet, if parseable.
pub(super) fn packet_dst(packet: &[u8]) -> Option<IpAddr> {
    if packet.is_empty() {
        return None;
    }
    match packet[0] >> 4 {
        4 => {
            if packet.len() < IPV4_HEADER_LEN {
                return None;
            }
            Some(IpAddr::V4(Ipv4Addr::new(
                packet[IPV4_OFFSET_DST],
                packet[IPV4_OFFSET_DST + 1],
                packet[IPV4_OFFSET_DST + 2],
                packet[IPV4_OFFSET_DST + 3],
            )))
        }
        6 => {
            if packet.len() < IPV6_HEADER_LEN {
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&packet[IPV6_OFFSET_DST..IPV6_OFFSET_DST + 16]);
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

/// What the send path reads from and writes to, bundled so it travels as one
/// argument.
#[derive(Clone, Copy)]
pub(super) struct TxIo<'a> {
    pub(super) tun: Option<&'a Tun>,
    pub(super) bind: Option<&'a UdpBind>,
    pub(super) logger: Logger,
}

/// Drains the TUN into per-peer containers, so a run of packets leaves as one
/// `sendmmsg` instead of one `sendto` each (`RoutineReadFromTUN`,
/// `send.go:297`, without the AWG junk/special-packet prelude).
///
/// This adds no latency: the loop stops the moment the TUN reports
/// `WouldBlock`, so it only ever groups packets the kernel had already queued.
/// See [`TunDrain::stage_read`] for when a container goes to `tx`. A hard read
/// error closes the device. Returns whether the TUN ran dry, as opposed to the
/// drain stopping at its batch limit or on an error.
pub(super) fn read_tun_batch<S: Sink, T: Transmit>(
    sink: &mut S,
    tx: &mut T,
    io: TxIo<'_>,
    buffer: &mut [u8],
) -> bool {
    let snapshot = sink.current_snapshot();
    let mut drain = TunDrain::default();
    let mut vhdr = [0u8; VNET_HDR_LEN];

    for _ in 0..TUN_READ_BATCH {
        // A closing device ends the drain, just as losing the TUN does.
        let Some(tun) = io.tun.filter(|_| !sink.closing()) else {
            drain.flush(sink, tx, &snapshot, io);
            return false;
        };
        match tun.read_vnet(&mut vhdr, buffer) {
            Ok(0) => continue,
            Ok(n) => drain.stage_read(sink, tx, &snapshot, io, &vhdr, &buffer[..n]),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                drain.flush(sink, tx, &snapshot, io);
                return true;
            }
            Err(err) => {
                if !sink.closing() {
                    io.logger
                        .errorf(format_args!("Failed to read packet from TUN device: {err}"));
                }
                sink.tun_read_failed();
                return false;
            }
        }
    }
    drain.flush(sink, tx, &snapshot, io);
    false
}

/// Maximum `S4` prefix length for which [`TunDrain::stage_read`] reserves
/// in-place TX headroom ahead of sealing.
///
/// Larger `S4` values (accepted up to `65475`) fall back to payload-only
/// staging (`headroom = 0`) so splitting a 64 KiB GSO super-packet into many
/// small segments cannot amplify heap capacity by `segments * (S4 + 16)`
/// before [`seal_packets_in_place`] enforces the endpoint family's UDP payload
/// limit and drops oversized datagrams.
const MAX_INPLACE_HEADROOM_S4: usize = 1024;

#[inline]
fn staged_headroom(params: &AwgParams) -> usize {
    let s4 = params.s4 as usize;
    if s4 <= MAX_INPLACE_HEADROOM_S4 {
        s4 + MESSAGE_TRANSPORT_HEADER_SIZE
    } else {
        0
    }
}

/// What a drain of the TUN carries from one read to the next: the container
/// being filled and the peer it goes to.
#[derive(Default)]
pub(super) struct TunDrain {
    container: Vec<Vec<u8>>,
    container_peer: Option<PublicKey>,
    container_headroom: usize,
    segments: Vec<Vec<u8>>,
}

impl TunDrain {
    /// Stages what one TUN read brought: `bytes` behind the virtio header
    /// `vhdr`. A container goes to `tx` when it is full, when the next packet
    /// belongs to a different peer, and before and after a super-packet: a
    /// super-packet is a group of its own that shares no container with its
    /// neighbours, so it leaves in offloaded runs of its own, the way Go sends
    /// each TUN read (see [`TX_BATCH_PACKETS`]). A read that comes out as one
    /// packet, a plain one or one whose checksum only needed finishing, joins
    /// the container being filled.
    pub(super) fn stage_read<S: Sink, T: Transmit>(
        &mut self,
        sink: &mut S,
        tx: &mut T,
        snapshot: &Snapshot,
        io: TxIo<'_>,
        vhdr: &[u8; VNET_HDR_LEN],
        bytes: &[u8],
    ) {
        let headroom = staged_headroom(snapshot.params());
        if gso::is_plain(vhdr) {
            // The overwhelmingly common case: one ordinary packet, handled
            // without touching the segmentation path.
            let mut packet = tx.take_buffer_with_headroom(headroom);
            if headroom > 0 {
                packet.reserve(bytes.len() + TAG_SIZE);
            } else {
                packet.reserve(bytes.len());
            }
            packet.extend_from_slice(bytes);
            self.stage(sink, tx, snapshot, io, packet, headroom);
            return;
        }
        // Each segment is cut straight into a buffer of its own, the one it
        // is staged in.
        let segments = &mut self.segments;
        let split = gso::split_into_with_headroom(
            vhdr,
            bytes,
            headroom,
            || tx.take_buffer_with_headroom(headroom),
            |segment| segments.push(segment),
        );
        if let Err(err) = split {
            for packet in self.segments.drain(..) {
                tx.recycle(packet);
            }
            // Sending a super-packet on as if it were one datagram would put a
            // bogus length on the wire, so drop it.
            io.logger.verbosef(format_args!(
                "Dropped a TUN buffer this build cannot segment: {err:?}"
            ));
            sink.tun_split_failed();
            return;
        }
        let super_packet = self.segments.len() > 1;
        if super_packet {
            self.flush(sink, tx, snapshot, io);
            tx.start_group(true);
        }
        sink.tun_split(self.segments.len());
        let mut pieces = std::mem::take(&mut self.segments);
        for piece in pieces.drain(..) {
            self.stage(sink, tx, snapshot, io, piece, headroom);
        }
        self.segments = pieces;
        if super_packet {
            self.flush(sink, tx, snapshot, io);
            tx.start_group(false);
        }
    }

    /// Hands the container being filled to `tx`.
    pub(super) fn flush<S: Sink, T: Transmit>(
        &mut self,
        sink: &mut S,
        tx: &mut T,
        snapshot: &Snapshot,
        io: TxIo<'_>,
    ) {
        flush_container(
            sink,
            tx,
            snapshot,
            io,
            &mut self.container,
            &mut self.container_peer,
            &mut self.container_headroom,
        );
    }

    /// Routes one packet into the container being filled.
    fn stage<S: Sink, T: Transmit>(
        &mut self,
        sink: &mut S,
        tx: &mut T,
        snapshot: &Snapshot,
        io: TxIo<'_>,
        packet: Vec<u8>,
        headroom: usize,
    ) {
        stage_tun_packet(
            sink,
            tx,
            snapshot,
            io,
            packet,
            headroom,
            &mut self.container,
            &mut self.container_peer,
            &mut self.container_headroom,
        );
    }
}

fn strip_headroom(packets: &mut [Vec<u8>], headroom: usize) {
    if headroom > 0 {
        for packet in packets {
            packet.drain(..headroom.min(packet.len()));
        }
    }
}

/// Route one plaintext packet and add it to the outgoing container. A packet
/// with nowhere to go hands its buffer back to `tx`.
#[allow(clippy::too_many_arguments)]
fn stage_tun_packet<S: Sink, T: Transmit>(
    sink: &mut S,
    tx: &mut T,
    snapshot: &Snapshot,
    io: TxIo<'_>,
    packet: Vec<u8>,
    headroom: usize,
    container: &mut Vec<Vec<u8>>,
    container_peer: &mut Option<PublicKey>,
    container_headroom: &mut usize,
) {
    let payload = &packet[headroom.min(packet.len())..];
    let Some(peer_key) = route_packet(snapshot, io.logger, payload) else {
        tx.recycle(packet);
        return;
    };
    if *container_peer != Some(peer_key)
        || container.len() >= CONTAINER_PACKETS
        || (!container.is_empty() && *container_headroom != headroom)
    {
        flush_container(
            sink,
            tx,
            snapshot,
            io,
            container,
            container_peer,
            container_headroom,
        );
        *container_peer = Some(peer_key);
    }
    if container.is_empty() {
        *container_headroom = headroom;
    }
    container.push(packet);
}

/// Stage and transmit a filled container, then clear it.
fn flush_container<S: Sink, T: Transmit>(
    sink: &mut S,
    tx: &mut T,
    snapshot: &Snapshot,
    io: TxIo<'_>,
    container: &mut Vec<Vec<u8>>,
    container_peer: &mut Option<PublicKey>,
    container_headroom: &mut usize,
) {
    let Some(peer_key) = *container_peer else {
        for packet in container.drain(..) {
            tx.recycle(packet);
        }
        return;
    };
    if container.is_empty() {
        return;
    }
    // Taken even when the peer has gone, so its packets are not carried over
    // into the next container.
    let mut packets = std::mem::take(container);
    let headroom = *container_headroom;
    if let Some(peer) = snapshot.peer(&peer_key) {
        if !peer.staged_is_empty_fast() {
            send_staged(sink, tx, snapshot, io, &peer_key);
        }
        let can_direct = sink.device_up()
            && peer.is_running()
            && peer.staged_is_empty_fast()
            && peer.keypairs().current().is_some_and(|kp| {
                !kp.is_expired_for_sending(snapshot.params().keychain_expire_time(), Instant::now())
            });
        if can_direct {
            let _ =
                tx.transmit_with_headroom(sink, snapshot, io, &peer_key, peer, packets, headroom);
            return;
        }
        strip_headroom(&mut packets, headroom);
        peer.stage_packets(packets);
        send_staged(sink, tx, snapshot, io, &peer_key);
    } else {
        for packet in packets {
            tx.recycle(packet);
        }
    }
}

/// The peer that owns `packet`'s destination, or `None` when it is
/// unroutable or the peer is stopped (`send.go:308-330`).
fn route_packet(snapshot: &Snapshot, logger: Logger, packet: &[u8]) -> Option<PublicKey> {
    let Some(dst) = packet_dst(packet) else {
        logger.verbosef(format_args!("Received packet with unknown IP version"));
        return None;
    };
    let peer_key = snapshot.route(dst)?;
    if !snapshot
        .peer(&peer_key)
        .is_some_and(|peer| peer.is_running())
    {
        return None;
    }
    Some(peer_key)
}

/// `SendStagedPackets` (`send.go:431`): while the device is up and the peer
/// running, pop staged batches and hand each to `tx` for the current keypair.
/// Without a keypair fit for sending, ask for a handshake and leave the
/// packets staged.
pub(super) fn send_staged<S: Sink, T: Transmit>(
    sink: &mut S,
    tx: &mut T,
    snapshot: &Snapshot,
    io: TxIo<'_>,
    peer_key: &PublicKey,
) {
    loop {
        if !sink.device_up() {
            return;
        }
        let Some(peer) = snapshot.peer(peer_key) else {
            return;
        };
        // An update can request a drain even when nothing is staged. Only
        // actual packets (including an explicitly staged keepalive) need a key.
        if !peer.is_running() || peer.staged_is_empty_fast() {
            return;
        }
        let expire = snapshot.params().keychain_expire_time();
        let now = Instant::now();
        let current_ok = peer
            .keypairs()
            .current()
            .is_some_and(|kp| !kp.is_expired_for_sending(expire, now));
        if !current_ok {
            sink.handshake_needed(peer);
            return;
        }
        let Some(container) = peer.pop_staged() else {
            return;
        };
        if !tx.transmit(sink, snapshot, io, peer_key, peer, container) {
            return;
        }
    }
}

/// Encrypts one container with the current keypair and transmits it on the
/// calling thread (`RoutineEncryption` + `RoutineSequentialSender`). Returns
/// whether the entire container got nonces (`true`) or hit the reject limit.
#[cfg(test)]
fn encrypt_and_send<S: Sink>(
    sink: &mut S,
    snapshot: &Snapshot,
    io: TxIo<'_>,
    peer_key: &PublicKey,
    peer: &Peer,
    container: Vec<Vec<u8>>,
) -> bool {
    encrypt_and_send_with_headroom(sink, snapshot, io, peer_key, peer, container, 0)
}

fn encrypt_and_send_with_headroom<S: Sink>(
    sink: &mut S,
    snapshot: &Snapshot,
    io: TxIo<'_>,
    peer_key: &PublicKey,
    peer: &Peer,
    mut container: Vec<Vec<u8>>,
    headroom: usize,
) -> bool {
    let now = Instant::now();
    let tun_mtu = io.tun.map(|tun| tun.mtu());
    let mtu = tun_mtu.unwrap_or(0) as usize;
    let plan = plan_seal_with_mtu(snapshot.params(), peer, &container, headroom, tun_mtu);
    let complete = plan.granted == container.len();
    if !complete {
        let mut ungranted = container.split_off(plan.granted);
        strip_headroom(&mut ungranted, headroom);
        peer.restage_front(ungranted);
        sink.handshake_needed(peer);
    }
    if container.is_empty() {
        return false;
    }
    let mut datagrams = Vec::with_capacity(plan.granted);
    let (data_sent, oversized_drops) = seal_packets_in_place(
        snapshot.params(),
        &plan,
        &mut container,
        headroom,
        mtu,
        &mut Vec::new(),
        &mut datagrams,
    );
    if oversized_drops > 0 {
        io.logger.verbosef(format_args!(
            "{} - Dropped {} oversized data packet(s) exceeding max UDP payload ({})",
            PeerName(peer_key),
            oversized_drops,
            plan.max_wire
        ));
    }
    let _ = finish_send(
        sink,
        io,
        peer_key,
        peer,
        &datagrams,
        &[],
        &[(now, data_sent)],
        false,
    );
    complete
}

/// Sends sealed containers to `peer` in one go and does the bookkeeping that
/// follows, whichever thread sealed them: `datagrams` are theirs in order, in
/// groups that `group_starts` begins (see [`send_buffers`]), and `containers`
/// says when each was handed over and whether it carried data.
///
/// `wait_on_wouldblock` is `true` only on the dedicated `awg-tun` TX thread
/// (`Pipeline`) while not shutting down; control-thread `Inline` sends and
/// shutdown drains pass `false` so underlay congestion never stalls UAPI,
/// timers, signals, `down()`, or live `listen_port` rebind in `poll(POLLOUT)`.
/// Returns `true` if the send stopped on `WouldBlock`.
#[allow(clippy::too_many_arguments)]
fn finish_send<S: Sink>(
    sink: &mut S,
    io: TxIo<'_>,
    peer_key: &PublicKey,
    peer: &Peer,
    datagrams: &[Vec<u8>],
    group_starts: &[usize],
    containers: &[(Instant, bool)],
    wait_on_wouldblock: bool,
) -> bool {
    let Some(endpoint) = peer.endpoint() else {
        return false;
    };
    // The timers hear about the batch after it left rather than before: the
    // send touches no timer and draws no random number, so the timer state and
    // the random sequence come out exactly as if they had run first.
    // Only a closed device stops sending: when the data threads stop for a
    // `down` or a new listen port, what is sealed already still leaves.
    let mut wouldblock = false;
    let sent = match send_buffers(
        io.bind,
        sink.closed(),
        Some(peer),
        datagrams,
        group_starts,
        &endpoint,
        io.logger,
        wait_on_wouldblock,
    ) {
        Ok(whole) => whole,
        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
            wouldblock = true;
            // The socket stayed full through the waits: a burst the path
            // cannot take, not a fault.
            io.logger.verbosef(format_args!(
                "{} - Dropped data packets: the socket's send buffer stayed full",
                PeerName(peer_key)
            ));
            false
        }
        Err(err) => {
            io.logger.errorf(format_args!(
                "{} - Failed to send data packets: {err}",
                PeerName(peer_key)
            ));
            false
        }
    };
    for &(now, data_sent) in containers {
        sink.transport_sent(peer_key, now, data_sent, sent);
    }
    wouldblock
}

/// Sends `buffers` to `endpoint` and accounts the bytes to `peer`
/// (`Peer.SendBuffers`, `peer.go:120`); no offloaded run crosses into a group
/// that `group_starts` begins. Returns whether the whole batch left.
/// A partial send is a failure for accounting, exactly as a failing `sendto`
/// was: the untransmitted tail is dropped and the peer's byte counter is left
/// alone. An error means nothing left; a closing device or a missing socket
/// sends nothing and reports no error.
///
/// The endpoint's source goes with the datagrams, unless it was marked for
/// clearing (`peer.go:134-137`); one the kernel refuses is dropped from the
/// peer as well (see [`UdpBind::send_grouped`]). Either drop logs H3's own
/// verbose line through `logger` (Go has no such line), naming whichever
/// [`ClearSrcReason`] the mark actually carried; nothing is formatted unless
/// it is verbose, and nothing runs at all on a send that drops no source.
#[allow(clippy::too_many_arguments)]
fn send_buffers(
    bind: Option<&UdpBind>,
    closed: bool,
    peer: Option<&Peer>,
    buffers: &[Vec<u8>],
    group_starts: &[usize],
    endpoint: &Endpoint,
    logger: Logger,
    wait_on_wouldblock: bool,
) -> io::Result<bool> {
    if closed || buffers.is_empty() {
        return Ok(false);
    }
    let Some(bind) = bind else {
        return Ok(false);
    };
    let mut endpoint = endpoint.clone();
    if let Some(peer) = peer {
        if let Some(reason) = peer.clear_src_if_marked() {
            if let Some(cleared) = endpoint.src() {
                log_cleared_sticky_source(logger, peer, cleared, reason.word());
            }
            endpoint.clear_src();
        }
    }
    let source = endpoint.src();
    let outcome =
        bind.send_grouped_with_status(buffers, group_starts, &mut endpoint, wait_on_wouldblock);
    if let (Some(peer), Some(refused)) = (peer, source.filter(|_| endpoint.src().is_none())) {
        if peer.drop_refused_src(refused) {
            log_cleared_sticky_source(logger, peer, refused, "the kernel would not send from it");
        }
    }
    if outcome.emsgsize {
        if let Some(peer) = peer {
            peer.set_udp_window(DEFAULT_UDP_WINDOW);
        }
    }
    let whole = outcome.result? == buffers.len();
    if whole {
        if let Some(peer) = peer {
            peer.add_tx_bytes(buffers.iter().map(|b| b.len() as u64).sum());
        }
    }
    Ok(whole)
}

/// H3: our own verbose line for a sticky source dropped from a peer's
/// endpoint, in Go's peer-name shape (Go has no such line: its own sticky
/// source is cleared silently too). Called only where a source was actually
/// dropped, so this costs nothing on the successful send path, and nothing
/// beyond the level check when the logger is not verbose.
fn log_cleared_sticky_source(logger: Logger, peer: &Peer, source: Source, reason: &str) {
    let key = peer.public_key();
    logger.verbosef(format_args!(
        "{} - Clearing sticky source {}: {reason}",
        PeerName(&key),
        source.addr()
    ));
}

/// What sealing one container needs, fixed in order on the sending thread: the
/// pair, the nonces claimed for the container, the UDP window each packet
/// sees, and the per-family maximum UDP payload size for the peer's endpoint.
struct SealPlan {
    keypair: Option<Arc<Keypair>>,
    first_nonce: u64,
    /// Packets that got a nonce; any ungranted tail is re-staged before sealing.
    granted: usize,
    windows: Vec<u32>,
    max_wire: usize,
}

fn max_wire_for_peer(peer: &Peer) -> usize {
    match peer.endpoint().map(|ep| ep.family()) {
        Some(crate::conn::IpFamily::V6) => MAX_UDP_PAYLOAD_V6,
        _ => MAX_UDP_PAYLOAD_V4,
    }
}

/// The in-order half of `RoutineEncryption` (`send.go:582-641`): claim the
/// container's nonces in one step, then grow the peer's UDP window for the
/// granted packets so nonces stay contiguous whichever thread seals them.
#[cfg(test)]
fn plan_seal(params: &AwgParams, peer: &Peer, container: &[Vec<u8>]) -> SealPlan {
    plan_seal_with_mtu(params, peer, container, 0, None)
}

fn plan_seal_with_mtu(
    params: &AwgParams,
    peer: &Peer,
    container: &[Vec<u8>],
    headroom: usize,
    tun_mtu: Option<u32>,
) -> SealPlan {
    // An `Arc` rather than a borrow: the slot lock is released at once, and the
    // nonce counter inside the pair is atomic, so claiming nonces needs no lock.
    let keypair = peer.current_keypair();
    let (first_nonce, granted) = keypair
        .as_ref()
        .map_or((0, 0), |keypair| keypair.allocate_nonces(container.len()));
    let max_wire = max_wire_for_peer(peer);
    let window_cap = max_udp_window(tun_mtu, params);

    // `send.go:584-587`: Go grows the peer's UDP window per element
    // (`S4 + MessageTransportSize + len(packet)`) *before* choosing that
    // element's padding, capped at `window_cap` so oversized packets cannot
    // blackhole PMTU or amplify random trailers/padding.
    let mut running = peer.udp_window().min(window_cap);
    let mut windows: Vec<u32> = Vec::with_capacity(granted);
    for packet in &container[..granted] {
        let payload_len = packet.len().saturating_sub(headroom);
        let packet_size = params.s4 as usize + MESSAGE_TRANSPORT_SIZE + payload_len;
        if packet_size <= max_wire {
            running = running.max((packet_size as u32).min(window_cap));
        }
        windows.push(running);
    }
    if granted > 0 {
        peer.grow_udp_window_bounded(running, window_cap);
    }

    SealPlan {
        keypair,
        first_nonce,
        granted,
        windows,
        max_wire,
    }
}

/// Extra zero content padding that keeps a transport datagram off the exact
/// wire sizes of handshake and cookie messages (`S1 + 148`, `S2 + 92`,
/// `S3 + 64`) when `random_trailers` is disabled.
///
/// Without `random_trailers`, receivers check those exact sizes before the
/// transport branch and read the type window at `S1`, `S2`, or `S3`, where a
/// transport datagram holds its receiver index, counter, or ciphertext: a
/// match drops the packet. Adding 16 bytes of WireGuard zero content padding
/// before sealing preserves full wire compatibility with unpatched peers and
/// kernel modules.
#[cfg(test)]
pub(crate) fn handshake_sized_padding(params: &AwgParams, datagram_size: usize) -> usize {
    handshake_sized_padding_bounded(params, datagram_size, MAX_MESSAGE_SIZE)
}

/// Bounded variant of [`handshake_sized_padding`] that never exceeds
/// `max_wire` and falls back to the smallest valid positive padding `1..=room`
/// instead of clamping back onto an exact handshake size near `max_wire`.
///
/// Applies regardless of `random_trailers`: even with `random_trailers` enabled,
/// `content_padding_addition`, `packet_size >= udp_window`, or a random trailer
/// draw can land on `S1 + 148`, `S2 + 92`, or `S3 + 64`, which both `amnezia-rs`
/// and unpatched `amneziawg-go` check before transport.
pub(crate) fn handshake_sized_padding_bounded(
    params: &AwgParams,
    datagram_size: usize,
    max_wire: usize,
) -> usize {
    let sizes = [
        params.s1 as usize + MESSAGE_INITIATION_SIZE,
        params.s2 as usize + MESSAGE_RESPONSE_SIZE,
        params.s3 as usize + MESSAGE_COOKIE_REPLY_SIZE,
    ];
    let mut extra = 0usize;
    while sizes.contains(&(datagram_size + extra)) {
        extra += PADDING_MULTIPLE;
    }
    if extra == 0 {
        return 0;
    }
    let room = max_wire.saturating_sub(datagram_size);
    if extra <= room {
        return extra;
    }
    for delta in 1..=room {
        if !sizes.contains(&(datagram_size + delta)) {
            return delta;
        }
    }
    0
}

fn write_transport_header(buf: &mut [u8], params: &AwgParams, remote_index: u32, nonce: u64) {
    let s4 = params.s4 as usize;
    fill_crypto_random(&mut buf[..s4]);
    buf[s4..s4 + 4].copy_from_slice(&params.h4.pick_one_random().to_le_bytes());
    buf[s4 + 4..s4 + 8].copy_from_slice(&remote_index.to_le_bytes());
    buf[s4 + 8..s4 + 16].copy_from_slice(&nonce.to_le_bytes());
}

#[cfg(test)]
fn seal_packets(
    params: &AwgParams,
    plan: &SealPlan,
    container: &[Vec<u8>],
    mtu: usize,
    spare: &mut Vec<Vec<u8>>,
    datagrams: &mut Vec<Vec<u8>>,
) -> (bool, usize) {
    let mut owned = container.to_vec();
    seal_packets_in_place(params, plan, &mut owned, 0, mtu, spare, datagrams)
}

/// Computes content padding for one transport packet of `payload_len` bytes.
fn compute_transport_padding(
    params: &AwgParams,
    plan: &SealPlan,
    payload_len: usize,
    udp_window: u32,
    mtu: usize,
) -> Option<usize> {
    let s4 = params.s4 as usize;
    // `packetSize = len(packet) + MinMessageSize + S4` (`send.go:604`).
    // Drop queued packets that exceed the endpoint family's maximum UDP
    // payload size (e.g. after a live `s4` increase, matching Go `7a9b2d26`).
    let packet_size = payload_len + MESSAGE_TRANSPORT_SIZE + s4;
    if packet_size > plan.max_wire {
        return None;
    }
    let max_pad = plan.max_wire - packet_size;
    let mut padding = {
        let add = random_padding_addition(params, udp_window, packet_size);
        if add >= 0 {
            add as usize
        } else {
            let trailer = HeaderConfig::with_udp_window(params, udp_window).random_trailer_random(
                MessageKind::Transport,
                payload_len + MESSAGE_TRANSPORT_SIZE,
            );
            if trailer >= 0 {
                trailer as usize
            } else {
                calculate_padding_size(payload_len, mtu)
            }
        }
    }
    .min(max_pad);
    padding = padding.saturating_add(handshake_sized_padding_bounded(
        params,
        packet_size + padding,
        plan.max_wire,
    ));
    Some(padding)
}

/// The per-packet half of `RoutineEncryption` (`send.go:582-641`): builds
/// `[S4 random pad][16-byte header][sealed content+tag]`, picks the padding
/// size via `randomPaddingAddition` → `randomTrailer` → `calculatePaddingSize`,
/// then applies header protection over the **16-byte header only** (batched 4-way
/// when enabled and `S4 >= 12`).
///
/// When `headroom == s4 + MESSAGE_TRANSPORT_HEADER_SIZE`, packets are sealed
/// strictly in place with zero payload copy and zero buffer zero-initialization
/// of the header or AEAD tag slot. Returns `(data_sent, oversized_drops)`.
fn seal_packets_in_place(
    params: &AwgParams,
    plan: &SealPlan,
    container: &mut Vec<Vec<u8>>,
    headroom: usize,
    mtu: usize,
    spare: &mut Vec<Vec<u8>>,
    datagrams: &mut Vec<Vec<u8>>,
) -> (bool, usize) {
    let mut data_sent = false;
    let mut oversized_drops = 0usize;
    let Some(keypair) = plan.keypair.as_ref() else {
        return (data_sent, oversized_drops);
    };
    let s4 = params.s4 as usize;
    let body = s4 + MESSAGE_TRANSPORT_HEADER_SIZE;
    let remote_index = keypair.remote_index();
    let cipher = keypair.send_cipher();
    let start_idx = datagrams.len();

    let granted = plan.granted.min(container.len());
    if headroom == body {
        let mut fallback_inputs = Vec::new();
        for ((nonce, mut packet), udp_window) in (plan.first_nonce..)
            .zip(container.drain(..granted))
            .zip(plan.windows.iter().copied())
        {
            let payload_len = packet.len().saturating_sub(headroom);
            let Some(padding) =
                compute_transport_padding(params, plan, payload_len, udp_window, mtu)
            else {
                oversized_drops += 1;
                packet.clear();
                fallback_inputs.push(packet);
                continue;
            };
            let content_len = payload_len + padding;
            let mut nonce12 = [0u8; 12];
            nonce12[4..].copy_from_slice(&nonce.to_le_bytes());

            if packet.len() >= body {
                packet.reserve(padding + TAG_SIZE);
                write_transport_header(&mut packet, params, remote_index, nonce);
                if padding > 0 {
                    packet.resize(body + content_len, 0);
                }
                let Ok(tag) = cipher.seal_in_place_detached(&mut packet[body..], &nonce12, &[])
                else {
                    packet.clear();
                    fallback_inputs.push(packet);
                    continue;
                };
                packet.extend_from_slice(&tag);
                if payload_len > 0 {
                    data_sent = true;
                }
                datagrams.push(packet);
            } else {
                let mut wire = spare.pop().unwrap_or_default();
                wire.clear();
                wire.reserve(body + content_len + TAG_SIZE);
                wire.resize(body, 0);
                write_transport_header(&mut wire, params, remote_index, nonce);
                wire.extend_from_slice(&packet[headroom.min(packet.len())..]);
                if padding > 0 {
                    wire.resize(body + content_len, 0);
                }
                let Ok(tag) = cipher.seal_in_place_detached(&mut wire[body..], &nonce12, &[])
                else {
                    wire.clear();
                    spare.push(wire);
                    packet.clear();
                    fallback_inputs.push(packet);
                    continue;
                };
                wire.extend_from_slice(&tag);
                packet.clear();
                fallback_inputs.push(packet);
                if payload_len > 0 {
                    data_sent = true;
                }
                datagrams.push(wire);
            }
        }
        spare.extend(fallback_inputs);
    } else {
        for ((nonce, packet), udp_window) in (plan.first_nonce..)
            .zip(container.iter().take(granted))
            .zip(plan.windows.iter().copied())
        {
            let payload_len = packet.len().saturating_sub(headroom);
            let Some(padding) =
                compute_transport_padding(params, plan, payload_len, udp_window, mtu)
            else {
                oversized_drops += 1;
                continue;
            };
            let content_len = payload_len + padding;
            let mut nonce12 = [0u8; 12];
            nonce12[4..].copy_from_slice(&nonce.to_le_bytes());

            let mut wire = spare.pop().unwrap_or_default();
            wire.clear();
            wire.reserve(body + content_len + TAG_SIZE);
            wire.resize(body, 0);
            write_transport_header(&mut wire, params, remote_index, nonce);
            wire.extend_from_slice(&packet[headroom.min(packet.len())..]);
            if padding > 0 {
                wire.resize(body + content_len, 0);
            }
            let Ok(tag) = cipher.seal_in_place_detached(&mut wire[body..], &nonce12, &[]) else {
                wire.clear();
                spare.push(wire);
                continue;
            };
            wire.extend_from_slice(&tag);
            if payload_len > 0 {
                data_sent = true;
            }
            datagrams.push(wire);
        }
    }

    if !params.header_protection_key.is_zero() && s4 >= hdrprot::HEADER_CIPHER_NONCE_SIZE {
        let (chunks, remainder) = datagrams[start_idx..].as_chunks_mut::<4>();
        for [d0, d1, d2, d3] in chunks {
            let (pad0, rest0) = d0.split_at_mut(s4);
            let (pad1, rest1) = d1.split_at_mut(s4);
            let (pad2, rest2) = d2.split_at_mut(s4);
            let (pad3, rest3) = d3.split_at_mut(s4);
            let salts: [&[u8; hdrprot::HEADER_CIPHER_NONCE_SIZE]; 4] = [
                pad0[..hdrprot::HEADER_CIPHER_NONCE_SIZE]
                    .try_into()
                    .unwrap(),
                pad1[..hdrprot::HEADER_CIPHER_NONCE_SIZE]
                    .try_into()
                    .unwrap(),
                pad2[..hdrprot::HEADER_CIPHER_NONCE_SIZE]
                    .try_into()
                    .unwrap(),
                pad3[..hdrprot::HEADER_CIPHER_NONCE_SIZE]
                    .try_into()
                    .unwrap(),
            ];
            let targets: [&mut [u8; 16]; 4] = [
                (&mut rest0[..MESSAGE_TRANSPORT_HEADER_SIZE])
                    .try_into()
                    .unwrap(),
                (&mut rest1[..MESSAGE_TRANSPORT_HEADER_SIZE])
                    .try_into()
                    .unwrap(),
                (&mut rest2[..MESSAGE_TRANSPORT_HEADER_SIZE])
                    .try_into()
                    .unwrap(),
                (&mut rest3[..MESSAGE_TRANSPORT_HEADER_SIZE])
                    .try_into()
                    .unwrap(),
            ];
            hdrprot::apply_16_x4(&params.header_protection_key, salts, targets);
        }
        for wire in remainder {
            let (pad_slice, rest) = wire.split_at_mut(s4);
            hdrprot::apply_with_pad(
                &params.header_protection_key,
                pad_slice,
                &mut rest[..MESSAGE_TRANSPORT_HEADER_SIZE],
            );
        }
    }

    (data_sent, oversized_drops)
}

/// How a staged container leaves: sealed and sent on the spot, or sealed on the
/// crypto pool and sent once ready. Either way containers leave in the order
/// they are handed over.
pub(super) trait Transmit {
    /// Returns `true` if the whole container got nonces and sending staged
    /// batches can continue, or `false` if the keypair hit `REJECT_AFTER_MESSAGES`
    /// and the ungranted tail was re-staged.
    fn transmit<S: Sink>(
        &mut self,
        sink: &mut S,
        snapshot: &Snapshot,
        io: TxIo<'_>,
        peer_key: &PublicKey,
        peer: &Arc<Peer>,
        container: Vec<Vec<u8>>,
    ) -> bool;

    /// Variant of [`Transmit::transmit`] where each packet already reserves
    /// `headroom` leading bytes so the fast path can seal in place without
    /// copying.
    #[allow(clippy::too_many_arguments)]
    fn transmit_with_headroom<S: Sink>(
        &mut self,
        sink: &mut S,
        snapshot: &Snapshot,
        io: TxIo<'_>,
        peer_key: &PublicKey,
        peer: &Arc<Peer>,
        mut container: Vec<Vec<u8>>,
        headroom: usize,
    ) -> bool {
        strip_headroom(&mut container, headroom);
        self.transmit(sink, snapshot, io, peer_key, peer, container)
    }

    /// Ends the batch being filled (see [`TX_BATCH_PACKETS`]): what was
    /// transmitted so far may leave. Only the pipeline keeps batches.
    fn close_batch(&mut self) {}

    /// Starts a group within the batch: a TUN super-packet when
    /// `super_packet`, else the plain packets after one. No offloaded run
    /// crosses from one group into the next, and a batch does not end inside
    /// a super-packet.
    fn start_group(&mut self, _super_packet: bool) {}

    /// An empty buffer for the next outgoing packet: one given back earlier
    /// when there is one.
    fn take_buffer(&mut self) -> Vec<u8> {
        Vec::new()
    }

    /// A buffer with `len == headroom` ready for direct payload append.
    fn take_buffer_with_headroom(&mut self, headroom: usize) -> Vec<u8> {
        let mut buf = self.take_buffer();
        buf.resize(headroom, 0);
        buf
    }

    /// Takes back the buffer of a packet that is not going out after all.
    fn recycle(&mut self, _buffer: Vec<u8>) {}
}

/// Seal and send on the calling thread: the device's own thread, and the
/// single-threaded data path.
pub(super) struct Inline;

impl Transmit for Inline {
    fn transmit<S: Sink>(
        &mut self,
        sink: &mut S,
        snapshot: &Snapshot,
        io: TxIo<'_>,
        peer_key: &PublicKey,
        peer: &Arc<Peer>,
        container: Vec<Vec<u8>>,
    ) -> bool {
        encrypt_and_send_with_headroom(sink, snapshot, io, peer_key, peer, container, 0)
    }

    fn transmit_with_headroom<S: Sink>(
        &mut self,
        sink: &mut S,
        snapshot: &Snapshot,
        io: TxIo<'_>,
        peer_key: &PublicKey,
        peer: &Arc<Peer>,
        container: Vec<Vec<u8>>,
        headroom: usize,
    ) -> bool {
        encrypt_and_send_with_headroom(sink, snapshot, io, peer_key, peer, container, headroom)
    }
}

/// Packets per outgoing container, the unit the crypto pool seals: small
/// enough that sealing one, on whichever thread, holds nothing up for long.
/// Containers leave by batch, see [`TX_BATCH_PACKETS`].
const CONTAINER_PACKETS: usize = 16;
/// Most containers one sending thread keeps sealing or waiting to send: about
/// a thousand packets.
const TX_IN_FLIGHT: usize = 64;
/// Packets that end a batch. A batch is the containers of one TUN read; once
/// it holds this many packets it ends at the next container, though never
/// inside a TUN super-packet. It leaves once all of it is sealed, in one send,
/// the way Go sends what one read brought (`IdealBatchSize`), and the send
/// takes along the whole sealed batches behind it while it stays within this
/// many datagrams. Within a batch each super-packet is a group of its own, and
/// no offloaded run crosses from one group into the next: Go sends each
/// super-packet on its own, so it leaves in runs of its own, and a receiver
/// that coalesces what one read brings (Go's takes two runs a read,
/// `bind_std.go`) writes it to its TUN in one piece.
const TX_BATCH_PACKETS: usize = 128;
/// Most emptied buffers a sending thread keeps for reuse: enough for every
/// container in flight, plaintexts and datagrams both.
const TX_FREE_BUFFERS: usize = 2 * TX_IN_FLIGHT * CONTAINER_PACKETS;
/// Maximum capacity retained by a recycled buffer in [`Pipeline::free`]: one
/// max-size datagram plus small overhead so an anomalous jumbo allocation is
/// dropped instead of pinning memory indefinitely.
const MAX_RECYCLED_BUFFER_CAPACITY: usize = MAX_MESSAGE_SIZE + 4096;
/// Total capacity cap across recycled TX buffers in [`Pipeline::free`]: 8 MiB
/// fits all 2048 1420-MTU buffers without regression while bounding worst-case
/// jumbo retention.
const TX_FREE_BYTES: usize = 8 * 1024 * 1024;

/// A container's buffers on their way through the pool: the plaintexts and the
/// spare buffers going in, the sealed datagrams coming out.
#[derive(Default)]
struct SealWork {
    packets: Vec<Vec<u8>>,
    spare: Vec<Vec<u8>>,
    datagrams: Vec<Vec<u8>>,
    data_sent: bool,
    oversized_drops: usize,
}

/// One container handed to the crypto pool.
struct SealJob {
    params: Arc<AwgParams>,
    plan: SealPlan,
    headroom: usize,
    mtu: usize,
    /// Held by the sealing thread while it works; the sending thread looks
    /// only once the job is done, so neither ever waits for the other.
    work: Mutex<SealWork>,
    done: AtomicBool,
    /// Set by the sending thread before it sleeps on this job, which then
    /// wakes it once done. A job nobody waits for wakes nobody.
    wanted: AtomicBool,
    /// The sending thread, woken when the job is done and awaited.
    owner: Thread,
}

/// Wrapper for a submitted [`SealJob`] that guarantees [`SealJob::finish`]
/// runs even if the pool worker unwinds on panic or drops the task unrun, so
/// [`Pipeline::wait_for_job`] can never park forever.
pub(super) struct SealTask(Arc<SealJob>);

impl SealTask {
    pub(super) fn run(self) {
        self.0.seal();
    }
}

impl Drop for SealTask {
    fn drop(&mut self) {
        self.0.finish();
    }
}

impl SealJob {
    fn finish(&self) {
        // Sequentially consistent, as the sender's wait path is (`wanted`
        // stored, then `done` loaded): at least one of the two sees the
        // other's store, so the sender never sleeps on a finished job.
        if !self.done.swap(true, Ordering::SeqCst) && self.wanted.load(Ordering::SeqCst) {
            self.owner.unpark();
        }
    }

    fn seal(&self) {
        struct FinishOnDrop<'a>(&'a SealJob);
        impl Drop for FinishOnDrop<'_> {
            fn drop(&mut self) {
                self.0.finish();
            }
        }
        // Declared before `work` so `work` is unlocked before `finish()`
        // publishes `done` and unparks the waiter, including on unwind.
        let _finish = FinishOnDrop(self);
        let mut work = self.work.lock().unwrap_or_else(PoisonError::into_inner);
        let SealWork {
            packets,
            spare,
            datagrams,
            data_sent,
            oversized_drops,
        } = &mut *work;
        (*data_sent, *oversized_drops) = seal_packets_in_place(
            &self.params,
            &self.plan,
            packets,
            self.headroom,
            self.mtu,
            spare,
            datagrams,
        );
        drop(work);
    }

    /// How many datagrams sealing produced; meaningful once the job is done.
    fn datagram_count(&self) -> usize {
        self.work
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .datagrams
            .len()
    }
}

/// A container waiting for its turn to leave.
struct InFlight {
    job: Arc<SealJob>,
    peer_key: PublicKey,
    peer: Arc<Peer>,
    now: Instant,
    /// The batch it belongs to; see [`TX_BATCH_PACKETS`].
    batch: u64,
    /// Whether it starts a group: no offloaded run crosses into it from the
    /// container before.
    group_start: bool,
}

/// Seals containers on the crypto pool while the sending thread goes on
/// reading, and sends them strictly in the order they were handed over, so
/// nonces still leave in order: Go's `RoutineEncryption` workers feeding
/// `RoutineSequentialSender`. Whenever the sending thread would wait for a
/// container, it seals queued ones itself. Buffers come back to it once their
/// container has left and are handed out again, as Go's buffer pools do, so
/// the steady state allocates nothing per packet.
pub(super) struct Pipeline {
    pool: Arc<Pool>,
    in_flight: VecDeque<InFlight>,
    /// Emptied packet buffers.
    free: Vec<Vec<u8>>,
    /// Sum of `capacity()` across `free`.
    free_bytes: usize,
    /// Emptied [`SealWork`]s, so a container's vectors are reused too.
    free_work: Vec<SealWork>,
    /// The datagrams of the containers leaving together, gathered for one send.
    outbox: Vec<Vec<u8>>,
    /// When each of those containers was handed over, and whether it carries
    /// data.
    leaving: Vec<(Instant, bool)>,
    /// Where each group after the first begins in the outbox: no offloaded run
    /// crosses into the next group.
    group_starts: Vec<usize>,
    /// The batch being filled; the ones before it are closed.
    batch: u64,
    /// Packets in the batch being filled.
    batch_packets: usize,
    /// Whether the next container starts a group.
    group_start: bool,
    /// Whether the containers being transmitted carry a TUN super-packet,
    /// inside which a batch does not end.
    in_super_packet: bool,
    /// Most recent headroom passed to [`Pipeline::transmit_with_headroom`],
    /// used when recycling sent datagrams so the next `take_buffer_with_headroom`
    /// skips `memset`.
    last_headroom: usize,
    /// Sends made so far.
    #[cfg(test)]
    sends: usize,
    /// The group starts of the last send.
    #[cfg(test)]
    last_group_starts: Vec<usize>,
}

impl Pipeline {
    pub(super) fn new(pool: Arc<Pool>) -> Pipeline {
        Pipeline {
            pool,
            in_flight: VecDeque::new(),
            free: Vec::new(),
            free_bytes: 0,
            free_work: Vec::new(),
            outbox: Vec::new(),
            leaving: Vec::new(),
            group_starts: Vec::new(),
            batch: 0,
            batch_packets: 0,
            group_start: true,
            in_super_packet: false,
            last_headroom: 0,
            #[cfg(test)]
            sends: 0,
            #[cfg(test)]
            last_group_starts: Vec::new(),
        }
    }

    /// Sends made so far.
    #[cfg(test)]
    pub(super) fn sends(&self) -> usize {
        self.sends
    }

    /// Where the groups after the first began in the last send.
    #[cfg(test)]
    pub(super) fn last_group_starts(&self) -> &[usize] {
        &self.last_group_starts
    }

    /// Whether nothing is waiting to be sealed or sent.
    pub(super) fn is_empty(&self) -> bool {
        self.in_flight.is_empty()
    }

    /// Sends the batches at the head of the line that are closed and sealed
    /// all through.
    pub(super) fn send_ready<S: Sink>(&mut self, sink: &mut S, io: TxIo<'_>) {
        while self.head_batch_ready() {
            let _ = self.send_next(sink, io);
        }
    }

    /// Whether the oldest batch is closed and every container of it sealed.
    fn head_batch_ready(&self) -> bool {
        let Some(head) = self.in_flight.front() else {
            return false;
        };
        head.batch < self.batch
            && self
                .in_flight
                .iter()
                .take_while(|container| container.batch == head.batch)
                .all(|container| container.job.done.load(Ordering::Acquire))
    }

    /// Sends everything in flight, in order.
    pub(super) fn send_all<S: Sink>(&mut self, sink: &mut S, io: TxIo<'_>) {
        while !self.in_flight.is_empty() {
            let wouldblock = self.send_next(sink, io);
            if sink.closing() && wouldblock {
                self.in_flight.clear();
                break;
            }
        }
    }

    /// Waits for the oldest container, sealing queued ones meanwhile rather
    /// than sleeping, then sends it in one go with the rest of its batch (sealed
    /// first if need be; of a batch still open, only what is sealed already)
    /// and with the whole batches behind that are closed and sealed already
    /// while the send stays within [`TX_BATCH_PACKETS`] datagrams, all to the
    /// same peer: equal datagrams leave as long offloaded runs, each group in
    /// runs of its own, the way Go sends a batch.
    /// Waits for `job` to finish, sealing queued work before parking and
    /// requesting an unpark only when about to sleep.
    fn wait_for_job(pool: &Pool, job: &SealJob) {
        while !job.done.load(Ordering::Acquire) {
            if !pool.run_one() {
                job.wanted.store(true, Ordering::SeqCst);
                if job.done.load(Ordering::SeqCst) {
                    return;
                }
                std::thread::park();
            }
        }
    }

    fn send_next<S: Sink>(&mut self, sink: &mut S, io: TxIo<'_>) -> bool {
        let Some(first) = self.in_flight.pop_front() else {
            return false;
        };
        Self::wait_for_job(&self.pool, &first.job);
        self.gather(&first, io);
        // The rest of the batch leaves in the same send, sealed first. Of a
        // batch still open, which only the bound on what is in flight sends,
        // only what is sealed already goes along: waiting would stop the reads.
        let open = first.batch >= self.batch;
        while let Some(next) = self.in_flight.front() {
            if next.batch != first.batch || next.peer_key != first.peer_key {
                break;
            }
            if open && !next.job.done.load(Ordering::Acquire) {
                break;
            }
            Self::wait_for_job(&self.pool, &next.job);
            if let Some(next) = self.in_flight.pop_front() {
                self.gather(&next, io);
            }
        }
        // Then the whole batches that need no waiting; each starts a group.
        while let Some(datagrams) = self.sealed_batch_datagrams(&first.peer_key) {
            if self.outbox.len() + datagrams > TX_BATCH_PACKETS {
                break;
            }
            let batch = self.in_flight.front().map(|next| next.batch);
            while self.in_flight.front().map(|next| next.batch) == batch {
                if let Some(next) = self.in_flight.pop_front() {
                    self.gather(&next, io);
                }
            }
        }
        #[cfg(test)]
        {
            self.sends += 1;
            self.last_group_starts.clone_from(&self.group_starts);
        }
        let mut outbox = std::mem::take(&mut self.outbox);
        let wouldblock = finish_send(
            sink,
            io,
            &first.peer_key,
            &first.peer,
            &outbox,
            &self.group_starts,
            &self.leaving,
            !sink.closing(),
        );
        self.group_starts.clear();
        self.leaving.clear();
        for buffer in outbox.drain(..) {
            self.recycle_sent(buffer);
        }
        self.outbox = outbox;
        wouldblock
    }

    /// The datagrams of the batch at the head of the line when it is closed,
    /// sealed all through and goes to `peer_key` alone; `None` otherwise.
    fn sealed_batch_datagrams(&self, peer_key: &PublicKey) -> Option<usize> {
        let head = self.in_flight.front()?;
        if head.batch >= self.batch {
            return None;
        }
        let mut datagrams = 0;
        for container in self
            .in_flight
            .iter()
            .take_while(|next| next.batch == head.batch)
        {
            if container.peer_key != *peer_key || !container.job.done.load(Ordering::Acquire) {
                return None;
            }
            datagrams += container.job.datagram_count();
        }
        Some(datagrams)
    }

    /// Moves a sealed container's datagrams into the outbox, notes where its
    /// group starts if it starts one and when it was handed over, and keeps
    /// the rest of its buffers.
    fn gather(&mut self, container: &InFlight, io: TxIo<'_>) {
        if container.group_start && !self.outbox.is_empty() {
            self.group_starts.push(self.outbox.len());
        }
        let mut work = std::mem::take(
            &mut *container
                .job
                .work
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
        if work.oversized_drops > 0 {
            io.logger.verbosef(format_args!(
                "{} - Dropped {} oversized data packet(s) exceeding max UDP payload ({})",
                PeerName(&container.peer_key),
                work.oversized_drops,
                container.job.plan.max_wire
            ));
            work.oversized_drops = 0;
        }
        self.leaving.push((container.now, work.data_sent));
        self.outbox.append(&mut work.datagrams);
        self.reuse(work);
    }

    /// Keeps a sent container's buffers, and its vectors, for the next ones.
    fn reuse(&mut self, mut work: SealWork) {
        work.oversized_drops = 0;
        let buffers = work
            .packets
            .drain(..)
            .chain(work.spare.drain(..))
            .chain(work.datagrams.drain(..));
        for buffer in buffers {
            self.recycle(buffer);
        }
        if self.free_work.len() < TX_IN_FLIGHT {
            self.free_work.push(work);
        }
    }

    fn pop_free(&mut self) -> Option<Vec<u8>> {
        let buf = self.free.pop()?;
        self.free_bytes = self.free_bytes.saturating_sub(buf.capacity());
        Some(buf)
    }

    fn recycle_sent(&mut self, mut buffer: Vec<u8>) {
        let cap = buffer.capacity();
        if self.free.len() < TX_FREE_BUFFERS
            && cap <= MAX_RECYCLED_BUFFER_CAPACITY
            && self.free_bytes.saturating_add(cap) <= TX_FREE_BYTES
        {
            buffer.truncate(self.last_headroom);
            self.free_bytes += cap;
            self.free.push(buffer);
        }
    }
}

impl Transmit for Pipeline {
    fn transmit<S: Sink>(
        &mut self,
        sink: &mut S,
        snapshot: &Snapshot,
        io: TxIo<'_>,
        peer_key: &PublicKey,
        peer: &Arc<Peer>,
        container: Vec<Vec<u8>>,
    ) -> bool {
        self.transmit_with_headroom(sink, snapshot, io, peer_key, peer, container, 0)
    }

    fn transmit_with_headroom<S: Sink>(
        &mut self,
        sink: &mut S,
        snapshot: &Snapshot,
        io: TxIo<'_>,
        peer_key: &PublicKey,
        peer: &Arc<Peer>,
        mut container: Vec<Vec<u8>>,
        headroom: usize,
    ) -> bool {
        self.last_headroom = headroom;
        let now = Instant::now();
        let tun_mtu = io.tun.map(|tun| tun.mtu());
        let mtu = tun_mtu.unwrap_or(0) as usize;
        let plan = plan_seal_with_mtu(snapshot.params(), peer, &container, headroom, tun_mtu);
        let complete = plan.granted == container.len();
        if !complete {
            let mut ungranted = container.split_off(plan.granted);
            strip_headroom(&mut ungranted, headroom);
            peer.restage_front(ungranted);
            sink.handshake_needed(peer);
        }
        if container.is_empty() {
            return false;
        }
        let packets = container.len();
        let mut work = self.free_work.pop().unwrap_or_default();
        work.packets = container;
        let body = snapshot.params().s4 as usize + MESSAGE_TRANSPORT_HEADER_SIZE;
        if headroom != body {
            while work.spare.len() < plan.granted {
                match self.pop_free() {
                    Some(buffer) => work.spare.push(buffer),
                    None => break,
                }
            }
        }
        let job = Arc::new(SealJob {
            params: Arc::clone(&snapshot.params),
            plan,
            headroom,
            mtu,
            work: Mutex::new(work),
            done: AtomicBool::new(false),
            wanted: AtomicBool::new(false),
            owner: std::thread::current(),
        });
        self.pool.submit(Task::Seal(SealTask(Arc::clone(&job))));
        if self.batch_packets >= TX_BATCH_PACKETS && !self.in_super_packet {
            self.close_batch();
        }
        self.batch_packets += packets;
        self.in_flight.push_back(InFlight {
            job,
            peer_key: *peer_key,
            peer: Arc::clone(peer),
            now,
            batch: self.batch,
            group_start: std::mem::take(&mut self.group_start),
        });
        self.send_ready(sink, io);
        if self.in_flight.len() >= TX_IN_FLIGHT {
            // Bound what is in flight: the oldest leaves before more comes in.
            let _ = self.send_next(sink, io);
        }
        complete
    }

    fn close_batch(&mut self) {
        self.batch += 1;
        self.batch_packets = 0;
        self.group_start = true;
    }

    fn start_group(&mut self, super_packet: bool) {
        // A full batch ends here, between groups, rather than inside one.
        if self.batch_packets >= TX_BATCH_PACKETS {
            self.close_batch();
        }
        self.group_start = true;
        self.in_super_packet = super_packet;
    }

    fn take_buffer(&mut self) -> Vec<u8> {
        let mut buf = self.pop_free().unwrap_or_default();
        buf.clear();
        buf
    }

    fn take_buffer_with_headroom(&mut self, headroom: usize) -> Vec<u8> {
        let mut buf = self.pop_free().unwrap_or_default();
        if buf.len() >= headroom {
            buf.truncate(headroom);
        } else {
            buf.resize(headroom, 0);
        }
        buf
    }

    fn recycle(&mut self, mut buffer: Vec<u8>) {
        let cap = buffer.capacity();
        if self.free.len() < TX_FREE_BUFFERS
            && cap <= MAX_RECYCLED_BUFFER_CAPACITY
            && self.free_bytes.saturating_add(cap) <= TX_FREE_BYTES
        {
            buffer.clear();
            self.free_bytes += cap;
            self.free.push(buffer);
        }
    }
}

impl Device {
    /// `SendHandshakeInitiation` (`send.go:106`).
    ///
    /// Rate-limits to one initiation per `rekey_min_timeout`, allocates a fresh
    /// handshake index, builds the IKpsk2 initiation, stamps MAC1/MAC2 and
    /// transmits it. Always ends with [`Device::timers_handshake_initiated`]
    /// (`send.go:181`) so the retransmit timer re-arms.
    pub fn send_handshake_initiation(&mut self, peer_key: &PublicKey, is_retry: bool) {
        let now = Instant::now();
        let max_attempts = self.params.max_handshake_attempts();
        let min_timeout = self.params.rekey_min_timeout();

        {
            let Some(peer) = self.peers.get(peer_key) else {
                return;
            };
            if !is_retry {
                peer.set_handshake_attempts(0);
                peer.set_max_handshake_attempts(max_attempts);
            }
            if peer
                .last_sent_handshake()
                .is_some_and(|last| now.saturating_duration_since(last) < min_timeout)
            {
                return;
            }
        }
        self.logger.verbosef(format_args!(
            "{} - Sending handshake initiation",
            PeerName(peer_key)
        ));

        let old_index = self
            .peers
            .get(peer_key)
            .map(|peer| peer.handshake().local_index)
            .unwrap_or(0);
        if old_index != 0 {
            self.index_table.delete(old_index);
        }
        let index = match self.new_handshake_index(*peer_key) {
            Ok(index) => index,
            Err(_) => return,
        };

        let msg_type = self.params.h1.pick_one_random();
        let window_cap = max_udp_window(self.mtu(), &self.params);
        let udp_window = self
            .peers
            .get(peer_key)
            .map(|peer| peer.udp_window().min(window_cap))
            .unwrap_or(DEFAULT_UDP_WINDOW);
        let message = {
            let Some(peer) = self.peers.get(peer_key) else {
                self.index_table.delete(index);
                return;
            };
            peer.set_last_sent_handshake(now);
            peer.ensure_static_static(&self.private_key);
            match peer
                .handshake_mut()
                .create_initiation(&self.private_key, msg_type, index)
            {
                Ok(msg) => {
                    let mut packet = msg.to_bytes().to_vec();
                    match peer.cookie_generator().add_macs(&mut packet, now) {
                        Ok(()) => Some(packet),
                        Err(_) => None,
                    }
                }
                Err(err) => {
                    self.logger.errorf(format_args!(
                        "{} - Failed to create initiation message: {err}",
                        PeerName(peer_key)
                    ));
                    None
                }
            }
        };
        let Some(message) = message else {
            self.index_table.delete(index);
            return;
        };

        // `send.go:137-147`: I1-I5 standalone obfuscated datagrams then junk.
        let mut send_buffer = {
            let params = &self.params;
            let mut bufs: Vec<Vec<u8>> = Vec::new();
            for chain in params.ipackets.iter().flatten() {
                let mut buf = vec![0u8; chain.obfuscated_len(0)];
                chain.obfuscate(&mut buf, &[]);
                bufs.push(buf);
            }
            bufs.extend(junk_packets_random(params.jc, params.jmin, params.jmax));
            bufs
        };

        self.timers_any_authenticated_packet_traversal(peer_key, now);
        self.timers_any_authenticated_packet_sent(peer_key);

        send_buffer.push(build_handshake_datagram_bounded(
            &self.params,
            udp_window,
            MessageKind::Initiation,
            &message,
            None,
            self.relays.get(peer_key).map(Box::as_ref),
        ));

        // Publish the newly registered handshake index before the initiation
        // leaves the socket so worker RX threads immediately recognize replies
        // (cookies and responses) targeting `index`.
        self.publish_snapshot();

        if let Some(endpoint) = self.peers.get(peer_key).and_then(|p| p.endpoint()) {
            match self.send_peer_buffers(peer_key, &send_buffer, &endpoint) {
                Ok(true) => {}
                Ok(false) => {
                    if self.bind.is_some() && self.state != DeviceState::Closed {
                        self.logger.errorf(format_args!(
                            "{} - Partial send during handshake initiation burst; retrying initiation datagram",
                            PeerName(peer_key)
                        ));
                        if send_buffer.len() > 1 {
                            let initiation = &send_buffer[send_buffer.len() - 1..];
                            if let Err(err) =
                                self.send_peer_buffers(peer_key, initiation, &endpoint)
                            {
                                self.logger.errorf(format_args!(
                                    "{} - Failed to send handshake initiation: {err}",
                                    PeerName(peer_key)
                                ));
                            }
                        }
                    }
                }
                Err(err) => {
                    self.logger.errorf(format_args!(
                        "{} - Failed to send handshake initiation: {err}",
                        PeerName(peer_key)
                    ));
                }
            }
        }
        self.timers_handshake_initiated(peer_key, now);
    }

    /// `SendHandshakeResponse` (`send.go:186`).
    ///
    /// Builds the response, derives the symmetric session (which swaps the
    /// handshake index for the keypair index) and transmits it.
    pub fn send_handshake_response(&mut self, peer_key: &PublicKey) {
        let now = Instant::now();
        self.logger.verbosef(format_args!(
            "{} - Sending handshake response",
            PeerName(peer_key)
        ));

        let old_index = self
            .peers
            .get(peer_key)
            .map(|peer| peer.handshake().local_index)
            .unwrap_or(0);
        if old_index != 0 {
            self.index_table.delete(old_index);
        }
        let index = match self.new_handshake_index(*peer_key) {
            Ok(index) => index,
            Err(_) => return,
        };

        let msg_type = self.params.h2.pick_one_random();
        let window_cap = max_udp_window(self.mtu(), &self.params);
        let udp_window = self
            .peers
            .get(peer_key)
            .map(|peer| peer.udp_window().min(window_cap))
            .unwrap_or(DEFAULT_UDP_WINDOW);
        let message = {
            let Some(peer) = self.peers.get(peer_key) else {
                self.index_table.delete(index);
                return;
            };
            peer.set_last_sent_handshake(now);
            match peer.handshake_mut().create_response(msg_type, index) {
                Ok(msg) => {
                    let mut packet = msg.to_bytes().to_vec();
                    match peer.cookie_generator().add_macs(&mut packet, now) {
                        Ok(()) => Some(packet),
                        Err(err) => {
                            self.logger.errorf(format_args!(
                                "{} - Failed to add MACs to handshake response: {err}",
                                PeerName(peer_key)
                            ));
                            None
                        }
                    }
                }
                Err(err) => {
                    self.logger.errorf(format_args!(
                        "{} - Failed to create response message: {err}",
                        PeerName(peer_key)
                    ));
                    None
                }
            }
        };
        let Some(message) = message else {
            self.index_table.delete(index);
            return;
        };

        if self.begin_symmetric_session(peer_key).is_none() {
            return;
        }
        self.timers_session_derived(peer_key, now);
        self.timers_any_authenticated_packet_traversal(peer_key, now);
        self.timers_any_authenticated_packet_sent(peer_key);

        let datagram =
            build_handshake_datagram(&self.params, udp_window, MessageKind::Response, &message);
        // The response index now belongs to the pending incoming keypair.
        self.publish_snapshot();

        let Some(peer) = self.peers.get(peer_key) else {
            return;
        };
        let Some(endpoint) = peer.endpoint() else {
            return;
        };
        match self.send_peer_buffers(peer_key, &[datagram], &endpoint) {
            Ok(true) => peer
                .cookie_generator()
                .record_sent_response(index, endpoint.to_socket_addr()),
            Ok(false) => {}
            Err(err) => self.logger.errorf(format_args!(
                "{} - Failed to send handshake response: {err}",
                PeerName(peer_key)
            )),
        }
    }

    /// `device.SendHandshakeCookie` (`send.go:241`).
    ///
    /// Replies to a handshake whose MAC2 failed (under load, cookie required).
    /// The reply's receiver is the initiation's `Sender` field and its AAD is
    /// the message MAC1, exactly as in `cookie.go`.
    pub fn send_handshake_cookie(&mut self, packet: &[u8], endpoint: &Endpoint, now: Instant) {
        self.send_handshake_cookie_bounded(packet, packet.len(), endpoint, now);
    }

    /// Rate-limited, amplification-bounded cookie reply emitter.
    ///
    /// Caps random trailers so the cookie reply wire length never exceeds
    /// `triggering_len` via trailer, applies `self.cookie_ratelimiter` per
    /// source IPv4 `/32` or IPv6 `/64`, and enforces `self.cookie_byte_budget`
    /// per source and globally so spoofed `MAC1`-valid floods cannot reflect
    /// unbounded traffic while still allowing valid `S3` profiles.
    pub(super) fn send_handshake_cookie_bounded(
        &mut self,
        packet: &[u8],
        triggering_len: usize,
        endpoint: &Endpoint,
        now: Instant,
    ) {
        let ip = endpoint.to_socket_addr().ip();
        if !self.cookie_ratelimiter.allow(ip, now) {
            return;
        }
        if packet.len() < 8 {
            return;
        }
        let sender = u32::from_le_bytes([packet[4], packet[5], packet[6], packet[7]]);
        let msg_type = self.params.h3.pick_one_random();
        let src = endpoint.dst_to_bytes();
        let reply = match self
            .cookie_checker
            .create_reply(packet, sender, &src, msg_type, now)
        {
            Ok(reply) => reply,
            Err(err) => {
                self.logger
                    .errorf(format_args!("Failed to create cookie reply: {err}"));
                return;
            }
        };
        let bytes = reply.to_bytes().to_vec();
        let datagram = build_handshake_datagram_bounded(
            &self.params,
            DEFAULT_UDP_WINDOW,
            MessageKind::Cookie,
            &bytes,
            Some(triggering_len),
            None,
        );
        if !self.cookie_byte_budget.allow_bytes(ip, datagram.len(), now) {
            return;
        }
        self.logger.verbosef(format_args!(
            "Sending cookie response for denied handshake message for {}",
            endpoint.to_socket_addr()
        ));
        if let Some(bind) = self.bind.as_ref() {
            // Go does not report this one either: the initiator retries.
            let _ = bind.send(&datagram, endpoint);
        }
    }

    /// `Peer.SendKeepalive` (`send.go:88`): stage an empty transport packet
    /// only when nothing is already staged, then try to flush.
    pub fn send_keepalive(&mut self, peer_key: &PublicKey) {
        let should_stage = match self.peers.get(peer_key) {
            Some(peer) => peer.is_running() && peer.staged_is_empty(),
            None => return,
        };
        if should_stage {
            self.stage_packets(peer_key, vec![Vec::new()]);
            self.logger.verbosef(format_args!(
                "{} - Sending keepalive packet",
                PeerName(peer_key)
            ));
        }
        self.send_staged_packets(peer_key);
    }

    /// `StagePackets` (`send.go:412`): enqueue a batch for `peer_key`.
    pub fn stage_packets(&mut self, peer_key: &PublicKey, container: Vec<Vec<u8>>) {
        if let Some(peer) = self.peers.get(peer_key) {
            peer.stage_packets(container);
        }
    }

    /// `FlushStagedPackets` (`send.go:498`): drop every staged batch.
    pub fn flush_staged_packets(&mut self, peer_key: &PublicKey) {
        if let Some(peer) = self.peers.get(peer_key) {
            peer.flush_staged();
        }
    }

    /// `SendStagedPackets` (`send.go:431`): when the dedicated `awg-tun` TX
    /// thread is active, wake it to drain `peer.staged` through its single
    /// ordered `Pipeline` (avoiding nonce/wire reordering races against
    /// `awg-tun`); otherwise flush inline on the control thread.
    pub fn send_staged_packets(&mut self, peer_key: &PublicKey) {
        if self.wake_tx_for_staged(peer_key) {
            return;
        }
        let snapshot = self.snapshot();
        // The per-packet path holds its own handles, so the device stays free
        // to act as its control plane (`Sink`) while it runs.
        let tun = self.tun.clone();
        let bind = self.bind.clone();
        let io = TxIo {
            tun: tun.as_deref(),
            bind: bind.as_deref(),
            logger: self.logger,
        };
        send_staged(self, &mut Inline, &snapshot, io, peer_key);
    }

    /// Seals a container on the calling thread: [`plan_seal`] then
    /// [`seal_packets`], the inline path's `RoutineEncryption`.
    #[cfg(test)]
    fn encrypt_container(
        params: &AwgParams,
        peer: &super::peer::Peer,
        container: &[Vec<u8>],
        mtu: usize,
    ) -> (Vec<Vec<u8>>, bool) {
        let plan = plan_seal(params, peer, container);
        let mut datagrams = Vec::with_capacity(plan.granted);
        let (data_sent, _) = seal_packets(
            params,
            &plan,
            container,
            mtu,
            &mut Vec::new(),
            &mut datagrams,
        );
        (datagrams, data_sent)
    }

    /// `Peer.keepKeyFreshSending` (`send.go:286`).
    pub fn keep_key_fresh_sending(&mut self, peer_key: &PublicKey) {
        let now = Instant::now();
        let initiate = match self.peers.get(peer_key) {
            Some(peer) => match peer.keypairs().current() {
                Some(keypair) => {
                    keypair.send_nonce() > super::peer::REKEY_AFTER_MESSAGES
                        || (keypair.is_initiator()
                            && now.saturating_duration_since(keypair.created())
                                > self.params.key_refresh_timeout_sending())
                }
                None => false,
            },
            None => return,
        };
        if initiate {
            self.send_handshake_initiation(peer_key, false);
        }
    }

    /// `BeginSymmetricSession` (`noise-protocol.go:524`): derive the transport
    /// keypair, swap the handshake index for the keypair index, rotate the
    /// slots, delete superseded indices and hand the data threads the new view.
    /// Returns `None` on invalid state.
    pub(super) fn begin_symmetric_session(&mut self, peer_key: &PublicKey) -> Option<()> {
        let now = Instant::now();
        let (local_index, remote_index, derived) = {
            let peer = self.peers.get(peer_key)?;
            let local_index = peer.handshake().local_index;
            let remote_index = peer.handshake().remote_index;
            match peer.handshake_mut().derive_keypair() {
                Ok(derived) => (local_index, remote_index, derived),
                Err(err) => {
                    self.logger.errorf(format_args!(
                        "{} - Failed to derive keypair: {err}",
                        PeerName(peer_key)
                    ));
                    return None;
                }
            }
        };

        let keypair = super::peer::Keypair::from_derived(&derived, now, local_index, remote_index);
        self.index_table.swap_index_for_keypair(
            local_index,
            IndexEntry {
                peer: *peer_key,
                kind: IndexKind::Keypair,
            },
        );
        let removed = {
            let peer = self.peers.get(peer_key)?;
            peer.handshake_mut().local_index = 0;
            peer.keypairs_mut().rotate(keypair, derived.is_initiator)
        };
        for index in removed {
            self.index_table.delete(index);
        }
        // The data threads look the new index up in the published view, so it
        // goes out now, before the response or keepalive that makes the peer
        // send on the new keypair: the peer's first message must not beat it.
        self.publish_snapshot();
        Some(())
    }

    /// Sends handshake/keepalive buffers to a peer's endpoint and accounts the
    /// transmitted bytes (`Peer.SendBuffers`, `peer.go:120`); see
    /// [`send_buffers`] for what the result means.
    pub(super) fn send_peer_buffers(
        &self,
        peer_key: &PublicKey,
        buffers: &[Vec<u8>],
        endpoint: &Endpoint,
    ) -> io::Result<bool> {
        send_buffers(
            self.bind.as_deref(),
            self.state == DeviceState::Closed,
            self.peers.get(peer_key).map(Arc::as_ref),
            buffers,
            &[],
            endpoint,
            self.logger,
            false,
        )
    }

    /// Reads and routes one TUN batch (`RoutineReadFromTUN`, `send.go:297`).
    /// Stops on `WouldBlock`; a hard read error closes the device.
    pub fn read_from_tun(&mut self) {
        let mut buffer = std::mem::take(&mut self.tun_buf);
        if buffer.len() < MAX_MESSAGE_SIZE {
            buffer.resize(MAX_MESSAGE_SIZE, 0);
        }
        // The per-packet path holds its own handles, so the device stays free
        // to act as its control plane (`Sink`) for the whole drain.
        let tun = self.tun.clone();
        let bind = self.bind.clone();
        let io = TxIo {
            tun: tun.as_deref(),
            bind: bind.as_deref(),
            logger: self.logger,
        };
        read_tun_batch(self, &mut Inline, io, &mut buffer);
        self.tun_buf = buffer;
    }

    /// Routes one TUN packet: parse the IP destination, look it up in
    /// allowed-IPs, stage it for the owning peer and try to flush.
    pub fn handle_tun_packet(&mut self, packet: &[u8]) {
        let snapshot = self.snapshot();
        let Some(peer_key) = route_packet(&snapshot, self.logger, packet) else {
            return;
        };
        self.stage_packets(&peer_key, vec![packet.to_vec()]);
        self.send_staged_packets(&peer_key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::ChaCha20Poly1305Cipher;

    #[test]
    fn calculate_padding_size_rounds_to_multiple_of_16() {
        assert_eq!(calculate_padding_size(0, 0), 0);
        assert_eq!(calculate_padding_size(1, 0), 15);
        assert_eq!(calculate_padding_size(16, 0), 0);
        assert_eq!(calculate_padding_size(17, 0), 15);
        assert_eq!(calculate_padding_size(100, 1420), 12);
        assert_eq!(calculate_padding_size(1408, 1420), 0);
    }

    #[test]
    fn packet_dst_parses_v4_and_v6() {
        let mut v4 = vec![0u8; 20];
        v4[0] = 0x45;
        v4[16..20].copy_from_slice(&[10, 0, 0, 7]);
        assert_eq!(
            packet_dst(&v4),
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7)))
        );

        let mut v6 = vec![0u8; 40];
        v6[0] = 0x60;
        v6[24..40].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(
            packet_dst(&v6),
            Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)))
        );

        assert!(packet_dst(&[]).is_none());
        assert!(packet_dst(&[0x00, 1, 2]).is_none());
        assert!(packet_dst(&[0x45]).is_none());
    }

    // ------------------------------------------------------------------
    // AWG send transforms (T2.5)
    // ------------------------------------------------------------------

    use crate::crypto::HeaderCipherKey;
    use crate::device::noise::{
        DerivedKeypair, MESSAGE_COOKIE_REPLY_SIZE, MESSAGE_INITIATION_SIZE, MESSAGE_RESPONSE_SIZE,
        MESSAGE_TRANSPORT_TYPE,
    };
    use crate::device::peer::Keypair;
    use crate::device::receive::determine_packet_type_and_padding;
    use crate::util::UintRange;

    fn awg_params() -> AwgParams {
        let mut p = AwgParams::default();
        p.h1 = UintRange::from_u32(100, 200);
        p.h2 = UintRange::from_u32(300, 400);
        p.h3 = UintRange::from_u32(500, 600);
        p.h4 = UintRange::from_u32(700, 800);
        p.s1 = 16;
        p.s2 = 16;
        p.s3 = 16;
        p.s4 = 16;
        p.header_protection_key = HeaderCipherKey::from_bytes([0x42u8; 32]);
        p
    }

    fn type_hash(params: &AwgParams, datagram: &[u8]) -> [u8; 4] {
        let mut hash = [0u8; 4];
        if !params.header_protection_key.is_zero() {
            hdrprot::apply_with_pad(&params.header_protection_key, datagram, &mut hash);
        }
        hash
    }

    #[test]
    fn handshake_datagram_roundtrips_through_receive_determination() {
        let params = awg_params();
        let cases = [
            (MessageKind::Initiation, 150u32, MESSAGE_INITIATION_SIZE),
            (MessageKind::Response, 350, MESSAGE_RESPONSE_SIZE),
            (MessageKind::Cookie, 550, MESSAGE_COOKIE_REPLY_SIZE),
        ];
        for (kind, h_type, size) in cases {
            let mut message = vec![0u8; size];
            message[..4].copy_from_slice(&h_type.to_le_bytes());
            for (i, byte) in message.iter_mut().enumerate().skip(4) {
                *byte = i as u8;
            }

            let datagram = build_handshake_datagram(&params, 500, kind, &message);
            assert_eq!(datagram.len(), 16 + size, "random_trailers off");

            let hash = type_hash(&params, &datagram);
            let (ms, mt, pad) = determine_packet_type_and_padding(&params, &datagram, &hash);
            assert_eq!(mt, kind.standard_type(), "kind {kind:?}");
            assert_eq!(ms, size);
            assert_eq!(pad, 16);

            // The Type field is actually obfuscated on the wire.
            assert_ne!(&datagram[16..20], &h_type.to_le_bytes());

            // Un-XORing recovers the original message bit-for-bit.
            let mut recovered = datagram[16..16 + size].to_vec();
            crate::awg::HeaderProtectionCipher::from_pad(
                &params.header_protection_key,
                &datagram[..16],
            )
            .unwrap()
            .apply(&mut recovered);
            assert_eq!(recovered, message, "kind {kind:?}");
        }
    }

    #[test]
    fn random_padding_addition_matches_go() {
        let disabled = AwgParams::default();
        assert_eq!(random_padding_addition(&disabled, 500, 100), -1);

        let mut fixed = AwgParams::default();
        fixed.content_padding_addition = UintRange::from_u32(10, 10);
        assert_eq!(random_padding_addition(&fixed, 500, 100), 10);
        assert_eq!(random_padding_addition(&fixed, 100, 100), 0);
        assert_eq!(random_padding_addition(&fixed, 50, 100), 0);

        let mut big = AwgParams::default();
        big.content_padding_addition = UintRange::from_u32(1000, 1000);
        // Clamped to the remaining window space.
        assert_eq!(random_padding_addition(&big, 500, 100), 400);
    }

    /// Datagrams built in reused buffers come out as from fresh ones: nothing
    /// a buffer held before survives, not even in the content padding.
    #[test]
    fn sealing_into_reused_buffers_leaves_nothing_of_them() {
        let mut params = awg_params();
        params.content_padding_addition = UintRange::from_u32(7, 7);
        let mut device = Device::new(None, None, crate::device::device::Logger::new());
        let peer_key = PublicKey::from_bytes([9u8; 32]);
        device.new_peer(peer_key).unwrap();
        device
            .lookup_peer(&peer_key)
            .unwrap()
            .keypairs_mut()
            .rotate(
                Keypair::from_derived(
                    &DerivedKeypair {
                        send_key: [0x33u8; 32],
                        recv_key: [0x44u8; 32],
                        is_initiator: true,
                    },
                    Instant::now(),
                    0x1111,
                    0xBEEF,
                ),
                true,
            );
        let peer = device.peers.get_mut(&peer_key).unwrap();
        let container = vec![vec![0x77u8; 40], vec![0x55u8; 3]];
        let plan = plan_seal(&params, peer, &container);
        // Old bytes everywhere, and one buffer too small to hold a datagram.
        let mut spare = vec![vec![0xEEu8; 2000], vec![0xEEu8; 8]];
        let mut datagrams = Vec::new();
        assert!(seal_packets(&params, &plan, &container, 0, &mut spare, &mut datagrams).0);
        assert!(spare.is_empty(), "both spare buffers were used");
        assert_eq!(datagrams.len(), container.len());
        for (counter, (wire, packet)) in datagrams.iter().zip(&container).enumerate() {
            // S4 pad + 16 header + (plaintext + 7 zero pad) + tag.
            assert_eq!(wire.len(), 16 + 16 + packet.len() + 7 + TAG_SIZE);
            let body = &wire[16 + 16..];
            let mut plain = vec![0u8; body.len() - TAG_SIZE];
            let mut nonce12 = [0u8; 12];
            nonce12[4..].copy_from_slice(&(counter as u64).to_le_bytes());
            ChaCha20Poly1305Cipher::new(&[0x33u8; 32])
                .open(&mut plain, &nonce12, &[], body)
                .unwrap();
            assert_eq!(&plain[..packet.len()], &packet[..]);
            assert!(
                plain[packet.len()..].iter().all(|&b| b == 0),
                "the content padding is zero"
            );
        }
    }

    #[test]
    fn transport_datagram_places_s4_header_and_protects_header_only() {
        let mut params = awg_params();
        params.content_padding_addition = UintRange::from_u32(7, 7);
        let mut device = Device::new(None, None, crate::device::device::Logger::new());
        let peer_key = PublicKey::from_bytes([9u8; 32]);
        device.new_peer(peer_key).unwrap();
        device
            .lookup_peer(&peer_key)
            .unwrap()
            .keypairs_mut()
            .rotate(
                Keypair::from_derived(
                    &DerivedKeypair {
                        send_key: [0x33u8; 32],
                        recv_key: [0x44u8; 32],
                        is_initiator: true,
                    },
                    Instant::now(),
                    0x1111,
                    0xBEEF,
                ),
                true,
            );

        let packet = vec![0x77u8; 40];
        let (datagrams, data_sent) = {
            let params_ref = &params;
            let peer = device.peers.get_mut(&peer_key).unwrap();
            Device::encrypt_container(params_ref, peer, std::slice::from_ref(&packet), 0)
        };
        assert!(data_sent);
        assert_eq!(datagrams.len(), 1);
        let wire = &datagrams[0];

        // Layout: S4 pad + 16 header + (plaintext + 7 zero pad) + tag.
        assert_eq!(wire.len(), 16 + 16 + packet.len() + 7 + TAG_SIZE);

        // The pad is random, not the plaintext.
        assert_ne!(&wire[..16], &[0u8; 16]);

        // HP covers only the 16-byte header; the sealed body is untouched.
        let body = &wire[16 + 16..];
        let hash = type_hash(&params, wire);
        let (ms, mt, pad) = determine_packet_type_and_padding(&params, wire, &hash);
        assert_eq!(mt, MESSAGE_TRANSPORT_TYPE);
        assert_eq!(ms, MESSAGE_TRANSPORT_SIZE);
        assert_eq!(pad, 16);

        let mut header = wire[16..32].to_vec();
        crate::awg::HeaderProtectionCipher::from_pad(&params.header_protection_key, &wire[..16])
            .unwrap()
            .apply(&mut header);
        let ty = u32::from_le_bytes(header[0..4].try_into().unwrap());
        assert!(params.h4.contains(ty));
        assert_eq!(u32::from_le_bytes(header[4..8].try_into().unwrap()), 0xBEEF);
        assert_eq!(u64::from_le_bytes(header[8..16].try_into().unwrap()), 0);

        // Decrypt the body with the send key and check the content padding.
        let mut plain = vec![0u8; body.len() - TAG_SIZE];
        let nonce12 = [0u8; 12];
        ChaCha20Poly1305Cipher::new(&[0x33u8; 32])
            .open(&mut plain, &nonce12, &[], body)
            .unwrap();
        assert_eq!(&plain[..packet.len()], &packet[..]);
        assert!(plain[packet.len()..].iter().all(|&b| b == 0));

        // The length helper saw the same wire; `body` is exactly content+tag.
        assert_eq!(body.len(), packet.len() + 7 + TAG_SIZE);
    }

    // ------------------------------------------------------------------
    // Sticky sources on a peer's sends
    // ------------------------------------------------------------------

    use crate::conn::{IpFamily, Source};
    use crate::device::device::{log_capture, LogLevel};
    use crate::device::peer::ClearSrcReason;
    use crate::device::queue::event_channel;
    use crate::test_util::loopback_index;

    /// A peer at 127.0.0.1:`port`, with `src` on the loopback as its cached
    /// source when given, and the endpoint it holds.
    fn peer_towards(port: u16, src: Option<&str>) -> (Peer, Endpoint) {
        let (tx, _rx) = event_channel();
        let peer = Peer::new(PublicKey::from_bytes([5u8; 32]), [0u8; 32], tx);
        let mut endpoint = Endpoint::parse(&format!("127.0.0.1:{port}")).unwrap();
        if let Some(src) = src {
            endpoint.set_src(Source::new(src.parse().unwrap(), loopback_index()));
        }
        peer.set_endpoint(endpoint.clone());
        (peer, endpoint)
    }

    /// Where the next datagram `bind` receives comes from.
    fn next_sender(bind: &UdpBind) -> std::net::SocketAddr {
        let mut buf = [0u8; 2048];
        let deadline = Instant::now() + std::time::Duration::from_secs(2);
        loop {
            match bind.recv(IpFamily::V4, &mut buf) {
                Ok((_, from)) => return from.to_socket_addr(),
                Err(err)
                    if err.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(1))
                }
                Err(err) => panic!("no datagram: {err}"),
            }
        }
    }

    /// A peer's sends leave from its cached source, `Peer.SendBuffers`
    /// handing the endpoint to the bind source and all: from 127.0.0.2, where
    /// the kernel would pick 127.0.0.1.
    #[test]
    fn a_peer_send_leaves_from_its_cached_source() {
        let (a, a_port) = UdpBind::open(0).unwrap();
        let (b, b_port) = UdpBind::open(0).unwrap();
        let (peer, endpoint) = peer_towards(b_port, Some("127.0.0.2"));
        assert!(send_buffers(
            Some(&a),
            false,
            Some(&peer),
            &[vec![1u8; 64]],
            &[],
            &endpoint,
            Logger::new(),
            false
        )
        .unwrap());
        assert_eq!(
            next_sender(&b),
            format!("127.0.0.2:{a_port}").parse().unwrap()
        );
        assert!(peer.endpoint().unwrap().src().is_some(), "the source stays");
    }

    /// A source marked for clearing (by a timer, a new fwmark or a route
    /// change) is left out of the next send and dropped from the peer, as
    /// Go's `SendBuffers` does (`peer.go:134-137`).
    #[test]
    fn a_marked_source_is_left_out_of_the_next_send() {
        let (a, a_port) = UdpBind::open(0).unwrap();
        let (b, b_port) = UdpBind::open(0).unwrap();
        let (peer, endpoint) = peer_towards(b_port, Some("127.0.0.2"));
        peer.mark_endpoint_src_for_clearing(ClearSrcReason::RouteChanged);
        assert!(send_buffers(
            Some(&a),
            false,
            Some(&peer),
            &[vec![1u8; 64]],
            &[],
            &endpoint,
            Logger::new(),
            false
        )
        .unwrap());
        assert_eq!(
            next_sender(&b),
            format!("127.0.0.1:{a_port}").parse().unwrap()
        );
        assert_eq!(peer.endpoint().unwrap().src(), None);
        assert!(!peer.clear_src_on_tx());
    }

    /// A source the kernel refuses is dropped from the peer as well, and the
    /// datagrams leave all the same, from where the kernel picks, whole and
    /// counted.
    #[test]
    fn a_refused_source_is_dropped_from_the_peer() {
        let (a, a_port) = UdpBind::open(0).unwrap();
        let (b, b_port) = UdpBind::open(0).unwrap();
        let (peer, endpoint) = peer_towards(b_port, Some("192.0.2.1"));
        assert!(send_buffers(
            Some(&a),
            false,
            Some(&peer),
            &[vec![1u8; 64]],
            &[],
            &endpoint,
            Logger::new(),
            false
        )
        .unwrap());
        assert_eq!(
            next_sender(&b),
            format!("127.0.0.1:{a_port}").parse().unwrap()
        );
        assert_eq!(peer.endpoint().unwrap().src(), None);
        assert_eq!(peer.tx_bytes(), 64);
    }

    /// H3: a source dropped on the route-change path (a mark left by
    /// [`super::super::route`]) is logged at verbose in Go's peer-name shape,
    /// naming the address and the reason; nothing is logged when the logger
    /// is not verbose, and the source is still dropped either way (Go has no
    /// such line; the level check comes before any formatting, so this costs
    /// nothing when verbose is off, and nothing at all on a successful send
    /// that clears nothing).
    #[test]
    fn a_marked_source_being_cleared_is_logged_at_verbose() {
        let (a, _a_port) = UdpBind::open(0).unwrap();
        let (b, b_port) = UdpBind::open(0).unwrap();

        let (peer, endpoint) = peer_towards(b_port, Some("127.0.0.2"));
        let key = peer.public_key();
        peer.mark_endpoint_src_for_clearing(ClearSrcReason::RouteChanged);
        let lines = log_capture::capture(|| {
            assert!(send_buffers(
                Some(&a),
                false,
                Some(&peer),
                &[vec![1u8; 64]],
                &[],
                &endpoint,
                Logger::verbose(),
                false
            )
            .unwrap());
        });
        let expected = format!(
            "{} - Clearing sticky source 127.0.0.2: route changed",
            PeerName(&key)
        );
        assert_eq!(lines, [(LogLevel::Verbose, expected)]);
        assert_eq!(peer.endpoint().unwrap().src(), None);
        next_sender(&b); // drain the datagram this send left

        let (peer, endpoint) = peer_towards(b_port, Some("127.0.0.2"));
        peer.mark_endpoint_src_for_clearing(ClearSrcReason::RouteChanged);
        let lines = log_capture::capture(|| {
            send_buffers(
                Some(&a),
                false,
                Some(&peer),
                &[vec![1u8; 64]],
                &[],
                &endpoint,
                Logger::new(),
                false,
            )
            .unwrap();
        });
        assert!(lines.is_empty(), "not verbose: {lines:?}");
        assert_eq!(peer.endpoint().unwrap().src(), None, "dropped all the same");
        next_sender(&b);
    }

    /// H3: a source dropped on the send-error retry path (the kernel refuses
    /// it) is logged the same way as the route-change path, with its own
    /// reason.
    #[test]
    fn a_refused_source_being_dropped_is_logged_at_verbose() {
        let (a, _a_port) = UdpBind::open(0).unwrap();
        let (b, b_port) = UdpBind::open(0).unwrap();

        let (peer, endpoint) = peer_towards(b_port, Some("192.0.2.1"));
        let key = peer.public_key();
        let lines = log_capture::capture(|| {
            assert!(send_buffers(
                Some(&a),
                false,
                Some(&peer),
                &[vec![1u8; 64]],
                &[],
                &endpoint,
                Logger::verbose(),
                false
            )
            .unwrap());
        });
        let expected = format!(
            "{} - Clearing sticky source 192.0.2.1: the kernel would not send from it",
            PeerName(&key)
        );
        assert_eq!(lines, [(LogLevel::Verbose, expected)]);
        assert_eq!(peer.endpoint().unwrap().src(), None);
        next_sender(&b); // drain the datagram this send left

        let (peer, endpoint) = peer_towards(b_port, Some("192.0.2.1"));
        let lines = log_capture::capture(|| {
            send_buffers(
                Some(&a),
                false,
                Some(&peer),
                &[vec![1u8; 64]],
                &[],
                &endpoint,
                Logger::new(),
                false,
            )
            .unwrap();
        });
        assert!(lines.is_empty(), "not verbose: {lines:?}");
        assert_eq!(peer.endpoint().unwrap().src(), None, "dropped all the same");
        next_sender(&b);
    }

    /// H3 fix round 1 (important finding): the reason a mark was set is
    /// carried with it, so the "Clearing sticky source" line names the true
    /// cause — a handshake-retry timer, a "new handshake" timer or the
    /// sockets being rebound — not a hardcoded "route changed" for every
    /// site that shares the same mark.
    #[test]
    fn a_marked_source_names_its_own_reason() {
        let (a, _a_port) = UdpBind::open(0).unwrap();
        let (b, b_port) = UdpBind::open(0).unwrap();
        for reason in [
            ClearSrcReason::RouteChanged,
            ClearSrcReason::HandshakeRetry,
            ClearSrcReason::NewHandshake,
            ClearSrcReason::SocketsRebound,
        ] {
            let (peer, endpoint) = peer_towards(b_port, Some("127.0.0.2"));
            let key = peer.public_key();
            peer.mark_endpoint_src_for_clearing(reason);
            let lines = log_capture::capture(|| {
                assert!(
                    send_buffers(
                        Some(&a),
                        false,
                        Some(&peer),
                        &[vec![1u8; 64]],
                        &[],
                        &endpoint,
                        Logger::verbose(),
                        false
                    )
                    .unwrap(),
                    "{reason:?}"
                );
            });
            let expected = format!(
                "{} - Clearing sticky source 127.0.0.2: {}",
                PeerName(&key),
                reason.word()
            );
            assert_eq!(lines, [(LogLevel::Verbose, expected)], "{reason:?}");
            next_sender(&b); // drain the datagram this send left
        }
    }

    #[test]
    fn i1_i5_update_during_handshake_generation() {
        use crate::crypto::PrivateKey;
        use crate::device::noise::MESSAGE_INITIATION_SIZE;
        use crate::device::queue::{DataEvent, Event};
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;
        use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

        let dir =
            std::env::temp_dir().join(format!("amnezia-rs-i1-i5-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        let a_private = PrivateKey::from_bytes([51u8; 32]);
        let b_private = PrivateKey::from_bytes([52u8; 32]);
        let b_public = b_private.public_key();

        let (bind, _) = UdpBind::open(0).unwrap();
        let (receiver, recv_port) = UdpBind::open(0).unwrap();
        let mut device = Device::new(None, Some(bind), Logger::new());
        device.set_private_key(a_private);
        device.new_peer(b_public).unwrap();
        device
            .lookup_peer(&b_public)
            .unwrap()
            .set_endpoint(Endpoint::parse(&format!("127.0.0.1:{recv_port}")).unwrap());
        device.up().unwrap();
        device.bind_uapi("awgi15", &dir).unwrap();
        let sock_path = dir.join("awgi15.sock");

        let peer_handle = device.peer_handle(&b_public).unwrap();
        let peer_check = Arc::clone(&peer_handle);
        let events = device.event_sender();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_hs = Arc::clone(&stop);
        let hs_events = events.clone();

        // Thread 1: repeatedly triggers handshake initiations (which read and
        // execute I1-I5) while rewinding the rate-limit stamp. Uses the real
        // per-peer `claim_handshake_needed` coalescing gate so at most one
        // `HandshakeNeeded` sits in the control queue at a time and slower
        // environments (such as QEMU user-mode emulation) never build a
        // multi-batch backlog that starves UAPI servicing.
        let hs_thread = std::thread::spawn(move || {
            let old = Instant::now().checked_sub(std::time::Duration::from_secs(60));
            while !stop_hs.load(AtomicOrdering::Acquire) {
                if peer_handle.claim_handshake_needed() {
                    match old {
                        Some(ts) => peer_handle.set_last_sent_handshake(ts),
                        None => peer_handle.clear_last_sent_handshake(),
                    }
                    if hs_events
                        .try_send(Event::Data(DataEvent::HandshakeNeeded { peer: b_public }))
                        .is_err()
                    {
                        peer_handle.clear_handshake_needed();
                    }
                } else {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
            }
        });

        let read_reply = |stream: &mut UnixStream| -> String {
            let mut reply = Vec::new();
            let mut chunk = [0u8; 4096];
            while !reply.ends_with(b"\n\n") {
                match stream.read(&mut chunk) {
                    Ok(n) if n > 0 => reply.extend_from_slice(&chunk[..n]),
                    _ => break,
                }
            }
            String::from_utf8_lossy(&reply).into_owned()
        };

        // Thread 2: drives live UAPI updates across I1-I5 while the device loop
        // is running, then clears I1-I5 and closes the device.
        let uapi_events = events.clone();
        let uapi_thread = std::thread::spawn(move || {
            struct CloseOnDrop {
                stop: Arc<AtomicBool>,
                events: crate::device::queue::EventSender,
                conn: Option<UnixStream>,
            }
            impl Drop for CloseOnDrop {
                fn drop(&mut self) {
                    self.stop.store(true, AtomicOrdering::Release);
                    let _ = self.events.try_send(Event::Close);
                    if let Some(mut conn) = self.conn.take() {
                        // Wake `epoll_wait` after `Event::Close` is queued so
                        // `device.run()` exits promptly even on test panic.
                        let _ = conn.write_all(b"get=1\n\n");
                    }
                }
            }

            let conn = UnixStream::connect(&sock_path).unwrap();
            conn.set_read_timeout(Some(std::time::Duration::from_secs(30)))
                .unwrap();
            let mut close_guard = CloseOnDrop {
                stop: Arc::clone(&stop),
                events: uapi_events.clone(),
                conn: Some(conn),
            };
            let conn = close_guard.conn.as_mut().unwrap();

            for (round, spec) in ["<r 16>", "<b 0xabcd>", "<r 32>", "<rc 12>", ""]
                .iter()
                .cycle()
                .take(25)
                .enumerate()
            {
                let key = format!("i{}", (round % 5) + 1);
                let req = format!("set=1\n{key}={spec}\n\n");
                conn.write_all(req.as_bytes()).unwrap();
                let resp = read_reply(conn);
                assert_eq!(resp, "errno=0\n\n", "failed setting {key}={spec}: {resp:?}");
            }

            // Ensure at least one initiation actually left before tearing down.
            let deadline = Instant::now() + std::time::Duration::from_secs(10);
            while peer_check.tx_bytes() == 0 && Instant::now() < deadline {
                let _ = conn.write_all(b"get=1\n\n");
                let _ = read_reply(conn);
                std::thread::sleep(std::time::Duration::from_millis(10));
            }

            // Clear all I1-I5 explicitly and verify `get=1` has no `i1=`..`i5=`.
            conn.write_all(b"set=1\ni1=\ni2=\ni3=\ni4=\ni5=\n\n")
                .unwrap();
            assert_eq!(read_reply(conn), "errno=0\n\n");

            conn.write_all(b"get=1\n\n").unwrap();
            let cfg = read_reply(conn);
            assert!(cfg.ends_with("errno=0\n\n"), "{cfg:?}");
            for k in ["i1=", "i2=", "i3=", "i4=", "i5="] {
                assert!(!cfg.contains(k), "{k} was not cleared:\n{cfg}");
            }

            stop.store(true, AtomicOrdering::Release);
            let _ = uapi_events.send(Event::Close);
            let _ = conn.write_all(b"get=1\n\n");
            let _ = read_reply(conn);
            close_guard.conn.take();
        });

        device.run().unwrap();
        hs_thread.join().unwrap();
        uapi_thread.join().unwrap();

        // Drain UDP socket using RecvBatch so GRO-coalesced datagrams from
        // GSO `send_peer_buffers` split cleanly, and verify lengths.
        use crate::conn::RecvBatch;
        let mut saw_initiation = false;
        let mut rx_batch = RecvBatch::default();
        while let Ok(count) = receiver.recv_batch(IpFamily::V4, &mut rx_batch) {
            for idx in 0..count {
                let seg = rx_batch.segment_size(idx);
                if let Some(payload) = rx_batch.payload(idx) {
                    let chunks: Vec<&[u8]> = if seg == 0 {
                        vec![payload]
                    } else {
                        payload.chunks(seg).collect()
                    };
                    for chunk in chunks {
                        let len = chunk.len();
                        if len == MESSAGE_INITIATION_SIZE {
                            saw_initiation = true;
                        } else {
                            assert!(
                                matches!(len, 2 | 12 | 16 | 32),
                                "unexpected datagram length {len}"
                            );
                        }
                    }
                }
            }
        }
        assert!(saw_initiation, "expected at least one handshake initiation");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn send_buffers_empty_returns_ok_false() {
        let (a, _) = UdpBind::open(0).unwrap();
        let (_b, b_port) = UdpBind::open(0).unwrap();
        let (peer, endpoint) = peer_towards(b_port, None);
        assert!(!send_buffers(
            Some(&a),
            false,
            Some(&peer),
            &[],
            &[],
            &endpoint,
            Logger::new(),
            false
        )
        .unwrap());
    }

    #[test]
    fn send_staged_restages_ungranted_tail_near_reject_limit() {
        let (a, _) = UdpBind::open(0).unwrap();
        let (b, b_port) = UdpBind::open(0).unwrap();
        let mut device = Device::new(None, Some(a), Logger::new());
        let peer_key = PublicKey::from_bytes([71u8; 32]);
        device.new_peer(peer_key).unwrap();
        let endpoint = Endpoint::parse(&format!("127.0.0.1:{b_port}")).unwrap();
        let kp = Keypair::from_derived(
            &DerivedKeypair {
                send_key: [0x11u8; 32],
                recv_key: [0x22u8; 32],
                is_initiator: true,
            },
            Instant::now(),
            0x3333,
            0x4444,
        );
        // Leave room for exactly 2 nonces before REJECT_AFTER_MESSAGES.
        kp.set_send_nonce(super::super::peer::REJECT_AFTER_MESSAGES - 2);
        {
            let peer = device.lookup_peer(&peer_key).unwrap();
            peer.set_endpoint(endpoint);
            peer.keypairs_mut().rotate(kp, true);
        }
        device.up().unwrap();

        let container: Vec<Vec<u8>> = (0..5u8).map(|i| vec![0xA0 + i; 32]).collect();
        device.stage_packets(&peer_key, container);
        device.send_staged_packets(&peer_key);

        let peer = device.lookup_peer(&peer_key).unwrap();
        // The 3 tail packets must still be staged in order, not silently dropped.
        let restaged = peer.pop_staged().expect("tail packets must be restaged");
        assert_eq!(restaged.len(), 3);
        assert_eq!(restaged[0], vec![0xA2; 32]);
        assert_eq!(restaged[1], vec![0xA3; 32]);
        assert_eq!(restaged[2], vec![0xA4; 32]);

        // Only 2 encrypted datagrams should have been transmitted.
        let mut buf = [0u8; 2048];
        let mut received = 0usize;
        let deadline = Instant::now() + std::time::Duration::from_secs(1);
        while Instant::now() < deadline {
            match b.recv(IpFamily::V4, &mut buf) {
                Ok(_) => received += 1,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && received < 2 => {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                Err(_) => break,
            }
        }
        assert_eq!(received, 2);
    }

    /// Issue #1 (amneziawg-go #223/#224): when `S2 = S4 + 4` and
    /// `random_trailers` is off, a 52-byte IPv4 packet pads to 64 bytes of
    /// content (`S4 + 96 == S2 + 92`, the exact handshake-response size). With
    /// `H2` covering nearly all of `u32`, the receiver's `local_index` falls
    /// in `H2` and the sender must pad the transport datagram off the exact
    /// response size so the receiver classifies it as transport, not response.
    #[test]
    fn transport_packet_of_response_exact_size_arrives_when_s2_equals_s4_plus_4() {
        let mut params = AwgParams::default();
        params.s1 = 40;
        params.s2 = 24;
        params.s3 = 60;
        params.s4 = 20;
        params.h1 = UintRange::from_u32(1, 1);
        params.h2 = UintRange::from_u32(5, u32::MAX);
        params.h3 = UintRange::from_u32(2, 2);
        params.h4 = UintRange::from_u32(3, 3);
        params.random_trailers = false;
        params.validate().unwrap();

        let mut device = Device::new(None, None, Logger::new());
        *device.params_mut() = params.clone();
        let peer_key = PublicKey::from_bytes([0x55u8; 32]);
        device.new_peer(peer_key).unwrap();
        // Receiver index inside H2 (5..=u32::MAX), matching S2 = S4 + 4 collision.
        let remote_index: u32 = 0x1234_5678;
        assert!(params.h2.contains(remote_index));
        device
            .lookup_peer(&peer_key)
            .unwrap()
            .keypairs_mut()
            .rotate(
                Keypair::from_derived(
                    &DerivedKeypair {
                        send_key: [0x33u8; 32],
                        recv_key: [0x44u8; 32],
                        is_initiator: true,
                    },
                    Instant::now(),
                    0x0004,
                    remote_index,
                ),
                true,
            );

        // 52-byte IPv4 packet (e.g. TCP ACK with timestamps): pads to 64 bytes,
        // so `s4 + 32 + 64 == 116 == s2 + MESSAGE_RESPONSE_SIZE`.
        let mut ipv4_52 = vec![0u8; 52];
        ipv4_52[0] = 0x45;
        ipv4_52[2..4].copy_from_slice(&52u16.to_be_bytes());
        ipv4_52[12..16].copy_from_slice(&[10, 0, 0, 1]);
        ipv4_52[16..20].copy_from_slice(&[10, 0, 0, 2]);

        let peer = device.peers.get_mut(&peer_key).unwrap();
        let container = vec![ipv4_52];
        let plan = plan_seal(&params, peer, &container);
        let mut spare = Vec::new();
        let mut datagrams = Vec::new();
        assert!(seal_packets(&params, &plan, &container, 1420, &mut spare, &mut datagrams,).0);
        assert_eq!(datagrams.len(), 1);
        let wire = &datagrams[0];
        let hash = type_hash(&params, wire);
        let (_ms, msg_type, pad) = determine_packet_type_and_padding(&params, wire, &hash);
        assert_eq!(
            msg_type,
            MESSAGE_TRANSPORT_TYPE,
            "52-byte IPv4 transport packet (wire len {}) was misclassified as type {}",
            wire.len(),
            msg_type
        );
        assert_eq!(pad, params.s4);
        assert_ne!(wire.len(), params.s2 as usize + MESSAGE_RESPONSE_SIZE);
    }

    #[test]
    fn handshake_sized_padding_handles_single_stacked_and_random_trailers() {
        let mut params = AwgParams::default();
        params.s1 = 40; // 188
        params.s2 = 24; // 116
        params.s3 = 68; // 132 (stacked 16 bytes above 116!)
        params.s4 = 20;
        params.random_trailers = false;
        assert_eq!(handshake_sized_padding(&params, 100), 0);
        // 116 matches S2+92, +16 = 132 matches S3+64, +32 = 148 is clear.
        assert_eq!(handshake_sized_padding(&params, 116), 32);
        assert_eq!(handshake_sized_padding(&params, 132), 16);
        assert_eq!(handshake_sized_padding(&params, 188), 16);

        params.random_trailers = true;
        assert_eq!(handshake_sized_padding(&params, 116), 32);
    }

    #[test]
    fn transport_packet_of_response_exact_size_avoids_collision_with_random_trailers() {
        // Even with random_trailers enabled, when packet_size >= udp_window (or
        // content_padding_addition yields 0), a transport packet can hit S2+92.
        // The sender must still pad off exact handshake sizes so unpatched Go
        // receivers never misclassify it as a handshake response.
        let mut params = AwgParams::default();
        params.s1 = 40;
        params.s2 = 24;
        params.s3 = 60;
        params.s4 = 20;
        params.h1 = UintRange::from_u32(1, 1);
        params.h2 = UintRange::from_u32(5, u32::MAX);
        params.h3 = UintRange::from_u32(2, 2);
        params.h4 = UintRange::from_u32(3, 3);
        params.random_trailers = true;
        // Zero content padding addition triggers exact size without random trailer draw.
        params.content_padding_addition = UintRange::from_u32(12, 12);
        params.validate().unwrap();

        let mut device = Device::new(None, None, Logger::new());
        *device.params_mut() = params.clone();
        let peer_key = PublicKey::from_bytes([0x56u8; 32]);
        device.new_peer(peer_key).unwrap();
        let remote_index: u32 = 0x1234_5678;
        assert!(params.h2.contains(remote_index));
        device
            .lookup_peer(&peer_key)
            .unwrap()
            .keypairs_mut()
            .rotate(
                Keypair::from_derived(
                    &DerivedKeypair {
                        send_key: [0x33u8; 32],
                        recv_key: [0x44u8; 32],
                        is_initiator: true,
                    },
                    Instant::now(),
                    0x0004,
                    remote_index,
                ),
                true,
            );

        // 52-byte IPv4 packet + 32 transport overhead + 20 s4 + 12 content_padding_addition
        // == 116 == S2 + MESSAGE_RESPONSE_SIZE.
        let mut ipv4_52 = vec![0u8; 52];
        ipv4_52[0] = 0x45;
        ipv4_52[2..4].copy_from_slice(&52u16.to_be_bytes());
        ipv4_52[12..16].copy_from_slice(&[10, 0, 0, 1]);
        ipv4_52[16..20].copy_from_slice(&[10, 0, 0, 2]);

        let peer = device.peers.get_mut(&peer_key).unwrap();
        let container = vec![ipv4_52];
        let plan = plan_seal(&params, peer, &container);
        let mut spare = Vec::new();
        let mut datagrams = Vec::new();
        assert!(seal_packets(&params, &plan, &container, 1420, &mut spare, &mut datagrams,).0);
        assert_eq!(datagrams.len(), 1);
        let wire = &datagrams[0];
        let hash = type_hash(&params, wire);
        let (_ms, msg_type, _pad) = determine_packet_type_and_padding(&params, wire, &hash);
        assert_eq!(
            msg_type,
            MESSAGE_TRANSPORT_TYPE,
            "52-byte transport packet with random_trailers=true (wire len {}) was misclassified as type {}",
            wire.len(),
            msg_type
        );
        assert_ne!(wire.len(), params.s2 as usize + MESSAGE_RESPONSE_SIZE);
    }

    #[test]
    fn awg_params_validate_rejects_oversized_s1_through_s4() {
        for (field, bad) in [
            ("s1", 65507 - MESSAGE_INITIATION_SIZE as u32 + 1),
            ("s2", 65507 - MESSAGE_RESPONSE_SIZE as u32 + 1),
            ("s3", 65507 - MESSAGE_COOKIE_REPLY_SIZE as u32 + 1),
            ("s4", 65507 - MESSAGE_TRANSPORT_SIZE as u32 + 1),
        ] {
            let mut params = AwgParams::default();
            match field {
                "s1" => params.s1 = bad,
                "s2" => params.s2 = bad,
                "s3" => params.s3 = bad,
                "s4" => params.s4 = bad,
                _ => unreachable!(),
            }
            assert!(
                params.validate().is_err(),
                "{field}={bad} must be rejected as exceeding max IPv4 UDP payload"
            );
        }
    }

    #[test]
    fn seal_packets_respects_ipv4_and_ipv6_udp_payload_limits() {
        let mut params = AwgParams::default();
        params.s4 = 64500;
        params.validate().unwrap();

        for (endpoint_str, payload_len, expect_sent, max_len) in [
            // 64500 + 32 + 975 = 65507 (exact IPv4 UDP max) -> fits IPv4
            ("192.0.2.1:51820", 975, true, 65507usize),
            // 64500 + 32 + 976 = 65508 (> 65507) -> dropped on IPv4
            ("192.0.2.1:51820", 976, false, 65507usize),
            // 64500 + 32 + 995 = 65527 (exact IPv6 UDP max) -> fits IPv6
            ("[2001:db8::1]:51820", 995, true, 65527usize),
            // 64500 + 32 + 996 = 65528 (> 65527) -> dropped on IPv6
            ("[2001:db8::1]:51820", 996, false, 65527usize),
        ] {
            let mut device = Device::new(None, None, Logger::new());
            *device.params_mut() = params.clone();
            let peer_key = PublicKey::from_bytes([0x66u8; 32]);
            device.new_peer(peer_key).unwrap();
            let peer = device.peers.get_mut(&peer_key).unwrap();
            peer.set_endpoint(Endpoint::parse(endpoint_str).unwrap());
            peer.keypairs_mut().rotate(
                Keypair::from_derived(
                    &DerivedKeypair {
                        send_key: [0x33u8; 32],
                        recv_key: [0x44u8; 32],
                        is_initiator: true,
                    },
                    Instant::now(),
                    1,
                    2,
                ),
                true,
            );

            let pkt = vec![0x45u8; payload_len];
            let container = vec![pkt];
            let plan = plan_seal(&params, peer, &container);
            let mut spare = Vec::new();
            let mut datagrams = Vec::new();
            let (data_sent, oversized_drops) =
                seal_packets(&params, &plan, &container, 1420, &mut spare, &mut datagrams);
            if expect_sent {
                assert!(data_sent);
                assert_eq!(oversized_drops, 0);
                assert_eq!(datagrams.len(), 1, "{endpoint_str} len {payload_len}");
                assert!(
                    datagrams[0].len() <= max_len,
                    "wire len {} exceeded {} for {endpoint_str}",
                    datagrams[0].len(),
                    max_len
                );
            } else {
                assert!(!data_sent);
                assert_eq!(oversized_drops, 1);
                assert!(
                    datagrams.is_empty(),
                    "oversized datagram for {endpoint_str} len {payload_len} should be dropped, got len {}",
                    datagrams.first().map_or(0, Vec::len)
                );
            }
        }
    }

    #[test]
    fn handshake_collision_padding_near_udp_limit_never_clamps_back_onto_handshake_size() {
        // S1 = 65355 -> S1 + 148 = 65503 (4 bytes below IPv4 UDP max 65507).
        // Adding 16 would exceed 65507, so bounded padding must add 1..=4 bytes
        // instead of clamping back to 0 (which would stay at 65503).
        let mut params = AwgParams::default();
        params.s1 = 65355;
        params.s4 = 64500;
        params.random_trailers = false;
        params.validate().unwrap();
        let mut device = Device::new(None, None, Logger::new());
        *device.params_mut() = params.clone();
        let peer_key = PublicKey::from_bytes([0x77u8; 32]);
        device.new_peer(peer_key).unwrap();
        let peer = device.peers.get_mut(&peer_key).unwrap();
        peer.set_endpoint(Endpoint::parse("192.0.2.1:51820").unwrap());
        peer.keypairs_mut().rotate(
            Keypair::from_derived(
                &DerivedKeypair {
                    send_key: [0x33u8; 32],
                    recv_key: [0x44u8; 32],
                    is_initiator: true,
                },
                Instant::now(),
                1,
                2,
            ),
            true,
        );

        // 64500 + 32 + 971 = 65503 == S1 + 148 (with mtu=971 so RFC pad=0).
        let container = vec![vec![0x45u8; 971]];
        let plan = plan_seal(&params, peer, &container);
        let mut spare = Vec::new();
        let mut datagrams = Vec::new();
        let (data_sent, oversized_drops) =
            seal_packets(&params, &plan, &container, 971, &mut spare, &mut datagrams);
        assert!(data_sent);
        assert_eq!(oversized_drops, 0);
        assert_eq!(datagrams.len(), 1);
        let wire_len = datagrams[0].len();
        assert!(wire_len <= 65507, "exceeded IPv4 UDP max: {wire_len}");
        assert_ne!(
            wire_len,
            params.s1 as usize + MESSAGE_INITIATION_SIZE,
            "clamping must not leave datagram on exact S1+148 size"
        );
    }

    #[test]
    fn device_new_handshake_index_avoids_h1_h3_ranges() {
        let mut device = Device::new(None, None, Logger::new());
        let mut params = AwgParams::default();
        params.h1 = UintRange::from_u32(0, 1 << 30);
        params.h2 = UintRange::from_u32((1 << 30) + 1, 1 << 31);
        params.h3 = UintRange::from_u32((1 << 31) + 1, 3 << 30);
        params.h4 = UintRange::from_u32((3 << 30) + 1, u32::MAX);
        *device.params_mut() = params;
        let peer_key = PublicKey::from_bytes([0x22u8; 32]);
        for _ in 0..1000 {
            let index = device.new_handshake_index(peer_key).unwrap();
            assert!(
                !device.params().is_handshake_type(index),
                "handshake index {index} fell into H1-H3"
            );
        }
    }

    #[test]
    fn pipeline_recycle_drops_oversized_buffers_and_keeps_normal_ones() {
        let pool = Arc::new(Pool::new(1).unwrap());
        let mut pipeline = Pipeline::new(pool);

        let normal = Vec::with_capacity(2048);
        pipeline.recycle(normal);
        assert_eq!(pipeline.free.len(), 1);
        assert_eq!(pipeline.take_buffer().capacity(), 2048);

        let boundary = Vec::with_capacity(MAX_RECYCLED_BUFFER_CAPACITY);
        pipeline.recycle(boundary);
        assert_eq!(pipeline.free.len(), 1);
        pipeline.take_buffer();

        let oversized = Vec::with_capacity(MAX_RECYCLED_BUFFER_CAPACITY + 1);
        pipeline.recycle(oversized);
        assert!(
            pipeline.free.is_empty(),
            "oversized buffer must be dropped instead of retained in free list"
        );
        assert_eq!(pipeline.free_bytes, 0);
    }

    #[test]
    fn pipeline_recycle_enforces_tx_free_bytes_and_tracks_bytes() {
        let pool = Arc::new(Pool::new(1).unwrap());
        let mut pipeline = Pipeline::new(pool);

        // Large valid buffers (at MAX_RECYCLED_BUFFER_CAPACITY) hit TX_FREE_BYTES
        // well before TX_FREE_BUFFERS.
        let cap = MAX_RECYCLED_BUFFER_CAPACITY;
        let max_count = TX_FREE_BYTES / cap;
        for _ in 0..max_count + 10 {
            pipeline.recycle(Vec::with_capacity(cap));
        }
        assert_eq!(pipeline.free.len(), max_count);
        assert_eq!(pipeline.free_bytes, max_count * cap);
        assert!(pipeline.free_bytes <= TX_FREE_BYTES);

        let popped = pipeline.pop_free().unwrap();
        assert_eq!(popped.capacity(), cap);
        assert_eq!(pipeline.free.len(), max_count - 1);
        assert_eq!(pipeline.free_bytes, (max_count - 1) * cap);

        // Re-recycling fits back up to TX_FREE_BYTES, then draining resets to 0.
        pipeline.recycle(popped);
        assert_eq!(pipeline.free.len(), max_count);
        assert_eq!(pipeline.free_bytes, max_count * cap);

        while pipeline.pop_free().is_some() {}
        assert_eq!(pipeline.free_bytes, 0);
    }

    #[test]
    fn pipeline_wait_for_job_does_not_deadlock_when_worker_panics() {
        use std::sync::Barrier;

        let pool = Arc::new(Pool::new(1).unwrap());
        let job = Arc::new(SealJob {
            params: Arc::new(AwgParams::default()),
            plan: SealPlan {
                keypair: None,
                first_nonce: 0,
                granted: 0,
                windows: Vec::new(),
                max_wire: MAX_UDP_PAYLOAD_V4,
            },
            headroom: 0,
            mtu: 0,
            work: Mutex::new(SealWork::default()),
            done: AtomicBool::new(false),
            wanted: AtomicBool::new(false),
            owner: std::thread::current(),
        });

        let started = Arc::new(Barrier::new(2));
        let started_t = Arc::clone(&started);
        let task = SealTask(Arc::clone(&job));
        pool.submit(Task::Closure(Box::new(move || {
            let _guard = task;
            // Ensure the pool worker owns this task before the waiter enters
            // `wait_for_job` (otherwise `pool.run_one()` would run it inline).
            started_t.wait();
            std::thread::sleep(std::time::Duration::from_millis(15));
            panic!("simulated crypto worker panic");
        })));
        started.wait();

        // Must unpark and return promptly when the panicking worker unwinds
        // and drops `SealTask`, instead of parking forever.
        let start = Instant::now();
        Pipeline::wait_for_job(&pool, &job);
        assert!(job.done.load(Ordering::Acquire));
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "wait_for_job stalled after worker panic"
        );
    }

    #[test]
    fn emsgsize_resets_peer_udp_window_on_single_partial_and_handshake_sends() {
        let (a, _a_port) = UdpBind::open(0).unwrap();
        let (b, b_port) = UdpBind::open(0).unwrap();
        let (peer, endpoint) = peer_towards(b_port, None);
        let oversized = vec![0xab; MAX_UDP_PAYLOAD_V4 + 3];

        // 1. Single-packet EMSGSIZE resets peer.udp_window back to DEFAULT_UDP_WINDOW.
        peer.set_udp_window(1400);
        let err = send_buffers(
            Some(&a),
            false,
            Some(&peer),
            std::slice::from_ref(&oversized),
            &[],
            &endpoint,
            Logger::new(),
            false,
        )
        .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EMSGSIZE));
        assert_eq!(
            peer.udp_window(),
            DEFAULT_UDP_WINDOW,
            "single-packet EMSGSIZE must reset udp_window"
        );

        // 2. Partial-batch EMSGSIZE (`[small, oversized]` where packet 0 leaves
        //    and packet 1 hits EMSGSIZE) returns Ok(false) AND still resets udp_window.
        peer.set_udp_window(1400);
        let whole = send_buffers(
            Some(&a),
            false,
            Some(&peer),
            &[vec![0x11; 64], oversized.clone()],
            &[],
            &endpoint,
            Logger::new(),
            false,
        )
        .unwrap();
        assert!(!whole, "partial batch must report whole=false");
        assert_eq!(
            peer.udp_window(),
            DEFAULT_UDP_WINDOW,
            "partial-batch EMSGSIZE must reset udp_window"
        );
        // Drain the first datagram that succeeded.
        next_sender(&b);

        // 3. Handshake sends via `send_peer_buffers` (and `send_handshake_initiation`
        //    when junk leaves first and the initiation hits EMSGSIZE) also reset udp_window.
        let (bind_dev, _) = UdpBind::open(0).unwrap();
        let mut device = Device::new(None, Some(bind_dev), Logger::new());
        let dev_priv = crate::crypto::PrivateKey::from_bytes([0x31u8; 32]);
        let peer_pub = crate::crypto::PrivateKey::from_bytes([0x32u8; 32]).public_key();
        device.set_private_key(dev_priv);
        device.new_peer(peer_pub).unwrap();
        device
            .lookup_peer(&peer_pub)
            .unwrap()
            .set_endpoint(endpoint.clone());
        device.up().unwrap();

        // Direct `send_peer_buffers` single-packet and partial-batch EMSGSIZE.
        device.lookup_peer(&peer_pub).unwrap().set_udp_window(1450);
        let err = device
            .send_peer_buffers(&peer_pub, std::slice::from_ref(&oversized), &endpoint)
            .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EMSGSIZE));
        assert_eq!(
            device.lookup_peer(&peer_pub).unwrap().udp_window(),
            DEFAULT_UDP_WINDOW
        );

        // Full `send_handshake_initiation` partial-batch EMSGSIZE: junk leaves,
        // oversized initiation (bypassing validation via `params_mut`) hits EMSGSIZE.
        {
            let p = device.params_mut();
            p.jc = 1;
            p.jmin = 40;
            p.jmax = 40;
            p.s1 = (MAX_UDP_PAYLOAD_V4 - MESSAGE_INITIATION_SIZE + 4) as u32;
        }
        device.lookup_peer(&peer_pub).unwrap().set_udp_window(1450);
        device.send_handshake_initiation(&peer_pub, false);
        assert_eq!(
            device.lookup_peer(&peer_pub).unwrap().udp_window(),
            DEFAULT_UDP_WINDOW,
            "handshake initiation EMSGSIZE must reset udp_window"
        );
        next_sender(&b);
    }

    #[test]
    fn relay_is_optional_and_reserves_space_before_random_trailers() {
        let mut relay = crate::awg::relay::Relay::default();
        let mut params = AwgParams::default();
        let message = [7; MESSAGE_INITIATION_SIZE];
        let packet = |params: &AwgParams, relay: &crate::awg::relay::Relay| {
            build_handshake_datagram_bounded(
                params,
                u32::MAX,
                MessageKind::Initiation,
                &message,
                None,
                Some(relay),
            )
        };
        relay.set_path("010200").unwrap();
        assert_eq!(packet(&params, &relay), message);
        relay.set_key(HeaderCipherKey::from_bytes([0; 32]));
        assert_eq!(packet(&params, &relay), message);
        relay.set_key(HeaderCipherKey::from_bytes([1; 32]));
        relay.set_path("").unwrap();
        assert_eq!(packet(&params, &relay), message);

        relay.set_path("010200").unwrap();
        params.s1 = (MAX_UDP_PAYLOAD_V4 - message.len() - 3) as u32;
        params.random_trailers = true;
        let wire = packet(&params, &relay);
        assert_eq!(wire.len(), MAX_UDP_PAYLOAD_V4);
        assert_eq!(&wire[params.s1 as usize..wire.len() - 3], &message);
    }

    #[test]
    fn relay_initiations_cover_padding_trailers_and_retries() {
        use crate::crypto::PrivateKey;
        use chacha20::cipher::{KeyIvInit, StreamCipher};
        let sink = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sink.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let remote = PrivateKey::from_bytes([7; 32]).public_key();
        let relay_key = [9; 32];
        let mut path = [3; 64];
        path[63] = 0;
        for (s1, random) in [(0, false), (15, false), (16, true)] {
            let (bind, _) = UdpBind::open(0).unwrap();
            let mut dev = Device::new(None, Some(bind), Logger::new());
            dev.set_private_key(PrivateKey::from_bytes([6; 32]));
            dev.ipc_set(&format!(
                "s1={s1}\nrandom_trailers={random}\npublic_key={}\nendpoint={}\nrelay_key={}\nrelay_path={}\n",
                remote.to_hex(), sink.local_addr().unwrap(), crate::util::hex_encode(&relay_key),
                crate::util::hex_encode(&path)
            )).unwrap();
            dev.up().unwrap();
            let mut packet = [0; 2048];
            for retry in [false, true] {
                dev.lookup_peer(&remote)
                    .unwrap()
                    .clear_last_sent_handshake();
                dev.send_handshake_initiation(&remote, retry);
                let n = sink.recv(&mut packet).unwrap();
                let base = s1 + MESSAGE_INITIATION_SIZE + path.len();
                if random {
                    assert!(n >= base && n < DEFAULT_UDP_WINDOW as usize);
                } else {
                    assert_eq!(n, base);
                }
                let nonce: [u8; 12] = packet[..12].try_into().unwrap();
                let tail = &mut packet[n - path.len()..n];
                chacha20::ChaCha20::new(&relay_key.into(), &nonce.into()).apply_keystream(tail);
                assert_eq!(tail, path);
            }
        }
    }

    #[test]
    fn plan_seal_with_mtu_caps_udp_window_and_ignores_over_max_wire() {
        use crate::device::peer::MAX_UDP_WINDOW;

        let mut params = AwgParams::default();
        params.s4 = 20;
        params.random_trailers = true;

        let mut device = Device::new(None, None, Logger::new());
        *device.params_mut() = params.clone();
        let peer_key = PublicKey::from_bytes([0x88u8; 32]);
        device.new_peer(peer_key).unwrap();
        let peer = device.peers.get(&peer_key).unwrap();
        peer.set_endpoint(Endpoint::parse("192.0.2.1:51820").unwrap());
        peer.keypairs_mut().rotate(
            Keypair::from_derived(
                &DerivedKeypair {
                    send_key: [0x11u8; 32],
                    recv_key: [0x22u8; 32],
                    is_initiator: true,
                },
                Instant::now(),
                1,
                2,
            ),
            true,
        );

        // 1. With TUN MTU 1280 and S4 = 20, cap is 1280 + 32 + 20 = 1332.
        //    Sealing a 4000-byte payload caps both `plan.windows` and `peer.udp_window()`.
        let cap_1280 = max_udp_window(Some(1280), &params);
        assert_eq!(cap_1280, 1280 + MESSAGE_TRANSPORT_SIZE as u32 + 20);
        let plan = plan_seal_with_mtu(&params, peer, &[vec![0x45; 4000]], 0, Some(1280));
        assert_eq!(plan.windows, vec![cap_1280]);
        assert_eq!(peer.udp_window(), cap_1280);

        // 2. Jumbo TUN MTU 9000 still clamps at MAX_UDP_WINDOW (2048).
        let cap_9000 = max_udp_window(Some(9000), &params);
        assert_eq!(cap_9000, MAX_UDP_WINDOW);
        let plan = plan_seal_with_mtu(&params, peer, &[vec![0x45; 4000]], 0, Some(9000));
        assert_eq!(plan.windows, vec![MAX_UDP_WINDOW]);
        assert_eq!(peer.udp_window(), MAX_UDP_WINDOW);

        // 3. When peer.udp_window is already above a smaller TUN MTU cap,
        //    `plan.windows` is still clamped to the smaller cap.
        let plan = plan_seal_with_mtu(&params, peer, &[vec![0x45; 64]], 0, Some(1280));
        assert_eq!(plan.windows, vec![cap_1280]);

        // 4. A packet whose wire size exceeds `max_wire` (IPv4 65507) does not
        //    grow `peer.udp_window`.
        peer.set_udp_window(DEFAULT_UDP_WINDOW);
        let mut big_s4 = params.clone();
        big_s4.s4 = 64500;
        let plan = plan_seal_with_mtu(&big_s4, peer, &[vec![0x45; 1000]], 0, Some(1280));
        assert_eq!(plan.windows, vec![DEFAULT_UDP_WINDOW]);
        assert_eq!(peer.udp_window(), DEFAULT_UDP_WINDOW);
    }

    #[test]
    fn oversized_drops_are_logged_verbosely_and_reset_on_reuse() {
        let mut params = AwgParams::default();
        params.s4 = 64500;
        params.validate().unwrap();

        let (bind, _) = UdpBind::open(0).unwrap();
        let (_rx, rx_port) = UdpBind::open(0).unwrap();
        let mut device = Device::new(None, Some(bind), Logger::verbose());
        *device.params_mut() = params;
        let peer_key = PublicKey::from_bytes([0x89u8; 32]);
        device.new_peer(peer_key).unwrap();
        {
            let peer = device.peers.get_mut(&peer_key).unwrap();
            peer.set_endpoint(Endpoint::parse(&format!("127.0.0.1:{rx_port}")).unwrap());
            peer.keypairs_mut().rotate(
                Keypair::from_derived(
                    &DerivedKeypair {
                        send_key: [0x11u8; 32],
                        recv_key: [0x22u8; 32],
                        is_initiator: true,
                    },
                    Instant::now(),
                    1,
                    2,
                ),
                true,
            );
        }
        let snapshot = device.snapshot();
        let peer = Arc::clone(device.peers.get(&peer_key).unwrap());
        let bind_ref = device.bind.clone();
        let io = TxIo {
            tun: None,
            bind: bind_ref.as_deref(),
            logger: device.logger,
        };

        // 1. Inline (`encrypt_and_send`) logs verbose message for dropped oversized packet.
        let lines = crate::device::device::log_capture::capture(|| {
            encrypt_and_send(
                &mut device,
                &snapshot,
                io,
                &peer_key,
                &peer,
                vec![vec![0x45u8; 976]],
            );
        });
        assert!(
            lines
                .iter()
                .any(|(_, m)| m.contains("Dropped 1 oversized data packet(s)")),
            "expected oversized drop log from encrypt_and_send, got {lines:?}"
        );

        // 2. Pipeline (`transmit` + `send_all`) logs verbose message and resets `oversized_drops` on reuse.
        let pool = Arc::new(Pool::new(1).unwrap());
        let mut pipeline = Pipeline::new(pool);
        let lines = crate::device::device::log_capture::capture(|| {
            assert!(pipeline.transmit(
                &mut device,
                &snapshot,
                io,
                &peer_key,
                &peer,
                vec![vec![0x45u8; 976]],
            ));
            pipeline.send_all(&mut device, io);
        });
        assert!(
            lines
                .iter()
                .any(|(_, m)| m.contains("Dropped 1 oversized data packet(s)")),
            "expected oversized drop log from Pipeline, got {lines:?}"
        );
        assert_eq!(pipeline.free_work.len(), 1);
        assert_eq!(pipeline.free_work[0].oversized_drops, 0);
    }

    #[test]
    fn max_ipv4_udp_payload_ipacket_completes_loopback_handshake_while_65508_rejected() {
        use crate::awg::ObfChain;
        use crate::crypto::PrivateKey;

        // 65508-byte I-packet and jmax=65508 (with jc=1) are rejected by validation.
        assert!(ObfChain::parse("<r 65508>").is_err());
        let mut oversized_junk = AwgParams::default();
        oversized_junk.jc = 1;
        oversized_junk.jmin = 0;
        oversized_junk.jmax = 65508;
        assert!(oversized_junk.validate().is_err());

        // 65507-byte I-packet is accepted and completes a full handshake over loopback UDP.
        let i1 = ObfChain::parse("<r 65507>").unwrap().unwrap();
        assert_eq!(i1.obfuscated_len(0), MAX_UDP_PAYLOAD_V4);

        let (bind_a, port_a) = UdpBind::open(0).unwrap();
        let (bind_b, port_b) = UdpBind::open(0).unwrap();
        let mut dev_a = Device::new(None, Some(bind_a), Logger::new());
        let mut dev_b = Device::new(None, Some(bind_b), Logger::new());

        let priv_a = PrivateKey::from_bytes([0x61u8; 32]);
        let pub_a = priv_a.public_key();
        let priv_b = PrivateKey::from_bytes([0x62u8; 32]);
        let pub_b = priv_b.public_key();

        dev_a.set_private_key(priv_a);
        dev_b.set_private_key(priv_b);
        dev_a.params_mut().ipackets[0] = Some(i1);
        dev_a.params().validate().unwrap();
        dev_b.params().validate().unwrap();

        dev_a.new_peer(pub_b).unwrap();
        dev_a
            .lookup_peer(&pub_b)
            .unwrap()
            .set_endpoint(Endpoint::parse(&format!("127.0.0.1:{port_b}")).unwrap());
        dev_b.new_peer(pub_a).unwrap();
        dev_b
            .lookup_peer(&pub_a)
            .unwrap()
            .set_endpoint(Endpoint::parse(&format!("127.0.0.1:{port_a}")).unwrap());

        dev_a.up().unwrap();
        dev_b.up().unwrap();

        dev_a.send_handshake_initiation(&pub_b, true);

        // Responder receives the 65507-byte I1 (ignored) and the initiation, then sends response.
        let mut batch = crate::conn::RecvBatch::default();
        let deadline = Instant::now() + std::time::Duration::from_secs(2);
        let mut saw_i1 = false;
        while dev_b
            .lookup_peer(&pub_a)
            .unwrap()
            .keypairs()
            .incoming()
            .is_none()
        {
            assert!(
                Instant::now() < deadline,
                "responder did not receive initiation"
            );
            let bind_b_ref = dev_b.bind.clone().unwrap();
            let count = bind_b_ref.recv_batch(IpFamily::V4, &mut batch).unwrap_or(0);
            for idx in 0..count {
                if let Some((pkt, ep)) = batch.slot(idx) {
                    if pkt.len() == MAX_UDP_PAYLOAD_V4 {
                        saw_i1 = true;
                    }
                    dev_b.handle_udp_packet(pkt, ep, Instant::now());
                }
            }
            if count == 0 {
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        }
        assert!(saw_i1, "expected 65507-byte I1 datagram on the wire");

        // Initiator receives the response and derives a current keypair.
        let deadline = Instant::now() + std::time::Duration::from_secs(2);
        while dev_a
            .lookup_peer(&pub_b)
            .unwrap()
            .keypairs()
            .current()
            .is_none()
        {
            assert!(
                Instant::now() < deadline,
                "initiator did not receive response"
            );
            let bind_a_ref = dev_a.bind.clone().unwrap();
            let count = bind_a_ref.recv_batch(IpFamily::V4, &mut batch).unwrap_or(0);
            for idx in 0..count {
                if let Some((pkt, ep)) = batch.slot(idx) {
                    dev_a.handle_udp_packet(pkt, ep, Instant::now());
                }
            }
            if count == 0 {
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        }
    }

    #[test]
    fn seal_packets_in_place_handles_batches_padding_oversized_and_fallbacks() {
        let mut params = awg_params();
        params.content_padding_addition = UintRange::from_u32(7, 7);
        let body = params.s4 as usize + MESSAGE_TRANSPORT_HEADER_SIZE;

        let make_peer = || {
            let mut device = Device::new(None, None, Logger::new());
            *device.params_mut() = params.clone();
            let peer_key = PublicKey::from_bytes([0x91u8; 32]);
            device.new_peer(peer_key).unwrap();
            let peer = device.peer_handle(&peer_key).unwrap();
            peer.set_endpoint(Endpoint::parse("192.0.2.1:51820").unwrap());
            peer.keypairs_mut().rotate(
                Keypair::from_derived(
                    &DerivedKeypair {
                        send_key: [0x33u8; 32],
                        recv_key: [0x44u8; 32],
                        is_initiator: true,
                    },
                    Instant::now(),
                    1,
                    2,
                ),
                true,
            );
            peer
        };

        let verify_datagrams = |datagrams: &[Vec<u8>], payloads: &[Vec<u8>], base_nonce: u64| {
            assert_eq!(datagrams.len(), payloads.len());
            for (idx, (wire, payload)) in datagrams.iter().zip(payloads).enumerate() {
                let s4 = params.s4 as usize;
                let mut hdr = wire[s4..s4 + MESSAGE_TRANSPORT_HEADER_SIZE].to_vec();
                crate::awg::HeaderProtectionCipher::from_pad(
                    &params.header_protection_key,
                    &wire[..s4],
                )
                .unwrap()
                .apply(&mut hdr);
                assert!(params
                    .h4
                    .contains(u32::from_le_bytes(hdr[0..4].try_into().unwrap())));
                assert_eq!(u32::from_le_bytes(hdr[4..8].try_into().unwrap()), 2);
                assert_eq!(
                    u64::from_le_bytes(hdr[8..16].try_into().unwrap()),
                    base_nonce + idx as u64
                );

                let body_bytes = &wire[s4 + MESSAGE_TRANSPORT_HEADER_SIZE..];
                let mut plain = vec![0u8; body_bytes.len() - TAG_SIZE];
                let mut nonce12 = [0u8; 12];
                nonce12[4..].copy_from_slice(&(base_nonce + idx as u64).to_le_bytes());
                ChaCha20Poly1305Cipher::new(&[0x33u8; 32])
                    .open(&mut plain, &nonce12, &[], body_bytes)
                    .unwrap();
                assert_eq!(&plain[..payload.len()], &payload[..]);
                assert!(plain[payload.len()..].iter().all(|&b| b == 0));
            }
        };

        // 1. Fast in-place path across 1, 3, 4, 5, 8, 16 packets (exercising 4-way hdrprot + remainder).
        let peer = make_peer();
        for count in [1usize, 3, 4, 5, 8, 16] {
            let payloads: Vec<Vec<u8>> = (0..count).map(|i| vec![0x40 + i as u8; 48 + i]).collect();
            let mut container: Vec<Vec<u8>> = payloads
                .iter()
                .map(|p| {
                    let mut buf = vec![0u8; body];
                    buf.extend_from_slice(p);
                    buf
                })
                .collect();
            let ptrs: Vec<*const u8> = container.iter().map(|b| b.as_ptr()).collect();
            let plan = plan_seal_with_mtu(&params, &peer, &container, body, None);
            let mut spare = Vec::new();
            let mut datagrams = Vec::new();
            let (data_sent, oversized) = seal_packets_in_place(
                &params,
                &plan,
                &mut container,
                body,
                1420,
                &mut spare,
                &mut datagrams,
            );
            assert!(data_sent);
            assert_eq!(oversized, 0);
            assert!(container.is_empty());
            assert!(
                spare.is_empty(),
                "in-place path should not need spare buffers"
            );
            verify_datagrams(&datagrams, &payloads, plan.first_nonce);
            for (wire, orig_ptr) in datagrams.iter().zip(ptrs) {
                if wire.capacity() == body + payloads[0].len() + 7 + TAG_SIZE {
                    let _ = orig_ptr;
                }
            }
        }

        // 2. Oversized drops on fast in-place path clear and return buffer to `spare`.
        let mut big_params = params.clone();
        big_params.s4 = 64500;
        let big_body = big_params.s4 as usize + MESSAGE_TRANSPORT_HEADER_SIZE;
        let mut oversized_buf = vec![0u8; big_body];
        oversized_buf.extend_from_slice(&[0x45u8; 976]);
        let mut container = vec![oversized_buf];
        let plan = plan_seal_with_mtu(&big_params, &peer, &container, big_body, None);
        let mut spare = Vec::new();
        let mut datagrams = Vec::new();
        let (data_sent, oversized) = seal_packets_in_place(
            &big_params,
            &plan,
            &mut container,
            big_body,
            1420,
            &mut spare,
            &mut datagrams,
        );
        assert!(!data_sent);
        assert_eq!(oversized, 1);
        assert!(datagrams.is_empty());
        assert_eq!(spare.len(), 1);
        assert!(spare[0].is_empty());

        // 3. Fallback paths (`headroom == 0` and `headroom != body`).
        for hr in [0usize, 10usize] {
            let payloads = vec![vec![0x11u8; 40], vec![0x22u8; 44]];
            let mut container: Vec<Vec<u8>> = payloads
                .iter()
                .map(|p| {
                    let mut b = vec![0xeeu8; hr];
                    b.extend_from_slice(p);
                    b
                })
                .collect();
            let plan = plan_seal_with_mtu(&params, &peer, &container, hr, None);
            let mut spare = Vec::new();
            let mut datagrams = Vec::new();
            let (data_sent, oversized) = seal_packets_in_place(
                &params,
                &plan,
                &mut container,
                hr,
                1420,
                &mut spare,
                &mut datagrams,
            );
            assert!(data_sent);
            assert_eq!(oversized, 0);
            assert!(spare.is_empty());
            assert_eq!(container.len(), 2);
            verify_datagrams(&datagrams, &payloads, plan.first_nonce);
        }
    }

    #[test]
    fn pipeline_headroom_reuses_buffers_preserves_fifo_and_strips_on_restage() {
        let params = awg_params();
        let headroom = params.s4 as usize + MESSAGE_TRANSPORT_HEADER_SIZE;
        let (bind, _) = UdpBind::open(0).unwrap();
        let (rx, rx_port) = UdpBind::open(0).unwrap();
        let mut device = Device::new(None, Some(bind), Logger::new());
        *device.params_mut() = params.clone();

        let peer_key = PublicKey::from_bytes([0x92u8; 32]);
        device.new_peer(peer_key).unwrap();
        device.add_allowed_ip(
            &peer_key,
            crate::device::allowedips::IpPrefix::from_addr("10.0.0.0".parse().unwrap(), 24),
        );
        let kp = Keypair::from_derived(
            &DerivedKeypair {
                send_key: [0x33u8; 32],
                recv_key: [0x44u8; 32],
                is_initiator: true,
            },
            Instant::now(),
            1,
            2,
        );
        {
            let peer = device.lookup_peer(&peer_key).unwrap();
            peer.set_endpoint(Endpoint::parse(&format!("127.0.0.1:{rx_port}")).unwrap());
            peer.keypairs_mut().rotate(kp, true);
        }
        device.up().unwrap();

        let snapshot = device.snapshot();
        let bind_ref = device.bind.clone();
        let io = TxIo {
            tun: None,
            bind: bind_ref.as_deref(),
            logger: device.logger,
        };
        let pool = Arc::new(Pool::new(1).unwrap());
        let mut pipeline = Pipeline::new(pool);

        let make_ipv4 = |last_octet: u8| {
            let mut pkt = vec![0u8; 40];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
            pkt[12..16].copy_from_slice(&[10, 0, 0, 1]);
            pkt[16..20].copy_from_slice(&[10, 0, 0, last_octet]);
            pkt
        };

        // Round 1: TunDrain with Pipeline headroom path.
        let mut drain = TunDrain::default();
        drain.stage_read(
            &mut device,
            &mut pipeline,
            &snapshot,
            io,
            &[0u8; VNET_HDR_LEN],
            &make_ipv4(2),
        );
        drain.flush(&mut device, &mut pipeline, &snapshot, io);
        pipeline.send_all(&mut device, io);

        assert_eq!(pipeline.free.len(), 1);
        assert_eq!(
            pipeline.free[0].len(),
            headroom,
            "recycle_sent must preserve last_headroom length for zero-memset reuse"
        );
        let reused_ptr = pipeline.free[0].as_ptr();

        // Round 2: next stage_read pops the exact buffer without reallocating,
        // and spare remains empty on fast-path transmit_with_headroom.
        drain.stage_read(
            &mut device,
            &mut pipeline,
            &snapshot,
            io,
            &[0u8; VNET_HDR_LEN],
            &make_ipv4(3),
        );
        assert_eq!(drain.container.len(), 1);
        assert_eq!(drain.container[0].as_ptr(), reused_ptr);
        drain.flush(&mut device, &mut pipeline, &snapshot, io);
        pipeline.send_all(&mut device, io);

        // Drain the 2 datagrams sent so far.
        for _ in 0..2 {
            let _ = next_sender(&rx);
        }

        // Round 3: FIFO ordering when peer already has staged packets.
        let peer = device.peer_handle(&peer_key).unwrap();
        let staged_pkt = make_ipv4(9);
        peer.stage_packets(vec![staged_pkt.clone()]);
        assert!(!peer.staged_is_empty_fast());
        let direct_pkt = make_ipv4(10);
        drain.stage_read(
            &mut device,
            &mut pipeline,
            &snapshot,
            io,
            &[0u8; VNET_HDR_LEN],
            &direct_pkt,
        );
        drain.flush(&mut device, &mut pipeline, &snapshot, io);
        pipeline.send_all(&mut device, io);
        assert!(peer.staged_is_empty_fast());

        let mut recv_nonces = Vec::new();
        let mut recv_dsts = Vec::new();
        let mut rx_batch = crate::conn::RecvBatch::default();
        let deadline = Instant::now() + std::time::Duration::from_secs(2);
        while recv_nonces.len() < 2 && Instant::now() < deadline {
            match rx.recv_batch(IpFamily::V4, &mut rx_batch) {
                Ok(count) => {
                    for idx in 0..count {
                        let Some((payload, _, seg)) = rx_batch.slot_mut_with_segment(idx) else {
                            continue;
                        };
                        let step = if seg == 0 || seg >= payload.len() {
                            payload.len().max(1)
                        } else {
                            seg
                        };
                        for wire in payload.chunks(step) {
                            let s4 = params.s4 as usize;
                            let mut hdr = wire[s4..s4 + MESSAGE_TRANSPORT_HEADER_SIZE].to_vec();
                            crate::awg::HeaderProtectionCipher::from_pad(
                                &params.header_protection_key,
                                &wire[..s4],
                            )
                            .unwrap()
                            .apply(&mut hdr);
                            let nonce = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
                            let body = &wire[s4 + MESSAGE_TRANSPORT_HEADER_SIZE..];
                            let mut plain = vec![0u8; body.len() - TAG_SIZE];
                            let mut nonce12 = [0u8; 12];
                            nonce12[4..].copy_from_slice(&nonce.to_le_bytes());
                            ChaCha20Poly1305Cipher::new(&[0x33u8; 32])
                                .open(&mut plain, &nonce12, &[], body)
                                .unwrap();
                            recv_nonces.push(nonce);
                            recv_dsts.push(plain[19]);
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                Err(e) => panic!("recv failed: {e}"),
            }
        }
        assert_eq!(
            recv_dsts,
            vec![9, 10],
            "staged packet must precede direct packet"
        );

        // Round 4: REJECT_AFTER_MESSAGES strips headroom on restage_front.
        peer.keypairs()
            .current()
            .unwrap()
            .set_send_nonce(super::super::peer::REJECT_AFTER_MESSAGES - 2);
        let container: Vec<Vec<u8>> = (0..5u8)
            .map(|i| {
                let mut b = vec![0u8; headroom];
                b.extend_from_slice(&make_ipv4(20 + i));
                b
            })
            .collect();
        assert!(!pipeline.transmit_with_headroom(
            &mut device,
            &snapshot,
            io,
            &peer_key,
            &peer,
            container,
            headroom,
        ));
        pipeline.send_all(&mut device, io);
        let restaged = peer.pop_staged().expect("tail must be restaged");
        assert_eq!(restaged.len(), 3);
        for (idx, pkt) in restaged.iter().enumerate() {
            assert_eq!(pkt, &make_ipv4(22 + idx as u8));
        }
    }

    #[test]
    fn large_s4_gso_staging_bounds_memory_and_preserves_small_s4_in_place_path() {
        use crate::conn::IpFamily;
        use crate::device::allowedips::IpPrefix;
        use crate::device::noise::DerivedKeypair;
        use crate::device::peer::Keypair;

        // Build a 65,535-byte TCP/IPv4 GSO super-packet with gso_size=536
        // (123 segments), matching the worst-case small-MSS amplification case.
        const TOTAL_LEN: usize = 65_535;
        const GSO_SIZE: u16 = 536;
        let mut super_pkt = vec![0u8; TOTAL_LEN];
        super_pkt[0] = 0x45; // IPv4, IHL=20
        super_pkt[2..4].copy_from_slice(&(TOTAL_LEN as u16).to_be_bytes());
        super_pkt[8] = 64; // TTL
        super_pkt[9] = 6; // TCP
        super_pkt[12..16].copy_from_slice(&[10, 8, 0, 1]);
        super_pkt[16..20].copy_from_slice(&[10, 8, 0, 2]);
        super_pkt[20..22].copy_from_slice(&12345u16.to_be_bytes());
        super_pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        super_pkt[32] = 5 << 4; // TCP data offset = 20 bytes
        super_pkt[33] = 0x10; // ACK
        let mut vhdr = [0u8; VNET_HDR_LEN];
        vhdr[0] = 1; // VIRTIO_NET_HDR_F_NEEDS_CSUM
        vhdr[1] = 1; // VIRTIO_NET_HDR_GSO_TCPV4
        vhdr[2..4].copy_from_slice(&40u16.to_le_bytes()); // hdr_len
        vhdr[4..6].copy_from_slice(&GSO_SIZE.to_le_bytes()); // gso_size
        vhdr[6..8].copy_from_slice(&20u16.to_le_bytes()); // csum_start
        vhdr[8..10].copy_from_slice(&16u16.to_le_bytes()); // csum_offset

        struct CaptureTx {
            total_staged_cap: usize,
            total_segments: usize,
            seen_headrooms: Vec<usize>,
        }
        impl Transmit for CaptureTx {
            fn transmit<S: Sink>(
                &mut self,
                _sink: &mut S,
                _snapshot: &Snapshot,
                _io: TxIo<'_>,
                _peer_key: &PublicKey,
                _peer: &Arc<Peer>,
                container: Vec<Vec<u8>>,
            ) -> bool {
                self.total_segments += container.len();
                self.total_staged_cap += container.iter().map(Vec::capacity).sum::<usize>();
                true
            }

            fn transmit_with_headroom<S: Sink>(
                &mut self,
                _sink: &mut S,
                _snapshot: &Snapshot,
                _io: TxIo<'_>,
                _peer_key: &PublicKey,
                _peer: &Arc<Peer>,
                container: Vec<Vec<u8>>,
                headroom: usize,
            ) -> bool {
                self.seen_headrooms.push(headroom);
                self.total_segments += container.len();
                self.total_staged_cap += container.iter().map(Vec::capacity).sum::<usize>();
                true
            }
        }

        let make_device = |s4: u32| {
            let (tx_bind, _) = UdpBind::open(0).unwrap();
            let (rx_bind, rx_port) = UdpBind::open(0).unwrap();
            let mut device = Device::new(None, Some(tx_bind), Logger::new());
            device.params_mut().s4 = s4;
            assert!(device.params().validate().is_ok());
            let peer_key = PublicKey::from_bytes([0x66u8; 32]);
            device.new_peer(peer_key).unwrap();
            device.add_allowed_ip(
                &peer_key,
                IpPrefix::from_addr(IpAddr::V4(Ipv4Addr::new(10, 8, 0, 2)), 32),
            );
            let peer = device.peer_handle(&peer_key).unwrap();
            peer.set_endpoint(Endpoint::parse(&format!("127.0.0.1:{rx_port}")).unwrap());
            let kp = Keypair::from_derived(
                &DerivedKeypair {
                    send_key: [0x55u8; 32],
                    recv_key: [0x55u8; 32],
                    is_initiator: true,
                },
                Instant::now(),
                1,
                9,
            );
            peer.keypairs_mut().rotate(kp, true);
            device.up().unwrap();
            (device, rx_bind, peer_key)
        };

        // 1. Accepted max S4=65475 with 123-segment GSO super-packet:
        //    must fall back to payload-only staging (headroom=0), keeping
        //    combined staged capacity bounded (~70-150 KiB, far below 15.4 MiB),
        //    and drop every oversized datagram cleanly at sealing.
        let (mut dev_max, rx_max, peer_max) = make_device(65_475);
        let snap_max = dev_max.snapshot();
        let bind_max = dev_max.bind.clone().unwrap();
        let io_max = TxIo {
            tun: None,
            bind: Some(&bind_max),
            logger: dev_max.logger(),
        };
        let mut capture_max = CaptureTx {
            total_staged_cap: 0,
            total_segments: 0,
            seen_headrooms: Vec::new(),
        };
        let mut drain_max = TunDrain::default();
        drain_max.stage_read(
            &mut dev_max,
            &mut capture_max,
            &snap_max,
            io_max,
            &vhdr,
            &super_pkt,
        );
        drain_max.flush(&mut dev_max, &mut capture_max, &snap_max, io_max);
        assert_eq!(capture_max.total_segments, 123);
        assert!(capture_max.seen_headrooms.iter().all(|&h| h == 0));
        assert!(
            capture_max.total_staged_cap < 256 * 1024,
            "large S4 GSO staging amplified capacity to {} bytes",
            capture_max.total_staged_cap
        );

        // Run through real Inline and Pipeline sealing too: all 123 segments
        // exceed IPv4's 65,507-byte UDP limit at S4=65475 and must be dropped
        // without allocating S4-sized wire buffers or sending anything.
        let mut drain_inline = TunDrain::default();
        drain_inline.stage_read(
            &mut dev_max,
            &mut Inline,
            &snap_max,
            io_max,
            &vhdr,
            &super_pkt,
        );
        drain_inline.flush(&mut dev_max, &mut Inline, &snap_max, io_max);
        let pool_max = Arc::new(Pool::new(1).unwrap());
        let mut pipeline_max = Pipeline::new(pool_max);
        let mut drain_pipe = TunDrain::default();
        drain_pipe.stage_read(
            &mut dev_max,
            &mut pipeline_max,
            &snap_max,
            io_max,
            &vhdr,
            &super_pkt,
        );
        drain_pipe.flush(&mut dev_max, &mut pipeline_max, &snap_max, io_max);
        pipeline_max.send_all(&mut dev_max, io_max);
        assert!(
            pipeline_max.free_bytes < 256 * 1024,
            "pipeline retained oversized buffers ({} bytes) for dropped S4=65475 segments",
            pipeline_max.free_bytes
        );
        assert_eq!(dev_max.peer_handle(&peer_max).unwrap().tx_bytes(), 0);
        let mut rx_buf = [0u8; 64];
        assert_eq!(
            rx_max.recv(IpFamily::V4, &mut rx_buf).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );

        // 2. Large-but-valid S4=2048 (> MAX_INPLACE_HEADROOM_S4): stages
        //    payload-only (headroom=0) and still seals & transmits all segments.
        let (mut dev_mid, rx_mid, peer_mid) = make_device(2048);
        let snap_mid = dev_mid.snapshot();
        let bind_mid = dev_mid.bind.clone().unwrap();
        let io_mid = TxIo {
            tun: None,
            bind: Some(&bind_mid),
            logger: dev_mid.logger(),
        };
        let mut capture_mid = CaptureTx {
            total_staged_cap: 0,
            total_segments: 0,
            seen_headrooms: Vec::new(),
        };
        let mut drain_mid = TunDrain::default();
        drain_mid.stage_read(
            &mut dev_mid,
            &mut capture_mid,
            &snap_mid,
            io_mid,
            &vhdr,
            &super_pkt,
        );
        drain_mid.flush(&mut dev_mid, &mut capture_mid, &snap_mid, io_mid);
        assert_eq!(capture_mid.total_segments, 123);
        assert!(capture_mid.seen_headrooms.iter().all(|&h| h == 0));
        assert!(capture_mid.total_staged_cap < 256 * 1024);

        let mut drain_mid_send = TunDrain::default();
        drain_mid_send.stage_read(
            &mut dev_mid,
            &mut Inline,
            &snap_mid,
            io_mid,
            &vhdr,
            &super_pkt,
        );
        drain_mid_send.flush(&mut dev_mid, &mut Inline, &snap_mid, io_mid);
        assert!(dev_mid.peer_handle(&peer_mid).unwrap().tx_bytes() > 0);
        let mut big_rx = vec![0u8; 4096];
        let (n, _) = rx_mid.recv(IpFamily::V4, &mut big_rx).unwrap();
        assert!(n > 2048 + MESSAGE_TRANSPORT_SIZE);

        // 3. Ordinary S4=64 (<= MAX_INPLACE_HEADROOM_S4): preserves the
        //    in-place headroom fast path (headroom = S4 + 16).
        let (mut dev_small, _rx_small, _peer_small) = make_device(64);
        let snap_small = dev_small.snapshot();
        let bind_small = dev_small.bind.clone().unwrap();
        let io_small = TxIo {
            tun: None,
            bind: Some(&bind_small),
            logger: dev_small.logger(),
        };
        let mut capture_small = CaptureTx {
            total_staged_cap: 0,
            total_segments: 0,
            seen_headrooms: Vec::new(),
        };
        let mut drain_small = TunDrain::default();
        drain_small.stage_read(
            &mut dev_small,
            &mut capture_small,
            &snap_small,
            io_small,
            &vhdr,
            &super_pkt,
        );
        drain_small.flush(&mut dev_small, &mut capture_small, &snap_small, io_small);
        assert_eq!(capture_small.total_segments, 123);
        assert!(capture_small
            .seen_headrooms
            .iter()
            .all(|&h| h == 64 + MESSAGE_TRANSPORT_HEADER_SIZE));
    }
}
