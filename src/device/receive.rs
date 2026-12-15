//! Inbound data path (`receive.go`).
//!
//! Single-threaded port (T1.12): the epoll loop reads each UDP fd, dispatches
//! by message type, runs cookie/MAC and handshake validation, decrypts
//! transport messages inline (replay-filtered per keypair), checks the inner
//! source against allowed-IPs and writes to the TUN, then updates the timers.
//!
//! AmneziaWG obfuscation is handled up front (T2.5): the header-protection
//! keystream drives [`determine_packet_type_and_padding`]
//! (`receive.go:605-660`), which recovers the message kind and `S1`-`S4` pad by
//! de-randomizing the candidate `Type` against each `H1`-`H4` range. The pad and
//! random trailer are stripped, the obfuscated fields un-XORed, and the result
//! handed to the Phase-1 WireGuard handlers below.

use super::device::Logger;
use super::sink::{classify_recv_error, Sink};
use super::snapshot::Snapshot;
use crate::conn::UdpBind;
use crate::tun::Tun;
use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::Range;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread::Thread;
use std::time::{Duration, Instant};

use super::gso::{Coalescer, Push};
use crate::awg::hdrprot;
use crate::conn::{Endpoint, IpFamily, RecvBatch, RECV_BATCH};
use crate::crypto::{PublicKey, KEY_SIZE};
use crate::device::device::AwgParams;
use crate::util::UintRange;

use super::cookie::verify_mac1;
use super::device::{Device, IndexKind};
use super::noise::{
    MessageCookieReply, MessageInitiation, MessageResponse, MESSAGE_COOKIE_REPLY_SIZE,
    MESSAGE_COOKIE_REPLY_TYPE, MESSAGE_INITIATION_SIZE, MESSAGE_INITIATION_TYPE,
    MESSAGE_KEEPALIVE_SIZE, MESSAGE_RESPONSE_SIZE, MESSAGE_RESPONSE_TYPE,
    MESSAGE_TRANSPORT_HEADER_SIZE, MESSAGE_TRANSPORT_OFFSET_CONTENT,
    MESSAGE_TRANSPORT_OFFSET_COUNTER, MESSAGE_TRANSPORT_OFFSET_RECEIVER, MESSAGE_TRANSPORT_SIZE,
    MESSAGE_TRANSPORT_TYPE, MESSAGE_UNKNOWN_TYPE,
};
use super::peer::{max_udp_window, Keypair, Peer, REJECT_AFTER_MESSAGES};
use super::pool::{Pool, Task};
use super::send::{unix_now_nanos, IPV4_HEADER_LEN, IPV6_HEADER_LEN};

/// IPv4 source offset (`IPv4offsetSrc`).
const IPV4_OFFSET_SRC: usize = 12;
/// IPv6 source offset (`IPv6offsetSrc`).
const IPV6_OFFSET_SRC: usize = 8;

/// Maximum datagrams drained from one UDP fd per loop wake.
const UDP_RECV_BATCH: usize = 128;

/// Source address and on-wire length of a raw IPv4/IPv6 packet
/// (`receive.go:529-562`). `None` means the packet is malformed and must be
/// dropped without touching state.
fn ip_src_and_len(packet: &[u8]) -> Option<(IpAddr, usize)> {
    if packet.is_empty() {
        return None;
    }
    match packet[0] >> 4 {
        4 => {
            if packet.len() < IPV4_HEADER_LEN {
                return None;
            }
            let total = u16::from_be_bytes([packet[2], packet[3]]) as usize;
            if total < IPV4_HEADER_LEN || total > packet.len() {
                return None;
            }
            let src = IpAddr::V4(Ipv4Addr::new(
                packet[IPV4_OFFSET_SRC],
                packet[IPV4_OFFSET_SRC + 1],
                packet[IPV4_OFFSET_SRC + 2],
                packet[IPV4_OFFSET_SRC + 3],
            ));
            Some((src, total))
        }
        6 => {
            if packet.len() < IPV6_HEADER_LEN {
                return None;
            }
            let payload = u16::from_be_bytes([packet[4], packet[5]]) as usize;
            let total = payload + IPV6_HEADER_LEN;
            if total > packet.len() {
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&packet[IPV6_OFFSET_SRC..IPV6_OFFSET_SRC + 16]);
            Some((IpAddr::V6(Ipv6Addr::from(octets)), total))
        }
        _ => None,
    }
}

/// `applyHash` (`receive.go:599-604`): XORs the 4-byte candidate `Type` field
/// with the header-protection keystream at offset 0.
fn apply_hash4(src: &[u8], type_hash: &[u8; 4]) -> [u8; 4] {
    [
        src[0] ^ type_hash[0],
        src[1] ^ type_hash[1],
        src[2] ^ type_hash[2],
        src[3] ^ type_hash[3],
    ]
}

/// Whether the de-obfuscated `Type` at offset `padding` falls in `header`
/// (`applyHash` and `header.Contains`, `receive.go:619-622`).
fn type_in(packet: &[u8], type_hash: &[u8; 4], padding: u32, header: UintRange) -> bool {
    packet
        .get(padding as usize..padding as usize + 4)
        .is_some_and(|field| header.contains(u32::from_le_bytes(apply_hash4(field, type_hash))))
}

/// `DeterminePacketTypeAndPadding` (`receive.go:605-660`). Returns
/// `(message_size, message_type, padding)`; `(0, MESSAGE_UNKNOWN_TYPE, 0)` means
/// "drop".
///
/// Go tests initiation, response and cookie, each at `size == S+message` or,
/// with random trailers, at `size > S+message`, and only then transport. A
/// full-size transport datagram is longer than every padded handshake message,
/// so each relaxed test admits it too, and all that is left is the `Type`
/// range, read at that kind's offset where a transport datagram holds random
/// bytes: each of H1-H3 took its width over 2^32 of the received transport
/// datagrams, which then died at MAC1 (#186; 16 % with that issue's ranges).
///
/// So the relaxed tests come after transport here, as in PR #183: the exact
/// sizes first, in Go's order, then transport, then the relaxed sizes in Go's
/// order. Without random trailers this is Go's order. The classification never
/// reaches the wire: peers see no difference. What the order trades:
/// - A handshake message with a trailer meets the transport test first, which
///   takes H4's width over 2^32 of them (1.2 % at a width of 50 million); one
///   taken is dropped at the receiver-index lookup, and the handshake retried.
///   The UDP window starts at 500 bytes (`DefaultUdpWindow`), so nearly every
///   handshake message carries a trailer, the first initiation included.
///   Nothing is taken with a single-value H4, or when S4 equals the message's
///   own S: the transport test then reads its real `Type`, outside H4.
/// - Exact sizes keep their priority. A handshake message whose random trailer
///   happens to be empty meets its own exact test before transport or any
///   relaxed test. That is unambiguous only when the three padded sizes differ,
///   which nothing requires; with equal ones, Go's order decides. A transport
///   datagram exactly that long is still taken by that exact test at its H's
///   width over 2^32, as in Go without random trailers.
/// - PR #183 instead goes back to Go's whole order for a datagram exactly as
///   long as some padded handshake, where an earlier kind's relaxed test can
///   still take a later kind's exact-size message, or a transport datagram of
///   that length. Here, in exchange, a handshake message whose trailer makes it
///   exactly as long as another kind's padded size meets the transport test
///   first, and that kind's exact test too when it comes later in Go's order:
///   a loss neither Go nor PR #183 has, for the one trailer length out of the
///   `udpWindow - size` the sender draws from.
#[cfg(test)]
pub(super) fn determine_packet_type_and_padding(
    params: &AwgParams,
    packet: &[u8],
    type_hash: &[u8; 4],
) -> (usize, u32, u32) {
    // Every test written out: this runs for every datagram, and a table of
    // the three kinds, built on each call and looped over, cost more than the
    // tests themselves.
    let size = packet.len();
    let initiation = params.s1 as usize + MESSAGE_INITIATION_SIZE;
    let response = params.s2 as usize + MESSAGE_RESPONSE_SIZE;
    let cookie = params.s3 as usize + MESSAGE_COOKIE_REPLY_SIZE;

    if size == initiation && type_in(packet, type_hash, params.s1, params.h1) {
        return (MESSAGE_INITIATION_SIZE, MESSAGE_INITIATION_TYPE, params.s1);
    }
    if size == response && type_in(packet, type_hash, params.s2, params.h2) {
        return (MESSAGE_RESPONSE_SIZE, MESSAGE_RESPONSE_TYPE, params.s2);
    }
    if size == cookie && type_in(packet, type_hash, params.s3, params.h3) {
        return (
            MESSAGE_COOKIE_REPLY_SIZE,
            MESSAGE_COOKIE_REPLY_TYPE,
            params.s3,
        );
    }

    // Transport is accepted for any `size >= S4 + MessageTransportSize`
    // (`receive.go:651`), independent of `random_trailers`.
    if size >= params.s4 as usize + MESSAGE_TRANSPORT_SIZE
        && type_in(packet, type_hash, params.s4, params.h4)
    {
        return (MESSAGE_TRANSPORT_SIZE, MESSAGE_TRANSPORT_TYPE, params.s4);
    }

    if params.random_trailers {
        if size > initiation && type_in(packet, type_hash, params.s1, params.h1) {
            return (MESSAGE_INITIATION_SIZE, MESSAGE_INITIATION_TYPE, params.s1);
        }
        if size > response && type_in(packet, type_hash, params.s2, params.h2) {
            return (MESSAGE_RESPONSE_SIZE, MESSAGE_RESPONSE_TYPE, params.s2);
        }
        if size > cookie && type_in(packet, type_hash, params.s3, params.h3) {
            return (
                MESSAGE_COOKIE_REPLY_SIZE,
                MESSAGE_COOKIE_REPLY_TYPE,
                params.s3,
            );
        }
    }

    (0, MESSAGE_UNKNOWN_TYPE, 0)
}

/// Receive-side scratch: the plaintext buffer and the TUN coalescer. Whoever
/// runs the receive path owns one; the single-threaded device keeps its own.
#[derive(Default)]
pub(super) struct RxScratch {
    plain: Vec<u8>,
    gso: Coalescer,
}

/// What the receive path writes to, bundled so it travels as one argument.
#[derive(Clone, Copy)]
pub(super) struct RxIo<'a> {
    pub(super) tun: Option<&'a Tun>,
    pub(super) logger: Logger,
    pub(super) wait_on_tun_wouldblock: bool,
}

/// Drains up to [`UDP_RECV_BATCH`] datagrams from `bind` for `family`
/// (`RoutineReceiveIncoming`, `receive.go:75`).
pub(super) fn recv_batched<S: Sink>(
    sink: &mut S,
    bind: &UdpBind,
    io: RxIo<'_>,
    family: IpFamily,
    batch: &mut RecvBatch,
    scratch: &mut RxScratch,
) {
    let mut snapshot = sink.current_snapshot();
    let mut cached: Option<SessionEntry> = None;
    let rounds = UDP_RECV_BATCH.div_ceil(batch.len().max(1));
    for _ in 0..rounds {
        match bind.recv_batch(family, batch) {
            Ok(count) => {
                sink.receive_ok(family);
                let now = Instant::now();
                for index in 0..count {
                    // A slot the kernel filled with an address family this
                    // build cannot represent is dropped, as it would be by the
                    // single-datagram path.
                    if let Some((payload, endpoint, segment)) = batch.slot_mut_with_segment(index) {
                        if segment == 0 || segment >= payload.len() {
                            handle_datagram(
                                sink,
                                &mut snapshot,
                                &mut cached,
                                io,
                                payload,
                                endpoint,
                                now,
                                scratch,
                            );
                        } else {
                            // A coalesced receive: consecutive datagrams from
                            // one sender, each `segment` bytes but the last,
                            // un-masked where they lie.
                            for packet in payload.chunks_mut(segment) {
                                handle_datagram(
                                    sink,
                                    &mut snapshot,
                                    &mut cached,
                                    io,
                                    packet,
                                    endpoint.clone(),
                                    now,
                                    scratch,
                                );
                            }
                        }
                    }
                    if sink.closing() {
                        return;
                    }
                }
                // A short batch means the socket queue is empty; another call
                // would only return `WouldBlock`.
                if count < batch.len() {
                    return;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => return,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => return,
            Err(err) => {
                io.logger.verbosef(format_args!(
                    "Failed to receive {} packet: {err}",
                    if matches!(family, IpFamily::V4) {
                        "v4"
                    } else {
                        "v6"
                    }
                ));
                sink.receive_failed(family, classify_recv_error(&err));
                return;
            }
        }
        if sink.closing() {
            return;
        }
    }
}

/// What a datagram turned out to be once un-masked.
enum Datagram {
    /// A transport message at this offset of the datagram, at least
    /// `MESSAGE_TRANSPORT_SIZE` bytes long.
    Transport(usize),
    /// An initiation, response or cookie reply: its type and where it sits.
    Handshake(u32, Range<usize>),
}

/// Collects all matching handshake/cookie candidates for `packet`: exact-size
/// matches (`size == S + msg_size`) first, followed (when `random_trailers` is
/// enabled) by relaxed matches (`size > S + msg_size`), each in
/// `Initiation > Response > Cookie` order.
///
/// Returns `(candidates, exact_count, total_count)`. Because exact (`==`) and
/// relaxed (`>`) tests for the same kind are mutually exclusive, at most 3
/// candidates can ever match.
#[inline]
fn collect_handshake_candidates(
    params: &AwgParams,
    packet: &[u8],
    type_hash: &[u8; 4],
) -> ([(usize, u32, u32); 3], usize, usize) {
    let size = packet.len();
    let mut out = [(0usize, 0u32, 0u32); 3];
    let mut count = 0usize;

    let init_len = params.s1 as usize + MESSAGE_INITIATION_SIZE;
    let resp_len = params.s2 as usize + MESSAGE_RESPONSE_SIZE;
    let cookie_len = params.s3 as usize + MESSAGE_COOKIE_REPLY_SIZE;

    if size == init_len && type_in(packet, type_hash, params.s1, params.h1) {
        out[count] = (MESSAGE_INITIATION_SIZE, MESSAGE_INITIATION_TYPE, params.s1);
        count += 1;
    }
    if size == resp_len && type_in(packet, type_hash, params.s2, params.h2) {
        out[count] = (MESSAGE_RESPONSE_SIZE, MESSAGE_RESPONSE_TYPE, params.s2);
        count += 1;
    }
    if size == cookie_len && type_in(packet, type_hash, params.s3, params.h3) {
        out[count] = (
            MESSAGE_COOKIE_REPLY_SIZE,
            MESSAGE_COOKIE_REPLY_TYPE,
            params.s3,
        );
        count += 1;
    }
    let exact_count = count;

    if params.random_trailers {
        if size > init_len && type_in(packet, type_hash, params.s1, params.h1) {
            out[count] = (MESSAGE_INITIATION_SIZE, MESSAGE_INITIATION_TYPE, params.s1);
            count += 1;
        }
        if size > resp_len && type_in(packet, type_hash, params.s2, params.h2) {
            out[count] = (MESSAGE_RESPONSE_SIZE, MESSAGE_RESPONSE_TYPE, params.s2);
            count += 1;
        }
        if size > cookie_len && type_in(packet, type_hash, params.s3, params.h3) {
            out[count] = (
                MESSAGE_COOKIE_REPLY_SIZE,
                MESSAGE_COOKIE_REPLY_TYPE,
                params.s3,
            );
            count += 1;
        }
    }

    (out, exact_count, count)
}

/// Peeks an un-masked little-endian `u32` at `pad + field_off` without mutating
/// `packet`, XORing `keystream[field_off..field_off + 4]` when header
/// protection is enabled.
#[inline]
fn peek_u32_field(
    packet: &[u8],
    pad: u32,
    field_off: usize,
    keystream: Option<&[u8; 64]>,
) -> Option<u32> {
    let off = pad as usize + field_off;
    let raw: [u8; 4] = packet.get(off..off + 4)?.try_into().ok()?;
    let bytes = match keystream {
        Some(ks) => [
            raw[0] ^ ks[field_off],
            raw[1] ^ ks[field_off + 1],
            raw[2] ^ ks[field_off + 2],
            raw[3] ^ ks[field_off + 3],
        ],
        None => raw,
    };
    Some(u32::from_le_bytes(bytes))
}

/// Peeks the un-masked 32-bit transport receiver index at `S4 + 4..S4 + 8`
/// without mutating `packet`, XORing bytes `4..8` of `keystream` when header
/// protection is enabled.
#[inline]
fn peek_transport_receiver(packet: &[u8], s4: u32, keystream: Option<&[u8; 64]>) -> Option<u32> {
    peek_u32_field(packet, s4, MESSAGE_TRANSPORT_OFFSET_RECEIVER, keystream)
}

/// Verifies `MAC1` on a handshake initiation or response candidate without
/// mutating `packet` (unmasking into a stack buffer when header protection is
/// enabled).
fn candidate_has_valid_mac1(
    params: &AwgParams,
    packet: &[u8],
    pad: u32,
    msg_size: usize,
    mac1_key: &[u8; KEY_SIZE],
) -> bool {
    let start = pad as usize;
    let Some(raw) = packet.get(start..start + msg_size) else {
        return false;
    };
    if params.header_protection_key.is_zero() {
        return verify_mac1(mac1_key, raw);
    }
    let mut unmasked = [0u8; MESSAGE_INITIATION_SIZE];
    let buf = &mut unmasked[..msg_size];
    buf.copy_from_slice(raw);
    hdrprot::apply_with_pad(&params.header_protection_key, &packet[..start], buf);
    verify_mac1(mac1_key, buf)
}

/// Disambiguates when `random_trailers` (or colliding paddings) yields two or
/// more handshake/cookie candidates for the same datagram:
///
/// 1. Prefer any Initiation/Response whose 128-bit `MAC1` authenticates under
///    the device's public key (cryptographic certainty).
/// 2. Otherwise prefer a Response whose `receiver` (offset 8) matches a live
///    `IndexKind::Handshake` entry, or a Cookie reply whose `receiver`
///    (offset 4) matches any live entry in `index_table`.
/// 3. Fall back deterministically to `candidates[0]` (`exact` before `relaxed`,
///    `Initiation > Response > Cookie`).
#[allow(clippy::too_many_arguments)]
fn disambiguate_handshake_candidates<M, H, A>(
    params: &AwgParams,
    packet: &[u8],
    keystream: Option<&[u8; 64]>,
    candidates: &[(usize, u32, u32)],
    mut latest_mac1_key: M,
    mut has_handshake_index: H,
    mut has_any_index: A,
) -> (usize, u32, u32)
where
    M: FnMut() -> Option<[u8; KEY_SIZE]>,
    H: FnMut(u32) -> bool,
    A: FnMut(u32) -> bool,
{
    if candidates.len() <= 1 {
        return candidates[0];
    }

    // Pass 1: cryptographic MAC1 check on Initiation / Response candidates.
    if let Some(key) = latest_mac1_key() {
        for &(msg_size, msg_type, pad) in candidates {
            if matches!(msg_type, MESSAGE_INITIATION_TYPE | MESSAGE_RESPONSE_TYPE)
                && candidate_has_valid_mac1(params, packet, pad, msg_size, &key)
            {
                return (msg_size, msg_type, pad);
            }
        }
    }

    // Pass 2: index-table receiver lookup on Response / Cookie candidates.
    for &(msg_size, msg_type, pad) in candidates {
        match msg_type {
            MESSAGE_RESPONSE_TYPE => {
                // `MessageResponse`: Type(0..4), Sender(4..8), Receiver(8..12).
                if peek_u32_field(packet, pad, 8, keystream).is_some_and(&mut has_handshake_index) {
                    return (msg_size, msg_type, pad);
                }
            }
            MESSAGE_COOKIE_REPLY_TYPE => {
                // `MessageCookieReply`: Type(0..4), Receiver(4..8).
                if peek_u32_field(packet, pad, 4, keystream).is_some_and(&mut has_any_index) {
                    return (msg_size, msg_type, pad);
                }
            }
            _ => {}
        }
    }

    candidates[0]
}

/// Rebuilds the header-protection keystream, classifies the datagram (using an
/// `O(1)` active-keypair index lookup on handshake/transport ambiguity, and
/// `MAC1` / `index_table` disambiguation on multi-handshake collisions under
/// `random_trailers`), and un-XORs the obfuscated fields where the datagram
/// lies (`receive.go:136-263`). `None` for anything to drop.
#[cfg(test)]
fn unmask_with<F>(
    params: &AwgParams,
    logger: Logger,
    packet: &mut [u8],
    has_active_keypair: F,
) -> Option<Datagram>
where
    F: FnMut(u32) -> bool,
{
    unmask_with_disambiguator(
        params,
        logger,
        packet,
        None,
        || None,
        has_active_keypair,
        |_| false,
        |_| false,
    )
}

#[allow(clippy::too_many_arguments)]
fn unmask_with_disambiguator<M, K, H, A>(
    params: &AwgParams,
    logger: Logger,
    packet: &mut [u8],
    precomputed_ks: Option<&[u8; 64]>,
    latest_mac1_key: M,
    mut has_active_keypair: K,
    has_handshake_index: H,
    has_any_index: A,
) -> Option<Datagram>
where
    M: FnMut() -> Option<[u8; KEY_SIZE]>,
    K: FnMut(u32) -> bool,
    H: FnMut(u32) -> bool,
    A: FnMut(u32) -> bool,
{
    // `MinMessageSize` (`constants.go:31`).
    if packet.len() < MESSAGE_KEEPALIVE_SIZE {
        return None;
    }

    // `cip`/`typeHash` (`receive.go:144-154`): the keystream over a zeroed
    // 4-byte buffer yields the XOR mask for the randomized `Type`. The fields
    // un-XORed below take the keystream from its start as well, so one block
    // serves both whenever they fit in it, as a transport header always does.
    let hp_enabled = !params.header_protection_key.is_zero();
    let owned_ks: crate::util::ZeroizeGuard<[u8; 64]>;
    let ks_ref: Option<&[u8; 64]> = if hp_enabled {
        if let Some(ks) = precomputed_ks {
            Some(ks)
        } else {
            let mut buf = crate::util::ZeroizeGuard::new([0u8; 64]);
            if hdrprot::fill_keystream_from_pad(&params.header_protection_key, packet, &mut buf) {
                owned_ks = buf;
                Some(&*owned_ks)
            } else {
                None
            }
        }
    } else {
        None
    };
    let type_hash: &[u8; 4] = match ks_ref {
        Some(ks) => ks[..4].try_into().unwrap(),
        None => &[0u8; 4],
    };

    let is_transport = packet.len() >= params.s4 as usize + MESSAGE_TRANSPORT_SIZE
        && type_in(packet, type_hash, params.s4, params.h4);
    let (candidates, exact_count, count) = collect_handshake_candidates(params, packet, type_hash);

    let (msg_size, msg_type, padding) = if exact_count > 0 {
        if is_transport
            && peek_transport_receiver(packet, params.s4, ks_ref)
                .is_some_and(&mut has_active_keypair)
        {
            (MESSAGE_TRANSPORT_SIZE, MESSAGE_TRANSPORT_TYPE, params.s4)
        } else {
            disambiguate_handshake_candidates(
                params,
                packet,
                ks_ref,
                &candidates[..count],
                latest_mac1_key,
                has_handshake_index,
                has_any_index,
            )
        }
    } else if is_transport {
        if count > 0 {
            if peek_transport_receiver(packet, params.s4, ks_ref)
                .is_some_and(&mut has_active_keypair)
            {
                (MESSAGE_TRANSPORT_SIZE, MESSAGE_TRANSPORT_TYPE, params.s4)
            } else {
                disambiguate_handshake_candidates(
                    params,
                    packet,
                    ks_ref,
                    &candidates[..count],
                    latest_mac1_key,
                    has_handshake_index,
                    has_any_index,
                )
            }
        } else {
            (MESSAGE_TRANSPORT_SIZE, MESSAGE_TRANSPORT_TYPE, params.s4)
        }
    } else if count > 0 {
        disambiguate_handshake_candidates(
            params,
            packet,
            ks_ref,
            &candidates[..count],
            latest_mac1_key,
            has_handshake_index,
            has_any_index,
        )
    } else {
        (0, MESSAGE_UNKNOWN_TYPE, 0)
    };
    if msg_type == MESSAGE_UNKNOWN_TYPE {
        logger.verbosef(format_args!("Received message with unknown type"));
        return None;
    }
    let padding = padding as usize;
    if padding > packet.len() {
        return None;
    }

    // Un-XOR the obfuscated fields where the datagram already sits.
    if hp_enabled {
        let end = match msg_type {
            MESSAGE_TRANSPORT_TYPE => padding + MESSAGE_TRANSPORT_HEADER_SIZE,
            MESSAGE_INITIATION_TYPE => padding + MESSAGE_INITIATION_SIZE,
            MESSAGE_RESPONSE_TYPE => padding + MESSAGE_RESPONSE_SIZE,
            MESSAGE_COOKIE_REPLY_TYPE => padding + MESSAGE_COOKIE_REPLY_SIZE,
            _ => return None,
        };
        if end <= packet.len() {
            // Applying a fresh keystream over `[0..end)` equals Go's
            // `applyHash` on `[0..4)` plus the continued stream on `[4..end)`.
            if let Some(ks) = ks_ref {
                if end - padding <= ks.len() {
                    let fields = &mut packet[padding..end];
                    for (byte, key) in fields.iter_mut().zip(ks.iter()) {
                        *byte ^= key;
                    }
                } else {
                    let (pad, rest) = packet.split_at_mut(padding);
                    hdrprot::apply_with_pad(
                        &params.header_protection_key,
                        pad,
                        &mut rest[..end - padding],
                    );
                }
            }
        }
    }

    if msg_type == MESSAGE_TRANSPORT_TYPE {
        if packet.len() - padding < MESSAGE_TRANSPORT_SIZE {
            return None;
        }
        return Some(Datagram::Transport(padding));
    }
    if padding + msg_size > packet.len() {
        return None;
    }
    Some(Datagram::Handshake(msg_type, padding..padding + msg_size))
}

fn unmask<S: Sink>(
    sink: &mut S,
    snapshot: &mut Arc<Snapshot>,
    logger: Logger,
    packet: &mut [u8],
) -> Option<Datagram> {
    unmask_with_ks(sink, snapshot, logger, packet, None)
}

/// Zero-allocation wrapper around [`unmask_with_disambiguator`] that borrows
/// `snapshot` directly on the hot path, accepts an optional precomputed 64-byte
/// header-protection keystream, and refreshes `snapshot` at most once (via the
/// lock-free `snapshot_gen` check in worker mode) on a rare ambiguity miss.
fn unmask_with_ks<S: Sink>(
    sink: &mut S,
    snapshot: &mut Arc<Snapshot>,
    logger: Logger,
    packet: &mut [u8],
    precomputed_ks: Option<&[u8; 64]>,
) -> Option<Datagram> {
    let mut refreshed: Option<Arc<Snapshot>> = None;
    let kind = {
        let snap = &**snapshot;
        let lookup = |sink: &mut S,
                      refreshed: &mut Option<Arc<Snapshot>>,
                      receiver: u32,
                      pred: fn(super::device::IndexEntry) -> bool|
         -> bool {
            if let Some(fresh) = refreshed.as_deref() {
                return fresh.lookup_index(receiver).is_some_and(pred);
            }
            if snap.lookup_index(receiver).is_some_and(pred) {
                return true;
            }
            if let Some(fresh) = sink.newer_snapshot(snapshot) {
                let hit = fresh.lookup_index(receiver).is_some_and(pred);
                *refreshed = Some(fresh);
                return hit;
            }
            false
        };
        let sink_cell = std::cell::RefCell::new((sink, &mut refreshed));
        unmask_with_disambiguator(
            snap.params(),
            logger,
            packet,
            precomputed_ks,
            || {
                let mut guard = sink_cell.borrow_mut();
                let (sink, refreshed) = &mut *guard;
                if refreshed.is_none() {
                    if let Some(fresh) = sink.newer_snapshot(snapshot) {
                        **refreshed = Some(fresh);
                    }
                }
                refreshed.as_deref().unwrap_or(snap).mac1_key().copied()
            },
            |receiver| {
                let mut guard = sink_cell.borrow_mut();
                let (sink, refreshed) = &mut *guard;
                lookup(sink, refreshed, receiver, |e| e.kind == IndexKind::Keypair)
            },
            |receiver| {
                let mut guard = sink_cell.borrow_mut();
                let (sink, refreshed) = &mut *guard;
                lookup(sink, refreshed, receiver, |e| {
                    e.kind == IndexKind::Handshake
                })
            },
            |receiver| {
                let mut guard = sink_cell.borrow_mut();
                let (sink, refreshed) = &mut *guard;
                lookup(sink, refreshed, receiver, |_| true)
            },
        )
    };
    if let Some(fresh) = refreshed {
        *snapshot = fresh;
    }
    kind
}

/// Dispatches one received datagram on the calling thread: un-masks it, then
/// hands transport messages to [`handle_transport`] and everything else to the
/// control plane.
#[allow(clippy::too_many_arguments)]
fn handle_datagram<S: Sink>(
    sink: &mut S,
    snapshot: &mut Arc<Snapshot>,
    cached: &mut Option<SessionEntry>,
    io: RxIo<'_>,
    packet: &mut [u8],
    endpoint: Endpoint,
    now: Instant,
    scratch: &mut RxScratch,
) {
    let kind = unmask(sink, snapshot, io.logger, packet);
    match kind {
        Some(Datagram::Transport(at)) => handle_transport(
            sink,
            snapshot,
            cached,
            io,
            &packet[at..],
            endpoint,
            now,
            scratch,
        ),
        Some(Datagram::Handshake(msg_type, range)) => {
            sink.handshake_message(msg_type, &packet[range], packet.len(), endpoint, now)
        }
        None => {}
    }
}

/// Resolved transport session cached per batch to avoid repeated `IndexTable`,
/// peer-table, `Peer::keypairs.read()`, and `Arc` refcount bouncing across
/// consecutive packets from the same peer.
struct SessionEntry {
    receiver: u32,
    peer_key: PublicKey,
    peer: Arc<Peer>,
    keypair: Arc<Keypair>,
}

/// Parses `(receiver, counter)` from a transport message if it is large enough.
#[inline]
fn parse_transport_header(message: &[u8]) -> Option<(u32, u64)> {
    if message.len() < MESSAGE_TRANSPORT_SIZE {
        return None;
    }
    let receiver = u32::from_le_bytes(
        message[MESSAGE_TRANSPORT_OFFSET_RECEIVER..MESSAGE_TRANSPORT_OFFSET_RECEIVER + 4]
            .try_into()
            .ok()?,
    );
    let counter = u64::from_le_bytes(
        message[MESSAGE_TRANSPORT_OFFSET_COUNTER..MESSAGE_TRANSPORT_OFFSET_COUNTER + 8]
            .try_into()
            .ok()?,
    );
    Some((receiver, counter))
}

/// Resolves a `receiver` index against `snapshot` (refreshing once on miss or
/// handshake index), returning `(peer_key, peer, keypair)` if valid and
/// unexpired at `now`.
fn resolve_session<S: Sink>(
    sink: &mut S,
    snapshot: &mut Arc<Snapshot>,
    receiver: u32,
    now: Instant,
) -> Option<SessionEntry> {
    // Look up the keypair by the receiver index. The view may predate a
    // handshake that finished earlier in this very batch: as a client, the
    // server's first data often arrives right behind its response, whose
    // processing just turned this index from a handshake into a keypair. So a
    // miss, or an entry that is still a handshake, gets one fresh look before
    // the packet is dropped.
    let entry = match snapshot.lookup_index(receiver) {
        Some(entry) if entry.kind == IndexKind::Keypair => entry,
        _ => {
            if !sink.refresh_snapshot(snapshot) {
                return None;
            }
            match snapshot.lookup_index(receiver) {
                Some(entry) if entry.kind == IndexKind::Keypair => entry,
                _ => return None,
            }
        }
    };
    let peer_key = entry.peer;

    let expire = snapshot.params().keychain_expire_time();
    let peer = Arc::clone(snapshot.peer(&peer_key)?);
    // One lookup per session per batch. The `Arc` is the very pair the batch is
    // opened with, and the counter is checked against that same pair even if a
    // rekey rotates the slots in between.
    let keypair = peer.keypair_by_local_index(receiver)?;
    if now.saturating_duration_since(keypair.created()) >= expire {
        return None;
    }
    Some(SessionEntry {
        receiver,
        peer_key,
        peer,
        keypair,
    })
}

/// Resolves `(receiver, counter)` for `handle_transport`, reusing `cached`
/// across consecutive packets with the same `receiver`.
#[inline]
fn resolve_inline<'a, S: Sink>(
    sink: &mut S,
    snapshot: &mut Arc<Snapshot>,
    cached: &'a mut Option<SessionEntry>,
    message: &[u8],
    now: Instant,
) -> Option<(&'a SessionEntry, u64)> {
    let (receiver, counter) = parse_transport_header(message)?;
    let hit = cached
        .as_ref()
        .is_some_and(|entry| entry.receiver == receiver);
    if !hit {
        *cached = resolve_session(sink, snapshot, receiver, now);
        return cached.as_ref().map(|entry| (entry, counter));
    }
    let entry = cached.as_ref()?;
    let expire = snapshot.params().keychain_expire_time();
    if now.saturating_duration_since(entry.keypair.created()) >= expire {
        return None;
    }
    Some((entry, counter))
}

/// Opens a transport message's content (`[ciphertext][tag]`, counter nonce,
/// empty AAD) into `plain`; `false` when it does not authenticate.
fn open_transport(keypair: &Keypair, counter: u64, content: &[u8], plain: &mut Vec<u8>) -> bool {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    keypair
        .recv_cipher()
        .open_into_vec(plain, &nonce, &[], content)
        .is_ok()
}

/// The in-order half after opening (`receive.go:482-597`): the replay check,
/// keypair confirmation, keepalive or data, the allowed-IP check, accounting,
/// the TUN write and the timer bookkeeping.
#[allow(clippy::too_many_arguments)]
fn finish_transport<S: Sink>(
    sink: &mut S,
    snapshot: &Snapshot,
    io: RxIo<'_>,
    session: &SessionEntry,
    counter: u64,
    endpoint: &Endpoint,
    now: Instant,
    plain: &[u8],
    gso: &mut Coalescer,
) {
    // Replay filter, on the pair already in hand; it locks itself.
    if !session
        .keypair
        .validate_counter(counter, REJECT_AFTER_MESSAGES)
    {
        return;
    }
    finish_transport_validated(sink, snapshot, io, session, endpoint, now, plain, gso);
}

/// Classifies a decrypted transport payload as keepalive or IP packet and
/// checks allowed-IP routing. Returns `(data_received, tun_len)`.
fn classify_transport_payload(
    snapshot: &Snapshot,
    logger: Logger,
    peer_key: &PublicKey,
    plain: &[u8],
) -> (bool, Option<usize>) {
    // Keepalive = empty payload or a zero first byte; otherwise route to TUN.
    // `dataPacketReceived` is set for any non-keepalive packet *before* the
    // version/allowed-IP checks (`receive.go:523-527`).
    let is_keepalive = plain.is_empty() || plain[0] == 0;
    if is_keepalive {
        logger.verbosef(format_args!(
            "{} - Receiving keepalive packet",
            super::peer::PeerName(peer_key)
        ));
        return (false, None);
    }
    let mut tun_len = None;
    if let Some((src, length)) = ip_src_and_len(plain) {
        if snapshot.route(src) == Some(*peer_key) {
            tun_len = Some(length);
        } else {
            logger.verbosef(format_args!(
                "{} packet with disallowed source address from {}",
                if src.is_ipv4() { "IPv4" } else { "IPv6" },
                super::peer::PeerName(peer_key)
            ));
        }
    } else if !matches!(plain[0] >> 4, 4 | 6) {
        // Go drops a v4 or v6 packet of a bad length without a word.
        logger.verbosef(format_args!(
            "Packet with invalid IP version from {}",
            super::peer::PeerName(peer_key)
        ));
    }
    (true, tun_len)
}

/// Completes a transport packet whose anti-replay counter has already been
/// accepted under [`Keypair::replay_filter`].
#[allow(clippy::too_many_arguments)]
fn finish_transport_validated<S: Sink>(
    sink: &mut S,
    snapshot: &Snapshot,
    io: RxIo<'_>,
    session: &SessionEntry,
    endpoint: &Endpoint,
    now: Instant,
    plain: &[u8],
    gso: &mut Coalescer,
) {
    let SessionEntry {
        receiver,
        peer_key,
        peer,
        keypair: _,
    } = session;

    // Promote an incoming keypair once we have seen it on the wire. The slot
    // rotation happens on the peer itself; the index-table cleanup and the
    // handshake-complete timers belong to the control plane.
    let mut confirmed = false;
    if let Some(removed) = peer.received_with_keypair(*receiver) {
        peer.set_endpoint_ref(endpoint);
        sink.keypair_confirmed(peer_key, removed, unix_now_nanos());
        confirmed = true;
    }

    let (data_received, tun_len) = classify_transport_payload(snapshot, io.logger, peer_key, plain);

    let decrypted_len = plain.len();
    let s4 = snapshot.params().s4;
    peer.set_endpoint_ref(endpoint);
    peer.add_rx_bytes((decrypted_len + MESSAGE_TRANSPORT_SIZE) as u64);
    // `receive.go:518-521`: grow the UDP window to the on-wire size
    // (`elem.padding` is the S4 transport pad), capped at a safe MTU-derived
    // ceiling so an oversized keepalive/datagram cannot latch `udp_window` to
    // ~60 KiB and cause PMTU blackholing or bandwidth amplification.
    let window_cap = max_udp_window(io.tun.map(|tun| tun.mtu()), snapshot.params());
    peer.grow_udp_window_bounded(
        (decrypted_len + MESSAGE_TRANSPORT_HEADER_SIZE) as u32 + s4,
        window_cap,
    );

    if let Some(length) = tun_len {
        // Straight out of the decryption buffer: no second copy.
        write_to_tun(sink, io, &plain[..length], gso);
    }

    sink.transport_received(peer_key, now, data_received, confirmed);
}

/// Handles a transport (data/keepalive) message on the calling thread
/// (`receive.go:172-219`, `:280-309`, `:482-597`): lookup, opening and the
/// in-order half, one after another.
#[allow(clippy::too_many_arguments)]
fn handle_transport<S: Sink>(
    sink: &mut S,
    snapshot: &mut Arc<Snapshot>,
    cached: &mut Option<SessionEntry>,
    io: RxIo<'_>,
    message: &[u8],
    endpoint: Endpoint,
    now: Instant,
    scratch: &mut RxScratch,
) {
    let Some((session, counter)) = resolve_inline(sink, snapshot, cached, message, now) else {
        return;
    };
    let RxScratch { plain, gso } = scratch;
    let content = &message[MESSAGE_TRANSPORT_OFFSET_CONTENT..];
    if !open_transport(&session.keypair, counter, content, plain) {
        return;
    }
    finish_transport(
        sink, snapshot, io, session, counter, &endpoint, now, plain, gso,
    );
}

/// Hand one decrypted packet to the TUN, coalescing where possible.
fn write_to_tun<S: Sink>(sink: &mut S, io: RxIo<'_>, data: &[u8], gso: &mut Coalescer) {
    if !io.tun.is_some_and(|tun| tun.has_vnet_hdr()) {
        write_to_tun_plain(sink, io, data);
        return;
    }
    match gso.push(data) {
        Push::Absorbed => {}
        Push::PassThrough => {
            flush_gso(sink, io, gso);
            write_to_tun_plain(sink, io, data);
        }
        Push::Flush => {
            flush_gso(sink, io, gso);
            // The run is empty now, so this can no longer ask for a flush.
            if gso.push(data) != Push::Absorbed {
                write_to_tun_plain(sink, io, data);
            }
        }
    }
}

const TUN_WRITE_POLL_ATTEMPTS: usize = 5;
const TUN_WRITE_POLL_MS: libc::c_int = 2;

enum PollWritable {
    Ready,
    Timeout,
    ClosedOrError,
}

fn poll_writable(fd: RawFd, timeout_ms: libc::c_int) -> PollWritable {
    if fd < 0 {
        return PollWritable::ClosedOrError;
    }
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLOUT,
        revents: 0,
    };
    loop {
        // SAFETY: `pfd` points to one valid `pollfd` struct.
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if rc > 0 {
            if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                return PollWritable::ClosedOrError;
            }
            return if (pfd.revents & libc::POLLOUT) != 0 {
                PollWritable::Ready
            } else {
                PollWritable::Timeout
            };
        }
        if rc == 0 {
            return PollWritable::Timeout;
        }
        if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return PollWritable::ClosedOrError;
        }
    }
}

fn write_tun_with_retry<S: Sink>(
    sink: &S,
    tun: &Tun,
    wait_on_wouldblock: bool,
    write_once: impl FnMut() -> io::Result<usize>,
) -> io::Result<usize> {
    write_fd_with_retry(sink, tun.fd(), wait_on_wouldblock, write_once)
}

fn write_fd_with_retry<S: Sink>(
    sink: &S,
    fd: RawFd,
    wait_on_wouldblock: bool,
    mut write_once: impl FnMut() -> io::Result<usize>,
) -> io::Result<usize> {
    let mut waits = 0usize;
    loop {
        match write_once() {
            Err(err)
                if err.kind() == io::ErrorKind::WouldBlock
                    && wait_on_wouldblock
                    && !sink.closing()
                    && waits < TUN_WRITE_POLL_ATTEMPTS =>
            {
                waits += 1;
                match poll_writable(fd, TUN_WRITE_POLL_MS) {
                    PollWritable::Ready => {
                        if sink.closing() {
                            return Err(err);
                        }
                    }
                    PollWritable::Timeout => {
                        if sink.closing() || waits >= TUN_WRITE_POLL_ATTEMPTS {
                            return Err(err);
                        }
                    }
                    PollWritable::ClosedOrError => return Err(err),
                }
            }
            other => return other,
        }
    }
}

/// Write whatever the coalescer holds, then drop the run.
pub(super) fn flush_gso<S: Sink>(sink: &mut S, io: RxIo<'_>, gso: &mut Coalescer) {
    if let Some((hdr, packet)) = gso.finish() {
        #[cfg(test)]
        sink.record_tun_write(packet);
        if let Some(tun) = io.tun {
            if let Err(err) = write_tun_with_retry(sink, tun, io.wait_on_tun_wouldblock, || {
                tun.write_vnet(hdr, packet)
            }) {
                if !sink.closing() {
                    io.logger
                        .errorf(format_args!("Failed to write packets to TUN device: {err}"));
                }
            }
        }
    }
    gso.clear();
}

/// Ends a drain: writes out whatever run the coalescer still holds, as the
/// device's own loop does once its sockets are dry. For the tests that drive
/// the inline path the way a worker thread would.
#[cfg(test)]
pub(super) fn end_drain<S: Sink>(sink: &mut S, io: RxIo<'_>, scratch: &mut RxScratch) {
    flush_gso(sink, io, &mut scratch.gso);
}

fn write_to_tun_plain<S: Sink>(sink: &mut S, io: RxIo<'_>, data: &[u8]) {
    #[cfg(test)]
    sink.record_tun_write(data);
    if let Some(tun) = io.tun {
        if let Err(err) =
            write_tun_with_retry(sink, tun, io.wait_on_tun_wouldblock, || tun.write(data))
        {
            if !sink.closing() {
                io.logger
                    .errorf(format_args!("Failed to write packets to TUN device: {err}"));
            }
        }
    }
}

/// Transport messages per job on the crypto pool: few enough that the TUN
/// writer starts on a batch while the rest of it is being opened, enough that
/// a job is worth the wake-up it may cost. A batch whose messages fit one job
/// is opened by the socket thread itself.
const RX_JOB_ITEMS: usize = 16;
/// Receive batches in rotation: the one being filled and those being opened
/// or finished. Each holds [`RECV_BATCH`] slots of 64 KiB.
const RX_BATCHES: usize = 8;
/// Plaintext buffers kept for reuse, at most: one for every message of every
/// batch in rotation, each slot a whole GRO run.
const PLAINS_KEPT: usize = RX_BATCHES * RECV_BATCH * 64;
/// Plaintext buffers larger than this are not kept for reuse: enough for any
/// packet of a 9000-byte MTU, while an authenticated peer sending 64 KiB
/// messages cannot leave thousands of buffers that large behind.
const PLAIN_KEPT_CAPACITY: usize = 16 * 1024;
/// Total capacity cap across recycled plaintext buffers per side (`LineState`
/// and `RxReader`): 4 MiB per side (at most 8 MiB total) holds > 2,000 normal
/// 1420-MTU buffers while bounding worst-case 16 KiB buffer retention.
const PLAINS_KEPT_BYTES: usize = 4 * 1024 * 1024;
/// Longest sleep of a receive thread that waits for the other one or for the
/// pool, as a safeguard: every such wait has its wake-up, and one that went
/// missing would cost no more than this.
pub(super) const RX_PARK_LIMIT: Duration = Duration::from_millis(10);

/// A transport message waiting to be opened, referencing its resolved
/// [`SessionEntry`] and deduplicated [`Endpoint`] by index into the batch's
/// tables so no per-packet `Arc` or `Endpoint` clones cross threads.
struct OpenItem {
    counter: u64,
    content_start: u32,
    content_len: u32,
    session: u32,
    endpoint: u16,
    slot: u16,
}

const _: () = assert!(core::mem::size_of::<OpenItem>() == 24);

type SessionTable = Arc<Vec<SessionEntry>>;

struct OpenInput {
    batch: Arc<RecvBatch>,
    sessions: SessionTable,
}

/// Opens `items`'s encrypted payloads from `batch` using `sessions` into `opened`.
fn open_items(
    batch: &RecvBatch,
    sessions: &[SessionEntry],
    items: &[OpenItem],
    opened: &mut [(bool, Vec<u8>)],
) {
    for (item, (ok, plain)) in items.iter().zip(opened.iter_mut()) {
        let start = item.content_start as usize;
        let end = start + item.content_len as usize;
        let content = batch
            .payload(item.slot as usize)
            .and_then(|payload| payload.get(start..end));
        *ok = content.is_some_and(|content| {
            open_transport(
                &sessions[item.session as usize].keypair,
                item.counter,
                content,
                plain,
            )
        });
        if !*ok {
            // A message that does not authenticate keeps nothing of the
            // room it took: it may have been made large on purpose.
            *plain = Vec::new();
        }
    }
}

/// Transport messages of one batch handed to the crypto pool.
struct OpenJob {
    /// Batch and shared session table, let go of before reporting done so the
    /// batch goes back into rotation as soon as the batch's last job is through.
    input: Mutex<Option<OpenInput>>,
    items: Vec<OpenItem>,
    /// One buffer per item, handed in empty and handed back holding its
    /// plaintext, with whether the message authenticated. Held by the opening
    /// thread while it works; the TUN writer looks only once the job is done.
    opened: Mutex<Vec<(bool, Vec<u8>)>>,
    done: AtomicBool,
    /// Set by the TUN writer before it sleeps on this job, which then wakes it
    /// once done. A job nobody waits for wakes nobody.
    wanted: AtomicBool,
    /// The TUN writer.
    writer: Option<Thread>,
}

/// Wrapper for a submitted [`OpenJob`] that guarantees [`OpenJob::finish`]
/// runs even if the pool worker unwinds on panic or drops the task unrun, so
/// [`RxWriter`] can never stall waiting for the job or leak the `RecvBatch`.
pub(super) struct OpenTask(Arc<OpenJob>);

impl OpenTask {
    pub(super) fn run(self) {
        self.0.open();
    }
}

impl Drop for OpenTask {
    fn drop(&mut self) {
        self.0.finish();
    }
}

impl OpenJob {
    fn finish(&self) {
        if self.done.load(Ordering::Acquire) {
            return;
        }
        // Release `input` if the job was dropped before `open()` took it so
        // the `RecvBatch` returns to rotation promptly.
        let _ = self
            .input
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        // Sequentially consistent, as the writer's side is (`wanted` stored,
        // then `done` loaded): at least one of the two sees the other's store,
        // so the writer never sleeps on a job that is done.
        if !self.done.swap(true, Ordering::SeqCst) && self.wanted.load(Ordering::SeqCst) {
            if let Some(writer) = &self.writer {
                writer.unpark();
            }
        }
    }

    fn open(&self) {
        struct FinishOnDrop<'a>(&'a OpenJob);
        impl Drop for FinishOnDrop<'_> {
            fn drop(&mut self) {
                self.0.finish();
            }
        }
        // Declared before `taken` and `opened` so both are released/unlocked
        // before `finish()` publishes `done` and unparks the writer, including
        // on unwind.
        let _finish = FinishOnDrop(self);
        let taken = self
            .input
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let mut opened = self.opened.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(input) = &taken {
            open_items(&input.batch, &input.sessions, &self.items, &mut opened);
        }
        drop(opened);
        drop(taken);
    }
}

/// A received batch handed from the socket thread to the TUN writer.
enum OpenBatch {
    /// Small batch already opened on the socket thread: no `Arc<RecvBatch>`,
    /// no `OpenJob`, and no per-job `Mutex` allocations.
    Inline {
        sessions: Vec<SessionEntry>,
        endpoints: Vec<Endpoint>,
        now: Instant,
        snapshot: Arc<Snapshot>,
        items: Vec<OpenItem>,
        opened: Vec<(bool, Vec<u8>)>,
    },
    /// Large batch split across crypto-pool jobs; `batch` returns once all jobs
    /// complete.
    Pooled {
        batch: Arc<RecvBatch>,
        sessions: SessionTable,
        endpoints: Vec<Endpoint>,
        now: Instant,
        snapshot: Arc<Snapshot>,
        jobs: Vec<Arc<OpenJob>>,
        /// How many jobs, from the first, are finished already.
        finished: usize,
    },
}

/// Finishes opened messages in order, validating counters and batching peer
/// accounting/endpoint updates per contiguous run on the same keypair while
/// keeping their buffers.
#[allow(clippy::too_many_arguments)]
fn finish_opened<S: Sink>(
    sink: &mut S,
    io: RxIo<'_>,
    gso: &mut Coalescer,
    plains: &mut Vec<Vec<u8>>,
    snapshot: &Snapshot,
    sessions: &[SessionEntry],
    endpoints: &[Endpoint],
    now: Instant,
    items: &[OpenItem],
    mut opened: Vec<(bool, Vec<u8>)>,
) {
    let s4 = snapshot.params().s4;
    let window_cap = max_udp_window(io.tun.map(|tun| tun.mtu()), snapshot.params());

    // Acquire the anti-replay filter lock once per contiguous run sharing a
    // session instead of locking/unlocking per packet.
    let mut i = 0;
    while i < items.len() {
        let session_idx = items[i].session as usize;
        let mut end = i + 1;
        while end < items.len() && items[end].session as usize == session_idx {
            end += 1;
        }
        if opened[i..end].iter().any(|(ok, _)| *ok) {
            let mut filter = sessions[session_idx].keypair.replay_filter();
            for (item, (ok, _)) in items[i..end].iter().zip(&mut opened[i..end]) {
                if *ok {
                    *ok = filter.validate_counter(item.counter, REJECT_AFTER_MESSAGES);
                }
            }
        }
        i = end;
    }

    let mut opened_iter = opened.into_iter();
    let mut i = 0;
    while i < items.len() {
        let session_idx = items[i].session as usize;
        let mut end = i + 1;
        while end < items.len() && items[end].session as usize == session_idx {
            end += 1;
        }
        let session = &sessions[session_idx];
        let peer = &session.peer;
        let peer_key = &session.peer_key;
        let mut checked_incoming = false;
        let mut last_ep_idx: Option<u16> = None;
        let mut run_rx_bytes: u64 = 0;
        let mut run_max_window: u32 = 0;

        for (item, (ok, plain)) in items[i..end].iter().zip((&mut opened_iter).take(end - i)) {
            if !ok {
                plains.push(plain);
                continue;
            }

            let mut confirmed = false;
            if !checked_incoming {
                checked_incoming = true;
                if let Some(removed) = peer.received_with_keypair(session.receiver) {
                    peer.set_endpoint_ref(&endpoints[item.endpoint as usize]);
                    last_ep_idx = Some(item.endpoint);
                    sink.keypair_confirmed(peer_key, removed, unix_now_nanos());
                    confirmed = true;
                }
            }

            if last_ep_idx != Some(item.endpoint) {
                if run_max_window > 0 {
                    peer.grow_udp_window_bounded(run_max_window, window_cap);
                    run_max_window = 0;
                }
                peer.set_endpoint_ref(&endpoints[item.endpoint as usize]);
                last_ep_idx = Some(item.endpoint);
            }

            let (data_received, tun_len) =
                classify_transport_payload(snapshot, io.logger, peer_key, &plain);

            run_rx_bytes += (plain.len() + MESSAGE_TRANSPORT_SIZE) as u64;
            run_max_window = run_max_window
                .max(((plain.len() + MESSAGE_TRANSPORT_HEADER_SIZE) as u32).saturating_add(s4));

            if let Some(length) = tun_len {
                // Straight out of the decryption buffer: no second copy.
                write_to_tun(sink, io, &plain[..length], gso);
            }

            if confirmed {
                if run_rx_bytes > 0 {
                    peer.add_rx_bytes(run_rx_bytes);
                    run_rx_bytes = 0;
                }
                if run_max_window > 0 {
                    peer.grow_udp_window_bounded(run_max_window, window_cap);
                    run_max_window = 0;
                }
            }

            sink.transport_received(peer_key, now, data_received, confirmed);
            plains.push(plain);
        }

        if run_rx_bytes > 0 {
            peer.add_rx_bytes(run_rx_bytes);
        }
        if run_max_window > 0 {
            peer.grow_udp_window_bounded(run_max_window, window_cap);
        }

        i = end;
    }
}

/// Finishes one opened pooled job's messages in order.
#[allow(clippy::too_many_arguments)]
fn finish_job<S: Sink>(
    sink: &mut S,
    io: RxIo<'_>,
    gso: &mut Coalescer,
    plains: &mut Vec<Vec<u8>>,
    snapshot: &Snapshot,
    sessions: &[SessionEntry],
    endpoints: &[Endpoint],
    now: Instant,
    job: &OpenJob,
) {
    let opened = std::mem::take(&mut *job.opened.lock().unwrap_or_else(PoisonError::into_inner));
    finish_opened(
        sink, io, gso, plains, snapshot, sessions, endpoints, now, &job.items, opened,
    );
}

/// The receive path split across two threads, as Go splits it. The socket
/// thread reads, un-masks and looks up, and hands the transport messages of
/// each batch to the crypto pool (`RoutineReceiveIncoming`). The TUN writer
/// finishes them strictly in arrival order, so the replay window, the
/// allowed-IP check and the TUN see what they saw inline, writes them out
/// (`RoutineSequentialReceiver`) and hands the batch and its plaintext buffers
/// back. Neither waits for the other while it has work: the socket thread
/// only once every batch is out, the writer only while the oldest job is
/// still being opened, and both open queued messages meanwhile.
pub(super) struct RxLine {
    state: Mutex<LineState>,
    /// The socket thread is gone: the writer finishes what it has and stops.
    closed: AtomicBool,
    /// The writer sleeps for want of batches: the socket thread wakes it after
    /// handing one over. Otherwise a batch handed over needs no wake-up.
    writer_idle: AtomicBool,
    /// The socket thread sleeps for want of a free batch or in-flight room:
    /// the writer wakes it after finishing/returning one.
    reader_waiting: AtomicBool,
    /// Mirror of `state.in_flight.len()` for the lock-free `spare` fast path
    /// (`RxReader` is the sole producer, so `< RX_BATCHES` guarantees capacity).
    in_flight_len: AtomicUsize,
    /// The socket thread, woken when a batch comes back while it waits.
    reader: OnceLock<Thread>,
    /// The TUN writer, woken when a batch comes in while it is idle, when the
    /// job it sleeps on is through, and when the line closes.
    writer: OnceLock<Thread>,
}

struct LineState {
    /// Batches being opened or waiting to be finished, oldest first.
    in_flight: VecDeque<OpenBatch>,
    /// Batches the writer is through with.
    free: Vec<RecvBatch>,
    /// Emptied plaintext buffers.
    plains: Vec<Vec<u8>>,
    /// Sum of `capacity()` across `plains`.
    plains_bytes: usize,
}

impl RxLine {
    pub(super) fn new() -> Arc<RxLine> {
        Arc::new(RxLine {
            state: Mutex::new(LineState {
                in_flight: VecDeque::new(),
                free: Vec::new(),
                plains: Vec::new(),
                plains_bytes: 0,
            }),
            closed: AtomicBool::new(false),
            writer_idle: AtomicBool::new(false),
            reader_waiting: AtomicBool::new(false),
            in_flight_len: AtomicUsize::new(0),
            reader: OnceLock::new(),
            writer: OnceLock::new(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, LineState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Names the socket thread; it names itself before it takes a batch.
    pub(super) fn set_reader(&self, thread: Thread) {
        let _ = self.reader.set(thread);
    }

    /// Names the TUN writer; before the socket thread hands anything over,
    /// since every job wakes it.
    pub(super) fn set_writer(&self, thread: Thread) {
        let _ = self.writer.set(thread);
    }

    fn wake_writer(&self) {
        if let Some(writer) = self.writer.get() {
            writer.unpark();
        }
    }

    /// Tells the writer that nothing more comes.
    pub(super) fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.wake_writer();
    }
}

/// The socket thread's end of an [`RxLine`]; dropping it closes the line.
pub(super) struct RxReader {
    pool: Arc<Pool>,
    line: Arc<RxLine>,
    /// Batches made so far: at most [`RX_BATCHES`] go round.
    made: usize,
    /// A batch taken but left empty: the next one to fill.
    spare: Option<RecvBatch>,
    /// Plaintext buffers for the next jobs.
    plains: Vec<Vec<u8>>,
    /// Sum of `capacity()` across `plains`.
    plains_bytes: usize,
    /// Transport messages per job: [`RX_JOB_ITEMS`] but in the tests.
    job_items: usize,
    /// Batches of at most this many transport messages are opened here:
    /// [`RX_JOB_ITEMS`] but in the tests.
    inline_up_to: usize,
    /// Transport messages handed over so far.
    #[cfg(test)]
    handed_over: usize,
    /// Plaintext buffers made so far.
    #[cfg(test)]
    buffers_made: usize,
}

impl RxReader {
    pub(super) fn new(pool: Arc<Pool>, line: Arc<RxLine>) -> RxReader {
        RxReader {
            pool,
            line,
            made: 0,
            spare: None,
            plains: Vec::new(),
            plains_bytes: 0,
            job_items: RX_JOB_ITEMS,
            inline_up_to: RX_JOB_ITEMS,
            #[cfg(test)]
            handed_over: 0,
            #[cfg(test)]
            buffers_made: 0,
        }
    }

    fn absorb_plains(plains: &mut Vec<Vec<u8>>, plains_bytes: &mut usize, state: &mut LineState) {
        state.plains_bytes = 0;
        for plain in state.plains.drain(..) {
            let cap = plain.capacity();
            if plains.len() < PLAINS_KEPT && plains_bytes.saturating_add(cap) <= PLAINS_KEPT_BYTES {
                *plains_bytes += cap;
                plains.push(plain);
            }
        }
    }

    fn try_take_batch(&mut self) -> Option<RecvBatch> {
        let can_make = {
            let mut state = self.line.lock();
            Self::absorb_plains(&mut self.plains, &mut self.plains_bytes, &mut state);
            if state.in_flight.len() >= RX_BATCHES {
                return None;
            }
            if let Some(batch) = self.spare.take().or_else(|| state.free.pop()) {
                return Some(batch);
            }
            self.made < RX_BATCHES
        };
        if can_make {
            self.made += 1;
            return Some(RecvBatch::default());
        }
        None
    }

    /// A batch to receive into: the spare, one the writer handed back, or a
    /// new one while fewer than [`RX_BATCHES`] exist and fewer than
    /// [`RX_BATCHES`] batches are in flight, or else waits until the writer
    /// drains or returns one, opening queued messages meanwhile. `None` once
    /// the device closes.
    fn take_batch<S: Sink>(&mut self, sink: &mut S) -> Option<RecvBatch> {
        // Fast path for inline batches: only `RxReader` pushes to `in_flight`,
        // so seeing `< RX_BATCHES` guarantees capacity without locking `line`.
        if self.line.in_flight_len.load(Ordering::Acquire) < RX_BATCHES {
            if let Some(batch) = self.spare.take() {
                return Some(batch);
            }
        }
        // In the tests the sink never closes: a writer that stopped handing
        // batches back has to fail the test, not hang it.
        #[cfg(test)]
        let since = Instant::now();
        loop {
            if let Some(batch) = self.try_take_batch() {
                return Some(batch);
            }
            if sink.closing() {
                return None;
            }
            #[cfg(test)]
            assert!(
                since.elapsed() < Duration::from_secs(10),
                "the writer handed no batch back"
            );
            if !self.pool.run_one() {
                self.line.reader_waiting.store(true, Ordering::SeqCst);
                if let Some(batch) = self.try_take_batch() {
                    self.line.reader_waiting.store(false, Ordering::Relaxed);
                    return Some(batch);
                }
                if sink.closing() {
                    self.line.reader_waiting.store(false, Ordering::Relaxed);
                    return None;
                }
                std::thread::park_timeout(RX_PARK_LIMIT);
                self.line.reader_waiting.store(false, Ordering::Relaxed);
            }
        }
    }

    /// Freezes a filled batch, hands its transport messages to the pool and
    /// the batch to the writer.
    fn submit(
        &mut self,
        batch: RecvBatch,
        items: Vec<OpenItem>,
        sessions: Vec<SessionEntry>,
        endpoints: Vec<Endpoint>,
        now: Instant,
        snapshot: Arc<Snapshot>,
    ) {
        if items.is_empty() {
            self.spare = Some(batch);
            return;
        }
        #[cfg(test)]
        {
            self.handed_over += items.len();
        }
        if self.plains.len() < items.len() {
            let mut state = self.line.lock();
            Self::absorb_plains(&mut self.plains, &mut self.plains_bytes, &mut state);
        }
        let open_batch = if items.len() <= self.inline_up_to {
            // A small batch is opened directly on this thread, returning `batch`
            // to `spare` immediately with zero `Arc`/`Mutex`/`OpenJob` setup.
            let mut opened: Vec<(bool, Vec<u8>)> =
                items.iter().map(|_| (false, self.take_plain())).collect();
            open_items(&batch, &sessions, &items, &mut opened);
            self.spare = Some(batch);
            OpenBatch::Inline {
                sessions,
                endpoints,
                now,
                snapshot,
                items,
                opened,
            }
        } else {
            let batch = Arc::new(batch);
            let sessions = Arc::new(sessions);
            let writer = self.line.writer.get().cloned();
            let mut jobs = Vec::with_capacity(items.len().div_ceil(self.job_items));
            if items.len() <= self.job_items {
                jobs.push(self.dispatch_job(
                    items,
                    Arc::clone(&batch),
                    Arc::clone(&sessions),
                    writer,
                ));
            } else {
                let mut items = items.into_iter().peekable();
                while items.peek().is_some() {
                    let job_items: Vec<OpenItem> = items.by_ref().take(self.job_items).collect();
                    jobs.push(self.dispatch_job(
                        job_items,
                        Arc::clone(&batch),
                        Arc::clone(&sessions),
                        writer.clone(),
                    ));
                }
            }
            OpenBatch::Pooled {
                batch,
                sessions,
                endpoints,
                now,
                snapshot,
                jobs,
                finished: 0,
            }
        };
        {
            let mut state = self.line.lock();
            state.in_flight.push_back(open_batch);
            self.line
                .in_flight_len
                .store(state.in_flight.len(), Ordering::Release);
        }
        // The writer marks itself idle before it looks at the line under the
        // same lock: it either sees this batch or is marked idle by now.
        if self.line.writer_idle.load(Ordering::SeqCst) {
            self.line.wake_writer();
        }
    }

    fn dispatch_job(
        &mut self,
        items: Vec<OpenItem>,
        batch: Arc<RecvBatch>,
        sessions: SessionTable,
        writer: Option<Thread>,
    ) -> Arc<OpenJob> {
        let opened = items.iter().map(|_| (false, self.take_plain())).collect();
        let job = Arc::new(OpenJob {
            input: Mutex::new(Some(OpenInput { batch, sessions })),
            items,
            opened: Mutex::new(opened),
            done: AtomicBool::new(false),
            wanted: AtomicBool::new(false),
            writer,
        });
        self.pool.submit(Task::Open(OpenTask(Arc::clone(&job))));
        job
    }

    /// Transport messages handed over so far.
    #[cfg(test)]
    pub(super) fn handed_over(&self) -> usize {
        self.handed_over
    }

    /// Plaintext buffers back from the writer and not handed out again yet.
    #[cfg(test)]
    pub(super) fn buffers_back(&self) -> usize {
        self.plains.len() + self.line.lock().plains.len()
    }

    /// Plaintext buffers made so far.
    #[cfg(test)]
    pub(super) fn buffers_made(&self) -> usize {
        self.buffers_made
    }

    /// Jobs of `job_items` messages, and batches of at most `inline_up_to`
    /// messages opened here: lets the tests send small batches to the pool.
    #[cfg(test)]
    pub(super) fn set_jobs(&mut self, job_items: usize, inline_up_to: usize) {
        self.job_items = job_items.max(1);
        self.inline_up_to = inline_up_to;
    }

    /// A buffer for the next message's plaintext: one the writer handed back,
    /// or a new one.
    fn take_plain(&mut self) -> Vec<u8> {
        if let Some(buf) = self.plains.pop() {
            self.plains_bytes = self.plains_bytes.saturating_sub(buf.capacity());
            buf
        } else {
            #[cfg(test)]
            {
                self.buffers_made += 1;
            }
            Vec::new()
        }
    }
}

impl Drop for RxReader {
    fn drop(&mut self) {
        self.line.close();
    }
}

/// The TUN writer's end of an [`RxLine`].
pub(super) struct RxWriter {
    pool: Arc<Pool>,
    line: Arc<RxLine>,
    /// The batch being finished, taken off the line.
    current: Option<OpenBatch>,
    /// Buffers of finished messages, handed back with their batch.
    plains: Vec<Vec<u8>>,
    gso: Coalescer,
}

impl RxWriter {
    pub(super) fn new(pool: Arc<Pool>, line: Arc<RxLine>) -> RxWriter {
        RxWriter {
            pool,
            line,
            current: None,
            plains: Vec::new(),
            gso: Coalescer::default(),
        }
    }

    /// Whether the socket thread is gone.
    pub(super) fn closed(&self) -> bool {
        self.line.closed.load(Ordering::Acquire)
    }

    /// Finishes, in order, every job that is opened already, and hands back
    /// each batch it gets through; whether it did anything.
    pub(super) fn finish_ready<S: Sink>(&mut self, sink: &mut S, io: RxIo<'_>) -> bool {
        let mut progressed = false;
        loop {
            if self.current.is_none() {
                let popped = {
                    let mut state = self.line.lock();
                    Self::push_free_plains(&mut self.plains, &mut state);
                    self.current = state.in_flight.pop_front();
                    self.line
                        .in_flight_len
                        .store(state.in_flight.len(), Ordering::SeqCst);
                    self.current.is_some()
                };
                if popped && self.line.reader_waiting.load(Ordering::SeqCst) {
                    if let Some(reader) = self.line.reader.get() {
                        reader.unpark();
                    }
                }
            }
            let Some(open) = self.current.as_mut() else {
                return progressed;
            };
            match open {
                OpenBatch::Inline { .. } => {
                    let Some(OpenBatch::Inline {
                        sessions,
                        endpoints,
                        now,
                        snapshot,
                        items,
                        opened,
                    }) = self.current.take()
                    else {
                        unreachable!();
                    };
                    finish_opened(
                        sink,
                        io,
                        &mut self.gso,
                        &mut self.plains,
                        &snapshot,
                        &sessions,
                        &endpoints,
                        now,
                        &items,
                        opened,
                    );
                    progressed = true;
                }
                OpenBatch::Pooled {
                    snapshot,
                    sessions,
                    endpoints,
                    now,
                    jobs,
                    finished,
                    ..
                } => {
                    while *finished < jobs.len() && jobs[*finished].done.load(Ordering::Acquire) {
                        let job = &jobs[*finished];
                        finish_job(
                            sink,
                            io,
                            &mut self.gso,
                            &mut self.plains,
                            snapshot,
                            sessions,
                            endpoints,
                            *now,
                            job,
                        );
                        *finished += 1;
                        progressed = true;
                    }
                    if *finished < jobs.len() {
                        return progressed;
                    }
                    self.give_back();
                    progressed = true;
                }
            }
        }
    }

    /// Opens a queued message while the oldest job is still being opened;
    /// whether there was one.
    pub(super) fn help(&self) -> bool {
        matches!(self.current, Some(OpenBatch::Pooled { .. })) && self.pool.run_one()
    }

    /// Before the writer sleeps: asks what it waits for to wake it, the oldest
    /// job or else the socket thread's next batch. `false` when that is there
    /// already, and there is no need to sleep.
    pub(super) fn ask_for_wake_up(&self) -> bool {
        match &self.current {
            Some(OpenBatch::Pooled { jobs, finished, .. }) => {
                let job = &jobs[*finished];
                job.wanted.store(true, Ordering::SeqCst);
                !job.done.load(Ordering::SeqCst)
            }
            Some(OpenBatch::Inline { .. }) => false,
            None => {
                self.line.writer_idle.store(true, Ordering::SeqCst);
                self.line.lock().in_flight.is_empty()
            }
        }
    }

    /// After the writer's sleep: batches handed over need not wake it again.
    pub(super) fn woke_up(&self) {
        self.line.writer_idle.store(false, Ordering::Relaxed);
    }

    /// Finishes everything handed over, waiting for jobs still being opened
    /// and opening queued ones meanwhile, until `deadline` at the latest: a job
    /// that never finishes must not hold the device's close up.
    pub(super) fn finish_all<S: Sink>(&mut self, sink: &mut S, io: RxIo<'_>, deadline: Instant) {
        loop {
            self.finish_ready(sink, io);
            if self.current.is_none() || Instant::now() >= deadline {
                return;
            }
            if !self.help() && self.ask_for_wake_up() {
                std::thread::park_timeout(RX_PARK_LIMIT);
            }
            self.woke_up();
        }
    }

    /// Writes out whatever run the coalescer holds.
    pub(super) fn flush_run<S: Sink>(&mut self, sink: &mut S, io: RxIo<'_>) {
        flush_gso(sink, io, &mut self.gso);
    }

    fn push_free_plains(plains: &mut Vec<Vec<u8>>, state: &mut LineState) {
        if plains.is_empty() {
            return;
        }
        for mut plain in plains.drain(..) {
            let cap = plain.capacity();
            if state.plains.len() < PLAINS_KEPT
                && cap <= PLAIN_KEPT_CAPACITY
                && state.plains_bytes.saturating_add(cap) <= PLAINS_KEPT_BYTES
            {
                plain.clear();
                state.plains_bytes += cap;
                state.plains.push(plain);
            }
        }
    }

    /// Hands the finished batch and the buffers of its messages back to the
    /// socket thread.
    fn give_back(&mut self) {
        let Some(OpenBatch::Pooled { batch, jobs, .. }) = self.current.take() else {
            return;
        };
        drop(jobs);
        // Every job let go of the batch before reporting done.
        let batch = Arc::try_unwrap(batch).ok();
        let mut state = self.line.lock();
        let had_free = batch.is_some();
        if let Some(batch) = batch {
            state.free.push(batch);
        }
        Self::push_free_plains(&mut self.plains, &mut state);
        drop(state);
        if had_free && self.line.reader_waiting.load(Ordering::SeqCst) {
            if let Some(reader) = self.line.reader.get() {
                reader.unpark();
            }
        }
    }
}

/// Unmasks and classifies one packet within a slot for [`recv_pipelined`],
/// optionally reusing a precomputed 64-byte header-protection keystream.
#[allow(clippy::too_many_arguments)]
fn process_pipelined_packet<S: Sink>(
    sink: &mut S,
    snapshot: &mut Arc<Snapshot>,
    logger: Logger,
    packet: &mut [u8],
    at: usize,
    precomputed_ks: Option<&[u8; 64]>,
    sessions: &mut Vec<SessionEntry>,
    endpoint: &Endpoint,
    endpoint_idx: u16,
    slot_idx: u16,
    now: Instant,
    expire: &mut Duration,
    items: &mut Vec<OpenItem>,
) {
    match unmask_with_ks(sink, snapshot, logger, packet, precomputed_ks) {
        Some(Datagram::Transport(offset)) => {
            let message = &packet[offset..];
            let Some((receiver, counter)) = parse_transport_header(message) else {
                return;
            };
            let session_idx =
                if let Some(pos) = sessions.iter().rposition(|s| s.receiver == receiver) {
                    if now.saturating_duration_since(sessions[pos].keypair.created()) >= *expire {
                        return;
                    }
                    pos
                } else {
                    let prev_ptr = Arc::as_ptr(snapshot);
                    let Some(entry) = resolve_session(sink, snapshot, receiver, now) else {
                        return;
                    };
                    if Arc::as_ptr(snapshot) != prev_ptr {
                        *expire = snapshot.params().keychain_expire_time();
                    }
                    sessions.push(entry);
                    sessions.len() - 1
                };
            items.push(OpenItem {
                counter,
                content_start: (at + offset + MESSAGE_TRANSPORT_OFFSET_CONTENT) as u32,
                content_len: (packet.len() - offset - MESSAGE_TRANSPORT_OFFSET_CONTENT) as u32,
                session: session_idx as u32,
                endpoint: endpoint_idx,
                slot: slot_idx,
            });
        }
        Some(Datagram::Handshake(msg_type, range)) => {
            sink.handshake_message(
                msg_type,
                &packet[range],
                packet.len(),
                endpoint.clone(),
                now,
            );
        }
        None => {}
    }
}

/// Processes one slot's payload (single datagram or GRO coalesced run) for
/// [`recv_pipelined`], using 4-way batched `hdrprot` when `>= 4` full packets
/// remain and header protection is enabled.
#[allow(clippy::too_many_arguments)]
fn process_pipelined_slot<S: Sink>(
    sink: &mut S,
    snapshot: &mut Arc<Snapshot>,
    logger: Logger,
    payload: &mut [u8],
    segment: usize,
    sessions: &mut Vec<SessionEntry>,
    endpoint: &Endpoint,
    endpoint_idx: u16,
    slot_idx: u16,
    now: Instant,
    expire: &mut Duration,
    items: &mut Vec<OpenItem>,
) {
    // A coalesced receive holds consecutive datagrams of one sender,
    // each `segment` bytes but the last.
    let step = if segment == 0 || segment >= payload.len() {
        payload.len().max(1)
    } else {
        segment
    };
    let min_pkt = hdrprot::HEADER_CIPHER_NONCE_SIZE.max(MESSAGE_KEEPALIVE_SIZE);
    let mut start = 0usize;

    if !snapshot.params().header_protection_key.is_zero()
        && step >= min_pkt
        && payload.len() / step >= 4
    {
        let mut ks_batch = crate::util::ZeroizeGuard::new([[0u8; 64]; 4]);
        while (payload.len() - start) / step >= 4 {
            let batch_hp_key = snapshot.params().header_protection_key;
            if batch_hp_key.is_zero() {
                break;
            }
            let salts: [&[u8; hdrprot::HEADER_CIPHER_NONCE_SIZE]; 4] = [
                payload[start..start + hdrprot::HEADER_CIPHER_NONCE_SIZE]
                    .try_into()
                    .unwrap(),
                payload[start + step..start + step + hdrprot::HEADER_CIPHER_NONCE_SIZE]
                    .try_into()
                    .unwrap(),
                payload[start + 2 * step..start + 2 * step + hdrprot::HEADER_CIPHER_NONCE_SIZE]
                    .try_into()
                    .unwrap(),
                payload[start + 3 * step..start + 3 * step + hdrprot::HEADER_CIPHER_NONCE_SIZE]
                    .try_into()
                    .unwrap(),
            ];
            hdrprot::fill_keystream_x4(&batch_hp_key, salts, &mut ks_batch);
            for j in 0..4 {
                let at = start;
                let packet = &mut payload[at..at + step];
                start += step;
                let precomputed = (snapshot.params().header_protection_key == batch_hp_key)
                    .then_some(&ks_batch[j]);
                process_pipelined_packet(
                    sink,
                    snapshot,
                    logger,
                    packet,
                    at,
                    precomputed,
                    sessions,
                    endpoint,
                    endpoint_idx,
                    slot_idx,
                    now,
                    expire,
                    items,
                );
            }
        }
    }

    for packet in payload[start..].chunks_mut(step) {
        let at = start;
        start += packet.len();
        process_pipelined_packet(
            sink,
            snapshot,
            logger,
            packet,
            at,
            None,
            sessions,
            endpoint,
            endpoint_idx,
            slot_idx,
            now,
            expire,
            items,
        );
    }
}

#[inline]
fn intern_endpoint(endpoints: &mut Vec<Endpoint>, endpoint: Endpoint) -> u16 {
    if endpoints.last() == Some(&endpoint) {
        (endpoints.len() - 1) as u16
    } else if let Some(pos) = endpoints.iter().rposition(|ep| ep == &endpoint) {
        pos as u16
    } else {
        endpoints.push(endpoint);
        (endpoints.len() - 1) as u16
    }
}

/// Processes all `count` received slots of `batch` for [`recv_pipelined`],
/// batching 4-way header-protection keystream derivation across consecutive
/// slots (covering variable-length AWG packets that UDP GRO cannot coalesce)
/// as well as within multi-packet GRO slots.
#[allow(clippy::too_many_arguments)]
fn process_pipelined_batch<S: Sink>(
    sink: &mut S,
    snapshot: &mut Arc<Snapshot>,
    logger: Logger,
    batch: &mut RecvBatch,
    count: usize,
    sessions: &mut Vec<SessionEntry>,
    endpoints: &mut Vec<Endpoint>,
    now: Instant,
    expire: &mut Duration,
    items: &mut Vec<OpenItem>,
) {
    let min_pkt = hdrprot::HEADER_CIPHER_NONCE_SIZE.max(MESSAGE_KEEPALIVE_SIZE);
    let mut ks_batch = crate::util::ZeroizeGuard::new([[0u8; 64]; 4]);
    let mut index = 0usize;

    while index + 4 <= count {
        let batch_hp_key = snapshot.params().header_protection_key;
        if batch_hp_key.is_zero() {
            break;
        }
        let salts = (|| -> Option<[&[u8; hdrprot::HEADER_CIPHER_NONCE_SIZE]; 4]> {
            let p0 = batch.payload(index).filter(|p| p.len() >= min_pkt)?;
            let p1 = batch.payload(index + 1).filter(|p| p.len() >= min_pkt)?;
            let p2 = batch.payload(index + 2).filter(|p| p.len() >= min_pkt)?;
            let p3 = batch.payload(index + 3).filter(|p| p.len() >= min_pkt)?;
            Some([
                p0[..hdrprot::HEADER_CIPHER_NONCE_SIZE].try_into().unwrap(),
                p1[..hdrprot::HEADER_CIPHER_NONCE_SIZE].try_into().unwrap(),
                p2[..hdrprot::HEADER_CIPHER_NONCE_SIZE].try_into().unwrap(),
                p3[..hdrprot::HEADER_CIPHER_NONCE_SIZE].try_into().unwrap(),
            ])
        })();
        let Some(salts) = salts else {
            if let Some((payload, endpoint, segment)) = batch.slot_mut_with_segment(index) {
                let endpoint_idx = intern_endpoint(endpoints, endpoint);
                process_pipelined_slot(
                    sink,
                    snapshot,
                    logger,
                    payload,
                    segment,
                    sessions,
                    &endpoints[endpoint_idx as usize],
                    endpoint_idx,
                    index as u16,
                    now,
                    expire,
                    items,
                );
            }
            index += 1;
            continue;
        };

        hdrprot::fill_keystream_x4(&batch_hp_key, salts, &mut ks_batch);
        for j in 0..4 {
            let slot_idx = index + j;
            let Some((payload, endpoint, segment)) = batch.slot_mut_with_segment(slot_idx) else {
                continue;
            };
            let endpoint_idx = intern_endpoint(endpoints, endpoint);
            if segment == 0 || segment >= payload.len() {
                let precomputed = (snapshot.params().header_protection_key == batch_hp_key)
                    .then_some(&ks_batch[j]);
                process_pipelined_packet(
                    sink,
                    snapshot,
                    logger,
                    payload,
                    0,
                    precomputed,
                    sessions,
                    &endpoints[endpoint_idx as usize],
                    endpoint_idx,
                    slot_idx as u16,
                    now,
                    expire,
                    items,
                );
            } else {
                process_pipelined_slot(
                    sink,
                    snapshot,
                    logger,
                    payload,
                    segment,
                    sessions,
                    &endpoints[endpoint_idx as usize],
                    endpoint_idx,
                    slot_idx as u16,
                    now,
                    expire,
                    items,
                );
            }
        }
        index += 4;
    }

    for slot_idx in index..count {
        // A slot the kernel filled with an address family this build
        // cannot represent is dropped, as it would be inline.
        let Some((payload, endpoint, segment)) = batch.slot_mut_with_segment(slot_idx) else {
            continue;
        };
        let endpoint_idx = intern_endpoint(endpoints, endpoint);
        process_pipelined_slot(
            sink,
            snapshot,
            logger,
            payload,
            segment,
            sessions,
            &endpoints[endpoint_idx as usize],
            endpoint_idx,
            slot_idx as u16,
            now,
            expire,
            items,
        );
    }
}

/// [`recv_batched`] for the socket thread: the same drain of up to
/// [`UDP_RECV_BATCH`] datagrams, with the transport messages of each batch
/// handed to the crypto pool and the batch to the TUN writer. Handshake
/// messages go to the control plane as they are found.
pub(super) fn recv_pipelined<S: Sink>(
    sink: &mut S,
    reader: &mut RxReader,
    bind: &UdpBind,
    logger: Logger,
    family: IpFamily,
) {
    let mut snapshot = sink.current_snapshot();
    for _ in 0..UDP_RECV_BATCH.div_ceil(RECV_BATCH) {
        let Some(mut batch) = reader.take_batch(sink) else {
            return;
        };
        let slots = batch.len();
        let count = match bind.recv_batch(family, &mut batch) {
            Ok(count) => {
                sink.receive_ok(family);
                if count > 0 {
                    count
                } else {
                    reader.spare = Some(batch);
                    break;
                }
            }
            Err(err) => {
                reader.spare = Some(batch);
                if !matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) {
                    logger.verbosef(format_args!(
                        "Failed to receive {} packet: {err}",
                        if matches!(family, IpFamily::V4) {
                            "v4"
                        } else {
                            "v6"
                        }
                    ));
                    sink.receive_failed(family, classify_recv_error(&err));
                }
                break;
            }
        };
        let now = Instant::now();
        let mut items = Vec::with_capacity(count);
        let mut sessions: Vec<SessionEntry> = Vec::with_capacity(1);
        let mut endpoints: Vec<Endpoint> = Vec::with_capacity(1);
        let mut expire = snapshot.params().keychain_expire_time();
        process_pipelined_batch(
            sink,
            &mut snapshot,
            logger,
            &mut batch,
            count,
            &mut sessions,
            &mut endpoints,
            now,
            &mut expire,
            &mut items,
        );
        reader.submit(
            batch,
            items,
            sessions,
            endpoints,
            now,
            Arc::clone(&snapshot),
        );
        // A short batch means the socket queue is empty.
        if sink.closing() || count < slots {
            break;
        }
    }
}

impl Device {
    /// Runs `f` with `self.udp_batch` and `self.rx_scratch`, restoring both
    /// unconditionally even if `f` unwinds.
    fn with_recv_batch<F>(&mut self, f: F)
    where
        F: FnOnce(&mut Self, &mut RecvBatch, &mut RxScratch),
    {
        let Some(mut batch) = self.udp_batch.take() else {
            return;
        };
        let mut scratch = std::mem::take(&mut self.rx_scratch);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            f(self, &mut batch, &mut scratch);
        }));
        scratch.gso.clear();
        self.rx_scratch = scratch;
        self.udp_batch = Some(batch);
        if let Err(payload) = result {
            std::panic::resume_unwind(payload);
        }
    }

    /// Drains one UDP fd (`RoutineReceiveIncoming`, `receive.go:75`).
    pub fn recv_from_bind(&mut self, family: IpFamily) {
        // The per-packet path holds its own handles, so the device stays free to
        // act as its control plane (`Sink`) for the whole drain.
        let Some(bind) = self.bind.clone() else {
            return;
        };
        let tun = self.tun.clone();
        let io = RxIo {
            tun: tun.as_deref(),
            logger: self.logger,
            wait_on_tun_wouldblock: false,
        };
        // The handshake messages of one drain are the inline path's backlog
        // (see `Sink::handshake_message` for `Device`).
        self.handshake_backlog = 0;
        self.with_recv_batch(|dev, batch, scratch| {
            recv_batched(dev, &bind, io, family, batch, scratch);
            // One coalescer for the whole drain: a run may span several `recvmmsg`
            // rounds, and it is flushed once the socket runs dry.
            flush_gso(dev, io, &mut scratch.gso);
        });
    }

    /// Dispatches one received datagram (`receive.go:136-263`).
    pub fn handle_udp_packet(&mut self, packet: &[u8], endpoint: Endpoint, now: Instant) {
        // The in-place path needs to own its bytes. Callers that only have a
        // borrow (the IPC event queue, tests) pay one copy here; the data path
        // goes straight to `handle_udp_packet_in_place`.
        let mut owned = packet.to_vec();
        self.handle_udp_packet_in_place(&mut owned, endpoint, now);
    }

    /// [`Device::handle_udp_packet`] without the copy: the obfuscated header is
    /// un-masked where the datagram already sits.
    pub fn handle_udp_packet_in_place(
        &mut self,
        packet: &mut [u8],
        endpoint: Endpoint,
        now: Instant,
    ) {
        let tun = self.tun.clone();
        let io = RxIo {
            tun: tun.as_deref(),
            logger: self.logger,
            wait_on_tun_wouldblock: false,
        };
        let mut scratch = std::mem::take(&mut self.rx_scratch);
        let mut snapshot = self.snapshot();
        let mut cached = None;
        // A lone datagram is a drain of its own.
        self.handshake_backlog = 0;
        handle_datagram(
            self,
            &mut snapshot,
            &mut cached,
            io,
            packet,
            endpoint,
            now,
            &mut scratch,
        );
        // A lone datagram has nothing to coalesce with, so the run is flushed
        // immediately; only the batch path keeps one open across packets.
        flush_gso(self, io, &mut scratch.gso);
        self.rx_scratch = scratch;
    }

    /// Handles a handshake initiation (`receive.go:361-428`).
    pub(super) fn handle_initiation(
        &mut self,
        packet: &[u8],
        wire_len: usize,
        endpoint: Endpoint,
        now: Instant,
    ) {
        let Ok(msg) = MessageInitiation::from_bytes(packet) else {
            self.logger
                .errorf(format_args!("Failed to decode initiation message"));
            return;
        };
        if !self.check_handshake_macs(packet, wire_len, &endpoint, now) {
            return;
        }
        let logger = self.logger;
        let invalid = || {
            logger.verbosef(format_args!(
                "Received invalid initiation message from {}",
                endpoint.to_socket_addr()
            ))
        };

        // Identify the peer and prepare the Noise transcript in a single X25519
        // scalar multiplication using the cached device public key, then finish
        // per-peer consumption with zero additional X25519 operations.
        let Ok(prepared) =
            super::noise::prepare_initiation(&self.private_key, &self.public_key, &msg)
        else {
            invalid();
            return;
        };
        let peer_static = prepared.peer_static();
        if !self
            .peers
            .get(&peer_static)
            .is_some_and(|peer| peer.is_running())
        {
            invalid();
            return;
        }

        let consumed = {
            let Some(peer) = self.peers.get(&peer_static) else {
                invalid();
                return;
            };
            peer.ensure_static_static(&self.private_key);
            peer.handshake_mut()
                .consume_initiation_prepared(&prepared, &msg, now)
        };
        if let Err(err) = consumed {
            // The two rejections `ConsumeMessageInitiation` names itself
            // (`noise-protocol.go:322-329`).
            let name = super::peer::PeerName(&peer_static);
            match err {
                super::noise::HandshakeError::Replay(timestamp) => logger.verbosef(format_args!(
                    "{name} - ConsumeMessageInitiation: handshake replay @ {timestamp}"
                )),
                super::noise::HandshakeError::Flood => logger.verbosef(format_args!(
                    "{name} - ConsumeMessageInitiation: handshake flood"
                )),
                _ => {}
            }
            invalid();
            return;
        }

        self.timers_any_authenticated_packet_traversal(&peer_static, now);
        self.timers_any_authenticated_packet_received(&peer_static);
        if let Some(peer) = self.peers.get(&peer_static) {
            peer.set_endpoint(endpoint);
            peer.add_rx_bytes(packet.len() as u64);
        }
        logger.verbosef(format_args!(
            "{} - Received handshake initiation",
            super::peer::PeerName(&peer_static)
        ));
        self.send_handshake_response(&peer_static);
    }

    /// Handles a handshake response (`receive.go:430-476`).
    pub(super) fn handle_response(
        &mut self,
        packet: &[u8],
        wire_len: usize,
        endpoint: Endpoint,
        now: Instant,
    ) {
        let Ok(msg) = MessageResponse::from_bytes(packet) else {
            self.logger
                .errorf(format_args!("Failed to decode response message"));
            return;
        };
        if !self.check_handshake_macs(packet, wire_len, &endpoint, now) {
            return;
        }
        let logger = self.logger;
        let invalid = || {
            logger.verbosef(format_args!(
                "Received invalid response message from {}",
                endpoint.to_socket_addr()
            ))
        };

        let Some(entry) = self.index_table.lookup(msg.receiver).copied() else {
            invalid();
            return;
        };
        if entry.kind != IndexKind::Handshake {
            invalid();
            return;
        }
        let peer_key = entry.peer;

        let consumed = {
            let Some(peer) = self.peers.get(&peer_key) else {
                invalid();
                return;
            };
            peer.handshake_mut()
                .consume_response(&self.private_key, &msg)
                .is_ok()
        };
        if !consumed {
            invalid();
            return;
        }

        if let Some(peer) = self.peers.get(&peer_key) {
            peer.set_endpoint(endpoint);
            peer.add_rx_bytes(packet.len() as u64);
        }
        logger.verbosef(format_args!(
            "{} - Received handshake response",
            super::peer::PeerName(&peer_key)
        ));
        self.timers_any_authenticated_packet_traversal(&peer_key, now);
        self.timers_any_authenticated_packet_received(&peer_key);

        if self.begin_symmetric_session(&peer_key).is_none() {
            return;
        }
        self.timers_session_derived(&peer_key, now);
        self.timers_handshake_complete(&peer_key, unix_now_nanos());
        self.send_keepalive(&peer_key);
    }

    /// Handles a cookie reply (`receive.go:325-359`).
    pub(super) fn handle_cookie_reply(&mut self, packet: &[u8], endpoint: Endpoint, now: Instant) {
        let Ok(msg) = MessageCookieReply::from_bytes(packet) else {
            self.logger
                .verbosef(format_args!("Failed to decode cookie reply"));
            return;
        };
        let Some(entry) = self.index_table.lookup(msg.receiver).copied() else {
            return;
        };
        let Some(peer) = self.peers.get(&entry.peer).filter(|p| p.is_running()) else {
            return;
        };
        // Keep the pending slot stable through verification. A worker can
        // otherwise promote the incoming pair while the reply is processed.
        let pairs = peer.keypairs();
        let mut generator = peer.cookie_generator();
        match (entry.kind, generator.pending_response()) {
            (IndexKind::Handshake, None) => {}
            (IndexKind::Keypair, Some((index, destination))) => {
                // A responder has derived its session before sending the
                // response. Only that unconfirmed response remains eligible.
                let lifetime = self
                    .params
                    .keychain_expire_time()
                    .min(super::cookie::COOKIE_REFRESH_TIME);
                if index != msg.receiver
                    || destination != endpoint.to_socket_addr()
                    || !pairs.incoming().is_some_and(|pair| {
                        pair.local_index() == index
                            && !pair.is_initiator()
                            && !pair.is_expired_for_sending(lifetime, now)
                    })
                {
                    return;
                }
            }
            _ => return,
        }
        self.logger.verbosef(format_args!(
            "Receiving cookie response from {}",
            endpoint.to_socket_addr()
        ));
        if !generator.consume_reply(&msg, now) {
            self.logger
                .verbosef(format_args!("Could not decrypt invalid cookie response"));
        }
    }

    /// MAC1/MAC2 checks and cookie reply for handshake initiation/response
    /// (`receive.go:361-392`). Returns `false` when the message must be
    /// dropped (and may have already triggered a cookie reply).
    fn check_handshake_macs(
        &mut self,
        packet: &[u8],
        wire_len: usize,
        endpoint: &Endpoint,
        now: Instant,
    ) -> bool {
        if !self.cookie_checker.check_mac1(packet) {
            self.logger
                .verbosef(format_args!("Received packet with invalid mac1"));
            return false;
        }
        if self.is_under_load(now) {
            if !self.params.disable_cookies {
                let src = endpoint.dst_to_bytes();
                if !self.cookie_checker.check_mac2(packet, &src, now) {
                    self.send_handshake_cookie_bounded(packet, wire_len, endpoint, now);
                    return false;
                }
            }
            if !self.ratelimiter.allow(endpoint.to_socket_addr().ip(), now) {
                return false;
            }
        }
        true
    }

    /// `Peer.keepKeyFreshReceiving` (`receive.go:58`).
    pub(super) fn keep_key_fresh_receiving(&mut self, peer_key: &PublicKey) {
        let now = Instant::now();
        let initiate = match self.peers.get(peer_key) {
            Some(peer) => {
                if peer.sent_last_minute_handshake() {
                    return;
                }
                match peer.keypairs().current() {
                    Some(keypair) => {
                        keypair.is_initiator()
                            && now.saturating_duration_since(keypair.created())
                                > self.params.key_refresh_timeout_receiving()
                    }
                    None => false,
                }
            }
            None => return,
        };
        if initiate {
            if let Some(peer) = self.peers.get(peer_key) {
                peer.set_sent_last_minute_handshake(true);
            }
            self.send_handshake_initiation(peer_key, false);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{HeaderCipherKey, TAG_SIZE};

    const KEY_BYTES: [u8; 32] = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e,
        0x1f, 0x20,
    ];

    fn key() -> HeaderCipherKey {
        HeaderCipherKey::from_bytes(KEY_BYTES)
    }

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
        p.header_protection_key = key();
        p
    }

    /// Builds `[S pad][message with Type=H value][trailer]` and applies
    /// whole-message header protection, exactly like the send path.
    fn protected_packet(
        params: &AwgParams,
        h_type: u32,
        message_size: usize,
        trailer_len: usize,
    ) -> Vec<u8> {
        let pad = params.s1 as usize;
        let mut buf = vec![0xAAu8; pad + message_size + trailer_len];
        buf[pad..pad + 4].copy_from_slice(&h_type.to_le_bytes());
        if !params.header_protection_key.is_zero() {
            let (pad_slice, rest) = buf.split_at_mut(pad);
            hdrprot::apply_with_pad(
                &params.header_protection_key,
                pad_slice,
                &mut rest[..message_size],
            );
        }
        buf
    }

    fn type_hash(params: &AwgParams, packet: &[u8]) -> [u8; 4] {
        let mut hash = [0u8; 4];
        if !params.header_protection_key.is_zero() {
            hdrprot::apply_with_pad(&params.header_protection_key, packet, &mut hash);
        }
        hash
    }

    #[test]
    fn ip_src_and_len_parses_valid_ipv6() {
        let src = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
        let dst = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
        let payload_len = 24usize;
        let mut pkt = vec![0u8; IPV6_HEADER_LEN + payload_len];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
        pkt[6] = 17;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        assert_eq!(
            ip_src_and_len(&pkt),
            Some((IpAddr::V6(src), IPV6_HEADER_LEN + payload_len))
        );

        // Trailing transport padding beyond 40 + payload_len still reports the IP length.
        pkt.extend_from_slice(&[0u8; 16]);
        assert_eq!(
            ip_src_and_len(&pkt),
            Some((IpAddr::V6(src), IPV6_HEADER_LEN + payload_len))
        );
    }

    #[test]
    fn ip_src_and_len_rejects_truncated_ipv6() {
        let mut truncated = vec![0u8; IPV6_HEADER_LEN - 1];
        truncated[0] = 0x60;
        assert_eq!(ip_src_and_len(&truncated), None);
        assert_eq!(ip_src_and_len(&[0x60]), None);
    }

    #[test]
    fn ip_src_and_len_rejects_ipv6_payload_overflow() {
        let mut pkt = vec![0u8; IPV6_HEADER_LEN];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&1u16.to_be_bytes());
        assert_eq!(ip_src_and_len(&pkt), None);

        let mut pkt_with_room = vec![0u8; IPV6_HEADER_LEN + 10];
        pkt_with_room[0] = 0x60;
        pkt_with_room[4..6].copy_from_slice(&11u16.to_be_bytes());
        assert_eq!(ip_src_and_len(&pkt_with_room), None);
    }

    #[test]
    fn ip_src_and_len_rejects_unknown_ip_version() {
        assert_eq!(ip_src_and_len(&[]), None);
        let mut v5 = vec![0u8; IPV6_HEADER_LEN];
        v5[0] = 0x50;
        assert_eq!(ip_src_and_len(&v5), None);
        let mut v0 = vec![0u8; IPV6_HEADER_LEN];
        v0[0] = 0x05;
        assert_eq!(ip_src_and_len(&v0), None);
    }

    #[test]
    fn determine_standard_plain_wireguard() {
        let params = AwgParams::default();
        for (msg_size, msg_type, ty) in [
            (MESSAGE_INITIATION_SIZE, MESSAGE_INITIATION_TYPE, 1u32),
            (MESSAGE_RESPONSE_SIZE, MESSAGE_RESPONSE_TYPE, 2),
            (MESSAGE_COOKIE_REPLY_SIZE, MESSAGE_COOKIE_REPLY_TYPE, 3),
            (MESSAGE_TRANSPORT_SIZE, MESSAGE_TRANSPORT_TYPE, 4),
        ] {
            let mut packet = vec![0u8; msg_size];
            packet[..4].copy_from_slice(&ty.to_le_bytes());
            assert_eq!(
                determine_packet_type_and_padding(&params, &packet, &[0u8; 4]),
                (msg_size, msg_type, 0),
                "type {ty}"
            );
        }
        // Wrong length is rejected for handshake kinds.
        let wrong = vec![0u8; MESSAGE_INITIATION_SIZE + 1];
        assert_eq!(
            determine_packet_type_and_padding(&params, &wrong, &[0u8; 4]).1,
            MESSAGE_UNKNOWN_TYPE
        );
    }

    #[test]
    fn determine_respects_s_padding() {
        let mut params = AwgParams::default();
        params.header_protection_key = HeaderCipherKey::from_bytes([0u8; 32]);
        params.s1 = 16;
        params.h1 = UintRange::from_u32(100, 200);
        let mut packet = vec![0u8; 16 + MESSAGE_INITIATION_SIZE];
        packet[16..20].copy_from_slice(&150u32.to_le_bytes());
        assert_eq!(
            determine_packet_type_and_padding(&params, &packet, &[0u8; 4]),
            (MESSAGE_INITIATION_SIZE, MESSAGE_INITIATION_TYPE, 16)
        );
    }

    #[test]
    fn determine_round_trips_header_protection() {
        let params = awg_params();
        let packet = protected_packet(&params, 150, MESSAGE_INITIATION_SIZE, 0);
        let hash = type_hash(&params, &packet);
        assert_eq!(
            determine_packet_type_and_padding(&params, &packet, &hash),
            (MESSAGE_INITIATION_SIZE, MESSAGE_INITIATION_TYPE, 16)
        );

        // The same round-trip for every kind and its own size/S.
        let cases = [
            (
                150u32,
                MESSAGE_INITIATION_SIZE,
                MESSAGE_INITIATION_TYPE,
                params.s1,
            ),
            (350, MESSAGE_RESPONSE_SIZE, MESSAGE_RESPONSE_TYPE, params.s2),
            (
                550,
                MESSAGE_COOKIE_REPLY_SIZE,
                MESSAGE_COOKIE_REPLY_TYPE,
                params.s3,
            ),
            (
                750,
                MESSAGE_TRANSPORT_SIZE,
                MESSAGE_TRANSPORT_TYPE,
                params.s4,
            ),
        ];
        for (ty, size, kind, _s) in cases {
            let packet = protected_packet(&params, ty, size, 0);
            let hash = type_hash(&params, &packet);
            let got = determine_packet_type_and_padding(&params, &packet, &hash);
            assert_eq!(got.1, kind, "type {ty}");
            assert_eq!(got.0, size, "type {ty}");
        }
    }

    #[test]
    fn determine_random_trailers_allows_oversize_handshake() {
        let mut params = awg_params();
        params.random_trailers = true;
        let packet = protected_packet(&params, 150, MESSAGE_INITIATION_SIZE, 7);
        let hash = type_hash(&params, &packet);
        assert_eq!(
            determine_packet_type_and_padding(&params, &packet, &hash),
            (MESSAGE_INITIATION_SIZE, MESSAGE_INITIATION_TYPE, 16)
        );

        // Without the flag the oversize handshake is not matched.
        let mut strict = awg_params();
        strict.random_trailers = false;
        let hash = type_hash(&strict, &packet);
        assert_eq!(
            determine_packet_type_and_padding(&strict, &packet, &hash).1,
            MESSAGE_UNKNOWN_TYPE
        );
    }

    #[test]
    fn determine_transport_accepts_any_larger_size() {
        let mut params = awg_params();
        params.random_trailers = false;
        // Transport is allowed to exceed `S4 + MessageTransportSize` even with
        // random trailers off.
        let mut packet = protected_packet(&params, 750, MESSAGE_TRANSPORT_SIZE + 100, 0);
        let hash = type_hash(&params, &packet);
        assert_eq!(
            determine_packet_type_and_padding(&params, &packet, &hash),
            (MESSAGE_TRANSPORT_SIZE, MESSAGE_TRANSPORT_TYPE, 16)
        );
        // Sanity: it is exactly S4 + 32 + 100.
        assert_eq!(packet.len(), 16 + MESSAGE_TRANSPORT_SIZE + 100);
        packet.truncate(16 + MESSAGE_TRANSPORT_SIZE);
    }

    #[test]
    fn determine_rejects_short_packet() {
        let params = awg_params();
        assert_eq!(
            determine_packet_type_and_padding(&params, &[0u8; 8], &[0u8; 4]).1,
            MESSAGE_UNKNOWN_TYPE
        );
    }

    /// Fills `buf` with pseudo-random bytes, a pure function of `seed`, so
    /// that a failure reproduces exactly.
    fn fill(seed: u64, buf: &mut [u8]) {
        let mut x = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        for byte in buf {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *byte = (x >> 33) as u8;
        }
    }

    /// Stands in for the mask header protection lays on `Type`: like the
    /// start of ChaCha20's keystream under a fixed key, four pseudo-random
    /// bytes that depend on the 12-byte nonce the datagram starts with. The
    /// classifier gets the mask as `type_hash` and never computes it, and the
    /// tests above run the real cipher (`type_hash`). Here it would be drawn
    /// twice for each of some 700 000 datagrams, which in an unoptimized build
    /// took nearly all of these tests' time.
    fn type_mask(packet: &[u8]) -> [u8; 4] {
        let low = u64::from_le_bytes(packet[..8].try_into().unwrap());
        let high = u64::from(u32::from_le_bytes(packet[8..12].try_into().unwrap()));
        // SplitMix64's finalizer, so that every nonce bit reaches every mask bit.
        let mut x = low ^ (high << 32);
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((x ^ (x >> 31)) as u32).to_le_bytes()
    }

    /// A datagram of `len` bytes whose `Type` at offset `pad` is drawn from
    /// `header` and masked with [`type_mask`], as header protection masks it
    /// on the wire. The bytes any other kind's test reads are pseudo-random,
    /// as ciphertext and the random pad are there. Only the head is drawn, up
    /// to the `Type` field at the largest of S1-S4, past which the classifier
    /// reads nothing; the rest stays zero.
    fn datagram(params: &AwgParams, pad: u32, header: UintRange, len: usize, seed: u64) -> Vec<u8> {
        let pad = pad as usize;
        let width = u64::from(header.hi() - header.lo()) + 1;
        let h_type = header.lo() + (seed % width) as u32;
        let head = params.s1.max(params.s2).max(params.s3).max(params.s4) as usize + 4;
        let mut buf = vec![0u8; len];
        fill(seed, &mut buf[..head.min(len)]);
        let masked = h_type ^ u32::from_le_bytes(type_mask(&buf));
        buf[pad..pad + 4].copy_from_slice(&masked.to_le_bytes());
        buf
    }

    fn classify(params: &AwgParams, packet: &[u8]) -> (usize, u32, u32) {
        determine_packet_type_and_padding(params, packet, &type_mask(packet))
    }

    /// Issue #186's H1-H3, taken there from a production interface (16.1 %
    /// of the 32-bit space together). The issue gives no H4 or S1-S4: H4 is 50
    /// million wide past H3, S1-S4 are PR #183's.
    fn issue_186_params(random_trailers: bool) -> AwgParams {
        let mut p = AwgParams::default();
        p.h1 = UintRange::from_u32(405_138_553, 456_138_212);
        p.h2 = UintRange::from_u32(680_931_238, 1_038_459_501);
        p.h3 = UintRange::from_u32(1_114_423_399, 1_432_068_193);
        p.h4 = UintRange::from_u32(1_500_000_000, 1_549_999_999);
        p.s1 = 49;
        p.s2 = 57;
        p.s3 = 37;
        p.s4 = 27;
        p.random_trailers = random_trailers;
        p.header_protection_key = key();
        p
    }

    /// PR #183's values: every range 50 million wide, the width Amnezia's
    /// config generator emits, and S1-S4 all different.
    fn pr_183_params(random_trailers: bool) -> AwgParams {
        let range = |lo: u32| UintRange::from_u32(lo, lo + 50_000_000);
        let mut p = issue_186_params(random_trailers);
        p.h1 = range(205_127_846);
        p.h2 = range(592_243_917);
        p.h3 = range(1_526_611_121);
        p.h4 = range(1_669_322_812);
        p
    }

    /// The three handshake kinds: padding, message size, header, type.
    fn handshake_kinds(params: &AwgParams) -> [(u32, usize, UintRange, u32); 3] {
        [
            (
                params.s1,
                MESSAGE_INITIATION_SIZE,
                params.h1,
                MESSAGE_INITIATION_TYPE,
            ),
            (
                params.s2,
                MESSAGE_RESPONSE_SIZE,
                params.h2,
                MESSAGE_RESPONSE_TYPE,
            ),
            (
                params.s3,
                MESSAGE_COOKIE_REPLY_SIZE,
                params.h3,
                MESSAGE_COOKIE_REPLY_TYPE,
            ),
        ]
    }

    /// Transport datagrams of `n` sizes from the smallest up to a full 1420
    /// MTU packet that come back as anything but transport. A datagram exactly
    /// as long as a padded handshake is left out: there the handshake's exact
    /// test keeps priority, by design.
    fn misclassified_transport(params: &AwgParams, n: u64) -> u64 {
        let exact: Vec<usize> = handshake_kinds(params)
            .iter()
            .map(|&(pad, size, _, _)| pad as usize + size)
            .collect();
        let transport = (MESSAGE_TRANSPORT_SIZE, MESSAGE_TRANSPORT_TYPE, params.s4);
        let smallest = params.s4 as usize + MESSAGE_TRANSPORT_SIZE;
        let mut wrong = 0;
        for seed in 0..n {
            let len = smallest + (seed as usize * 7919) % 1440;
            if exact.contains(&len) {
                continue;
            }
            let packet = datagram(params, params.s4, params.h4, len, seed);
            if classify(params, &packet) != transport {
                wrong += 1;
            }
        }
        wrong
    }

    /// R3 (#186, PR #183): with random trailers on, the relaxed `size >
    /// S+message` test of each handshake kind admits every transport datagram
    /// longer than that kind, and in Go's order it ran first, so a transport
    /// datagram whose bytes at S1, S2 or S3 happened to fall in H1, H2 or H3
    /// was taken for a handshake and dropped at MAC1. None may be now.
    #[test]
    fn random_trailers_leave_transport_to_transport() {
        const N: u64 = 100_000;
        let wrong: Vec<String> = [
            ("issue #186", issue_186_params(true)),
            ("PR #183", pr_183_params(true)),
        ]
        .iter()
        .map(|(name, params)| (name, misclassified_transport(params, N)))
        .filter(|&(_, wrong)| wrong != 0)
        .map(|(name, wrong)| {
            format!(
                "{name}: {wrong}/{N} ({:.2} %)",
                100.0 * wrong as f64 / N as f64
            )
        })
        .collect();
        assert!(
            wrong.is_empty(),
            "transport datagrams taken for handshakes: {wrong:?}"
        );
    }

    /// Without random trailers only exact sizes match a handshake kind, and
    /// transport never had a problem.
    #[test]
    fn exact_sizes_alone_leave_transport_to_transport() {
        assert_eq!(misclassified_transport(&issue_186_params(false), 20_000), 0);
        assert_eq!(misclassified_transport(&pr_183_params(false), 20_000), 0);
    }

    /// With S1 = S2 = S3 = S4, as upstream advises with random trailers, every
    /// test reads the real `Type`, which only its own range holds: nothing is
    /// misclassified either way, at any length (as PR #183's
    /// `TestDeterminePacketTypeEqualPaddingsNeverCollide`).
    #[test]
    fn equal_paddings_never_collide() {
        const N: u64 = 20_000;
        let mut params = issue_186_params(true);
        params.s1 = 32;
        params.s2 = 32;
        params.s3 = 32;
        params.s4 = 32;
        let transport = (MESSAGE_TRANSPORT_SIZE, MESSAGE_TRANSPORT_TYPE, params.s4);
        let smallest = params.s4 as usize + MESSAGE_TRANSPORT_SIZE;
        for seed in 0..N {
            let len = smallest + (seed as usize * 7919) % 1440;
            let packet = datagram(&params, params.s4, params.h4, len, seed);
            assert_eq!(classify(&params, &packet), transport, "{len} bytes");
        }
        for (pad, size, header, kind) in handshake_kinds(&params) {
            for seed in 0..N {
                let len = pad as usize + size + (seed % 65) as usize;
                let packet = datagram(&params, pad, header, len, seed);
                assert_eq!(classify(&params, &packet), (size, kind, pad), "{len} bytes");
            }
        }
    }

    /// A handshake message whose random trailer happens to be empty meets its
    /// exact test before transport or any relaxed test, so, with the three
    /// padded sizes all different, nothing can take it. Also when its padded
    /// size exceeds another kind's, which Go's order would let that kind's
    /// relaxed test try first.
    #[test]
    fn exact_size_handshakes_keep_priority() {
        const N: u64 = 20_000;
        let mut wide_s2 = issue_186_params(true);
        wide_s2.s2 = 120;
        let mut wrong = Vec::new();
        for (name, params) in [
            ("issue #186", issue_186_params(true)),
            ("PR #183", pr_183_params(true)),
            ("S2 = 120", wide_s2),
        ] {
            for (pad, size, header, kind) in handshake_kinds(&params) {
                let count = (0..N)
                    .filter(|&seed| {
                        let packet = datagram(&params, pad, header, pad as usize + size, seed);
                        classify(&params, &packet) != (size, kind, pad)
                    })
                    .count();
                if count != 0 {
                    wrong.push(format!("{name}, type {kind}: {count}/{N}"));
                }
            }
        }
        assert!(
            wrong.is_empty(),
            "exact-size handshakes misclassified: {wrong:?}"
        );
    }

    /// A handshake message with a random trailer is still found. Transport is
    /// now tried before its relaxed test, so H4 claims a share of these, as
    /// earlier kinds' relaxed tests always did: no more than those ranges'
    /// widths predict, and none at all with single-value H1-H4, the router's
    /// profile.
    #[test]
    fn handshakes_with_trailers_are_still_found() {
        const N: u64 = 20_000;
        let share = |range: UintRange| f64::from(range.hi() - range.lo()) / 2f64.powi(32);
        for (name, params) in [
            ("issue #186", issue_186_params(true)),
            ("PR #183", pr_183_params(true)),
        ] {
            let kinds = handshake_kinds(&params);
            for (index, &(pad, size, header, kind)) in kinds.iter().enumerate() {
                let (mut wrong, mut predicted) = (0u64, 0f64);
                for seed in 0..N {
                    let len = pad as usize + size + 1 + (seed % 64) as usize;
                    // The tests that run before this kind's relaxed one and
                    // read random bytes: transport, other kinds' exact sizes,
                    // earlier kinds' relaxed sizes.
                    predicted += share(params.h4);
                    for (other, &(other_pad, other_size, other_header, _)) in
                        kinds.iter().enumerate()
                    {
                        let exact = other_pad as usize + other_size;
                        if other != index
                            && other_pad != pad
                            && (len == exact || (other < index && len > exact))
                        {
                            predicted += share(other_header);
                        }
                    }
                    let packet = datagram(&params, pad, header, len, seed);
                    if classify(&params, &packet) != (size, kind, pad) {
                        wrong += 1;
                    }
                }
                let bound = predicted * 1.25 + 10.0;
                assert!(
                    (wrong as f64) <= bound,
                    "{name}, type {kind}: {wrong}/{N} misclassified, predicted {predicted:.0}"
                );
            }
        }

        // The router's profile: H1-H4 = 1-4, S1-S4 = 56/85/61/12.
        let mut router = issue_186_params(true);
        router.h1 = UintRange::from_u32(1, 1);
        router.h2 = UintRange::from_u32(2, 2);
        router.h3 = UintRange::from_u32(3, 3);
        router.h4 = UintRange::from_u32(4, 4);
        router.s1 = 56;
        router.s2 = 85;
        router.s3 = 61;
        router.s4 = 12;
        for (pad, size, header, kind) in handshake_kinds(&router) {
            for seed in 0..N {
                let len = pad as usize + size + (seed % 65) as usize;
                let packet = datagram(&router, pad, header, len, seed);
                assert_eq!(classify(&router, &packet), (size, kind, pad), "seed {seed}");
            }
        }
        assert_eq!(misclassified_transport(&router, N), 0);
    }

    fn build_signed_initiation(
        peer_priv: &crate::crypto::PrivateKey,
        server_pub: &PublicKey,
        sender_index: u32,
        cookie_gen: &mut crate::device::cookie::CookieGenerator,
        now: Instant,
    ) -> Vec<u8> {
        build_signed_initiation_at(
            peer_priv,
            server_pub,
            sender_index,
            cookie_gen,
            now,
            crate::util::tai64n::stamp(1_700_000_000, 0),
        )
    }

    fn build_signed_initiation_at(
        peer_priv: &crate::crypto::PrivateKey,
        server_pub: &PublicKey,
        sender_index: u32,
        cookie_gen: &mut crate::device::cookie::CookieGenerator,
        now: Instant,
        timestamp: crate::util::tai64n::Timestamp,
    ) -> Vec<u8> {
        use crate::crypto::PresharedKey;
        use crate::device::noise::Handshake;

        let ss = peer_priv
            .shared_secret(server_pub)
            .expect("valid test keys");
        let mut hs = Handshake::new(PresharedKey::from_bytes([0u8; 32]), *server_pub, ss);
        let msg = hs
            .create_initiation_at(peer_priv, MESSAGE_INITIATION_TYPE, sender_index, timestamp)
            .expect("initiation creation");
        let mut packet = msg.to_bytes().to_vec();
        cookie_gen.add_macs(&mut packet, now).expect("add_macs");
        packet
    }

    fn build_valid_mac2_initiation(
        device: &mut Device,
        peer_priv: &crate::crypto::PrivateKey,
        server_pub: &PublicKey,
        sender_index: u32,
        endpoint: &Endpoint,
        now: Instant,
    ) -> Vec<u8> {
        use crate::device::cookie::CookieGenerator;

        let mut cookie_gen = CookieGenerator::new(server_pub);
        let mut packet =
            build_signed_initiation(peer_priv, server_pub, sender_index, &mut cookie_gen, now);
        let reply = device
            .cookie_checker
            .create_reply(
                &packet,
                sender_index,
                &endpoint.dst_to_bytes(),
                MESSAGE_COOKIE_REPLY_TYPE,
                now,
            )
            .expect("create cookie reply");
        assert!(cookie_gen.consume_reply(&reply, now));
        cookie_gen.add_macs(&mut packet, now).expect("add mac2");
        assert!(device.cookie_checker.check_mac1(&packet));
        assert!(device
            .cookie_checker
            .check_mac2(&packet, &endpoint.dst_to_bytes(), now));
        packet
    }

    #[test]
    fn under_load_rate_limits_valid_mac2_handshakes_per_ip() {
        use crate::crypto::PrivateKey;
        use crate::device::device::QUEUE_HANDSHAKE_SIZE;

        let server_priv = PrivateKey::from_bytes([10u8; 32]);
        let server_pub = server_priv.public_key();
        let mut device = Device::new(None, None, Logger::new());
        device.set_private_key(server_priv);
        device.params_mut().disable_cookies = false;
        device.up().unwrap();

        let now = Instant::now();
        // Activate under-load state on the device.
        device.handshake_backlog = QUEUE_HANDSHAKE_SIZE / 8;
        assert!(device.is_under_load(now));
        device.handshake_backlog = 0;
        assert!(device.is_under_load_at(now));

        let flood_ep = Endpoint::parse("198.51.100.1:51820").unwrap();
        let other_ep = Endpoint::parse("198.51.100.2:51820").unwrap();

        let mut flood_peers = Vec::new();
        for i in 0u8..6 {
            let peer_priv = PrivateKey::from_bytes([20 + i; 32]);
            let peer_pub = peer_priv.public_key();
            device.new_peer(peer_pub).unwrap();
            device.start_peer(&peer_pub);
            flood_peers.push((peer_priv, peer_pub));
        }

        let other_priv = PrivateKey::from_bytes([30u8; 32]);
        let other_pub = other_priv.public_key();
        device.new_peer(other_pub).unwrap();
        device.start_peer(&other_pub);

        // Send 6 valid-MAC2 handshake initiations from 198.51.100.1 at the same instant.
        for (i, (peer_priv, _)) in flood_peers.iter().enumerate() {
            let packet = build_valid_mac2_initiation(
                &mut device,
                peer_priv,
                &server_pub,
                100 + i as u32,
                &flood_ep,
                now,
            );
            device.handle_udp_packet(&packet, flood_ep.clone(), now);
        }

        // First 5 burst packets succeed; 6th from the same source IP is dropped.
        for (i, (_, peer_pub)) in flood_peers[..5].iter().enumerate() {
            let peer = device.lookup_peer(peer_pub).unwrap();
            assert!(
                peer.keypairs().incoming().is_some(),
                "burst peer {i} should complete initiation"
            );
            assert_eq!(peer.rx_bytes(), MESSAGE_INITIATION_SIZE as u64);
        }
        let dropped_peer = device.lookup_peer(&flood_peers[5].1).unwrap();
        assert!(
            dropped_peer.keypairs().incoming().is_none(),
            "6th initiation from same IP in same instant should be rate-limited"
        );
        assert_eq!(dropped_peer.rx_bytes(), 0);

        // Another source IP proceeds independently at the same instant.
        let other_packet =
            build_valid_mac2_initiation(&mut device, &other_priv, &server_pub, 200, &other_ep, now);
        device.handle_udp_packet(&other_packet, other_ep, now);
        let other_peer = device.lookup_peer(&other_pub).unwrap();
        assert!(
            other_peer.keypairs().incoming().is_some(),
            "other IP should not be rate-limited"
        );
        assert_eq!(other_peer.rx_bytes(), MESSAGE_INITIATION_SIZE as u64);
        assert_eq!(device.ratelimiter().len(), 2);

        // An invalid MAC2 packet under load triggers a cookie reply without consuming
        // rate-limiter tokens for its source IP; a fresh IP still gets its 5-packet burst.
        let third_ep = Endpoint::parse("198.51.100.3:51820").unwrap();
        let third_priv = PrivateKey::from_bytes([31u8; 32]);
        let third_pub = third_priv.public_key();
        device.new_peer(third_pub).unwrap();
        device.start_peer(&third_pub);
        let mut third_gen = crate::device::cookie::CookieGenerator::new(&server_pub);
        let no_mac2_pkt =
            build_signed_initiation(&third_priv, &server_pub, 201, &mut third_gen, now);
        device.handle_udp_packet(&no_mac2_pkt, third_ep.clone(), now);
        assert!(device
            .lookup_peer(&third_pub)
            .unwrap()
            .keypairs()
            .incoming()
            .is_none());
        assert_eq!(
            device.ratelimiter().len(),
            2,
            "failed MAC2 must not allocate bucket"
        );

        // After 50 ms, 1 token refills for 198.51.100.1 so the 6th peer succeeds on retry.
        let later = now + Duration::from_millis(50);
        let retry_pkt = build_valid_mac2_initiation(
            &mut device,
            &flood_peers[5].0,
            &server_pub,
            106,
            &flood_ep,
            later,
        );
        device.handle_udp_packet(&retry_pkt, flood_ep, later);
        let retried_peer = device.lookup_peer(&flood_peers[5].1).unwrap();
        assert!(retried_peer.keypairs().incoming().is_some());
        assert_eq!(retried_peer.rx_bytes(), MESSAGE_INITIATION_SIZE as u64);
    }

    #[test]
    fn disable_cookies_keeps_under_load_rate_limiter() {
        use crate::crypto::PrivateKey;
        use crate::device::cookie::CookieGenerator;
        use crate::device::device::QUEUE_HANDSHAKE_SIZE;
        use crate::device::ratelimiter::PACKETS_BURSTABLE;

        let server_priv = PrivateKey::from_bytes([11u8; 32]);
        let server_pub = server_priv.public_key();
        let mut device = Device::new(None, None, Logger::new());
        device.set_private_key(server_priv);
        device.params_mut().disable_cookies = true;
        device.up().unwrap();

        let now = Instant::now();
        // Force under_load_until active directly via is_under_load: disable_cookies=true
        // bypasses MAC2/cookie replies while keeping the per-IP rate limiter active.
        device.handshake_backlog = QUEUE_HANDSHAKE_SIZE / 8;
        assert!(device.is_under_load(now));
        device.handshake_backlog = 0;
        assert!(device.is_under_load_at(now));

        let flood_ep = Endpoint::parse("198.51.100.1:51820").unwrap();
        let mut peers = Vec::new();
        for i in 0u8..8 {
            let peer_priv = PrivateKey::from_bytes([40 + i; 32]);
            let peer_pub = peer_priv.public_key();
            device.new_peer(peer_pub).unwrap();
            device.start_peer(&peer_pub);
            peers.push((peer_priv, peer_pub));
        }

        // Send 8 valid-MAC1 initiations (without MAC2) from the same IP in one instant:
        // the first PACKETS_BURSTABLE (5) bypass MAC2 and succeed; the 6th..8th are dropped.
        for (i, (peer_priv, _)) in peers.iter().enumerate() {
            let mut cookie_gen = CookieGenerator::new(&server_pub);
            let packet = build_signed_initiation(
                peer_priv,
                &server_pub,
                300 + i as u32,
                &mut cookie_gen,
                now,
            );
            device.handle_udp_packet(&packet, flood_ep.clone(), now);
        }

        for (i, (_, peer_pub)) in peers.iter().enumerate() {
            let peer = device.lookup_peer(peer_pub).unwrap();
            if i < PACKETS_BURSTABLE as usize {
                assert!(
                    peer.keypairs().incoming().is_some(),
                    "burst peer {i} should succeed when disable_cookies=true"
                );
                assert_eq!(peer.rx_bytes(), MESSAGE_INITIATION_SIZE as u64);
            } else {
                assert!(
                    peer.keypairs().incoming().is_none(),
                    "peer {i} beyond PACKETS_BURSTABLE must be rate-limited under load"
                );
                assert_eq!(peer.rx_bytes(), 0);
            }
        }
        assert_eq!(device.ratelimiter().len(), 1);
        assert!(
            device.cookie_ratelimiter().is_empty(),
            "disable_cookies=true must not send cookie replies"
        );

        // After 50 ms, 1 token refills and the next valid-MAC1 initiation succeeds.
        let later = now + Duration::from_millis(50);
        let mut cookie_gen = CookieGenerator::new(&server_pub);
        let retry_pkt =
            build_signed_initiation(&peers[5].0, &server_pub, 305, &mut cookie_gen, later);
        device.handle_udp_packet(&retry_pkt, flood_ep, later);
        assert!(device
            .lookup_peer(&peers[5].1)
            .unwrap()
            .keypairs()
            .incoming()
            .is_some());
    }

    #[test]
    fn under_load_rate_limits_valid_mac2_responses_per_ip() {
        use crate::crypto::{PresharedKey, PrivateKey};
        use crate::device::cookie::CookieGenerator;
        use crate::device::device::{IndexEntry, IndexKind, QUEUE_HANDSHAKE_SIZE};
        use crate::device::noise::{Handshake, MESSAGE_RESPONSE_SIZE, MESSAGE_RESPONSE_TYPE};
        use crate::util::tai64n;

        let init_priv = PrivateKey::from_bytes([12u8; 32]);
        let init_pub = init_priv.public_key();
        let mut initiator = Device::new(None, None, Logger::new());
        initiator.set_private_key(init_priv);
        initiator.params_mut().disable_cookies = false;
        initiator.up().unwrap();

        let now = Instant::now();
        initiator.handshake_backlog = QUEUE_HANDSHAKE_SIZE / 8;
        assert!(initiator.is_under_load(now));
        initiator.handshake_backlog = 0;

        let flood_ep = Endpoint::parse("198.51.100.1:51820").unwrap();

        // Exhaust the 5-token burst for 198.51.100.1 with valid-MAC2 initiations first.
        for i in 0u8..5 {
            let p_priv = PrivateKey::from_bytes([60 + i; 32]);
            let p_pub = p_priv.public_key();
            initiator.new_peer(p_pub).unwrap();
            initiator.start_peer(&p_pub);
            let pkt = build_valid_mac2_initiation(
                &mut initiator,
                &p_priv,
                &init_pub,
                500 + i as u32,
                &flood_ep,
                now,
            );
            initiator.handle_udp_packet(&pkt, flood_ep.clone(), now);
        }

        // Now prepare a real peer waiting for a MessageResponse from 198.51.100.1.
        let resp_priv = PrivateKey::from_bytes([70u8; 32]);
        let resp_pub = resp_priv.public_key();
        initiator.new_peer(resp_pub).unwrap();
        initiator.start_peer(&resp_pub);
        let init_index = initiator
            .index_table
            .new_index_for_handshake(IndexEntry {
                peer: resp_pub,
                kind: IndexKind::Handshake,
            })
            .unwrap();
        let init_msg = initiator
            .lookup_peer(&resp_pub)
            .unwrap()
            .handshake_mut()
            .create_initiation_at(
                &init_priv,
                MESSAGE_INITIATION_TYPE,
                init_index,
                tai64n::stamp(1_700_000_001, 0),
            )
            .unwrap();

        let ss = resp_priv.shared_secret(&init_pub).unwrap();
        let mut resp_hs = Handshake::new(PresharedKey::from_bytes([0u8; 32]), init_pub, ss);
        resp_hs
            .consume_initiation(&resp_priv, &init_msg, now)
            .unwrap();
        let resp_msg = resp_hs.create_response(MESSAGE_RESPONSE_TYPE, 999).unwrap();

        let mut resp_gen = CookieGenerator::new(&init_pub);
        let mut resp_pkt = resp_msg.to_bytes().to_vec();
        resp_gen.add_macs(&mut resp_pkt, now).unwrap();
        let reply = initiator
            .cookie_checker
            .create_reply(
                &resp_pkt,
                999,
                &flood_ep.dst_to_bytes(),
                MESSAGE_COOKIE_REPLY_TYPE,
                now,
            )
            .unwrap();
        assert!(resp_gen.consume_reply(&reply, now));
        resp_gen.add_macs(&mut resp_pkt, now).unwrap();
        assert!(initiator
            .cookie_checker
            .check_mac2(&resp_pkt, &flood_ep.dst_to_bytes(), now));

        // Burst is exhausted at `now`, so valid-MAC2 MessageResponse is dropped.
        initiator.handle_udp_packet(&resp_pkt, flood_ep.clone(), now);
        let peer = initiator.lookup_peer(&resp_pub).unwrap();
        assert!(peer.keypairs().current().is_none());
        assert_eq!(peer.rx_bytes(), 0);

        // After 50 ms, 1 token refills and the valid-MAC2 MessageResponse succeeds.
        let later = now + Duration::from_millis(50);
        initiator.handle_udp_packet(&resp_pkt, flood_ep, later);
        let peer = initiator.lookup_peer(&resp_pub).unwrap();
        assert!(peer.keypairs().current().is_some());
        assert_eq!(peer.rx_bytes(), MESSAGE_RESPONSE_SIZE as u64);
    }

    #[test]
    fn inline_batches_enforce_rx_batches_in_flight_bound_and_resume_on_drain() {
        use crate::crypto::PrivateKey;
        use crate::device::noise::DerivedKeypair;

        let mut dev = Device::new(None, None, Logger::new());
        let peer_pub = PrivateKey::from_bytes([88u8; 32]).public_key();
        dev.new_peer(peer_pub).unwrap();
        let snapshot = dev.snapshot();
        let peer = Arc::clone(snapshot.peer(&peer_pub).unwrap());
        let keypair = Arc::new(Keypair::from_derived(
            &DerivedKeypair {
                send_key: [0x11u8; 32],
                recv_key: [0x22u8; 32],
                is_initiator: true,
            },
            Instant::now(),
            1,
            2,
        ));
        let endpoint = Endpoint::parse("127.0.0.1:51820").unwrap();
        let now = Instant::now();

        let pool = Arc::new(Pool::new(1).unwrap());
        let line = RxLine::new();
        let mut reader = RxReader::new(Arc::clone(&pool), Arc::clone(&line));
        let mut writer = RxWriter::new(pool, Arc::clone(&line));

        const TOTAL_BATCHES: usize = RX_BATCHES * 4;
        let submitted = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));
        let submitted_bg = Arc::clone(&submitted);
        let max_bg = Arc::clone(&max_in_flight);
        let line_bg = Arc::clone(&line);

        let reader_handle = std::thread::spawn(move || {
            line_bg.set_reader(std::thread::current());
            let mut sink = dev;
            for i in 0..TOTAL_BATCHES {
                let batch = reader.take_batch(&mut sink).expect("batch");
                let session = SessionEntry {
                    receiver: 1,
                    peer_key: peer_pub,
                    peer: Arc::clone(&peer),
                    keypair: Arc::clone(&keypair),
                };
                let item = OpenItem {
                    counter: i as u64,
                    content_start: 0,
                    content_len: 0,
                    session: 0,
                    endpoint: 0,
                    slot: 0,
                };
                reader.submit(
                    batch,
                    vec![item],
                    vec![session],
                    vec![endpoint.clone()],
                    now,
                    Arc::clone(&snapshot),
                );
                let cur = line_bg.in_flight_len.load(Ordering::Acquire);
                max_bg.fetch_max(cur, Ordering::Relaxed);
                assert!(
                    cur <= RX_BATCHES,
                    "in_flight_len {cur} exceeded RX_BATCHES ({RX_BATCHES})"
                );
                submitted_bg.fetch_add(1, Ordering::Release);
            }
            (reader.handed_over(), reader.buffers_made(), reader.made)
        });

        // Wait for the reader to saturate `in_flight` and park on `reader_waiting`.
        let wait_start = Instant::now();
        while submitted.load(Ordering::Acquire) < RX_BATCHES
            || !line.reader_waiting.load(Ordering::SeqCst)
        {
            assert!(
                wait_start.elapsed() < Duration::from_secs(2),
                "reader did not reach RX_BATCHES inline bound"
            );
            std::thread::yield_now();
        }
        // Hold across multiple park_timeout cycles: the reader must not advance
        // past `RX_BATCHES` while `RxWriter` has not popped from `in_flight`.
        std::thread::sleep(RX_PARK_LIMIT * 3);
        assert_eq!(line.lock().in_flight.len(), RX_BATCHES);
        assert_eq!(submitted.load(Ordering::Acquire), RX_BATCHES);

        // Drain the line via `RxWriter::finish_ready`; the reader must wake up,
        // submit all remaining inline batches, and stay bounded throughout.
        let mut writer_sink = Device::new(None, None, Logger::new());
        let io = RxIo {
            tun: None,
            logger: Logger::new(),
            wait_on_tun_wouldblock: false,
        };
        let drain_start = Instant::now();
        while submitted.load(Ordering::Acquire) < TOTAL_BATCHES
            || line.in_flight_len.load(Ordering::Acquire) > 0
        {
            assert!(
                drain_start.elapsed() < Duration::from_secs(5),
                "writer drain stalled (submitted={})",
                submitted.load(Ordering::Acquire)
            );
            if !writer.finish_ready(&mut writer_sink, io) {
                std::thread::yield_now();
            }
        }

        let (handed_over, buffers_made, batches_made) = reader_handle.join().unwrap();
        assert_eq!(handed_over, TOTAL_BATCHES);
        assert_eq!(max_in_flight.load(Ordering::Relaxed), RX_BATCHES);
        assert_eq!(
            batches_made, 1,
            "inline bursts reuse the single spare batch"
        );
        assert!(
            buffers_made <= RX_BATCHES + 1,
            "buffers_made ({buffers_made}) exceeded bounded O(RX_BATCHES) pool"
        );
        assert!(line.lock().in_flight.is_empty());
    }

    #[test]
    fn unmask_disambiguates_exact_size_and_trailed_collisions_with_random_trailers() {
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
        params.validate().unwrap();

        let active_keypair_index: u32 = 0x1234_5678;
        assert!(params.h2.contains(active_keypair_index));
        let has_keypair = |idx: u32| idx == active_keypair_index;

        // 1. Exact-size transport packet (116 bytes == S2 + 92) from an unpatched
        //    peer with active keypair receiver index in H2 -> Transport(20).
        let mut transport_pkt = vec![0u8; params.s2 as usize + MESSAGE_RESPONSE_SIZE];
        transport_pkt[20..24].copy_from_slice(&3u32.to_le_bytes());
        transport_pkt[24..28].copy_from_slice(&active_keypair_index.to_le_bytes());
        assert!(matches!(
            unmask_with(&params, Logger::new(), &mut transport_pkt, has_keypair),
            Some(Datagram::Transport(20))
        ));

        // 2. Genuine exact-size handshake response (116 bytes) where S4 happens to
        //    contain H4 by chance, but S2 (= S4+4) is not an active keypair index
        //    -> Handshake(Response).
        let mut response_pkt = vec![0u8; params.s2 as usize + MESSAGE_RESPONSE_SIZE];
        response_pkt[20..24].copy_from_slice(&3u32.to_le_bytes());
        response_pkt[24..28].copy_from_slice(&0x0000_0099u32.to_le_bytes());
        assert!(matches!(
            unmask_with(&params, Logger::new(), &mut response_pkt, has_keypair),
            Some(Datagram::Handshake(MESSAGE_RESPONSE_TYPE, _))
        ));

        // 3. Handshake initiation with random trailer whose bytes at S4 happen to
        //    match H4, while S4+4 is NOT an active keypair index -> falls back to
        //    Handshake(Initiation) instead of dropping in transport.
        let mut trailed_init = vec![0u8; params.s1 as usize + MESSAGE_INITIATION_SIZE + 32];
        trailed_init[20..24].copy_from_slice(&3u32.to_le_bytes());
        trailed_init[24..28].copy_from_slice(&0x0000_0077u32.to_le_bytes());
        trailed_init[40..44].copy_from_slice(&1u32.to_le_bytes());
        assert!(matches!(
            unmask_with(&params, Logger::new(), &mut trailed_init, has_keypair),
            Some(Datagram::Handshake(MESSAGE_INITIATION_TYPE, _))
        ));

        // 4. Same disambiguation works with header_protection_key enabled.
        let mut hp_params = params.clone();
        hp_params.header_protection_key = crate::crypto::HeaderCipherKey::from_bytes([0xABu8; 32]);
        hp_params.validate().unwrap();
        let mut hp_transport = vec![0u8; hp_params.s2 as usize + MESSAGE_RESPONSE_SIZE];
        hp_transport[..12].copy_from_slice(&[0x11u8; 12]);
        hp_transport[20..24].copy_from_slice(&3u32.to_le_bytes());
        hp_transport[24..28].copy_from_slice(&active_keypair_index.to_le_bytes());
        // Protect 16-byte transport header in place.
        let (pad, rest) = hp_transport.split_at_mut(20);
        hdrprot::apply_with_pad(&hp_params.header_protection_key, pad, &mut rest[..16]);
        assert!(matches!(
            unmask_with(&hp_params, Logger::new(), &mut hp_transport, has_keypair),
            Some(Datagram::Transport(20))
        ));
        // Unmask restored the cleartext receiver index at S4+4.
        assert_eq!(
            u32::from_le_bytes(hp_transport[24..28].try_into().unwrap()),
            active_keypair_index
        );
    }

    #[test]
    fn handle_initiation_performs_single_x25519_op() {
        use crate::crypto::PrivateKey;
        use crate::device::cookie::CookieGenerator;

        let server_priv = PrivateKey::from_bytes([0x11u8; 32]);
        let server_pub = server_priv.public_key();
        let peer_priv = PrivateKey::from_bytes([0x22u8; 32]);
        let peer_pub = peer_priv.public_key();
        let unknown_priv = PrivateKey::from_bytes([0x33u8; 32]);

        let mut device = Device::new(None, None, Logger::new());
        device.set_private_key(server_priv);
        device.new_peer(peer_pub).unwrap();
        device.up().unwrap();

        let now = Instant::now();
        let ep = Endpoint::parse("198.51.100.10:51820").unwrap();

        let mut gen = CookieGenerator::new(&server_pub);
        let valid_pkt = build_signed_initiation(&peer_priv, &server_pub, 77, &mut gen, now);
        let mut unknown_gen = CookieGenerator::new(&server_pub);
        let unknown_pkt =
            build_signed_initiation(&unknown_priv, &server_pub, 78, &mut unknown_gen, now);

        // `handle_initiation` executes 1 X25519 op (`local_static · ephemeral`)
        // plus 1 lazy `static_static` computation the very first time a peer
        // handshakes (0 at `new_peer` time):
        //   - unknown peer initiation (no response) = 1
        //   - first valid initiation (1 prepare + 1 lazy static_static + 3 response) = 5
        //   - replayed initiation (rejected in consume_initiation_prepared, no response) = 1
        //   - subsequent valid initiation with cached static_static (1 + 3) = 4
        crate::crypto::reset_x25519_op_count();
        device.handle_udp_packet(&unknown_pkt, ep.clone(), now);
        assert_eq!(
            crate::crypto::x25519_op_count(),
            1,
            "unknown-peer initiation must execute exactly 1 X25519 op"
        );

        crate::crypto::reset_x25519_op_count();
        device.handle_udp_packet(&valid_pkt, ep.clone(), now);
        assert!(device
            .lookup_peer(&peer_pub)
            .unwrap()
            .keypairs()
            .incoming()
            .is_some());
        assert_eq!(
            crate::crypto::x25519_op_count(),
            5,
            "first valid initiation (1 prepare + 1 lazy static_static + 3 response) must execute 5 X25519 ops"
        );

        // Replaying the exact same initiation fails inside `consume_initiation_prepared`
        // (no response created) and must execute exactly 1 X25519 op.
        crate::crypto::reset_x25519_op_count();
        device.handle_udp_packet(&valid_pkt, ep.clone(), now);
        assert_eq!(
            crate::crypto::x25519_op_count(),
            1,
            "replayed initiation must execute exactly 1 X25519 op"
        );

        // A subsequent valid initiation after the rate limit finds `static_static_ready`
        // cached and executes exactly 4 X25519 ops (1 prepare + 3 response).
        let later = now + Duration::from_millis(50);
        let valid_pkt2 = build_signed_initiation_at(
            &peer_priv,
            &server_pub,
            79,
            &mut gen,
            later,
            crate::util::tai64n::stamp(1_700_000_001, 0),
        );
        crate::crypto::reset_x25519_op_count();
        device.handle_udp_packet(&valid_pkt2, ep, later);
        assert_eq!(
            crate::crypto::x25519_op_count(),
            4,
            "cached valid initiation (1 prepare + 3 response) must execute 4 X25519 ops"
        );
    }

    #[test]
    fn cookie_replies_are_amplification_bounded_and_rate_limited() {
        use crate::crypto::PrivateKey;
        use crate::device::cookie::CookieGenerator;
        use crate::device::device::QUEUE_HANDSHAKE_SIZE;
        use crate::device::ratelimiter::PACKETS_BURSTABLE;
        use std::net::UdpSocket;

        let (bind, port) = UdpBind::open(0).unwrap();
        let mut device = Device::new(None, Some(bind), Logger::new());
        let server_priv = PrivateKey::from_bytes([0x44u8; 32]);
        let server_pub = server_priv.public_key();
        device.set_private_key(server_priv);
        {
            let p = device.params_mut();
            p.random_trailers = true;
            p.disable_cookies = false;
        }
        device.up().unwrap();

        let now = Instant::now();
        device.handshake_backlog = QUEUE_HANDSHAKE_SIZE / 8;
        assert!(device.is_under_load(now));
        device.handshake_backlog = 0;

        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.connect(("127.0.0.1", port)).unwrap();
        sender
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let ep = Endpoint::parse(&sender.local_addr().unwrap().to_string()).unwrap();

        // Build a minimal 92-byte MessageResponse with valid MAC1 and no MAC2.
        let mut spoofed_resp = vec![0x55u8; MESSAGE_RESPONSE_SIZE];
        spoofed_resp[..4].copy_from_slice(&MESSAGE_RESPONSE_TYPE.to_le_bytes());
        spoofed_resp[4..8].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        CookieGenerator::new(&server_pub)
            .add_macs(&mut spoofed_resp, now)
            .unwrap();

        // Send 10 spoofed responses at the same instant from one source IP.
        for _ in 0..10 {
            device.handle_udp_packet(&spoofed_resp, ep.clone(), now);
        }

        let mut replies = Vec::new();
        let mut buf = [0u8; 2048];
        while let Ok(n) = sender.recv(&mut buf) {
            replies.push(buf[..n].to_vec());
        }
        assert_eq!(
            replies.len(),
            PACKETS_BURSTABLE as usize,
            "cookie replies must be rate-limited to PACKETS_BURSTABLE per source"
        );
        for reply in &replies {
            assert!(
                reply.len() <= spoofed_resp.len(),
                "cookie reply ({} B) must not amplify beyond triggering packet ({} B)",
                reply.len(),
                spoofed_resp.len()
            );
        }
        // Unauthenticated cookie replies must not pollute the valid-MAC2 rate limiter.
        assert_eq!(device.ratelimiter().len(), 0);
        assert_eq!(device.cookie_ratelimiter().len(), 1);
    }

    #[test]
    fn cookie_replies_work_when_s3_exceeds_s1_plus_84_and_large_s3_floods_stay_bounded() {
        use crate::crypto::PrivateKey;
        use crate::device::cookie::CookieGenerator;
        use crate::device::device::QUEUE_HANDSHAKE_SIZE;
        use crate::device::ratelimiter::GLOBAL_COOKIE_BURST_BYTES;
        use std::net::UdpSocket;

        // 1. Valid s1=0, s3=100 profile (cookie reply 164 B > initiation 148 B)
        //    must still emit cookie replies and let a client complete its handshake.
        let (bind, port) = UdpBind::open(0).unwrap();
        let mut device = Device::new(None, Some(bind), Logger::new());
        let server_priv = PrivateKey::from_bytes([0x45u8; 32]);
        let server_pub = server_priv.public_key();
        let peer_priv = PrivateKey::from_bytes([0x46u8; 32]);
        let peer_pub = peer_priv.public_key();
        device.set_private_key(server_priv);
        {
            let p = device.params_mut();
            p.s1 = 0;
            p.s3 = 100;
            p.random_trailers = false;
            p.disable_cookies = false;
        }
        device.new_peer(peer_pub).unwrap();
        device.start_peer(&peer_pub);
        device.up().unwrap();

        let now = Instant::now();
        device.handshake_backlog = QUEUE_HANDSHAKE_SIZE / 8;
        assert!(device.is_under_load(now));
        device.handshake_backlog = 0;

        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client.connect(("127.0.0.1", port)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let client_ep = Endpoint::parse(&client.local_addr().unwrap().to_string()).unwrap();

        let mut cookie_gen = CookieGenerator::new(&server_pub);
        let init1 = build_signed_initiation(&peer_priv, &server_pub, 401, &mut cookie_gen, now);
        device.handle_udp_packet(&init1, client_ep.clone(), now);

        let mut buf = [0u8; 512];
        let n = client
            .recv(&mut buf)
            .expect("expected 164-byte cookie reply");
        assert_eq!(n, 100 + MESSAGE_COOKIE_REPLY_SIZE);
        let cookie_msg = MessageCookieReply::from_bytes(&buf[100..n]).unwrap();
        assert!(cookie_gen.consume_reply(&cookie_msg, now));

        let init2 = build_signed_initiation(&peer_priv, &server_pub, 402, &mut cookie_gen, now);
        device.handle_udp_packet(&init2, client_ep, now);
        assert!(device
            .lookup_peer(&peer_pub)
            .unwrap()
            .keypairs()
            .incoming()
            .is_some());

        // 2. Extreme valid s1=12, s3=65000 profile allows the first cookie reply
        //    from a client and bounds subsequent per-IP and global reflected bytes
        //    under spoofed bursts within GLOBAL_COOKIE_BURST_BYTES.
        let (sink_bind, _sink_port) = UdpBind::open(0).unwrap();
        let (rx_sock, rx_port) = UdpBind::open(0).unwrap();
        let mut big_dev = Device::new(None, Some(sink_bind), Logger::new());
        let big_priv = PrivateKey::from_bytes([0x47u8; 32]);
        let big_pub = big_priv.public_key();
        big_dev.set_private_key(big_priv);
        {
            let p = big_dev.params_mut();
            p.s1 = 12;
            p.s3 = 65_000;
            p.random_trailers = false;
            p.disable_cookies = false;
        }
        big_dev.up().unwrap();
        big_dev.handshake_backlog = QUEUE_HANDSHAKE_SIZE / 8;
        assert!(big_dev.is_under_load(now));
        big_dev.handshake_backlog = 0;

        let mut spoofed_msg = vec![0x66u8; MESSAGE_INITIATION_SIZE];
        spoofed_msg[..4].copy_from_slice(&MESSAGE_INITIATION_TYPE.to_le_bytes());
        spoofed_msg[4..8].copy_from_slice(&0x1122_3344u32.to_le_bytes());
        CookieGenerator::new(&big_pub)
            .add_macs(&mut spoofed_msg, now)
            .unwrap();
        let mut spoofed_init = vec![0u8; 12];
        spoofed_init.extend_from_slice(&spoofed_msg);

        // Send 2 bursts from the same endpoint (127.0.0.1:rx_port): only the first
        // 65,064-byte cookie reply is sent; the second is dropped by per-IP byte budget.
        let ep_same = Endpoint::parse(&format!("127.0.0.1:{rx_port}")).unwrap();
        big_dev.handle_udp_packet(&spoofed_init, ep_same.clone(), now);
        big_dev.handle_udp_packet(&spoofed_init, ep_same, now);

        let mut received = Vec::new();
        for _ in 0..5 {
            let mut batch = crate::conn::RecvBatch::default();
            if let Ok(cnt) = rx_sock.recv_batch(crate::conn::IpFamily::V4, &mut batch) {
                for idx in 0..cnt {
                    if let Some((pkt, _)) = batch.slot(idx) {
                        received.push(pkt.len());
                    }
                }
            }
            if !received.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(received, vec![65_000 + MESSAGE_COOKIE_REPLY_SIZE]);

        // Also check global cap across 10 distinct spoofed source IPs at `now`:
        // 1 already sent (65,064 B), so at most 3 more (4 * 65,064 = 260,256 B <= 256 KiB)
        // can pass the global 256 KiB burst.
        let reply_len = 65_000 + MESSAGE_COOKIE_REPLY_SIZE;
        let mut total_allowed = reply_len;
        for i in 1u8..=10 {
            let ep = Endpoint::parse(&format!("198.51.100.{i}:51820")).unwrap();
            let before = big_dev.cookie_byte_budget().len();
            big_dev.handle_udp_packet(&spoofed_init, ep, now);
            if big_dev.cookie_byte_budget().len() > before {
                total_allowed += reply_len;
            }
        }
        assert!(total_allowed as u64 <= GLOBAL_COOKIE_BURST_BYTES);
        assert_eq!(big_dev.cookie_byte_budget().len(), 4);
    }

    #[test]
    fn oversized_keepalive_cannot_latch_peer_udp_window() {
        use crate::crypto::{ChaCha20Poly1305Cipher, PrivateKey};
        use crate::device::noise::DerivedKeypair;
        use crate::device::peer::MAX_UDP_WINDOW;

        let mut device = Device::new(None, None, Logger::new());
        let server_priv = PrivateKey::from_bytes([0x51u8; 32]);
        let peer_pub = PrivateKey::from_bytes([0x52u8; 32]).public_key();
        device.set_private_key(server_priv);
        device.params_mut().random_trailers = true;
        device.new_peer(peer_pub).unwrap();
        device.up().unwrap();

        let local_index = device.new_keypair_index(peer_pub).unwrap();
        let recv_key = [0x66u8; 32];
        let now = Instant::now();
        device
            .lookup_peer(&peer_pub)
            .unwrap()
            .keypairs_mut()
            .rotate(
                Keypair::from_derived(
                    &DerivedKeypair {
                        send_key: [0x77u8; 32],
                        recv_key,
                        is_initiator: true,
                    },
                    now,
                    local_index,
                    99,
                ),
                true,
            );

        // Seal a 60,000-byte padded keepalive (plain[0] == 0).
        let plain = vec![0u8; 60_000];
        let mut msg = vec![0u8; MESSAGE_TRANSPORT_HEADER_SIZE + plain.len() + TAG_SIZE];
        msg[..4].copy_from_slice(&MESSAGE_TRANSPORT_TYPE.to_le_bytes());
        msg[4..8].copy_from_slice(&local_index.to_le_bytes());
        msg[8..16].copy_from_slice(&1u64.to_le_bytes());
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&1u64.to_le_bytes());
        ChaCha20Poly1305Cipher::new(&recv_key)
            .seal(
                &mut msg[MESSAGE_TRANSPORT_HEADER_SIZE..],
                &nonce,
                &[],
                &plain,
            )
            .unwrap();

        let ep = Endpoint::parse("198.51.100.77:51820").unwrap();
        device.handle_udp_packet(&msg, ep, now);

        let peer = device.lookup_peer(&peer_pub).unwrap();
        assert!(peer.rx_bytes() >= 60_000, "keepalive must be authenticated");
        let cap = max_udp_window(None, device.params());
        assert_eq!(peer.udp_window(), cap);
        assert!(peer.udp_window() <= MAX_UDP_WINDOW);
    }

    #[test]
    fn unmask_disambiguates_trailed_handshake_vs_handshake_collisions() {
        use crate::crypto::PrivateKey;
        use crate::device::cookie::CookieGenerator;

        let server_priv = PrivateKey::from_bytes([0x61u8; 32]);
        let server_pub = server_priv.public_key();
        let peer_pub = PrivateKey::from_bytes([0x62u8; 32]).public_key();

        for use_hp in [false, true] {
            let mut device = Device::new(None, None, Logger::new());
            device.set_private_key(server_priv);
            {
                let p = device.params_mut();
                p.s1 = 16; // 16 + 148 = 164
                p.s2 = 40; // 40 + 92  = 132
                p.s3 = 60; // 60 + 64  = 124
                p.s4 = 20;
                p.h1 = UintRange::from_u32(1000, 1999);
                p.h2 = UintRange::from_u32(2000, 2999);
                p.h3 = UintRange::from_u32(3000, 3999);
                p.h4 = UintRange::from_u32(4000, 4999);
                p.random_trailers = true;
                if use_hp {
                    p.header_protection_key = key();
                }
                p.validate().unwrap();
            }
            device.new_peer(peer_pub).unwrap();
            let hs_index = device.new_handshake_index(peer_pub).unwrap();
            let now = Instant::now();
            let params = device.params().clone();
            let mut snapshot = device.snapshot();

            // Helper to apply/unmask HP and inject a colliding H-type at another S offset.
            let inject_type = |buf: &mut [u8], offset: usize, target_type: u32| {
                let th = type_hash(&params, buf);
                let raw = target_type ^ u32::from_le_bytes(th);
                buf[offset..offset + 4].copy_from_slice(&raw.to_le_bytes());
            };

            // 1. Trailed Response whose random pad bytes at S1 unmask into H1 AND whose
            //    total length matches S1 + 148 (exact Initiation size!): MAC1 must win -> Response.
            let mut resp_msg = vec![0x33u8; MESSAGE_RESPONSE_SIZE];
            resp_msg[..4].copy_from_slice(&2500u32.to_le_bytes());
            resp_msg[4..8].copy_from_slice(&0x1111u32.to_le_bytes());
            resp_msg[8..12].copy_from_slice(&hs_index.to_le_bytes());
            CookieGenerator::new(&server_pub)
                .add_macs(&mut resp_msg, now)
                .unwrap();

            let mut wire_resp = vec![0x77u8; params.s1 as usize + MESSAGE_INITIATION_SIZE];
            wire_resp[params.s2 as usize..params.s2 as usize + MESSAGE_RESPONSE_SIZE]
                .copy_from_slice(&resp_msg);
            if use_hp {
                let (pad, rest) = wire_resp.split_at_mut(params.s2 as usize);
                hdrprot::apply_with_pad(
                    &params.header_protection_key,
                    pad,
                    &mut rest[..MESSAGE_RESPONSE_SIZE],
                );
            }
            // Overwrite pad bytes at S1 (16..20, after the 12-byte HP nonce!) to match H1.
            inject_type(&mut wire_resp, params.s1 as usize, 1500);

            let got = unmask(&mut device, &mut snapshot, Logger::new(), &mut wire_resp);
            assert!(
                matches!(got, Some(Datagram::Handshake(MESSAGE_RESPONSE_TYPE, ref r)) if r.start == params.s2 as usize),
                "use_hp={use_hp}: trailed Response colliding with H1 must classify as Response"
            );

            // 2. Trailed Cookie reply whose random pad bytes at S1 unmask into H1 and at S2
            //    unmask into H2: index_table receiver lookup must win -> Cookie.
            let mut cookie_msg = vec![0x44u8; MESSAGE_COOKIE_REPLY_SIZE];
            cookie_msg[..4].copy_from_slice(&3500u32.to_le_bytes());
            cookie_msg[4..8].copy_from_slice(&hs_index.to_le_bytes());
            let mut wire_cookie = vec![0x88u8; 220];
            wire_cookie[params.s3 as usize..params.s3 as usize + MESSAGE_COOKIE_REPLY_SIZE]
                .copy_from_slice(&cookie_msg);
            if use_hp {
                let (pad, rest) = wire_cookie.split_at_mut(params.s3 as usize);
                hdrprot::apply_with_pad(
                    &params.header_protection_key,
                    pad,
                    &mut rest[..MESSAGE_COOKIE_REPLY_SIZE],
                );
            }
            inject_type(&mut wire_cookie, params.s1 as usize, 1500);
            inject_type(&mut wire_cookie, params.s2 as usize, 2500);

            let got = unmask(&mut device, &mut snapshot, Logger::new(), &mut wire_cookie);
            assert!(
                matches!(got, Some(Datagram::Handshake(MESSAGE_COOKIE_REPLY_TYPE, ref r)) if r.start == params.s3 as usize),
                "use_hp={use_hp}: trailed Cookie colliding with H1/H2 must classify as Cookie"
            );

            // 3. Trailed Initiation whose body bytes at S2/S3 collide with H2/H3: valid MAC1 -> Initiation.
            let mut init_msg = vec![0x22u8; MESSAGE_INITIATION_SIZE];
            init_msg[..4].copy_from_slice(&1500u32.to_le_bytes());
            // Craft bytes at offset (s2 - s1) = 24 and (s3 - s1) = 44 BEFORE MAC1 so MAC1 signs them.
            let mut wire_init = vec![0x99u8; 220];
            // Fill the 12-byte HP nonce first so `type_hash` is fixed.
            wire_init[..12].copy_from_slice(&[0x12u8; 12]);
            let th = type_hash(&params, &wire_init);
            // Without HP, `init_msg[24..28]` sits at wire offset `s2=40` and `init_msg[44..48]` at `s3=60`.
            if !use_hp {
                init_msg[24..28].copy_from_slice(&2500u32.to_le_bytes());
                init_msg[44..48].copy_from_slice(&3500u32.to_le_bytes());
            } else {
                // With HP, choose plaintext bytes at 24..28 and 44..48 that after HP XOR
                // unmask via `type_hash` into 2500 and 3500!
                let mut ks = [0u8; 64];
                hdrprot::fill_keystream_from_pad(
                    &params.header_protection_key,
                    &wire_init,
                    &mut ks,
                );
                let want_wire_s2 = 2500u32 ^ u32::from_le_bytes(th);
                let want_wire_s3 = 3500u32 ^ u32::from_le_bytes(th);
                for i in 0..4 {
                    init_msg[24 + i] = want_wire_s2.to_le_bytes()[i] ^ ks[24 + i];
                    init_msg[44 + i] = want_wire_s3.to_le_bytes()[i] ^ ks[44 + i];
                }
            }
            CookieGenerator::new(&server_pub)
                .add_macs(&mut init_msg, now)
                .unwrap();
            wire_init[params.s1 as usize..params.s1 as usize + MESSAGE_INITIATION_SIZE]
                .copy_from_slice(&init_msg);
            if use_hp {
                let (pad, rest) = wire_init.split_at_mut(params.s1 as usize);
                hdrprot::apply_with_pad(
                    &params.header_protection_key,
                    pad,
                    &mut rest[..MESSAGE_INITIATION_SIZE],
                );
            }

            let got = unmask(&mut device, &mut snapshot, Logger::new(), &mut wire_init);
            assert!(
                matches!(got, Some(Datagram::Handshake(MESSAGE_INITIATION_TYPE, ref r)) if r.start == params.s1 as usize),
                "use_hp={use_hp}: trailed Initiation colliding with H2/H3 must classify as Initiation"
            );
        }
    }

    #[test]
    fn unmask_refreshes_snapshot_before_trailed_handshake_disambiguation_after_key_rotation() {
        use crate::crypto::PrivateKey;
        use crate::device::cookie::CookieGenerator;
        use crate::device::dataplane::{Waker, WorkerSink};
        use crate::device::queue::event_channel;

        let old_priv = PrivateKey::from_bytes([0x71u8; 32]);
        let new_priv = PrivateKey::from_bytes([0x72u8; 32]);
        let new_pub = new_priv.public_key();

        let mut device = Device::new(None, None, Logger::new());
        device.set_workers(2);
        device.set_private_key(old_priv);
        {
            let p = device.params_mut();
            p.s1 = 16; // 16 + 148 = 164
            p.s2 = 40; // 40 + 92  = 132
            p.s3 = 60; // 60 + 64  = 124
            p.s4 = 20;
            p.h1 = UintRange::from_u32(1000, 1999);
            p.h2 = UintRange::from_u32(2000, 2999);
            p.h3 = UintRange::from_u32(3000, 3999);
            p.h4 = UintRange::from_u32(4000, 4999);
            p.random_trailers = true;
            p.validate().unwrap();
        }
        device.publish_snapshot();

        let (tx, _rx) = event_channel();
        let mut sink = WorkerSink::new(Arc::clone(&device.data), tx, Waker::none(), Logger::new());
        // Capture a stale snapshot holding `old_priv`'s MAC1 key before rotation.
        let mut stale_snapshot = sink.current_snapshot();
        let old_ptr = Arc::as_ptr(&stale_snapshot);

        // Rotate `private_key` on the control thread and publish.
        device.set_private_key(new_priv);
        device.publish_snapshot();

        // Build a trailed Response signed under `new_pub` whose total length
        // equals `S1 + 148` (exact Initiation size) and whose pad bytes at `S1`
        // match `H1`, with an unknown receiver index so ONLY MAC1 under the
        // rotated key can identify it as Response instead of Initiation.
        let mut resp_msg = vec![0x33u8; MESSAGE_RESPONSE_SIZE];
        resp_msg[..4].copy_from_slice(&2500u32.to_le_bytes());
        resp_msg[4..8].copy_from_slice(&0x1111u32.to_le_bytes());
        resp_msg[8..12].copy_from_slice(&0xdead_beefu32.to_le_bytes());
        CookieGenerator::new(&new_pub)
            .add_macs(&mut resp_msg, Instant::now())
            .unwrap();

        let mut wire_resp = vec![0x77u8; 16 + MESSAGE_INITIATION_SIZE];
        wire_resp[40..40 + MESSAGE_RESPONSE_SIZE].copy_from_slice(&resp_msg);
        wire_resp[16..20].copy_from_slice(&1500u32.to_le_bytes());

        let got = unmask(
            &mut sink,
            &mut stale_snapshot,
            Logger::new(),
            &mut wire_resp,
        );
        assert!(
            matches!(got, Some(Datagram::Handshake(MESSAGE_RESPONSE_TYPE, ref r)) if r.start == 40),
            "unmask must refresh snapshot before MAC1 disambiguation after live private_key rotation"
        );
        assert_ne!(
            Arc::as_ptr(&stale_snapshot),
            old_ptr,
            "unmask must update caller snapshot after refresh"
        );
    }

    #[test]
    fn rx_writer_does_not_deadlock_when_open_job_worker_panics() {
        use std::sync::Barrier;

        let pool = Arc::new(Pool::new(1).unwrap());
        let line = RxLine::new();
        line.set_writer(std::thread::current());

        let batch = Arc::new(RecvBatch::new(1));
        let sessions: SessionTable = Arc::new(Vec::new());
        let job = Arc::new(OpenJob {
            input: Mutex::new(Some(OpenInput {
                batch: Arc::clone(&batch),
                sessions: Arc::clone(&sessions),
            })),
            items: Vec::new(),
            opened: Mutex::new(Vec::new()),
            done: AtomicBool::new(false),
            wanted: AtomicBool::new(false),
            writer: Some(std::thread::current()),
        });

        let started = Arc::new(Barrier::new(2));
        let started_t = Arc::clone(&started);
        let task = OpenTask(Arc::clone(&job));
        pool.submit(Task::Closure(Box::new(move || {
            let _guard = task;
            started_t.wait();
            std::thread::sleep(Duration::from_millis(15));
            panic!("simulated RX crypto worker panic");
        })));
        started.wait();

        let mut device = Device::new(None, None, Logger::new());
        let snapshot = device.snapshot();
        {
            let mut state = line.lock();
            state.in_flight.push_back(OpenBatch::Pooled {
                batch,
                sessions,
                endpoints: Vec::new(),
                now: Instant::now(),
                snapshot,
                jobs: vec![Arc::clone(&job)],
                finished: 0,
            });
            line.in_flight_len.store(1, Ordering::Release);
        }
        line.close();

        let mut writer = RxWriter::new(Arc::clone(&pool), Arc::clone(&line));
        let io = RxIo {
            tun: None,
            logger: Logger::new(),
            wait_on_tun_wouldblock: false,
        };
        let start = Instant::now();
        writer.finish_all(&mut device, io, start + Duration::from_secs(2));
        assert!(job.done.load(Ordering::Acquire));
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "RxWriter stalled after OpenJob worker panic"
        );
        assert_eq!(
            line.lock().free.len(),
            1,
            "OpenJob unwind must release RecvBatch back into RxLine::free"
        );
    }

    #[test]
    fn rx_pool_enforces_plains_kept_bytes_and_tracks_bytes() {
        let pool = Arc::new(Pool::new(1).unwrap());
        let line = RxLine::new();
        let mut reader = RxReader::new(pool, Arc::clone(&line));

        // 16 KiB buffers: PLAINS_KEPT_BYTES (4 MiB) holds exactly 256 of them,
        // well below PLAINS_KEPT.
        let max_16k = PLAINS_KEPT_BYTES / PLAIN_KEPT_CAPACITY;
        let mut returned: Vec<Vec<u8>> = (0..max_16k + 20)
            .map(|_| Vec::with_capacity(PLAIN_KEPT_CAPACITY))
            .collect();
        // Also include one buffer above PLAIN_KEPT_CAPACITY which must be dropped.
        returned.push(Vec::with_capacity(PLAIN_KEPT_CAPACITY + 1));

        {
            let mut state = line.lock();
            RxWriter::push_free_plains(&mut returned, &mut state);
            assert!(returned.is_empty());
            assert_eq!(state.plains.len(), max_16k);
            assert_eq!(state.plains_bytes, max_16k * PLAIN_KEPT_CAPACITY);
            assert!(state.plains_bytes <= PLAINS_KEPT_BYTES);

            RxReader::absorb_plains(&mut reader.plains, &mut reader.plains_bytes, &mut state);
            assert!(state.plains.is_empty());
            assert_eq!(state.plains_bytes, 0);
        }
        assert_eq!(reader.plains.len(), max_16k);
        assert_eq!(reader.plains_bytes, max_16k * PLAIN_KEPT_CAPACITY);

        // Popping keeps `plains_bytes` accurate down to 0, and `absorb_plains`
        // also enforces PLAINS_KEPT_BYTES across multiple pushes.
        let popped = reader.take_plain();
        assert_eq!(popped.capacity(), PLAIN_KEPT_CAPACITY);
        assert_eq!(reader.plains_bytes, (max_16k - 1) * PLAIN_KEPT_CAPACITY);

        let mut more: Vec<Vec<u8>> = (0..5)
            .map(|_| Vec::with_capacity(PLAIN_KEPT_CAPACITY))
            .collect();
        {
            let mut state = line.lock();
            RxWriter::push_free_plains(&mut more, &mut state);
            assert_eq!(state.plains.len(), 5);
            RxReader::absorb_plains(&mut reader.plains, &mut reader.plains_bytes, &mut state);
            assert_eq!(state.plains_bytes, 0);
        }
        assert_eq!(reader.plains.len(), max_16k);
        assert_eq!(reader.plains_bytes, max_16k * PLAIN_KEPT_CAPACITY);

        while !reader.plains.is_empty() {
            let _ = reader.take_plain();
        }
        assert_eq!(reader.plains_bytes, 0);
    }

    #[test]
    fn handle_cookie_reply_ignores_keypair_index() {
        use crate::crypto::PrivateKey;
        use crate::device::cookie::CookieChecker;
        use crate::device::noise::MessageCookieReply;

        let dev_priv = PrivateKey::from_bytes([0x11u8; 32]);
        let peer_priv = PrivateKey::from_bytes([0x22u8; 32]);
        let peer_pub = peer_priv.public_key();

        let mut device = Device::new(None, None, Logger::new());
        device.set_private_key(dev_priv);
        device.new_peer(peer_pub).unwrap();
        let params = device.params().clone();
        device.peers.get(&peer_pub).unwrap().start(&params);

        let now = Instant::now();
        // Record a `last_mac1` on the peer's CookieGenerator by calling `add_macs`
        // on a dummy initiation-sized packet.
        let mut dummy_init = vec![0u8; MESSAGE_INITIATION_SIZE];
        device
            .peers
            .get(&peer_pub)
            .unwrap()
            .cookie_generator()
            .add_macs(&mut dummy_init, now)
            .unwrap();

        let mut checker = CookieChecker::new(&peer_pub);
        let kp_index = device.new_keypair_index(peer_pub).unwrap();
        let reply: MessageCookieReply = checker
            .create_reply(
                &dummy_init,
                kp_index,
                &[127, 0, 0, 1, 0x14, 0x50],
                MESSAGE_COOKIE_REPLY_TYPE,
                now,
            )
            .unwrap();

        // Cookie reply targeting a Keypair index must be ignored.
        device.handle_cookie_reply(
            &reply.to_bytes(),
            Endpoint::parse("127.0.0.1:51820").unwrap(),
            now,
        );
        assert!(
            !device
                .peers
                .get(&peer_pub)
                .unwrap()
                .cookie_generator()
                .has_cookie(),
            "cookie reply targeting IndexKind::Keypair must be ignored"
        );

        // Cookie reply targeting a Handshake index for the same peer succeeds.
        let hs_index = device.new_handshake_index(peer_pub).unwrap();
        let reply_hs = checker
            .create_reply(
                &dummy_init,
                hs_index,
                &[127, 0, 0, 1, 0x14, 0x50],
                MESSAGE_COOKIE_REPLY_TYPE,
                now,
            )
            .unwrap();
        device.handle_cookie_reply(
            &reply_hs.to_bytes(),
            Endpoint::parse("127.0.0.1:51820").unwrap(),
            now,
        );
        assert!(
            device
                .peers
                .get(&peer_pub)
                .unwrap()
                .cookie_generator()
                .has_cookie(),
            "cookie reply targeting IndexKind::Handshake must be consumed"
        );
    }

    #[test]
    fn write_fd_with_retry_polls_on_wouldblock_and_respects_flag_and_closing() {
        let mut fds = [-1 as libc::c_int; 2];
        // SAFETY: `fds` is a valid 2-int array for `pipe2`.
        assert_eq!(
            unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) },
            0
        );
        let read_fd = fds[0];
        let write_fd = fds[1];

        let fill_pipe = |fd: RawFd| {
            let chunk = [0x55u8; 4096];
            loop {
                // SAFETY: `fd` is an open non-blocking pipe write end.
                let n = unsafe { libc::write(fd, chunk.as_ptr().cast(), chunk.len()) };
                if n < 0 {
                    assert_eq!(io::Error::last_os_error().kind(), io::ErrorKind::WouldBlock);
                    break;
                }
            }
        };

        let write_payload = |fd: RawFd, payload: &[u8]| -> io::Result<usize> {
            // SAFETY: `fd` is an open non-blocking pipe write end.
            let n = unsafe { libc::write(fd, payload.as_ptr().cast(), payload.len()) };
            if n >= 0 {
                Ok(n as usize)
            } else {
                Err(io::Error::last_os_error())
            }
        };

        fill_pipe(write_fd);
        let mut device = Device::new(None, None, Logger::new());

        // 1. `wait_on_wouldblock == false` returns WouldBlock immediately without polling.
        let mut attempts = 0usize;
        let err = write_fd_with_retry(&device, write_fd, false, || {
            attempts += 1;
            write_payload(write_fd, b"pkt")
        })
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(attempts, 1);

        // 2. `wait_on_wouldblock == true` succeeds once background drainer frees pipe space.
        let drainer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(2));
            let mut buf = [0u8; 65536];
            // SAFETY: `read_fd` is an open pipe read end.
            unsafe { libc::read(read_fd, buf.as_mut_ptr().cast(), buf.len()) };
            read_fd
        });
        let mut attempts = 0usize;
        let n = write_fd_with_retry(&device, write_fd, true, || {
            attempts += 1;
            write_payload(write_fd, b"pkt")
        })
        .expect("retry should succeed once pipe drains");
        assert_eq!(n, 3);
        assert!(attempts >= 2);
        let read_fd = drainer.join().unwrap();

        // 3. `sink.closing() == true` aborts immediately even when `wait_on_wouldblock == true`.
        fill_pipe(write_fd);
        device.close();
        let mut attempts = 0usize;
        let err = write_fd_with_retry(&device, write_fd, true, || {
            attempts += 1;
            write_payload(write_fd, b"pkt")
        })
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(attempts, 1);

        // SAFETY: `read_fd` and `write_fd` are owned by this test and closed once.
        unsafe {
            libc::close(read_fd);
            libc::close(write_fd);
        }
    }

    #[test]
    fn recv_from_bind_unwind_restores_udp_batch_and_rx_scratch() {
        let mut device = Device::new(None, None, Logger::new());
        assert!(device.udp_batch.is_some());

        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            device.with_recv_batch(|_, _, _| {
                panic!("simulated unwind inside recv_batched");
            });
        }));
        assert!(panicked.is_err());
        assert!(
            device.udp_batch.is_some(),
            "udp_batch must be restored after panic unwind"
        );
    }

    #[test]
    fn finish_opened_batches_accounting_roam_promotion_and_keepalive() {
        use crate::device::noise::DerivedKeypair;
        use crate::device::peer::DEFAULT_UDP_WINDOW;

        let mut device = Device::new(None, None, Logger::new());
        device.params_mut().s4 = 16;
        let peer_key = PublicKey::from_bytes([0x41u8; 32]);
        device.new_peer(peer_key).unwrap();
        device.add_allowed_ip(
            &peer_key,
            crate::device::allowedips::IpPrefix::from_addr("10.0.0.0".parse().unwrap(), 24),
        );
        let params = device.params().clone();

        let kp_old = Keypair::from_derived(
            &DerivedKeypair {
                send_key: [0x11u8; 32],
                recv_key: [0x22u8; 32],
                is_initiator: true,
            },
            Instant::now(),
            10,
            100,
        );
        let kp_incoming = Keypair::from_derived(
            &DerivedKeypair {
                send_key: [0x33u8; 32],
                recv_key: [0x44u8; 32],
                is_initiator: false,
            },
            Instant::now(),
            20,
            200,
        );
        let ep0 = Endpoint::parse("192.0.2.1:51820").unwrap();
        let ep1 = Endpoint::parse("192.0.2.2:51820").unwrap();
        let kp_incoming_arc = {
            let peer = device.lookup_peer(&peer_key).unwrap();
            peer.start(&params);
            peer.set_endpoint(ep0.clone());
            peer.keypairs_mut().rotate(kp_old, true);
            peer.keypairs_mut().rotate(kp_incoming, false);
            Arc::clone(peer.keypairs().incoming().unwrap())
        };
        let snapshot = device.snapshot();
        let peer = Arc::clone(snapshot.peer(&peer_key).unwrap());

        let make_ipv4 = |len: usize| {
            let mut p = vec![0u8; len];
            p[0] = 0x45;
            p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
            p[12..16].copy_from_slice(&[10, 0, 0, 2]);
            p[16..20].copy_from_slice(&[10, 0, 0, 1]);
            p
        };

        let sessions = vec![SessionEntry {
            receiver: 20,
            peer_key,
            peer: Arc::clone(&peer),
            keypair: kp_incoming_arc,
        }];
        let endpoints = vec![ep0.clone(), ep1.clone()];
        let now = Instant::now();

        // Batch of 5 items on the same session:
        // 0: data (700 B) from ep0 -> promotes incoming (confirmed=true), window=732
        // 1: data (800 B) from ep0 -> window grows to 832
        // 2: duplicate counter 0 from ep0 -> rejected by replay filter, ignored
        // 3: keepalive (0 B) from ep1 -> flushes 832, roams to ep1 (resets window to 500)
        // 4: data (600 B) from ep1 -> window grows to 632
        let items = vec![
            OpenItem {
                counter: 0,
                content_start: 0,
                content_len: 0,
                session: 0,
                endpoint: 0,
                slot: 0,
            },
            OpenItem {
                counter: 1,
                content_start: 0,
                content_len: 0,
                session: 0,
                endpoint: 0,
                slot: 0,
            },
            OpenItem {
                counter: 0,
                content_start: 0,
                content_len: 0,
                session: 0,
                endpoint: 0,
                slot: 0,
            },
            OpenItem {
                counter: 2,
                content_start: 0,
                content_len: 0,
                session: 0,
                endpoint: 1,
                slot: 0,
            },
            OpenItem {
                counter: 3,
                content_start: 0,
                content_len: 0,
                session: 0,
                endpoint: 1,
                slot: 0,
            },
        ];
        let opened = vec![
            (true, make_ipv4(700)),
            (true, make_ipv4(800)),
            (true, make_ipv4(900)),
            (true, Vec::new()),
            (true, make_ipv4(600)),
        ];

        let mut gso = Coalescer::default();
        let mut plains = Vec::new();
        let io = RxIo {
            tun: None,
            logger: Logger::new(),
            wait_on_tun_wouldblock: false,
        };
        finish_opened(
            &mut device,
            io,
            &mut gso,
            &mut plains,
            &snapshot,
            &sessions,
            &endpoints,
            now,
            &items,
            opened,
        );

        assert_eq!(plains.len(), 5);
        assert_eq!(peer.keypairs().current().unwrap().local_index(), 20);
        assert!(peer.keypairs().incoming().is_none());
        assert_eq!(peer.endpoint(), Some(ep1));
        assert_eq!(
            peer.rx_bytes(),
            (700 + MESSAGE_TRANSPORT_SIZE
                + 800
                + MESSAGE_TRANSPORT_SIZE
                + MESSAGE_TRANSPORT_SIZE
                + 600
                + MESSAGE_TRANSPORT_SIZE) as u64
        );
        // Must reflect post-roam DEFAULT_UDP_WINDOW (500) grown to 600 + 16 + 16 = 632,
        // NOT pre-roam 832.
        assert_ne!(DEFAULT_UDP_WINDOW, 632);
        assert_eq!(
            peer.udp_window(),
            600 + MESSAGE_TRANSPORT_HEADER_SIZE as u32 + 16
        );
    }

    #[test]
    fn recv_pipelined_4way_rx_hdrprot_matches_single_packet_unmask() {
        use crate::crypto::{ChaCha20Poly1305Cipher, HeaderCipherKey, PrivateKey, TAG_SIZE};
        use crate::device::noise::DerivedKeypair;

        let mut device = Device::new(None, None, Logger::new());
        {
            let p = device.params_mut();
            p.s4 = 16;
            p.h4 = UintRange::from_u32(700, 800);
            p.header_protection_key = HeaderCipherKey::from_bytes([0x42u8; 32]);
        }
        let params = device.params().clone();
        let peer_key = PrivateKey::from_bytes([0x51u8; 32]).public_key();
        device.new_peer(peer_key).unwrap();
        let key = [0x33u8; 32];
        let local_index = device.new_keypair_index(peer_key).unwrap();
        let kp = Keypair::from_derived(
            &DerivedKeypair {
                send_key: [0x11u8; 32],
                recv_key: key,
                is_initiator: true,
            },
            Instant::now(),
            local_index,
            0x9988_7766,
        );
        {
            let peer = device.lookup_peer(&peer_key).unwrap();
            peer.start(&params);
            peer.keypairs_mut().rotate(kp, true);
        }
        device.publish_snapshot();
        let mut snapshot = device.snapshot();
        let endpoint = Endpoint::parse("127.0.0.1:51820").unwrap();
        let s4 = params.s4 as usize;

        for count in [1usize, 3, 4, 5, 8, 16] {
            let plain_len = 64usize;
            let wire_len = s4 + MESSAGE_TRANSPORT_HEADER_SIZE + plain_len + TAG_SIZE;
            let mut gro_payload = Vec::with_capacity(count * wire_len);
            let mut expected_plains = Vec::with_capacity(count);
            let mut single_unmasked = Vec::with_capacity(count);

            for i in 0..count {
                let mut plain = vec![0x45u8; plain_len];
                plain[1] = i as u8;
                expected_plains.push(plain.clone());

                let mut wire = vec![0u8; wire_len];
                for (b_idx, b) in wire[..s4].iter_mut().enumerate() {
                    *b = ((i * 19 + b_idx * 7 + 3) & 0xff) as u8;
                }
                wire[s4..s4 + 4].copy_from_slice(&750u32.to_le_bytes());
                wire[s4 + 4..s4 + 8].copy_from_slice(&local_index.to_le_bytes());
                wire[s4 + 8..s4 + 16].copy_from_slice(&(i as u64).to_le_bytes());
                wire[s4 + MESSAGE_TRANSPORT_HEADER_SIZE
                    ..s4 + MESSAGE_TRANSPORT_HEADER_SIZE + plain_len]
                    .copy_from_slice(&plain);
                let mut nonce12 = [0u8; 12];
                nonce12[4..].copy_from_slice(&(i as u64).to_le_bytes());
                ChaCha20Poly1305Cipher::new(&key)
                    .seal_in_place(
                        &mut wire[s4 + MESSAGE_TRANSPORT_HEADER_SIZE..],
                        &nonce12,
                        &[],
                        plain_len,
                    )
                    .unwrap();
                let (pad_slice, rest) = wire.split_at_mut(s4);
                hdrprot::apply_with_pad(
                    &params.header_protection_key,
                    pad_slice,
                    &mut rest[..MESSAGE_TRANSPORT_HEADER_SIZE],
                );

                let mut single_copy = wire.clone();
                let mut snap_copy = Arc::clone(&snapshot);
                let dg = unmask(&mut device, &mut snap_copy, Logger::new(), &mut single_copy);
                assert!(matches!(dg, Some(Datagram::Transport(off)) if off == s4));
                single_unmasked.push(single_copy);

                gro_payload.extend_from_slice(&wire);
            }

            let mut sessions = Vec::new();
            let mut items = Vec::new();
            let mut expire = snapshot.params().keychain_expire_time();
            process_pipelined_slot(
                &mut device,
                &mut snapshot,
                Logger::new(),
                &mut gro_payload,
                wire_len,
                &mut sessions,
                &endpoint,
                0,
                0,
                Instant::now(),
                &mut expire,
                &mut items,
            );

            assert_eq!(items.len(), count, "count={count}");
            assert_eq!(
                gro_payload.chunks(wire_len).collect::<Vec<_>>(),
                single_unmasked
                    .iter()
                    .map(Vec::as_slice)
                    .collect::<Vec<_>>()
            );
            for (i, item) in items.iter().enumerate() {
                let start = item.content_start as usize;
                let end = start + item.content_len as usize;
                let mut opened = Vec::new();
                assert!(open_transport(
                    &sessions[item.session as usize].keypair,
                    item.counter,
                    &gro_payload[start..end],
                    &mut opened,
                ));
                assert_eq!(opened, expected_plains[i], "count={count} idx={i}");
            }
        }
    }

    #[test]
    fn recv_pipelined_cross_slot_4way_hdrprot_decrypts_variable_size_awg_datagrams() {
        use crate::conn::UdpBind;
        use crate::crypto::{ChaCha20Poly1305Cipher, PrivateKey, TAG_SIZE};
        use crate::device::noise::DerivedKeypair;

        let mut device = Device::new(None, None, Logger::new());
        {
            let p = device.params_mut();
            p.s4 = 32;
            p.h4 = UintRange::from_u32(4, 4);
            p.header_protection_key = HeaderCipherKey::from_bytes([0x5au8; 32]);
        }
        let params = device.params().clone();
        let peer_key = PrivateKey::from_bytes([0x61u8; 32]).public_key();
        device.new_peer(peer_key).unwrap();
        let recv_key = [0x44u8; 32];
        let local_index = device.new_keypair_index(peer_key).unwrap();
        let kp = Keypair::from_derived(
            &DerivedKeypair {
                send_key: [0x22u8; 32],
                recv_key,
                is_initiator: true,
            },
            Instant::now(),
            local_index,
            0x1122_3344,
        );
        {
            let peer = device.lookup_peer(&peer_key).unwrap();
            peer.start(&params);
            peer.keypairs_mut().rotate(kp, true);
        }
        device.publish_snapshot();
        let snapshot = device.snapshot();
        let s4 = params.s4 as usize;

        let (sender, _) = UdpBind::open(0).unwrap();
        let (receiver_bind, rx_port) = UdpBind::open(0).unwrap();
        let dst = Endpoint::parse(&format!("127.0.0.1:{rx_port}")).unwrap();

        // Variable-length datagrams (9 packets: 2 full 4-slot batches + 1 remainder),
        // exercising cross-slot 4-way hdrprot across slots that UDP GRO cannot coalesce.
        let mut expected_plains = Vec::new();
        let mut wires = Vec::new();
        for idx in 0..9usize {
            let plain_len = 64 + idx * 17;
            let mut plain = vec![0u8; plain_len];
            plain[0] = 0x45;
            plain[2..4].copy_from_slice(&(plain_len as u16).to_be_bytes());
            plain[12..16].copy_from_slice(&[10, 0, 0, 2]);
            plain[16..20].copy_from_slice(&[10, 0, 0, 1]);
            for (b_i, b) in plain[20..].iter_mut().enumerate() {
                *b = ((idx * 29 + b_i) & 0xff) as u8;
            }
            expected_plains.push(plain.clone());

            let mut wire = vec![0u8; s4 + MESSAGE_TRANSPORT_HEADER_SIZE + plain_len + TAG_SIZE];
            for (p_i, b) in wire[..s4].iter_mut().enumerate() {
                *b = ((idx * 53 + p_i + 3) & 0xff) as u8;
            }
            wire[s4..s4 + 4].copy_from_slice(&4u32.to_le_bytes());
            wire[s4 + 4..s4 + 8].copy_from_slice(&local_index.to_le_bytes());
            wire[s4 + 8..s4 + 16].copy_from_slice(&(idx as u64).to_le_bytes());
            wire[s4 + MESSAGE_TRANSPORT_HEADER_SIZE
                ..s4 + MESSAGE_TRANSPORT_HEADER_SIZE + plain_len]
                .copy_from_slice(&plain);
            let mut nonce12 = [0u8; 12];
            nonce12[4..].copy_from_slice(&(idx as u64).to_le_bytes());
            ChaCha20Poly1305Cipher::new(&recv_key)
                .seal_in_place(
                    &mut wire[s4 + MESSAGE_TRANSPORT_HEADER_SIZE..],
                    &nonce12,
                    &[],
                    plain_len,
                )
                .unwrap();
            let (pad_slice, rest) = wire.split_at_mut(s4);
            hdrprot::apply_with_pad(
                &params.header_protection_key,
                pad_slice,
                &mut rest[..MESSAGE_TRANSPORT_HEADER_SIZE],
            );
            wires.push(wire);
        }
        assert_eq!(sender.send_batch(&wires, &dst).unwrap(), wires.len());

        let mut batch = RecvBatch::new(RECV_BATCH);
        let mut received = 0usize;
        let mut got_plains = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut snap = snapshot;
        while received < wires.len() && Instant::now() < deadline {
            match receiver_bind.recv_batch(IpFamily::V4, &mut batch) {
                Ok(n) if n > 0 => {
                    let mut sessions = Vec::new();
                    let mut endpoints = Vec::new();
                    let mut items = Vec::new();
                    let mut expire = snap.params().keychain_expire_time();
                    process_pipelined_batch(
                        &mut device,
                        &mut snap,
                        Logger::new(),
                        &mut batch,
                        n,
                        &mut sessions,
                        &mut endpoints,
                        Instant::now(),
                        &mut expire,
                        &mut items,
                    );
                    assert_eq!(endpoints.len(), 1, "all slots deduplicate to one endpoint");
                    for item in &items {
                        let start = item.content_start as usize;
                        let end = start + item.content_len as usize;
                        let mut opened = Vec::new();
                        let payload = batch.payload(item.slot as usize).unwrap();
                        assert!(open_transport(
                            &sessions[item.session as usize].keypair,
                            item.counter,
                            &payload[start..end],
                            &mut opened,
                        ));
                        got_plains.push((item.counter as usize, opened));
                    }
                    received += items.len();
                }
                _ => std::thread::sleep(Duration::from_millis(1)),
            }
        }
        got_plains.sort_by_key(|(c, _)| *c);
        assert_eq!(got_plains.len(), expected_plains.len());
        for ((counter, opened), expected) in got_plains.iter().zip(expected_plains.iter()) {
            assert_eq!(opened, expected, "mismatch at counter={counter}");
        }
        let _ = peer_key;
    }
}
