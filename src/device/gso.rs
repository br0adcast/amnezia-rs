//! Userspace TCP coalescing for the TUN write path.
//!
//! Writing a decrypted packet costs one `write(2)` each, and that is the last
//! per-packet syscall left on the receive side. A run of consecutive segments
//! of one TCP connection can instead be handed over as a single buffer with a
//! `virtio_net_hdr` that tells the kernel how to cut it back up — the same deal
//! a NIC's receive offload strikes, done here in userspace.
//!
//! The rules below are deliberately strict. Anything that does not obviously
//! belong to the same byte stream is passed through untouched, because a wrong
//! merge corrupts a connection silently while a missed merge only costs a
//! syscall. For the same reason a segment joins a run only if its checksums
//! are good: the run goes to the kernel with a checksum it finishes over
//! whatever the run holds, so a segment damaged on its way to the peer would
//! otherwise reach the application as good data.

use crate::tun::{
    VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_NONE, VIRTIO_NET_HDR_GSO_TCPV4,
    VIRTIO_NET_HDR_GSO_TCPV6, VNET_HDR_LEN,
};

/// IPv4/IPv6 protocol number for TCP.
const TCP_PROTO: u8 = 6;
/// Offset of the checksum field inside the TCP header.
const TCP_CSUM_OFFSET: usize = 16;
/// Largest buffer handed to one write: an IPv4 total-length field cannot
/// describe more, and the kernel rejects anything longer.
const MAX_SUPER_PACKET: usize = 65_535;

/// TCP flag bits.
const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_PSH: u8 = 0x08;
const TCP_ACK: u8 = 0x10;
const TCP_URG: u8 = 0x20;
const TCP_ECE: u8 = 0x40;
const TCP_CWR: u8 = 0x80;

/// What the caller must do with the packet it just offered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Push {
    /// Added to the run; do not write it.
    Absorbed,
    /// Never coalescable. Flush any held run, then write this packet as is.
    PassThrough,
    /// Cannot extend the held run. Flush it, then offer the packet again.
    Flush,
}

/// The connection a run belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Key {
    v6: bool,
    src: [u8; 16],
    dst: [u8; 16],
    sport: u16,
    dport: u16,
}

/// The run being accumulated.
#[derive(Debug)]
struct Run {
    key: Key,
    iph_len: usize,
    tcph_len: usize,
    /// Payload length of every segment but the last.
    gso_size: usize,
    /// Sequence number the next segment must carry.
    next_seq: u32,
    segments: usize,
    /// A short segment ended the run; nothing more may be appended.
    closed: bool,
    /// Whether the first segment's checksums were checked: they are the first
    /// time another segment would join it.
    checked: bool,
}

/// One parsed TCP-over-IP packet.
struct Parsed {
    key: Key,
    iph_len: usize,
    tcph_len: usize,
    payload_len: usize,
    seq: u32,
    flags: u8,
}

/// Accumulates consecutive segments of one connection into a single buffer.
pub struct Coalescer {
    buf: Vec<u8>,
    hdr: [u8; VNET_HDR_LEN],
    run: Option<Run>,
}

impl Default for Coalescer {
    fn default() -> Self {
        Coalescer::new()
    }
}

impl Coalescer {
    pub fn new() -> Coalescer {
        Coalescer {
            buf: Vec::new(),
            hdr: [0u8; VNET_HDR_LEN],
            run: None,
        }
    }

    /// Whether a run is being held.
    pub fn is_empty(&self) -> bool {
        self.run.is_none()
    }

    /// Number of segments in the held run.
    pub fn segments(&self) -> usize {
        self.run.as_ref().map_or(0, |run| run.segments)
    }

    /// Offer `packet` to the run. See [`Push`] for what each answer requires.
    pub fn push(&mut self, packet: &[u8]) -> Push {
        let Some(parsed) = parse(packet) else {
            return if self.run.is_some() {
                Push::Flush
            } else {
                Push::PassThrough
            };
        };
        // Only plain data segments join runs: ACK set, PSH allowed. One that
        // opens, closes or resets a connection, or carries urgent data or a
        // congestion signal (ECE, CWR), has meaning that per-segment splitting
        // would have to replicate, so it stays out of runs entirely.
        if parsed.flags & TCP_ACK == 0
            || parsed.flags & (TCP_SYN | TCP_FIN | TCP_RST | TCP_URG | TCP_ECE | TCP_CWR) != 0
        {
            return if self.run.is_some() {
                Push::Flush
            } else {
                Push::PassThrough
            };
        }

        match self.run.as_mut() {
            None => {
                // Pure ACKs and leading PSH segments can never merge with a
                // following segment (`closed` would immediately be true), so
                // skip copying into `self.buf` and write them straight out.
                if parsed.payload_len == 0 || parsed.flags & TCP_PSH != 0 {
                    return Push::PassThrough;
                }
                self.buf.clear();
                self.buf.extend_from_slice(packet);
                self.run = Some(Run {
                    key: parsed.key,
                    iph_len: parsed.iph_len,
                    tcph_len: parsed.tcph_len,
                    gso_size: parsed.payload_len,
                    next_seq: parsed.seq.wrapping_add(parsed.payload_len as u32),
                    segments: 1,
                    closed: false,
                    checked: false,
                });
                Push::Absorbed
            }
            Some(run) => {
                if run.closed
                    || run.key != parsed.key
                    || run.iph_len != parsed.iph_len
                    || run.tcph_len != parsed.tcph_len
                    || run.next_seq != parsed.seq
                    || parsed.payload_len == 0
                    || parsed.payload_len > run.gso_size
                    || self.buf.len() + parsed.payload_len > MAX_SUPER_PACKET
                    || !same_headers(
                        &self.buf,
                        packet,
                        run.key.v6,
                        run.iph_len,
                        run.tcph_len,
                        run.segments,
                    )
                {
                    return Push::Flush;
                }
                // Both segments must be ones the stack would take alone (Go
                // checks the same, `tun/offload_linux.go`). A damaged one is
                // left alone, for its receiver to drop: offered again, it heads
                // a run that nothing joins.
                if !run.checked {
                    if !checksums_valid(&self.buf, &run.key, run.iph_len) {
                        return Push::Flush;
                    }
                    run.checked = true;
                }
                if !checksums_valid(packet, &run.key, run.iph_len) {
                    return Push::Flush;
                }
                let payload_at = parsed.iph_len + parsed.tcph_len;
                self.buf.extend_from_slice(&packet[payload_at..]);
                run.next_seq = run.next_seq.wrapping_add(parsed.payload_len as u32);
                run.segments += 1;
                // Only the final segment may be short; once one arrives the run
                // can no longer grow without breaking the fixed segment size.
                // A push ends the run as well.
                let push = parsed.flags & TCP_PSH != 0;
                run.closed = parsed.payload_len < run.gso_size || push;
                if push {
                    // The run is written with its first segment's header, and
                    // the kernel puts PSH back on the last piece when it splits
                    // the run, which is where the sender had it.
                    self.buf[run.iph_len + 13] |= TCP_PSH;
                }
                Push::Absorbed
            }
        }
    }

    /// Finalise the held run and return the header and buffer to write.
    ///
    /// A single-segment run is returned untouched behind a zeroed header, so
    /// the common case where nothing could be merged is byte-for-byte what the
    /// unbatched path would have written.
    pub fn finish(&mut self) -> Option<(&[u8; VNET_HDR_LEN], &[u8])> {
        let run = self.run.as_ref()?;
        self.hdr = [0u8; VNET_HDR_LEN];
        if run.segments > 1 {
            let iph_len = run.iph_len;
            let tcph_len = run.tcph_len;
            let total = self.buf.len();
            let tcp_len = total - iph_len;

            if run.key.v6 {
                let payload = (total - iph_len) as u16;
                self.buf[4..6].copy_from_slice(&payload.to_be_bytes());
            } else {
                self.buf[2..4].copy_from_slice(&(total as u16).to_be_bytes());
                self.buf[10..12].copy_from_slice(&[0, 0]);
                let sum = ipv4_header_sum(&self.buf[..iph_len]);
                self.buf[10..12].copy_from_slice(&(!fold(sum)).to_be_bytes());
            }

            // `NEEDS_CSUM` means "the field holds the pseudo-header sum, finish
            // it": the kernel adds the payload sum and complements. Anything
            // already in the field would be counted twice, so it is rebuilt.
            let pseudo = pseudo_header_sum(&run.key, tcp_len);
            let at = iph_len + TCP_CSUM_OFFSET;
            self.buf[at..at + 2].copy_from_slice(&fold(pseudo).to_be_bytes());

            self.hdr[0] = VIRTIO_NET_HDR_F_NEEDS_CSUM;
            self.hdr[1] = if run.key.v6 {
                VIRTIO_NET_HDR_GSO_TCPV6
            } else {
                VIRTIO_NET_HDR_GSO_TCPV4
            };
            self.hdr[2..4].copy_from_slice(&((iph_len + tcph_len) as u16).to_le_bytes());
            self.hdr[4..6].copy_from_slice(&(run.gso_size as u16).to_le_bytes());
            self.hdr[6..8].copy_from_slice(&(iph_len as u16).to_le_bytes());
            self.hdr[8..10].copy_from_slice(&(TCP_CSUM_OFFSET as u16).to_le_bytes());
        }
        Some((&self.hdr, &self.buf))
    }

    /// Drop the held run. Call after writing what [`Coalescer::finish`] gave.
    pub fn clear(&mut self) {
        self.run = None;
        self.buf.clear();
    }
}

/// Parse a TCP-over-IPv4/IPv6 packet, rejecting anything a run must not hold.
fn parse(packet: &[u8]) -> Option<Parsed> {
    let version = packet.first()? >> 4;
    let (v6, iph_len, proto, total_len, src, dst) = match version {
        4 => {
            if packet.len() < 20 {
                return None;
            }
            // IP options would have to repeat segment by segment; the kernel's
            // own receive offload does not merge them either.
            if packet[0] & 0x0f != 5 {
                return None;
            }
            let ihl = 20;
            // Fragments carry no usable TCP header beyond the first, and the
            // more-fragments bit makes per-segment splitting meaningless.
            let frag = u16::from_be_bytes([packet[6], packet[7]]);
            if frag & 0x3fff != 0 {
                return None;
            }
            let total = u16::from_be_bytes([packet[2], packet[3]]) as usize;
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src[..4].copy_from_slice(&packet[12..16]);
            dst[..4].copy_from_slice(&packet[16..20]);
            (false, ihl, packet[9], total, src, dst)
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            let payload = u16::from_be_bytes([packet[4], packet[5]]) as usize;
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src.copy_from_slice(&packet[8..24]);
            dst.copy_from_slice(&packet[24..40]);
            // Only a bare TCP next header; extension headers would move the
            // transport header and change `csum_start`.
            (true, 40, packet[6], payload + 40, src, dst)
        }
        _ => return None,
    };
    // Bytes past the IP length are not part of the packet; appended to a run
    // they would turn into payload.
    if proto != TCP_PROTO || total_len != packet.len() || total_len < iph_len {
        return None;
    }
    let tcp = packet.get(iph_len..total_len)?;
    if tcp.len() < 20 {
        return None;
    }
    let tcph_len = (tcp[12] >> 4) as usize * 4;
    if tcph_len < 20 || tcp.len() < tcph_len {
        return None;
    }
    Some(Parsed {
        key: Key {
            v6,
            src,
            dst,
            sport: u16::from_be_bytes([tcp[0], tcp[1]]),
            dport: u16::from_be_bytes([tcp[2], tcp[3]]),
        },
        iph_len,
        tcph_len,
        payload_len: tcp.len() - tcph_len,
        seq: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
        flags: tcp[13],
    })
}

/// Whether `packet` repeats, field for field, what the kernel copies from the
/// run's first segment (`first`) into every piece when it splits the run: the
/// IP fields other than length, ID and checksum, and the TCP acknowledgement,
/// window and options. For IPv4 packets with DF=0 (non-atomic under RFC 6864),
/// the IP ID must advance by 1 per segment so splitting restores the original IDs.
/// Linux's own receive offload (`inet_gro_receive`, `ipv6_gro_receive`,
/// `tcp_gro_receive`) asks the same before it merges.
fn same_headers(
    first: &[u8],
    packet: &[u8],
    v6: bool,
    iph_len: usize,
    tcph_len: usize,
    segments: usize,
) -> bool {
    let ip_same = if v6 {
        // Version, traffic class and flow label, then the hop limit.
        first[..4] == packet[..4] && first[7] == packet[7]
    } else {
        // TOS, TTL and the don't-fragment/reserved bits (MF and offset are 0).
        let base_match = first[1] == packet[1] && first[8] == packet[8] && first[6] == packet[6];
        // Under RFC 6864, IP ID is only meaningful when DF == 0. Require
        // sequential IDs for DF == 0 so GSO splitting preserves them.
        let id_ok = if first[6] & 0x40 == 0 {
            let first_id = u16::from_be_bytes([first[4], first[5]]);
            let pkt_id = u16::from_be_bytes([packet[4], packet[5]]);
            pkt_id == first_id.wrapping_add(segments as u16)
        } else {
            true
        };
        base_match && id_ok
    };
    let tcp = iph_len;
    ip_same
        && first[tcp + 8..tcp + 12] == packet[tcp + 8..tcp + 12]
        && first[tcp + 12] == packet[tcp + 12]
        && first[tcp + 14..tcp + 16] == packet[tcp + 14..tcp + 16]
        && first[tcp + 20..tcp + tcph_len] == packet[tcp + 20..tcp + tcph_len]
}

/// Fast inline one's-complement sum over an IPv4 header (direct 5-word sum
/// for the standard 20-byte header; falls back to `ones_complement` when IP
/// options are present).
#[inline]
fn ipv4_header_sum(hdr: &[u8]) -> u32 {
    if let Ok(hdr20) = <&[u8; 20]>::try_from(hdr) {
        let sum = u64::from(u32::from_le_bytes([hdr20[0], hdr20[1], hdr20[2], hdr20[3]]))
            + u64::from(u32::from_le_bytes([hdr20[4], hdr20[5], hdr20[6], hdr20[7]]))
            + u64::from(u32::from_le_bytes([
                hdr20[8], hdr20[9], hdr20[10], hdr20[11],
            ]))
            + u64::from(u32::from_le_bytes([
                hdr20[12], hdr20[13], hdr20[14], hdr20[15],
            ]))
            + u64::from(u32::from_le_bytes([
                hdr20[16], hdr20[17], hdr20[18], hdr20[19],
            ]));
        return u32::from(fold64(sum).swap_bytes());
    }
    ones_complement(hdr, 0)
}

/// Sum of the TCP pseudo-header over `(src, dst, TCP_PROTO, tcp_len)`, unfolded.
#[inline]
fn tcp_pseudo_sum(src: &[u8], dst: &[u8], v6: bool, tcp_len: usize) -> u32 {
    let addr_sum = if v6 {
        let s0 = u64::from_le_bytes(src[0..8].try_into().unwrap());
        let s1 = u64::from_le_bytes(src[8..16].try_into().unwrap());
        let d0 = u64::from_le_bytes(dst[0..8].try_into().unwrap());
        let d1 = u64::from_le_bytes(dst[8..16].try_into().unwrap());
        let sum = u128::from(s0) + u128::from(s1) + u128::from(d0) + u128::from(d1);
        u32::from(fold128(sum).swap_bytes())
    } else {
        let s = u32::from_le_bytes(src[..4].try_into().unwrap());
        let d = u32::from_le_bytes(dst[..4].try_into().unwrap());
        u32::from(fold64(u64::from(s) + u64::from(d)).swap_bytes())
    };
    addr_sum + (TCP_PROTO as u32) + (tcp_len as u32)
}

/// Sum of the TCP pseudo-header, unfolded.
#[inline]
fn pseudo_header_sum(key: &Key, tcp_len: usize) -> u32 {
    tcp_pseudo_sum(&key.src, &key.dst, key.v6, tcp_len)
}

/// Validates the IPv4 header and TCP checksums of a plain TCP/IPv4 packet
/// (used by benchmarks alongside [`Coalescer`] and [`split`]).
pub fn verify_tcp_ipv4_checksums(packet: &[u8]) -> bool {
    let Some(parsed) = parse(packet) else {
        return false;
    };
    !parsed.key.v6 && checksums_valid(packet, &parsed.key, parsed.iph_len)
}

/// Computes the RFC 1071 one's-complement checksum over `data` (used by
/// benchmarks alongside [`Coalescer`] and [`split`]).
pub fn ones_complement_checksum(data: &[u8]) -> u16 {
    !fold(ones_complement(data, 0))
}

/// Whether the stack would take `packet` as it is: its IPv4 header checksum,
/// and its TCP checksum over the pseudo-header, header and payload.
fn checksums_valid(packet: &[u8], key: &Key, iph_len: usize) -> bool {
    if !key.v6 && fold(ipv4_header_sum(&packet[..iph_len])) != 0xffff {
        return false;
    }
    let pseudo = pseudo_header_sum(key, packet.len() - iph_len);
    fold(ones_complement(&packet[iph_len..], pseudo)) == 0xffff
}

/// One's-complement sum of `data`, continuing from `start`, folded to 16 bits
/// (0 only when both are 0). The sum does not depend on byte order (RFC 1071,
/// 2.B), so wider little-endian words are summed without byte swaps and folded
/// modulo `2^16 - 1` before a single final byte swap.
fn ones_complement(data: &[u8], start: u32) -> u32 {
    #[cfg(target_arch = "x86_64")]
    if data.len() >= 64 && has_avx2() {
        // SAFETY: `has_avx2()` verified AVX2 support on this CPU.
        return unsafe { ones_complement_avx2(data, start) };
    }
    ones_complement_portable(data, start)
}

#[inline]
fn finish_tail(rem: &[u8], mut acc: u128) -> u32 {
    let (chunks8, rem) = rem.as_chunks::<8>();
    for chunk in chunks8 {
        acc += u128::from(u64::from_le_bytes(*chunk));
    }
    let (chunks2, last) = rem.as_chunks::<2>();
    for word in chunks2 {
        acc += u128::from(u16::from_le_bytes(*word));
    }
    if let [last] = last {
        acc += u128::from(*last);
    }
    u32::from(fold128(acc).swap_bytes())
}

fn ones_complement_portable(data: &[u8], start: u32) -> u32 {
    let acc = u128::from(fold64(u64::from(start)).swap_bytes());
    let (chunks32, rem) = data.as_chunks::<32>();
    let (mut s0, mut s1, mut s2, mut s3) = (0u128, 0u128, 0u128, 0u128);
    for chunk in chunks32 {
        s0 += u128::from(u64::from_le_bytes(chunk[0..8].try_into().unwrap()));
        s1 += u128::from(u64::from_le_bytes(chunk[8..16].try_into().unwrap()));
        s2 += u128::from(u64::from_le_bytes(chunk[16..24].try_into().unwrap()));
        s3 += u128::from(u64::from_le_bytes(chunk[24..32].try_into().unwrap()));
    }
    finish_tail(rem, acc + s0 + s1 + s2 + s3)
}

#[cfg(target_arch = "x86_64")]
static AVX2_CACHE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

#[cfg(target_arch = "x86_64")]
#[inline]
fn has_avx2() -> bool {
    use std::sync::atomic::Ordering;
    match AVX2_CACHE.load(Ordering::Relaxed) {
        2 => true,
        1 => false,
        _ => {
            let detected = std::arch::is_x86_feature_detected!("avx2");
            AVX2_CACHE.store(if detected { 2 } else { 1 }, Ordering::Relaxed);
            detected
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn ones_complement_avx2(data: &[u8], start: u32) -> u32 {
    use core::arch::x86_64::*;

    let mut acc = u128::from(fold64(u64::from(start)).swap_bytes());
    let (chunks64, rem) = data.as_chunks::<64>();
    let mask32 = _mm256_set1_epi64x(0xffff_ffff);

    // Chunk at `1 << 24` 64B blocks (1 GiB) so the combined 8-way 64-bit
    // lane sum (`<= 8 * 2^24 * (2^32 - 1) < 2^59`) can never overflow `u64`.
    for block in chunks64.chunks(1 << 24) {
        let mut acc0 = _mm256_setzero_si256();
        let mut acc1 = _mm256_setzero_si256();
        let mut acc2 = _mm256_setzero_si256();
        let mut acc3 = _mm256_setzero_si256();

        for chunk in block {
            let ptr = chunk.as_ptr();
            // SAFETY: `chunk` is 64 bytes (`2 * 32`), valid for unaligned loads.
            let v0 = unsafe { _mm256_loadu_si256(ptr.cast::<__m256i>()) };
            let v1 = unsafe { _mm256_loadu_si256(ptr.add(32).cast::<__m256i>()) };

            acc0 = _mm256_add_epi64(acc0, _mm256_and_si256(v0, mask32));
            acc1 = _mm256_add_epi64(acc1, _mm256_srli_epi64(v0, 32));
            acc2 = _mm256_add_epi64(acc2, _mm256_and_si256(v1, mask32));
            acc3 = _mm256_add_epi64(acc3, _mm256_srli_epi64(v1, 32));
        }

        let sum01 = _mm256_add_epi64(acc0, acc1);
        let sum23 = _mm256_add_epi64(acc2, acc3);
        let sum_all = _mm256_add_epi64(sum01, sum23);
        let lo128 = _mm256_castsi256_si128(sum_all);
        let hi128 = _mm256_extracti128_si256(sum_all, 1);
        let sum128 = _mm_add_epi64(lo128, hi128);
        let l0 = _mm_cvtsi128_si64(sum128) as u64;
        let l1 = _mm_extract_epi64(sum128, 1) as u64;
        acc += u128::from(l0) + u128::from(l1);
    }

    finish_tail(rem, acc)
}

/// Fold a 128-bit running sum into 16 bits.
#[inline]
fn fold128(sum: u128) -> u16 {
    let lo = sum as u64;
    let hi = (sum >> 64) as u64;
    let (s, carry) = lo.overflowing_add(hi);
    fold64(s.wrapping_add(u64::from(carry)))
}

/// Fold a 64-bit running sum into 16 bits.
#[inline]
fn fold64(mut sum: u64) -> u16 {
    sum = (sum & 0xffff_ffff) + (sum >> 32);
    sum = (sum & 0xffff_ffff) + (sum >> 32);
    sum = (sum & 0xffff) + (sum >> 16);
    ((sum & 0xffff) + (sum >> 16)) as u16
}

/// Fold a running sum into 16 bits.
#[inline]
fn fold(mut sum: u32) -> u16 {
    sum = (sum & 0xffff) + (sum >> 16);
    ((sum & 0xffff) + (sum >> 16)) as u16
}

/// Reasons a super-packet cannot be split.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitError {
    /// A `gso_type` this build does not produce and cannot safely cut up.
    UnsupportedGsoType(u8),
    /// The header lengths disagree with the buffer.
    Malformed,
}

/// Mask for the segmentation type; only the ECN flag bit (`0x80`) is ignored.
const GSO_TYPE_MASK: u8 = 0x7f;

/// Whether a header describes an ordinary, fully-checksummed packet — the case
/// that needs no work at all.
pub fn is_plain(hdr: &[u8; VNET_HDR_LEN]) -> bool {
    hdr[0] == 0 && hdr[1] & GSO_TYPE_MASK == VIRTIO_NET_HDR_GSO_NONE
}

/// Split a `virtio_net_hdr` super-packet into wire-ready IP packets.
///
/// The kernel hands over one large buffer plus the recipe for cutting it: a
/// header length, a segment size, and the promise that the transport checksum
/// is only half-computed. This undoes exactly that — the reverse of
/// [`Coalescer`] — because everything downstream (padding, sealing, the peer's
/// stack) expects ordinary packets.
///
/// `emit` is called once per segment, in order. A single packet that merely
/// carries an unfinished checksum is completed and emitted as is.
pub fn split(
    hdr: &[u8; VNET_HDR_LEN],
    packet: &[u8],
    scratch: &mut Vec<u8>,
    emit: impl FnMut(&[u8]),
) -> Result<(), SplitError> {
    if (hdr[1] & GSO_TYPE_MASK) == VIRTIO_NET_HDR_GSO_NONE
        && (hdr[0] & VIRTIO_NET_HDR_F_NEEDS_CSUM) == 0
    {
        let mut emit = emit;
        emit(packet);
        return Ok(());
    }
    struct BorrowedTarget<'a, F> {
        scratch: &'a mut Vec<u8>,
        emit: F,
    }
    impl<F: FnMut(&[u8])> SegmentTarget for BorrowedTarget<'_, F> {
        fn take_buf(&mut self) -> Vec<u8> {
            self.scratch.clear();
            std::mem::take(self.scratch)
        }
        fn emit(&mut self, segment: Vec<u8>) {
            (self.emit)(&segment);
            *self.scratch = segment;
        }
    }
    split_target(hdr, packet, 0, &mut BorrowedTarget { scratch, emit })
}

/// Split a `virtio_net_hdr` super-packet directly into caller-provided buffers.
///
/// Same semantics as [`split`], but acquires each output buffer via `alloc` and
/// hands ownership to `emit` so callers stage segments without an extra
/// intermediate `scratch -> segment` copy.
pub fn split_into(
    hdr: &[u8; VNET_HDR_LEN],
    packet: &[u8],
    alloc: impl FnMut() -> Vec<u8>,
    emit: impl FnMut(Vec<u8>),
) -> Result<(), SplitError> {
    split_into_with_headroom(hdr, packet, 0, alloc, emit)
}

/// Split a `virtio_net_hdr` super-packet directly into caller-provided buffers,
/// leaving `headroom` leading bytes before each segment so TX callers can seal
/// the segment in place without copying.
pub fn split_into_with_headroom(
    hdr: &[u8; VNET_HDR_LEN],
    packet: &[u8],
    headroom: usize,
    alloc: impl FnMut() -> Vec<u8>,
    emit: impl FnMut(Vec<u8>),
) -> Result<(), SplitError> {
    struct OwnedTarget<A, E> {
        alloc: A,
        emit: E,
    }
    impl<A: FnMut() -> Vec<u8>, E: FnMut(Vec<u8>)> SegmentTarget for OwnedTarget<A, E> {
        fn take_buf(&mut self) -> Vec<u8> {
            (self.alloc)()
        }
        fn emit(&mut self, segment: Vec<u8>) {
            (self.emit)(segment);
        }
    }
    split_target(hdr, packet, headroom, &mut OwnedTarget { alloc, emit })
}

trait SegmentTarget {
    fn take_buf(&mut self) -> Vec<u8>;
    fn emit(&mut self, segment: Vec<u8>);
}

#[inline]
fn prepare_buf(buf: &mut Vec<u8>, headroom: usize, extra: usize) {
    if buf.len() >= headroom {
        buf.truncate(headroom);
    } else {
        buf.resize(headroom, 0);
    }
    buf.reserve(extra);
}

fn split_target(
    hdr: &[u8; VNET_HDR_LEN],
    packet: &[u8],
    headroom: usize,
    target: &mut impl SegmentTarget,
) -> Result<(), SplitError> {
    let flags = hdr[0];
    let gso_type = hdr[1] & GSO_TYPE_MASK;
    let needs_csum = flags & VIRTIO_NET_HDR_F_NEEDS_CSUM != 0;

    if gso_type == VIRTIO_NET_HDR_GSO_NONE {
        if !needs_csum {
            let mut buf = target.take_buf();
            prepare_buf(&mut buf, headroom, packet.len());
            buf.extend_from_slice(packet);
            target.emit(buf);
            return Ok(());
        }
        let csum_start = u16::from_le_bytes([hdr[6], hdr[7]]) as usize;
        let csum_offset = u16::from_le_bytes([hdr[8], hdr[9]]) as usize;
        check_csum_bounds(packet.len(), csum_start, csum_offset).ok_or(SplitError::Malformed)?;
        let mut buf = target.take_buf();
        prepare_buf(&mut buf, headroom, packet.len());
        buf.extend_from_slice(packet);
        finish_checksum(&mut buf[headroom..], csum_start, csum_offset)
            .ok_or(SplitError::Malformed)?;
        target.emit(buf);
        return Ok(());
    }

    let v6 = match gso_type {
        VIRTIO_NET_HDR_GSO_TCPV4 => false,
        VIRTIO_NET_HDR_GSO_TCPV6 => true,
        other => return Err(SplitError::UnsupportedGsoType(other)),
    };

    let gso_size = u16::from_le_bytes([hdr[4], hdr[5]]) as usize;
    let csum_start = u16::from_le_bytes([hdr[6], hdr[7]]) as usize;
    let csum_offset = u16::from_le_bytes([hdr[8], hdr[9]]) as usize;
    // The headers end where the TCP header does. The kernel's `hdr_len` is not
    // that: it says how much of the buffer is linear, which on the forward path
    // takes in the first segment's payload too (wireguard-go ignores it for the
    // same reason). Taken at its word it would give every segment the first
    // segment's bytes under a valid checksum.
    let ip_header_min = if v6 { 40 } else { 20 };
    if gso_size == 0
        || csum_start < ip_header_min
        || csum_start
            .checked_add(20)
            .is_none_or(|min_len| packet.len() < min_len)
    {
        return Err(SplitError::Malformed);
    }
    if v6 {
        if packet[0] >> 4 != 6 {
            return Err(SplitError::Malformed);
        }
    } else {
        let ihl = usize::from(packet[0] & 0x0f) * 4;
        if packet[0] >> 4 != 4 || ihl != csum_start {
            return Err(SplitError::Malformed);
        }
    }
    let tcp_header_len = usize::from(packet[csum_start + 12] >> 4) * 4;
    if !(20..=60).contains(&tcp_header_len) || packet.len() < csum_start + tcp_header_len {
        return Err(SplitError::Malformed);
    }
    let hdr_len = csum_start + tcp_header_len;
    let tcp_at = csum_start;
    let payload = &packet[hdr_len..];
    if payload.len() <= gso_size {
        if needs_csum {
            if csum_offset
                .checked_add(2)
                .is_none_or(|end| end > tcp_header_len)
            {
                return Err(SplitError::Malformed);
            }
            check_csum_bounds(packet.len(), csum_start, csum_offset)
                .ok_or(SplitError::Malformed)?;
        }
        // Nothing to cut: one segment, but the checksum still needs finishing.
        let mut buf = target.take_buf();
        prepare_buf(&mut buf, headroom, packet.len());
        buf.extend_from_slice(packet);
        if needs_csum {
            // `check_csum_bounds` above guarantees `finish_checksum` cannot fail.
            finish_checksum(&mut buf[headroom..], csum_start, csum_offset)
                .ok_or(SplitError::Malformed)?;
        }
        target.emit(buf);
        return Ok(());
    }
    if csum_offset
        .checked_add(2)
        .is_none_or(|end| end > tcp_header_len)
        || hdr_len
            .checked_add(gso_size)
            .is_none_or(|total| total > MAX_SUPER_PACKET)
    {
        return Err(SplitError::Malformed);
    }

    let base_seq = u32::from_be_bytes([
        packet[tcp_at + 4],
        packet[tcp_at + 5],
        packet[tcp_at + 6],
        packet[tcp_at + 7],
    ]);
    let base_id = if v6 {
        0
    } else {
        u16::from_be_bytes([packet[4], packet[5]])
    };
    let base_flags = packet[tcp_at + 13];

    for (index, chunk) in payload.chunks(gso_size).enumerate() {
        let last = (index + 1) * gso_size >= payload.len();
        let mut buf = target.take_buf();
        prepare_buf(&mut buf, headroom, hdr_len + chunk.len());
        buf.extend_from_slice(&packet[..hdr_len]);
        buf.extend_from_slice(chunk);

        let seg = &mut buf[headroom..];
        let total = hdr_len + chunk.len();
        if v6 {
            let len = (total - 40) as u16;
            seg[4..6].copy_from_slice(&len.to_be_bytes());
        } else {
            seg[2..4].copy_from_slice(&(total as u16).to_be_bytes());
            seg[4..6].copy_from_slice(&base_id.wrapping_add(index as u16).to_be_bytes());
            seg[10..12].copy_from_slice(&[0, 0]);
            let sum = !fold(ipv4_header_sum(&seg[..csum_start]));
            seg[10..12].copy_from_slice(&sum.to_be_bytes());
        }

        let seq = base_seq.wrapping_add((index * gso_size) as u32);
        seg[tcp_at + 4..tcp_at + 8].copy_from_slice(&seq.to_be_bytes());
        // Per RFC 3168 §6.1.2 / Linux `tcp_gso_segment`: CWR belongs only on
        // segment 0, while FIN and PSH belong only on the last segment.
        let mut seg_flags = base_flags;
        if index > 0 {
            seg_flags &= !TCP_CWR;
        }
        if !last {
            seg_flags &= !(TCP_FIN | TCP_PSH);
        }
        seg[tcp_at + 13] = seg_flags;
        // Every segment carries a complete checksum: whatever the kernel left
        // in the field describes the whole run, not this piece.
        // Guaranteed not to fail after `take_buf()` because the upfront checks
        // above verified `csum_offset + 2 <= tcp_header_len` and `total >= hdr_len`.
        zero_and_finish_checksum(seg, csum_start, csum_offset, v6).ok_or(SplitError::Malformed)?;
        target.emit(buf);
    }
    Ok(())
}

fn check_csum_bounds(packet_len: usize, csum_start: usize, csum_offset: usize) -> Option<()> {
    let at = csum_start.checked_add(csum_offset)?;
    (at + 2 <= packet_len && csum_start <= packet_len).then_some(())
}

/// Complete a `CHECKSUM_PARTIAL` field: add the body sum to what is already
/// there and complement.
fn finish_checksum(packet: &mut [u8], csum_start: usize, csum_offset: usize) -> Option<()> {
    let at = csum_start.checked_add(csum_offset)?;
    if at + 2 > packet.len() || csum_start > packet.len() {
        return None;
    }
    // The field holds the pseudo-header sum; zero it out, add the body, and
    // complement, which is what `CHECKSUM_PARTIAL` asks the hardware to do.
    let partial = u16::from_be_bytes([packet[at], packet[at + 1]]) as u32;
    packet[at] = 0;
    packet[at + 1] = 0;
    let value = !fold(ones_complement(&packet[csum_start..], partial));
    // A zero UDP checksum means "not computed" (and is invalid over IPv6);
    // for TCP 0 and 0xffff are the same sum, so 0xffff is right for both.
    let value = if value == 0 { 0xffff } else { value };
    packet[at..at + 2].copy_from_slice(&value.to_be_bytes());
    Some(())
}

/// Recompute a transport checksum from scratch over one segment.
fn zero_and_finish_checksum(
    packet: &mut [u8],
    csum_start: usize,
    csum_offset: usize,
    v6: bool,
) -> Option<()> {
    let at = csum_start.checked_add(csum_offset)?;
    if at + 2 > packet.len() {
        return None;
    }
    packet[at] = 0;
    packet[at + 1] = 0;
    let tcp_len = packet.len() - csum_start;
    let (src, dst) = if v6 {
        (8usize, 24usize)
    } else {
        (12usize, 16usize)
    };
    let addr_len = if v6 { 16 } else { 4 };
    let pseudo = tcp_pseudo_sum(
        &packet[src..src + addr_len],
        &packet[dst..dst + addr_len],
        v6,
        tcp_len,
    );
    let sum = ones_complement(&packet[csum_start..], pseudo);
    let value = !fold(sum);
    // A zero checksum means "not computed" for UDP; TCP has no such rule, but
    // the canonical form is 0xffff either way.
    let value = if value == 0 { 0xffff } else { value };
    packet[at..at + 2].copy_from_slice(&value.to_be_bytes());
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SRC: [u8; 4] = [10, 0, 0, 1];
    const DST: [u8; 4] = [10, 0, 0, 2];

    /// Build a TCP-over-IPv4 segment with `payload` bytes of body.
    fn v4(seq: u32, payload: usize, flags: u8, sport: u16) -> Vec<u8> {
        let total = 20 + 20 + payload;
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[6] = 0x40; // DF
        p[8] = 64;
        p[9] = TCP_PROTO;
        p[12..16].copy_from_slice(&SRC);
        p[16..20].copy_from_slice(&DST);
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&443u16.to_be_bytes());
        p[24..28].copy_from_slice(&seq.to_be_bytes());
        p[32] = 5 << 4; // data offset, no options
        p[33] = flags;
        for (i, b) in p[40..].iter_mut().enumerate() {
            *b = (seq as usize + i) as u8;
        }
        seal(&mut p);
        p
    }

    fn v6(seq: u32, payload: usize) -> Vec<u8> {
        let total = 40 + 20 + payload;
        let mut p = vec![0u8; total];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&((20 + payload) as u16).to_be_bytes());
        p[6] = TCP_PROTO;
        p[7] = 64;
        p[8] = 0xfd;
        p[24] = 0xfd;
        p[39] = 2;
        p[40..42].copy_from_slice(&1234u16.to_be_bytes());
        p[42..44].copy_from_slice(&443u16.to_be_bytes());
        p[44..48].copy_from_slice(&seq.to_be_bytes());
        p[52] = 5 << 4;
        p[53] = 0x10;
        seal(&mut p);
        p
    }

    fn absorb(c: &mut Coalescer, packet: &[u8]) {
        assert_eq!(c.push(packet), Push::Absorbed, "expected the run to absorb");
    }

    /// Plain 16-bit one's-complement sum, written apart from the code under
    /// test.
    fn sum16(data: &[u8], mut sum: u64) -> u64 {
        for pair in data.chunks(2) {
            let high = u64::from(pair[0]) << 8;
            sum += high + pair.get(1).map_or(0, |&low| u64::from(low));
        }
        sum
    }

    fn fold16(mut sum: u64) -> u16 {
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        sum as u16
    }

    /// Writes the IPv4 header checksum and the TCP checksum into `p`, as the
    /// sending stack does.
    fn seal(p: &mut [u8]) {
        let v6 = p[0] >> 4 == 6;
        let (iph_len, src, dst, alen) = if v6 {
            (40usize, 8usize, 24usize, 16usize)
        } else {
            (((p[0] & 0x0f) as usize) * 4, 12usize, 16usize, 4usize)
        };
        if !v6 {
            p[10..12].copy_from_slice(&[0, 0]);
            let ip = !fold16(sum16(&p[..iph_len], 0));
            p[10..12].copy_from_slice(&ip.to_be_bytes());
        }
        let at = iph_len + 16;
        p[at..at + 2].copy_from_slice(&[0, 0]);
        let mut sum = sum16(&p[src..src + alen], 0);
        sum = sum16(&p[dst..dst + alen], sum);
        sum += u64::from(TCP_PROTO) + (p.len() - iph_len) as u64;
        let tcp = !fold16(sum16(&p[iph_len..], sum));
        p[at..at + 2].copy_from_slice(&tcp.to_be_bytes());
    }

    /// Independent pseudo-header checksum, written differently from the code
    /// under test so a shared mistake cannot cancel out.
    fn expected_pseudo_v4(tcp_len: u16) -> u16 {
        let words: Vec<u16> = vec![
            u16::from_be_bytes([SRC[0], SRC[1]]),
            u16::from_be_bytes([SRC[2], SRC[3]]),
            u16::from_be_bytes([DST[0], DST[1]]),
            u16::from_be_bytes([DST[2], DST[3]]),
            TCP_PROTO as u16,
            tcp_len,
        ];
        let mut sum: u32 = 0;
        for w in words {
            sum += w as u32;
            while sum >> 16 != 0 {
                sum = (sum & 0xffff) + (sum >> 16);
            }
        }
        sum as u16
    }

    /// A packet's TCP checksum is valid when the pseudo-header plus the whole
    /// segment sums to all-ones.
    fn tcp_checksum_is_valid(packet: &[u8]) -> bool {
        let (iph_len, src, dst, alen) = if packet[0] >> 4 == 6 {
            (40usize, 8usize, 24usize, 16usize)
        } else {
            (((packet[0] & 0x0f) as usize) * 4, 12usize, 16usize, 4usize)
        };
        let tcp_len = packet.len() - iph_len;
        let mut sum = ones_complement(&packet[src..src + alen], 0);
        sum = ones_complement(&packet[dst..dst + alen], sum);
        sum += TCP_PROTO as u32 + tcp_len as u32;
        sum = ones_complement(&packet[iph_len..], sum);
        fold(sum) == 0xffff
    }

    fn collect(hdr: &[u8; VNET_HDR_LEN], packet: &[u8]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut scratch = Vec::new();
        split(hdr, packet, &mut scratch, |seg| out.push(seg.to_vec())).expect("split");
        out
    }

    fn seq_of(packet: &[u8]) -> u32 {
        let at = ((packet[0] & 0x0f) as usize) * 4;
        u32::from_be_bytes([
            packet[at + 4],
            packet[at + 5],
            packet[at + 6],
            packet[at + 7],
        ])
    }

    #[test]
    fn splitting_a_coalesced_run_restores_the_segments() {
        let mut c = Coalescer::new();
        let originals: Vec<Vec<u8>> = (0..4)
            .map(|i| v4(1000 + i * 1400, 1400, 0x10, 1234))
            .collect();
        for packet in &originals {
            absorb(&mut c, packet);
        }
        let (hdr, super_packet) = c.finish().unwrap();
        let hdr = *hdr;
        let super_packet = super_packet.to_vec();

        let parts = collect(&hdr, &super_packet);
        assert_eq!(parts.len(), originals.len(), "one segment per original");
        for (i, (got, want)) in parts.iter().zip(originals.iter()).enumerate() {
            assert_eq!(got.len(), want.len(), "segment {i} length");
            assert_eq!(seq_of(got), seq_of(want), "segment {i} sequence");
            assert_eq!(&got[40..], &want[40..], "segment {i} payload");
            assert!(tcp_checksum_is_valid(got), "segment {i} checksum");
        }
    }

    /// The kernel's `hdr_len` is only a hint: on the forward path it covers
    /// the first segment's payload too, or part of it. The split takes the
    /// headers from the TCP header instead, so every segment gets its own
    /// bytes whatever `hdr_len` says.
    #[test]
    fn an_hdr_len_past_the_headers_does_not_change_the_segments() {
        let mut c = Coalescer::new();
        let originals: Vec<Vec<u8>> = (0..4)
            .map(|i| v4(1000 + i * 1000, 1000, 0x10, 1234))
            .collect();
        for packet in &originals {
            absorb(&mut c, packet);
        }
        let (hdr, super_packet) = c.finish().unwrap();
        let hdr = *hdr;
        let super_packet = super_packet.to_vec();
        for hdr_len in [40u16, 340, 1040] {
            let mut hint = hdr;
            hint[2..4].copy_from_slice(&hdr_len.to_le_bytes());
            let parts = collect(&hint, &super_packet);
            assert_eq!(parts.len(), originals.len(), "hdr_len {hdr_len}: segments");
            for (i, (got, want)) in parts.iter().zip(originals.iter()).enumerate() {
                assert_eq!(
                    seq_of(got),
                    seq_of(want),
                    "hdr_len {hdr_len}: segment {i} sequence"
                );
                assert_eq!(
                    &got[40..],
                    &want[40..],
                    "hdr_len {hdr_len}: segment {i} payload"
                );
                assert!(
                    tcp_checksum_is_valid(got),
                    "hdr_len {hdr_len}: segment {i} checksum"
                );
            }
        }
    }

    /// A checksum start inside the IP header is no TCP header to split by.
    #[test]
    fn a_checksum_start_inside_the_ip_header_is_refused() {
        let mut v4_run = Coalescer::new();
        for i in 0..3 {
            absorb(&mut v4_run, &v4(1000 + i * 1000, 1000, 0x10, 1234));
        }
        let mut v6_run = Coalescer::new();
        for i in 0..3 {
            absorb(&mut v6_run, &v6(1000 + i * 1000, 1000));
        }
        for (run, csum_start) in [(&mut v4_run, 10u16), (&mut v6_run, 20)] {
            let (hdr, packet) = run.finish().unwrap();
            let mut hdr = *hdr;
            let packet = packet.to_vec();
            hdr[6..8].copy_from_slice(&csum_start.to_le_bytes());
            let mut scratch = Vec::new();
            let result = split(&hdr, &packet, &mut scratch, |_| {});
            assert!(
                matches!(result, Err(SplitError::Malformed)),
                "csum_start {csum_start}"
            );
        }
    }

    #[test]
    fn a_short_last_segment_survives_the_round_trip() {
        let mut c = Coalescer::new();
        absorb(&mut c, &v4(1000, 1400, 0x10, 1234));
        absorb(&mut c, &v4(2400, 1400, 0x10, 1234));
        absorb(&mut c, &v4(3800, 317, 0x10, 1234));
        let (hdr, packet) = c.finish().unwrap();
        let (hdr, packet) = (*hdr, packet.to_vec());
        let parts = collect(&hdr, &packet);
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[2].len(), 40 + 317, "the tail keeps its own length");
        assert_eq!(seq_of(&parts[2]), 3800);
        assert!(parts.iter().all(|p| tcp_checksum_is_valid(p)));
    }

    #[test]
    fn a_plain_packet_passes_through_untouched() {
        let packet = v4(1000, 100, 0x10, 1234);
        let parts = collect(&[0u8; VNET_HDR_LEN], &packet);
        assert_eq!(parts, vec![packet]);
    }

    #[test]
    fn a_single_packet_with_an_unfinished_checksum_is_completed() {
        // What the kernel hands over when only `TUN_F_CSUM` applied.
        let mut packet = v4(1000, 200, 0x10, 1234);
        let pseudo = expected_pseudo_v4((20 + 200) as u16);
        packet[36..38].copy_from_slice(&pseudo.to_be_bytes());
        let mut hdr = [0u8; VNET_HDR_LEN];
        hdr[0] = VIRTIO_NET_HDR_F_NEEDS_CSUM;
        hdr[6..8].copy_from_slice(&20u16.to_le_bytes());
        hdr[8..10].copy_from_slice(&16u16.to_le_bytes());
        let parts = collect(&hdr, &packet);
        assert_eq!(parts.len(), 1);
        assert!(
            tcp_checksum_is_valid(&parts[0]),
            "the partial checksum must be finished"
        );
    }

    #[test]
    fn fin_and_push_stay_on_the_last_segment_only() {
        // A push ends a run, so only the last segment offered carries it; the
        // run takes it into its header, and the split must hand it back to the
        // last piece alone.
        let mut c = Coalescer::new();
        absorb(&mut c, &v4(1000, 1400, 0x10, 1234)); // ACK
        absorb(&mut c, &v4(2400, 1400, 0x10, 1234));
        absorb(&mut c, &v4(3800, 1400, 0x18, 1234)); // ACK|PSH
        let (hdr, packet) = c.finish().unwrap();
        let (hdr, packet) = (*hdr, packet.to_vec());
        let parts = collect(&hdr, &packet);
        assert_eq!(parts[0][33], 0x10, "PSH must be cleared on the first");
        assert_eq!(parts[1][33], 0x10, "PSH must be cleared in the middle");
        assert_eq!(parts[2][33], 0x18, "PSH belongs to the last");
    }

    #[test]
    fn each_segment_gets_its_own_ip_id_and_header_checksum() {
        let mut c = Coalescer::new();
        for i in 0..3 {
            absorb(&mut c, &v4(1000 + i * 1400, 1400, 0x10, 1234));
        }
        let (hdr, packet) = c.finish().unwrap();
        let (hdr, packet) = (*hdr, packet.to_vec());
        let parts = collect(&hdr, &packet);
        let ids: Vec<u16> = parts
            .iter()
            .map(|p| u16::from_be_bytes([p[4], p[5]]))
            .collect();
        assert_eq!(ids[1], ids[0].wrapping_add(1), "IP id must advance");
        assert_eq!(ids[2], ids[0].wrapping_add(2));
        for (i, p) in parts.iter().enumerate() {
            assert_eq!(
                fold(ones_complement(&p[..20], 0)),
                0xffff,
                "segment {i} IP header checksum"
            );
        }
    }

    #[test]
    fn ipv6_runs_survive_the_round_trip() {
        let mut c = Coalescer::new();
        let originals: Vec<Vec<u8>> = (0..3).map(|i| v6(1000 + i * 1200, 1200)).collect();
        for packet in &originals {
            absorb(&mut c, packet);
        }
        let (hdr, packet) = c.finish().unwrap();
        let (hdr, packet) = (*hdr, packet.to_vec());
        let mut out = Vec::new();
        let mut scratch = Vec::new();
        split(&hdr, &packet, &mut scratch, |seg| out.push(seg.to_vec())).unwrap();
        assert_eq!(out.len(), 3);
        for (i, (got, want)) in out.iter().zip(originals.iter()).enumerate() {
            assert_eq!(got.len(), want.len(), "segment {i} length");
            assert_eq!(
                u16::from_be_bytes([got[4], got[5]]),
                (20 + 1200) as u16,
                "segment {i} payload length"
            );
            assert!(tcp_checksum_is_valid(got), "segment {i} checksum");
        }
    }

    #[test]
    fn an_unknown_gso_type_is_refused_rather_than_guessed() {
        let packet = v4(1000, 100, 0x10, 1234);
        let mut hdr = [0u8; VNET_HDR_LEN];
        hdr[1] = 5; // UDP_L4, never requested from the kernel
        hdr[2..4].copy_from_slice(&40u16.to_le_bytes());
        hdr[4..6].copy_from_slice(&50u16.to_le_bytes());
        hdr[6..8].copy_from_slice(&20u16.to_le_bytes());
        let mut scratch = Vec::new();
        let err = split(&hdr, &packet, &mut scratch, |_| {}).unwrap_err();
        assert_eq!(err, SplitError::UnsupportedGsoType(5));
    }

    #[test]
    fn a_single_segment_is_returned_untouched() {
        let mut c = Coalescer::new();
        let packet = v4(1000, 100, 0x10, 1234);
        absorb(&mut c, &packet);
        let (hdr, out) = c.finish().unwrap();
        assert_eq!(hdr, &[0u8; VNET_HDR_LEN], "no offload for a lone packet");
        assert_eq!(out, &packet[..], "the packet must be unchanged");
    }

    #[test]
    fn consecutive_full_segments_coalesce() {
        let mut c = Coalescer::new();
        absorb(&mut c, &v4(1000, 1400, 0x10, 1234));
        absorb(&mut c, &v4(1000 + 1400, 1400, 0x10, 1234));
        absorb(&mut c, &v4(1000 + 2800, 1400, 0x10, 1234));
        assert_eq!(c.segments(), 3);

        let (hdr, out) = c.finish().unwrap();
        assert_eq!(out.len(), 40 + 3 * 1400);
        assert_eq!(hdr[0], VIRTIO_NET_HDR_F_NEEDS_CSUM);
        assert_eq!(hdr[1], VIRTIO_NET_HDR_GSO_TCPV4);
        assert_eq!(u16::from_le_bytes([hdr[2], hdr[3]]), 40, "hdr_len");
        assert_eq!(u16::from_le_bytes([hdr[4], hdr[5]]), 1400, "gso_size");
        assert_eq!(u16::from_le_bytes([hdr[6], hdr[7]]), 20, "csum_start");
        assert_eq!(u16::from_le_bytes([hdr[8], hdr[9]]), 16, "csum_offset");

        assert_eq!(
            u16::from_be_bytes([out[2], out[3]]),
            (40 + 3 * 1400) as u16,
            "IP total length must cover the whole run"
        );
        assert_eq!(
            u16::from_be_bytes([out[36], out[37]]),
            expected_pseudo_v4((20 + 3 * 1400) as u16),
            "TCP field must hold the pseudo-header sum for the whole run"
        );
        // The IPv4 header checksum must be valid over the rewritten header.
        assert_eq!(fold(ones_complement(&out[..20], 0)), 0xffff, "IP checksum");

        // The payload bytes arrive in order, unaltered.
        for (i, seq) in [1000u32, 2400, 3800].iter().enumerate() {
            let at = 40 + i * 1400;
            assert_eq!(out[at], (*seq as usize) as u8, "segment {i} payload start");
        }
    }

    #[test]
    fn a_short_segment_closes_the_run() {
        let mut c = Coalescer::new();
        absorb(&mut c, &v4(1000, 1400, 0x10, 1234));
        absorb(&mut c, &v4(2400, 500, 0x10, 1234));
        assert_eq!(c.segments(), 2);
        // Nothing may follow a short segment: the fixed segment size is set.
        assert_eq!(c.push(&v4(2900, 1400, 0x10, 1234)), Push::Flush);
        let (hdr, out) = c.finish().unwrap();
        assert_eq!(u16::from_le_bytes([hdr[4], hdr[5]]), 1400, "gso_size");
        assert_eq!(out.len(), 40 + 1400 + 500);
    }

    #[test]
    fn a_gap_in_the_sequence_breaks_the_run() {
        let mut c = Coalescer::new();
        absorb(&mut c, &v4(1000, 1400, 0x10, 1234));
        assert_eq!(
            c.push(&v4(2401, 1400, 0x10, 1234)),
            Push::Flush,
            "off by one"
        );
    }

    #[test]
    fn another_connection_breaks_the_run() {
        let mut c = Coalescer::new();
        absorb(&mut c, &v4(1000, 1400, 0x10, 1234));
        assert_eq!(
            c.push(&v4(2400, 1400, 0x10, 5555)),
            Push::Flush,
            "other port"
        );
    }

    #[test]
    fn control_segments_never_join_a_run() {
        for flag in [TCP_SYN, TCP_FIN, TCP_RST, TCP_URG] {
            let mut c = Coalescer::new();
            assert_eq!(
                c.push(&v4(1000, 100, 0x10 | flag, 1234)),
                Push::PassThrough,
                "flag {flag:#x} with nothing held"
            );
            absorb(&mut c, &v4(1000, 1400, 0x10, 1234));
            assert_eq!(
                c.push(&v4(2400, 100, 0x10 | flag, 1234)),
                Push::Flush,
                "flag {flag:#x} after a run"
            );
        }
    }

    #[test]
    fn a_pure_ack_does_not_extend_a_run() {
        let mut c = Coalescer::new();
        absorb(&mut c, &v4(1000, 1400, 0x10, 1234));
        // Zero payload carries no stream bytes; splitting would invent them.
        assert_eq!(c.push(&v4(2400, 0, 0x10, 1234)), Push::Flush);
    }

    #[test]
    fn a_larger_segment_does_not_extend_a_run() {
        let mut c = Coalescer::new();
        absorb(&mut c, &v4(1000, 500, 0x10, 1234));
        assert_eq!(c.push(&v4(1500, 1400, 0x10, 1234)), Push::Flush);
    }

    #[test]
    fn non_tcp_passes_through() {
        let mut c = Coalescer::new();
        let mut udp = v4(1000, 100, 0x10, 1234);
        udp[9] = 17;
        assert_eq!(c.push(&udp), Push::PassThrough);
        absorb(&mut c, &v4(1000, 1400, 0x10, 1234));
        assert_eq!(
            c.push(&udp),
            Push::Flush,
            "flush first, then write it plain"
        );
    }

    #[test]
    fn fragments_and_short_buffers_pass_through() {
        let mut c = Coalescer::new();
        let mut frag = v4(1000, 100, 0x10, 1234);
        frag[6] = 0x20; // more fragments
        assert_eq!(c.push(&frag), Push::PassThrough);
        assert_eq!(c.push(&[0x45u8; 8]), Push::PassThrough, "truncated header");
        assert_eq!(c.push(&[]), Push::PassThrough, "empty");
    }

    #[test]
    fn tcp_options_must_match_between_segments() {
        let mut c = Coalescer::new();
        absorb(&mut c, &v4(1000, 1400, 0x10, 1234));
        let mut with_options = v4(2400, 1400, 0x10, 1234);
        with_options[32] = 6 << 4; // a longer TCP header
        assert_eq!(c.push(&with_options), Push::Flush);
    }

    #[test]
    fn the_run_stops_at_the_maximum_packet_size() {
        let mut c = Coalescer::new();
        let mut seq = 0u32;
        let mut absorbed = 0usize;
        loop {
            match c.push(&v4(seq, 1400, 0x10, 1234)) {
                Push::Absorbed => {
                    absorbed += 1;
                    seq = seq.wrapping_add(1400);
                }
                Push::Flush => break,
                other => panic!("unexpected {other:?}"),
            }
            assert!(absorbed < 100, "the cap never tripped");
        }
        let (_, out) = c.finish().unwrap();
        assert!(out.len() <= MAX_SUPER_PACKET, "{} bytes", out.len());
        assert!(out.len() + 1400 > MAX_SUPER_PACKET, "stopped too early");
    }

    #[test]
    fn ipv6_runs_use_the_v6_gso_type_and_payload_length() {
        let mut c = Coalescer::new();
        absorb(&mut c, &v6(1000, 1200));
        absorb(&mut c, &v6(2200, 1200));
        let (hdr, out) = c.finish().unwrap();
        assert_eq!(hdr[1], VIRTIO_NET_HDR_GSO_TCPV6);
        assert_eq!(u16::from_le_bytes([hdr[2], hdr[3]]), 60, "hdr_len");
        assert_eq!(u16::from_le_bytes([hdr[6], hdr[7]]), 40, "csum_start");
        assert_eq!(
            u16::from_be_bytes([out[4], out[5]]),
            (20 + 2 * 1200) as u16,
            "IPv6 payload length"
        );
        assert_eq!(out.len(), 40 + 20 + 2 * 1200);
    }

    #[test]
    fn clear_drops_the_run() {
        let mut c = Coalescer::new();
        absorb(&mut c, &v4(1000, 1400, 0x10, 1234));
        assert!(!c.is_empty());
        c.clear();
        assert!(c.is_empty());
        assert!(c.finish().is_none());
    }

    /// A TCP-over-IPv4 segment whose header carries a timestamp option (NOP,
    /// NOP, TS) with `tsval`.
    fn v4_ts(seq: u32, payload: usize, tsval: u32) -> Vec<u8> {
        let total = 20 + 32 + payload;
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[6] = 0x40; // DF
        p[8] = 64;
        p[9] = TCP_PROTO;
        p[12..16].copy_from_slice(&SRC);
        p[16..20].copy_from_slice(&DST);
        p[20..22].copy_from_slice(&1234u16.to_be_bytes());
        p[22..24].copy_from_slice(&443u16.to_be_bytes());
        p[24..28].copy_from_slice(&seq.to_be_bytes());
        p[32] = 8 << 4; // 32-byte header
        p[33] = TCP_ACK;
        p[40..44].copy_from_slice(&[1, 1, 8, 10]);
        p[44..48].copy_from_slice(&tsval.to_be_bytes());
        seal(&mut p);
        p
    }

    #[test]
    fn a_push_closes_the_run_and_stays_on_its_last_segment() {
        let mut c = Coalescer::new();
        absorb(&mut c, &v4(1000, 1400, TCP_ACK, 1234));
        absorb(&mut c, &v4(2400, 1400, TCP_ACK | TCP_PSH, 1234));
        assert_eq!(
            c.push(&v4(3800, 1400, TCP_ACK, 1234)),
            Push::Flush,
            "the push ended the run"
        );
        let (hdr, packet) = c.finish().unwrap();
        let (hdr, packet) = (*hdr, packet.to_vec());
        let segments = collect(&hdr, &packet);
        assert_eq!(segments.len(), 2);
        assert_eq!(segments[0][33] & TCP_PSH, 0, "not on the first piece");
        assert_eq!(segments[1][33] & TCP_PSH, TCP_PSH, "on the last piece");
    }

    #[test]
    fn congestion_signals_and_segments_without_ack_stay_out_of_runs() {
        for flags in [TCP_ACK | TCP_ECE, TCP_ACK | TCP_CWR, 0, TCP_PSH] {
            let mut c = Coalescer::new();
            assert_eq!(
                c.push(&v4(1000, 1400, flags, 1234)),
                Push::PassThrough,
                "flags {flags:#04x}"
            );
            absorb(&mut c, &v4(1000, 1400, TCP_ACK, 1234));
            assert_eq!(
                c.push(&v4(2400, 1400, flags, 1234)),
                Push::Flush,
                "flags {flags:#04x}"
            );
        }
    }

    /// Splitting copies the first segment's acknowledgement, window and
    /// options into every piece, so a segment that differs in any of them
    /// would lose what it said.
    #[test]
    fn acknowledgement_window_and_options_must_repeat_to_join() {
        let mut ack = v4(2400, 1400, TCP_ACK, 1234);
        ack[28..32].copy_from_slice(&7u32.to_be_bytes());
        let mut window = v4(2400, 1400, TCP_ACK, 1234);
        window[34..36].copy_from_slice(&512u16.to_be_bytes());
        for (what, packet) in [("ack", ack), ("window", window)] {
            let mut c = Coalescer::new();
            absorb(&mut c, &v4(1000, 1400, TCP_ACK, 1234));
            assert_eq!(c.push(&packet), Push::Flush, "{what}");
        }

        let mut c = Coalescer::new();
        absorb(&mut c, &v4_ts(1000, 1400, 77));
        absorb(&mut c, &v4_ts(2400, 1400, 77));
        assert_eq!(
            c.push(&v4_ts(3800, 1400, 78)),
            Push::Flush,
            "a new timestamp"
        );
    }

    #[test]
    fn ip_fields_a_split_would_copy_must_repeat_to_join() {
        type PacketEdit = (&'static str, fn(&mut Vec<u8>));
        let edits: [PacketEdit; 3] = [
            ("ttl", |p| p[8] = 63),
            ("tos", |p| p[1] = 0x10),
            ("df", |p| p[6] ^= 0x40),
        ];
        for (what, edit) in edits {
            let mut c = Coalescer::new();
            absorb(&mut c, &v4(1000, 1400, TCP_ACK, 1234));
            let mut next = v4(2400, 1400, TCP_ACK, 1234);
            edit(&mut next);
            assert_eq!(c.push(&next), Push::Flush, "{what}");
        }
        let edits: [PacketEdit; 2] = [("hop limit", |p| p[7] = 63), ("flow label", |p| p[3] = 1)];
        for (what, edit) in edits {
            let mut c = Coalescer::new();
            absorb(&mut c, &v6(1000, 1400));
            let mut next = v6(2400, 1400);
            edit(&mut next);
            assert_eq!(c.push(&next), Push::Flush, "{what}");
        }
    }

    #[test]
    fn ip_options_and_bytes_past_the_ip_length_stay_out_of_runs() {
        let plain = v4(1000, 1400, TCP_ACK, 1234);
        let mut options = Vec::with_capacity(plain.len() + 4);
        options.extend_from_slice(&plain[..20]);
        options.extend_from_slice(&[1, 1, 1, 0]);
        options.extend_from_slice(&plain[20..]);
        options[0] = 0x46;
        let total = options.len() as u16;
        options[2..4].copy_from_slice(&total.to_be_bytes());
        let mut c = Coalescer::new();
        assert_eq!(c.push(&options), Push::PassThrough, "IP options");

        let mut trailing = plain.clone();
        trailing.extend_from_slice(&[0xee; 6]);
        assert_eq!(
            c.push(&trailing),
            Push::PassThrough,
            "bytes past the IP length"
        );
    }

    /// The one's-complement result 0 goes out as 0xffff: for UDP a zero means
    /// "no checksum", and for TCP both spell the same sum.
    #[test]
    fn a_finished_checksum_is_never_zero() {
        // The field at offset 0 holds a zero partial sum and the body sums to
        // all-ones, so the plain complement would be 0.
        let mut packet = vec![0u8, 0, 0xff, 0xff];
        finish_checksum(&mut packet, 0, 0).unwrap();
        assert_eq!(&packet[..2], &[0xff, 0xff]);
    }

    /// Little-endian words, swapped once, fold to what big-endian 16-bit words
    /// do, for any length and any running sum.
    #[test]
    fn the_wide_sum_folds_like_the_plain_one() {
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let data: Vec<u8> = (0..65_540)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect();
        let starts = [0u32, 1, 0xffff, 0x1_0000, 0x7fff_ffff, u32::MAX];
        for len in (0..=512).chain([1399, 1400, 1401, 1420, 1500, 65_534, 65_535]) {
            for offset in [0usize, 1, 3] {
                let slice = &data[offset..offset + len];
                for start in starts {
                    let expected = fold16(sum16(slice, u64::from(start)));
                    let dispatched = ones_complement(slice, start);
                    let portable = ones_complement_portable(slice, start);
                    assert_eq!(
                        fold(dispatched),
                        expected,
                        "dispatched len={len}, offset={offset}, start={start:#x}"
                    );
                    assert_eq!(
                        fold(portable),
                        expected,
                        "portable len={len}, offset={offset}, start={start:#x}"
                    );
                    assert_eq!(
                        dispatched, portable,
                        "exact u32 mismatch len={len}, offset={offset}, start={start:#x}"
                    );
                    #[cfg(target_arch = "x86_64")]
                    if has_avx2() {
                        // SAFETY: `has_avx2()` verified AVX2 support.
                        let avx2 = unsafe { ones_complement_avx2(slice, start) };
                        assert_eq!(
                            avx2, portable,
                            "avx2 mismatch len={len}, offset={offset}, start={start:#x}"
                        );
                    }
                }
            }
        }
        assert_eq!(ones_complement(&[0; 9], 0), 0, "zeros sum to zero");
        assert_eq!(ones_complement(&[0; 129], 0), 0, "zeros sum to zero");
        assert_eq!(fold(ones_complement(&[0xff; 64], 0)), 0xffff);
        assert_eq!(fold(ones_complement(&[0xff; 192], 0)), 0xffff);
        assert_eq!(
            fold(ones_complement(&[0xff; 193], 0)),
            fold16(sum16(&[0xff; 193], 0))
        );
        assert_eq!(
            fold(ones_complement(&[0xff; 193], 0xffff)),
            fold16(sum16(&[0xff; 193], 0xffff))
        );
    }

    #[test]
    fn inline_ipv4_header_and_pseudo_sums_match_ones_complement() {
        for len in [20usize, 24, 60] {
            for offset in [0usize, 1, 3] {
                let mut buf = vec![0u8; offset + len];
                for (i, b) in buf[offset..].iter_mut().enumerate() {
                    *b = (i as u8).wrapping_mul(29).wrapping_add(7);
                }
                assert_eq!(
                    fold(ipv4_header_sum(&buf[offset..])),
                    fold(ones_complement(&buf[offset..], 0)),
                    "ipv4_header_sum len={len}, offset={offset}"
                );
            }
        }

        let src4 = [192, 0, 2, 10];
        let dst4 = [198, 51, 100, 20];
        let ref4 = ones_complement(&dst4, ones_complement(&src4, 0)) + TCP_PROTO as u32 + 1400;
        assert_eq!(
            fold(tcp_pseudo_sum(&src4, &dst4, false, 1400)),
            fold(ref4),
            "v4 tcp_pseudo_sum"
        );

        let src6 = [0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6];
        let dst6 = [
            0x20, 0x01, 0x0d, 0xb8, 0xff, 0xfe, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
        ];
        let ref6 = ones_complement(&dst6, ones_complement(&src6, 0)) + TCP_PROTO as u32 + 1400;
        assert_eq!(
            fold(tcp_pseudo_sum(&src6, &dst6, true, 1400)),
            fold(ref6),
            "v6 tcp_pseudo_sum"
        );
    }

    /// A segment joins a run only if the stack would take it alone; a damaged
    /// one is written as it came, for its receiver to drop.
    #[test]
    fn a_damaged_segment_is_never_merged() {
        let damaged = |mut p: Vec<u8>, at: usize| {
            p[at] ^= 0x01;
            p
        };

        // A damaged payload after a good first segment: the first leaves on
        // its own, and the damaged one, offered again, heads a run that
        // nothing joins.
        let mut c = Coalescer::new();
        absorb(&mut c, &v4(1000, 1400, TCP_ACK, 1234));
        let bad = damaged(v4(2400, 1400, TCP_ACK, 1234), 100);
        assert_eq!(c.push(&bad), Push::Flush, "a damaged payload");
        assert_eq!(
            c.finish().unwrap().1.len(),
            40 + 1400,
            "the first segment alone"
        );
        c.clear();
        absorb(&mut c, &bad);
        assert_eq!(
            c.push(&v4(3800, 1400, TCP_ACK, 1234)),
            Push::Flush,
            "nothing joins it"
        );
        let (hdr, out) = c.finish().unwrap();
        assert_eq!(hdr, &[0u8; VNET_HDR_LEN]);
        assert_eq!(out, &bad[..], "written as it came");

        // A damaged IPv4 header (the identification, which no other check
        // compares) keeps a segment out as well, first or next.
        let mut c = Coalescer::new();
        absorb(&mut c, &v4(1000, 1400, TCP_ACK, 1234));
        let bad_header = damaged(v4(2400, 1400, TCP_ACK, 1234), 4);
        assert_eq!(c.push(&bad_header), Push::Flush, "a damaged IPv4 header");
        let mut c = Coalescer::new();
        absorb(&mut c, &damaged(v4(1000, 1400, TCP_ACK, 1234), 4));
        assert_eq!(
            c.push(&v4(2400, 1400, TCP_ACK, 1234)),
            Push::Flush,
            "a damaged first header"
        );

        // And over IPv6, where only the TCP checksum guards the payload.
        let mut c = Coalescer::new();
        absorb(&mut c, &v6(1000, 1200));
        assert_eq!(
            c.push(&damaged(v6(2200, 1200), 200)),
            Push::Flush,
            "a damaged IPv6 payload"
        );

        // Good segments still join.
        let mut c = Coalescer::new();
        absorb(&mut c, &v4(1000, 1400, TCP_ACK, 1234));
        absorb(&mut c, &v4(2400, 1400, TCP_ACK, 1234));
        assert_eq!(c.segments(), 2);
    }

    #[test]
    fn gso_type_bit6_is_not_masked_as_valid() {
        let mut hdr = [0u8; VNET_HDR_LEN];
        hdr[1] = 0x40;
        assert!(!is_plain(&hdr));
        assert_eq!(
            split(&hdr, &v4(1, 20, TCP_ACK, 1), &mut Vec::new(), |_| {}),
            Err(SplitError::UnsupportedGsoType(0x40))
        );
        hdr[1] = 0x41;
        assert_eq!(
            split(&hdr, &v4(1, 20, TCP_ACK, 1), &mut Vec::new(), |_| {}),
            Err(SplitError::UnsupportedGsoType(0x41))
        );
    }

    #[test]
    fn same_headers_rejects_tcp_byte12_reserved_bit_mismatch() {
        let mut c = Coalescer::new();
        absorb(&mut c, &v4(1000, 1400, TCP_ACK, 1234));
        let mut next = v4(2400, 1400, TCP_ACK, 1234);
        next[20 + 12] |= 0x01; // differ in TCP byte 12 low bit (AE/reserved)
        seal(&mut next);
        assert_eq!(c.push(&next), Push::Flush);
    }

    #[test]
    fn split_keeps_cwr_on_first_segment_and_fin_psh_on_last() {
        let make_super = |segments: usize| {
            let mut pkt = v4(100, 10, TCP_ACK | TCP_CWR | TCP_PSH | TCP_FIN, 1);
            for s in 1..segments {
                pkt.extend_from_slice(&[0x40u8 + s as u8; 10]);
            }
            let len_bytes = (pkt.len() as u16).to_be_bytes();
            pkt[2..4].copy_from_slice(&len_bytes);
            let pseudo = expected_pseudo_v4((pkt.len() - 20) as u16);
            pkt[36..38].copy_from_slice(&pseudo.to_be_bytes());
            let mut hdr = [0u8; VNET_HDR_LEN];
            hdr[0] = VIRTIO_NET_HDR_F_NEEDS_CSUM;
            hdr[1] = VIRTIO_NET_HDR_GSO_TCPV4;
            hdr[4..6].copy_from_slice(&10u16.to_le_bytes());
            hdr[6..8].copy_from_slice(&20u16.to_le_bytes());
            hdr[8..10].copy_from_slice(&16u16.to_le_bytes());
            (hdr, pkt)
        };

        // 1-segment case: keeps CWR, PSH, and FIN on the lone segment.
        let (hdr1, pkt1) = make_super(1);
        let parts1 = collect(&hdr1, &pkt1);
        assert_eq!(parts1.len(), 1);
        assert_eq!(parts1[0][20 + 13], TCP_ACK | TCP_CWR | TCP_PSH | TCP_FIN);
        assert!(tcp_checksum_is_valid(&parts1[0]));

        // 2-segment case: CWR only on segment 0; PSH|FIN only on segment 1.
        let (hdr2, pkt2) = make_super(2);
        let parts2 = collect(&hdr2, &pkt2);
        assert_eq!(parts2.len(), 2);
        assert_eq!(
            parts2[0][20 + 13],
            TCP_ACK | TCP_CWR,
            "segment 0 must keep CWR and clear FIN|PSH"
        );
        assert_eq!(
            parts2[1][20 + 13],
            TCP_ACK | TCP_PSH | TCP_FIN,
            "segment 1 must clear CWR and keep FIN|PSH"
        );
        assert!(parts2.iter().all(|p| tcp_checksum_is_valid(p)));

        // 3-segment case: CWR only on 0, neither on middle, FIN|PSH only on last.
        let (hdr3, pkt3) = make_super(3);
        let parts3 = collect(&hdr3, &pkt3);
        assert_eq!(parts3.len(), 3);
        assert_eq!(parts3[0][20 + 13], TCP_ACK | TCP_CWR);
        assert_eq!(parts3[1][20 + 13], TCP_ACK);
        assert_eq!(parts3[2][20 + 13], TCP_ACK | TCP_PSH | TCP_FIN);
        assert!(parts3.iter().all(|p| tcp_checksum_is_valid(p)));
    }

    #[test]
    fn split_validates_ip_version_and_ipv4_ihl_against_csum_start() {
        let mut hdr = [0u8; VNET_HDR_LEN];
        hdr[0] = VIRTIO_NET_HDR_F_NEEDS_CSUM;
        hdr[1] = VIRTIO_NET_HDR_GSO_TCPV4;
        hdr[4..6].copy_from_slice(&50u16.to_le_bytes());
        hdr[6..8].copy_from_slice(&20u16.to_le_bytes());
        hdr[8..10].copy_from_slice(&16u16.to_le_bytes());

        // Wrong IP version for TCPV4 (IPv6 packet marked as TCPV4).
        let pkt_v6 = v6(100, 100);
        assert_eq!(
            split(&hdr, &pkt_v6, &mut Vec::new(), |_| {}),
            Err(SplitError::Malformed)
        );

        // Wrong IP version for TCPV6 (IPv4 packet marked as TCPV6).
        let mut hdr_v6 = hdr;
        hdr_v6[1] = VIRTIO_NET_HDR_GSO_TCPV6;
        hdr_v6[6..8].copy_from_slice(&40u16.to_le_bytes());
        let pkt_v4 = v4(100, 100, TCP_ACK, 1);
        assert_eq!(
            split(&hdr_v6, &pkt_v4, &mut Vec::new(), |_| {}),
            Err(SplitError::Malformed)
        );

        // IPv4 ihl (20) != csum_start (24).
        let mut hdr_bad_csum = hdr;
        hdr_bad_csum[6..8].copy_from_slice(&24u16.to_le_bytes());
        assert_eq!(
            split(&hdr_bad_csum, &pkt_v4, &mut Vec::new(), |_| {}),
            Err(SplitError::Malformed)
        );

        // IPv4 ihl (24) != csum_start (20).
        let mut pkt_bad_ihl = pkt_v4.clone();
        pkt_bad_ihl[0] = 0x46;
        assert_eq!(
            split(&hdr, &pkt_bad_ihl, &mut Vec::new(), |_| {}),
            Err(SplitError::Malformed)
        );

        // Valid IPv4 with 4-byte IP option (ihl == 24 == csum_start) splits cleanly.
        let base = v4(100, 100, TCP_ACK, 1);
        let mut pkt_opts = Vec::with_capacity(base.len() + 4);
        pkt_opts.extend_from_slice(&base[..20]);
        pkt_opts.extend_from_slice(&[1, 1, 1, 0]);
        pkt_opts.extend_from_slice(&base[20..]);
        pkt_opts[0] = 0x46;
        let total = pkt_opts.len() as u16;
        pkt_opts[2..4].copy_from_slice(&total.to_be_bytes());
        seal(&mut pkt_opts);
        let mut hdr_opts = hdr;
        hdr_opts[6..8].copy_from_slice(&24u16.to_le_bytes());
        let parts = collect(&hdr_opts, &pkt_opts);
        assert_eq!(parts.len(), 2);
        for part in &parts {
            assert_eq!(part[0], 0x46);
            assert_eq!(fold(ones_complement(&part[..24], 0)), 0xffff);
            assert!(tcp_checksum_is_valid(part));
        }
    }

    #[test]
    fn ipv4_df_zero_requires_sequential_ip_id_to_coalesce() {
        let make_df0 = |seq: u32, id: u16| {
            let mut p = v4(seq, 1400, TCP_ACK, 1234);
            p[4..6].copy_from_slice(&id.to_be_bytes());
            p[6] = 0x00; // DF = 0
            seal(&mut p);
            p
        };

        // Sequential IDs including u16 wraparound coalesce and round-trip.
        let mut c = Coalescer::new();
        absorb(&mut c, &make_df0(1000, 0xffff));
        absorb(&mut c, &make_df0(2400, 0x0000));
        absorb(&mut c, &make_df0(3800, 0x0001));
        assert_eq!(c.segments(), 3);
        let (hdr, super_pkt) = c.finish().unwrap();
        let parts = collect(hdr, super_pkt);
        let ids: Vec<u16> = parts
            .iter()
            .map(|p| u16::from_be_bytes([p[4], p[5]]))
            .collect();
        assert_eq!(ids, [0xffff, 0x0000, 0x0001]);

        // Duplicate or skipped IP IDs with DF = 0 must flush instead of coalescing.
        for bad_id in [10u16, 12, 9] {
            let mut c = Coalescer::new();
            absorb(&mut c, &make_df0(1000, 10));
            assert_eq!(
                c.push(&make_df0(2400, bad_id)),
                Push::Flush,
                "DF=0 non-sequential ID {bad_id}"
            );
        }

        // DF = 1 (atomic datagram) still coalesces with arbitrary/constant IP IDs.
        let mut c = Coalescer::new();
        let mut a = v4(1000, 1400, TCP_ACK, 1234);
        a[4..6].copy_from_slice(&100u16.to_be_bytes());
        seal(&mut a);
        let mut b = v4(2400, 1400, TCP_ACK, 1234);
        b[4..6].copy_from_slice(&100u16.to_be_bytes());
        seal(&mut b);
        absorb(&mut c, &a);
        absorb(&mut c, &b);
        assert_eq!(c.segments(), 2);
    }

    #[test]
    fn split_rejects_oversized_segment_and_bad_csum_offset_upfront() {
        let mut super_pkt = v4(100, 100, TCP_ACK, 1);
        let mut hdr = [0u8; VNET_HDR_LEN];
        hdr[0] = VIRTIO_NET_HDR_F_NEEDS_CSUM;
        hdr[1] = VIRTIO_NET_HDR_GSO_TCPV4;
        hdr[4..6].copy_from_slice(&50u16.to_le_bytes());
        hdr[6..8].copy_from_slice(&20u16.to_le_bytes());
        // csum_offset + 2 > tcp_header_len (20): would index payload instead of TCP header.
        hdr[8..10].copy_from_slice(&20u16.to_le_bytes());
        let mut emitted = 0usize;
        assert_eq!(
            split(&hdr, &super_pkt, &mut Vec::new(), |_| emitted += 1),
            Err(SplitError::Malformed)
        );
        assert_eq!(emitted, 0);

        // Segment total > MAX_SUPER_PACKET (hdr_len=40 + gso_size=65520 = 65560 > 65535).
        super_pkt.resize(40 + 65_530, 0x11);
        hdr[4..6].copy_from_slice(&65_520u16.to_le_bytes());
        hdr[8..10].copy_from_slice(&16u16.to_le_bytes());
        assert_eq!(
            split(&hdr, &super_pkt, &mut Vec::new(), |_| emitted += 1),
            Err(SplitError::Malformed)
        );
        assert_eq!(emitted, 0);
    }

    #[test]
    fn standalone_ack_and_psh_pass_through_when_empty() {
        let mut c = Coalescer::new();
        assert_eq!(c.push(&v4(1000, 0, TCP_ACK, 1234)), Push::PassThrough);
        assert!(c.is_empty());
        assert_eq!(
            c.push(&v4(1000, 100, TCP_ACK | TCP_PSH, 1234)),
            Push::PassThrough
        );
        assert!(c.is_empty());
    }

    #[test]
    fn split_single_segment_tcp_rejects_bad_csum_offset_while_gso_none_udp_succeeds() {
        // Single-segment TCP GSO (payload <= gso_size) with needs_csum and
        // csum_offset + 2 > tcp_header_len must be rejected even when within packet.len().
        let pkt = v4(100, 50, TCP_ACK, 1);
        let mut hdr = [0u8; VNET_HDR_LEN];
        hdr[0] = VIRTIO_NET_HDR_F_NEEDS_CSUM;
        hdr[1] = VIRTIO_NET_HDR_GSO_TCPV4;
        hdr[4..6].copy_from_slice(&1400u16.to_le_bytes());
        hdr[6..8].copy_from_slice(&20u16.to_le_bytes());
        hdr[8..10].copy_from_slice(&20u16.to_le_bytes());
        let mut emitted = 0usize;
        assert_eq!(
            split(&hdr, &pkt, &mut Vec::new(), |_| emitted += 1),
            Err(SplitError::Malformed)
        );
        assert_eq!(emitted, 0);

        // VIRTIO_NET_HDR_GSO_NONE UDP packet with valid csum_offset (e.g. 6 within
        // 8-byte UDP header) must still succeed.
        let mut udp_pkt = vec![0u8; 20 + 8 + 16];
        udp_pkt[0] = 0x45;
        let udp_len = (udp_pkt.len() as u16).to_be_bytes();
        udp_pkt[2..4].copy_from_slice(&udp_len);
        udp_pkt[9] = 17; // UDP
        udp_pkt[12..16].copy_from_slice(&[10, 0, 0, 1]);
        udp_pkt[16..20].copy_from_slice(&[10, 0, 0, 2]);
        let mut udp_hdr = [0u8; VNET_HDR_LEN];
        udp_hdr[0] = VIRTIO_NET_HDR_F_NEEDS_CSUM;
        udp_hdr[1] = VIRTIO_NET_HDR_GSO_NONE;
        udp_hdr[6..8].copy_from_slice(&20u16.to_le_bytes());
        udp_hdr[8..10].copy_from_slice(&6u16.to_le_bytes());
        let parts = collect(&udp_hdr, &udp_pkt);
        assert_eq!(parts.len(), 1);
    }

    #[test]
    fn split_into_with_headroom_matches_split_into_across_variants_and_reused_buffers() {
        const HEADROOM: usize = 36;

        let check_case = |name: &str, hdr: &[u8; VNET_HDR_LEN], pkt: &[u8]| {
            let mut expected = Vec::new();
            split_into(hdr, pkt, Vec::new, |seg| expected.push(seg)).expect(name);

            // Exercise dirty buffers with len > headroom, len == headroom, and len < headroom.
            let mut dirty_pool = vec![
                vec![0xAAu8; 8],
                vec![0xBBu8; HEADROOM],
                vec![0xCCu8; HEADROOM + 128],
            ];
            let mut got = Vec::new();
            split_into_with_headroom(
                hdr,
                pkt,
                HEADROOM,
                || dirty_pool.pop().unwrap_or_default(),
                |seg| got.push(seg),
            )
            .expect(name);

            assert_eq!(got.len(), expected.len(), "{name}: segment count");
            for (i, (seg, want)) in got.iter().zip(expected.iter()).enumerate() {
                assert_eq!(
                    &seg[HEADROOM..],
                    &want[..],
                    "{name}: segment {i} payload mismatch"
                );
            }
        };

        // 1. Plain packet (GSO_NONE, no NEEDS_CSUM).
        let plain = v4(1000, 100, TCP_ACK, 1234);
        check_case("plain", &[0u8; VNET_HDR_LEN], &plain);

        // 2. Single packet with NEEDS_CSUM.
        let mut csum_pkt = v4(2000, 200, TCP_ACK, 1234);
        let pseudo = expected_pseudo_v4((20 + 200) as u16);
        csum_pkt[36..38].copy_from_slice(&pseudo.to_be_bytes());
        let mut csum_hdr = [0u8; VNET_HDR_LEN];
        csum_hdr[0] = VIRTIO_NET_HDR_F_NEEDS_CSUM;
        csum_hdr[6..8].copy_from_slice(&20u16.to_le_bytes());
        csum_hdr[8..10].copy_from_slice(&16u16.to_le_bytes());
        check_case("needs_csum", &csum_hdr, &csum_pkt);

        // 3. Single-segment GSO (payload <= gso_size) with NEEDS_CSUM.
        let mut single_gso_hdr = csum_hdr;
        single_gso_hdr[1] = VIRTIO_NET_HDR_GSO_TCPV4;
        single_gso_hdr[4..6].copy_from_slice(&1400u16.to_le_bytes());
        check_case("single_gso_v4", &single_gso_hdr, &csum_pkt);

        // 4. Multi-segment IPv4 GSO.
        let mut c4 = Coalescer::new();
        for i in 0..4 {
            absorb(&mut c4, &v4(1000 + i * 1000, 1000, TCP_ACK, 1234));
        }
        let (h4, p4) = c4.finish().unwrap();
        let (h4, p4) = (*h4, p4.to_vec());
        check_case("multi_gso_v4", &h4, &p4);

        // 5. Multi-segment IPv6 GSO.
        let mut c6 = Coalescer::new();
        for i in 0..4 {
            absorb(&mut c6, &v6(1000 + i * 1000, 1000));
        }
        let (h6, p6) = c6.finish().unwrap();
        let (h6, p6) = (*h6, p6.to_vec());
        check_case("multi_gso_v6", &h6, &p6);
    }
}
