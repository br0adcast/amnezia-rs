//! Control messages on the UDP sockets: the `UDP_GRO` segment size and the
//! `IP_PKTINFO` / `IPV6_PKTINFO` source a receive reports, and the
//! `UDP_SEGMENT` and PKTINFO a send carries, in 8-byte-aligned blocks for
//! `recvmmsg` and `sendmmsg`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::Source;

/// Control-message room for one `UDP_GRO` (an `int`) or `UDP_SEGMENT` (a `u16`)
/// value.
// SAFETY: `CMSG_SPACE` only does arithmetic on its argument.
const SEGMENT_SPACE: usize =
    unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as libc::c_uint) } as usize;

/// Control-message room for one `IP_PKTINFO` or `IPV6_PKTINFO` value, the
/// larger of the two (Go's `stickyControlSize`).
// SAFETY: as above.
const PKTINFO_SPACE: usize = unsafe {
    libc::CMSG_SPACE(if IN6_PKTINFO_LEN > IN_PKTINFO_LEN {
        IN6_PKTINFO_LEN
    } else {
        IN_PKTINFO_LEN
    } as libc::c_uint)
} as usize;
const IN_PKTINFO_LEN: usize = std::mem::size_of::<libc::in_pktinfo>();
const IN6_PKTINFO_LEN: usize = std::mem::size_of::<libc::in6_pktinfo>();

/// Control room per message, for a segment size next to a source (Go's
/// `stickyControlSize + gsoControlSize`), kept in 8-byte words so the block is
/// aligned for `cmsghdr`.
pub(super) const CTRL_BYTES: usize = SEGMENT_SPACE + PKTINFO_SPACE;
pub(super) const CTRL_WORDS: usize = CTRL_BYTES.div_ceil(8);

/// Bytes before a control message's data, `CMSG_LEN(0)`.
// SAFETY: as above.
const CMSG_HEADER: usize = unsafe { libc::CMSG_LEN(0) } as usize;

/// A control block's words as its bytes.
fn words_as_bytes(words: &[u64]) -> &[u8] {
    // SAFETY: any `u64` is also eight valid bytes, the length covers the same
    // memory, and the borrow is carried over.
    unsafe { std::slice::from_raw_parts(words.as_ptr().cast(), std::mem::size_of_val(words)) }
}

/// `CMSG_ALIGN`: `len` rounded up to the alignment of control messages.
fn cmsg_align(len: usize) -> usize {
    let align = std::mem::size_of::<usize>();
    (len + align - 1) & !(align - 1)
}

/// Writes one control message, of `data`, into `ctrl` at byte `at` (a
/// multiple of the `cmsghdr` alignment) and returns where the next one goes.
pub(super) fn put_cmsg(
    ctrl: &mut [u64],
    at: usize,
    level: libc::c_int,
    kind: libc::c_int,
    data: &[u8],
) -> usize {
    let len = CMSG_HEADER + data.len();
    // SAFETY: as in `words_as_bytes`, for a unique borrow.
    let bytes: &mut [u8] = unsafe {
        std::slice::from_raw_parts_mut(ctrl.as_mut_ptr().cast(), std::mem::size_of_val(ctrl))
    };
    // Bounds-checked first, so the header written below is inside the block.
    bytes[at + CMSG_HEADER..at + len].copy_from_slice(data);
    // SAFETY: `at` is aligned for `cmsghdr` in an 8-byte-aligned block, and
    // the header lies before the data just written. Zeroing it first clears
    // the padding some libcs put next to `cmsg_len`.
    unsafe {
        let hdr = bytes.as_mut_ptr().add(at) as *mut libc::cmsghdr;
        std::ptr::write_bytes(hdr, 0, 1);
        (*hdr).cmsg_len = len as _;
        (*hdr).cmsg_level = level;
        (*hdr).cmsg_type = kind;
    }
    at + cmsg_align(len)
}

/// Calls `each` with the level, type and data of every control message in
/// the first `len` bytes of `ctrl`. A message whose header does not fit, or
/// whose length is shorter than its header or runs past `len`, ends the walk:
/// the kernel cuts a message it has no room for to what fits (`MSG_CTRUNC`),
/// so only a message it wrote whole is read.
fn each_cmsg(ctrl: &[u64], len: usize, mut each: impl FnMut(libc::c_int, libc::c_int, &[u8])) {
    let bytes = words_as_bytes(ctrl);
    let len = len.min(bytes.len());
    let mut at = 0;
    while at + std::mem::size_of::<libc::cmsghdr>() <= len {
        // SAFETY: `at` starts at 0 and moves by `cmsg_align` steps, so the
        // header is aligned in this 8-byte-aligned block, and it fits (above).
        let hdr = unsafe { &*(bytes.as_ptr().add(at) as *const libc::cmsghdr) };
        // `size_t` with glibc, `socklen_t` with musl.
        let msg_len: usize = hdr.cmsg_len as _;
        if msg_len < CMSG_HEADER || msg_len > len - at {
            break;
        }
        each(
            hdr.cmsg_level,
            hdr.cmsg_type,
            &bytes[at + CMSG_HEADER..at + msg_len],
        );
        at += cmsg_align(msg_len);
    }
}

/// What a receive's control messages report: the datagram length of a
/// coalesced receive (`UDP_GRO`; 0 for a single datagram) and the local end
/// it came in on (`IP_PKTINFO`, `IPV6_PKTINFO`; Go's `getSrcFromControl`,
/// `conn/sticky_linux.go:50-95`). The first of each counts; a PKTINFO too
/// short for its structure is no source.
pub(super) fn read_control(ctrl: &[u64], len: usize) -> (usize, Option<Source>) {
    let mut segment = None;
    let mut source = None;
    each_cmsg(ctrl, len, |level, kind, data| match (level, kind) {
        (libc::SOL_UDP, libc::UDP_GRO) if segment.is_none() => {
            // The kernel reports an `int`; Go reads only two bytes.
            segment = Some(if let Some(value) = data.first_chunk::<4>() {
                i32::from_ne_bytes(*value).max(0) as usize
            } else if let Some(value) = data.first_chunk::<2>() {
                u16::from_ne_bytes(*value) as usize
            } else {
                0
            });
        }
        (libc::IPPROTO_IP, libc::IP_PKTINFO)
            if source.is_none() && data.len() >= IN_PKTINFO_LEN =>
        {
            // SAFETY: `data` holds a whole `in_pktinfo`, read unaligned.
            let info: libc::in_pktinfo = unsafe { std::ptr::read_unaligned(data.as_ptr().cast()) };
            let addr = Ipv4Addr::from(info.ipi_spec_dst.s_addr.to_ne_bytes());
            source = Some(Source::new(IpAddr::V4(addr), info.ipi_ifindex as u32));
        }
        (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO)
            if source.is_none() && data.len() >= IN6_PKTINFO_LEN =>
        {
            // SAFETY: `data` holds a whole `in6_pktinfo`, read unaligned.
            let info: libc::in6_pktinfo = unsafe { std::ptr::read_unaligned(data.as_ptr().cast()) };
            let addr = Ipv6Addr::from(info.ipi6_addr.s6_addr);
            source = Some(Source::new(IpAddr::V6(addr), info.ipi6_ifindex));
        }
        _ => {}
    });
    (segment.unwrap_or(0), source)
}

/// Writes the control messages of one send into `ctrl` and returns the
/// control length for its header, 0 for none: the PKTINFO that makes it leave
/// from `source` (Go's `setSrcControl`: `ipi_spec_dst` and `ipi_ifindex`, or
/// `ipi6_addr` and `ipi6_ifindex`), then `UDP_SEGMENT` for `segment`-byte
/// datagrams (Go's `setGSOSize`), each when given.
pub(super) fn write_control(
    ctrl: &mut [u64; CTRL_WORDS],
    segment: Option<u16>,
    source: Option<&Source>,
) -> usize {
    let mut at = 0;
    match source.map(|source| (source.addr, source.ifindex)) {
        Some((IpAddr::V4(addr), ifindex)) => {
            let info = libc::in_pktinfo {
                ipi_ifindex: ifindex as libc::c_int,
                ipi_spec_dst: libc::in_addr {
                    s_addr: u32::from_ne_bytes(addr.octets()),
                },
                ipi_addr: libc::in_addr { s_addr: 0 },
            };
            // SAFETY: a plain C struct read as its bytes.
            let data = unsafe {
                std::slice::from_raw_parts(&info as *const _ as *const u8, IN_PKTINFO_LEN)
            };
            at = put_cmsg(ctrl, at, libc::IPPROTO_IP, libc::IP_PKTINFO, data);
        }
        Some((IpAddr::V6(addr), ifindex)) => {
            let info = libc::in6_pktinfo {
                ipi6_addr: libc::in6_addr {
                    s6_addr: addr.octets(),
                },
                ipi6_ifindex: ifindex,
            };
            // SAFETY: as above.
            let data = unsafe {
                std::slice::from_raw_parts(&info as *const _ as *const u8, IN6_PKTINFO_LEN)
            };
            at = put_cmsg(ctrl, at, libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, data);
        }
        None => {}
    }
    if let Some(segment) = segment {
        at = put_cmsg(
            ctrl,
            at,
            libc::SOL_UDP,
            libc::UDP_SEGMENT,
            &segment.to_ne_bytes(),
        );
    }
    at
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4_source() -> Source {
        Source::new("10.0.0.2".parse().unwrap(), 3)
    }

    fn v6_source() -> Source {
        Source::new("fd00::2".parse().unwrap(), 4)
    }

    fn cmsg_space(len: usize) -> usize {
        // SAFETY: arithmetic only.
        unsafe { libc::CMSG_SPACE(len as libc::c_uint) as usize }
    }

    /// An `in_pktinfo` as a receive reports it, as bytes.
    fn pktinfo4(ifindex: i32, spec_dst: [u8; 4], addr: [u8; 4]) -> Vec<u8> {
        let info = libc::in_pktinfo {
            ipi_ifindex: ifindex,
            ipi_spec_dst: libc::in_addr {
                s_addr: u32::from_ne_bytes(spec_dst),
            },
            ipi_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes(addr),
            },
        };
        // SAFETY: a plain C struct read as its bytes.
        unsafe { std::slice::from_raw_parts(&info as *const _ as *const u8, IN_PKTINFO_LEN) }
            .to_vec()
    }

    /// An `in6_pktinfo` as a receive reports it, as bytes.
    fn pktinfo6(addr: &str, ifindex: u32) -> Vec<u8> {
        let info = libc::in6_pktinfo {
            ipi6_addr: libc::in6_addr {
                s6_addr: addr.parse::<Ipv6Addr>().unwrap().octets(),
            },
            ipi6_ifindex: ifindex,
        };
        // SAFETY: as above.
        unsafe { std::slice::from_raw_parts(&info as *const _ as *const u8, IN6_PKTINFO_LEN) }
            .to_vec()
    }

    /// The control messages in the first `len` bytes of `ctrl`, as (level,
    /// type, data).
    fn messages(ctrl: &[u64], len: usize) -> Vec<(libc::c_int, libc::c_int, Vec<u8>)> {
        let mut out = Vec::new();
        each_cmsg(ctrl, len, |level, kind, data| {
            out.push((level, kind, data.to_vec()))
        });
        out
    }

    /// Go's `setSrcControl`: an `IP_PKTINFO` with the source in
    /// `ipi_spec_dst` and its interface in `ipi_ifindex` (`ipi_addr`, which a
    /// send ignores, stays zero), or an `IPV6_PKTINFO` with `ipi6_addr` and
    /// `ipi6_ifindex`.
    #[test]
    fn a_source_is_written_as_pktinfo() {
        let mut ctrl = [0u64; CTRL_WORDS];
        let len = write_control(&mut ctrl, None, Some(&v4_source()));
        assert_eq!(len, cmsg_space(IN_PKTINFO_LEN));
        assert_eq!(
            messages(&ctrl, len),
            [(
                libc::IPPROTO_IP,
                libc::IP_PKTINFO,
                pktinfo4(3, [10, 0, 0, 2], [0; 4])
            )]
        );

        let mut ctrl = [0u64; CTRL_WORDS];
        let len = write_control(&mut ctrl, None, Some(&v6_source()));
        assert_eq!(len, cmsg_space(IN6_PKTINFO_LEN));
        assert_eq!(
            messages(&ctrl, len),
            [(
                libc::IPPROTO_IPV6,
                libc::IPV6_PKTINFO,
                pktinfo6("fd00::2", 4)
            )]
        );
    }

    /// With a segment size as well, the `UDP_SEGMENT` message follows the
    /// PKTINFO one in the same block, as Go puts both in one message's
    /// control data (`coalesceMessages`); either alone is just itself, and
    /// neither is no control at all.
    #[test]
    fn pktinfo_sits_next_to_udp_segment() {
        let segment = |size: u16| {
            (
                libc::SOL_UDP,
                libc::UDP_SEGMENT,
                size.to_ne_bytes().to_vec(),
            )
        };
        for (source, info) in [
            (
                v4_source(),
                (
                    libc::IPPROTO_IP,
                    libc::IP_PKTINFO,
                    pktinfo4(3, [10, 0, 0, 2], [0; 4]),
                ),
            ),
            (
                v6_source(),
                (
                    libc::IPPROTO_IPV6,
                    libc::IPV6_PKTINFO,
                    pktinfo6("fd00::2", 4),
                ),
            ),
        ] {
            let mut ctrl = [0u64; CTRL_WORDS];
            let len = write_control(&mut ctrl, Some(1200), Some(&source));
            assert_eq!(len, cmsg_space(info.2.len()) + cmsg_space(2));
            assert!(len <= CTRL_BYTES);
            assert_eq!(messages(&ctrl, len), [info, segment(1200)]);
        }
        let mut ctrl = [0u64; CTRL_WORDS];
        let len = write_control(&mut ctrl, Some(1200), None);
        assert_eq!(len, cmsg_space(2));
        assert_eq!(messages(&ctrl, len), [segment(1200)]);
        assert_eq!(write_control(&mut [0u64; CTRL_WORDS], None, None), 0);
    }

    /// A receive's control block as the kernel fills it: `UDP_GRO` and the
    /// PKTINFO, in either order, give the segment size and the source, which
    /// for IPv4 is `ipi_spec_dst`, as Go's `SrcIP` reads it. What a send
    /// writes reads back the same.
    #[test]
    fn a_receive_control_block_gives_segment_and_source() {
        let mut ctrl = [0u64; CTRL_WORDS];
        let at = put_cmsg(
            &mut ctrl,
            0,
            libc::SOL_UDP,
            libc::UDP_GRO,
            &1400i32.to_ne_bytes(),
        );
        let info = pktinfo4(3, [10, 0, 0, 2], [10, 0, 0, 9]);
        let len = put_cmsg(&mut ctrl, at, libc::IPPROTO_IP, libc::IP_PKTINFO, &info);
        assert_eq!(read_control(&ctrl, len), (1400, Some(v4_source())));

        let mut ctrl = [0u64; CTRL_WORDS];
        let info = pktinfo6("fd00::2", 4);
        let at = put_cmsg(&mut ctrl, 0, libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, &info);
        let len = put_cmsg(
            &mut ctrl,
            at,
            libc::SOL_UDP,
            libc::UDP_GRO,
            &1280i32.to_ne_bytes(),
        );
        assert_eq!(read_control(&ctrl, len), (1280, Some(v6_source())));

        for source in [v4_source(), v6_source()] {
            let mut ctrl = [0u64; CTRL_WORDS];
            let len = write_control(&mut ctrl, None, Some(&source));
            assert_eq!(read_control(&ctrl, len), (0, Some(source)));
        }
        assert_eq!(read_control(&[0u64; CTRL_WORDS], 0), (0, None));
    }

    /// Sets the `cmsg_len` of the message at byte `at` of `ctrl`.
    fn set_cmsg_len(ctrl: &mut [u64; CTRL_WORDS], at: usize, len: usize) {
        // SAFETY: `at` is a message boundary inside the block.
        unsafe {
            (*(ctrl.as_mut_ptr().cast::<u8>().add(at) as *mut libc::cmsghdr)).cmsg_len = len as _
        };
    }

    /// A control block the kernel cut short (`MSG_CTRUNC`), a malformed
    /// message or one about something else: none yields a source it does not
    /// hold, what comes before stands, and the walk never leaves the block.
    #[test]
    fn truncated_or_unexpected_control_messages_are_ignored() {
        let mut ctrl = [0u64; CTRL_WORDS];
        let at = put_cmsg(
            &mut ctrl,
            0,
            libc::SOL_UDP,
            libc::UDP_GRO,
            &1400i32.to_ne_bytes(),
        );
        let info = pktinfo4(3, [10, 0, 0, 2], [10, 0, 0, 2]);
        let end = put_cmsg(&mut ctrl, at, libc::IPPROTO_IP, libc::IP_PKTINFO, &info);
        for len in at..=end {
            let whole = len >= at + CMSG_HEADER + IN_PKTINFO_LEN;
            assert_eq!(
                read_control(&ctrl, len),
                (1400, whole.then(v4_source)),
                "cut at {len}"
            );
        }
        // The first message is whole without its padding, not without data.
        assert_eq!(read_control(&ctrl, CMSG_HEADER + 4), (1400, None));
        assert_eq!(
            read_control(&ctrl, CMSG_HEADER + 3),
            (0, None),
            "the first message cut short"
        );

        // Too short for its structure.
        let mut ctrl = [0u64; CTRL_WORDS];
        let len = put_cmsg(&mut ctrl, 0, libc::IPPROTO_IP, libc::IP_PKTINFO, &info[..8]);
        assert_eq!(read_control(&ctrl, len), (0, None));
        let len = put_cmsg(
            &mut ctrl,
            0,
            libc::IPPROTO_IPV6,
            libc::IPV6_PKTINFO,
            &[0u8; 16],
        );
        assert_eq!(read_control(&ctrl, len), (0, None));
        // A PKTINFO type number under the other level is something else.
        let len = put_cmsg(
            &mut ctrl,
            0,
            libc::IPPROTO_IPV6,
            libc::IP_PKTINFO,
            &pktinfo6("fd00::2", 4),
        );
        assert_eq!(read_control(&ctrl, len), (0, None));
        // Something else before the source does not hide it. A 16-byte
        // `SO_TIMESTAMP` next to a full PKTINFO is more than the production
        // path ever writes together (a segment size is at most an `int`), so
        // this case gets its own block sized for what it writes rather than
        // `CTRL_WORDS`: on a 32-bit target the smaller `cmsghdr` still leaves
        // this over `CTRL_BYTES` (52 bytes needed against 48 available on
        // armv7).
        let mut big = vec![
            0u64;
            (cmsg_align(CMSG_HEADER + 16) + cmsg_align(CMSG_HEADER + IN_PKTINFO_LEN))
                .div_ceil(8)
        ];
        let at = put_cmsg(
            &mut big,
            0,
            libc::SOL_SOCKET,
            libc::SO_TIMESTAMP,
            &[0u8; 16],
        );
        let len = put_cmsg(&mut big, at, libc::IPPROTO_IP, libc::IP_PKTINFO, &info);
        assert_eq!(read_control(&big, len), (0, Some(v4_source())));

        // A message claiming less than its own header, or more than the
        // block, ends the walk; so does a length past the block.
        let mut ctrl = [0u64; CTRL_WORDS];
        let at = put_cmsg(
            &mut ctrl,
            0,
            libc::SOL_UDP,
            libc::UDP_GRO,
            &1400i32.to_ne_bytes(),
        );
        put_cmsg(&mut ctrl, at, libc::IPPROTO_IP, libc::IP_PKTINFO, &info);
        for bogus in [0, CMSG_HEADER - 1, CTRL_BYTES] {
            set_cmsg_len(&mut ctrl, at, bogus);
            assert_eq!(
                read_control(&ctrl, CTRL_BYTES),
                (1400, None),
                "cmsg_len {bogus}"
            );
        }
        assert_eq!(read_control(&ctrl, usize::MAX), (1400, None));
    }
}
