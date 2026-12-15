//! UDP transport primitives: endpoints plus a dual-stack bind.
//!
//! Ported from `third_party/amneziawg-go/conn`:
//! - `Endpoint` mirrors `conn.Endpoint` / `StdNetEndpoint`
//!   (`conn.go:74-85`, `bind_std.go:76-120`).
//! - `UdpBind` mirrors `StdNetBind` (`bind_std.go:140-199`, `:301-326`,
//!   `:341-410`).
//!
//! Batched `sendmmsg`/`recvmmsg` on raw fds, with UDP segmentation offload
//! both ways, and sticky sockets: every receive reports the local address and
//! interface a datagram came in on ([`Source`], `conn/sticky_linux.go`), and
//! a send that carries one leaves from there. The raw fds are exposed so the
//! epoll loop can register them directly.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, ToSocketAddrs};
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(test)]
use std::sync::atomic::{AtomicI32, AtomicUsize};
use std::sync::OnceLock;

mod cmsg;

use cmsg::{read_control, write_control, CTRL_BYTES, CTRL_WORDS};

/// The local end of a peer's path: the address its datagrams were sent to and
/// the index of the interface they came in on, as the `IP_PKTINFO` /
/// `IPV6_PKTINFO` control message of a receive reports them (Go keeps the
/// message itself, `StdNetEndpoint.src`, `conn/sticky_linux.go:17-42`). A send
/// that carries it leaves from that address, over that interface.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub struct Source {
    addr: IpAddr,
    ifindex: u32,
}

impl Source {
    pub fn new(addr: IpAddr, ifindex: u32) -> Source {
        Source { addr, ifindex }
    }

    /// The local address.
    pub fn addr(&self) -> IpAddr {
        self.addr
    }

    /// The interface index; 0 leaves the interface to the routing table.
    pub fn ifindex(&self) -> u32 {
        self.ifindex
    }
}

/// A remote UDP endpoint plus the optional cached local source.
///
/// The `dst` half mirrors Go's `netip.AddrPort`; the `src` half mirrors
/// `StdNetEndpoint.src`, the sticky local source used for a peer: a receive
/// fills it in ([`RecvBatch::slot`]) and a send attaches it
/// ([`UdpBind::send_grouped`]).
#[derive(Clone, PartialEq, Eq, Debug, Hash)]
pub struct Endpoint {
    addr: SocketAddr,
    src: Option<Source>,
}

impl Endpoint {
    fn new(addr: SocketAddr) -> Endpoint {
        Endpoint {
            addr: unmap_socket_addr(addr),
            src: None,
        }
    }

    /// Parse `"ip:port"`, `"[v6]:port"`, `"[v6%scope]:port"`, or a bare
    /// `"v6:port"`.
    ///
    /// Numeric addresses are tried first (cheap and unambiguous); a hostname
    /// (including a bracketed one such as `"[host]:port"`) is then resolved
    /// through the system resolver (`getaddrinfo`, via `ToSocketAddrs`), and
    /// the first returned address wins. Empty input, missing ports, and
    /// unparseable ports/hosts are rejected with `InvalidInput`.
    ///
    /// A bare IPv6 literal is ambiguous (the last colon may be a port
    /// separator or part of the address), so the last `:` is treated as the
    /// port separator when the prefix is a valid IPv6 address and the suffix a
    /// valid `u16`; otherwise the input is rejected.
    pub fn parse(s: &str) -> io::Result<Endpoint> {
        if s.is_empty() {
            return Err(invalid("endpoint is empty"));
        }

        // 1. Fast path: numeric `1.2.3.4:port`, `[v6]:port`, or `[v6%scope]:port`.
        if let Some(addr) = parse_numeric_socket_addr(s) {
            return Ok(Endpoint::new(addr));
        }

        // 2. Bare IPv6 literal with a trailing `:port`.
        if let Some((host, port)) = s.rsplit_once(':') {
            if !host.is_empty() && !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(ip) = host.parse::<Ipv6Addr>() {
                    if let Ok(port) = port.parse::<u16>() {
                        return Ok(Endpoint::new(SocketAddr::new(IpAddr::V6(ip), port)));
                    }
                }
            }
        }

        // 3. Hostname (possibly bracketed) resolved via getaddrinfo.
        let (host, port) = split_host_port(s)?;
        if host.is_empty() {
            return Err(invalid(format!("endpoint {s:?} has an empty host")));
        }
        let port: u16 = port
            .parse()
            .map_err(|_| invalid(format!("endpoint {s:?} has an invalid port {port:?}")))?;
        let mut addrs = (host, port)
            .to_socket_addrs()
            .map_err(|e| invalid(format!("endpoint {s:?}: failed to resolve {host:?}: {e}")))?;
        addrs
            .next()
            .map(Endpoint::new)
            .ok_or_else(|| invalid(format!("endpoint {s:?}: no address for {host:?}")))
    }

    /// Parse a strictly numeric `"ip:port"`, `"[v6]:port"`, or
    /// `"[v6%scope]:port"` endpoint without invoking DNS resolution.
    pub fn parse_numeric(s: &str) -> io::Result<Endpoint> {
        parse_numeric_socket_addr(s)
            .map(Endpoint::new)
            .ok_or_else(|| invalid("invalid numeric endpoint"))
    }

    /// The destination as a `SocketAddr`.
    pub fn to_socket_addr(&self) -> SocketAddr {
        self.addr
    }

    /// The destination family.
    pub fn family(&self) -> IpFamily {
        match self.addr {
            SocketAddr::V4(_) => IpFamily::V4,
            SocketAddr::V6(_) => IpFamily::V6,
        }
    }

    /// Go `netip.AddrPort.MarshalBinary` encoding, used as the mac2 cookie
    /// `src` (`device/send.go:250`).
    ///
    /// IPv4: 4-byte address + 2-byte port; IPv6: 16-byte address + 2-byte
    /// port. Note the port is **little-endian** — see `go/src/net/netip`:
    /// `AddrPort.AppendBinary` calls `byteorder.LEAppendUint16`. (The task
    /// brief said big-endian; the Go source and a live `go run` both show
    /// little-endian, so little-endian is what interop requires.)
    pub fn dst_to_bytes(&self) -> Vec<u8> {
        match self.addr {
            SocketAddr::V4(v4) => {
                let mut out = Vec::with_capacity(6);
                out.extend_from_slice(&v4.ip().octets());
                out.extend_from_slice(&v4.port().to_le_bytes());
                out
            }
            SocketAddr::V6(v6) => {
                let mut out = Vec::with_capacity(18);
                out.extend_from_slice(&v6.ip().octets());
                out.extend_from_slice(&v6.port().to_le_bytes());
                out
            }
        }
    }

    /// The cached local source, if any.
    pub fn src(&self) -> Option<Source> {
        self.src
    }

    /// Cache the local source for this endpoint.
    pub fn set_src(&mut self, src: Source) {
        self.src = Some(src);
    }

    /// Drop the cached local source (Go's `ClearSrc`).
    pub fn clear_src(&mut self) {
        self.src = None;
    }
}

impl std::fmt::Display for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // `SocketAddr` renders `ip:port` for v4 and `[v6]:port` for v6, which
        // is exactly the WireGuard endpoint text.
        write!(f, "{}", self.addr)
    }
}

/// Parse a numeric `SocketAddr`, extending `std::net::SocketAddr::from_str`
/// with bracketed scoped IPv6 endpoints (`[fe80::1%3]:51820` or
/// `[fe80::1%eth0]:51820`).
fn parse_numeric_socket_addr(s: &str) -> Option<SocketAddr> {
    if let Ok(addr) = s.parse::<SocketAddr>() {
        return Some(addr);
    }
    let rest = s.strip_prefix('[')?;
    let (host, port_str) = rest.split_once("]:")?;
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u16 = port_str.parse().ok()?;
    let (ip_str, zone) = host.split_once('%')?;
    if zone.is_empty() || zone.bytes().any(|b| b == 0 || b == b'%') {
        return None;
    }
    let ip: Ipv6Addr = ip_str.parse().ok()?;
    let scope_id = if zone.bytes().all(|b| b.is_ascii_digit()) {
        zone.parse::<u32>().ok()?
    } else {
        let c_zone = std::ffi::CString::new(zone).ok()?;
        // SAFETY: `c_zone` is NUL-terminated and outlives the call.
        let index = unsafe { libc::if_nametoindex(c_zone.as_ptr()) };
        if index == 0 {
            return None;
        }
        index
    };
    Some(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, scope_id)))
}

/// Normalize IPv4-mapped IPv6 addresses (`[::ffff:a.b.c.d]:port`) into plain
/// IPv4 so they route through the IPv4 socket instead of failing with `EINVAL`
/// on `IPV6_V6ONLY` and disabling IPv6 segmentation offload.
fn unmap_socket_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::V4(SocketAddrV4::new(v4, v6.port())),
            None => addr,
        },
        SocketAddr::V4(_) => addr,
    }
}

/// Split `"[v6]:port"` / `"host:port"` into host and port.
fn split_host_port(s: &str) -> io::Result<(&str, &str)> {
    if let Some(rest) = s.strip_prefix('[') {
        rest.split_once("]:")
            .ok_or_else(|| invalid(format!("endpoint {s:?} is missing a port after ']'")))
    } else {
        s.rsplit_once(':')
            .ok_or_else(|| invalid(format!("endpoint {s:?} is missing a ':port'")))
    }
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

/// IP family of a bind socket / received datagram.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum IpFamily {
    V4,
    V6,
}

/// Datagrams gathered per `recvmmsg(2)`.
///
/// Eight is where the syscall saving flattens out: the kernel still dequeues
/// each datagram individually, so only the entry/exit is amortised, and a
/// deeper batch just holds more idle address space.
pub const RECV_BATCH: usize = 8;

/// Messages handed to one `sendmmsg(2)`: datagrams without segmentation
/// offload, runs of them with it (see [`SEGMENTED_DATAGRAMS`]). Longer batches
/// are split.
pub const SEND_BATCH: usize = 64;

/// Datagrams handed to one offloaded `sendmmsg(2)`, in up to [`SEND_BATCH`]
/// runs: room for the runs of several super-packets, so that no run has to be
/// cut short to fit.
const SEGMENTED_DATAGRAMS: usize = 4 * SEND_BATCH;

/// Bytes reserved per receive slot. A datagram is never larger than this, so
/// nothing is ever truncated; only the leading bytes of each slot are touched.
const RECV_SLOT_BYTES: usize = 65_535;

/// Most datagrams the kernel accepts in one segmentation-offload send
/// (`UDP_MAX_SEGMENTS`).
const UDP_MAX_SEGMENTS: usize = 64;

/// Largest UDP payload of one send over IPv4: the IP total length minus the
/// IPv4 and UDP headers. IPv6's payload length leaves out its own header.
const MAX_IPV4_PAYLOAD: usize = 65_535 - 20 - 8;
const MAX_IPV6_PAYLOAD: usize = 65_535 - 8;

/// Whether sockets opened from now on use UDP segmentation offload.
static UDP_OFFLOAD: AtomicBool = AtomicBool::new(true);

/// Turns UDP segmentation offload (`UDP_SEGMENT` sends, `UDP_GRO` receives) on
/// or off for the sockets opened after the call; open sockets keep theirs.
pub fn set_udp_offload(enabled: bool) {
    UDP_OFFLOAD.store(enabled, Ordering::Relaxed);
}

/// Oldest kernel whose sockets are asked for coalesced receives. Upstream
/// wireguard-go leaves `UDP_GRO` off below Linux 5.12 (c92064f1ce): those
/// kernels lack `getsockopt(UDP_GRO)` (98184612aca0), and upstream finds UDP
/// GRO "kind of buggy" there. amneziawg-go b5928ef keeps that gate
/// (`conn/controlfns_linux.go:90-107`) but then sets the option on every
/// kernel all the same (`conn/features_linux.go:22-25`); this follows
/// upstream, which matters on RouterOS 7 (Linux 5.6.3).
const UDP_GRO_MIN_KERNEL: (u32, u32) = (5, 12);

/// `major.minor` of a kernel release such as `5.6.3` or `6.1.0-52-amd64`: its
/// first two dot-separated numbers. `None` when it does not start with them.
fn kernel_version(release: &str) -> Option<(u32, u32)> {
    let (major, rest) = release.split_once('.')?;
    let minor = &rest[..rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len())];
    // Plain digits only: `parse` alone would also take a leading `+`.
    let number = |digits: &str| {
        if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        digits.parse().ok()
    };
    Some((number(major)?, number(minor)?))
}

/// Whether a kernel of `version` may give sockets coalesced receives: from
/// [`UDP_GRO_MIN_KERNEL`] on. A release that cannot be read counts as too old,
/// as it does upstream, where a failed `uname` reads as version 0.0.
fn kernel_allows_udp_gro(version: Option<(u32, u32)>) -> bool {
    version.is_some_and(|version| version >= UDP_GRO_MIN_KERNEL)
}

/// The running kernel's release (`uname -r`), read once; empty when `uname`
/// fails.
fn kernel_release() -> &'static str {
    static RELEASE: OnceLock<String> = OnceLock::new();
    RELEASE.get_or_init(|| {
        // SAFETY: `utsname` is plain character arrays, valid when zeroed.
        let mut name: libc::utsname = unsafe { std::mem::zeroed() };
        // SAFETY: `name` is a valid output for the call.
        if unsafe { libc::uname(&mut name) } < 0 {
            return String::new();
        }
        let bytes = name.release.map(|c| c as u8);
        std::ffi::CStr::from_bytes_until_nul(&bytes)
            .map(|release| release.to_string_lossy().into_owned())
            .unwrap_or_default()
    })
}

/// Why sockets opened with UDP offload `offload`, under a kernel whose
/// release is `release`, get no coalesced receives: the note for the verbose
/// offload line. `None` when they may have them, or when UDP offload is off
/// anyway. A release that was not read, or not understood, counts as too old
/// (see [`kernel_allows_udp_gro`]), and the note says that rather than name a
/// version.
fn gro_note(release: &str, offload: bool) -> Option<String> {
    let version = kernel_version(release);
    if !offload || kernel_allows_udp_gro(version) {
        return None;
    }
    Some(match version {
        Some(_) => format!("Linux {release} is older than 5.12"),
        None if release.is_empty() => {
            "kernel release unknown, taken as older than 5.12".to_string()
        }
        None => format!("kernel release {release:?} not understood, taken as older than 5.12"),
    })
}

/// The verbose offload line: whether the sockets use segmented sends and
/// coalesced receives, then `note` in parentheses.
fn offload_text(sends: bool, receives: bool, note: Option<&str>) -> String {
    let on_off = |on: bool| if on { "on" } else { "off" };
    let note = note.map(|note| format!(" ({note})")).unwrap_or_default();
    format!(
        "UDP offload: segmented sends {}, coalesced receives {}{note}",
        on_off(sends),
        on_off(receives)
    )
}

/// The verbose start-up line about UDP offload, for sockets opened from now on
/// that use segmented sends (`sends`) and coalesced receives (`receives`):
/// when receives are off because of the kernel, it says why.
pub fn offload_line(sends: bool, receives: bool) -> String {
    let note = if receives {
        None
    } else {
        gro_note(kernel_release(), UDP_OFFLOAD.load(Ordering::Relaxed))
    };
    offload_text(sends, receives, note.as_deref())
}

/// Pre-built `recvmmsg(2)` scatter/gather state: one buffer, one address, one
/// control block and one header per slot.
///
/// The headers point into the buffer and address vectors, which are sized once
/// `RecvBatch::reset` re-derives every pointer from a single `as_mut_ptr()` base
/// before each `recvmmsg`, keeping pointer provenance valid across struct moves
/// and slot accesses while the backing `Vec`s stay fixed in capacity.
pub struct RecvBatch {
    bufs: Vec<u8>,
    addrs: Vec<libc::sockaddr_storage>,
    iovecs: Vec<libc::iovec>,
    /// Where the kernel reports the segment size of a coalesced receive.
    ctrl: Vec<u64>,
    msgs: Vec<libc::mmsghdr>,
}

// SAFETY: `RecvBatch::reset` derives every raw pointer inside `iovecs` and
// `msgs` from this batch's own heap allocations (`bufs`, `addrs`, `iovecs`,
// `ctrl`), which are never resized, and nothing outside the batch holds them.
unsafe impl Send for RecvBatch {}

// SAFETY: every `&self` method only reads the batch's own memory (the bytes, the
// addresses, the headers the last `recvmmsg` left); the raw pointers are
// written through only by the kernel, during `recv_batch`, which takes
// `&mut self`. Shared references on several threads are therefore sound.
unsafe impl Sync for RecvBatch {}

impl RecvBatch {
    /// Build a batch of `slots` receive slots.
    pub fn new(slots: usize) -> RecvBatch {
        let slots = slots.max(1);
        assert!(
            slots <= libc::c_uint::MAX as usize,
            "RecvBatch slot count exceeds c_uint::MAX"
        );
        let buf_bytes = slots
            .checked_mul(RECV_SLOT_BYTES)
            .expect("RecvBatch buffer size overflow");
        let ctrl_words = slots
            .checked_mul(CTRL_WORDS)
            .expect("RecvBatch control buffer size overflow");
        let mut batch = RecvBatch {
            bufs: vec![0u8; buf_bytes],
            // SAFETY: `sockaddr_storage` is a plain byte blob; all-zero is valid.
            addrs: vec![unsafe { std::mem::zeroed() }; slots],
            // SAFETY: an all-zero `iovec`/`mmsghdr` is overwritten in `reset`.
            iovecs: vec![unsafe { std::mem::zeroed() }; slots],
            ctrl: vec![0u64; ctrl_words],
            // SAFETY: `mmsghdr` is a plain C struct; all-zero is overwritten in `reset`.
            msgs: vec![unsafe { std::mem::zeroed() }; slots],
        };
        batch.reset();
        batch
    }

    /// Number of slots.
    pub fn len(&self) -> usize {
        self.msgs.len()
    }

    /// Whether the batch has no slots.
    pub fn is_empty(&self) -> bool {
        self.msgs.is_empty()
    }

    /// Restore the per-call fields and re-derive self-referential pointers from
    /// single `as_mut_ptr()` bases before `recvmmsg`.
    fn reset(&mut self) {
        let bufs_ptr = self.bufs.as_mut_ptr();
        let addrs_ptr = self.addrs.as_mut_ptr();
        let iovecs_ptr = self.iovecs.as_mut_ptr();
        let ctrl_ptr = self.ctrl.as_mut_ptr();
        let addr_len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        for (i, msg) in self.msgs.iter_mut().enumerate() {
            // SAFETY: `i < self.msgs.len()`, which matches the slot counts of
            // `bufs`, `addrs`, `iovecs`, and `ctrl`. Deriving each pointer from
            // a single `as_mut_ptr()` base gives valid provenance across the
            // entire backing buffer before `recvmmsg`.
            unsafe {
                let iov = iovecs_ptr.add(i);
                (*iov).iov_base = bufs_ptr.add(i * RECV_SLOT_BYTES).cast();
                (*iov).iov_len = RECV_SLOT_BYTES;
                msg.msg_hdr.msg_name = addrs_ptr.add(i).cast();
                msg.msg_hdr.msg_namelen = addr_len;
                msg.msg_hdr.msg_iov = iov;
                msg.msg_hdr.msg_iovlen = 1;
                msg.msg_hdr.msg_control = ctrl_ptr.add(i * CTRL_WORDS).cast();
                msg.msg_hdr.msg_controllen = CTRL_BYTES as _;
                msg.msg_hdr.msg_flags = 0;
                msg.msg_len = 0;
            }
        }
    }

    /// What the control messages of filled slot `index` report (see
    /// [`read_control`]).
    fn control(&self, index: usize) -> (usize, Option<Source>) {
        let Some(msg) = self.msgs.get(index) else {
            return (0, None);
        };
        let ctrl = &self.ctrl[index * CTRL_WORDS..(index + 1) * CTRL_WORDS];
        // `size_t` with glibc, `socklen_t` with musl.
        read_control(ctrl, msg.msg_hdr.msg_controllen as _)
    }

    /// The sender of filled slot `index`, with the local end the datagram
    /// came in on as its source, plus the `UDP_GRO` segment size from a single
    /// control-message parse.
    fn endpoint_with_segment(&self, index: usize) -> Option<(Endpoint, usize)> {
        let msg = self.msgs.get(index)?;
        // SAFETY: the kernel wrote a valid sockaddr of `msg_namelen` bytes.
        let addr = unsafe { sockaddr_to_socket_addr(&self.addrs[index], msg.msg_hdr.msg_namelen) };
        let (segment_size, src) = self.control(index);
        Some((
            Endpoint {
                addr: unmap_socket_addr(addr.ok()?),
                src,
            },
            segment_size,
        ))
    }

    /// The sender of filled slot `index`, with the local end the datagram
    /// came in on as its source.
    fn endpoint(&self, index: usize) -> Option<Endpoint> {
        self.endpoint_with_segment(index)
            .map(|(endpoint, _)| endpoint)
    }

    /// The payload and source of filled slot `index`.
    ///
    /// Only indices below the count returned by [`UdpBind::recv_batch`] hold a
    /// datagram. An address the kernel reports in a family this build cannot
    /// represent yields `None`, which the caller treats as a dropped datagram.
    pub fn slot(&self, index: usize) -> Option<(&[u8], Endpoint)> {
        let msg = self.msgs.get(index)?;
        let len = msg.msg_len as usize;
        if len > RECV_SLOT_BYTES {
            return None;
        }
        let start = index * RECV_SLOT_BYTES;
        let payload = &self.bufs[start..start + len];
        Some((payload, self.endpoint(index)?))
    }

    /// The payload of filled slot `index`, without decoding its source.
    pub fn payload(&self, index: usize) -> Option<&[u8]> {
        let msg = self.msgs.get(index)?;
        let len = msg.msg_len as usize;
        if len > RECV_SLOT_BYTES {
            return None;
        }
        let start = index * RECV_SLOT_BYTES;
        Some(&self.bufs[start..start + len])
    }

    /// Like [`RecvBatch::slot`], but hands out the payload for in-place edits.
    ///
    /// The receive path un-masks the obfuscated header where it lands, so the
    /// datagram never has to be copied out of the batch.
    pub fn slot_mut(&mut self, index: usize) -> Option<(&mut [u8], Endpoint)> {
        let (payload, endpoint, _) = self.slot_mut_with_segment(index)?;
        Some((payload, endpoint))
    }

    /// Like [`RecvBatch::slot_mut`], also returning the `UDP_GRO` segment size
    /// from a single control-message parse.
    pub fn slot_mut_with_segment(&mut self, index: usize) -> Option<(&mut [u8], Endpoint, usize)> {
        let msg = self.msgs.get(index)?;
        let len = msg.msg_len as usize;
        if len > RECV_SLOT_BYTES {
            return None;
        }
        let (endpoint, segment_size) = self.endpoint_with_segment(index)?;
        let start = index * RECV_SLOT_BYTES;
        Some((&mut self.bufs[start..start + len], endpoint, segment_size))
    }

    /// The datagram length of filled slot `index` when the kernel coalesced
    /// several datagrams of one sender into it (`UDP_GRO`): the slot then holds
    /// consecutive datagrams of that length, the last one possibly shorter.
    /// 0 when the slot holds a single datagram.
    pub fn segment_size(&self, index: usize) -> usize {
        self.control(index).0
    }
}

impl Default for RecvBatch {
    fn default() -> Self {
        RecvBatch::new(RECV_BATCH)
    }
}

/// A UDP socket pair (IPv4 + IPv6) bound to the same port.
///
/// v1 binds one `AF_INET` and one `AF_INET6` (with `IPV6_V6ONLY`) socket on
/// the same port, both `SO_REUSEADDR` and non-blocking. The fds are stable for
/// the lifetime of the value and can be registered with epoll.
///
/// A family that is unavailable on the host (e.g. IPv6 disabled on a RouterOS
/// container) is tolerated: its fd is `-1` and only the other family is used.
/// Use [`UdpBind::has_v4`] / [`UdpBind::has_v6`] (or check the `fd*` getters
/// against `-1`) before registering with epoll.
pub struct UdpBind {
    fd4: RawFd,
    fd6: RawFd,
    port: u16,
    /// Whether each socket takes segmentation-offload sends (`UDP_SEGMENT`);
    /// cleared for good the first time the kernel refuses one.
    tx_offload4: AtomicBool,
    tx_offload6: AtomicBool,
    /// Whether each socket delivers coalesced receives (`UDP_GRO`).
    rx_offload4: bool,
    rx_offload6: bool,
    #[cfg(test)]
    injected_recv_errno: AtomicI32,
    #[cfg(test)]
    injected_recv_remaining: AtomicUsize,
    #[cfg(test)]
    recv_batch_calls: AtomicUsize,
    #[cfg(test)]
    pub(crate) rx_registrations: [AtomicUsize; 2],
    #[cfg(test)]
    pub(crate) fail_v4_rearm: AtomicI32,
}

impl UdpBind {
    /// Open the available sockets on `port` and return the bind plus the actual
    /// port.
    ///
    /// IPv4 and IPv6 are attempted independently and a single unavailable
    /// family is not fatal (matching Go's tolerance in `bind_std.go:160-174`);
    /// an error is only returned when *both* families fail, and it names both
    /// causes. When `port == 0` and both families bind, IPv4 is bound first and
    /// IPv6 is bound to the port `getsockname` reports, so they share one
    /// ephemeral port; if the IPv6 bind collides, IPv4 is re-picked and retried
    /// up to 100 times (Go's retry count), after which the IPv4-only bind is
    /// kept. On failure no fds are left behind.
    pub fn open(port: u16) -> io::Result<(UdpBind, u16)> {
        UdpBind::open_for_kernel(port, kernel_release())
    }

    /// [`UdpBind::open`] under a kernel whose release is `release`, which
    /// decides whether the sockets are asked for coalesced receives.
    fn open_for_kernel(port: u16, release: &str) -> io::Result<(UdpBind, u16)> {
        let mut opener = |family: libc::c_int, port: u16| {
            create_udp_socket(family, port, family == libc::AF_INET6)
        };
        let (fd4, fd6, actual) = open_sockets(port, &mut opener)?;
        let offload = UDP_OFFLOAD.load(Ordering::Relaxed);
        let gro = kernel_allows_udp_gro(kernel_version(release));
        let (tx4, rx4) = if offload {
            enable_offload(fd4, gro)
        } else {
            (false, false)
        };
        let (tx6, rx6) = if offload {
            enable_offload(fd6, gro)
        } else {
            (false, false)
        };
        Ok((
            UdpBind {
                fd4,
                fd6,
                port: actual,
                tx_offload4: AtomicBool::new(tx4),
                tx_offload6: AtomicBool::new(tx6),
                rx_offload4: rx4,
                rx_offload6: rx6,
                #[cfg(test)]
                injected_recv_errno: AtomicI32::new(0),
                #[cfg(test)]
                injected_recv_remaining: AtomicUsize::new(0),
                #[cfg(test)]
                recv_batch_calls: AtomicUsize::new(0),
                #[cfg(test)]
                rx_registrations: Default::default(),
                #[cfg(test)]
                fail_v4_rearm: AtomicI32::new(0),
            },
            actual,
        ))
    }

    /// Whether sends to `family` still use segmentation offload.
    pub fn tx_offload(&self, family: IpFamily) -> bool {
        match family {
            IpFamily::V4 => self.tx_offload4.load(Ordering::Relaxed),
            IpFamily::V6 => self.tx_offload6.load(Ordering::Relaxed),
        }
    }

    /// Whether receives on `family` may come coalesced (see
    /// [`RecvBatch::segment_size`]).
    pub fn rx_offload(&self, family: IpFamily) -> bool {
        match family {
            IpFamily::V4 => self.rx_offload4,
            IpFamily::V6 => self.rx_offload6,
        }
    }

    /// Whether an IPv4 socket is open.
    pub fn has_v4(&self) -> bool {
        self.fd4 >= 0
    }

    /// Whether an IPv6 socket is open.
    pub fn has_v6(&self) -> bool {
        self.fd6 >= 0
    }

    /// IPv4 socket fd (for epoll registration); `-1` if IPv4 is unavailable.
    pub fn fd4(&self) -> RawFd {
        self.fd4
    }

    /// IPv6 socket fd (for epoll registration); `-1` if IPv6 is unavailable.
    pub fn fd6(&self) -> RawFd {
        self.fd6
    }

    /// The port the bind is on (the IPv4 socket's port when both are open).
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Set `SO_MARK` on every open socket. Requires `CAP_NET_ADMIN`.
    pub fn set_mark(&self, mark: u32) -> io::Result<()> {
        let mut result = Ok(());
        for fd in [self.fd4, self.fd6] {
            if fd >= 0 {
                result = result.and(set_sockopt(fd, libc::SOL_SOCKET, libc::SO_MARK, &mark));
            }
        }
        result
    }

    /// Send one datagram to `ep` via the socket matching its family.
    ///
    /// The fd is selected internally from the endpoint's family (a deliberate
    /// deviation from the brief's literal `send(fd, ..)` shape, so callers
    /// cannot pick a mismatched socket). If `ep` uses a family this bind does
    /// not have, an `Unsupported` error is returned rather than panicking. A
    /// short write is reported in the returned length; there is no retry.
    /// A source on `ep` goes with the datagram, and one the kernel refuses is
    /// left out of a second attempt (see [`UdpBind::send_grouped`]).
    pub fn send(&self, buf: &[u8], ep: &Endpoint) -> io::Result<usize> {
        let addr = ep.to_socket_addr();
        let fd = match addr {
            SocketAddr::V4(_) => self.fd4,
            SocketAddr::V6(_) => self.fd6,
        };
        if fd < 0 {
            return Err(family_unavailable(ep.family()));
        }
        let (ss, len) = sockaddr_from(&addr);
        match send_one(fd, buf, &ss, len, ep.src().as_ref()) {
            Err(err) if ep.src().is_some() && refuses_source(&err) => {
                send_one(fd, buf, &ss, len, None)
            }
            result => result,
        }
    }

    /// Receive one datagram from the socket for `family` and report its source.
    ///
    /// Calls plain `recvfrom(2)` without `UDP_GRO`, `IP_PKTINFO`/`IPV6_PKTINFO`,
    /// or `MSG_TRUNC`, and returns an `Endpoint` with `src: None`. Intended for
    /// simple test receives; production dataplane code uses
    /// [`recv_batch`](Self::recv_batch).
    ///
    /// `family` selects the socket (unlike Go, where the caller holds the
    /// receive function; a deliberate API choice so the epoll loop can map an
    /// event back to a family). If that family is unavailable this returns an
    /// `Unsupported` error rather than panicking. An idle non-blocking socket
    /// yields `ErrorKind::WouldBlock`.
    pub fn recv(&self, family: IpFamily, buf: &mut [u8]) -> io::Result<(usize, Endpoint)> {
        let fd = match family {
            IpFamily::V4 => self.fd4,
            IpFamily::V6 => self.fd6,
        };
        if fd < 0 {
            return Err(family_unavailable(family));
        }
        // SAFETY: sockaddr_storage is valid for any address family.
        let mut ss: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        loop {
            let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            // SAFETY: fd is an open datagram socket; buf is valid for buf.len()
            // bytes; ss/len are valid outputs.
            let n = unsafe {
                libc::recvfrom(
                    fd,
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    0,
                    &mut ss as *mut _ as *mut libc::sockaddr,
                    &mut len,
                )
            };
            if n >= 0 {
                // SAFETY: `recvfrom` initialized `ss` up to `len` bytes.
                let addr = unsafe { sockaddr_to_socket_addr(&ss, len)? };
                return Ok((n as usize, Endpoint::new(addr)));
            }
            let err = os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }

    /// Receive up to `batch.len()` datagrams with one `recvmmsg(2)`.
    ///
    /// Returns how many slots were filled; read them back with
    /// [`RecvBatch::slot`]. An idle non-blocking socket yields
    /// `ErrorKind::WouldBlock`, exactly like [`UdpBind::recv`].
    pub fn recv_batch(&self, family: IpFamily, batch: &mut RecvBatch) -> io::Result<usize> {
        let fd = match family {
            IpFamily::V4 => self.fd4,
            IpFamily::V6 => self.fd6,
        };
        if fd < 0 {
            return Err(family_unavailable(family));
        }
        #[cfg(test)]
        {
            self.recv_batch_calls.fetch_add(1, Ordering::AcqRel);
            if self
                .injected_recv_remaining
                .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                    (n > 0).then(|| n - 1)
                })
                .is_ok()
            {
                let errno = self.injected_recv_errno.load(Ordering::Acquire);
                if errno != 0 {
                    return Err(io::Error::from_raw_os_error(errno));
                }
            }
        }
        batch.reset();
        loop {
            // SAFETY: fd is an open datagram socket; the header array and every
            // buffer/address it points at are owned by `batch` and live for the
            // call. A null timeout means "return what is ready, do not block".
            let n = unsafe {
                libc::recvmmsg(
                    fd,
                    batch.msgs.as_mut_ptr(),
                    batch.msgs.len() as libc::c_uint,
                    0,
                    std::ptr::null_mut(),
                )
            };
            if n >= 0 {
                return Ok(n as usize);
            }
            let err = os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }

    /// Send `buffers` to `ep` in as few `sendmmsg(2)` messages as the kernel
    /// allows.
    ///
    /// Passes `&mut ep.clone()` to [`send_grouped`](Self::send_grouped), so any
    /// sticky-source clearing on kernel refusal is not persisted back to `ep`.
    /// Callers that need sticky-source clearing must use `send_grouped`.
    ///
    /// Where the socket takes segmentation offload, each run of equal-length
    /// datagrams goes out as one message that the kernel cuts back into those
    /// datagrams (`UDP_SEGMENT`, Go's `coalesceMessages`). Returns how many
    /// datagrams the kernel accepted. A partial result is not an error: the
    /// caller retries the tail or drops it, the same choice it has with a
    /// per-datagram `sendto`.
    pub fn send_batch(&self, buffers: &[Vec<u8>], ep: &Endpoint) -> io::Result<usize> {
        self.send_grouped(buffers, &[], &mut ep.clone())
    }

    /// [`send_batch`](Self::send_batch) with `buffers` in groups:
    /// `group_starts`, ascending, are where the groups after the first begin,
    /// and no offloaded run crosses into the next group, the way Go sends each
    /// super-packet on its own.
    ///
    /// A source on `ep` goes with every message, next to its `UDP_SEGMENT`
    /// (Go's `coalesceMessages` and `Send`, `bind_std.go:384-403`). A send
    /// the kernel refuses before anything has left, with an errno a refused
    /// source gets (see [`refuses_source`]), goes again without the source,
    /// as wireguard-go's former Linux bind and kernel WireGuard retry; if the
    /// kernel takes it then, the source is dropped from `ep`, and the caller
    /// drops its own copy. Otherwise the source stays and the failure takes
    /// the fallback it always took (see [`send_with_fallbacks`]). Go b5928ef
    /// does not retry: there a stale source stays until a timer or its route
    /// listener clears it, and its IPv6 EINVAL turns segmentation offload off.
    pub fn send_grouped(
        &self,
        buffers: &[Vec<u8>],
        group_starts: &[usize],
        ep: &mut Endpoint,
    ) -> io::Result<usize> {
        self.send_grouped_inner(buffers, group_starts, ep, true)
            .result
    }

    /// Non-blocking counterpart of [`UdpBind::send_grouped`] for control-plane
    /// sends: retries only on `EINTR` and returns `WouldBlock` immediately
    /// without polling `POLLOUT`, so underlay congestion cannot stall UAPI,
    /// timers, signals, or other peers.
    pub fn send_grouped_nonblocking(
        &self,
        buffers: &[Vec<u8>],
        group_starts: &[usize],
        ep: &mut Endpoint,
    ) -> io::Result<usize> {
        self.send_grouped_inner(buffers, group_starts, ep, false)
            .result
    }

    /// Crate-internal variant of [`UdpBind::send_grouped`] /
    /// [`UdpBind::send_grouped_nonblocking`] that also reports whether any send
    /// step hit `EMSGSIZE` (including on a partial batch where earlier
    /// datagrams left and `result` is `Ok(sent)`).
    pub(crate) fn send_grouped_with_status(
        &self,
        buffers: &[Vec<u8>],
        group_starts: &[usize],
        ep: &mut Endpoint,
        wait_on_wouldblock: bool,
    ) -> SendGroupedOutcome {
        self.send_grouped_inner(buffers, group_starts, ep, wait_on_wouldblock)
    }

    fn send_grouped_inner(
        &self,
        buffers: &[Vec<u8>],
        group_starts: &[usize],
        ep: &mut Endpoint,
        wait_on_wouldblock: bool,
    ) -> SendGroupedOutcome {
        debug_assert!(
            group_starts.windows(2).all(|pair| pair[0] <= pair[1]),
            "group starts must ascend"
        );
        if buffers.is_empty() {
            return SendGroupedOutcome {
                result: Ok(0),
                emsgsize: false,
            };
        }
        let addr = ep.to_socket_addr();
        let (fd, offload, max_payload) = match addr {
            SocketAddr::V4(_) => (self.fd4, &self.tx_offload4, MAX_IPV4_PAYLOAD),
            SocketAddr::V6(_) => (self.fd6, &self.tx_offload6, MAX_IPV6_PAYLOAD),
        };
        if fd < 0 {
            return SendGroupedOutcome {
                result: Err(family_unavailable(ep.family())),
                emsgsize: false,
            };
        }
        let (ss, len) = sockaddr_from(&addr);
        let outcome = send_with_fallbacks(
            offload,
            ep.src(),
            |index| buffers.get(index).is_some_and(|b| b.len() > max_payload),
            |source| {
                send_segmented(
                    fd,
                    &ss,
                    len,
                    buffers,
                    group_starts,
                    max_payload,
                    source,
                    wait_on_wouldblock,
                )
            },
            |from, source| {
                // Every message carries the same source, so they share one block.
                let mut ctrl = [0u64; CTRL_WORDS];
                let ctrl_len = write_control(&mut ctrl, None, source);
                send_plain(
                    fd,
                    &ss,
                    len,
                    &buffers[from..],
                    &ctrl,
                    ctrl_len,
                    wait_on_wouldblock,
                )
            },
        );
        if outcome.dropped_source {
            ep.clear_src();
        }
        SendGroupedOutcome {
            result: outcome.result,
            emsgsize: outcome.emsgsize,
        }
    }

    /// Test seam: returns a `UdpBind` holding a non-socket eventfd so
    /// socket-specific `setsockopt` calls (`SO_MARK`) reliably fail with
    /// `ENOTSOCK` on native Linux (or `ENOPROTOOPT` under `qemu-user`, which
    /// intercepts `SO_MARK` before forwarding to the host kernel).
    #[cfg(test)]
    pub(crate) fn non_socket_for_test() -> UdpBind {
        // SAFETY: plain syscall creating an owned eventfd closed on Drop.
        let fd4 = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC) };
        assert!(fd4 >= 0, "eventfd: {}", io::Error::last_os_error());
        UdpBind {
            fd4,
            fd6: -1,
            port: 0,
            tx_offload4: AtomicBool::new(false),
            tx_offload6: AtomicBool::new(false),
            rx_offload4: false,
            rx_offload6: false,
            #[cfg(test)]
            injected_recv_errno: AtomicI32::new(0),
            #[cfg(test)]
            injected_recv_remaining: AtomicUsize::new(0),
            #[cfg(test)]
            recv_batch_calls: AtomicUsize::new(0),
            #[cfg(test)]
            rx_registrations: Default::default(),
            #[cfg(test)]
            fail_v4_rearm: AtomicI32::new(0),
        }
    }

    /// Fail only the first IPv4 re-arm after initial registration, on this bind.
    #[cfg(test)]
    pub(crate) fn check_rx_registration(&self, family: IpFamily) -> io::Result<()> {
        let index = usize::from(family == IpFamily::V6);
        let prior = self.rx_registrations[index].fetch_add(1, Ordering::Relaxed);
        let code = self.fail_v4_rearm.load(Ordering::Relaxed);
        if index == 0 && prior == 1 && code != 0 {
            return Err(io::Error::from_raw_os_error(code));
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn inject_recv_error_for_calls(&self, errno: i32, calls: usize) {
        self.injected_recv_errno.store(errno, Ordering::Release);
        self.injected_recv_remaining.store(calls, Ordering::Release);
    }

    #[cfg(test)]
    pub(crate) fn recv_batch_call_count(&self) -> usize {
        self.recv_batch_calls.load(Ordering::Acquire)
    }

    /// Close both sockets, returning the first `close(2)` error. Consuming
    /// `self` makes a double close impossible; `Drop` is then a no-op.
    pub fn close(mut self) -> io::Result<()> {
        self.close_inner()
    }

    fn close_inner(&mut self) -> io::Result<()> {
        close_fd(&mut self.fd4).and(close_fd(&mut self.fd6))
    }
}

impl Drop for UdpBind {
    fn drop(&mut self) {
        let _ = self.close_inner();
    }
}

/// Turns on coalesced receives (`UDP_GRO`) where the kernel has them and `gro`
/// allows, and reports what the socket then offers, as (segmented sends,
/// coalesced receives), probed the way `supportsUDPOffload`
/// (`features_linux.go`) does. Without `gro` the socket is never asked for
/// coalesced receives. A kernel without either keeps sending and delivering
/// one datagram at a time.
fn enable_offload(fd: RawFd, gro: bool) -> (bool, bool) {
    if fd < 0 {
        return (false, false);
    }
    let one: libc::c_int = 1;
    let rx = gro && set_sockopt(fd, libc::SOL_UDP, libc::UDP_GRO, &one).is_ok();
    let mut value: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `value` and `len` are valid outputs of the size passed.
    let tx = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_UDP,
            libc::UDP_SEGMENT,
            &mut value as *mut libc::c_int as *mut libc::c_void,
            &mut len,
        ) == 0
    };
    (tx, rx)
}

/// Outcome of a grouped UDP send, including whether any send step encountered
/// `EMSGSIZE` (even when earlier datagrams in the batch were accepted and
/// `result` is `Ok(sent)`).
pub(crate) struct SendGroupedOutcome {
    pub(crate) result: io::Result<usize>,
    pub(crate) emsgsize: bool,
}

/// What one send step did: how many datagrams the kernel took, and the error
/// that stopped it, if one did.
type Sent = (usize, Option<io::Error>);

/// Internal outcome of [`send_with_fallbacks`].
struct FallbackOutcome {
    result: io::Result<usize>,
    dropped_source: bool,
    emsgsize: bool,
}

/// How [`UdpBind::send_grouped`] sends a batch, apart from the socket:
/// `segmented(source)` sends the whole batch in offloaded runs and
/// `plain(from, source)` the datagrams from `from` on, one per message, each
/// with `source` when given. Returns what `send_grouped` reports, whether
/// the kernel refused the source (which is then to be dropped), and whether
/// any send step encountered `EMSGSIZE` (even on a partial batch).
///
/// A step that stopped before anything of the batch left, with an errno a
/// refused source gets, goes again without the source. Only if the kernel
/// takes something then is the source to blame, and dropped; otherwise it
/// stays, and the failure is handled as it was before sources — except that
/// when *both* the first attempt and the retry stop at 0, either one's errno
/// may call for the offload fallback (H6): the retry's own errno is checked
/// too, not only the first attempt's, since a source's route and the route
/// the kernel then falls back to can differ in path MTU. Once part of the
/// batch has left, the kernel has taken the source (every message carries
/// the same one), so the failure goes straight to that handling: offload off
/// for EIO, EINVAL or EMSGSIZE (the rest then goes one datagram per message,
/// with the source), or the batch cut short.
fn send_with_fallbacks(
    offload: &AtomicBool,
    mut source: Option<Source>,
    exceeds_max_payload: impl Fn(usize) -> bool,
    mut segmented: impl FnMut(Option<&Source>) -> Sent,
    mut plain: impl FnMut(usize, Option<&Source>) -> Sent,
) -> FallbackOutcome {
    let mut dropped_source = false;
    let mut emsgsize = false;
    let mut sent = 0usize;
    if offload.load(Ordering::Relaxed) {
        let mut result = segmented(source.as_ref());
        if refused(&result, source.as_ref()) {
            let bare = segmented(None);
            match (took_any(&bare), &bare) {
                (true, _) => (source, dropped_source, result) = (None, true, bare),
                // Neither attempt took anything: the source is not to blame
                // (the retry, without it, took nothing either), so it stays.
                // But if the retry's errno alone disables offload, take that
                // fallback rather than falling through to give the batch up
                // on the first attempt's non-disabling errno.
                (false, (_, Some(err))) if disables_offload(err) => result = bare,
                (false, _) => {}
            }
        }
        match result {
            (done, None) => {
                return FallbackOutcome {
                    result: Ok(done),
                    dropped_source,
                    emsgsize,
                };
            }
            (done, Some(err)) if disables_offload(&err) && !exceeds_max_payload(done) => {
                // The device cannot segment (EIO) or a segment exceeds the
                // path MTU (EINVAL, EMSGSIZE): from now on this socket sends
                // one datagram per message, starting with the rest of this
                // batch. A datagram exceeding the family's absolute UDP
                // payload limit (e.g. 65508-65527 B after V6->V4 roaming)
                // cannot leave plain either and must not disable offload.
                if err.raw_os_error() == Some(libc::EMSGSIZE) {
                    emsgsize = true;
                }
                offload.store(false, Ordering::Relaxed);
                sent = done;
            }
            (done, Some(err)) => {
                if err.raw_os_error() == Some(libc::EMSGSIZE) {
                    emsgsize = true;
                }
                return FallbackOutcome {
                    result: if done > 0 { Ok(done) } else { Err(err) },
                    dropped_source,
                    emsgsize,
                };
            }
        }
    }
    let mut result = plain(sent, source.as_ref());
    if sent == 0 && refused(&result, source.as_ref()) {
        let bare = plain(0, None);
        if took_any(&bare) {
            (dropped_source, result) = (true, bare);
        }
    }
    match result {
        (done, None) => FallbackOutcome {
            result: Ok(sent + done),
            dropped_source,
            emsgsize,
        },
        (done, Some(err)) => {
            if err.raw_os_error() == Some(libc::EMSGSIZE) {
                emsgsize = true;
            }
            FallbackOutcome {
                result: if sent + done > 0 {
                    Ok(sent + done)
                } else {
                    Err(err)
                },
                dropped_source,
                emsgsize,
            }
        }
    }
}

/// Whether a step that carried `source` may have been refused it: it stopped
/// at its first datagram with an errno a refused source gets.
fn refused(result: &Sent, source: Option<&Source>) -> bool {
    source.is_some() && matches!(result, (0, Some(err)) if refuses_source(err))
}

/// Whether a step got anything out.
fn took_any(result: &Sent) -> bool {
    result.0 > 0 || result.1.is_none()
}

/// Errors after which a socket stops using segmentation offload: EIO when the
/// device cannot checksum what it would segment, EINVAL or EMSGSIZE when a
/// segment does not fit the path MTU. Go's `errShouldDisableUDPGSO` has the
/// first two; kernels such as 6.8 report the third, and without offload such a
/// datagram still leaves, fragmented.
fn disables_offload(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::EIO) | Some(libc::EINVAL) | Some(libc::EMSGSIZE)
    )
}

/// Whether a send that carried a source failed because the kernel will not
/// use that source: EINVAL (an IPv6 source that is not local, and an IPv4 one
/// on older kernels; the errno wireguard-go's former Linux bind and the
/// kernel's sticky-socket example retry on), EADDRNOTAVAIL (a source address
/// no longer assigned locally), ENETUNREACH (an IPv4 source that is not local,
/// or an interface that is down, as Linux 6.8 reports them) and ENODEV (an
/// interface that is gone). A send refused for another reason with one of
/// these, such as an oversized segment on older kernels (EINVAL), goes again
/// without its source, fails the same way and keeps it.
fn refuses_source(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::EINVAL)
            | Some(libc::EADDRNOTAVAIL)
            | Some(libc::ENETUNREACH)
            | Some(libc::ENODEV)
    )
}

/// Sends one datagram to `ss` with `sendmsg(2)`, from `source` when given.
fn send_one(
    fd: RawFd,
    buf: &[u8],
    ss: &libc::sockaddr_storage,
    len: libc::socklen_t,
    source: Option<&Source>,
) -> io::Result<usize> {
    let mut ctrl = [0u64; CTRL_WORDS];
    let ctrl_len = write_control(&mut ctrl, None, source);
    let mut iov = libc::iovec {
        iov_base: buf.as_ptr() as *mut libc::c_void,
        iov_len: buf.len(),
    };
    // SAFETY: an all-zero `msghdr` is valid; the fields that matter are set
    // below.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = ss as *const libc::sockaddr_storage as *mut libc::c_void;
    msg.msg_namelen = len;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    if ctrl_len > 0 {
        msg.msg_control = ctrl.as_mut_ptr().cast();
        msg.msg_controllen = ctrl_len as _;
    }
    loop {
        // SAFETY: fd is an open datagram socket; every pointer in `msg` refers to
        // `buf`, `ss`, `iov` or `ctrl`, all alive for the call.
        let n = unsafe { libc::sendmsg(fd, &msg, 0) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

/// Longest wait, in milliseconds, for room in a socket's send buffer.
const SEND_WAIT_MS: libc::c_int = 100;

/// Most waits for room per batch before the rest of it is given up.
const SEND_WAITS: usize = 10;

/// Whether a failed `sendmmsg(2)` is worth another go: an interrupted call
/// always; a full send buffer once there is room again (at most [`SEND_WAITS`]
/// waits of [`SEND_WAIT_MS`] per batch) only when `wait_on_wouldblock` is true.
/// Control-thread sends pass `false` so underlay congestion never stalls UAPI,
/// timers, signals, or other peers.
fn retry_after(err: &io::Error, fd: RawFd, waits: &mut usize, wait_on_wouldblock: bool) -> bool {
    match err.kind() {
        io::ErrorKind::Interrupted => true,
        io::ErrorKind::WouldBlock if wait_on_wouldblock && *waits < SEND_WAITS => {
            *waits += 1;
            let deadline =
                std::time::Instant::now() + std::time::Duration::from_millis(SEND_WAIT_MS as u64);
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLOUT,
                revents: 0,
            };
            loop {
                let rem_ms = deadline
                    .saturating_duration_since(std::time::Instant::now())
                    .as_micros()
                    .div_ceil(1000)
                    .min(i32::MAX as u128) as libc::c_int;
                // SAFETY: one valid `pollfd`, alive for the duration of the call.
                let rc = unsafe { libc::poll(&mut pfd, 1, rem_ms) };
                if rc >= 0 {
                    return rc > 0;
                }
                if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                    return false;
                }
                if std::time::Instant::now() >= deadline {
                    return false;
                }
            }
        }
        _ => false,
    }
}

/// How many datagrams from the front of `buffers` one segmentation-offload
/// message can carry: datagrams of the first one's length, where one shorter
/// datagram may close the run, at most `max_datagrams` of them and
/// `max_payload` bytes in all (Go's `coalesceMessages`).
fn run_length(buffers: &[Vec<u8>], max_datagrams: usize, max_payload: usize) -> usize {
    let Some(first) = buffers.first() else {
        return 0;
    };
    let segment = first.len();
    let limit = max_datagrams.min(UDP_MAX_SEGMENTS);
    let mut count = 1;
    let mut total = segment;
    for buf in &buffers[1..] {
        if segment == 0
            || buf.is_empty()
            || count >= limit
            || buf.len() > segment
            || total + buf.len() > max_payload
        {
            break;
        }
        count += 1;
        total += buf.len();
        if buf.len() < segment {
            break;
        }
    }
    count
}

/// Plans one offloaded `sendmmsg(2)` over `buffers` from `start` on: fills
/// `runs` with the datagram count of each message and returns how many there
/// are. Each run is equal datagrams closed by at most one shorter (see
/// [`run_length`]); none crosses into a group that `group_starts` begins; and
/// none is cut short to fit: a run the call has no room left for, of
/// `max_datagrams`, waits for the next call.
fn plan_segmented(
    buffers: &[Vec<u8>],
    group_starts: &[usize],
    start: usize,
    max_payload: usize,
    max_datagrams: usize,
    runs: &mut [usize; SEND_BATCH],
) -> usize {
    let mut messages = 0;
    let mut taken = 0;
    let mut next = start;
    let mut group = 0;
    while next < buffers.len() && messages < SEND_BATCH {
        while group_starts.get(group).is_some_and(|&at| at <= next) {
            group += 1;
        }
        let end = group_starts
            .get(group)
            .map_or(buffers.len(), |&at| at.min(buffers.len()));
        let count = run_length(&buffers[next..end], max_datagrams, max_payload);
        if taken + count > max_datagrams {
            break;
        }
        runs[messages] = count;
        messages += 1;
        taken += count;
        next += count;
    }
    messages
}

/// Sends `buffers` as runs of equal-length datagrams (see [`plan_segmented`]):
/// one `UDP_SEGMENT` message per run, a plain message for a lone datagram,
/// each with `source`'s PKTINFO when given, up to `SEGMENTED_DATAGRAMS`
/// datagrams per `sendmmsg(2)`. Returns how many datagrams the kernel accepted
/// and the error that stopped the send, if one did; a full send buffer is
/// waited out first (see [`retry_after`]).
#[allow(clippy::too_many_arguments)]
fn send_segmented(
    fd: RawFd,
    ss: &libc::sockaddr_storage,
    len: libc::socklen_t,
    buffers: &[Vec<u8>],
    group_starts: &[usize],
    max_payload: usize,
    source: Option<&Source>,
    wait_on_wouldblock: bool,
) -> (usize, Option<io::Error>) {
    let mut sent = 0usize;
    let mut waits = 0usize;
    while sent < buffers.len() {
        // SAFETY: zeroed `mmsghdr`/`iovec` are valid; every pointer stored
        // below refers to `buffers`, `ss` or these arrays, all of which
        // outlive the syscall.
        let mut msgs: [libc::mmsghdr; SEND_BATCH] = unsafe { std::mem::zeroed() };
        let mut iovs: [libc::iovec; SEGMENTED_DATAGRAMS] = unsafe { std::mem::zeroed() };
        let mut ctrl = [[0u64; CTRL_WORDS]; SEND_BATCH];
        let mut runs = [0usize; SEND_BATCH];
        let messages = plan_segmented(
            buffers,
            group_starts,
            sent,
            max_payload,
            SEGMENTED_DATAGRAMS,
            &mut runs,
        );
        debug_assert!(messages > 0, "a call that sends nothing would never end");
        // The vectors and control blocks are written first and pointed at
        // afterwards, through one base pointer each, so that no later borrow
        // of the arrays invalidates a pointer already stored.
        let mut control_lens = [0usize; SEND_BATCH];
        let mut iov = 0usize;
        let mut next = sent;
        for (message, &count) in runs[..messages].iter().enumerate() {
            for (slot, buf) in iovs[iov..iov + count]
                .iter_mut()
                .zip(&buffers[next..next + count])
            {
                slot.iov_base = buf.as_ptr() as *mut libc::c_void;
                slot.iov_len = buf.len();
            }
            let segment = (count > 1).then_some(buffers[next].len() as u16);
            control_lens[message] = write_control(&mut ctrl[message], segment, source);
            iov += count;
            next += count;
        }
        let iov_base = iovs.as_mut_ptr();
        let ctrl_base = ctrl.as_mut_ptr();
        let mut iov = 0usize;
        for (message, &count) in runs[..messages].iter().enumerate() {
            let hdr = &mut msgs[message].msg_hdr;
            hdr.msg_name = ss as *const libc::sockaddr_storage as *mut libc::c_void;
            hdr.msg_namelen = len;
            // SAFETY: `iov + count <= SEGMENTED_DATAGRAMS` and
            // `message < SEND_BATCH` (`plan_segmented`), so both offsets stay
            // inside their arrays.
            hdr.msg_iov = unsafe { iov_base.add(iov) };
            hdr.msg_iovlen = count as _;
            if control_lens[message] > 0 {
                // SAFETY: as above.
                hdr.msg_control = unsafe { ctrl_base.add(message) }.cast();
                hdr.msg_controllen = control_lens[message] as _;
            }
            iov += count;
        }
        // SAFETY: as above; the first `messages` headers are initialised.
        let n = unsafe { libc::sendmmsg(fd, msgs.as_mut_ptr(), messages as libc::c_uint, 0) };
        if n < 0 {
            let err = os_error();
            if retry_after(&err, fd, &mut waits, wait_on_wouldblock) {
                continue;
            }
            return (sent, Some(err));
        }
        // A short count is no error: the kernel stopped at a message it could
        // not take, and the next call, from that message on, says why.
        sent += runs[..n as usize].iter().sum::<usize>();
    }
    (sent, None)
}

/// One message per datagram, `SEND_BATCH` messages per `sendmmsg(2)`, each
/// with the first `ctrl_len` bytes of `ctrl` as its control data. Returns how
/// many datagrams the kernel accepted and the error that stopped the send, if
/// one did; a full send buffer is waited out first (see [`retry_after`]).
fn send_plain(
    fd: RawFd,
    ss: &libc::sockaddr_storage,
    len: libc::socklen_t,
    buffers: &[Vec<u8>],
    ctrl: &[u64],
    ctrl_len: usize,
    wait_on_wouldblock: bool,
) -> (usize, Option<io::Error>) {
    let mut sent = 0usize;
    let mut waits = 0usize;
    while sent < buffers.len() {
        let chunk = (buffers.len() - sent).min(SEND_BATCH);
        // SAFETY: zeroed `mmsghdr`/`iovec` are valid; every pointer stored
        // below refers to `buffers`, `ss`, or these arrays, all of which
        // outlive the syscall.
        let mut msgs: [libc::mmsghdr; SEND_BATCH] = unsafe { std::mem::zeroed() };
        let mut iovs: [libc::iovec; SEND_BATCH] = unsafe { std::mem::zeroed() };
        for (slot, buf) in iovs.iter_mut().zip(&buffers[sent..sent + chunk]) {
            slot.iov_base = buf.as_ptr() as *mut libc::c_void;
            slot.iov_len = buf.len();
        }
        // Pointed at through one base pointer, taken once the vectors are
        // written, so that no later borrow of the array invalidates it.
        let iov_base = iovs.as_mut_ptr();
        for (i, msg) in msgs[..chunk].iter_mut().enumerate() {
            msg.msg_hdr.msg_name = ss as *const libc::sockaddr_storage as *mut libc::c_void;
            msg.msg_hdr.msg_namelen = len;
            // SAFETY: `i < chunk <= SEND_BATCH`, inside `iovs`.
            msg.msg_hdr.msg_iov = unsafe { iov_base.add(i) };
            msg.msg_hdr.msg_iovlen = 1;
            if ctrl_len > 0 {
                // The kernel only reads it, so every message may point at it.
                msg.msg_hdr.msg_control = ctrl.as_ptr() as *mut libc::c_void;
                msg.msg_hdr.msg_controllen = ctrl_len as _;
            }
        }
        // SAFETY: as above; `chunk` headers are initialised.
        let n = unsafe { libc::sendmmsg(fd, msgs.as_mut_ptr(), chunk as libc::c_uint, 0) };
        if n < 0 {
            let err = os_error();
            if retry_after(&err, fd, &mut waits, wait_on_wouldblock) {
                continue;
            }
            return (sent, Some(err));
        }
        // A short count: the next call starts at the first message not taken.
        sent += n as usize;
    }
    (sent, None)
}

/// Pick the sockets to open for `port`, tolerating a single unavailable family.
///
/// `opener(family, port)` must return a bound, optioned, non-blocking fd (or an
/// error). It is a parameter so the family-selection/retry logic is unit
/// testable without needing to disable IPv6 on the host.
///
/// Returns `(fd4, fd6, actual_port)`, with `-1` for an absent family.
/// Single-stack degradation is permitted ONLY when a family is unavailable on
/// the host (`EAFNOSUPPORT`, `EPROTONOSUPPORT`, or `EADDRNOTAVAIL`). Conflicts,
/// permission errors, and fd exhaustion (`EADDRINUSE`, `EACCES`, `EMFILE`) are
/// propagated after closing the other socket. With `port == 0`, IPv4 picks an
/// ephemeral port, IPv6 binds the same port, and `EADDRINUSE` collisions retry
/// with a fresh IPv4 port up to 100 times before returning the error.
fn open_sockets<F>(port: u16, opener: &mut F) -> io::Result<(RawFd, RawFd, u16)>
where
    F: FnMut(libc::c_int, u16) -> io::Result<RawFd>,
{
    const MAX_TRIES: usize = 100;

    // IPv4 first; only fall back to IPv6-only if IPv4 itself is unavailable.
    let mut fd4 = match opener(libc::AF_INET, port) {
        Ok(fd) => fd,
        Err(e4) if is_family_unavailable(&e4) => {
            return match opener(libc::AF_INET6, port) {
                Ok(fd6) => match getsockname(fd6).map(|a| a.port()) {
                    Ok(actual) => Ok((-1, fd6, actual)),
                    Err(e) => {
                        // SAFETY: fd6 is owned here and not returned.
                        unsafe { libc::close(fd6) };
                        Err(e)
                    }
                },
                Err(e6) => Err(both_families_failed(&e4, &e6)),
            };
        }
        Err(e4) => return Err(e4),
    };

    // A fixed port: degrade to IPv4-only ONLY when IPv6 is unavailable.
    if port != 0 {
        return match opener(libc::AF_INET6, port) {
            Ok(fd6) => Ok((fd4, fd6, port)),
            Err(e6) if is_family_unavailable(&e6) => Ok((fd4, -1, port)),
            Err(e6) => {
                close_fd(&mut fd4).ok();
                Err(e6)
            }
        };
    }

    // port == 0: keep both families on the same actual port.
    let mut tries = 0;
    loop {
        let actual = match getsockname(fd4).map(|a| a.port()) {
            Ok(actual) => actual,
            Err(e) => {
                // SAFETY: fd4 is owned here and not returned.
                unsafe { libc::close(fd4) };
                return Err(e);
            }
        };
        match opener(libc::AF_INET6, actual) {
            Ok(fd6) => return Ok((fd4, fd6, actual)),
            Err(e6) if is_family_unavailable(&e6) => return Ok((fd4, -1, actual)),
            Err(e6) => {
                if is_addr_in_use(&e6) && tries < MAX_TRIES {
                    tries += 1;
                    // Re-pick a fresh IPv4 ephemeral port and retry IPv6.
                    close_fd(&mut fd4).ok();
                    match opener(libc::AF_INET, 0) {
                        Ok(fd) => {
                            fd4 = fd;
                            continue;
                        }
                        Err(e4) => return Err(both_families_failed(&e4, &e6)),
                    }
                }
                close_fd(&mut fd4).ok();
                return Err(e6);
            }
        }
    }
}

/// Whether `e` indicates that an address family is unavailable on this host
/// rather than a bind conflict, permission error, or resource exhaustion.
fn is_family_unavailable(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EAFNOSUPPORT) | Some(libc::EPROTONOSUPPORT) | Some(libc::EADDRNOTAVAIL)
    )
}

/// Whether `e` is `EADDRINUSE`.
fn is_addr_in_use(e: &io::Error) -> bool {
    e.raw_os_error() == Some(libc::EADDRINUSE)
}

/// Error returned when neither family could be opened, naming both causes.
fn both_families_failed(e4: &io::Error, e6: &io::Error) -> io::Error {
    let kind = if is_family_unavailable(e4) && !is_family_unavailable(e6) {
        e6.kind()
    } else {
        e4.kind()
    };
    io::Error::new(
        kind,
        format!("could not open IPv4 ({e4}) or IPv6 ({e6}) UDP sockets"),
    )
}

/// Error returned when `send`/`recv` is asked for a family this bind lacks.
fn family_unavailable(family: IpFamily) -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!("{family:?} UDP socket is unavailable on this bind"),
    )
}

/// Create a UDP socket for `family`, set options, and bind it to `port` on the
/// wildcard address. Closes the fd on any failure.
fn create_udp_socket(family: libc::c_int, port: u16, v6only: bool) -> io::Result<RawFd> {
    // SAFETY: plain socket creation.
    let fd = unsafe { libc::socket(family, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(os_error());
    }

    let setup = || -> io::Result<()> {
        let one: libc::c_int = 1;
        set_sockopt(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, &one)?;
        if v6only {
            set_sockopt(fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, &one)?;
        }
        // Every receive reports the local address and interface it came in
        // on, which replies are then pinned to; as in Go, a socket that
        // cannot is an error (`conn/controlfns_linux.go:63-88`).
        match family {
            libc::AF_INET => set_sockopt(fd, libc::IPPROTO_IP, libc::IP_PKTINFO, &one)?,
            _ => set_sockopt(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, &one)?,
        }
        set_socket_buffers(fd, SOCKET_BUFFER_BYTES);
        set_nonblocking(fd)?;
        let addr = match family {
            libc::AF_INET => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
            _ => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port),
        };
        let (ss, len) = sockaddr_from(&addr);
        // SAFETY: fd is open; ss/len describe a valid sockaddr.
        if unsafe { libc::bind(fd, &ss as *const _ as *const libc::sockaddr, len) } < 0 {
            return Err(os_error());
        }
        Ok(())
    };

    match setup() {
        Ok(()) => Ok(fd),
        Err(e) => {
            // SAFETY: fd was created above and is not used afterwards.
            unsafe { libc::close(fd) };
            Err(e)
        }
    }
}

/// Socket buffer requested for each UDP fd.
///
/// The kernel default (`net.core.rmem_default`, commonly 208 KiB) holds roughly
/// 150 full-size datagrams. The device core drains a socket in batches from a
/// single thread, so a burst arriving while it is busy encrypting is dropped at
/// the socket rather than by the network; those drops look like path loss to
/// the peer's congestion control. 2 MiB covers a burst comfortably and costs
/// nothing when unused, because the kernel only charges what is queued.
const SOCKET_BUFFER_BYTES: libc::c_int = 2 * 1024 * 1024;

/// Enlarge the receive and send buffers of `fd`, best effort.
///
/// `SO_RCVBUF`/`SO_SNDBUF` are silently capped at `net.core.rmem_max` /
/// `net.core.wmem_max`; the `*FORCE` variants ignore that cap but need
/// `CAP_NET_ADMIN`, which the container has. Try the privileged option first
/// and fall back to the capped one. A failure is never fatal: a smaller buffer
/// only costs throughput under load, so the socket stays usable either way.
fn set_socket_buffers(fd: RawFd, bytes: libc::c_int) {
    for (forced, plain) in [
        (libc::SO_RCVBUFFORCE, libc::SO_RCVBUF),
        (libc::SO_SNDBUFFORCE, libc::SO_SNDBUF),
    ] {
        if set_sockopt(fd, libc::SOL_SOCKET, forced, &bytes).is_err() {
            let _ = set_sockopt(fd, libc::SOL_SOCKET, plain, &bytes);
        }
    }
}

/// `setsockopt` with a raw option value.
fn set_sockopt<T>(fd: RawFd, level: libc::c_int, name: libc::c_int, value: &T) -> io::Result<()> {
    // SAFETY: value points at a live T of the size passed to the kernel.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            value as *const T as *const libc::c_void,
            std::mem::size_of::<T>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Put an fd into non-blocking mode.
fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    // SAFETY: F_GETFL takes no argument.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: F_SETFL takes the int flags argument.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// `getsockname` as a `SocketAddr`.
fn getsockname(fd: RawFd) -> io::Result<SocketAddr> {
    // SAFETY: sockaddr_storage is valid for any address family.
    let mut ss: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    // SAFETY: fd is open; ss/len are valid outputs.
    if unsafe { libc::getsockname(fd, &mut ss as *mut _ as *mut libc::sockaddr, &mut len) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `getsockname` initialized `ss` up to `len` bytes.
    unsafe { sockaddr_to_socket_addr(&ss, len) }
}

/// Close `fd` and mark it closed (idempotent).
fn close_fd(fd: &mut RawFd) -> io::Result<()> {
    if *fd < 0 {
        return Ok(());
    }
    // SAFETY: fd is owned by the caller and closed exactly here.
    let rc = unsafe { libc::close(*fd) };
    *fd = -1;
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// `io::Error::last_os_error`, normalising `EAGAIN` to `WouldBlock`.
fn os_error() -> io::Error {
    let err = io::Error::last_os_error();
    // `EWOULDBLOCK == EAGAIN` on Linux.
    if err.raw_os_error() == Some(libc::EAGAIN) {
        io::Error::new(io::ErrorKind::WouldBlock, err)
    } else {
        err
    }
}

/// Build a `sockaddr_storage` for `addr` plus its length.
fn sockaddr_from(addr: &SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    // SAFETY: zeroing a POD storage type is valid; the copy is bounded by the
    // concrete sockaddr size and the destination storage is at least as large.
    unsafe {
        let mut storage: libc::sockaddr_storage = std::mem::zeroed();
        match addr {
            SocketAddr::V4(v4) => {
                let sin = libc::sockaddr_in {
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: v4.port().to_be(),
                    sin_addr: libc::in_addr {
                        s_addr: u32::from_ne_bytes(v4.ip().octets()),
                    },
                    sin_zero: [0; 8],
                };
                let len = std::mem::size_of::<libc::sockaddr_in>();
                std::ptr::copy_nonoverlapping(
                    &sin as *const _ as *const u8,
                    &mut storage as *mut _ as *mut u8,
                    len,
                );
                (storage, len as libc::socklen_t)
            }
            SocketAddr::V6(v6) => {
                let sin6 = libc::sockaddr_in6 {
                    sin6_family: libc::AF_INET6 as libc::sa_family_t,
                    sin6_port: v6.port().to_be(),
                    sin6_flowinfo: v6.flowinfo(),
                    sin6_addr: libc::in6_addr {
                        s6_addr: v6.ip().octets(),
                    },
                    sin6_scope_id: v6.scope_id(),
                };
                let len = std::mem::size_of::<libc::sockaddr_in6>();
                std::ptr::copy_nonoverlapping(
                    &sin6 as *const _ as *const u8,
                    &mut storage as *mut _ as *mut u8,
                    len,
                );
                (storage, len as libc::socklen_t)
            }
        }
    }
}

/// Convert a kernel-filled `sockaddr_storage` into a `SocketAddr`.
///
/// # Safety
/// `ss` must point at a valid initialized `sockaddr_storage`, of which the
/// first `len` bytes were populated by the kernel.
unsafe fn sockaddr_to_socket_addr(
    ss: &libc::sockaddr_storage,
    len: libc::socklen_t,
) -> io::Result<SocketAddr> {
    let len = len as usize;
    if len < std::mem::size_of::<libc::sa_family_t>() {
        return Err(invalid(format!("sockaddr too short ({len} bytes)")));
    }
    match ss.ss_family as libc::c_int {
        libc::AF_INET => {
            if len < std::mem::size_of::<libc::sockaddr_in>() {
                return Err(invalid(format!("AF_INET sockaddr too short ({len} bytes)")));
            }
            // SAFETY: `len >= size_of::<sockaddr_in>()` and `sockaddr_storage`
            // has alignment >= `sockaddr_in`.
            let sin = unsafe { &*(ss as *const _ as *const libc::sockaddr_in) };
            let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
            Ok(SocketAddr::V4(SocketAddrV4::new(
                ip,
                u16::from_be(sin.sin_port),
            )))
        }
        libc::AF_INET6 => {
            if len < std::mem::size_of::<libc::sockaddr_in6>() {
                return Err(invalid(format!(
                    "AF_INET6 sockaddr too short ({len} bytes)"
                )));
            }
            // SAFETY: `len >= size_of::<sockaddr_in6>()` and `sockaddr_storage`
            // has alignment >= `sockaddr_in6`.
            let sin6 = unsafe { &*(ss as *const _ as *const libc::sockaddr_in6) };
            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            Ok(SocketAddr::V6(SocketAddrV6::new(
                ip,
                u16::from_be(sin6.sin6_port),
                sin6.sin6_flowinfo,
                sin6.sin6_scope_id,
            )))
        }
        other => Err(invalid(format!(
            "recvfrom returned unsupported address family {other}"
        ))),
    }
}

/// Read back an integer socket option (tests only).
#[cfg(test)]
fn get_sockopt_int(fd: RawFd, level: libc::c_int, name: libc::c_int) -> io::Result<libc::c_int> {
    let mut value: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: fd is open; value/len are valid outputs.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            level,
            name,
            &mut value as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(value)
}

/// Read back `SO_MARK` (tests only; requires `CAP_NET_ADMIN` to set, reading is
/// unprivileged).
#[cfg(test)]
pub(crate) fn get_mark(fd: RawFd) -> io::Result<u32> {
    let mut value: u32 = 0;
    let mut len = std::mem::size_of::<u32>() as libc::socklen_t;
    // SAFETY: fd is open; value/len are valid outputs.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            &mut value as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::loopback_index;

    fn ep(s: &str) -> Endpoint {
        Endpoint::parse(s).unwrap()
    }

    #[test]
    fn parse_ipv4() {
        let e = ep("1.2.3.4:51820");
        assert_eq!(e.to_socket_addr(), "1.2.3.4:51820".parse().unwrap());
        assert!(e.src().is_none());
    }

    #[test]
    fn parse_bracketed_ipv6() {
        let e = ep("[2001:db8::1]:51820");
        assert_eq!(e.to_socket_addr(), "[2001:db8::1]:51820".parse().unwrap());
    }

    #[test]
    fn parse_scoped_link_local_ipv6_round_trips() {
        let e = Endpoint::parse_numeric("[fe80::1%3]:51820").unwrap();
        assert_eq!(
            e.to_socket_addr(),
            SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), 51820, 0, 3))
        );
        assert_eq!(e.to_string(), "[fe80::1%3]:51820");
        assert_eq!(Endpoint::parse(&e.to_string()).unwrap(), e);
        assert_eq!(Endpoint::parse_numeric(&e.to_string()).unwrap(), e);

        // Interface-name zone resolves through `if_nametoindex`.
        let lo = Endpoint::parse_numeric("[fe80::1%lo]:51820").unwrap();
        assert_eq!(
            lo.to_socket_addr(),
            SocketAddr::V6(SocketAddrV6::new(
                "fe80::1".parse().unwrap(),
                51820,
                0,
                loopback_index(),
            ))
        );

        // Malformed scoped literals must be rejected.
        for bad in [
            "[fe80::1%]:51820",
            "[fe80::1%3]:+51820",
            "[fe80::1%+3]:51820",
            "[fe80::1%3%4]:51820",
            "[fe80::1%nonexistent_iface_99999]:51820",
            "localhost:51820",
        ] {
            assert!(
                Endpoint::parse_numeric(bad).is_err(),
                "expected parse_numeric to reject {bad:?}"
            );
        }
    }

    #[test]
    fn parse_bare_ipv6() {
        let e = ep("2001:db8::1:51820");
        assert_eq!(e.to_socket_addr(), "[2001:db8::1]:51820".parse().unwrap());
    }

    #[test]
    fn parse_hostname() {
        let e = ep("localhost:51820");
        assert_eq!(e.to_socket_addr().port(), 51820);
        assert!(e.to_socket_addr().ip().is_loopback());
    }

    #[test]
    fn parse_rejects_invalid() {
        for s in [
            "",
            "1.2.3.4",
            "[::1]",
            "garbage",
            "1.2.3.4:abc",
            "1.2.3.4:70000",
            "[::1]:",
            "2001:db8::1",
            "[",
            "]",
        ] {
            assert!(Endpoint::parse(s).is_err(), "expected {s:?} to be rejected");
        }
    }

    #[test]
    fn endpoint_src_round_trips() {
        let mut e = ep("1.2.3.4:5");
        assert!(e.src().is_none());
        let src = Source::new("10.0.0.1".parse().unwrap(), 2);
        e.set_src(src);
        assert_eq!(e.src(), Some(src));
        e.clear_src();
        assert!(e.src().is_none());
    }

    #[test]
    fn dst_to_bytes_ipv4_matches_go() {
        assert_eq!(ep("1.2.3.4:5").dst_to_bytes(), vec![1, 2, 3, 4, 5, 0]);
        assert_eq!(
            ep("1.2.3.4:4660").dst_to_bytes(),
            vec![1, 2, 3, 4, 0x34, 0x12]
        );
    }

    #[test]
    fn dst_to_bytes_ipv6_matches_go() {
        let b = ep("[2001:db8::1]:5").dst_to_bytes();
        assert_eq!(b.len(), 18);
        assert_eq!(
            &b[..16],
            &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        );
        assert_eq!(&b[16..], &[5, 0]);
    }

    #[test]
    fn display_round_trips() {
        for s in ["1.2.3.4:51820", "[2001:db8::1]:51820", "[::1]:1"] {
            let e = ep(s);
            assert_eq!(e.to_string(), s);
            assert_eq!(ep(&e.to_string()).to_socket_addr(), e.to_socket_addr());
        }
    }

    fn recv_with_retry(bind: &UdpBind, family: IpFamily, buf: &mut [u8]) -> (usize, Endpoint) {
        for _ in 0..200 {
            match bind.recv(family, buf) {
                Ok(v) => return v,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                Err(e) => panic!("recv: {e}"),
            }
        }
        panic!("timed out waiting for datagram");
    }

    #[test]
    fn loopback_echo_ipv4() {
        let (a, pa) = UdpBind::open(0).unwrap();
        let (b, pb) = UdpBind::open(0).unwrap();
        assert_ne!(pa, pb);
        let dest = ep(&format!("127.0.0.1:{pb}"));
        let sent = a.send(b"hello-v4", &dest).unwrap();
        assert_eq!(sent, 8);
        let mut buf = [0u8; 64];
        let (n, src) = recv_with_retry(&b, IpFamily::V4, &mut buf);
        assert_eq!(&buf[..n], b"hello-v4");
        assert_eq!(
            src.to_socket_addr(),
            format!("127.0.0.1:{pa}").parse().unwrap()
        );
        a.close().unwrap();
        b.close().unwrap();
    }

    #[test]
    fn loopback_echo_ipv6() {
        let (a, pa) = UdpBind::open(0).unwrap();
        let (b, pb) = UdpBind::open(0).unwrap();
        assert_ne!(pa, pb);
        let dest = ep(&format!("[::1]:{pb}"));
        let sent = a.send(b"hello-v6", &dest).unwrap();
        assert_eq!(sent, 8);
        let mut buf = [0u8; 64];
        let (n, src) = recv_with_retry(&b, IpFamily::V6, &mut buf);
        assert_eq!(&buf[..n], b"hello-v6");
        assert_eq!(src.to_socket_addr(), format!("[::1]:{pa}").parse().unwrap());
        a.close().unwrap();
        b.close().unwrap();
    }

    #[test]
    fn open_zero_returns_nonzero_ports() {
        let (a, pa) = UdpBind::open(0).unwrap();
        let (b, pb) = UdpBind::open(0).unwrap();
        assert_ne!(pa, 0);
        assert_ne!(pb, 0);
        assert_ne!(pa, pb);
        a.close().unwrap();
        b.close().unwrap();
    }

    /// Close a raw fd owned directly by a test.
    fn close_raw(fd: RawFd) {
        let mut fd = fd;
        close_fd(&mut fd).unwrap();
    }

    /// A fake opener that fails only for the given family, otherwise delegates
    /// to the real socket stack.
    fn opener_failing(fail: libc::c_int) -> impl FnMut(libc::c_int, u16) -> io::Result<RawFd> {
        move |family, port| {
            if family == fail {
                Err(io::Error::from_raw_os_error(libc::EAFNOSUPPORT))
            } else {
                create_udp_socket(family, port, family == libc::AF_INET6)
            }
        }
    }

    #[test]
    fn open_sockets_degrades_to_v4_when_ipv6_unavailable() {
        let mut opener = opener_failing(libc::AF_INET6);
        let (fd4, fd6, port) = open_sockets(0, &mut opener).unwrap();
        assert!(fd4 >= 0);
        assert_eq!(fd6, -1);
        assert_ne!(port, 0);
        close_raw(fd4);
    }

    #[test]
    fn open_sockets_degrades_to_v6_when_ipv4_unavailable() {
        let mut opener = opener_failing(libc::AF_INET);
        let (fd4, fd6, port) = open_sockets(0, &mut opener).unwrap();
        assert_eq!(fd4, -1);
        assert!(fd6 >= 0);
        assert_ne!(port, 0);
        close_raw(fd6);
    }

    #[test]
    fn open_sockets_errors_when_both_families_fail() {
        let mut opener =
            |_family, _port| Err::<RawFd, _>(io::Error::from_raw_os_error(libc::EAFNOSUPPORT));
        let err = open_sockets(0, &mut opener).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("IPv4"), "{msg}");
        assert!(msg.contains("IPv6"), "{msg}");
    }

    #[test]
    fn open_sockets_retries_ipv6_on_addr_in_use() {
        let mut v6_calls = 0u32;
        let mut opener = |family: libc::c_int, port: u16| -> io::Result<RawFd> {
            if family == libc::AF_INET6 {
                v6_calls += 1;
                if v6_calls <= 2 {
                    return Err(io::Error::from_raw_os_error(libc::EADDRINUSE));
                }
            }
            create_udp_socket(family, port, family == libc::AF_INET6)
        };
        let (fd4, fd6, port) = open_sockets(0, &mut opener).unwrap();
        assert!(fd4 >= 0);
        assert!(fd6 >= 0);
        assert_ne!(port, 0);
        close_raw(fd4);
        close_raw(fd6);
    }

    #[test]
    fn open_sockets_returns_error_after_exhausting_retries() {
        let mut opener = |family: libc::c_int, port: u16| -> io::Result<RawFd> {
            if family == libc::AF_INET6 {
                Err(io::Error::from_raw_os_error(libc::EADDRINUSE))
            } else {
                create_udp_socket(family, port, false)
            }
        };
        let err = open_sockets(0, &mut opener).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EADDRINUSE));
    }

    #[test]
    fn open_sockets_propagates_real_errors_and_only_degrades_on_unavailable_family() {
        // Real errors on IPv6 for a fixed port must propagate (and close fd4).
        for errno in [libc::EADDRINUSE, libc::EACCES, libc::EMFILE] {
            let mut opener = |family: libc::c_int, port: u16| -> io::Result<RawFd> {
                if family == libc::AF_INET6 {
                    Err(io::Error::from_raw_os_error(errno))
                } else {
                    create_udp_socket(family, port, false)
                }
            };
            // Bind a throwaway socket to discover a free fixed port.
            let probe = create_udp_socket(libc::AF_INET, 0, false).unwrap();
            let free_port = getsockname(probe).unwrap().port();
            close_raw(probe);

            let err = open_sockets(free_port, &mut opener).unwrap_err();
            assert_eq!(
                err.raw_os_error(),
                Some(errno),
                "fixed port v6 error {errno} must propagate"
            );

            // Non-EADDRINUSE real errors on port == 0 must also propagate immediately.
            if errno != libc::EADDRINUSE {
                let mut v6_calls = 0usize;
                let mut opener0 = |family: libc::c_int, port: u16| -> io::Result<RawFd> {
                    if family == libc::AF_INET6 {
                        v6_calls += 1;
                        Err(io::Error::from_raw_os_error(errno))
                    } else {
                        create_udp_socket(family, port, false)
                    }
                };
                let err = open_sockets(0, &mut opener0).unwrap_err();
                assert_eq!(err.raw_os_error(), Some(errno));
                assert_eq!(v6_calls, 1, "non-EADDRINUSE must not retry");
            }
        }

        // Real errors on IPv4 must propagate directly instead of degrading to IPv6-only.
        for errno in [libc::EADDRINUSE, libc::EACCES, libc::EMFILE] {
            let mut v6_called = false;
            let mut opener = |family: libc::c_int, _port: u16| -> io::Result<RawFd> {
                if family == libc::AF_INET {
                    Err(io::Error::from_raw_os_error(errno))
                } else {
                    v6_called = true;
                    create_udp_socket(family, 0, true)
                }
            };
            let err = open_sockets(0, &mut opener).unwrap_err();
            assert_eq!(
                err.raw_os_error(),
                Some(errno),
                "v4 error {errno} must propagate"
            );
            assert!(!v6_called, "must not silently fall back to IPv6 on {errno}");
        }

        // Family-unavailable errors degrade cleanly to single-stack.
        for errno in [
            libc::EAFNOSUPPORT,
            libc::EPROTONOSUPPORT,
            libc::EADDRNOTAVAIL,
        ] {
            let mut opener_v6_unavail = |family: libc::c_int, port: u16| -> io::Result<RawFd> {
                if family == libc::AF_INET6 {
                    Err(io::Error::from_raw_os_error(errno))
                } else {
                    create_udp_socket(family, port, false)
                }
            };
            let (fd4, fd6, port) = open_sockets(0, &mut opener_v6_unavail).unwrap();
            assert!(fd4 >= 0 && fd6 == -1 && port != 0);
            close_raw(fd4);

            let mut opener_v4_unavail = |family: libc::c_int, port: u16| -> io::Result<RawFd> {
                if family == libc::AF_INET {
                    Err(io::Error::from_raw_os_error(errno))
                } else {
                    create_udp_socket(family, port, true)
                }
            };
            let (fd4, fd6, port) = open_sockets(0, &mut opener_v4_unavail).unwrap();
            assert!(fd4 == -1 && fd6 >= 0 && port != 0);
            close_raw(fd6);
        }
    }

    #[test]
    fn send_recv_error_on_unavailable_family() {
        let (mut bind, _) = UdpBind::open(0).unwrap();
        // Simulate a host without IPv6.
        close_fd(&mut bind.fd6).unwrap();
        assert!(!bind.has_v6());
        assert!(bind.has_v4());

        let mut buf = [0u8; 8];
        assert_eq!(
            bind.recv(IpFamily::V6, &mut buf).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        assert_eq!(
            bind.send(b"x", &ep("[::1]:1")).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );

        bind.close().unwrap();
    }

    #[test]
    fn loopback_works_with_one_family() {
        let (mut a, pa) = UdpBind::open(0).unwrap();
        let (mut b, pb) = UdpBind::open(0).unwrap();
        // Drop IPv6 on both, as if the host had it disabled.
        close_fd(&mut a.fd6).unwrap();
        close_fd(&mut b.fd6).unwrap();

        let dest = ep(&format!("127.0.0.1:{pb}"));
        a.send(b"v4-only", &dest).unwrap();
        let mut buf = [0u8; 32];
        let (n, src) = recv_with_retry(&b, IpFamily::V4, &mut buf);
        assert_eq!(&buf[..n], b"v4-only");
        assert_eq!(
            src.to_socket_addr(),
            format!("127.0.0.1:{pa}").parse().unwrap()
        );

        a.close().unwrap();
        b.close().unwrap();
    }

    /// One `sendmmsg` out, one `recvmmsg` in: every datagram arrives intact,
    /// in order, with the sender's address.
    #[test]
    fn send_batch_and_recv_batch_round_trip() {
        let (a, a_port) = UdpBind::open(0).unwrap();
        let (b, b_port) = UdpBind::open(0).unwrap();
        let to_b = ep(&format!("127.0.0.1:{b_port}"));

        let payloads: Vec<Vec<u8>> = (0u8..5).map(|i| vec![i; 100 + i as usize]).collect();
        assert_eq!(a.send_batch(&payloads, &to_b).unwrap(), payloads.len());

        let mut batch = RecvBatch::new(RECV_BATCH);
        let mut got: Vec<Vec<u8>> = Vec::new();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while got.len() < payloads.len() && std::time::Instant::now() < deadline {
            match b.recv_batch(IpFamily::V4, &mut batch) {
                Ok(count) => {
                    for i in 0..count {
                        let (data, from) = batch.slot(i).expect("slot filled");
                        assert_eq!(from.to_socket_addr().port(), a_port, "source port");
                        got.push(data.to_vec());
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(1))
                }
                Err(err) => panic!("recv_batch: {err}"),
            }
        }
        assert_eq!(got, payloads);
    }

    /// A batch longer than one `sendmmsg` is split and still delivered whole.
    #[test]
    fn send_batch_splits_beyond_one_syscall() {
        let (a, _a_port) = UdpBind::open(0).unwrap();
        let (b, b_port) = UdpBind::open(0).unwrap();
        let to_b = ep(&format!("127.0.0.1:{b_port}"));

        let count = SEND_BATCH + 3;
        let payloads: Vec<Vec<u8>> = (0..count).map(|i| vec![(i % 251) as u8; 64]).collect();
        assert_eq!(a.send_batch(&payloads, &to_b).unwrap(), count);

        let mut batch = RecvBatch::new(RECV_BATCH);
        let mut seen = 0usize;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while seen < count && std::time::Instant::now() < deadline {
            match b.recv_batch(IpFamily::V4, &mut batch) {
                // Equal-length datagrams may come back coalesced, so count
                // datagrams, not slots.
                Ok(n) => seen += datagrams(&batch, n).len(),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(1))
                }
                Err(err) => panic!("recv_batch: {err}"),
            }
        }
        assert_eq!(seen, count, "every datagram of a split batch must arrive");
    }

    /// The datagrams in the first `count` slots, coalesced slots cut back into
    /// their datagrams.
    fn datagrams(batch: &RecvBatch, count: usize) -> Vec<(Vec<u8>, Endpoint)> {
        let mut out = Vec::new();
        for i in 0..count {
            let (data, from) = batch.slot(i).expect("slot filled");
            let segment = batch.segment_size(i);
            if segment == 0 || data.is_empty() {
                out.push((data.to_vec(), from));
                continue;
            }
            for piece in data.chunks(segment) {
                out.push((piece.to_vec(), from.clone()));
            }
        }
        out
    }

    /// Runs of equal-length datagrams leave as segmented sends and may come
    /// back coalesced; either way the receiver gets exactly the datagrams that
    /// were sent, in order and with their boundaries.
    /// Segments over the path MTU: the kernel refuses the offloaded send
    /// (EMSGSIZE on 6.8, EINVAL elsewhere) at the message it cannot take, after
    /// taking the lone small datagram in front of it. The send goes on from
    /// there, the socket falls back to plain sends, and every datagram arrives,
    /// fragmented where it must be. Needs a network namespace whose loopback
    /// has a 1280-byte MTU:
    /// `unshare -Urn sh -c 'ip link set lo mtu 1280 up && <test binary> --ignored
    /// --exact conn::tests::oversized_segments_fall_back_to_plain_sends'`.
    #[test]
    #[ignore = "needs a network namespace with a 1280-byte loopback MTU"]
    fn oversized_segments_fall_back_to_plain_sends() {
        let (a, a_port) = UdpBind::open(0).unwrap();
        let (b, b_port) = UdpBind::open(0).unwrap();
        let to_b = ep(&format!("127.0.0.1:{b_port}"));
        let payloads: Vec<Vec<u8>> = [100usize, 1400, 1400, 1400]
            .iter()
            .enumerate()
            .map(|(i, &len)| vec![i as u8; len])
            .collect();
        assert_eq!(
            a.send_batch(&payloads, &to_b).unwrap(),
            payloads.len(),
            "every datagram left"
        );
        assert!(
            !a.tx_offload4.load(Ordering::Relaxed),
            "offload is off after the refusal"
        );

        let mut batch = RecvBatch::new(RECV_BATCH);
        let mut got: Vec<Vec<u8>> = Vec::new();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while got.len() < payloads.len() && std::time::Instant::now() < deadline {
            match b.recv_batch(IpFamily::V4, &mut batch) {
                Ok(count) => {
                    for (data, from) in datagrams(&batch, count) {
                        assert_eq!(from.to_socket_addr().port(), a_port, "source port");
                        got.push(data);
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(1))
                }
                Err(err) => panic!("recv_batch: {err}"),
            }
        }
        assert_eq!(got, payloads);
    }

    #[test]
    fn segmented_sends_and_coalesced_receives_keep_every_datagram() {
        let (a, a_port) = UdpBind::open(0).unwrap();
        let (b, b_port) = UdpBind::open(0).unwrap();
        let to_b = ep(&format!("127.0.0.1:{b_port}"));

        // Ten 1200-byte datagrams closed by a 500-byte one, then three of 800;
        // every byte names the datagram it belongs to.
        let lengths: Vec<usize> = [1200usize; 10]
            .into_iter()
            .chain([500])
            .chain([800; 3])
            .collect();
        let payloads: Vec<Vec<u8>> = lengths
            .iter()
            .enumerate()
            .map(|(i, &len)| vec![i as u8; len])
            .collect();
        assert_eq!(a.send_batch(&payloads, &to_b).unwrap(), payloads.len());

        let mut batch = RecvBatch::new(RECV_BATCH);
        let mut got: Vec<Vec<u8>> = Vec::new();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while got.len() < payloads.len() && std::time::Instant::now() < deadline {
            match b.recv_batch(IpFamily::V4, &mut batch) {
                Ok(count) => {
                    for (data, from) in datagrams(&batch, count) {
                        assert_eq!(from.to_socket_addr().port(), a_port, "source port");
                        got.push(data);
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(1))
                }
                Err(err) => panic!("recv_batch: {err}"),
            }
        }
        assert_eq!(got, payloads);
    }

    #[test]
    fn a_segmentation_run_is_equal_lengths_closed_by_at_most_one_shorter() {
        let bufs = |lens: &[usize]| lens.iter().map(|&n| vec![0u8; n]).collect::<Vec<_>>();
        assert_eq!(run_length(&bufs(&[]), 16, 65_000), 0);
        assert_eq!(run_length(&bufs(&[100]), 16, 65_000), 1);
        assert_eq!(run_length(&bufs(&[100, 100, 100]), 16, 65_000), 3);
        assert_eq!(
            run_length(&bufs(&[100, 100, 60, 100]), 16, 65_000),
            3,
            "a shorter one closes the run"
        );
        assert_eq!(
            run_length(&bufs(&[100, 120, 100]), 16, 65_000),
            1,
            "a longer one starts the next run"
        );
        assert_eq!(
            run_length(&bufs(&[100; 10]), 4, 65_000),
            4,
            "the iovec budget"
        );
        assert_eq!(
            run_length(&bufs(&[100; 100]), 100, 65_000),
            UDP_MAX_SEGMENTS,
            "the kernel's limit"
        );
        assert_eq!(
            run_length(&bufs(&[1000; 10]), 16, 3500),
            3,
            "the payload limit"
        );
        assert_eq!(
            run_length(&bufs(&[100, 0, 100]), 16, 65_000),
            1,
            "an empty datagram is never folded in"
        );
        assert_eq!(run_length(&bufs(&[0, 0]), 16, 65_000), 1);
    }

    /// Each group leaves in runs of its own, as Go sends each super-packet: 47
    /// full segments leave as 41 + 6 rather than run on into the next
    /// super-packet; and a run the call has no room left for waits for the
    /// next call rather than being cut short.
    #[test]
    fn runs_keep_to_their_group_and_are_never_cut_to_fit() {
        let two_super_packets = vec![vec![0u8; 1580]; 94];
        let mut runs = [0usize; SEND_BATCH];
        let mut plan = |starts: &[usize], start: usize, room: usize| {
            let count = plan_segmented(
                &two_super_packets,
                starts,
                start,
                MAX_IPV4_PAYLOAD,
                room,
                &mut runs,
            );
            runs[..count].to_vec()
        };
        assert_eq!(plan(&[], 0, SEGMENTED_DATAGRAMS), [41, 41, 12]);
        assert_eq!(plan(&[47], 0, SEGMENTED_DATAGRAMS), [41, 6, 41, 6]);
        assert_eq!(plan(&[0, 47, 94], 0, SEGMENTED_DATAGRAMS), [41, 6, 41, 6]);
        assert_eq!(
            plan(&[47], 0, 64),
            [41, 6],
            "the next run waits for the next call"
        );
        assert_eq!(plan(&[47], 47, 64), [41, 6]);
    }

    /// One call carries at most `SEND_BATCH` messages however short the runs,
    /// and a group start given twice counts once.
    #[test]
    fn a_call_carries_at_most_send_batch_runs() {
        // Each datagram longer than the one before: every run is one datagram.
        let rising: Vec<Vec<u8>> = (0..100).map(|i| vec![0u8; 100 + i]).collect();
        let mut runs = [0usize; SEND_BATCH];
        let count = plan_segmented(
            &rising,
            &[],
            0,
            MAX_IPV4_PAYLOAD,
            SEGMENTED_DATAGRAMS,
            &mut runs,
        );
        assert_eq!(count, SEND_BATCH);
        assert!(runs.iter().all(|&run| run == 1));

        let two_super_packets = vec![vec![0u8; 1580]; 94];
        let count = plan_segmented(
            &two_super_packets,
            &[47, 47],
            0,
            MAX_IPV4_PAYLOAD,
            SEGMENTED_DATAGRAMS,
            &mut runs,
        );
        assert_eq!(runs[..count], [41, 6, 41, 6]);
    }

    /// A batch sent in groups arrives whole and in order, and, with offload on
    /// both ends, in one run per group: loopback hands each run over whole.
    #[test]
    fn a_grouped_batch_arrives_whole() {
        let (a, _a_port) = UdpBind::open(0).unwrap();
        let (b, b_port) = UdpBind::open(0).unwrap();
        let to_b = ep(&format!("127.0.0.1:{b_port}"));

        let payloads: Vec<Vec<u8>> = (0..120).map(|i| vec![i as u8; 64]).collect();
        assert_eq!(
            a.send_grouped(&payloads, &[47, 94], &mut to_b.clone())
                .unwrap(),
            payloads.len()
        );

        let mut batch = RecvBatch::new(RECV_BATCH);
        let mut got: Vec<Vec<u8>> = Vec::new();
        let mut slots = Vec::new();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while got.len() < payloads.len() && std::time::Instant::now() < deadline {
            match b.recv_batch(IpFamily::V4, &mut batch) {
                Ok(n) => {
                    slots.extend((0..n).map(|i| batch.slot(i).expect("slot filled").0.len()));
                    got.extend(datagrams(&batch, n).into_iter().map(|(data, _)| data));
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(1))
                }
                Err(err) => panic!("recv_batch: {err}"),
            }
        }
        assert_eq!(got, payloads);
        if a.tx_offload4.load(Ordering::Relaxed) && b.rx_offload4 {
            // Without the groups the runs would be 64 and 56 datagrams long.
            assert_eq!(slots, [47 * 64, 47 * 64, 26 * 64]);
        }
    }

    #[test]
    fn send_batch_of_nothing_sends_nothing() {
        let (a, _port) = UdpBind::open(0).unwrap();
        assert_eq!(a.send_batch(&[], &ep("127.0.0.1:9")).unwrap(), 0);
    }

    #[test]
    fn kernel_version_reads_major_and_minor() {
        assert_eq!(kernel_version("5.6.3"), Some((5, 6)));
        assert_eq!(kernel_version("5.11.22-foo"), Some((5, 11)));
        assert_eq!(kernel_version("5.12.0"), Some((5, 12)));
        assert_eq!(kernel_version("6.1.0-52-amd64"), Some((6, 1)));
        assert_eq!(kernel_version("5.12-rc1"), Some((5, 12)));
        assert_eq!(kernel_version("4.19.0"), Some((4, 19)));
        assert_eq!(kernel_version("10.0"), Some((10, 0)));
        for odd in [
            "",
            "linux",
            "5",
            "5.",
            ".12",
            "v5.12",
            "5.x",
            "+5.12",
            "5.+12",
            "99999999999.1",
        ] {
            assert_eq!(kernel_version(odd), None, "{odd:?}");
        }
    }

    /// Upstream's gate (wireguard-go c92064f1ce): no `UDP_GRO` below 5.12,
    /// and a release that cannot be read counts as too old.
    #[test]
    fn udp_gro_waits_for_linux_5_12() {
        let allows = |release: &str| kernel_allows_udp_gro(kernel_version(release));
        assert!(!allows("5.6.3"), "the router's RouterOS 7 kernel");
        assert!(!allows("5.11.22-foo"));
        assert!(!allows("4.19.0"));
        assert!(allows("5.12.0"));
        assert!(allows("6.1.0-52-amd64"));
        assert!(allows("10.0"));
        assert!(!allows("linux"));
        assert!(!allows(""));
    }

    /// Without the kernel's blessing the socket is never asked for coalesced
    /// receives and reports them off, while segmented sends stay as offered.
    #[test]
    fn a_socket_left_without_gro_is_not_asked_for_it() {
        let mut plain = create_udp_socket(libc::AF_INET, 0, false).unwrap();
        let mut asked = create_udp_socket(libc::AF_INET, 0, false).unwrap();
        let (tx_plain, rx_plain) = enable_offload(plain, false);
        let (tx_asked, rx_asked) = enable_offload(asked, true);
        assert!(!rx_plain, "coalesced receives are reported off");
        assert_eq!(tx_plain, tx_asked, "segmented sends do not depend on GRO");
        // Reading `UDP_GRO` back needs Linux 5.12 or later; below it there is
        // nothing more to see.
        if let Ok(value) = get_sockopt_int(plain, libc::SOL_UDP, libc::UDP_GRO) {
            assert_eq!(value, 0, "UDP_GRO was never set");
            assert!(rx_asked);
            assert_eq!(
                get_sockopt_int(asked, libc::SOL_UDP, libc::UDP_GRO).unwrap(),
                1
            );
        }
        close_fd(&mut plain).unwrap();
        close_fd(&mut asked).unwrap();
    }

    /// The wiring from the kernel's release to the sockets: under 5.6.3 a bind
    /// never asks for coalesced receives and reports them off; under 6.1 it
    /// asks, and gets them where this host has them.
    #[test]
    fn below_5_12_a_bind_never_asks_for_gro() {
        let (old, _) = UdpBind::open_for_kernel(0, "5.6.3").unwrap();
        let (new, _) = UdpBind::open_for_kernel(0, "6.1.0-52-amd64").unwrap();
        assert!(!old.rx_offload(IpFamily::V4) && !old.rx_offload(IpFamily::V6));
        assert_eq!(
            old.tx_offload(IpFamily::V4),
            new.tx_offload(IpFamily::V4),
            "segmented sends do not depend on the kernel gate"
        );
        // Reading `UDP_GRO` back needs Linux 5.12 or later.
        for fd in [old.fd4(), old.fd6()].into_iter().filter(|&fd| fd >= 0) {
            if let Ok(value) = get_sockopt_int(fd, libc::SOL_UDP, libc::UDP_GRO) {
                assert_eq!(value, 0, "fd {fd} was asked for UDP_GRO");
            }
        }
        if kernel_allows_udp_gro(kernel_version(kernel_release())) {
            assert!(new.rx_offload(IpFamily::V4), "this host has UDP GRO");
            assert_eq!(
                get_sockopt_int(new.fd4(), libc::SOL_UDP, libc::UDP_GRO).unwrap(),
                1
            );
        }
    }

    /// The note says what is known: the release when it is too old, and that
    /// it could not be read or understood otherwise.
    #[test]
    fn the_offload_line_says_why_coalesced_receives_are_off() {
        let line = |release: &str| offload_text(true, false, gro_note(release, true).as_deref());
        let prefix = "UDP offload: segmented sends on, coalesced receives off";
        assert_eq!(
            line("5.6.3"),
            format!("{prefix} (Linux 5.6.3 is older than 5.12)")
        );
        assert_eq!(
            line(""),
            format!("{prefix} (kernel release unknown, taken as older than 5.12)")
        );
        assert_eq!(
            line("linux"),
            format!("{prefix} (kernel release \"linux\" not understood, taken as older than 5.12)")
        );
        // No note where the kernel is not the reason.
        assert_eq!(gro_note("6.1.0-52-amd64", true), None);
        assert_eq!(gro_note("5.6.3", false), None, "offload is off anyway");
        assert_eq!(
            offload_text(true, true, None),
            "UDP offload: segmented sends on, coalesced receives on"
        );
        assert_eq!(
            offload_line(true, true),
            "UDP offload: segmented sends on, coalesced receives on"
        );
    }

    #[test]
    #[should_panic(expected = "RecvBatch")]
    fn recv_batch_new_rejects_slot_count_overflow() {
        let _ = RecvBatch::new(usize::MAX / RECV_SLOT_BYTES + 1);
    }

    #[test]
    fn recv_batch_idle_is_would_block() {
        let (bind, _port) = UdpBind::open(0).unwrap();
        let mut batch = RecvBatch::new(RECV_BATCH);
        let err = bind.recv_batch(IpFamily::V4, &mut batch).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
    }

    /// `reset` must restore `msg_namelen` between calls: without it the second
    /// `recvmmsg` reports a zero-length address and the source is lost.
    #[test]
    fn recv_batch_reports_the_source_on_every_call() {
        let (a, a_port) = UdpBind::open(0).unwrap();
        let (b, b_port) = UdpBind::open(0).unwrap();
        let to_b = ep(&format!("127.0.0.1:{b_port}"));
        let mut batch = RecvBatch::new(RECV_BATCH);

        for round in 0..3u8 {
            a.send(&[round; 32], &to_b).unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            loop {
                match b.recv_batch(IpFamily::V4, &mut batch) {
                    Ok(n) if n > 0 => {
                        let (data, from) = batch.slot(0).expect("slot filled");
                        assert_eq!(data, &[round; 32], "round {round}");
                        assert_eq!(from.to_socket_addr().port(), a_port, "round {round}");
                        break;
                    }
                    Ok(_) => {}
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                    Err(err) => panic!("recv_batch: {err}"),
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "round {round} timed out"
                );
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        }
    }

    #[test]
    fn recv_idle_is_would_block() {
        let (bind, _) = UdpBind::open(0).unwrap();
        let mut buf = [0u8; 16];
        assert_eq!(
            bind.recv(IpFamily::V6, &mut buf).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        bind.close().unwrap();
    }

    /// `set_socket_buffers` must actually reach the kernel. Shrinking is the
    /// observable half: a request below the default is honoured without any
    /// privilege, while a request above it may be capped, so a growth assertion
    /// would pass on a socket nobody touched. The kernel reports back twice what
    /// was asked (bookkeeping overhead), hence the `2 *`.
    #[test]
    fn set_socket_buffers_reaches_the_kernel() {
        let (bind, _port) = UdpBind::open(0).unwrap();
        let fd = bind.fd4();
        let default = get_sockopt_int(fd, libc::SOL_SOCKET, libc::SO_RCVBUF).unwrap();

        let small = 8 * 1024;
        set_socket_buffers(fd, small);
        let after = get_sockopt_int(fd, libc::SOL_SOCKET, libc::SO_RCVBUF).unwrap();
        assert_eq!(
            after,
            2 * small,
            "SO_RCVBUF was not applied (default was {default})"
        );
        let after_snd = get_sockopt_int(fd, libc::SOL_SOCKET, libc::SO_SNDBUF).unwrap();
        assert_eq!(after_snd, 2 * small, "SO_SNDBUF was not applied");
    }

    /// A freshly opened bind must carry the largest buffer this kernel allows.
    ///
    /// The bound is `>=`, not `==`, because the two ways of getting there land
    /// on different numbers: `SO_RCVBUFFORCE` gives exactly twice the request,
    /// while the plain option is capped at twice `net.core.rmem_max`. The force
    /// variant is checked against the *initial* user namespace, so it fails
    /// inside `unshare -Ur` even though the process looks privileged there;
    /// asserting the capped value keeps the test honest in both environments.
    /// It still fails if the buffers are never set: an untouched socket reports
    /// `net.core.rmem_default`, which is below the cap.
    #[test]
    #[ignore = "requires CAP_NET_ADMIN (run under: unshare -Urn --map-root-user)"]
    fn open_requests_the_largest_socket_buffer_allowed() {
        let (bind, _port) = UdpBind::open(0).unwrap();
        let rcv_floor = 2 * sysctl_int("/proc/sys/net/core/rmem_max").min(SOCKET_BUFFER_BYTES);
        let snd_floor = 2 * sysctl_int("/proc/sys/net/core/wmem_max").min(SOCKET_BUFFER_BYTES);
        for fd in [bind.fd4(), bind.fd6()] {
            let rcv = get_sockopt_int(fd, libc::SOL_SOCKET, libc::SO_RCVBUF).unwrap();
            let snd = get_sockopt_int(fd, libc::SOL_SOCKET, libc::SO_SNDBUF).unwrap();
            assert!(
                rcv >= rcv_floor,
                "SO_RCVBUF on fd {fd}: {rcv} < {rcv_floor}"
            );
            assert!(
                snd >= snd_floor,
                "SO_SNDBUF on fd {fd}: {snd} < {snd_floor}"
            );
        }
    }

    fn sysctl_int(path: &str) -> libc::c_int {
        std::fs::read_to_string(path)
            .expect("read sysctl")
            .trim()
            .parse()
            .expect("parse sysctl")
    }

    #[test]
    #[ignore = "requires CAP_NET_ADMIN (run under: unshare -Urn --map-root-user)"]
    fn set_and_get_so_mark() {
        let (bind, _) = UdpBind::open(0).unwrap();
        bind.set_mark(0x2a).unwrap();
        assert_eq!(get_mark(bind.fd4()).unwrap(), 0x2a);
        assert_eq!(get_mark(bind.fd6()).unwrap(), 0x2a);
        bind.close().unwrap();
    }

    /// The next `count` datagrams `bind` receives for `family`, coalesced
    /// receives cut back into their datagrams.
    fn receive(bind: &UdpBind, family: IpFamily, count: usize) -> Vec<(Vec<u8>, Endpoint)> {
        let mut batch = RecvBatch::new(RECV_BATCH);
        let mut got = Vec::new();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while got.len() < count {
            assert!(
                std::time::Instant::now() < deadline,
                "{} of {count} datagrams",
                got.len()
            );
            match bind.recv_batch(family, &mut batch) {
                Ok(n) => got.extend(datagrams(&batch, n)),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(1))
                }
                Err(err) => panic!("recv_batch: {err}"),
            }
        }
        got
    }

    /// Every receive reports the local end a datagram came in on: the
    /// address it was sent to (127.0.0.2 is as local as 127.0.0.1) and the
    /// loopback's index, for IPv4 and IPv6, and for each datagram of a
    /// coalesced receive.
    #[test]
    fn a_receive_reports_the_address_it_came_in_on() {
        let lo = loopback_index();
        let (a, _) = UdpBind::open(0).unwrap();
        let (b, b_port) = UdpBind::open(0).unwrap();
        for (to, family, local) in [
            (format!("127.0.0.2:{b_port}"), IpFamily::V4, "127.0.0.2"),
            (format!("[::1]:{b_port}"), IpFamily::V6, "::1"),
        ] {
            let payloads = vec![vec![7u8; 100]; 3];
            assert_eq!(a.send_batch(&payloads, &ep(&to)).unwrap(), 3);
            let expected = Some(Source::new(local.parse().unwrap(), lo));
            for (data, from) in receive(&b, family, 3) {
                assert_eq!(data, payloads[0]);
                assert_eq!(from.src(), expected, "{to}");
            }
        }
    }

    /// A bind whose segmentation offload is `offload` (where it had any).
    fn bind_with_offload(offload: bool) -> (UdpBind, u16) {
        let (bind, port) = UdpBind::open(0).unwrap();
        if !offload {
            bind.tx_offload4.store(false, Ordering::Relaxed);
            bind.tx_offload6.store(false, Ordering::Relaxed);
        }
        (bind, port)
    }

    /// A send that carries a source leaves from it: sent to 127.0.0.1, the
    /// datagrams come from 127.0.0.2, where the kernel would pick 127.0.0.1.
    /// So it goes for a lone datagram, a batch of plain messages and one of
    /// segmented runs.
    #[test]
    fn a_send_with_a_source_leaves_from_it() {
        let lo = loopback_index();
        let (b, b_port) = UdpBind::open(0).unwrap();
        let pinned = Source::new("127.0.0.2".parse().unwrap(), lo);
        for offload in [false, true] {
            let (a, a_port) = bind_with_offload(offload);
            let mut to_b = ep(&format!("127.0.0.1:{b_port}"));
            let from = |host: &str| format!("{host}:{a_port}").parse::<SocketAddr>().unwrap();

            a.send(b"lone", &to_b).unwrap();
            assert_eq!(
                receive(&b, IpFamily::V4, 1)[0].1.to_socket_addr(),
                from("127.0.0.1")
            );

            to_b.set_src(pinned);
            a.send(b"lone", &to_b).unwrap();
            assert_eq!(
                receive(&b, IpFamily::V4, 1)[0].1.to_socket_addr(),
                from("127.0.0.2")
            );

            let payloads: Vec<Vec<u8>> = [300usize, 300, 300, 100, 500]
                .iter()
                .map(|&n| vec![1u8; n])
                .collect();
            let mut sent_to = to_b.clone();
            assert_eq!(
                a.send_grouped(&payloads, &[], &mut sent_to).unwrap(),
                payloads.len()
            );
            assert_eq!(
                sent_to.src(),
                Some(pinned),
                "a source the kernel took is kept"
            );
            let got = receive(&b, IpFamily::V4, payloads.len());
            assert_eq!(
                got.iter().map(|(data, _)| data.clone()).collect::<Vec<_>>(),
                payloads
            );
            for (_, sender) in got {
                assert_eq!(
                    sender.to_socket_addr(),
                    from("127.0.0.2"),
                    "offload {offload}"
                );
            }
        }
    }

    /// A source the kernel refuses (an address no longer local, an interface
    /// that is gone) is dropped and the datagrams go again without it, from
    /// where the kernel picks; the caller finds the endpoint without it.
    /// Segmentation offload stays on, where Go takes that EINVAL for a
    /// segment the path cannot carry.
    #[test]
    fn a_refused_source_is_dropped_and_the_send_goes_again() {
        let lo = loopback_index();
        let (b, b_port) = UdpBind::open(0).unwrap();
        let refused = [
            (
                format!("127.0.0.1:{b_port}"),
                IpFamily::V4,
                Source::new("192.0.2.1".parse().unwrap(), lo),
            ),
            (
                format!("127.0.0.1:{b_port}"),
                IpFamily::V4,
                Source::new("127.0.0.2".parse().unwrap(), 999_999),
            ),
            (
                format!("[::1]:{b_port}"),
                IpFamily::V6,
                Source::new("2001:db8::1".parse().unwrap(), lo),
            ),
            (
                format!("[::1]:{b_port}"),
                IpFamily::V6,
                Source::new("::1".parse().unwrap(), 999_999),
            ),
        ];
        for offload in [false, true] {
            let (a, a_port) = bind_with_offload(offload);
            let offload_before = (a.tx_offload(IpFamily::V4), a.tx_offload(IpFamily::V6));
            for (to, family, source) in &refused {
                let mut to_b = ep(to);
                to_b.set_src(*source);
                let payloads = vec![vec![2u8; 200]; 3];
                let mut sent_to = to_b.clone();
                assert_eq!(
                    a.send_grouped(&payloads, &[], &mut sent_to).unwrap(),
                    3,
                    "{source:?}"
                );
                assert_eq!(sent_to.src(), None, "{source:?} is dropped");
                a.send(b"lone", &to_b).unwrap();
                let kernel_pick = SocketAddr::new(to_b.to_socket_addr().ip(), a_port);
                let got = receive(&b, *family, 4);
                assert_eq!(got.len(), 4, "{source:?}: each datagram once");
                for (_, from) in got {
                    assert_eq!(
                        from.to_socket_addr(),
                        kernel_pick,
                        "{source:?}: from where the kernel picks"
                    );
                }
                assert_nothing_more(&b, *family);
            }
            let offload_after = (a.tx_offload(IpFamily::V4), a.tx_offload(IpFamily::V6));
            assert_eq!(offload_after, offload_before, "offload {offload}");
        }
    }

    /// Asserts that nothing more waits for `bind` on `family`: loopback hands
    /// a datagram over before its send returns, so a short wait is plenty.
    fn assert_nothing_more(bind: &UdpBind, family: IpFamily) {
        std::thread::sleep(std::time::Duration::from_millis(10));
        let mut batch = RecvBatch::new(RECV_BATCH);
        match bind.recv_batch(family, &mut batch) {
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
            Ok(n) => panic!(
                "{} datagrams more than were sent",
                datagrams(&batch, n).len()
            ),
            Err(err) => panic!("recv_batch: {err}"),
        }
    }

    /// One scripted send step: the datagrams it takes and the errno that
    /// stops it.
    type Step = (usize, Option<i32>);

    /// Runs [`send_with_fallbacks`] with a source, offload `offload` and the
    /// scripted answers of the segmented and the plain step, and returns what
    /// it reports, whether the source was dropped, whether offload is still on,
    /// and the calls made, as (step, first datagram, with the source).
    #[allow(clippy::type_complexity)]
    fn scripted(
        offload: bool,
        segmented: &[Step],
        plain: &[Step],
    ) -> (
        io::Result<usize>,
        bool,
        bool,
        Vec<(&'static str, usize, bool)>,
    ) {
        let offload = AtomicBool::new(offload);
        let calls = std::cell::RefCell::new(Vec::new());
        let answer = |step: Option<&Step>| {
            let &(done, errno) = step.expect("a call the script has no answer for");
            (done, errno.map(io::Error::from_raw_os_error))
        };
        let (mut segmented, mut plain) = (segmented.iter(), plain.iter());
        let outcome = send_with_fallbacks(
            &offload,
            Some(Source::new("10.0.0.2".parse().unwrap(), 3)),
            |_| false,
            |source| {
                calls.borrow_mut().push(("segmented", 0, source.is_some()));
                answer(segmented.next())
            },
            |from, source| {
                calls.borrow_mut().push(("plain", from, source.is_some()));
                answer(plain.next())
            },
        );
        (
            outcome.result,
            outcome.dropped_source,
            offload.load(Ordering::Relaxed),
            calls.into_inner(),
        )
    }

    /// Once part of a batch has left, the kernel has taken its source, so a
    /// refusal errno has another cause: EINVAL is what an oversized segment
    /// gets on older kernels such as the router's 5.6.3 (Go's
    /// `errShouldDisableUDPGSO`). The batch then takes the offload fallback as
    /// it did before sources, the rest going plain with the source, which
    /// stays; a plain send cut short is reported as it stands.
    #[test]
    fn an_error_after_part_of_a_batch_left_keeps_the_source() {
        let (result, dropped, offload, calls) =
            scripted(true, &[(2, Some(libc::EINVAL))], &[(3, None)]);
        assert_eq!(result.unwrap(), 5);
        assert!(!dropped);
        assert!(!offload, "offload off, as without a source");
        assert_eq!(calls, [("segmented", 0, true), ("plain", 2, true)]);

        let (result, dropped, _, calls) =
            scripted(true, &[(2, Some(libc::EIO))], &[(0, Some(libc::EINVAL))]);
        assert_eq!(result.unwrap(), 2);
        assert!(!dropped);
        assert_eq!(calls, [("segmented", 0, true), ("plain", 2, true)]);

        let (result, dropped, _, calls) = scripted(false, &[], &[(2, Some(libc::ENETUNREACH))]);
        assert_eq!(result.unwrap(), 2);
        assert!(!dropped);
        assert_eq!(calls, [("plain", 0, true)]);
    }

    /// A batch of which nothing left, stopped by a refusal errno, goes again
    /// without the source; when the kernel takes it then, the source is
    /// dropped, each datagram having left once, and offload stays on. Taken
    /// only in part without it, the rest goes the usual way, without it.
    #[test]
    fn a_refused_source_is_dropped_when_the_batch_leaves_without_it() {
        let (result, dropped, offload, calls) =
            scripted(true, &[(0, Some(libc::EINVAL)), (5, None)], &[]);
        assert_eq!(result.unwrap(), 5);
        assert!(dropped);
        assert!(offload, "offload stays on");
        assert_eq!(calls, [("segmented", 0, true), ("segmented", 0, false)]);

        let (result, dropped, offload, calls) = scripted(
            true,
            &[(0, Some(libc::ENODEV)), (2, Some(libc::EMSGSIZE))],
            &[(3, None)],
        );
        assert_eq!(result.unwrap(), 5);
        assert!(dropped);
        assert!(!offload);
        assert_eq!(
            calls,
            [
                ("segmented", 0, true),
                ("segmented", 0, false),
                ("plain", 2, false)
            ]
        );

        let (result, dropped, _, calls) =
            scripted(false, &[], &[(0, Some(libc::ENETUNREACH)), (5, None)]);
        assert_eq!(result.unwrap(), 5);
        assert!(dropped);
        assert_eq!(calls, [("plain", 0, true), ("plain", 0, false)]);
    }

    /// Refused without the source too, the trouble is not the source: it
    /// stays, and the first failure is handled as before sources. An EINVAL
    /// turns offload off and the batch goes plain, with the source, each
    /// datagram once; a plain send refused both ways reports its error.
    #[test]
    fn a_source_refused_without_it_too_is_kept() {
        let (result, dropped, offload, calls) = scripted(
            true,
            &[(0, Some(libc::EINVAL)), (0, Some(libc::EINVAL))],
            &[(5, None)],
        );
        assert_eq!(result.unwrap(), 5);
        assert!(!dropped);
        assert!(!offload);
        assert_eq!(
            calls,
            [
                ("segmented", 0, true),
                ("segmented", 0, false),
                ("plain", 0, true)
            ]
        );

        let (result, dropped, _, calls) = scripted(
            false,
            &[],
            &[(0, Some(libc::EINVAL)), (0, Some(libc::EINVAL))],
        );
        assert_eq!(result.unwrap_err().raw_os_error(), Some(libc::EINVAL));
        assert!(!dropped);
        assert_eq!(calls, [("plain", 0, true), ("plain", 0, false)]);
    }

    /// H6 (`task-F-rereview.md`, "New Breakage" 1): when the segmented step
    /// and its bare retry both stop at 0 but with *different* errnos, the
    /// offload fallback must fire if either one disables it. Before this fix,
    /// only the first step's errno was consulted: a stale source failing with
    /// ENETUNREACH (which does not disable offload) followed by a bare retry
    /// failing with EMSGSIZE (which does) lost the whole batch every time,
    /// with offload left on and the source kept. The source stays here too,
    /// since the retry itself took nothing to blame it for; the plain step's
    /// own `sent == 0` retry then settles it on its own account, as it always
    /// did.
    #[test]
    fn an_offload_disabling_errno_from_either_step_takes_the_fallback() {
        let (result, dropped, offload, calls) = scripted(
            true,
            &[(0, Some(libc::ENETUNREACH)), (0, Some(libc::EMSGSIZE))],
            &[(0, Some(libc::ENETUNREACH)), (5, None)],
        );
        assert_eq!(result.unwrap(), 5);
        assert!(dropped, "the plain step's own retry settles the source");
        assert!(!offload);
        assert_eq!(
            calls,
            [
                ("segmented", 0, true),
                ("segmented", 0, false),
                ("plain", 0, true),
                ("plain", 0, false),
            ]
        );
    }

    /// The errors of a send whose source the kernel will not use: EINVAL
    /// (an IPv6 address that is not local; IPv4's on older kernels),
    /// ENETUNREACH (an IPv4 address that is not local, or an interface that is
    /// down) and ENODEV (an interface that is gone); not the others.
    #[test]
    fn which_errors_refuse_a_source() {
        for errno in [
            libc::EINVAL,
            libc::EADDRNOTAVAIL,
            libc::ENETUNREACH,
            libc::ENODEV,
        ] {
            assert!(
                refuses_source(&io::Error::from_raw_os_error(errno)),
                "{errno}"
            );
        }
        for errno in [
            libc::EIO,
            libc::EMSGSIZE,
            libc::EAGAIN,
            libc::EPERM,
            libc::ECONNREFUSED,
        ] {
            assert!(
                !refuses_source(&io::Error::from_raw_os_error(errno)),
                "{errno}"
            );
        }
        assert!(!refuses_source(&io::Error::other("no errno")));
    }

    #[test]
    fn ipv4_mapped_ipv6_endpoints_unmap_to_ipv4_and_preserve_tx_offload6() {
        let want: SocketAddr = "192.0.2.1:51820".parse().unwrap();
        for raw in [
            "[::ffff:192.0.2.1]:51820",
            "[::ffff:c000:0201]:51820",
            "::ffff:192.0.2.1:51820",
        ] {
            let parsed = Endpoint::parse(raw).unwrap();
            assert_eq!(parsed.to_socket_addr(), want, "parse({raw:?})");
            assert_eq!(parsed.family(), IpFamily::V4, "family({raw:?})");
            assert_eq!(parsed.to_string(), "192.0.2.1:51820", "display({raw:?})");
            assert_eq!(
                parsed.dst_to_bytes(),
                vec![192, 0, 2, 1, 0x6c, 0xca],
                "dst_to_bytes({raw:?})"
            );
        }
        let numeric = Endpoint::parse_numeric("[::ffff:192.0.2.1]:51820").unwrap();
        assert_eq!(numeric.to_socket_addr(), want);
        assert_eq!(numeric.family(), IpFamily::V4);

        // Plain IPv6 addresses (including loopback ::1 and ::) must stay IPv6.
        for raw in ["[::1]:51820", "[::]:51820", "[2001:db8::1]:51820"] {
            let parsed = Endpoint::parse_numeric(raw).unwrap();
            assert_eq!(parsed.family(), IpFamily::V6, "{raw:?} must stay IPv6");
        }

        // Sending to an IPv4-mapped loopback endpoint delivers via IPv4 and
        // leaves tx_offload6 untouched.
        let (a, _pa) = UdpBind::open(0).unwrap();
        let (b, pb) = UdpBind::open(0).unwrap();
        let offload6_before = a.tx_offload(IpFamily::V6);
        let mut mapped = Endpoint::parse_numeric(&format!("[::ffff:127.0.0.1]:{pb}")).unwrap();
        assert_eq!(mapped.family(), IpFamily::V4);
        assert_eq!(
            a.send_grouped(&[b"mapped-ok".to_vec()], &[], &mut mapped)
                .unwrap(),
            1
        );
        let mut buf = [0u8; 32];
        let (n, _from) = recv_with_retry(&b, IpFamily::V4, &mut buf);
        assert_eq!(&buf[..n], b"mapped-ok");
        assert_eq!(
            a.tx_offload(IpFamily::V6),
            offload6_before,
            "tx_offload6 must not be disabled"
        );
    }

    #[test]
    fn oversize_v4_datagram_from_v6_roaming_does_not_disable_tx_offload4() {
        let offload = AtomicBool::new(true);
        let outcome = send_with_fallbacks(
            &offload,
            None,
            |index| index == 0,
            |_| (0, Some(io::Error::from_raw_os_error(libc::EMSGSIZE))),
            |_, _| panic!("plain fallback must not run for datagram > MAX_IPV4_PAYLOAD"),
        );
        assert_eq!(
            outcome.result.unwrap_err().raw_os_error(),
            Some(libc::EMSGSIZE)
        );
        assert!(!outcome.dropped_source);
        assert!(outcome.emsgsize);
        assert!(offload.load(Ordering::Relaxed), "offload must stay enabled");

        // Partial batch `[small, oversized]` where packet 0 succeeds and packet 1
        // hits EMSGSIZE must still surface `emsgsize == true` alongside `Ok(1)`.
        let partial_seg = send_with_fallbacks(
            &offload,
            None,
            |index| index == 1,
            |_| (1, Some(io::Error::from_raw_os_error(libc::EMSGSIZE))),
            |_, _| panic!("plain fallback must not run for oversized index 1"),
        );
        assert_eq!(partial_seg.result.unwrap(), 1);
        assert!(partial_seg.emsgsize);
        assert!(offload.load(Ordering::Relaxed));

        let plain_only = AtomicBool::new(false);
        let partial_plain = send_with_fallbacks(
            &plain_only,
            None,
            |_| false,
            |_| unreachable!(),
            |_, _| (1, Some(io::Error::from_raw_os_error(libc::EMSGSIZE))),
        );
        assert_eq!(partial_plain.result.unwrap(), 1);
        assert!(partial_plain.emsgsize);

        // Real IPv4 socket with a 65510 B packet (valid for IPv6 <= 65527,
        // oversized for IPv4 > 65507) must return EMSGSIZE without turning off
        // tx_offload4.
        let (a, _pa) = UdpBind::open(0).unwrap();
        let (_b, pb) = UdpBind::open(0).unwrap();
        let offload4_before = a.tx_offload(IpFamily::V4);
        let mut to_b = ep(&format!("127.0.0.1:{pb}"));
        let oversized = vec![vec![0xab; MAX_IPV4_PAYLOAD + 3]];
        let err = a.send_grouped(&oversized, &[], &mut to_b).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EMSGSIZE));
        assert_eq!(
            a.tx_offload(IpFamily::V4),
            offload4_before,
            "tx_offload4 must stay intact after V6->V4 oversized packet"
        );

        // Real IPv4 partial batch `[small, oversized]` sends packet 0 and still
        // surfaces `emsgsize == true` through `send_grouped_with_status`.
        let partial = vec![vec![0x11; 64], vec![0xab; MAX_IPV4_PAYLOAD + 3]];
        let status = a.send_grouped_with_status(&partial, &[], &mut to_b, false);
        assert_eq!(status.result.unwrap(), 1);
        assert!(status.emsgsize);
        assert_eq!(a.tx_offload(IpFamily::V4), offload4_before);
    }

    #[test]
    fn nonblocking_retry_after_never_polls_on_would_block() {
        // Fill a non-blocking pipe so POLLOUT is unset (blocking poll would
        // wait the full SEND_WAIT_MS = 100 ms).
        let mut fds = [-1 as libc::c_int; 2];
        // SAFETY: `fds` is a valid 2-int array for `pipe2`.
        assert_eq!(
            unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) },
            0
        );
        let chunk = [0u8; 4096];
        loop {
            // SAFETY: `fds[1]` is an open non-blocking write end; `chunk` is valid.
            let n = unsafe { libc::write(fds[1], chunk.as_ptr().cast(), chunk.len()) };
            if n < 0 {
                assert_eq!(os_error().kind(), io::ErrorKind::WouldBlock);
                break;
            }
        }

        let would_block = io::Error::new(io::ErrorKind::WouldBlock, "full");
        let mut waits = 0usize;
        let start = std::time::Instant::now();
        assert!(
            !retry_after(&would_block, fds[1], &mut waits, false),
            "non-blocking control sends must not retry on WouldBlock"
        );
        assert_eq!(waits, 0);
        assert!(
            start.elapsed() < std::time::Duration::from_millis(25),
            "non-blocking retry_after must return immediately without poll(POLLOUT)"
        );

        // EINTR is still retried in non-blocking mode.
        let eintr = io::Error::from(io::ErrorKind::Interrupted);
        assert!(retry_after(&eintr, fds[1], &mut waits, false));
        assert_eq!(waits, 0);

        close_raw(fds[0]);
        close_raw(fds[1]);

        // Smoke-test send_grouped_nonblocking delivery on loopback.
        let (a, _pa) = UdpBind::open(0).unwrap();
        let (b, pb) = UdpBind::open(0).unwrap();
        let mut to_b = ep(&format!("127.0.0.1:{pb}"));
        assert_eq!(
            a.send_grouped_nonblocking(&[b"ctrl-nb".to_vec()], &[], &mut to_b)
                .unwrap(),
            1
        );
        let mut buf = [0u8; 32];
        let (n, _) = recv_with_retry(&b, IpFamily::V4, &mut buf);
        assert_eq!(&buf[..n], b"ctrl-nb");
    }

    #[test]
    fn sockaddr_to_socket_addr_rejects_short_len() {
        let addr4: SocketAddr = "127.0.0.1:51820".parse().unwrap();
        let (ss4, len4) = sockaddr_from(&addr4);
        // SAFETY: `ss4` is an initialized sockaddr_storage for AF_INET.
        assert_eq!(
            unsafe { sockaddr_to_socket_addr(&ss4, len4).unwrap() },
            addr4
        );
        // SAFETY: `ss4` is initialized; testing short length rejection.
        assert!(unsafe { sockaddr_to_socket_addr(&ss4, 0) }.is_err());
        // SAFETY: `ss4` is initialized; testing short length rejection.
        assert!(unsafe { sockaddr_to_socket_addr(&ss4, len4 - 1) }.is_err());

        let addr6: SocketAddr = "[::1]:51820".parse().unwrap();
        let (ss6, len6) = sockaddr_from(&addr6);
        // SAFETY: `ss6` is an initialized sockaddr_storage for AF_INET6.
        assert_eq!(
            unsafe { sockaddr_to_socket_addr(&ss6, len6).unwrap() },
            addr6
        );
        // SAFETY: `ss6` is initialized; testing short length rejection.
        assert!(unsafe { sockaddr_to_socket_addr(&ss6, len6 - 1) }.is_err());
    }

    #[test]
    fn slot_mut_with_segment_matches_slot_mut_and_segment_size() {
        // Real loopback receive.
        let (a, _a_port) = UdpBind::open(0).unwrap();
        let (b, b_port) = UdpBind::open(0).unwrap();
        let to_b = ep(&format!("127.0.0.1:{b_port}"));
        let payloads = vec![vec![0x5au8; 128]; 4];
        assert_eq!(a.send_batch(&payloads, &to_b).unwrap(), 4);

        let mut batch = RecvBatch::new(RECV_BATCH);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let count = loop {
            match b.recv_batch(IpFamily::V4, &mut batch) {
                Ok(n) if n > 0 => break n,
                Err(err)
                    if err.kind() == io::ErrorKind::WouldBlock
                        && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                other => panic!("unexpected recv_batch result: {other:?}"),
            }
        };
        for i in 0..count {
            let seg = batch.segment_size(i);
            let (expected_bytes, expected_ep) = {
                let (data, ep) = batch.slot_mut(i).expect("slot_mut");
                (data.to_vec(), ep)
            };
            let (got_data, got_ep, got_seg) = batch
                .slot_mut_with_segment(i)
                .expect("slot_mut_with_segment");
            assert_eq!(got_data, expected_bytes.as_slice());
            assert_eq!(got_ep, expected_ep);
            assert_eq!(got_seg, seg);
        }

        // Synthetic slot with UDP_GRO control message.
        let mut synthetic = RecvBatch::new(2);
        let addr: SocketAddr = "192.0.2.42:51820".parse().unwrap();
        let (ss, ss_len) = sockaddr_from(&addr);
        synthetic.addrs[0] = ss;
        synthetic.msgs[0].msg_hdr.msg_namelen = ss_len;
        synthetic.msgs[0].msg_len = 256;
        synthetic.bufs[..256].fill(0x33);

        let mut ctrl = [0u64; CTRL_WORDS];
        let total_ctrl = cmsg::put_cmsg(
            &mut ctrl,
            0,
            libc::SOL_UDP,
            libc::UDP_GRO,
            &128i32.to_ne_bytes(),
        );
        synthetic.ctrl[..CTRL_WORDS].copy_from_slice(&ctrl);
        synthetic.msgs[0].msg_hdr.msg_controllen = total_ctrl as _;

        let exp_seg = synthetic.segment_size(0);
        let (exp_bytes, exp_ep) = {
            let (d, ep) = synthetic.slot_mut(0).unwrap();
            (d.to_vec(), ep)
        };
        let (got_d, got_ep, got_seg) = synthetic.slot_mut_with_segment(0).unwrap();
        assert_eq!(got_d, exp_bytes.as_slice());
        assert_eq!(got_ep, exp_ep);
        assert_eq!(got_seg, exp_seg);
        assert_eq!(got_seg, 128);
        assert!(synthetic.slot_mut_with_segment(99).is_none());
    }
}
