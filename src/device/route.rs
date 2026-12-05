//! Dropping sticky sources that the routes no longer lead through (Go's route
//! listener, `device/sticky_linux.go:27-224`).
//!
//! A peer's datagrams leave from the address and over the interface its own
//! came in on ([`Source`](crate::conn::Source)). Once the routes change, that
//! interface may no longer lead to the peer, and the kernel then still sends
//! out of it, as if the peer were on its link: the datagrams are lost without
//! an error. So the run loop follows the route notifications, and after each
//! batch of them asks the kernel, for every peer with a source, which
//! interface its route now leaves by (`RTM_GETROUTE` for the peer's address
//! from the source, under the device's fwmark, as Go asks). A peer whose
//! route leaves by another one has its source dropped before its next send
//! (`clearSrcOnTx`); where the kernel gives no interface, the source stays,
//! as in Go, and a send it refuses drops it then.
//!
//! Where this differs from Go: IPv6 peers are asked about too (Go asks about
//! IPv4 peers only, and stops at the first IPv6 one, `:147-150`), except at a
//! link-local or otherwise scoped address: a question without the scope would
//! be answered for whichever link the kernel finds first, so such a peer keeps
//! its source until a timer, new sockets or a send the kernel refuses drops
//! it. And each question goes out on a socket of its own and is answered
//! before the loop goes on, where Go sends them on the notification socket
//! and matches the answers by sequence number (`:87-129`).

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::RawFd;

use super::device::Device;
use super::peer::{ClearSrcReason, Peer};
use super::run::{epoll_add, epoll_del_ignore};
use crate::netlink::{self, NLMSG_HDRLEN, RTA_HDRLEN};

/// Maximum number of peers queried per run-loop turn during a netlink route sweep.
pub(super) const ROUTE_SWEEP_BATCH: usize = 64;

/// Bytes read from a route socket at a time: room for the largest message.
const NETLINK_READ_BYTES: usize = 1 << 16;
/// Most reads per [`RouteWatch::read`], so that a flood of route news cannot
/// hold up the run loop; what is left wakes it again.
const ROUTE_READS: usize = 64;
/// Most messages read for one answer, earlier answers skipped.
const ANSWER_READS: usize = 8;

/// Bytes of a `rtmsg`.
const RTMSG_LEN: usize = 12;
/// `NLM_F_REQUEST`.
const NLM_F_REQUEST: u16 = 1;

/// What the kernel answers about a route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RouteAnswer {
    /// It leaves by the interface of this index.
    Via(u32),
    /// No interface named: an error (no route, a source that is not local),
    /// a route without one, or no answer at all.
    Unknown,
}

/// An `RTM_GETROUTE` request, number `seq`, for the route to `dst` from
/// `src` under `mark` (Go's `nlmsg`, `device/sticky_linux.go:151-186`).
/// `None` when the two addresses are not of one family.
fn route_request(seq: u32, dst: IpAddr, src: IpAddr, mark: u32) -> Option<Vec<u8>> {
    let (family, dst, src) = match (dst, src) {
        (IpAddr::V4(dst), IpAddr::V4(src)) => {
            (libc::AF_INET, dst.octets().to_vec(), src.octets().to_vec())
        }
        (IpAddr::V6(dst), IpAddr::V6(src)) => {
            (libc::AF_INET6, dst.octets().to_vec(), src.octets().to_vec())
        }
        _ => return None,
    };
    let bits = (dst.len() * 8) as u8;
    let mark = mark.to_ne_bytes();
    let mut request =
        Vec::with_capacity(NLMSG_HDRLEN + RTMSG_LEN + 3 * RTA_HDRLEN + 2 * dst.len() + 4);
    // `nlmsghdr`: the length, set below, the type, the flags, the number and
    // the port (0, the kernel's).
    request.extend_from_slice(&0u32.to_ne_bytes());
    request.extend_from_slice(&libc::RTM_GETROUTE.to_ne_bytes());
    request.extend_from_slice(&NLM_F_REQUEST.to_ne_bytes());
    request.extend_from_slice(&seq.to_ne_bytes());
    request.extend_from_slice(&0u32.to_ne_bytes());
    // `rtmsg`: the family and the destination and source lengths; tos, table,
    // protocol, scope, type and flags are 0.
    request.extend_from_slice(&[family as u8, bits, bits, 0, 0, 0, 0, 0]);
    request.extend_from_slice(&0u32.to_ne_bytes());
    for (kind, value) in [
        (libc::RTA_DST, &dst[..]),
        (libc::RTA_SRC, &src[..]),
        (libc::RTA_MARK, &mark[..]),
    ] {
        // Every value is a multiple of 4 bytes long, so none needs padding.
        request.extend_from_slice(&((RTA_HDRLEN + value.len()) as u16).to_ne_bytes());
        request.extend_from_slice(&kind.to_ne_bytes());
        request.extend_from_slice(value);
    }
    let len = request.len() as u32;
    request[..4].copy_from_slice(&len.to_ne_bytes());
    Some(request)
}

/// The answer to request `seq` among the netlink messages in `buf`, if it is
/// there: the `RTA_OIF` of its `RTM_NEWROUTE` (Go reads the same,
/// `device/sticky_linux.go:91-102`), or [`RouteAnswer::Unknown`] for an error
/// or a route without one.
fn route_answer(buf: &[u8], seq: u32) -> Option<RouteAnswer> {
    let (kind, _, payload) = netlink::messages(buf).find(|&(_, number, _)| number == seq)?;
    Some(match kind {
        libc::RTM_NEWROUTE => route_oif(payload).map_or(RouteAnswer::Unknown, RouteAnswer::Via),
        _ => RouteAnswer::Unknown,
    })
}

/// The `RTA_OIF` of a route payload, if it has a well-formed one.
fn route_oif(payload: &[u8]) -> Option<u32> {
    let (_, value) =
        netlink::attributes(payload.get(RTMSG_LEN..)?).find(|&(kind, _)| kind == libc::RTA_OIF)?;
    value
        .first_chunk::<4>()
        .map(|value| u32::from_ne_bytes(*value))
}

/// Whether the netlink messages in `buf` tell of a route added or removed
/// (`RTM_NEWROUTE`, `RTM_DELROUTE`; Go's listener wakes on the same,
/// `device/sticky_linux.go:85-86`).
fn routes_changed(buf: &[u8]) -> bool {
    netlink::messages(buf)
        .any(|(kind, _, _)| kind == libc::RTM_NEWROUTE || kind == libc::RTM_DELROUTE)
}

/// The route notifications the run loop follows, and a socket to ask the
/// kernel about routes on.
pub(crate) struct RouteWatch {
    /// Joined to the IPv4 and IPv6 route groups (Go joins the IPv4 one,
    /// `device/sticky_linux.go:214-217`); readable while notifications wait.
    events: RawFd,
    /// Joined to no group, so that only answers to its questions arrive.
    queries: RawFd,
    /// The number of the last question.
    seq: u32,
    buf: Vec<u8>,
}

impl RouteWatch {
    /// Opens both sockets.
    pub(crate) fn open() -> io::Result<RouteWatch> {
        let events = netlink::open((libc::RTMGRP_IPV4_ROUTE | libc::RTMGRP_IPV6_ROUTE) as u32)?;
        let queries = match netlink::open(0) {
            Ok(fd) => fd,
            Err(err) => {
                // SAFETY: opened above and not handed out.
                unsafe { libc::close(events) };
                return Err(err);
            }
        };
        Ok(RouteWatch {
            events,
            queries,
            seq: 0,
            buf: vec![0u8; NETLINK_READ_BYTES],
        })
    }

    /// The notification socket, for `epoll`.
    pub(crate) fn fd(&self) -> RawFd {
        self.events
    }

    /// A watch with no sockets, so that every read fails (test seam).
    #[cfg(test)]
    pub(crate) fn broken() -> RouteWatch {
        RouteWatch {
            events: -1,
            queries: -1,
            seq: 0,
            buf: vec![0u8; 16],
        }
    }

    /// Reads the notifications that wait and tells whether a route was added
    /// or removed, or whether notifications were lost, in which case one may
    /// have been.
    pub(crate) fn read(&mut self) -> io::Result<bool> {
        let mut changed = false;
        let lost = netlink::read(self.events, &mut self.buf, ROUTE_READS, |bytes| {
            changed |= routes_changed(bytes);
        })?;
        Ok(changed || lost)
    }

    /// Asks the kernel which interface the route to `dst` from `src` under
    /// `mark` leaves by.
    pub(crate) fn route_via(&mut self, dst: IpAddr, src: IpAddr, mark: u32) -> RouteAnswer {
        self.seq = self.seq.wrapping_add(1);
        let Some(request) = route_request(self.seq, dst, src, mark) else {
            return RouteAnswer::Unknown;
        };
        // SAFETY: the socket is open; request is valid for reads of its
        // length. An unconnected netlink socket sends to the kernel.
        if unsafe { libc::send(self.queries, request.as_ptr().cast(), request.len(), 0) } < 0 {
            return RouteAnswer::Unknown;
        }
        // The kernel answers a route question before the send returns, so
        // the answer waits already; one to an earlier question that went
        // unread is skipped.
        let seq = self.seq;
        let mut answer = None;
        let read = netlink::read(self.queries, &mut self.buf, ANSWER_READS, |bytes| {
            answer = answer.or_else(|| route_answer(bytes, seq));
        });
        match (read, answer) {
            (Ok(_), Some(answer)) => answer,
            _ => RouteAnswer::Unknown,
        }
    }
}

impl Drop for RouteWatch {
    fn drop(&mut self) {
        // SAFETY: both sockets belong to this watch and are closed only here.
        unsafe {
            if self.events >= 0 {
                libc::close(self.events);
            }
            if self.queries >= 0 {
                libc::close(self.queries);
            }
        }
    }
}

impl Device {
    /// Starts following route changes, while the loop runs. A watch that
    /// does not start is logged once at `ERROR` and done without: sources
    /// then stay until a timer, a new fwmark or a send the kernel refuses
    /// drops them. (Go starts its listener with the sockets and, on the same
    /// kind of failure, refuses to come up instead: `BindUpdate` logs
    /// `Unable to update bind` and returns the error, `device.go:214`,
    /// `:550-555`; here it is safer for the router to keep the tunnel with
    /// stale sources than to refuse it over a route socket.)
    pub(super) fn start_route_watch(&mut self) {
        let poll_fd = self.poll_fd;
        let watch = RouteWatch::open().and_then(|watch| {
            epoll_add(poll_fd, watch.fd())?;
            Ok(watch)
        });
        match watch {
            Ok(watch) => self.route_watch = Some(watch),
            Err(err) => self
                .logger
                .errorf(format_args!("Failed to start the route watch: {err}")),
        }
    }

    /// Starts the watch again with new sockets, if it is gone while the loop
    /// runs, as Go opens its listener in every `BindUpdate`
    /// (`device.go:550-555`).
    pub(super) fn reopen_route_watch(&mut self) {
        if self.route_watch.is_none() && self.poll_fd >= 0 {
            self.start_route_watch();
        }
    }

    /// Stops the watch, if one runs.
    pub(super) fn stop_route_watch(&mut self) {
        self.route_sweep_pending.clear();
        if let Some(watch) = self.route_watch.take() {
            epoll_del_ignore(self.poll_fd, watch.fd());
        }
    }

    /// Takes in what the watch has: after route news, the sources whose
    /// routes now leave elsewhere are dropped in bounded cursor batches of
    /// [`ROUTE_SWEEP_BATCH`] peers per loop turn. A socket that fails in any
    /// other way is logged once at `ERROR` and given up, as a
    /// level-triggered `epoll` would keep waking on it; sources then stay
    /// until a timer, a new fwmark or a refused send drops them, as if the
    /// watch had never started. `ENOBUFS` is not this failure: `read` folds
    /// it into route news instead of returning it (every peer is then asked
    /// about, since which routes changed is no longer known), so a lossy
    /// socket goes on working, unlogged here.
    pub(super) fn service_route_watch(&mut self) {
        let Some(mut watch) = self.route_watch.take() else {
            return;
        };
        match watch.read() {
            Ok(changed) => {
                self.route_watch = Some(watch);
                if changed {
                    self.enqueue_route_sweep();
                    self.advance_route_sweep(ROUTE_SWEEP_BATCH);
                }
            }
            Err(err) => {
                self.logger.errorf(format_args!(
                    "Failed to receive netlink message, no longer following routes: {err}"
                ));
                self.route_sweep_pending.clear();
                epoll_del_ignore(self.poll_fd, watch.fd());
            }
        }
    }

    /// Queues every peer that currently carries a sticky interface source for
    /// route verification, replacing any earlier unfinished queue so repeated
    /// route notifications coalesce instead of duplicating work.
    pub(super) fn enqueue_route_sweep(&mut self) {
        self.route_sweep_pending.clear();
        for (&key, peer) in &self.peers {
            if peer_sticky_route_target(peer).is_some() {
                self.route_sweep_pending.push_back(key);
            }
        }
    }

    /// Checks up to `budget` pending sticky-source peers against the live
    /// route watch.
    pub(super) fn advance_route_sweep(&mut self, budget: usize) {
        let Some(mut watch) = self.route_watch.take() else {
            self.route_sweep_pending.clear();
            return;
        };
        self.advance_route_sweep_with(budget, |dst, src, mark| watch.route_via(dst, src, mark));
        self.route_watch = Some(watch);
    }

    /// Checks up to `budget` pending sticky-source peers using `route_via` and
    /// returns how many netlink queries were performed.
    pub(super) fn advance_route_sweep_with(
        &mut self,
        budget: usize,
        mut route_via: impl FnMut(IpAddr, IpAddr, u32) -> RouteAnswer,
    ) -> usize {
        let mark = self.ipc_fwmark();
        let mut checked = 0usize;
        while checked < budget {
            let Some(key) = self.route_sweep_pending.pop_front() else {
                break;
            };
            let Some(peer) = self.peers.get(&key) else {
                continue;
            };
            let Some((dst, src, expected_ifindex)) = peer_sticky_route_target(peer) else {
                continue;
            };
            checked += 1;
            if let RouteAnswer::Via(ifindex) = route_via(dst, src, mark) {
                if ifindex != expected_ifindex {
                    peer.mark_endpoint_src_for_clearing(ClearSrcReason::RouteChanged);
                }
            }
        }
        checked
    }

    /// Marks for clearing the source of every peer whose route, as
    /// `route_via` tells it, now leaves by another interface than the one the
    /// source names (Go's answer handling, `device/sticky_linux.go:101-124`).
    #[cfg(test)]
    fn drop_sources_routed_elsewhere(
        &self,
        mut route_via: impl FnMut(IpAddr, IpAddr, u32) -> RouteAnswer,
    ) {
        let mark = self.ipc_fwmark();
        for peer in self.peers.values() {
            let Some((dst, src, expected_ifindex)) = peer_sticky_route_target(peer) else {
                continue;
            };
            if let RouteAnswer::Via(ifindex) = route_via(dst, src, mark) {
                if ifindex != expected_ifindex {
                    peer.mark_endpoint_src_for_clearing(ClearSrcReason::RouteChanged);
                }
            }
        }
    }
}

fn peer_sticky_route_target(peer: &Peer) -> Option<(IpAddr, IpAddr, u32)> {
    let endpoint = peer.endpoint()?;
    // Go asks only about a source with an interface (`:147`).
    let source = endpoint.src().filter(|source| source.ifindex() != 0)?;
    let dst = endpoint.to_socket_addr();
    if let SocketAddr::V6(dst) = dst {
        if dst.scope_id() != 0 || dst.ip().is_unicast_link_local() {
            return None;
        }
    }
    Some((dst.ip(), source.addr(), source.ifindex()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conn::{Endpoint, Source};
    use crate::crypto::PublicKey;
    use crate::device::device::{log_capture, LogLevel, Logger};
    use crate::test_util::{if_index, ip, loopback_index, wait_until};
    use std::time::Duration;

    /// How long a privileged test waits for the kernel's notifications.
    const NEWS: Duration = Duration::from_secs(2);

    /// H2: a watch that cannot join the run loop's `epoll` (here, no loop is
    /// running: `poll_fd` stays -1) is logged once at `ERROR` and left out,
    /// exactly as Go logs `Unable to update bind` and refuses to come up on
    /// the same kind of failure (`device.go:214`, `:550-555`) — except this
    /// daemon keeps running without route following: a source then stays
    /// until a timer, a new fwmark or a send the kernel refuses drops it.
    #[test]
    fn a_watch_that_fails_to_start_is_logged_once() {
        let mut device = Device::new(None, None, Logger::verbose());
        let lines = log_capture::capture(|| device.start_route_watch());
        assert!(device.route_watch.is_none());
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0].0, LogLevel::Error);
        assert!(
            lines[0].1.starts_with("Failed to start the route watch: "),
            "{lines:?}"
        );
    }

    /// H2: a route socket that fails while the loop runs is logged once at
    /// `ERROR` and given up, as a level-triggered `epoll` would keep waking
    /// on it otherwise (mirroring [`super::super::link`]'s watch). `ENOBUFS`
    /// is not this failure: `RouteWatch::read` folds it into `Ok(true)` (see
    /// [`RouteWatch::read`]), so a lossy socket is treated as route news, not
    /// logged here, and goes on working.
    #[test]
    fn a_running_watch_that_fails_is_logged_once() {
        let mut device = Device::new(None, None, Logger::verbose());
        device.route_watch = Some(RouteWatch::broken());
        let lines = log_capture::capture(|| device.service_route_watch());
        assert!(device.route_watch.is_none(), "the watch was dropped");
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0].0, LogLevel::Error);
        let expected = "Failed to receive netlink message, no longer following routes: ";
        assert!(lines[0].1.starts_with(expected), "{lines:?}");
    }

    /// The kernel's own answers, with no privilege: the routes from
    /// 127.0.0.2 to 127.0.0.1 and from ::1 to ::1 leave by the loopback; a
    /// source that is not local gets an error, and one of the other family is
    /// not asked about, neither naming an interface.
    #[test]
    fn the_kernel_answers_a_route_question() {
        let lo = loopback_index();
        let mut watch = RouteWatch::open().unwrap();
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        assert_eq!(
            watch.route_via(ip("127.0.0.1"), ip("127.0.0.2"), 0),
            RouteAnswer::Via(lo)
        );
        assert_eq!(
            watch.route_via(ip("::1"), ip("::1"), 0),
            RouteAnswer::Via(lo)
        );
        assert_eq!(
            watch.route_via(ip("127.0.0.1"), ip("192.0.2.1"), 0),
            RouteAnswer::Unknown
        );
        assert_eq!(
            watch.route_via(ip("127.0.0.1"), ip("::1"), 0),
            RouteAnswer::Unknown
        );
        assert_eq!(
            watch.route_via(ip("127.0.0.1"), ip("127.0.0.2"), 7),
            RouteAnswer::Via(lo),
            "again"
        );
    }

    /// After route news every peer with a source is asked about, under the
    /// device's fwmark: one whose route now leaves by another interface has
    /// its source dropped before its next send; one whose route stays, or
    /// about which the kernel names no interface, keeps it; a peer without a
    /// source, or with one on no interface, is not asked about.
    #[test]
    fn sources_routed_elsewhere_are_marked() {
        let mut device = Device::new(None, None, Logger::new());
        device.ipc_set_fwmark(0x2a).unwrap();
        let mut keys = Vec::new();
        for (i, ifindex) in [
            (1u8, Some(2u32)),
            (2, Some(2)),
            (3, Some(2)),
            (4, None),
            (5, Some(0)),
        ] {
            let key = PublicKey::from_bytes([i; 32]);
            device.new_peer(key).unwrap();
            let mut endpoint = Endpoint::parse(&format!("192.0.2.{i}:51820")).unwrap();
            if let Some(ifindex) = ifindex {
                endpoint.set_src(Source::new("10.0.0.2".parse().unwrap(), ifindex));
            }
            device.lookup_peer(&key).unwrap().set_endpoint(endpoint);
            keys.push(key);
        }
        // A link-local destination is not asked about: a question with no
        // scope would be answered for whichever link the kernel finds first.
        let key = PublicKey::from_bytes([6u8; 32]);
        device.new_peer(key).unwrap();
        let mut endpoint = Endpoint::parse("[fe80::6]:51820").unwrap();
        endpoint.set_src(Source::new("fe80::2".parse().unwrap(), 2));
        device.lookup_peer(&key).unwrap().set_endpoint(endpoint);
        keys.push(key);
        let mut asked = Vec::new();
        device.drop_sources_routed_elsewhere(|dst, src, mark| {
            asked.push((dst.to_string(), src.to_string(), mark));
            match dst.to_string().as_str() {
                "192.0.2.1" => RouteAnswer::Via(2),
                "192.0.2.2" => RouteAnswer::Via(3),
                _ => RouteAnswer::Unknown,
            }
        });
        asked.sort();
        let expected: Vec<(String, String, u32)> = (1..=3)
            .map(|i| (format!("192.0.2.{i}"), "10.0.0.2".to_string(), 0x2a))
            .collect();
        assert_eq!(asked, expected);
        let marked: Vec<bool> = keys
            .iter()
            .map(|key| device.lookup_peer(key).unwrap().clear_src_on_tx())
            .collect();
        assert_eq!(marked, [false, true, false, false, false, false]);
    }

    /// With the kernel's own notifications and answers: route news is heard
    /// for IPv4 and IPv6; a route added elsewhere leaves a peer's source
    /// alone, while its own route moving to another interface drops it, and
    /// the watch the run loop services does the same. Needs `CAP_NET_ADMIN`
    /// in a network namespace of its own: `sudo -n unshare -n <test binary>
    /// --ignored --exact device::route::tests::a_route_moving_away_drops_the_source`.
    #[test]
    #[ignore = "requires CAP_NET_ADMIN (run under: unshare -Urn --map-root-user)"]
    fn a_route_moving_away_drops_the_source() {
        ip("link set lo up");
        ip("link add awgrt0 type dummy");
        ip("link add awgrt1 type dummy");
        ip("addr add 10.78.0.1/24 dev awgrt0");
        ip("addr add 10.79.0.1/24 dev awgrt1");
        ip("link set awgrt0 up");
        ip("link set awgrt1 up");
        ip("route add 192.0.2.0/24 dev awgrt0");

        let mut device = Device::new(None, None, Logger::new());
        let key = PublicKey::from_bytes([1u8; 32]);
        device.new_peer(key).unwrap();
        let peer = std::sync::Arc::clone(device.peers.get(&key).unwrap());
        let mut endpoint = Endpoint::parse("192.0.2.1:51820").unwrap();
        endpoint.set_src(Source::new(
            "10.78.0.1".parse().unwrap(),
            if_index("awgrt0"),
        ));
        peer.set_endpoint(endpoint.clone());

        let mut watch = RouteWatch::open().unwrap();
        ip("-6 route add 2001:db8:1::/64 dev awgrt1");
        assert!(
            wait_until(|| watch.read().unwrap(), NEWS),
            "IPv6 route news"
        );
        ip("route add 198.51.100.0/24 dev awgrt1");
        assert!(
            wait_until(|| watch.read().unwrap(), NEWS),
            "IPv4 route news"
        );
        device.drop_sources_routed_elsewhere(|dst, src, mark| watch.route_via(dst, src, mark));
        assert!(
            !peer.clear_src_on_tx(),
            "the peer's route still leaves by awgrt0"
        );

        ip("route replace 192.0.2.0/24 dev awgrt1");
        assert!(
            wait_until(|| watch.read().unwrap(), NEWS),
            "the move is news"
        );
        device.drop_sources_routed_elsewhere(|dst, src, mark| watch.route_via(dst, src, mark));
        assert!(peer.clear_src_on_tx(), "the peer's route moved to awgrt1");

        // The same through the run loop's servicing: any route news brings
        // the question, and the answer, awgrt1, drops the source again.
        peer.set_endpoint(endpoint);
        device.route_watch = Some(watch);
        ip("route add 203.0.113.0/24 dev awgrt0");
        let serviced = || {
            device.service_route_watch();
            peer.clear_src_on_tx()
        };
        assert!(wait_until(serviced, NEWS));
        assert!(device.route_watch.is_some(), "the watch goes on");
    }

    /// One netlink message: the header, of `kind` and number `seq`, then
    /// `payload`, padded to 4 bytes.
    fn netlink_message(kind: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
        let len = NLMSG_HDRLEN + payload.len();
        let mut message = Vec::new();
        message.extend_from_slice(&(len as u32).to_ne_bytes());
        message.extend_from_slice(&kind.to_ne_bytes());
        message.extend_from_slice(&0u16.to_ne_bytes());
        message.extend_from_slice(&seq.to_ne_bytes());
        message.extend_from_slice(&0u32.to_ne_bytes());
        message.extend_from_slice(payload);
        message.resize(len.div_ceil(4) * 4, 0);
        message
    }

    /// A route payload: an IPv4 `rtmsg`, then `attrs` as (type, value).
    fn route_payload(attrs: &[(u16, &[u8])]) -> Vec<u8> {
        let mut payload = vec![libc::AF_INET as u8, 32, 0, 0, 254, 2, 0, 1, 0, 0, 0, 0];
        for (kind, value) in attrs {
            payload.extend_from_slice(&((RTA_HDRLEN + value.len()) as u16).to_ne_bytes());
            payload.extend_from_slice(&kind.to_ne_bytes());
            payload.extend_from_slice(value);
            payload.resize(payload.len().div_ceil(4) * 4, 0);
        }
        payload
    }

    /// Go's request, byte for byte: header, `rtmsg` with full-length
    /// destination and source, then `RTA_DST`, `RTA_SRC` and `RTA_MARK`; for
    /// IPv6 the same with 16-byte addresses.
    #[test]
    fn a_route_request_is_gos_rtm_getroute() {
        let request = route_request(
            7,
            "192.0.2.1".parse().unwrap(),
            "10.0.0.2".parse().unwrap(),
            0x2a,
        )
        .unwrap();
        let mut expected = Vec::new();
        expected.extend_from_slice(&52u32.to_ne_bytes());
        expected.extend_from_slice(&libc::RTM_GETROUTE.to_ne_bytes());
        expected.extend_from_slice(&NLM_F_REQUEST.to_ne_bytes());
        expected.extend_from_slice(&7u32.to_ne_bytes());
        expected.extend_from_slice(&0u32.to_ne_bytes());
        expected.extend_from_slice(&[libc::AF_INET as u8, 32, 32, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        for (kind, value) in [
            (libc::RTA_DST, &[192u8, 0, 2, 1][..]),
            (libc::RTA_SRC, &[10, 0, 0, 2][..]),
            (libc::RTA_MARK, &0x2au32.to_ne_bytes()[..]),
        ] {
            expected.extend_from_slice(&8u16.to_ne_bytes());
            expected.extend_from_slice(&kind.to_ne_bytes());
            expected.extend_from_slice(value);
        }
        assert_eq!(request, expected);

        let request = route_request(
            8,
            "2001:db8::1".parse().unwrap(),
            "fd00::2".parse().unwrap(),
            0,
        )
        .unwrap();
        assert_eq!(request.len(), 76);
        assert_eq!(&request[..4], &76u32.to_ne_bytes());
        assert_eq!(&request[16..19], &[libc::AF_INET6 as u8, 128, 128]);
        assert_eq!(&request[28..32], &[20, 0, libc::RTA_DST as u8, 0]);
        assert_eq!(
            &request[32..48],
            &"2001:db8::1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets()
        );
        assert_eq!(&request[48..52], &[20, 0, libc::RTA_SRC as u8, 0]);
        assert_eq!(
            &request[52..68],
            &"fd00::2".parse::<std::net::Ipv6Addr>().unwrap().octets()
        );
        assert_eq!(&request[68..72], &[8, 0, libc::RTA_MARK as u8, 0]);

        assert_eq!(
            route_request(
                9,
                "192.0.2.1".parse().unwrap(),
                "fd00::2".parse().unwrap(),
                0
            ),
            None
        );
    }

    /// The answer is the `RTA_OIF` of the `RTM_NEWROUTE` that bears the
    /// request's number, wherever it sits among the attributes and whatever
    /// messages come before it; an error, a route without an interface or a
    /// malformed attribute names none; and a buffer without the number holds
    /// no answer at all.
    #[test]
    fn a_route_answer_names_the_interface() {
        let oif = 5u32.to_ne_bytes();
        let table = 254u32.to_ne_bytes();
        let dst = [192u8, 0, 2, 1];
        let route = route_payload(&[
            (libc::RTA_TABLE, &table),
            (libc::RTA_DST, &dst),
            (libc::RTA_OIF, &oif),
        ]);
        let answer = netlink_message(libc::RTM_NEWROUTE, 7, &route);
        assert_eq!(route_answer(&answer, 7), Some(RouteAnswer::Via(5)));
        assert_eq!(
            route_answer(&answer, 8),
            None,
            "an answer to another request"
        );

        let stale = netlink_message(
            libc::RTM_NEWROUTE,
            6,
            &route_payload(&[(libc::RTA_OIF, &9u32.to_ne_bytes())]),
        );
        assert_eq!(
            route_answer(&[stale.clone(), answer.clone()].concat(), 7),
            Some(RouteAnswer::Via(5))
        );

        let error = netlink_message(
            2,
            7,
            &[&(-libc::ENETUNREACH).to_ne_bytes()[..], &answer[..16]].concat(),
        );
        assert_eq!(route_answer(&error, 7), Some(RouteAnswer::Unknown));
        let without = netlink_message(
            libc::RTM_NEWROUTE,
            7,
            &route_payload(&[(libc::RTA_DST, &dst)]),
        );
        assert_eq!(route_answer(&without, 7), Some(RouteAnswer::Unknown));
        let mut broken = route_payload(&[(libc::RTA_OIF, &oif)]);
        broken[RTMSG_LEN..RTMSG_LEN + 2].copy_from_slice(&40u16.to_ne_bytes());
        assert_eq!(
            route_answer(&netlink_message(libc::RTM_NEWROUTE, 7, &broken), 7),
            Some(RouteAnswer::Unknown)
        );
        let short_oif = route_payload(&[(libc::RTA_OIF, &oif[..2])]);
        assert_eq!(
            route_answer(&netlink_message(libc::RTM_NEWROUTE, 7, &short_oif), 7),
            Some(RouteAnswer::Unknown)
        );

        assert_eq!(
            route_answer(&answer[..answer.len() - 1], 7),
            None,
            "cut short"
        );
        assert_eq!(route_answer(&[], 7), None);
    }

    /// A route added or removed is news; a link, an address or a malformed
    /// message is not.
    #[test]
    fn route_notifications_are_told_from_other_news() {
        let route = route_payload(&[(libc::RTA_OIF, &5u32.to_ne_bytes())]);
        let added = netlink_message(libc::RTM_NEWROUTE, 0, &route);
        let removed = netlink_message(libc::RTM_DELROUTE, 0, &route);
        let link = netlink_message(libc::RTM_NEWLINK, 0, &[0u8; 16]);
        let address = netlink_message(libc::RTM_NEWADDR, 0, &[0u8; 8]);
        assert!(routes_changed(&added));
        assert!(routes_changed(&removed));
        assert!(!routes_changed(&link));
        assert!(!routes_changed(&address));
        assert!(routes_changed(
            &[link.clone(), address.clone(), removed.clone()].concat()
        ));
        assert!(!routes_changed(&added[..added.len() - 1]), "cut short");
        assert!(!routes_changed(&[]));
    }

    #[test]
    fn route_sweep_is_bounded_coalesced_and_resilient_to_peer_removal() {
        let mut device = Device::new(None, None, Logger::new());
        let mut keys = Vec::with_capacity(200);
        for i in 0..200u16 {
            let mut raw = [0u8; 32];
            raw[..2].copy_from_slice(&i.to_le_bytes());
            let key = PublicKey::from_bytes(raw);
            device.new_peer(key).unwrap();
            let mut endpoint =
                Endpoint::parse(&format!("192.0.2.{}:51820", (i % 250) + 1)).unwrap();
            endpoint.set_src(Source::new("10.0.0.2".parse().unwrap(), 2));
            device.lookup_peer(&key).unwrap().set_endpoint(endpoint);
            keys.push(key);
        }

        // Duplicate route news coalesces instead of duplicating the 200 keys.
        device.enqueue_route_sweep();
        assert_eq!(device.route_sweep_pending.len(), 200);
        device.enqueue_route_sweep();
        assert_eq!(device.route_sweep_pending.len(), 200);

        // First batch processes at most ROUTE_SWEEP_BATCH (64) peers.
        let mut seen = Vec::new();
        let checked = device.advance_route_sweep_with(ROUTE_SWEEP_BATCH, |dst, _src, _mark| {
            seen.push(dst);
            RouteAnswer::Via(3)
        });
        assert_eq!(checked, ROUTE_SWEEP_BATCH);
        assert_eq!(device.route_sweep_pending.len(), 200 - ROUTE_SWEEP_BATCH);

        // Removing a pending peer mid-sweep skips it cleanly without crashing.
        let removed_key = device.route_sweep_pending[0];
        assert!(device.remove_peer(&removed_key));

        let mut total_checked = checked;
        while !device.route_sweep_pending.is_empty() {
            let n = device.advance_route_sweep_with(ROUTE_SWEEP_BATCH, |_dst, _src, _mark| {
                RouteAnswer::Via(3)
            });
            assert!(n <= ROUTE_SWEEP_BATCH);
            total_checked += n;
        }
        assert_eq!(total_checked, 199);
        for key in keys {
            if key == removed_key {
                assert!(device.lookup_peer(&key).is_none());
            } else {
                assert!(device.lookup_peer(&key).unwrap().clear_src_on_tx());
            }
        }
    }
}
