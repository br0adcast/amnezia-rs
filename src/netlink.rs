//! The little of route netlink (`linux/netlink.h`, `linux/rtnetlink.h`) that
//! the device reads: opening a route socket, draining it, and walking the
//! messages and attributes a read returns. The TUN's link watch (`tun.rs`)
//! and the route watch (`device/route.rs`) share it.

use std::io;
use std::os::fd::RawFd;

/// Length of `struct nlmsghdr`, which starts every netlink message.
pub(crate) const NLMSG_HDRLEN: usize = std::mem::size_of::<libc::nlmsghdr>();
/// Length of `struct rtattr`, the header of each attribute.
pub(crate) const RTA_HDRLEN: usize = std::mem::size_of::<libc::rtattr>();

/// Messages and attributes both start on 4-byte boundaries (`NLMSG_ALIGN`,
/// `RTA_ALIGN`).
pub(crate) fn align(len: usize) -> usize {
    (len + 3) & !3
}

/// Opens a non-blocking route socket joined to the multicast `groups`
/// (`RTMGRP_*`; 0 for none, for a socket that only asks). The socket is
/// closed again if it cannot join them.
pub(crate) fn open(groups: u32) -> io::Result<RawFd> {
    // SAFETY: plain socket creation.
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        let err = io::Error::last_os_error();
        return Err(io::Error::new(
            err.kind(),
            format!("socket(AF_NETLINK, NETLINK_ROUTE): {err}"),
        ));
    }
    // SAFETY: all zeroes is a valid `sockaddr_nl`.
    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    addr.nl_groups = groups;
    // SAFETY: fd is an open netlink socket; addr is a valid `sockaddr_nl` of
    // the length passed.
    let rc = unsafe {
        libc::bind(
            fd,
            &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        let err = io::Error::last_os_error();
        // SAFETY: opened above and not handed out.
        unsafe { libc::close(fd) };
        return Err(io::Error::new(
            err.kind(),
            format!("bind(NETLINK_ROUTE, groups {groups:#x}): {err}"),
        ));
    }
    Ok(fd)
}

/// Reads what waits on the route socket `fd` into `buf`, at most `reads`
/// times, so that a flood of messages cannot hold up the caller (what is left
/// wakes it again), and hands each read's bytes to `each`. Returns whether
/// messages were dropped on a full socket buffer (`ENOBUFS`), after which the
/// socket goes on working; any error but that, `EAGAIN` and `EINTR` is
/// returned.
pub(crate) fn read(
    fd: RawFd,
    buf: &mut [u8],
    reads: usize,
    mut each: impl FnMut(&[u8]),
) -> io::Result<bool> {
    let mut lost = false;
    for _ in 0..reads {
        // SAFETY: fd is a socket; buf is valid for writes of its length.
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n < 0 {
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EAGAIN) => break,
                Some(libc::EINTR) => continue,
                Some(libc::ENOBUFS) => {
                    lost = true;
                    continue;
                }
                _ => return Err(err),
            }
        }
        each(&buf[..n as usize]);
    }
    Ok(lost)
}

/// The whole messages in `buf`, as (type, sequence number, payload); one
/// whose length is shorter than its header or runs past `buf` ends them.
pub(crate) fn messages(buf: &[u8]) -> impl Iterator<Item = (u16, u32, &[u8])> + '_ {
    let mut rest = buf;
    std::iter::from_fn(move || {
        let header = rest.get(..NLMSG_HDRLEN)?;
        let len = u32::from_ne_bytes(header[0..4].try_into().unwrap()) as usize;
        if len < NLMSG_HDRLEN || len > rest.len() {
            return None;
        }
        let kind = u16::from_ne_bytes(header[4..6].try_into().unwrap());
        let seq = u32::from_ne_bytes(header[8..12].try_into().unwrap());
        let payload = &rest[NLMSG_HDRLEN..len];
        rest = &rest[align(len).min(rest.len())..];
        Some((kind, seq, payload))
    })
}

/// The attributes in `buf`, what follows a payload's fixed header, as (type,
/// value); one whose length is shorter than its header or runs past `buf`
/// ends them.
pub(crate) fn attributes(buf: &[u8]) -> impl Iterator<Item = (u16, &[u8])> + '_ {
    let mut rest = buf;
    std::iter::from_fn(move || {
        let header = rest.get(..RTA_HDRLEN)?;
        let len = u16::from_ne_bytes([header[0], header[1]]) as usize;
        if len < RTA_HDRLEN || len > rest.len() {
            return None;
        }
        let kind = u16::from_ne_bytes([header[2], header[3]]);
        let value = &rest[RTA_HDRLEN..len];
        rest = &rest[align(len).min(rest.len())..];
        Some((kind, value))
    })
}
