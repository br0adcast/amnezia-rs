//! Minimal Linux TUN device wrapper.
//!
//! Wraps `/dev/net/tun` with `IFF_TUN | IFF_NO_PI` (`Tun::create`) or
//! `IFF_TUN | IFF_NO_PI | IFF_VNET_HDR` (`Tun::create_vnet` for GSO/GRO
//! virtio-net headers via `read_vnet`/`write_vnet`).
//!
//! Ported from `third_party/amneziawg-go/tun/tun_linux.go`:
//! - `CreateTUN` (open, `TUNSETIFF`, nonblocking) at lines 551-582
//! - `Name` via `TUNGETIFF` at lines 302-333
//! - `setMTU` / `MTU` via `SIOCSIFMTU` / `SIOCGIFMTU` at lines 231-300
//! - `Close` at lines 482-499
//! - the route socket of `createNetlinkSocket` / `routineNetlinkListener`
//!   (link notifications) at lines 110-196, as `LinkWatch`
//!
//! The `ifreq` layout matches the proven spike in
//! `examples/hello_tun.rs`: name[16] at offset 0 and the 24-byte
//! kernel union at offset 16, for a 40-byte total on x86_64.

use std::io;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicU32, Ordering};

/// `IFNAMSIZ` from `linux/if.h`.
const IFNAMSIZ: usize = 16;

/// Path to the TUN clone device, NUL-terminated for `libc::open`.
const TUN_PATH: &[u8] = b"/dev/net/tun\0";
const TUN_PATH_STR: &str = "/dev/net/tun";

/// Length of `struct virtio_net_hdr` (`linux/virtio_net.h`): flags, gso_type,
/// hdr_len, gso_size, csum_start, csum_offset. The kernel default for a TUN
/// opened with `IFF_VNET_HDR`; [`Tun::create_vnet`] asserts it explicitly.
pub const VNET_HDR_LEN: usize = 10;

/// `virtio_net_hdr.gso_type` values used here (`linux/virtio_net.h`).
pub const VIRTIO_NET_HDR_GSO_NONE: u8 = 0;
/// Segment as IPv4 TCP.
pub const VIRTIO_NET_HDR_GSO_TCPV4: u8 = 1;
/// Segment as IPv6 TCP.
pub const VIRTIO_NET_HDR_GSO_TCPV6: u8 = 4;

/// `virtio_net_hdr.flags`: the checksum is not computed; finish it using
/// `csum_start` / `csum_offset`.
pub const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 1;

/// `TUNSETVNETHDRSZ` from `linux/if_tun.h` (`_IOW('T', 216, int)`).
const TUNSETVNETHDRSZ: libc::c_ulong = 0x400454d8;

/// `TUNSETOFFLOAD` from `linux/if_tun.h` (`_IOW('T', 208, unsigned int)`).
const TUNSETOFFLOAD: libc::c_ulong = 0x400454d0;

/// Offloads requested from the kernel: hand over segmented TCP and unfinished
/// checksums instead of cutting every packet up first.
const TUN_F_CSUM: libc::c_uint = 0x01;
const TUN_F_TSO4: libc::c_uint = 0x02;
const TUN_F_TSO6: libc::c_uint = 0x04;

/// `SIOCSIFMTU` / `SIOCGIFMTU` from `linux/sockios.h` (not exported by the
/// `libc` crate on Linux). Verified against the header:
/// `#define SIOCGIFMTU 0x8921`, `#define SIOCSIFMTU 0x8922`.
const SIOCGIFMTU: libc::c_ulong = 0x8921;
const SIOCSIFMTU: libc::c_ulong = 0x8922;

/// `linux/if.h` `struct ifreq`.
///
/// `libc` does not expose `ifreq` on Linux, so we define it. The kernel union
/// is dominated by `struct ifmap` (24 bytes on x86_64), so the whole struct is
/// `16 + 24 = 40` bytes. The kernel copies all 40 bytes on `TUNSETIFF`,
/// `TUNGETIFF` and the MTU ioctls.
#[repr(C)]
#[derive(Clone, Copy)]
union IfrIfru {
    flags: libc::c_short,
    mtu: libc::c_int,
    _pad: [u64; 3],
}

#[repr(C)]
struct Ifreq {
    ifr_name: [libc::c_char; IFNAMSIZ],
    ifr_ifru: IfrIfru,
}

// Guard against under-sizing, which would let the kernel read/write past our
// object on every ioctl.
const _: () = assert!(core::mem::size_of::<Ifreq>() == 40);

impl Ifreq {
    /// Build a zeroed `ifreq` with `name` copied into `ifr_name`.
    ///
    /// Rejects names that do not fit in `IFNAMSIZ` (including NUL) and names
    /// containing an interior NUL.
    fn new(name: &str) -> io::Result<Ifreq> {
        let bytes = name.as_bytes();
        if bytes.len() >= IFNAMSIZ {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "interface name {name:?} is {} bytes; interface names must be at most {} bytes",
                    bytes.len(),
                    IFNAMSIZ - 1
                ),
            ));
        }
        if bytes.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "interface name contains a NUL byte",
            ));
        }

        let mut ifr = Ifreq {
            ifr_name: [0; IFNAMSIZ],
            ifr_ifru: IfrIfru { _pad: [0; 3] },
        };
        for (slot, byte) in ifr.ifr_name.iter_mut().zip(bytes) {
            *slot = *byte as libc::c_char;
        }
        Ok(ifr)
    }

    /// The NUL-terminated `ifr_name` as a `String`.
    fn name(&self) -> String {
        let bytes = self.ifr_name.map(|b| b as u8);
        match std::ffi::CStr::from_bytes_until_nul(&bytes) {
            Ok(cstr) => cstr.to_string_lossy().into_owned(),
            Err(_) => String::from_utf8_lossy(&bytes).into_owned(),
        }
    }
}

/// A Linux TUN device (`IFF_TUN | IFF_NO_PI`, raw L3 packets).
///
/// The device is destroyed by the kernel when the last file descriptor for it
/// is closed, so `Drop` closes the fd exactly once.
#[derive(Debug)]
pub struct Tun {
    fd: RawFd,
    name: String,
    /// The MTU the data path pads to (Go's `device.tun.mtu`): read back from
    /// the kernel when the device is opened, then kept current by the device
    /// as the kernel reports changes. Atomic, so that the data threads sharing
    /// this handle read it without a lock.
    mtu: AtomicU32,
    /// Whether every read and write carries a `virtio_net_hdr` prefix.
    vnet_hdr: bool,
}

impl Tun {
    /// Create a new `IFF_TUN | IFF_NO_PI` interface called `name` with `mtu`.
    ///
    /// `name` must be at most 15 bytes (and NUL-free); validation happens
    /// before `/dev/net/tun` is touched, so a bad name fails without
    /// privileges. A non-zero `mtu` is applied via `SIOCSIFMTU` and then read
    /// back from the kernel via `SIOCGIFMTU`; an `mtu` of `0` leaves the
    /// kernel MTU unchanged. `mtu()` starts out as the kernel value.
    pub fn create(name: &str, mtu: u32) -> io::Result<Tun> {
        Tun::create_inner(name, mtu, false)
    }

    /// Create the interface with `IFF_VNET_HDR` and ask for segmentation
    /// offload in both directions.
    ///
    /// Writes may then carry a segmentation request, and reads may return a
    /// whole run of TCP segments in one buffer. Whether reads ever do depends
    /// on whatever feeds the interface: the kernel only forwards a segmented
    /// skb if one arrived that way.
    pub fn create_vnet(name: &str, mtu: u32) -> io::Result<Tun> {
        Tun::create_inner(name, mtu, true)
    }

    fn create_inner(name: &str, mtu: u32, vnet_hdr: bool) -> io::Result<Tun> {
        let mut ifr = Ifreq::new(name)?;
        let mut flags = libc::IFF_TUN | libc::IFF_NO_PI;
        if vnet_hdr {
            flags |= libc::IFF_VNET_HDR;
        }
        ifr.ifr_ifru.flags = flags as libc::c_short;

        // SAFETY: TUN_PATH is a valid NUL-terminated path.
        let fd = unsafe {
            libc::open(
                TUN_PATH.as_ptr().cast::<libc::c_char>(),
                libc::O_RDWR | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                return Err(io::Error::new(
                    err.kind(),
                    format!(
                        "{TUN_PATH_STR} does not exist - is the tun module loaded and is \
                         /dev/net/tun present in this container?"
                    ),
                ));
            }
            return Err(io::Error::new(
                err.kind(),
                format!("open {TUN_PATH_STR}: {err}"),
            ));
        }

        // SAFETY: fd is an open tun device and ifr is a valid 40-byte ifreq.
        let rc = unsafe { libc::ioctl(fd, libc::TUNSETIFF, &mut ifr as *mut Ifreq) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            // SAFETY: fd was opened above and is still owned here.
            unsafe { libc::close(fd) };
            return Err(io::Error::new(
                err.kind(),
                format!("ioctl(TUNSETIFF {name:?}): {err}"),
            ));
        }

        // From here on `tun` owns `fd`; any `?` return below drops it, which
        // closes the fd.
        let mut tun = Tun {
            fd,
            name: String::new(),
            mtu: AtomicU32::new(mtu),
            vnet_hdr,
        };
        tun.name = get_name(fd)?;
        if vnet_hdr {
            set_vnet_hdr_size(fd, VNET_HDR_LEN)?;
            // Best effort: without it the kernel simply never hands over a
            // segmented packet, while writes may still ask it to segment.
            let _ = set_offload(fd);
        }
        set_nonblocking(fd)?;
        if mtu > 0 {
            set_mtu(&tun.name, mtu)?;
        }
        *tun.mtu.get_mut() = get_mtu(&tun.name)?;
        Ok(tun)
    }

    /// Wrap an existing TUN file descriptor (e.g. `WG_TUN_FD`, typically fd 3
    /// after re-exec) and recover its name via `TUNGETIFF`.
    ///
    /// No `TUNSETIFF` is performed. An `mtu` of `0` means "leave the MTU
    /// alone"; a non-zero `mtu` is applied via `SIOCSIFMTU`. Either way the
    /// MTU reported by `mtu()` is read back from the kernel.
    ///
    /// On success the returned `Tun` takes ownership of `fd` and will close it
    /// on `Drop`; on error the fd is left open and remains owned by the caller.
    pub fn from_fd(fd: RawFd, mtu: u32) -> io::Result<Tun> {
        if fd < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("from_fd: negative file descriptor {fd}"),
            ));
        }
        let name = get_name(fd)?;
        // The daemon re-execs and inherits the device it already opened, so the
        // header mode has to be recovered from the fd rather than assumed.
        let vnet_hdr = (get_flags(fd)? & libc::IFF_VNET_HDR as libc::c_short) != 0;
        if vnet_hdr {
            set_vnet_hdr_size(fd, VNET_HDR_LEN)?;
            // Best effort: without it the kernel simply never hands over a
            // segmented packet, while writes may still ask it to segment.
            let _ = set_offload(fd);
        }
        set_cloexec(fd)?;
        set_nonblocking(fd)?;
        if mtu > 0 {
            set_mtu(&name, mtu)?;
        }
        let mtu = get_mtu(&name)?;
        Ok(Tun {
            fd,
            name,
            mtu: AtomicU32::new(mtu),
            vnet_hdr,
        })
    }

    /// The interface name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The MTU the data path pads to: the kernel's, as last read or reported
    /// (see [`Tun::swap_mtu`]).
    pub fn mtu(&self) -> u32 {
        self.mtu.load(Ordering::Relaxed)
    }

    /// Makes `mtu` the MTU [`Tun::mtu`] reports and returns the one it
    /// replaces (`device.tun.mtu.Swap`). Relaxed: the value guards nothing
    /// else, and a data thread that sees it a container late pads that
    /// container against the old MTU, as a Go sender that loaded it just
    /// before the swap does.
    pub(crate) fn swap_mtu(&self, mtu: u32) -> u32 {
        self.mtu.swap(mtu, Ordering::Relaxed)
    }

    /// Reads the interface's MTU from the kernel (`SIOCGIFMTU`, Go's `MTU`),
    /// leaving what [`Tun::mtu`] reports alone.
    pub(crate) fn kernel_mtu(&self) -> io::Result<u32> {
        get_mtu(&self.name)
    }

    /// A handle with no device behind it that reports `mtu`, for tests of
    /// what reads the MTU (test seam).
    #[cfg(test)]
    pub(crate) fn detached(mtu: u32) -> Tun {
        Tun {
            fd: -1,
            name: String::new(),
            mtu: AtomicU32::new(mtu),
            vnet_hdr: false,
        }
    }

    /// The underlying file descriptor. Only valid while `self` is alive.
    pub fn fd(&self) -> RawFd {
        self.fd
    }

    /// Whether reads and writes carry a `virtio_net_hdr`.
    pub fn has_vnet_hdr(&self) -> bool {
        self.vnet_hdr
    }

    /// Read one raw L3 packet. The device is nonblocking, so an idle interface
    /// returns `ErrorKind::WouldBlock`.
    ///
    /// With `IFF_VNET_HDR` the kernel prefixes a `virtio_net_hdr`; it is
    /// stripped here so callers always see a bare L3 packet. Without
    /// `TUNSETOFFLOAD` the kernel never sends a segmented packet, so the
    /// header is always `GSO_NONE` and carries nothing the caller needs.
    pub fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.vnet_hdr {
            return self.read_raw(buf);
        }
        let mut hdr = [0u8; VNET_HDR_LEN];
        let mut iov = [
            libc::iovec {
                iov_base: hdr.as_mut_ptr().cast(),
                iov_len: VNET_HDR_LEN,
            },
            libc::iovec {
                iov_base: buf.as_mut_ptr().cast(),
                iov_len: buf.len(),
            },
        ];
        // SAFETY: fd is open; both iovecs describe live buffers for the call.
        let n = retry_eintr(|| unsafe { libc::readv(self.fd, iov.as_mut_ptr(), 2) })?;
        // Linux TUN `readv` returns at most the provided buffer capacity
        // (silently truncating/discarding excess bytes if a packet exceeds `buf`).
        Ok(n.saturating_sub(VNET_HDR_LEN))
    }

    /// Read one buffer along with its `virtio_net_hdr`.
    ///
    /// With segmentation offload the buffer may hold a whole run of TCP
    /// segments; the header says how to cut it up. Returns the payload length,
    /// excluding the header.
    pub fn read_vnet(&self, hdr: &mut [u8; VNET_HDR_LEN], buf: &mut [u8]) -> io::Result<usize> {
        if !self.vnet_hdr {
            hdr.fill(0);
            return self.read_raw(buf);
        }
        let mut iov = [
            libc::iovec {
                iov_base: hdr.as_mut_ptr().cast(),
                iov_len: VNET_HDR_LEN,
            },
            libc::iovec {
                iov_base: buf.as_mut_ptr().cast(),
                iov_len: buf.len(),
            },
        ];
        // SAFETY: fd is open; both iovecs describe live buffers for the call.
        let n = retry_eintr(|| unsafe { libc::readv(self.fd, iov.as_mut_ptr(), 2) })?;
        // Linux TUN `readv` returns at most the provided buffer capacity
        // (silently truncating/discarding excess bytes if a packet exceeds `buf`).
        Ok(n.saturating_sub(VNET_HDR_LEN))
    }

    fn read_raw(&self, buf: &mut [u8]) -> io::Result<usize> {
        // SAFETY: fd is open and buf is valid for writes of buf.len() bytes.
        // Linux TUN `read` returns at most `buf.len()` (silently
        // truncating/discarding excess bytes if a packet exceeds `buf`).
        retry_eintr(|| unsafe { libc::read(self.fd, buf.as_mut_ptr().cast(), buf.len()) })
    }

    /// Write one raw L3 packet. A short write is reported via the returned
    /// length; there is no retry loop except for `EINTR`.
    pub fn write(&self, buf: &[u8]) -> io::Result<usize> {
        if !self.vnet_hdr {
            // SAFETY: fd is open and buf is valid for reads of buf.len() bytes.
            return retry_eintr(|| unsafe { libc::write(self.fd, buf.as_ptr().cast(), buf.len()) });
        }
        self.write_vnet(&[0u8; VNET_HDR_LEN], buf)
    }

    /// Write `packet` behind an explicit `virtio_net_hdr`.
    ///
    /// One `writev` keeps the header out of the payload buffer, so a coalesced
    /// super-packet never has to be copied to make room for it. The returned
    /// length counts payload bytes only.
    pub fn write_vnet(&self, hdr: &[u8; VNET_HDR_LEN], packet: &[u8]) -> io::Result<usize> {
        if !self.vnet_hdr {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "write_vnet on a device without IFF_VNET_HDR",
            ));
        }
        let iov = [
            libc::iovec {
                iov_base: hdr.as_ptr() as *mut libc::c_void,
                iov_len: VNET_HDR_LEN,
            },
            libc::iovec {
                iov_base: packet.as_ptr() as *mut libc::c_void,
                iov_len: packet.len(),
            },
        ];
        // SAFETY: fd is open; both iovecs describe live buffers for the call.
        let n = retry_eintr(|| unsafe { libc::writev(self.fd, iov.as_ptr(), 2) })?;
        Ok(n.saturating_sub(VNET_HDR_LEN))
    }

    /// Close the device, returning any `close(2)` error. Consuming `self`
    /// makes a double close impossible; the `Drop` impl is a no-op afterwards
    /// and ignores the error.
    pub fn close(mut self) -> io::Result<()> {
        self.close_inner()
    }

    fn close_inner(&mut self) -> io::Result<()> {
        if self.fd < 0 {
            return Ok(());
        }
        // SAFETY: fd was opened/owned by this Tun and is closed only here.
        let rc = unsafe { libc::close(self.fd) };
        self.fd = -1;
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

/// Retries an `isize`-returning POSIX I/O syscall on `EINTR`.
fn retry_eintr(mut op: impl FnMut() -> isize) -> io::Result<usize> {
    loop {
        let n = op();
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINTR) {
            return Err(err);
        }
    }
}

impl Drop for Tun {
    fn drop(&mut self) {
        let _ = self.close_inner();
    }
}

/// Recover the interface name from an open tun fd via `TUNGETIFF`.
fn get_name(fd: RawFd) -> io::Result<String> {
    let mut ifr = Ifreq::new("")?;
    // SAFETY: fd is an open tun device; ifr is a valid 40-byte ifreq.
    let rc = unsafe { libc::ioctl(fd, libc::TUNGETIFF, &mut ifr as *mut Ifreq) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        return Err(io::Error::new(
            err.kind(),
            format!("ioctl(TUNGETIFF): {err}"),
        ));
    }
    Ok(ifr.name())
}

/// The `TUNGETIFF` flags of an open TUN fd.
fn get_flags(fd: RawFd) -> io::Result<libc::c_short> {
    let mut ifr = Ifreq {
        ifr_name: [0; IFNAMSIZ],
        ifr_ifru: IfrIfru { _pad: [0; 3] },
    };
    // SAFETY: fd is an open TUN device; ifr is a valid 40-byte output.
    let rc = unsafe { libc::ioctl(fd, libc::TUNGETIFF, &mut ifr as *mut Ifreq) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        return Err(io::Error::new(
            err.kind(),
            format!("ioctl(TUNGETIFF): {err}"),
        ));
    }
    // SAFETY: the ioctl succeeded, so the kernel filled the flags union member.
    Ok(unsafe { ifr.ifr_ifru.flags })
}

/// Ask the device to pass segmented TCP and unfinished checksums through.
fn set_offload(fd: RawFd) -> io::Result<()> {
    let flags: libc::c_uint = TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6;
    // SAFETY: fd is an open TUN device; the ioctl reads one `unsigned int`.
    let rc = unsafe { libc::ioctl(fd, TUNSETOFFLOAD as libc::Ioctl, flags as libc::c_ulong) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        return Err(io::Error::new(
            err.kind(),
            format!("ioctl(TUNSETOFFLOAD {flags:#x}): {err}"),
        ));
    }
    Ok(())
}

/// Pin the `virtio_net_hdr` size the kernel expects on this fd.
fn set_vnet_hdr_size(fd: RawFd, size: usize) -> io::Result<()> {
    let value = size as libc::c_int;
    // SAFETY: fd is an open TUN device; the ioctl reads one `int`.
    let rc = unsafe {
        libc::ioctl(
            fd,
            TUNSETVNETHDRSZ as libc::Ioctl,
            &value as *const libc::c_int,
        )
    };
    if rc < 0 {
        let err = io::Error::last_os_error();
        return Err(io::Error::new(
            err.kind(),
            format!("ioctl(TUNSETVNETHDRSZ {size}): {err}"),
        ));
    }
    Ok(())
}

fn set_cloexec(fd: RawFd) -> io::Result<()> {
    // SAFETY: F_GETFD takes no argument.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        let err = io::Error::last_os_error();
        return Err(io::Error::new(err.kind(), format!("fcntl(F_GETFD): {err}")));
    }
    if flags & libc::FD_CLOEXEC != 0 {
        return Ok(());
    }
    // SAFETY: F_SETFD takes the int flags argument.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
        let err = io::Error::last_os_error();
        return Err(io::Error::new(
            err.kind(),
            format!("fcntl(F_SETFD, FD_CLOEXEC): {err}"),
        ));
    }
    Ok(())
}

fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    // SAFETY: F_GETFL takes no argument.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        let err = io::Error::last_os_error();
        return Err(io::Error::new(err.kind(), format!("fcntl(F_GETFL): {err}")));
    }
    // SAFETY: F_SETFL takes the int flags argument.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        let err = io::Error::last_os_error();
        return Err(io::Error::new(
            err.kind(),
            format!("fcntl(F_SETFL, O_NONBLOCK): {err}"),
        ));
    }
    Ok(())
}

/// Set the interface MTU via `SIOCSIFMTU` on a throwaway `AF_INET` datagram
/// socket, mirroring Go's `setMTU`.
pub(crate) fn set_mtu(name: &str, mtu: u32) -> io::Result<()> {
    let mut ifr = Ifreq::new(name)?;
    ifr.ifr_ifru.mtu = mtu as libc::c_int;

    // SAFETY: plain socket creation.
    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if sock < 0 {
        let err = io::Error::last_os_error();
        return Err(io::Error::new(
            err.kind(),
            format!("socket(AF_INET, SOCK_DGRAM): {err}"),
        ));
    }

    // SAFETY: sock is an open socket; ifr is a valid 40-byte ifreq with a
    // NUL-terminated name and the MTU in the union.
    let rc = unsafe { libc::ioctl(sock, SIOCSIFMTU as libc::Ioctl, &mut ifr as *mut Ifreq) };
    let result = if rc < 0 {
        let err = io::Error::last_os_error();
        Err(io::Error::new(
            err.kind(),
            format!("ioctl(SIOCSIFMTU {name:?} = {mtu}): {err}"),
        ))
    } else {
        Ok(())
    };
    // SAFETY: sock was opened above and is not used afterwards.
    unsafe { libc::close(sock) };
    result
}

/// Read the interface MTU via `SIOCGIFMTU` on a throwaway `AF_INET` datagram
/// socket, mirroring Go's `MTU`: the value [`Tun::mtu`] starts from, and what
/// [`Tun::kernel_mtu`] reads again.
fn get_mtu(name: &str) -> io::Result<u32> {
    let mut ifr = Ifreq::new(name)?;

    // SAFETY: plain socket creation.
    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if sock < 0 {
        let err = io::Error::last_os_error();
        return Err(io::Error::new(
            err.kind(),
            format!("socket(AF_INET, SOCK_DGRAM): {err}"),
        ));
    }

    // SAFETY: sock is an open socket; ifr is a valid 40-byte ifreq.
    let rc = unsafe { libc::ioctl(sock, SIOCGIFMTU as libc::Ioctl, &mut ifr as *mut Ifreq) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        // SAFETY: sock is not used afterwards.
        unsafe { libc::close(sock) };
        return Err(io::Error::new(
            err.kind(),
            format!("ioctl(SIOCGIFMTU {name:?}): {err}"),
        ));
    }
    // SAFETY: the ioctl succeeded, so the kernel wrote the MTU into the union.
    let mtu = unsafe { ifr.ifr_ifru.mtu };
    // SAFETY: sock is not used afterwards.
    unsafe { libc::close(sock) };
    if mtu < 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("kernel reported negative MTU {mtu} for {name:?}"),
        ));
    }
    Ok(mtu as u32)
}

/// Length of `struct ifinfomsg`, which starts an `RTM_NEWLINK` payload
/// (`linux/rtnetlink.h`); its `ifi_index` sits at offset 4.
const IFINFOMSG_LEN: usize = std::mem::size_of::<libc::ifinfomsg>();

/// The MTU that the last `RTM_NEWLINK` about interface `index` in `buf`
/// reports (`IFLA_MTU`), where `buf` is what one read of a route socket
/// returned. Messages about other interfaces or of other types are skipped,
/// and the walk ends at `NLMSG_DONE` or at a message that does not fit, the
/// way `routineNetlinkListener` walks them (`tun_linux.go:159-194`). Go learns
/// there only that something changed and then asks the kernel for the MTU
/// (`device/tun.go:22`); the kernel puts the MTU in every such message
/// (`rtnl_fill_ifinfo`), so it is taken from there.
fn link_mtu(buf: &[u8], index: i32) -> Option<u32> {
    let mut mtu = None;
    for (kind, _, payload) in crate::netlink::messages(buf) {
        if kind == libc::NLMSG_DONE as u16 {
            break;
        }
        if kind == libc::RTM_NEWLINK {
            mtu = newlink_mtu(payload, index).or(mtu);
        }
    }
    mtu
}

/// The `IFLA_MTU` of an `RTM_NEWLINK` payload, if it is about interface
/// `index`.
fn newlink_mtu(payload: &[u8], index: i32) -> Option<u32> {
    let header = payload.get(..IFINFOMSG_LEN)?;
    if i32::from_ne_bytes(header[4..8].try_into().unwrap()) != index {
        return None;
    }
    crate::netlink::attributes(&payload[IFINFOMSG_LEN..])
        .filter(|&(kind, _)| kind == libc::IFLA_MTU)
        .find_map(|(_, value)| {
            value
                .first_chunk::<4>()
                .map(|value| u32::from_ne_bytes(*value))
        })
}

/// How many `RTM_NEWLINK` messages about interface `index` in `buf` carry
/// `IFF_RUNNING`: Go sends its `EventUp` once per such message, not once per
/// read (`tun_linux.go:171-172`), so this counts rather than remembering only
/// the latest, unlike [`link_mtu`]. The walk follows the same rules
/// (`tun_linux.go:159-194`): it stops at `NLMSG_DONE` or a message that does
/// not fit, and skips other interfaces and other message types.
fn link_up_notifications(buf: &[u8], index: i32) -> u32 {
    let mut count = 0u32;
    for (kind, _, payload) in crate::netlink::messages(buf) {
        if kind == libc::NLMSG_DONE as u16 {
            break;
        }
        if kind == libc::RTM_NEWLINK && newlink_running(payload, index) {
            count += 1;
        }
    }
    count
}

/// Whether an `RTM_NEWLINK` payload is about interface `index` and its
/// `ifi_flags` carry `IFF_RUNNING`.
fn newlink_running(payload: &[u8], index: i32) -> bool {
    let Some(header) = payload.get(..IFINFOMSG_LEN) else {
        return false;
    };
    if i32::from_ne_bytes(header[4..8].try_into().unwrap()) != index {
        return false;
    }
    let flags = u32::from_ne_bytes(header[8..12].try_into().unwrap());
    flags & libc::IFF_RUNNING as u32 != 0
}

/// The index of interface `name`, by which link notifications name it (Go's
/// `getIFIndex`, `tun_linux.go:203-226`, which asks `SIOCGIFINDEX`, as libc's
/// `if_nametoindex` does).
fn get_index(name: &str) -> io::Result<i32> {
    let c_name = std::ffi::CString::new(name).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "interface name contains a NUL byte",
        )
    })?;
    // SAFETY: `c_name` is NUL-terminated and outlives the call.
    let index = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    if index == 0 {
        let err = io::Error::last_os_error();
        return Err(io::Error::new(
            err.kind(),
            format!("if_nametoindex({name:?}): {err}"),
        ));
    }
    Ok(index as i32)
}

/// Bytes taken from the route socket per read, as in Go
/// (`routineNetlinkListener`): room for the largest notification.
const LINK_READ_BYTES: usize = 1 << 16;

/// Most reads per [`LinkWatch::read`], so that a flood of notifications about
/// other interfaces cannot hold up the run loop; what is left wakes it again.
const LINK_READS: usize = 64;

/// What the link notifications read so far say about the watched interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LinkNews {
    /// Nothing about its MTU.
    Nothing,
    /// Its MTU, as the latest notification about it reports.
    Mtu(u32),
    /// Notifications were dropped on a full socket buffer: its MTU has to be
    /// read from the kernel.
    Lost,
}

impl LinkNews {
    /// What `self` and then `later` say together: lost notifications stay
    /// lost, since only the kernel can tell what they said, and otherwise the
    /// later word about the MTU counts.
    fn and(self, later: LinkNews) -> LinkNews {
        match (self, later) {
            (LinkNews::Lost, _) | (_, LinkNews::Lost) => LinkNews::Lost,
            (news, LinkNews::Nothing) => news,
            (_, mtu) => mtu,
        }
    }
}

/// A route socket subscribed to link notifications and read for those about
/// one interface: how the device learns that the TUN's MTU changed, and how
/// many notifications carried `IFF_RUNNING` (Go's `EventUp`, logged and
/// otherwise unacted on, see `device/link.rs`); Go's `createNetlinkSocket`,
/// `tun_linux.go:110-124`. It joins the link group only; the address groups
/// Go also joins carry nothing it reads.
pub(crate) struct LinkWatch {
    fd: RawFd,
    index: i32,
    buf: Vec<u8>,
}

impl LinkWatch {
    /// Subscribes to link notifications, to be read for those about `tun`.
    pub(crate) fn open(tun: &Tun) -> io::Result<LinkWatch> {
        let index = get_index(&tun.name)?;
        Ok(LinkWatch {
            fd: crate::netlink::open(libc::RTMGRP_LINK as u32)?,
            index,
            buf: vec![0u8; LINK_READ_BYTES],
        })
    }

    /// The socket, for `epoll`: readable while notifications wait.
    pub(crate) fn fd(&self) -> RawFd {
        self.fd
    }

    /// A watch with no socket, so that every read fails (test seam).
    #[cfg(test)]
    pub(crate) fn broken() -> LinkWatch {
        LinkWatch {
            fd: -1,
            index: 0,
            buf: vec![0u8; 16],
        }
    }

    /// Reads the notifications that wait and reports what they say about the
    /// watched interface's MTU, plus how many carried `IFF_RUNNING` (counted,
    /// not folded like the MTU: Go logs one `Interface up requested` per such
    /// message, `tun_linux.go:171-172`).
    pub(crate) fn read(&mut self) -> io::Result<(LinkNews, u32)> {
        let index = self.index;
        let mut news = LinkNews::Nothing;
        let mut up = 0u32;
        let lost = crate::netlink::read(self.fd, &mut self.buf, LINK_READS, |bytes| {
            if let Some(mtu) = link_mtu(bytes, index) {
                news = news.and(LinkNews::Mtu(mtu));
            }
            up += link_up_notifications(bytes, index);
        })?;
        // Notifications were dropped on a full socket buffer: what they said
        // can now only be read from the kernel, and that answer also covers
        // every notification read before or after. A lost `IFF_RUNNING`
        // notification is simply not counted, as its MTU is not either.
        let news = if lost { news.and(LinkNews::Lost) } else { news };
        Ok((news, up))
    }
}

impl Drop for LinkWatch {
    fn drop(&mut self) {
        if self.fd >= 0 {
            // SAFETY: the socket belongs to this watch and is closed only here.
            unsafe { libc::close(self.fd) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind;

    /// One netlink message: the 16-byte `nlmsghdr`, then `payload`, padded to
    /// 4 bytes.
    fn netlink_message(kind: u16, payload: &[u8]) -> Vec<u8> {
        let len = 16 + payload.len();
        let mut message = Vec::new();
        message.extend_from_slice(&(len as u32).to_ne_bytes());
        message.extend_from_slice(&kind.to_ne_bytes());
        message.extend_from_slice(&[0u8; 10]); // flags, sequence, port
        message.extend_from_slice(payload);
        message.resize(len.div_ceil(4) * 4, 0);
        message
    }

    /// An `RTM_NEWLINK` payload: a 16-byte `ifinfomsg` for interface `index`
    /// (its index at offset 4), then `attributes`, each padded to 4 bytes.
    fn link_payload(index: i32, attributes: &[(u16, &[u8])]) -> Vec<u8> {
        let mut payload = vec![0u8; 16];
        payload[4..8].copy_from_slice(&index.to_ne_bytes());
        for (kind, value) in attributes {
            payload.extend_from_slice(&(4 + value.len() as u16).to_ne_bytes());
            payload.extend_from_slice(&kind.to_ne_bytes());
            payload.extend_from_slice(value);
            payload.resize(payload.len().div_ceil(4) * 4, 0);
        }
        payload
    }

    /// What the kernel sends when interface `index` changes: its name, then
    /// its MTU, among other attributes.
    fn newlink(index: i32, mtu: u32) -> Vec<u8> {
        let attributes: [(u16, &[u8]); 2] = [
            (libc::IFLA_IFNAME, b"awg0\0"),
            (libc::IFLA_MTU, &mtu.to_ne_bytes()),
        ];
        netlink_message(libc::RTM_NEWLINK, &link_payload(index, &attributes))
    }

    /// `message`, an `RTM_NEWLINK` built by [`newlink`], with `ifi_flags` set
    /// to `flags` (the `ifinfomsg` sits right after the 16-byte `nlmsghdr`,
    /// and `ifi_flags` after its own 8-byte family/pad/type/index).
    fn with_flags(mut message: Vec<u8>, flags: libc::c_int) -> Vec<u8> {
        message[24..28].copy_from_slice(&(flags as u32).to_ne_bytes());
        message
    }

    /// Go sends `EventUp` once per `RTM_NEWLINK` about the watched interface
    /// that carries `IFF_RUNNING` (`tun_linux.go:171-172`, `:191-194`), not
    /// once per read: two such messages about ours count twice. A message
    /// about ours without the flag, one about another interface with it, and
    /// `NLMSG_DONE` all count for nothing.
    #[test]
    fn link_up_notifications_counts_iff_running_for_our_interface() {
        let up = with_flags(newlink(7, 1420), libc::IFF_RUNNING);
        let down = newlink(7, 1420);
        let other_up = with_flags(newlink(8, 1420), libc::IFF_RUNNING);
        assert_eq!(link_up_notifications(&up, 7), 1);
        assert_eq!(link_up_notifications(&down, 7), 0, "no IFF_RUNNING");
        assert_eq!(link_up_notifications(&other_up, 7), 0, "another interface");
        assert_eq!(link_up_notifications(&[], 7), 0);

        let batch = [up.clone(), down, other_up, up].concat();
        assert_eq!(
            link_up_notifications(&batch, 7),
            2,
            "two of the four are ours and up"
        );

        let done = netlink_message(libc::NLMSG_DONE as u16, &[]);
        let after_done = with_flags(newlink(7, 1420), libc::IFF_RUNNING);
        assert_eq!(link_up_notifications(&[done, after_done].concat(), 7), 0);
    }

    #[test]
    fn link_mtu_reads_the_mtu_of_our_interface() {
        assert_eq!(link_mtu(&newlink(7, 1420), 7), Some(1420));
        assert_eq!(link_mtu(&newlink(8, 1420), 7), None, "another interface");
        // Several messages in one read: the last word about ours counts.
        let batch = [
            newlink(7, 1280),
            newlink(8, 9000),
            newlink(7, 1420),
            newlink(9, 1500),
        ]
        .concat();
        assert_eq!(link_mtu(&batch, 7), Some(1420));
        assert_eq!(link_mtu(&[], 7), None);
    }

    #[test]
    fn link_mtu_skips_what_does_not_report_our_mtu() {
        let name_only: [(u16, &[u8]); 1] = [(libc::IFLA_IFNAME, b"awg0\0")];
        let without_mtu = netlink_message(libc::RTM_NEWLINK, &link_payload(7, &name_only));
        assert_eq!(link_mtu(&without_mtu, 7), None);
        // The same payload under other types: a link going away, an address,
        // an error.
        let mtu_only: [(u16, &[u8]); 1] = [(libc::IFLA_MTU, &1420u32.to_ne_bytes())];
        let payload = link_payload(7, &mtu_only);
        for kind in [
            libc::RTM_DELLINK,
            libc::RTM_NEWADDR,
            libc::NLMSG_ERROR as u16,
        ] {
            assert_eq!(
                link_mtu(&netlink_message(kind, &payload), 7),
                None,
                "type {kind}"
            );
        }
        // Nothing after NLMSG_DONE is read, what comes before it is.
        let done = netlink_message(libc::NLMSG_DONE as u16, &[]);
        assert_eq!(
            link_mtu(&[done.clone(), newlink(7, 1420)].concat(), 7),
            None
        );
        let before_done = [newlink(7, 1400), done, newlink(7, 1420)].concat();
        assert_eq!(link_mtu(&before_done, 7), Some(1400));
    }

    /// Whatever the buffer holds, the walk stays inside it and ends.
    #[test]
    fn link_mtu_survives_malformed_messages() {
        let good = newlink(7, 1420);
        // Cut short anywhere: no panic, and no MTU from a partial message.
        for cut in 0..good.len() {
            assert_eq!(link_mtu(&good[..cut], 7), None, "cut at {cut}");
        }
        // A header claiming more than is there, or less than itself; the walk
        // stops at the latter, so the good message behind it is not read.
        let mut long = good.clone();
        long[0..4].copy_from_slice(&(good.len() as u32 + 4).to_ne_bytes());
        assert_eq!(link_mtu(&long, 7), None);
        let mut short = good.clone();
        short[0..4].copy_from_slice(&8u32.to_ne_bytes());
        assert_eq!(link_mtu(&[short, good.clone()].concat(), 7), None);
        // A payload too short for an `ifinfomsg`.
        let stub = netlink_message(libc::RTM_NEWLINK, &7i32.to_ne_bytes());
        assert_eq!(link_mtu(&stub, 7), None);
        // An attribute shorter than its own header (the first one, right
        // after the two headers), and MTU attributes too short for a value.
        let mut bad_attribute = good.clone();
        bad_attribute[32..34].copy_from_slice(&2u16.to_ne_bytes());
        assert_eq!(link_mtu(&bad_attribute, 7), None);
        for value in [&[][..], &[0x80, 0x05][..]] {
            let short_mtu: [(u16, &[u8]); 1] = [(libc::IFLA_MTU, value)];
            let message = netlink_message(libc::RTM_NEWLINK, &link_payload(7, &short_mtu));
            assert_eq!(link_mtu(&message, 7), None, "MTU of {} bytes", value.len());
        }
    }

    #[test]
    fn rejects_name_longer_than_15_chars() {
        let long = "a".repeat(16);
        let err = Tun::create(&long, 1420).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    /// Bring an interface up via `SIOCSIFFLAGS`. Writing to a DOWN tun returns
    /// `EIO`, so the write assertion needs this.
    fn set_up(name: &str) {
        // linux/sockios.h: `#define SIOCSIFFLAGS 0x8914`.
        const SIOCSIFFLAGS: libc::c_ulong = 0x8914;
        let mut ifr = Ifreq::new(name).unwrap();
        ifr.ifr_ifru.flags = libc::IFF_UP as libc::c_short;
        // SAFETY: plain socket creation.
        let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        assert!(sock >= 0, "socket: {}", io::Error::last_os_error());
        // SAFETY: sock is open; ifr is a valid 40-byte ifreq.
        let rc = unsafe { libc::ioctl(sock, SIOCSIFFLAGS as libc::Ioctl, &mut ifr as *mut Ifreq) };
        // SAFETY: sock is not used afterwards.
        unsafe { libc::close(sock) };
        assert_eq!(rc, 0, "SIOCSIFFLAGS: {}", io::Error::last_os_error());
    }

    #[test]
    #[ignore = "requires CAP_NET_ADMIN (run under unshare -Urn) to create a tun interface"]
    fn create_tun_and_read_mtu() {
        let tun = Tun::create("awgtest0", 1420).expect("create tun");
        assert_eq!(tun.name(), "awgtest0");
        // `mtu()` is read back from the kernel via SIOCGIFMTU, so this asserts
        // that SIOCSIFMTU actually took effect.
        assert_eq!(tun.mtu(), 1420);

        let mut buf = [0u8; 2048];
        match tun.read(&mut buf) {
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            other => panic!("expected WouldBlock on idle tun, got {other:?}"),
        }

        // Minimal valid IPv4 header (20 bytes): version 4, IHL 5, total len 20.
        let packet: [u8; 20] = [
            0x45, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x7f, 0x00,
            0x00, 0x01, 0x7f, 0x00, 0x00, 0x01,
        ];
        set_up(tun.name());
        let n = tun.write(&packet).expect("write dummy packet");
        assert_eq!(n, packet.len());

        tun.close().expect("close tun");
        assert!(!std::path::Path::new("/sys/class/net/awgtest0").exists());
    }

    /// The route socket hears of changes to our interface's MTU and not of the
    /// other's. The kernel queues a notification before the ioctl that caused
    /// it returns, so each read sees exactly the changes made before it.
    #[test]
    #[ignore = "requires CAP_NET_ADMIN (run under unshare -Urn) to create a tun interface"]
    fn link_watch_reports_our_mtu_changes_only() {
        let ours = Tun::create("awglink0", 1280).expect("create tun");
        let other = Tun::create("awglink1", 1280).expect("create tun");
        let mut watch = LinkWatch::open(&ours).expect("open route socket");
        assert_eq!(
            watch.read().unwrap(),
            (LinkNews::Nothing, 0),
            "nothing happened yet"
        );

        set_mtu("awglink1", 1300).unwrap();
        assert_eq!(
            watch.read().unwrap(),
            (LinkNews::Nothing, 0),
            "not our interface"
        );
        set_mtu("awglink0", 1400).unwrap();
        set_mtu("awglink1", 1350).unwrap();
        assert_eq!(watch.read().unwrap(), (LinkNews::Mtu(1400), 0));
        set_mtu("awglink0", 1420).unwrap();
        set_mtu("awglink0", 1410).unwrap();
        assert_eq!(
            watch.read().unwrap(),
            (LinkNews::Mtu(1410), 0),
            "the latest word counts, no IFF_RUNNING yet"
        );

        assert_eq!(
            ours.mtu(),
            1280,
            "the watch only reports; the device decides"
        );
        assert_eq!(ours.kernel_mtu().unwrap(), 1410);
        drop(other);
    }

    #[test]
    fn link_news_keeps_a_loss_and_otherwise_the_latest_mtu() {
        use super::LinkNews::{Lost, Mtu, Nothing};
        assert_eq!(Nothing.and(Nothing), Nothing);
        assert_eq!(Nothing.and(Mtu(1400)), Mtu(1400));
        assert_eq!(Mtu(1400).and(Nothing), Mtu(1400));
        assert_eq!(
            Mtu(1400).and(Mtu(1420)),
            Mtu(1420),
            "the latest word counts"
        );
        assert_eq!(Mtu(1400).and(Lost), Lost);
        assert_eq!(
            Lost.and(Mtu(1420)),
            Lost,
            "only the kernel knows what was lost"
        );
        assert_eq!(Nothing.and(Lost), Lost);
    }

    /// Notifications that overflow the socket's buffer are reported as lost,
    /// and the socket goes on working. The smallest buffer the kernel allows
    /// holds about one notification, so most of 200 changes are dropped.
    #[test]
    #[ignore = "requires CAP_NET_ADMIN (run under unshare -Urn) to create a tun interface"]
    fn link_watch_reports_lost_notifications() {
        let tun = Tun::create("awglost0", 1280).expect("create tun");
        let mut watch = LinkWatch::open(&tun).expect("open route socket");
        let one: libc::c_int = 1;
        // SAFETY: the watch's socket is open; `one` is a valid option value of
        // the length passed.
        let rc = unsafe {
            libc::setsockopt(
                watch.fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                &one as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(rc, 0, "SO_RCVBUF: {}", io::Error::last_os_error());
        for i in 0..200u32 {
            set_mtu("awglost0", 1300 + (i % 2) * 10).unwrap();
        }
        assert_eq!(watch.read().unwrap(), (LinkNews::Lost, 0));
        set_mtu("awglost0", 1420).unwrap();
        assert_eq!(
            watch.read().unwrap(),
            (LinkNews::Mtu(1420), 0),
            "the socket still works"
        );
    }

    #[test]
    fn retry_eintr_retries_eintr_and_returns_other_errors() {
        let mut calls = 0usize;
        let result = retry_eintr(|| {
            calls += 1;
            if calls <= 2 {
                // SAFETY: sets thread-local errno for `io::Error::last_os_error`.
                unsafe { *libc::__errno_location() = libc::EINTR };
                -1
            } else {
                42
            }
        })
        .unwrap();
        assert_eq!(result, 42);
        assert_eq!(calls, 3);

        let err = retry_eintr(|| {
            // SAFETY: sets thread-local errno for `io::Error::last_os_error`.
            unsafe { *libc::__errno_location() = libc::EAGAIN };
            -1
        })
        .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EAGAIN));
    }

    #[test]
    fn ifreq_name_reads_nul_terminated_and_unterminated_names() {
        let ifr = Ifreq::new("awg0").unwrap();
        assert_eq!(ifr.name(), "awg0");

        let unterminated = Ifreq {
            ifr_name: [b'x' as libc::c_char; IFNAMSIZ],
            ifr_ifru: IfrIfru { _pad: [0; 3] },
        };
        assert_eq!(unterminated.name(), "x".repeat(IFNAMSIZ));
    }

    #[test]
    fn fatal_tun_read_error_survives_cleanup_in_both_modes() {
        use crate::device::device::{Device, Logger};
        use std::os::fd::IntoRawFd;

        for workers in [1, 2] {
            // With its reader gone, the write end reports EPOLLERR. Reading
            // from it fails with EBADF without touching a real interface.
            let (reader, writer) = std::io::pipe().unwrap();
            drop(reader);
            let mut tun = Tun::detached(1500);
            tun.fd = writer.into_raw_fd();
            let mut device = Device::new(Some(tun), None, Logger::new());
            device.set_workers(workers);
            device.up().unwrap();
            let error = device.run().unwrap_err();
            assert_eq!(error.raw_os_error(), Some(libc::EBADF));
            assert!(device.is_closed());
        }
    }

    #[test]
    fn tun_pipe_read_and_write_roundtrip_raw_and_vnet() {
        let mut fds = [-1 as libc::c_int; 2];
        // SAFETY: `fds` is a valid 2-element array for `pipe2`.
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        let reader = Tun {
            fd: fds[0],
            name: "pipe0".to_string(),
            mtu: AtomicU32::new(1500),
            vnet_hdr: true,
        };
        let writer = Tun {
            fd: fds[1],
            name: "pipe1".to_string(),
            mtu: AtomicU32::new(1500),
            vnet_hdr: true,
        };
        let hdr_in = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
        let payload = b"hello-vnet";
        assert_eq!(writer.write_vnet(&hdr_in, payload).unwrap(), payload.len());
        let mut hdr_out = [0u8; VNET_HDR_LEN];
        let mut buf = [0u8; 32];
        assert_eq!(
            reader.read_vnet(&mut hdr_out, &mut buf).unwrap(),
            payload.len()
        );
        assert_eq!(hdr_out, hdr_in);
        assert_eq!(&buf[..payload.len()], payload);

        // `write` prefixes a zero vnet_hdr and `read` strips it.
        assert_eq!(writer.write(b"raw-thru-vnet").unwrap(), 13);
        let n = reader.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"raw-thru-vnet");
    }

    #[test]
    fn set_cloexec_marks_inherited_fd_close_on_exec() {
        let mut fds = [-1 as libc::c_int; 2];
        // SAFETY: `fds` is a valid 2-element array for `pipe2`.
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), 0) }, 0);
        // SAFETY: both fds are open and closed before returning.
        unsafe {
            assert_eq!(libc::fcntl(fds[0], libc::F_GETFD) & libc::FD_CLOEXEC, 0);
            set_cloexec(fds[0]).unwrap();
            assert_ne!(libc::fcntl(fds[0], libc::F_GETFD) & libc::FD_CLOEXEC, 0);
            // Calling a second time is an idempotent no-op.
            set_cloexec(fds[0]).unwrap();
            assert_ne!(libc::fcntl(fds[0], libc::F_GETFD) & libc::FD_CLOEXEC, 0);
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
        assert!(set_cloexec(-1).is_err());
        assert!(Tun::from_fd(-1, 0).is_err());
    }

    #[test]
    fn dropping_broken_link_watch_does_not_close_negative_fd() {
        let watch = LinkWatch::broken();
        assert!(watch.fd() < 0);
        // Clear thread-local errno via a guaranteed-succeeding syscall (`getpid`
        // does not reset errno, so write 0 directly via `__errno_location`).
        // SAFETY: `__errno_location` returns a valid pointer to thread-local errno.
        unsafe {
            *libc::__errno_location() = 0;
        }
        drop(watch);
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(0),
            "dropping a negative-fd LinkWatch must not invoke close(-1) / EBADF"
        );
    }
}

#[cfg(test)]
mod thread_bounds {
    use super::Tun;
    use crate::conn::UdpBind;

    /// Data threads share one TUN and one UDP bind; both only wrap file
    /// descriptors, and this stops compiling if that ever changes.
    const _: fn() = || {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Tun>();
        assert_send_sync::<UdpBind>();
    };
}
