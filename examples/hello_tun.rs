//! Minimal TUN smoke test (Task 0.5, spike M1).
//!
//! Opens `/dev/net/tun`, creates an `IFF_TUN | IFF_NO_PI` interface named
//! `awgtest0`, prints the name + MTU, then closes the fd (which destroys the
//! interface) and exits 0. Any failure prints a clear message to stderr and
//! exits non-zero.
//!
//! Plain `libc`, no extra crates. Linux only; other platforms are a stub.

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("hello_tun: this example only runs on Linux");
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::{CStr, CString};

    const IFNAME: &str = "awgtest0";
    const IFNAMSIZ: usize = 16;
    // linux/sockios.h
    const SIOCGIFMTU: libc::c_ulong = 0x00008921;

    // linux/if.h `struct ifreq`. libc 0.2.189 does not expose it for Linux,
    // so we define it here. The kernel union (dominated by `struct ifmap`)
    // is 24 bytes on x86_64, so the whole struct is 16 + 24 = 40 bytes; the
    // kernel copies all 40 on TUNSETIFF and SIOCGIFMTU.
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

    // Guard against under-sizing, which would make the kernel read/write past
    // our object on every ioctl.
    const _: () = assert!(core::mem::size_of::<Ifreq>() == 40);

    impl Ifreq {
        fn new(name: &str) -> Result<Self, String> {
            let bytes = name.as_bytes();
            if bytes.len() >= IFNAMSIZ {
                return Err(format!("interface name {name:?} too long"));
            }
            // SAFETY: `Ifreq` is a plain C POD struct where all-zero bytes are
            // valid; zeroing the entire struct initializes all 24 union bytes.
            let mut ifr: Ifreq = unsafe { std::mem::zeroed() };
            for (slot, byte) in ifr.ifr_name.iter_mut().zip(bytes) {
                *slot = *byte as libc::c_char;
            }
            Ok(ifr)
        }

        fn name(&self) -> String {
            let bytes: [u8; IFNAMSIZ] = self.ifr_name.map(|c| c as u8);
            match CStr::from_bytes_until_nul(&bytes) {
                Ok(cstr) => cstr.to_string_lossy().into_owned(),
                Err(_) => String::from_utf8_lossy(&bytes).into_owned(),
            }
        }
    }

    fn errno(context: &str) -> String {
        format!("{context}: {}", std::io::Error::last_os_error())
    }

    // SIOCGIFMTU on a throwaway UDP socket. Falls back to sysfs if the ioctl
    // is unavailable (e.g. inside a restricted namespace).
    fn read_mtu(name: &str) -> Option<libc::c_int> {
        let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        if sock >= 0 {
            let mtu = match Ifreq::new(name) {
                Ok(mut ifr) => {
                    // SAFETY: ifr is a valid, correctly-sized (40-byte) ifreq.
                    let rc = unsafe {
                        libc::ioctl(sock, SIOCGIFMTU as libc::Ioctl, &mut ifr as *mut Ifreq)
                    };
                    // SAFETY: read only after a successful ioctl.
                    if rc == 0 {
                        Some(unsafe { ifr.ifr_ifru.mtu })
                    } else {
                        None
                    }
                }
                Err(_) => None,
            };
            unsafe { libc::close(sock) };
            if mtu.is_some() {
                return mtu;
            }
        }
        let path = format!("/sys/class/net/{name}/mtu");
        std::fs::read_to_string(path).ok()?.trim().parse().ok()
    }

    pub fn run() -> Result<(), String> {
        let dev = CString::new("/dev/net/tun").unwrap();
        // SAFETY: dev is a valid NUL-terminated path.
        let fd = unsafe { libc::open(dev.as_ptr(), libc::O_RDWR) };
        if fd < 0 {
            return Err(errno("open /dev/net/tun"));
        }

        let outcome = create(fd);
        unsafe { libc::close(fd) };
        outcome
    }

    fn create(fd: libc::c_int) -> Result<(), String> {
        let mut ifr = Ifreq::new(IFNAME)?;
        // Writing a Copy union field is safe; only reads are unsafe.
        ifr.ifr_ifru.flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
        // SAFETY: ifr points to a valid ifreq; TUNSETIFF copies the flags/name.
        let rc = unsafe { libc::ioctl(fd, libc::TUNSETIFF, &mut ifr as *mut Ifreq) };
        if rc < 0 {
            return Err(errno(&format!("ioctl(TUNSETIFF {IFNAME})")));
        }

        let name = ifr.name();
        match read_mtu(&name) {
            Some(mtu) => println!("hello_tun: created tun interface name={name} mtu={mtu}"),
            None => println!("hello_tun: created tun interface name={name} mtu=<unknown>"),
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn main() {
    if let Err(e) = linux::run() {
        eprintln!("hello_tun: {e}");
        std::process::exit(1);
    }
}
