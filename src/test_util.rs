//! Helpers the unit tests of several modules share.

use std::time::{Duration, Instant};

/// Runs `ip` with `args`, which must succeed: for the privileged tests, each
/// in a network namespace of its own.
pub(crate) fn ip(args: &str) {
    let status = std::process::Command::new("ip")
        .args(args.split_whitespace())
        .status()
        .expect("run ip");
    assert!(status.success(), "ip {args}");
}

/// The index of interface `name`; 0 when there is none.
pub(crate) fn if_index(name: &str) -> u32 {
    let name = std::ffi::CString::new(name).unwrap();
    // SAFETY: a NUL-terminated name.
    unsafe { libc::if_nametoindex(name.as_ptr()) }
}

/// The loopback's interface index.
pub(crate) fn loopback_index() -> u32 {
    let index = if_index("lo");
    assert_ne!(index, 0, "no loopback");
    index
}

/// Polls `check` until it holds or `timeout` has passed, and tells which.
pub(crate) fn wait_until<F: FnMut() -> bool>(mut check: F, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if check() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}
