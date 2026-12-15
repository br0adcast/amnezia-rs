//! Device core: static identity, peer table, state machine.
//!
//! Architecture ruling (T1.10): the v1 core is **single-threaded**. `Device` is
//! owned by the epoll loop thread (T1.12) and every mutating method takes
//! `&mut self`; there are no internal `Mutex`es for device state. Cross-thread
//! control (UAPI/IPC, T1.13) enters through the [`super::queue`] event channel.
//!
//! This file currently holds the shared AWG parameter placeholder and the
//! logging seam; the [`Device`] type is added below.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::io;
use std::net::IpAddr;
use std::os::fd::RawFd;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::awg::ObfChain;
use crate::conn::UdpBind;
use crate::crypto::{HeaderCipherKey, PrivateKey, PublicKey};
use crate::tun::Tun;
use crate::util::UintRange;

use super::allowedips::{AllowedIPs, IpPrefix};
use super::cookie::CookieChecker;
use super::index_table::{IndexTable, IndexTableError};
use super::peer::{
    ClearSrcReason, Peer, PeerName, KEEPALIVE_TIMEOUT_SECS, MAX_TIMER_HANDSHAKES,
    REJECT_AFTER_TIME_SECS, REKEY_AFTER_TIME_SECS, REKEY_TIMEOUT_SECS,
};
use super::queue::{event_channel, Event, EventQueue, EventSender};
use super::ratelimiter::{CookieByteBudget, RateLimiter};
use super::timers::Timers;

/// The live AmneziaWG obfuscation parameters (`device.go:93-131`).
///
/// T1.13 owns the validated struct and the UAPI parsing that populates it; the
/// single-threaded data path reads this as the source of truth (T2.5). All-zero
/// means "disabled", exactly like the Go reference before any `awg` keys are
/// set. Field names mirror `uapi.go`/`device.go`.
#[derive(Debug, Clone)]
pub struct AwgParams {
    /// `H1`-`H4`: randomized message type ranges (`device.headers.*`).
    pub h1: UintRange,
    pub h2: UintRange,
    pub h3: UintRange,
    pub h4: UintRange,
    /// `S1`-`S4`: junk padding sizes (`device.paddings.*`).
    pub s1: u32,
    pub s2: u32,
    pub s3: u32,
    pub s4: u32,
    /// `Jc`/`Jmin`/`Jmax`: junk packet count and size range.
    pub jc: u32,
    pub jmin: u32,
    pub jmax: u32,
    /// `I1`-`I5`: special packet chain definitions (`device.ipackets`).
    ///
    /// A parsed [`ObfChain`] keeps both the original UAPI spec string (Go's
    /// `obfChain.Spec`, read back by `ipc_get`) and the executable transforms
    /// the initiation path applies. `None` means "no chain" (Go's `nil`).
    pub ipackets: [Option<ObfChain>; 5],
    /// `HeaderProtectionKey`.
    pub header_protection_key: HeaderCipherKey,
    /// `ContentPaddingAddition`.
    pub content_padding_addition: UintRange,
    /// Randomized timing ranges (`device.timings.*`); zero = defaults.
    pub rekey_after_time: UintRange,
    pub rekey_timeout: UintRange,
    pub reject_after_time: UintRange,
    pub keepalive_timeout: UintRange,
    pub max_handshake_attempts: UintRange,
    /// `RandomTrailers` / `DisableCookies`.
    pub random_trailers: bool,
    pub disable_cookies: bool,
}

impl Drop for AwgParams {
    fn drop(&mut self) {
        self.header_protection_key.clear();
    }
}

impl Default for AwgParams {
    fn default() -> Self {
        AwgParams {
            // Go `NewDevice` seeds the standard WireGuard message types
            // (`device.go:344-351`), so a fresh device `get` reports
            // h1=1 h2=2 h3=3 h4=4, and the UAPI H-overlap check passes before
            // any `awg` keys are set.
            h1: UintRange::from_u32(1, 1),
            h2: UintRange::from_u32(2, 2),
            h3: UintRange::from_u32(3, 3),
            h4: UintRange::from_u32(4, 4),
            s1: 0,
            s2: 0,
            s3: 0,
            s4: 0,
            jc: 0,
            jmin: 0,
            jmax: 0,
            ipackets: std::array::from_fn(|_| None),
            header_protection_key: HeaderCipherKey::from_bytes([0u8; 32]),
            content_padding_addition: UintRange::from_u32(0, 0),
            rekey_after_time: UintRange::from_u32(0, 0),
            rekey_timeout: UintRange::from_u32(0, 0),
            reject_after_time: UintRange::from_u32(0, 0),
            keepalive_timeout: UintRange::from_u32(0, 0),
            max_handshake_attempts: UintRange::from_u32(0, 0),
            random_trailers: false,
            disable_cookies: false,
        }
    }
}

/// `HeaderCipherNonceSize` (`noise-types.go:23`): minimum `S1`-`S4` when a
/// header-protection key is configured.
pub const HEADER_CIPHER_NONCE_SIZE: u32 = 12;

/// Maximum UDP payload size over IPv4 (`65535 - 20 IPv4 - 8 UDP`).
pub const MAX_UDP_PAYLOAD_V4: usize = 65507;
/// Maximum UDP payload size over IPv6 (`65535 - 8 UDP`).
pub const MAX_UDP_PAYLOAD_V6: usize = 65527;

impl AwgParams {
    /// Validates the cross-field constraints enforced by
    /// `ipcSetDevice.mergeWithDevice` (`uapi.go:824-859`):
    ///
    /// * `H1`-`H4` must not overlap;
    /// * when a header-protection key is set, every `S1`-`S4` must be at least
    ///   [`HEADER_CIPHER_NONCE_SIZE`];
    /// * `jmin <= jmax` always (matching upstream `08fe3d33`).
    ///
    /// It also bounds the junk parameters, which Go does not (R1, a deliberate
    /// deviation): always `jc <=` [`MAX_JUNK_COUNT`], and while junk is on
    /// (`jc > 0`) `jmax <=` [`MAX_JUNK_SIZE`]. With junk off nothing is drawn,
    /// so oversized `jmax` values are accepted (provided `jmin <= jmax`), and
    /// turning junk on over an oversized stored bound is rejected unless brought
    /// back in range in the same request.
    ///
    /// [`MAX_JUNK_SIZE`]: crate::awg::junk::MAX_JUNK_SIZE
    /// [`MAX_JUNK_COUNT`]: crate::awg::junk::MAX_JUNK_COUNT
    pub fn validate(&self) -> Result<(), String> {
        use crate::awg::junk::{MAX_JUNK_COUNT, MAX_JUNK_SIZE};

        let headers = [self.h1, self.h2, self.h3, self.h4];
        for i in 0..headers.len() {
            for j in (i + 1)..headers.len() {
                if headers[i].overlap(headers[j]) {
                    return Err("headers must not overlap".to_string());
                }
            }
        }

        if !self.header_protection_key.is_zero() {
            let paddings = [self.s1, self.s2, self.s3, self.s4];
            for (i, padding) in paddings.iter().enumerate() {
                if *padding < HEADER_CIPHER_NONCE_SIZE {
                    return Err(format!(
                        "S{} must be at least {} to use header protection, got {}",
                        i + 1,
                        HEADER_CIPHER_NONCE_SIZE,
                        padding
                    ));
                }
            }
        }

        if self.jc > MAX_JUNK_COUNT {
            return Err(format!("jc must not exceed {MAX_JUNK_COUNT}"));
        }
        if self.jmin > self.jmax {
            return Err(format!(
                "jmin ({}) must not be greater than jmax ({})",
                self.jmin, self.jmax
            ));
        }
        // The upper bound matters only while junk is drawn.
        if self.jc > 0 && self.jmax > MAX_JUNK_SIZE {
            return Err(format!("jmax must not exceed {MAX_JUNK_SIZE}"));
        }

        // Bound S1-S4 so every message kind fits inside the maximum IPv4 UDP
        // payload (`MAX_UDP_PAYLOAD_V4` = 65507 bytes).
        let s_limits = [
            (
                "s1",
                self.s1,
                MAX_UDP_PAYLOAD_V4 - crate::device::noise::MESSAGE_INITIATION_SIZE,
            ),
            (
                "s2",
                self.s2,
                MAX_UDP_PAYLOAD_V4 - crate::device::noise::MESSAGE_RESPONSE_SIZE,
            ),
            (
                "s3",
                self.s3,
                MAX_UDP_PAYLOAD_V4 - crate::device::noise::MESSAGE_COOKIE_REPLY_SIZE,
            ),
            (
                "s4",
                self.s4,
                MAX_UDP_PAYLOAD_V4 - crate::device::noise::MESSAGE_TRANSPORT_SIZE,
            ),
        ];
        for (name, value, limit) in s_limits {
            if value as usize > limit {
                return Err(format!("{name} ({value}) must not exceed {limit}"));
            }
        }

        // Reject exact wire-size collisions across handshake/cookie kinds so
        // `S1 + 148`, `S2 + 92`, and `S3 + 64` are always unambiguous.
        let init_size = self.s1 as usize + crate::device::noise::MESSAGE_INITIATION_SIZE;
        let resp_size = self.s2 as usize + crate::device::noise::MESSAGE_RESPONSE_SIZE;
        let cookie_size = self.s3 as usize + crate::device::noise::MESSAGE_COOKIE_REPLY_SIZE;
        if init_size == resp_size {
            return Err(format!(
                "s1 ({}) + 148 and s2 ({}) + 92 must not collide at the same wire size ({init_size})",
                self.s1, self.s2
            ));
        }
        if init_size == cookie_size {
            return Err(format!(
                "s1 ({}) + 148 and s3 ({}) + 64 must not collide at the same wire size ({init_size})",
                self.s1, self.s3
            ));
        }
        if resp_size == cookie_size {
            return Err(format!(
                "s2 ({}) + 92 and s3 ({}) + 64 must not collide at the same wire size ({resp_size})",
                self.s2, self.s3
            ));
        }

        // Reject `0-N` (`lo == 0 && hi > 0`) on timing and attempt ranges: `0`
        // (i.e. `0-0`) disables the override and uses protocol defaults, while
        // `lo == 0 && hi > 0` would permit 0 s timer spin storms or disable
        // outgoing initiation rate-limiting (`rekey_min_timeout == 0`).
        for (name, range) in [
            ("rekey_after_time", self.rekey_after_time),
            ("rekey_timeout", self.rekey_timeout),
            ("reject_after_time", self.reject_after_time),
            ("keepalive_timeout", self.keepalive_timeout),
            ("max_handshake_attempts", self.max_handshake_attempts),
        ] {
            if !range.is_zero() && range.lo() == 0 {
                return Err(format!(
                    "{name} lower bound must be at least 1 when enabled (got {range})"
                ));
            }
        }

        Ok(())
    }

    /// Reports whether `value` falls inside any handshake or cookie message
    /// type range (`H1`, `H2`, or `H3`).
    pub fn is_handshake_type(&self, value: u32) -> bool {
        self.h1.contains(value) || self.h2.contains(value) || self.h3.contains(value)
    }

    /// `maxHandshakeAttemps` (`timers.go:310`): configured value or the
    /// protocol default when disabled.
    pub fn max_handshake_attempts(&self) -> u32 {
        if self.max_handshake_attempts.is_zero() {
            MAX_TIMER_HANDSHAKES
        } else {
            self.max_handshake_attempts.pick_one_random()
        }
    }

    /// `rekeyMinTimeout` (`timers.go:300`): low end of the rekey timeout.
    pub fn rekey_min_timeout(&self) -> Duration {
        let secs = if self.rekey_timeout.is_zero() {
            REKEY_TIMEOUT_SECS
        } else {
            self.rekey_timeout.lo() as u64
        };
        Duration::from_secs(secs)
    }

    /// `keychainExpireTime` (`timers.go:290`): high end of reject-after-time.
    pub fn keychain_expire_time(&self) -> Duration {
        let secs = if self.reject_after_time.is_zero() {
            REJECT_AFTER_TIME_SECS
        } else {
            self.reject_after_time.hi() as u64
        };
        Duration::from_secs(secs)
    }

    /// `keyRefreshTimeoutSending` (`timers.go:262`).
    pub fn key_refresh_timeout_sending(&self) -> Duration {
        let secs = if self.rekey_after_time.is_zero() {
            REKEY_AFTER_TIME_SECS
        } else {
            self.rekey_after_time.pick_one_random() as u64
        };
        Duration::from_secs(secs)
    }

    /// `keyRefreshTimeoutReceiving` (`timers.go:272`).
    pub fn key_refresh_timeout_receiving(&self) -> Duration {
        let reject = if self.reject_after_time.is_zero() {
            REJECT_AFTER_TIME_SECS
        } else {
            self.reject_after_time.pick_one_random() as u64
        };
        let keepalive = if self.keepalive_timeout.is_zero() {
            KEEPALIVE_TIMEOUT_SECS
        } else {
            self.keepalive_timeout.lo() as u64
        };
        let rekey = if self.rekey_timeout.is_zero() {
            REKEY_TIMEOUT_SECS
        } else {
            self.rekey_timeout.lo() as u64
        };
        Duration::from_secs(reject.saturating_sub(keepalive).saturating_sub(rekey))
    }
}

/// Log severity (T1.14). Ordered least- to most-severe: a message at severity
/// `S` is emitted when `S <= logger.level`, exactly like Go's
/// `NewLogger(level, ...)` (`logger.go:41-46`) where a higher number is more
/// verbose.
///
/// The Go reference only exposes `Silent`/`Error`/`Verbose`; the extra levels
/// are accepted by the CLI logger, but the device core only ever calls
/// [`Logger::verbosef`] and [`Logger::errorf`] (tagged `DEBUG` and `ERROR`,
/// matching Go's `logf("DEBUG")`/`logf("ERROR")`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    Silent = 0,
    Error = 1,
    Info = 2,
    Debug = 3,
    Verbose = 4,
    Trace = 5,
}

impl LogLevel {
    /// Parses the `LOG_LEVEL` environment value, matching `main.go:100-110`:
    /// `verbose`/`debug` → verbose, `error` → error, `silent` → silent, and
    /// anything else (including unset) → error.
    pub fn from_env(value: Option<&str>) -> LogLevel {
        match value {
            Some("verbose") | Some("debug") => LogLevel::Verbose,
            Some("error") => LogLevel::Error,
            Some("silent") => LogLevel::Silent,
            _ => LogLevel::Error,
        }
    }

    /// The level tag printed before the message.
    const fn tag(self) -> &'static str {
        match self {
            LogLevel::Trace => "TRACE",
            LogLevel::Verbose => "DEBUG",
            LogLevel::Debug => "DEBUG",
            LogLevel::Info => "INFO",
            LogLevel::Error => "ERROR",
            LogLevel::Silent => "",
        }
    }
}

/// Minimal hand-rolled logger (no external dependency, keeps the static musl
/// binary small).
///
/// Format: `LEVEL: (iface) YYYY/MM/DD HH:MM:SS message`, exactly as Go's
/// `log.New(os.Stdout, "DEBUG: "+prepend, log.Ldate|log.Ltime)` writes it
/// (`logger.go:39`): the prefix comes before the local date and time. Output
/// goes to **stdout** like Go. It is `Copy` so it can live inside [`Device`]
/// without a lifetime or allocation. A line the level hides costs one
/// comparison and formats nothing.
#[derive(Debug, Clone, Copy)]
pub struct Logger {
    level: LogLevel,
    prefix: &'static str,
}

impl Default for Logger {
    fn default() -> Self {
        Logger::new()
    }
}

impl Logger {
    /// A logger that discards everything (used by unit tests).
    pub const fn new() -> Self {
        Logger {
            level: LogLevel::Silent,
            prefix: "",
        }
    }

    /// A logger at `level` with the given prepended `prefix` (e.g. `"(awg0) "`).
    pub const fn with_level(level: LogLevel, prefix: &'static str) -> Self {
        Logger { level, prefix }
    }

    /// A verbose logger that discards the interface prefix (test seam).
    pub const fn verbose() -> Self {
        Logger {
            level: LogLevel::Verbose,
            prefix: "",
        }
    }

    /// The configured threshold.
    pub const fn level(&self) -> LogLevel {
        self.level
    }

    /// Whether verbose logging is enabled.
    pub const fn is_verbose(&self) -> bool {
        matches!(self.level, LogLevel::Verbose | LogLevel::Trace)
    }

    /// `device.log.Verbosef` (`logger.go:42`).
    #[inline]
    pub fn verbosef(&self, msg: fmt::Arguments<'_>) {
        self.log(LogLevel::Verbose, msg);
    }

    /// `device.log.Errorf` (`logger.go:45`).
    #[inline]
    pub fn errorf(&self, msg: fmt::Arguments<'_>) {
        self.log(LogLevel::Error, msg);
    }

    /// Extra level below `verbosef` (accepted but unused by the core today).
    #[inline]
    pub fn tracef(&self, msg: fmt::Arguments<'_>) {
        self.log(LogLevel::Trace, msg);
    }

    /// Extra level above `verbosef` (accepted but unused by the core today).
    #[inline]
    pub fn debugf(&self, msg: fmt::Arguments<'_>) {
        self.log(LogLevel::Debug, msg);
    }

    /// Extra level for informational lines (accepted but unused by the core).
    #[inline]
    pub fn infof(&self, msg: fmt::Arguments<'_>) {
        self.log(LogLevel::Info, msg);
    }

    /// The level check, inlined where a line is logged; everything that
    /// formats sits behind it, out of line.
    #[inline]
    fn log(&self, level: LogLevel, msg: fmt::Arguments<'_>) {
        if level <= self.level {
            self.write(level, msg);
        }
    }

    /// Formats one line and writes it in one piece, so lines from several
    /// threads never interleave.
    #[cold]
    #[inline(never)]
    fn write(&self, level: LogLevel, msg: fmt::Arguments<'_>) {
        #[cfg(test)]
        if log_capture::keep(self, level, &msg) {
            return;
        }
        let line = self.line(level, msg);
        let _ = std::io::Write::write_all(&mut std::io::stdout().lock(), line.as_bytes());
    }

    /// One line as it is written, newline included: Go's logger writes its
    /// prefix, `LEVEL: ` and the interface, before the `Ldate|Ltime` stamp
    /// (`logger.go:39`).
    fn line(&self, level: LogLevel, msg: fmt::Arguments<'_>) -> String {
        format!(
            "{}: {}{} {}\n",
            level.tag(),
            self.prefix,
            format_timestamp(),
            msg
        )
    }
}

/// Go's lines for one of the device's threads, logged as each goroutine logs
/// its own (`Routine: TUN reader - started`, then `- stopped` as it ends, e.g.
/// `send.go:297-304`): the start line at once, the stop line when this is
/// dropped, so every way out of the thread logs it.
pub(super) struct Routine {
    logger: Logger,
    name: &'static str,
    number: Option<usize>,
}

impl Routine {
    /// Logs the start of routine `name`, numbered as Go numbers its workers
    /// when `number` is given.
    pub(super) fn start(logger: Logger, name: &'static str, number: Option<usize>) -> Routine {
        let routine = Routine {
            logger,
            name,
            number,
        };
        logger.verbosef(format_args!("Routine: {routine} - started"));
        routine
    }
}

impl fmt::Display for Routine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.number {
            Some(number) => write!(f, "{} {number}", self.name),
            None => f.write_str(self.name),
        }
    }
}

impl Drop for Routine {
    fn drop(&mut self) {
        self.logger
            .verbosef(format_args!("Routine: {self} - stopped"));
    }
}

/// Test seam: collects what is logged instead of printing it, so a test can
/// see which lines went out and at which level.
#[cfg(test)]
pub(crate) mod log_capture {
    use std::cell::RefCell;
    use std::fmt;
    use std::sync::{Mutex, MutexGuard, PoisonError};

    use super::{LogLevel, Logger};

    /// What a capture on this thread keeps of each line.
    enum Kept {
        Messages(Vec<(LogLevel, String)>),
        Lines(Vec<String>),
    }

    thread_local! {
        static KEPT: RefCell<Option<Kept>> = const { RefCell::new(None) };
    }

    /// The lines kept for each logger prefix being captured.
    type ByPrefix = Vec<(&'static str, Vec<(LogLevel, String)>)>;

    /// Captures by logger prefix, from any thread (see [`capture_prefix`]).
    static BY_PREFIX: Mutex<ByPrefix> = Mutex::new(Vec::new());

    fn by_prefix() -> MutexGuard<'static, ByPrefix> {
        BY_PREFIX.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs `f` and returns what it logged on this thread, each message with
    /// its level. Only lines the logger's own level lets through are
    /// collected.
    pub(crate) fn capture(f: impl FnOnce()) -> Vec<(LogLevel, String)> {
        KEPT.with(|kept| *kept.borrow_mut() = Some(Kept::Messages(Vec::new())));
        f();
        match KEPT.with(|kept| kept.borrow_mut().take()) {
            Some(Kept::Messages(messages)) => messages,
            _ => Vec::new(),
        }
    }

    /// Runs `f` and returns the whole lines it logged on this thread, exactly
    /// as they would have been written, newline included.
    pub(crate) fn capture_lines(f: impl FnOnce()) -> Vec<String> {
        KEPT.with(|kept| *kept.borrow_mut() = Some(Kept::Lines(Vec::new())));
        f();
        match KEPT.with(|kept| kept.borrow_mut().take()) {
            Some(Kept::Lines(lines)) => lines,
            _ => Vec::new(),
        }
    }

    /// Releases a [`capture_prefix`] registration when dropped, panic or not
    /// (H4.5): without this, a test that panics while its prefix is
    /// registered leaves it in [`BY_PREFIX`] for the rest of the process,
    /// silently swallowing every later line with that prefix.
    struct PrefixGuard(&'static str);

    impl Drop for PrefixGuard {
        fn drop(&mut self) {
            let mut all = by_prefix();
            if let Some(at) = all.iter().position(|(kept, _)| *kept == self.0) {
                all.remove(at);
            }
        }
    }

    /// Runs `f` and returns what loggers with `prefix` logged meanwhile, on
    /// any thread: the lines a device's own threads write. The prefix must be
    /// one no other test uses.
    pub(crate) fn capture_prefix(
        prefix: &'static str,
        f: impl FnOnce(),
    ) -> Vec<(LogLevel, String)> {
        by_prefix().push((prefix, Vec::new()));
        let _guard = PrefixGuard(prefix);
        f();
        let mut all = by_prefix();
        let at = all
            .iter()
            .position(|(kept, _)| *kept == prefix)
            .expect("registered above");
        all.remove(at).1
    }

    /// Keeps a line if something is collecting it; returns whether it did.
    pub(super) fn keep(logger: &Logger, level: LogLevel, msg: &fmt::Arguments<'_>) -> bool {
        let kept = KEPT.with(|kept| match kept.borrow_mut().as_mut() {
            Some(Kept::Messages(messages)) => {
                messages.push((level, msg.to_string()));
                true
            }
            Some(Kept::Lines(lines)) => {
                lines.push(logger.line(level, *msg));
                true
            }
            None => false,
        });
        if kept || logger.prefix.is_empty() {
            return kept;
        }
        match by_prefix()
            .iter_mut()
            .find(|(kept, _)| *kept == logger.prefix)
        {
            Some((_, messages)) => {
                messages.push((level, msg.to_string()));
                true
            }
            None => false,
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// Whether `prefix` is still registered in [`BY_PREFIX`].
        fn is_registered(prefix: &str) -> bool {
            by_prefix().iter().any(|(kept, _)| *kept == prefix)
        }

        /// H4.5: a panic inside `f` must release `prefix`'s registration all
        /// the same, or it swallows every later line with that prefix for the
        /// rest of the test process (`Drop` runs on unwind, not only on a
        /// normal return).
        #[test]
        fn capture_prefix_releases_its_registration_when_f_panics() {
            let prefix = "(capture-prefix-panic-test) ";
            let result = std::panic::catch_unwind(|| {
                capture_prefix(prefix, || panic!("boom"));
            });
            assert!(result.is_err(), "the panic should still propagate");
            assert!(!is_registered(prefix), "left registered after a panic");
        }
    }
}

/// `YYYY/MM/DD HH:MM:SS` in local time (`log.Ldate|log.Ltime` in Go).
fn format_timestamp() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_timestamp_secs(secs)
}

/// Formats a Unix epoch timestamp (`secs`) using `libc::time_t` so 32-bit
/// `time64` targets (such as `armv7-unknown-linux-musleabihf`) compile cleanly
/// and do not truncate at Y2038.
fn format_timestamp_secs(secs: u64) -> String {
    // `libc::localtime_r` takes `*const libc::time_t`, which `libc` 0.2 marks
    // deprecated on 32-bit musl targets pending the musl 1.2 time64 switch.
    #[allow(deprecated)]
    let now: libc::time_t = secs.try_into().unwrap_or(libc::time_t::MAX);
    // SAFETY: `localtime_r` writes into a zero-initialised `tm`; `now` is a
    // valid `libc::time_t`.
    unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&now, &mut tm).is_null() {
            return String::from("1970/01/01 00:00:00");
        }
        format!(
            "{:04}/{:02}/{:02} {:02}:{:02}:{:02}",
            tm.tm_year + 1900,
            tm.tm_mon + 1,
            tm.tm_mday,
            tm.tm_hour,
            tm.tm_min,
            tm.tm_sec
        )
    }
}

/// Maximum number of configured peers (`MaxPeers`).
pub const MAX_PEERS: usize = 1 << 16;

/// Default TUN MTU.
///
/// Go's `device/tun.go` uses 1420 and relies on the platform (`wg-quick`) to set
/// the real MTU. Our daemon has no `wg-quick`, and AWG 3.1's `RandomTrailers` /
/// `ContentPaddingAddition` pad every packet up to the observed maximum — so a
/// 1420 TUN overflows the underlay path and bulk TCP collapses (measured:
/// 1420 → ~0.4 Mbit/s, 1280 → ~90 Mbit/s against a real server). Amnezia's own
/// clients use 1280 (Android `GoBackend.java:409`
/// `builder.setMtu(config...getMtu().orElse(1280))`), so we match that. The
/// daemon takes, first found, the `WG_MTU` environment variable, the `mtu=`
/// first line of the `--config` file, then this (`resolve_mtu` in `main.rs`).
pub const DEFAULT_MTU: u32 = 1280;

/// Handshake queue capacity (`QueueHandshakeSize`); the under-load threshold is
/// capacity/8 (`device.go:261`).
pub const QUEUE_HANDSHAKE_SIZE: usize = 1024;

/// How long the device stays under load after a full handshake queue
/// (`UnderLoadAfterTime`).
pub const UNDER_LOAD_AFTER_TIME: Duration = Duration::from_secs(1);

/// Which session kind a device index table entry refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexKind {
    /// A handshake currently being negotiated.
    Handshake,
    /// A derived symmetric keypair.
    Keypair,
}

/// An index table entry: the owning peer key and the session kind.
///
/// Go stores a `*Peer` plus optional handshake/keypair pointers; the
/// single-threaded port stores the peer **key** so there are no back-pointers
/// and the entry is `Copy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexEntry {
    /// Owning peer's static public key.
    pub peer: PublicKey,
    /// Session kind occupying this index.
    pub kind: IndexKind,
}

/// Peer-table errors (`errors.New` sites in `device.go`/`peer.go`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceError {
    /// The device is closed (or closing).
    Closed,
    /// [`MAX_PEERS`] peers are already configured.
    TooManyPeers,
    /// A peer with that public key already exists.
    DuplicatePeer,
}

impl fmt::Display for DeviceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DeviceError::Closed => f.write_str("device closed"),
            DeviceError::TooManyPeers => f.write_str("too many peers"),
            DeviceError::DuplicatePeer => f.write_str("adding existing peer"),
        }
    }
}

impl std::error::Error for DeviceError {}

/// Device lifecycle state (`deviceState`). Transitions: `down <-> up`,
/// `up -> closed`, and once closed always closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceState {
    Down,
    Up,
    Closed,
}

/// The state's name as Go's log prints it (`devicestate_string.go`).
impl fmt::Display for DeviceState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            DeviceState::Down => "Down",
            DeviceState::Up => "Up",
            DeviceState::Closed => "Closed",
        })
    }
}

type CachedPeers = Arc<HashMap<PublicKey, Arc<Peer>>>;

/// Reusable non-secret routing parts from the last snapshot so clearing
/// `Device::snapshot` in [`Device::params_mut`] immediately drops and wipes
/// the old `AwgParams` (`header_protection_key`) without forcing a full clone
/// of the peer table, index table, or allowed-IPs trie on the next snapshot.
#[derive(Default)]
struct SnapshotPartsCache {
    peers: Option<(u64, CachedPeers)>,
    index_table: Option<(u64, Arc<IndexTable<IndexEntry>>)>,
    allowed_ips: Option<(u64, Arc<AllowedIPs<PublicKey>>)>,
}

impl SnapshotPartsCache {
    fn clear(&mut self) {
        self.peers = None;
        self.index_table = None;
        self.allowed_ips = None;
    }
}

/// The WireGuard/AmneziaWG device core.
///
/// Owned by the epoll loop thread (T1.12); every mutating method takes
/// `&mut self`. There are deliberately no internal locks. [`Device::new`]
/// accepts optional TUN/bind handles so the state machine and peer table are
/// unit-testable without `CAP_NET_ADMIN`; `None` means "no I/O wired yet".
///
/// Fields are `pub(super)` so the sibling data-path modules (`device::send`,
/// `device::receive`, `device::run`) can access them directly. Direct field
/// access (rather than accessor methods) also lets the borrow checker see
/// disjoint borrows of e.g. `self.private_key` while a peer is borrowed
/// mutably.
pub struct Device {
    pub(super) state: DeviceState,
    /// Shared so the per-packet path can hold the TUN while the device acts as
    /// its control plane, and so worker threads can share it.
    pub(super) tun: Option<Arc<Tun>>,
    /// Shared for the same reason as `tun`.
    pub(super) bind: Option<Arc<UdpBind>>,
    /// Whether a bind was configured at construction (controls reopen-on-up).
    has_bind: bool,
    /// Port used when (re)opening the bind.
    listen_port: u16,
    /// `SO_MARK` value reported by UAPI `get` (`device.net.fwmark`).
    fwmark: u32,
    /// Whether an existing pre-created `self.bind` needs rebinding on `up()`
    /// because `listen_port` was changed while `Down`.
    bind_port_dirty: bool,
    /// `SO_MARK` currently applied to `self.bind` (when `self.bind.is_some()`).
    bind_fwmark: u32,
    /// UAPI UNIX-domain listener (T1.13); `None` until bound by the CLI/loop.
    pub(crate) uapi_listener: Option<crate::ipc::UapiListener>,
    /// Accepted UAPI client connections serviced by the epoll loop (T1.13),
    /// by descriptor.
    pub(crate) uapi_clients: HashMap<RawFd, crate::ipc::UapiConn>,
    /// Client descriptors that hit the per-wake request cap and still have
    /// complete/buffered input waiting for the next loop turn.
    pub(crate) uapi_pending: VecDeque<RawFd>,
    /// When `EPOLLIN` on the UAPI listener is temporarily paused after
    /// `EMFILE`/`ENFILE`, the deadline at which to re-arm it (also cleared
    /// immediately when an active client closes).
    pub(crate) uapi_accept_retry_at: Option<Instant>,
    /// Total buffered input+output bytes currently held across `uapi_clients`.
    pub(crate) uapi_buffered_bytes: usize,
    /// Aggregate memory cap across all connected UAPI clients.
    pub(crate) uapi_max_total_bytes: usize,
    /// Idle timeout before an inactive UAPI client is closed and reaped.
    pub(crate) uapi_idle_timeout: Duration,
    pub(super) private_key: PrivateKey,
    pub(super) public_key: PublicKey,
    /// Shared handles: a data thread takes an `Arc` and lets go of the table,
    /// so the table's own lock never spans packet processing.
    pub(super) peers: HashMap<PublicKey, Arc<Peer>>,
    /// Only the control thread builds initiations. Keep optional relay
    /// material out of worker snapshots and allocate it only for opted-in peers.
    pub(crate) relays: HashMap<PublicKey, Box<crate::awg::relay::Relay>>,
    /// Configured peer limit; always [`MAX_PEERS`] outside tests.
    max_peers: usize,
    pub(super) allowed_ips: AllowedIPs<PublicKey>,
    pub(super) index_table: IndexTable<IndexEntry>,
    pub(super) cookie_checker: CookieChecker,
    pub(super) ratelimiter: RateLimiter,
    /// Separate per-source rate limiter for unauthenticated cookie reply
    /// emission so spoofed MAC1-valid floods cannot amplify traffic or starve
    /// legitimate peers' valid-MAC2 rate-limit buckets.
    pub(super) cookie_ratelimiter: RateLimiter,
    /// Per-source and global byte-rate token bucket capping outbound cookie
    /// reply bandwidth across arbitrary valid `S3` sizes.
    pub(super) cookie_byte_budget: CookieByteBudget,
    pub(super) params: AwgParams,
    under_load_until: Option<Instant>,
    pub(super) event_tx: EventSender,
    pub(super) queue: EventQueue,
    pub(super) logger: Logger,
    /// Per-peer timer deadlines (T1.11). Single-threaded; see `timers.rs`.
    pub(crate) timers: Timers,
    /// `epoll` fd owned by the run loop (T1.12); `-1` when not running.
    pub(super) poll_fd: RawFd,
    #[cfg(test)]
    pub(super) first_wait: Option<std::sync::mpsc::Sender<(libc::c_int, super::dataplane::Waker)>>,
    /// `eventfd` used to wake the loop when events are queued (T1.12); `-1`
    /// when not running. Senders and workers use owned duplicates.
    pub(super) wake_fd: RawFd,
    /// Route socket the run loop watches for changes to the TUN's MTU
    /// (`link.rs`); `None` when not running, or when the watch did not start.
    pub(super) link_watch: Option<crate::tun::LinkWatch>,
    /// Route sockets the run loop watches to drop sticky sources that the
    /// routes no longer lead through (`route.rs`); `None` when not running,
    /// or when the watch did not start.
    pub(super) route_watch: Option<super::route::RouteWatch>,
    /// Bounded cursor queue of peer keys whose sticky routes remain to be
    /// verified after a netlink route change.
    pub(super) route_sweep_pending: VecDeque<PublicKey>,
    /// Per-family transient UDP RX backoff state (`ENOBUFS`/`ENOMEM`).
    pub(super) rx_retry: super::sink::RxBackoffState,
    /// Pre-built `recvmmsg` state for the UDP receive path. Held here so the
    /// buffers and headers are built once, not per wake.
    pub(super) udp_batch: Option<crate::conn::RecvBatch>,
    /// Receive-side scratch (plaintext buffer and TUN coalescer) for the
    /// single-threaded loop; worker threads keep their own.
    pub(super) rx_scratch: super::receive::RxScratch,
    /// What the data threads share with this one: the published routing view,
    /// the device state and the segmentation counters. Always present: the
    /// inline data path keeps its counters there too.
    pub(super) data: Arc<super::dataplane::DataShared>,
    /// Data-plane threads; 1 runs the per-packet path inline on this thread.
    pub(super) workers: usize,
    /// The view last handed to the data threads.
    pub(super) published: Option<Arc<super::snapshot::Snapshot>>,
    /// The running data threads, if any.
    pub(super) threads: Option<super::dataplane::DataThreads>,
    /// Handshake messages waiting behind the one being handled, which the load
    /// check reads as Go reads the length of its handshake queue
    /// (`device.go:261`). Whoever hands a handshake message to the control
    /// plane sets it first: the data threads' counted hand-off
    /// (`apply_data_event`), or the inline drain (`Sink::handshake_message`).
    pub(super) handshake_backlog: usize,
    /// Generations for the sources that have no counter of their own: the peer
    /// table (`new_peer`/`remove_peer`), the parameters (`params_mut`), and the
    /// static identity / MAC1 key (`set_private_key`).
    peers_generation: u64,
    params_generation: u64,
    keys_generation: u64,
    /// The last snapshot handed out; reused while no source has moved.
    snapshot: Option<Arc<super::snapshot::Snapshot>>,
    /// Cached non-secret routing parts from the last snapshot (see
    /// [`SnapshotPartsCache`]).
    snapshot_parts: SnapshotPartsCache,
    /// Reusable buffer for the TUN read path, same reason.
    pub(super) tun_buf: Vec<u8>,
    /// Test-only capture of packets that passed the inbound allowed-IP check
    /// (lets the loopback test observe the reject branch without a TUN).
    #[cfg(test)]
    pub(super) tun_writes: Vec<Vec<u8>>,
}

impl Device {
    /// Creates a device (`NewDevice`).
    ///
    /// `tun`/`bind` are `None` in unit tests and `Some` once T1.12/T1.14 wire
    /// real I/O. When a bind is supplied, `up` reopens it on the recorded port
    /// after a `down`.
    pub fn new(tun: Option<Tun>, bind: Option<UdpBind>, logger: Logger) -> Device {
        let (event_tx, event_rx) = event_channel();
        let private_key = PrivateKey::zero();
        let public_key = private_key.public_key();
        let listen_port = bind.as_ref().map(|bind| bind.port()).unwrap_or(0);
        let has_bind = bind.is_some();

        Device {
            state: DeviceState::Down,
            tun: tun.map(Arc::new),
            bind: bind.map(Arc::new),
            has_bind,
            listen_port,
            fwmark: 0,
            bind_port_dirty: false,
            bind_fwmark: 0,
            uapi_listener: None,
            uapi_clients: HashMap::new(),
            uapi_pending: VecDeque::new(),
            uapi_accept_retry_at: None,
            uapi_buffered_bytes: 0,
            uapi_max_total_bytes: crate::ipc::MAX_UAPI_TOTAL_BYTES,
            uapi_idle_timeout: crate::ipc::UAPI_IDLE_TIMEOUT,
            private_key,
            public_key,
            peers: HashMap::new(),
            relays: HashMap::new(),
            max_peers: MAX_PEERS,
            allowed_ips: AllowedIPs::new(),
            index_table: IndexTable::new(),
            cookie_checker: CookieChecker::new(&public_key),
            ratelimiter: RateLimiter::new(),
            cookie_ratelimiter: RateLimiter::new(),
            cookie_byte_budget: CookieByteBudget::new(),
            params: AwgParams::default(),
            under_load_until: None,
            event_tx,
            queue: EventQueue::new(event_rx),
            logger,
            timers: Timers::new(),
            poll_fd: -1,
            #[cfg(test)]
            first_wait: None,
            wake_fd: -1,
            link_watch: None,
            route_watch: None,
            route_sweep_pending: VecDeque::new(),
            rx_retry: super::sink::RxBackoffState::new(),
            udp_batch: Some(crate::conn::RecvBatch::default()),
            rx_scratch: super::receive::RxScratch::default(),
            data: Arc::new(super::dataplane::DataShared::new()),
            workers: 1,
            published: None,
            threads: None,
            handshake_backlog: 0,
            peers_generation: 0,
            params_generation: 0,
            keys_generation: 0,
            snapshot: None,
            snapshot_parts: SnapshotPartsCache::default(),
            tun_buf: vec![0u8; crate::device::send::MAX_MESSAGE_SIZE],
            #[cfg(test)]
            tun_writes: Vec::new(),
        }
    }

    /// Segmented TUN reads, the segments they carried, and buffers dropped
    /// for an unusable header.
    pub fn gso_split_stats(&self) -> (u64, u64, u64) {
        self.data.split_stats()
    }

    /// The current lifecycle state.
    pub fn state(&self) -> DeviceState {
        self.state
    }

    /// Whether the device is up (or attempting to come up).
    pub fn is_up(&self) -> bool {
        self.state == DeviceState::Up
    }

    /// Whether the device is down.
    pub fn is_down(&self) -> bool {
        self.state == DeviceState::Down
    }

    /// Whether the device is closed (or closing).
    pub fn is_closed(&self) -> bool {
        self.state == DeviceState::Closed
    }

    /// Every state change goes through here, so the data threads see it too.
    fn set_state(&mut self, state: DeviceState) {
        self.state = state;
        self.data.set_state(state);
    }

    /// Brings the device up (`Up`). Once closed this is a no-op.
    pub fn up(&mut self) -> io::Result<()> {
        self.transition(DeviceState::Up, |device| device.up_locked())
    }

    /// Brings the device down (`Down`). Once closed this is a no-op.
    pub fn down(&mut self) -> io::Result<()> {
        self.transition(DeviceState::Down, |device| device.down_locked())
    }

    /// Closes the device forever (`Close`): closes TUN/bind, stops and removes
    /// all peers, and marks the state closed. Idempotent.
    pub fn close(&mut self) {
        if self.state == DeviceState::Closed {
            return;
        }
        self.set_state(DeviceState::Closed);
        self.logger.verbosef(format_args!("Device closing"));

        // The data threads let go of the TUN and the sockets first, so both are
        // closed here, with their errors reported, rather than whenever the
        // last thread happens to drop them.
        self.stop_data_threads();

        if let Some(tun) = self.tun.take() {
            // If a data thread still holds a handle, the descriptor closes when
            // the last one lets go and there is no error to report here.
            if let Ok(tun) = Arc::try_unwrap(tun) {
                if let Err(err) = tun.close() {
                    self.logger.errorf(format_args!("TUN close failed: {err}"));
                }
            }
        }
        if let Err(err) = self.down_locked() {
            self.logger.errorf(format_args!("Bind close failed: {err}"));
        }
        self.remove_all_peers();
        self.route_sweep_pending.clear();
        self.rx_retry.clear_all();
        self.queue.clear();
        self.close_uapi();
        self.private_key.clear();
        self.params.header_protection_key.clear();
        self.cookie_checker.clear();
        self.snapshot = None;
        self.published = None;
        self.snapshot_parts.clear();
        self.data
            .publish(Arc::new(super::snapshot::Snapshot::empty()));

        self.logger.verbosef(format_args!("Device closed"));
    }

    /// The device's static public key.
    pub fn device_public_key(&self) -> PublicKey {
        self.public_key
    }

    /// The device's logger (the UAPI layer logs through it).
    pub(crate) fn logger(&self) -> Logger {
        self.logger
    }

    /// Access the AWG obfuscation parameters (placeholder until T1.13).
    pub fn params(&self) -> &AwgParams {
        &self.params
    }

    /// Mutable AWG obfuscation parameters.
    pub fn params_mut(&mut self) -> &mut AwgParams {
        // Handing out `&mut` counts as a change: whatever the caller does with
        // it, the next snapshot must not reuse the old parameters. Dropping
        // `self.snapshot` immediately ensures any previous
        // `header_protection_key` does not linger in the cached snapshot
        // (including on single-worker devices where `publish_snapshot` is a
        // no-op).
        self.params_generation = self.params_generation.wrapping_add(1);
        self.snapshot = None;
        &mut self.params
    }

    /// A read-only view of the routing state for the data path.
    ///
    /// Rebuilds only the parts whose source generation moved since the last
    /// call and reuses the rest, so the steady state is one comparison and an
    /// `Arc` clone.
    pub fn snapshot(&mut self) -> Arc<super::snapshot::Snapshot> {
        use super::snapshot::{Generations, Snapshot};

        let now = Generations {
            peers: self.peers_generation,
            index: self.index_table.generation(),
            allowed: self.allowed_ips.generation(),
            params: self.params_generation,
            keys: self.keys_generation,
        };
        let previous = self.snapshot.take();
        if let Some(current) = previous.as_ref() {
            if current.generations == now {
                self.snapshot = previous.clone();
                return current.clone();
            }
        }
        let old = previous.as_deref();
        let peers = match old {
            Some(p) if p.generations.peers == now.peers => p.peers.clone(),
            _ => match self.snapshot_parts.peers.as_ref() {
                Some((gen, cached)) if *gen == now.peers => Arc::clone(cached),
                _ => Arc::new(self.peers.clone()),
            },
        };
        let index_table = match old {
            Some(p) if p.generations.index == now.index => p.index_table.clone(),
            _ => match self.snapshot_parts.index_table.as_ref() {
                Some((gen, cached)) if *gen == now.index => Arc::clone(cached),
                _ => Arc::new(self.index_table.clone()),
            },
        };
        let allowed_ips = match old {
            Some(p) if p.generations.allowed == now.allowed => p.allowed_ips.clone(),
            _ => match self.snapshot_parts.allowed_ips.as_ref() {
                Some((gen, cached)) if *gen == now.allowed => Arc::clone(cached),
                _ => Arc::new(self.allowed_ips.clone()),
            },
        };
        let params = match old {
            Some(p) if p.generations.params == now.params => p.params.clone(),
            _ => Arc::new(self.params.clone()),
        };
        self.snapshot_parts.peers = Some((now.peers, Arc::clone(&peers)));
        self.snapshot_parts.index_table = Some((now.index, Arc::clone(&index_table)));
        self.snapshot_parts.allowed_ips = Some((now.allowed, Arc::clone(&allowed_ips)));
        let fresh = Arc::new(Snapshot {
            peers,
            index_table,
            allowed_ips,
            params,
            mac1_key: Some(self.cookie_checker.mac1_key()),
            generations: now,
        });
        self.snapshot = Some(fresh.clone());
        fresh
    }

    /// The device static private key (UAPI `get`; crate-internal because it is
    /// secret material).
    pub(crate) fn ipc_private_key(&self) -> PrivateKey {
        self.private_key
    }

    /// The configured listen port (`device.net.port`).
    pub(crate) fn ipc_listen_port(&self) -> u16 {
        self.listen_port
    }

    /// The configured `SO_MARK` (`device.net.fwmark`).
    pub(crate) fn ipc_fwmark(&self) -> u32 {
        self.fwmark
    }

    /// The run loop's epoll fd (`-1` when not running); used by the inline UAPI
    /// server to add/modify/remove client fds.
    pub(crate) fn poll_fd(&self) -> RawFd {
        self.poll_fd
    }

    /// Iterates the peer table (UAPI `get`).
    pub(crate) fn ipc_peers(&self) -> impl Iterator<Item = (&PublicKey, &Peer)> {
        self.peers.iter().map(|(key, peer)| (key, peer.as_ref()))
    }

    /// Allowed-IP prefixes owned by `key`, in insertion order
    /// (`AllowedIPs.EntriesForPeer`).
    pub(crate) fn ipc_allowed_ips_for(&self, key: &PublicKey) -> Vec<IpPrefix> {
        let mut out = Vec::new();
        self.allowed_ips.entries_for_peer(key, |prefix| {
            out.push(prefix);
            true
        });
        out
    }

    /// Removes every allowed-IP route owned by `key` (`ReplaceAllowedIPs`).
    pub(crate) fn ipc_clear_allowed_ips(&mut self, key: &PublicKey) {
        self.allowed_ips.remove_by_peer(key);
    }

    /// Applies a UAPI `listen_port` update atomically.
    ///
    /// Unlike upstream `amneziawg-go` `BindUpdate` (`device.go:525-548`), which
    /// closes the existing sockets before trying to open the replacement and
    /// resets `net.port = 0` on error, this opens and marks the replacement
    /// bind before stopping data threads or closing the live sockets. A failure
    /// leaves the existing tunnel bind, port, and fwmark intact and is mapped
    /// to `-EADDRINUSE` (`IpcErrorPortInUse`) by the UAPI layer.
    #[cfg(test)]
    pub(crate) fn ipc_set_listen_port(&mut self, port: u16) -> io::Result<()> {
        self.ipc_update_bind(Some(port), None)
            .map_err(|(_, err)| err)
    }

    /// Applies a UAPI `fwmark` (`BindSetMark`, `device.go:498-523`): records
    /// the mark on success, applies `SO_MARK` while up, and clears each peer's
    /// cached source address. A socket failure preserves the existing mark and
    /// is mapped to `-EADDRINUSE` by the UAPI layer, matching Go's
    /// `IpcErrorPortInUse`.
    #[cfg(test)]
    pub(crate) fn ipc_set_fwmark(&mut self, mark: u32) -> io::Result<()> {
        self.ipc_update_bind(None, Some(mark))
            .map_err(|(_, err)| err)
    }

    /// Atomically applies any combination of UAPI `listen_port` and `fwmark`.
    ///
    /// When the device is up with a bind:
    /// - Re-specifying the active non-zero `listen_port` preserves the live
    ///   bind and only applies `SO_MARK` if `fwmark` changed.
    /// - Opening a different port (or `0` for a fresh ephemeral port) opens the
    ///   replacement `UdpBind` and applies the target `fwmark` BEFORE stopping
    ///   data threads or closing the existing bind. If either `UdpBind::open`
    ///   or `set_mark` fails, the replacement is closed and the live bind,
    ///   `listen_port`, and `fwmark` remain completely untouched.
    ///
    /// Returns the failing field name (`"listen_port"` or `"fwmark"`) and OS
    /// error so the UAPI layer produces the exact error message.
    #[cfg(test)]
    pub(crate) fn ipc_update_bind(
        &mut self,
        listen_port: Option<u16>,
        fwmark: Option<u32>,
    ) -> Result<(), (&'static str, io::Error)> {
        self.ipc_update_bind_with_mark_fn(listen_port, fwmark, false, |bind, mark| {
            bind.set_mark(mark)
        })
        .map(|_| ())
    }

    /// Like [`Device::ipc_update_bind`], but defers re-registering device fds /
    /// restarting data threads when the bind is replaced so the caller can
    /// finish committing keys/params/peers and publish the new snapshot first.
    /// Returns `Ok(true)` if the caller must call [`Device::register_device_fds`]
    /// once the remaining mutations have committed.
    pub(crate) fn ipc_update_bind_deferred(
        &mut self,
        listen_port: Option<u16>,
        fwmark: Option<u32>,
    ) -> Result<bool, (&'static str, io::Error)> {
        self.ipc_update_bind_with_mark_fn(listen_port, fwmark, true, |bind, mark| {
            bind.set_mark(mark)
        })
    }

    fn ipc_update_bind_with_mark_fn<F>(
        &mut self,
        listen_port: Option<u16>,
        fwmark: Option<u32>,
        defer_register: bool,
        apply_mark: F,
    ) -> Result<bool, (&'static str, io::Error)>
    where
        F: FnOnce(&UdpBind, u32) -> io::Result<()>,
    {
        if !self.is_up() || !self.has_bind {
            if let Some(port) = listen_port {
                if let Some(bind) = self.bind.as_ref() {
                    // A pre-created bind kept across `Down` must be reopened
                    // on `up()` if `listen_port` differs from its bound port
                    // or explicitly asks for a new ephemeral port (`0`).
                    self.bind_port_dirty = port == 0 || port != bind.port();
                }
                self.listen_port = port;
            }
            if let Some(mark) = fwmark {
                if self.fwmark != mark {
                    self.fwmark = mark;
                    self.mark_sources_for_clearing();
                }
            }
            return Ok(false);
        }

        match listen_port {
            None => {
                if let Some(mark) = fwmark {
                    if self.fwmark == mark && self.bind_fwmark == mark {
                        return Ok(false);
                    }
                    if let Some(bind) = self.bind.as_ref() {
                        apply_mark(bind, mark).map_err(|err| ("fwmark", err))?;
                    }
                    self.fwmark = mark;
                    self.bind_fwmark = mark;
                    self.mark_sources_for_clearing();
                }
                Ok(false)
            }
            Some(port) => {
                let target_mark = fwmark.unwrap_or(self.fwmark);
                // Re-specifying the currently bound non-zero port does not need
                // to tear down the live sockets.
                if port != 0
                    && port == self.listen_port
                    && self.bind.is_some()
                    && !self.bind_port_dirty
                {
                    let mark_changed =
                        target_mark != self.fwmark || target_mark != self.bind_fwmark;
                    if mark_changed {
                        if let Some(bind) = self.bind.as_ref() {
                            apply_mark(bind, target_mark).map_err(|err| ("fwmark", err))?;
                        }
                        self.fwmark = target_mark;
                        self.bind_fwmark = target_mark;
                        self.mark_sources_for_clearing();
                        self.reopen_route_watch();
                        self.logger
                            .verbosef(format_args!("UDP bind has been updated"));
                    }
                    return Ok(false);
                }

                // Open and mark the replacement sockets BEFORE stopping data
                // threads or closing the live bind so any failure leaves the
                // active tunnel completely undisturbed.
                let (new_bind, actual) = UdpBind::open(port).map_err(|err| ("listen_port", err))?;
                if target_mark != 0 {
                    if let Err(err) = apply_mark(&new_bind, target_mark) {
                        let _ = new_bind.close();
                        let field = if fwmark.is_some() {
                            "fwmark"
                        } else {
                            "listen_port"
                        };
                        return Err((field, err));
                    }
                }

                // Replacement is ready: swap atomically.
                self.stop_data_threads();
                self.rx_retry.clear_all();
                if let Some(old_bind) = self.bind.take() {
                    if let Ok(old_bind) = Arc::try_unwrap(old_bind) {
                        let _ = old_bind.close();
                    }
                }
                self.listen_port = actual;
                self.fwmark = target_mark;
                self.bind_port_dirty = false;
                self.bind_fwmark = target_mark;
                self.bind = Some(Arc::new(new_bind));
                self.mark_sources_for_clearing();
                self.reopen_route_watch();
                if !defer_register {
                    self.register_device_fds()
                        .map_err(|error| ("listen_port", error))?;
                }
                self.logger
                    .verbosef(format_args!("UDP bind has been updated"));
                Ok(defer_register)
            }
        }
    }

    /// Marks every peer's cached source for clearing before its next send,
    /// as `BindSetMark` and `BindUpdate` end (`device.go:516-520`,
    /// `:566-570`): a source picked before may not suit the new mark or the
    /// new sockets.
    fn mark_sources_for_clearing(&self) {
        for peer in self.peers.values() {
            peer.mark_endpoint_src_for_clearing(ClearSrcReason::SocketsRebound);
        }
    }

    /// The cookie checker keyed to the device public key (T1.12).
    pub fn cookie_checker(&self) -> &CookieChecker {
        &self.cookie_checker
    }

    /// The per-source handshake rate limiter (`device.rate.limiter`).
    pub fn ratelimiter(&self) -> &RateLimiter {
        &self.ratelimiter
    }

    /// The per-source rate limiter governing unauthenticated cookie replies.
    pub fn cookie_ratelimiter(&self) -> &RateLimiter {
        &self.cookie_ratelimiter
    }

    /// The per-source and global byte budget governing unauthenticated cookie replies.
    pub fn cookie_byte_budget(&self) -> &CookieByteBudget {
        &self.cookie_byte_budget
    }

    /// Runs periodic rate-limiter garbage collection if due.
    pub(super) fn gc_ratelimiter_if_due(&mut self, now: Instant) {
        self.ratelimiter.gc_if_due(now);
        self.cookie_ratelimiter.gc_if_due(now);
        self.cookie_byte_budget.gc_if_due(now);
    }

    /// Next rate-limiter garbage-collection deadline, or `None` when empty.
    pub(super) fn next_ratelimiter_gc_deadline(&self) -> Option<Instant> {
        [
            self.ratelimiter.next_gc_deadline(),
            self.cookie_ratelimiter.next_gc_deadline(),
            self.cookie_byte_budget.next_gc_deadline(),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// The MTU the data path pads to, if a TUN device is attached: the TUN's,
    /// kept current while the run loop runs (see `link.rs`).
    pub fn mtu(&self) -> Option<u32> {
        self.tun.as_ref().map(|tun| tun.mtu())
    }

    /// Clones the event sender used by external control planes (T1.13).
    pub fn event_sender(&self) -> EventSender {
        self.event_tx.clone()
    }

    /// Drains up to [`super::queue::QUEUE_BATCH_SIZE`] events into the local
    /// buffer, returning how many were moved.
    pub fn drain_events(&mut self) -> usize {
        self.queue.drain_batch()
    }

    /// Pops the oldest buffered event.
    pub fn pop_event(&mut self) -> Option<Event> {
        self.queue.pop()
    }

    /// Number of buffered events.
    pub fn buffered_event_count(&self) -> usize {
        self.queue.len()
    }

    /// Number of configured peers.
    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    /// Maximum number of configured peers allowed on this device.
    pub(crate) fn max_peers(&self) -> usize {
        self.max_peers
    }

    #[cfg(test)]
    pub(crate) fn set_max_peers(&mut self, max: usize) {
        self.max_peers = max;
    }

    #[cfg(test)]
    pub(crate) fn published_snapshot(&self) -> Option<&Arc<super::snapshot::Snapshot>> {
        self.published.as_ref()
    }

    /// Whether the configured peer limit is already reached.
    pub(crate) fn peer_limit_reached(&self) -> bool {
        self.peers.len() >= self.max_peers
    }

    /// Adds a peer (`NewPeer`).
    pub fn new_peer(&mut self, public_key: PublicKey) -> Result<&Peer, DeviceError> {
        if self.state == DeviceState::Closed {
            return Err(DeviceError::Closed);
        }
        if self.peer_limit_reached() {
            return Err(DeviceError::TooManyPeers);
        }
        if self.peers.contains_key(&public_key) {
            return Err(DeviceError::DuplicatePeer);
        }

        let peer = Peer::new_lazy(public_key, self.event_tx.clone());
        self.peers.insert(public_key, Arc::new(peer));
        self.peers_generation = self.peers_generation.wrapping_add(1);
        // Go's `NewPeer` does **not** start the peer; `upLocked` and the IPC
        // `handlePostConfig` do, after configuration. Callers that add a peer
        // to a running device must `start_peer` once they finish configuring it.
        Ok(self
            .peers
            .get(&public_key)
            .map(Arc::as_ref)
            .expect("peer was just inserted"))
    }

    /// Looks up a peer by static public key (`LookupPeer`).
    pub fn lookup_peer(&self, public_key: &PublicKey) -> Option<&Peer> {
        self.peers.get(public_key).map(Arc::as_ref)
    }

    /// A shared handle to a peer, for a thread that keeps using it without
    /// holding the table. Removing the peer later does not invalidate a handle
    /// already taken; the peer is simply stopped.
    pub fn peer_handle(&self, public_key: &PublicKey) -> Option<Arc<Peer>> {
        self.peers.get(public_key).cloned()
    }

    /// Removes a peer (`RemovePeer`): drops its allowed-IP routes, stops it,
    /// and deletes its index table entries. Returns whether it existed.
    pub fn remove_peer(&mut self, public_key: &PublicKey) -> bool {
        match self.peers.remove(public_key) {
            Some(peer) => {
                self.relays.remove(public_key);
                self.peers_generation = self.peers_generation.wrapping_add(1);
                self.snapshot_parts.peers = None;
                self.allowed_ips.remove_by_peer(public_key);
                self.timers_stop(public_key);
                if peer.is_running() {
                    self.logger
                        .verbosef(format_args!("{} - Stopping", PeerName(public_key)));
                }
                let removed = peer.stop();
                self.data.cancel_action(public_key);
                for index in removed {
                    self.index_table.delete(index);
                }
                true
            }
            None => false,
        }
    }

    /// Removes all peers (`RemoveAllPeers`).
    pub fn remove_all_peers(&mut self) {
        self.route_sweep_pending.clear();
        let keys: Vec<PublicKey> = self.peers.keys().copied().collect();
        for key in keys {
            self.remove_peer(&key);
        }
    }

    /// Sets the device static private key (`SetPrivateKey`): removes peers whose
    /// static public key equals the new public key, rebuilds the cookie checker,
    /// recomputes static-static DH, and expires existing keypairs.
    pub fn set_private_key(&mut self, private_key: PrivateKey) {
        if private_key == self.private_key {
            return;
        }
        let public_key = private_key.public_key();

        let matching: Vec<PublicKey> = self
            .peers
            .iter()
            .filter(|(_, peer)| peer.remote_static() == public_key)
            .map(|(key, _)| *key)
            .collect();
        for key in matching {
            self.remove_peer(&key);
        }

        self.private_key.clear();
        self.private_key = private_key;
        self.public_key = public_key;
        self.cookie_checker.clear();
        self.cookie_checker = CookieChecker::new(&public_key);
        self.keys_generation = self.keys_generation.wrapping_add(1);

        let keys: Vec<PublicKey> = self.peers.keys().copied().collect();
        let params = &self.params;
        for key in keys {
            if let Some(peer) = self.peers.get(&key) {
                peer.invalidate_static_static();
                if let Some(index) = peer.expire_current_keypairs(params) {
                    self.index_table.delete(index);
                }
            }
        }
    }

    /// Associates an allowed-IP prefix with a peer (`AllowedIPs` insert).
    pub fn add_allowed_ip(&mut self, public_key: &PublicKey, prefix: IpPrefix) {
        self.allowed_ips.insert(prefix, *public_key);
    }

    /// Removes an allowed-IP prefix from a peer (`AllowedIPs` remove).
    pub fn remove_allowed_ip(&mut self, public_key: &PublicKey, prefix: IpPrefix) {
        self.allowed_ips.remove(prefix, public_key);
    }

    /// Routes `ip` to the most-specific allowed-IP peer, if any.
    pub fn lookup_allowed_ip(&self, ip: IpAddr) -> Option<&PublicKey> {
        self.allowed_ips.lookup(ip)
    }

    /// Allocates an index table entry for a peer's handshake (`IndexTable`),
    /// avoiding values inside `H1`–`H3` (bounded redraws).
    pub fn new_handshake_index(&mut self, public_key: PublicKey) -> Result<u32, IndexTableError> {
        let params = &self.params;
        self.index_table.new_index_for_handshake_avoiding(
            IndexEntry {
                peer: public_key,
                kind: IndexKind::Handshake,
            },
            |value| params.is_handshake_type(value),
        )
    }

    /// Looks up an index table entry.
    pub fn lookup_index(&self, index: u32) -> Option<IndexEntry> {
        self.index_table.lookup(index).copied()
    }

    /// Deletes an index table entry.
    pub fn delete_index(&mut self, index: u32) -> Option<IndexEntry> {
        self.index_table.delete(index)
    }

    /// Allocates a fresh [`IndexKind::Keypair`] index table entry for a peer.
    ///
    /// The common Go path reuses the handshake index via
    /// [`Device::promote_index_to_keypair`]; this is for keypairs that need an
    /// independent index.
    pub fn new_keypair_index(&mut self, public_key: PublicKey) -> Result<u32, IndexTableError> {
        let params = &self.params;
        self.index_table.new_index_for_handshake_avoiding(
            IndexEntry {
                peer: public_key,
                kind: IndexKind::Keypair,
            },
            |value| params.is_handshake_type(value),
        )
    }

    /// Replaces the entry at `index` (`IndexTable::swap_index_for_keypair`),
    /// returning the previous entry.
    pub fn swap_index_for_keypair(&mut self, index: u32, entry: IndexEntry) -> Option<IndexEntry> {
        self.index_table.swap_index_for_keypair(index, entry)
    }

    /// Promotes a handshake index entry for `public_key` to a keypair entry
    /// (`BeginSymmetricSession`: `SwapIndexForKeypair(handshake.localIndex,
    /// keypair)`), preserving the peer key. Returns the replaced entry.
    pub fn promote_index_to_keypair(
        &mut self,
        index: u32,
        public_key: PublicKey,
    ) -> Option<IndexEntry> {
        self.swap_index_for_keypair(
            index,
            IndexEntry {
                peer: public_key,
                kind: IndexKind::Keypair,
            },
        )
    }

    /// `IsUnderLoad` (`device.go:258-268`): under load while the handshake
    /// backlog is at least `QueueHandshakeSize / 8`, and for
    /// `UnderLoadAfterTime` after the last time it was. As in Go, it is asked
    /// only about an initiation or response whose MAC1 holds, so datagrams
    /// that fail MAC1 (junk, or transport datagrams taken for handshakes) count
    /// only through the backlog they build, never by how often they arrive.
    pub(super) fn is_under_load(&mut self, now: Instant) -> bool {
        if self.handshake_backlog >= QUEUE_HANDSHAKE_SIZE / 8 {
            self.under_load_until = Some(now + UNDER_LOAD_AFTER_TIME);
            return true;
        }
        self.is_under_load_at(now)
    }

    /// Whether the device was last found under load recently enough to still
    /// be as of `now`.
    pub fn is_under_load_at(&self, now: Instant) -> bool {
        matches!(self.under_load_until, Some(until) if now < until)
    }

    /// Core state transition (`changeState`), logged as Go logs it
    /// (`device.go:179-207`).
    fn transition<F>(&mut self, want: DeviceState, up: F) -> io::Result<()>
    where
        F: FnOnce(&mut Self) -> io::Result<()>,
    {
        let old = self.state;
        if old == DeviceState::Closed {
            // once closed, always closed
            self.logger.verbosef(format_args!(
                "Interface closed, ignored requested state {want}"
            ));
            return Ok(());
        }
        if old == want {
            return Ok(());
        }

        let result = match want {
            DeviceState::Up => {
                self.set_state(DeviceState::Up);
                let result = up(self);
                if result.is_err() {
                    // up failed; bring the device all the way back down
                    self.set_state(DeviceState::Down);
                    let _ = self.down_locked();
                }
                result
            }
            DeviceState::Down => {
                self.set_state(DeviceState::Down);
                self.down_locked()
            }
            DeviceState::Closed => unreachable!("close is not a transition target"),
        };
        self.logger.verbosef(format_args!(
            "Interface state was {old}, requested {want}, now {}",
            self.state
        ));
        result
    }

    /// Starts one peer by key: [`Peer::start`], resets its timer flags and
    /// sends an initial keepalive when a persistent-keepalive interval is
    /// configured (`upLocked` per-peer body). Used by [`Device::up`] and by the
    /// T1.13 IPC `set` path for peers created while the device is already up.
    pub fn start_peer(&mut self, peer_key: &PublicKey) {
        if !self.is_up() {
            return;
        }
        if let Some(peer) = self.peers.get(peer_key) {
            // `Peer.Start` logs only a peer it starts (`peer.go:187-192`).
            if !peer.is_running() {
                self.logger
                    .verbosef(format_args!("{} - Starting", PeerName(peer_key)));
            }
            peer.start(&self.params);
        }
        self.timers_start(peer_key);
        let keepalive = self
            .peers
            .get(peer_key)
            .map(|peer| peer.persistent_keepalive_interval())
            .unwrap_or_else(|| UintRange::from_u32(0, 0));
        if !keepalive.is_zero() {
            self.send_keepalive(peer_key);
        }
    }

    /// Brings the device up (`upLocked`): reopens the bind and starts peers.
    fn up_locked(&mut self) -> io::Result<()> {
        if let Err(err) = self.open_bind() {
            self.logger
                .errorf(format_args!("Unable to update bind: {err}"));
            return Err(err);
        }
        self.register_device_fds()?;
        if self.bind.is_some() {
            // `BindUpdate` (`device.go:581`): the sockets are in use.
            self.logger
                .verbosef(format_args!("UDP bind has been updated"));
        }

        let keys: Vec<PublicKey> = self.peers.keys().copied().collect();
        for key in keys {
            self.start_peer(&key);
        }
        Ok(())
    }

    /// Brings the device down (`downLocked`): closes the bind and stops peers.
    fn down_locked(&mut self) -> io::Result<()> {
        self.deregister_device_fds();
        self.rx_retry.clear_all();
        self.route_sweep_pending.clear();
        self.data.clear_staged_drains();
        self.data.clear_actions();
        let mut result = Ok(());
        if self.has_bind {
            if let Some(bind) = self.bind.take() {
                if let Ok(bind) = Arc::try_unwrap(bind) {
                    result = bind.close();
                }
            }
            self.bind_port_dirty = false;
            self.bind_fwmark = 0;
        }

        let keys: Vec<PublicKey> = self.peers.keys().copied().collect();
        for key in keys {
            if let Some(peer) = self.peers.get(&key) {
                // `Peer.Stop` logs only a peer it stops (`peer.go:264-271`).
                if peer.is_running() {
                    self.logger
                        .verbosef(format_args!("{} - Stopping", PeerName(&key)));
                }
                let removed = peer.stop();
                for index in removed {
                    self.index_table.delete(index);
                }
            }
            self.timers_stop(&key);
        }
        result
    }

    /// Opens or synchronizes the bind when transitioning to `Up`: applies any
    /// `listen_port` or `fwmark` configured while `Down`, and rolls back
    /// `listen_port` cleanly if `SO_MARK` fails on a freshly opened socket.
    fn open_bind(&mut self) -> io::Result<()> {
        self.open_bind_with_mark_fn(|bind, mark| bind.set_mark(mark))
    }

    fn open_bind_with_mark_fn<F>(&mut self, apply_mark: F) -> io::Result<()>
    where
        F: FnOnce(&UdpBind, u32) -> io::Result<()>,
    {
        if !self.has_bind {
            return Ok(());
        }
        if self.bind.is_some() && !self.bind_port_dirty {
            if self.bind_fwmark != self.fwmark {
                if let Some(bind) = self.bind.as_ref() {
                    apply_mark(bind, self.fwmark)?;
                }
                self.bind_fwmark = self.fwmark;
                self.mark_sources_for_clearing();
            }
            return Ok(());
        }

        let requested_port = self.listen_port;
        if let Some(old_bind) = self.bind.take() {
            if let Ok(old_bind) = Arc::try_unwrap(old_bind) {
                let _ = old_bind.close();
            }
        }
        self.bind_fwmark = 0;

        let (bind, actual_port) = UdpBind::open(requested_port)?;
        if self.fwmark != 0 {
            if let Err(err) = apply_mark(&bind, self.fwmark) {
                let _ = bind.close();
                // Preserve configured port (notably `0` for ephemeral) on rollback.
                self.listen_port = requested_port;
                return Err(err);
            }
        }

        self.listen_port = actual_port;
        self.bind = Some(Arc::new(bind));
        self.bind_port_dirty = false;
        self.bind_fwmark = self.fwmark;
        self.mark_sources_for_clearing();
        self.reopen_route_watch();
        Ok(())
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        self.close();
        self.private_key.clear();
        self.params.header_protection_key.clear();
        self.cookie_checker.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;

    use crate::conn::{Endpoint, IpFamily};
    use crate::device::cookie::CookieGenerator;
    use crate::device::noise::{MESSAGE_INITIATION_SIZE, MESSAGE_INITIATION_TYPE};
    use crate::device::queue::DataEvent;
    use crate::test_util::loopback_index;

    fn device() -> Device {
        Device::new(None, None, Logger::new())
    }

    /// A socket opened after the mark was set (a new listen port, or `up` after
    /// `down`) must carry the mark too, or the tunnel's own packets escape the
    /// routing rule that matches it.
    #[test]
    #[ignore = "requires CAP_NET_ADMIN (run under: unshare -Urn --map-root-user)"]
    fn the_mark_follows_the_socket() {
        let (bind, _port) = UdpBind::open(0).unwrap();
        let mut device = Device::new(None, Some(bind), Logger::new());
        device.up().unwrap();
        device.ipc_set_fwmark(0x55).unwrap();
        let mark =
            |device: &Device| crate::conn::get_mark(device.bind.as_ref().unwrap().fd4()).unwrap();
        assert_eq!(mark(&device), 0x55);

        device.ipc_set_listen_port(0).unwrap();
        assert_eq!(mark(&device), 0x55, "after a listen-port change");

        device.down().unwrap();
        device.up().unwrap();
        assert_eq!(mark(&device), 0x55, "after down and up");
    }

    fn pk(byte: u8) -> PublicKey {
        PublicKey::from_bytes([byte; 32])
    }

    fn v4(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn starts_down() {
        let device = device();
        assert_eq!(device.state(), DeviceState::Down);
        assert!(device.is_down());
        assert!(!device.is_up());
        assert!(!device.is_closed());
    }

    #[test]
    fn down_up_down_transitions() {
        let mut device = device();
        device.up().unwrap();
        assert!(device.is_up());
        device.down().unwrap();
        assert!(device.is_down());
        device.up().unwrap();
        assert!(device.is_up());
    }

    #[test]
    fn up_then_close_is_closed() {
        let mut device = device();
        device.up().unwrap();
        device.close();
        assert!(device.is_closed());
        assert!(!device.is_up());
    }

    #[test]
    fn closed_is_sticky() {
        let mut device = device();
        device.up().unwrap();
        device.close();
        assert!(device.up().is_ok());
        assert!(device.down().is_ok());
        assert_eq!(device.state(), DeviceState::Closed);
    }

    #[test]
    fn up_after_close_is_noop() {
        let mut device = device();
        device.close();
        assert!(device.up().is_ok());
        assert_eq!(device.state(), DeviceState::Closed);
    }

    #[test]
    fn close_is_idempotent() {
        let mut device = device();
        device.close();
        device.close();
        assert!(device.is_closed());
    }

    #[test]
    fn up_failure_rolls_back_down() {
        let mut device = device();
        let result = device.transition(DeviceState::Up, |_| Err(io::Error::other("boom")));
        assert!(result.is_err());
        assert_eq!(device.state(), DeviceState::Down);
    }

    #[test]
    fn new_peer_lookup_and_remove() {
        let mut device = device();
        device.new_peer(pk(1)).unwrap();
        assert!(device.lookup_peer(&pk(1)).is_some());
        assert!(device.lookup_peer(&pk(2)).is_none());
        assert!(device.remove_peer(&pk(1)));
        assert!(device.lookup_peer(&pk(1)).is_none());
        assert!(!device.remove_peer(&pk(1)));
    }

    #[test]
    fn duplicate_peer_rejected() {
        let mut device = device();
        device.new_peer(pk(1)).unwrap();
        assert_eq!(
            device.new_peer(pk(1)).err(),
            Some(DeviceError::DuplicatePeer)
        );
    }

    #[test]
    fn peer_limit_rejects_excess_peers() {
        let mut device = device();
        device.max_peers = 2;

        device.new_peer(pk(1)).unwrap();
        device.new_peer(pk(2)).unwrap();
        assert_eq!(
            device.new_peer(pk(3)).err(),
            Some(DeviceError::TooManyPeers)
        );

        // Removing a peer frees a slot.
        assert!(device.remove_peer(&pk(1)));
        device.new_peer(pk(3)).unwrap();
        assert_eq!(device.peer_count(), 2);
    }

    #[test]
    fn new_peer_rejected_when_closed() {
        let mut device = device();
        device.close();
        assert_eq!(device.new_peer(pk(1)).err(), Some(DeviceError::Closed));
    }

    #[test]
    fn remove_all_peers_clears_lookup_and_routes() {
        let mut device = device();
        device.new_peer(pk(1)).unwrap();
        device.add_allowed_ip(&pk(1), IpPrefix::from_addr(v4("10.0.0.0"), 24));
        assert_eq!(device.lookup_allowed_ip(v4("10.0.0.5")), Some(&pk(1)));
        device.remove_all_peers();
        assert_eq!(device.peer_count(), 0);
        assert!(device.lookup_allowed_ip(v4("10.0.0.5")).is_none());
    }

    #[test]
    fn allowed_ips_integration_add_remove() {
        let mut device = device();
        device.new_peer(pk(1)).unwrap();
        let prefix = IpPrefix::from_addr(v4("10.0.0.0"), 24);
        device.add_allowed_ip(&pk(1), prefix);

        assert!(device.ipc_allowed_ips_for(&pk(1)).contains(&prefix));
        assert_eq!(device.lookup_allowed_ip(v4("10.0.0.9")), Some(&pk(1)));

        device.remove_allowed_ip(&pk(1), prefix);
        assert!(device.lookup_allowed_ip(v4("10.0.0.9")).is_none());
        assert!(device.ipc_allowed_ips_for(&pk(1)).is_empty());
    }

    #[test]
    fn removing_peer_removes_allowed_ips() {
        let mut device = device();
        device.new_peer(pk(1)).unwrap();
        device.add_allowed_ip(&pk(1), IpPrefix::from_addr(v4("10.0.0.0"), 24));
        assert!(device.remove_peer(&pk(1)));
        assert!(device.lookup_allowed_ip(v4("10.0.0.1")).is_none());
    }

    #[test]
    fn set_private_key_updates_public_and_removes_matching_peer() {
        let mut device = device();
        let private_key = PrivateKey::from_bytes([3u8; 32]);
        let matching = private_key.public_key();
        device.new_peer(matching).unwrap();
        device.new_peer(pk(9)).unwrap();

        device.set_private_key(private_key);
        assert_eq!(device.device_public_key(), matching);
        assert!(device.lookup_peer(&matching).is_none());
        assert!(device.lookup_peer(&pk(9)).is_some());
    }

    /// A started device with a key and a socket, and a socket that sends it
    /// datagrams and sees what comes back, with that socket's endpoint.
    fn listening_device(disable_cookies: bool) -> (Device, UdpSocket, PublicKey, Endpoint) {
        let (bind, port) = UdpBind::open(0).unwrap();
        let mut device = Device::new(None, Some(bind), Logger::new());
        let private_key = PrivateKey::from_bytes([41u8; 32]);
        let public_key = private_key.public_key();
        device.set_private_key(private_key);
        device.params_mut().disable_cookies = disable_cookies;
        device.up().unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.connect(("127.0.0.1", port)).unwrap();
        sender
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let address = sender.local_addr().unwrap().to_string();
        let endpoint = Endpoint::parse(&address).unwrap();
        (device, sender, public_key, endpoint)
    }

    /// An initiation whose MAC1 holds for `receiver` and whose content is
    /// junk: it reaches the load check (`receive.go:365-373`) and no further,
    /// unless the device is under load and asks for a cookie first.
    fn junk_initiation(receiver: &PublicKey) -> Vec<u8> {
        let mut message = vec![0x5a; MESSAGE_INITIATION_SIZE];
        message[..4].copy_from_slice(&MESSAGE_INITIATION_TYPE.to_le_bytes());
        CookieGenerator::new(receiver)
            .add_macs(&mut message, Instant::now())
            .unwrap();
        message
    }

    /// Datagrams the device sent back: here, only cookie replies.
    fn datagrams_back(sender: &UdpSocket) -> usize {
        let mut buf = [0u8; 2048];
        std::iter::from_fn(|| sender.recv(&mut buf).ok()).count()
    }

    /// Inline, a handshake message's backlog is what its drain has read so
    /// far. However many arrive within a second, one per drain is no backlog,
    /// as a handshake queue that never holds more than one is not deep in Go.
    #[test]
    fn inline_handshake_messages_one_per_drain_never_load_the_device() {
        let (mut device, sender, public_key, _) = listening_device(false);
        let message = junk_initiation(&public_key);
        for _ in 0..QUEUE_HANDSHAKE_SIZE / 4 {
            sender.send(&message).unwrap();
            device.recv_from_bind(IpFamily::V4);
        }
        assert!(!device.is_under_load_at(Instant::now()));
        assert_eq!(datagrams_back(&sender), 0, "no cookie was asked for");
    }

    /// Inline, a drain that reads `QueueHandshakeSize / 8` handshake messages
    /// puts the device under load at the last of them, which is answered with
    /// a cookie reply instead of being handled; one fewer does not.
    #[test]
    fn inline_a_drain_of_handshake_messages_loads_the_device() {
        let (mut device, sender, public_key, _) = listening_device(false);
        let message = junk_initiation(&public_key);
        for _ in 0..QUEUE_HANDSHAKE_SIZE / 8 - 1 {
            sender.send(&message).unwrap();
        }
        device.recv_from_bind(IpFamily::V4);
        assert!(
            !device.is_under_load_at(Instant::now()),
            "one short of the threshold"
        );
        assert_eq!(datagrams_back(&sender), 0);

        for _ in 0..QUEUE_HANDSHAKE_SIZE / 8 {
            sender.send(&message).unwrap();
        }
        device.recv_from_bind(IpFamily::V4);
        assert!(device.is_under_load_at(Instant::now()));
        assert_eq!(
            datagrams_back(&sender),
            1,
            "the last message is asked for a cookie"
        );
    }

    /// The load check comes after MAC1, as in Go (`receive.go:365-373`): a
    /// drain of `QueueHandshakeSize / 8` initiations whose MAC1 fails, be they
    /// junk or transport datagrams taken for handshakes, neither loads the
    /// device nor draws a cookie reply.
    #[test]
    fn handshake_messages_failing_mac1_never_load_the_device() {
        let (mut device, sender, _, _) = listening_device(false);
        // MAC1 made for another key: as good as junk to this device.
        let message = junk_initiation(&PrivateKey::from_bytes([42u8; 32]).public_key());
        for _ in 0..QUEUE_HANDSHAKE_SIZE / 8 {
            sender.send(&message).unwrap();
        }
        device.recv_from_bind(IpFamily::V4);
        assert!(!device.is_under_load_at(Instant::now()));
        assert_eq!(datagrams_back(&sender), 0, "no cookie was asked for");
    }

    /// With cookies disabled, `is_under_load` still activates under backlog in
    /// both inline and data-thread modes so the per-IP rate limiter protects
    /// handshake CPU, while no cookie replies are emitted.
    #[test]
    fn disabled_cookies_tracks_load_without_sending_cookies_in_both_modes() {
        let (mut device, sender, public_key, endpoint) = listening_device(true);
        let message = junk_initiation(&public_key);
        for _ in 0..QUEUE_HANDSHAKE_SIZE / 8 {
            sender.send(&message).unwrap();
        }
        device.recv_from_bind(IpFamily::V4);
        assert!(device.is_under_load_at(Instant::now()), "inline");
        assert_eq!(datagrams_back(&sender), 0);

        let (mut device_mt, sender_mt, public_key_mt, endpoint_mt) = listening_device(true);
        let message_mt = junk_initiation(&public_key_mt);
        for _ in 0..=QUEUE_HANDSHAKE_SIZE / 8 {
            assert!(device_mt.data.admit_handshake());
        }
        let wire_len = message_mt.len();
        device_mt.apply_data_event(DataEvent::HandshakeMessage {
            msg_type: MESSAGE_INITIATION_TYPE,
            packet: message_mt,
            wire_len,
            endpoint: endpoint_mt,
            now: Instant::now(),
        });
        assert!(device_mt.is_under_load_at(Instant::now()), "data threads");
        assert_eq!(datagrams_back(&sender_mt), 0);
        let _ = endpoint;
    }

    /// With data threads, a handshake message's backlog is how many of those
    /// they handed over still wait behind it, as Go reads the length of its
    /// handshake queue. Taken one at a time, however many there are within a
    /// second, they never load the device.
    #[test]
    fn handed_over_handshake_messages_one_at_a_time_never_load_the_device() {
        let (mut device, sender, public_key, endpoint) = listening_device(false);
        let message = junk_initiation(&public_key);
        for _ in 0..QUEUE_HANDSHAKE_SIZE / 4 {
            assert!(device.data.admit_handshake());
            device.apply_data_event(DataEvent::HandshakeMessage {
                msg_type: MESSAGE_INITIATION_TYPE,
                packet: message.clone(),
                wire_len: message.len(),
                endpoint: endpoint.clone(),
                now: Instant::now(),
            });
        }
        assert!(!device.is_under_load_at(Instant::now()));
        assert_eq!(datagrams_back(&sender), 0, "no cookie was asked for");
    }

    /// With data threads, a handshake message taken with
    /// `QueueHandshakeSize / 8` still waiting behind it finds the device under
    /// load and is asked for a cookie; with one fewer waiting it is handled.
    #[test]
    fn handed_over_a_deep_backlog_loads_the_device() {
        let (mut device, sender, public_key, endpoint) = listening_device(false);
        let message = junk_initiation(&public_key);
        let hand_over = |device: &mut Device| {
            device.apply_data_event(DataEvent::HandshakeMessage {
                msg_type: MESSAGE_INITIATION_TYPE,
                packet: message.clone(),
                wire_len: message.len(),
                endpoint: endpoint.clone(),
                now: Instant::now(),
            })
        };
        for _ in 0..QUEUE_HANDSHAKE_SIZE / 8 {
            assert!(device.data.admit_handshake());
        }
        hand_over(&mut device);
        assert!(
            !device.is_under_load_at(Instant::now()),
            "one short of the threshold"
        );
        assert_eq!(datagrams_back(&sender), 0);

        assert!(device.data.admit_handshake());
        assert!(device.data.admit_handshake());
        hand_over(&mut device);
        assert!(device.is_under_load_at(Instant::now()));
        assert_eq!(datagrams_back(&sender), 1, "asked for a cookie");
    }

    #[test]
    fn is_under_load_uses_depth_and_time() {
        let mut device = device();
        let now = Instant::now();
        assert!(!device.is_under_load(now));

        device.handshake_backlog = QUEUE_HANDSHAKE_SIZE / 8 - 1;
        assert!(!device.is_under_load(now));

        device.handshake_backlog = QUEUE_HANDSHAKE_SIZE / 8;
        assert!(device.is_under_load(now));
        // Once the backlog is gone, recently under load for a while.
        device.handshake_backlog = 0;
        assert!(device.is_under_load(now + UNDER_LOAD_AFTER_TIME / 2));
        assert!(!device.is_under_load(now + UNDER_LOAD_AFTER_TIME + Duration::from_millis(1)));
    }

    #[test]
    fn index_table_entries_reference_peer_and_kind() {
        let mut device = device();
        device.new_peer(pk(1)).unwrap();
        let index = device.new_handshake_index(pk(1)).unwrap();
        assert_eq!(
            device.lookup_index(index),
            Some(IndexEntry {
                peer: pk(1),
                kind: IndexKind::Handshake,
            })
        );
        assert_eq!(
            device.delete_index(index),
            Some(IndexEntry {
                peer: pk(1),
                kind: IndexKind::Handshake,
            })
        );
        assert_eq!(device.lookup_index(index), None);
    }

    #[test]
    fn keypair_index_api_promotes_and_creates() {
        let mut device = device();
        device.new_peer(pk(1)).unwrap();

        // BeginSymmetricSession path: handshake index becomes a keypair index,
        // preserving the peer key.
        let handshake = device.new_handshake_index(pk(1)).unwrap();
        let replaced = device.promote_index_to_keypair(handshake, pk(1)).unwrap();
        assert_eq!(
            replaced,
            IndexEntry {
                peer: pk(1),
                kind: IndexKind::Handshake,
            }
        );
        assert_eq!(
            device.lookup_index(handshake),
            Some(IndexEntry {
                peer: pk(1),
                kind: IndexKind::Keypair,
            })
        );

        // Generic swap honours the supplied entry.
        let swapped = device
            .swap_index_for_keypair(
                handshake,
                IndexEntry {
                    peer: pk(1),
                    kind: IndexKind::Handshake,
                },
            )
            .unwrap();
        assert_eq!(swapped.kind, IndexKind::Keypair);

        // Fresh keypair index is distinct and keyed to the peer.
        let keypair = device.new_keypair_index(pk(1)).unwrap();
        assert_ne!(keypair, handshake);
        assert_eq!(
            device.lookup_index(keypair),
            Some(IndexEntry {
                peer: pk(1),
                kind: IndexKind::Keypair,
            })
        );

        // Promoting a missing index is a no-op.
        assert!(device
            .promote_index_to_keypair(0xDEAD_BEEF, pk(1))
            .is_none());
    }

    #[test]
    fn event_sender_feeds_device_queue() {
        let mut device = device();
        let sender = device.event_sender();
        sender.send(Event::Close).unwrap();
        assert_eq!(device.drain_events(), 1);
        assert!(matches!(device.pop_event(), Some(Event::Close)));
    }

    #[test]
    fn awg_params_defaults_are_pure() {
        let params = AwgParams::default();
        assert_eq!(params.max_handshake_attempts(), MAX_TIMER_HANDSHAKES);
        assert_eq!(params.rekey_min_timeout(), Duration::from_secs(5));
        assert_eq!(params.keychain_expire_time(), Duration::from_secs(180));
        assert_eq!(
            params.key_refresh_timeout_sending(),
            Duration::from_secs(120)
        );
        assert_eq!(
            params.key_refresh_timeout_receiving(),
            Duration::from_secs(165)
        );
    }

    #[test]
    fn log_level_from_env_matches_go() {
        assert_eq!(LogLevel::from_env(Some("verbose")), LogLevel::Verbose);
        assert_eq!(LogLevel::from_env(Some("debug")), LogLevel::Verbose);
        assert_eq!(LogLevel::from_env(Some("error")), LogLevel::Error);
        assert_eq!(LogLevel::from_env(Some("silent")), LogLevel::Silent);
        // Go falls through to Error for anything else, including empty/info.
        assert_eq!(LogLevel::from_env(Some("info")), LogLevel::Error);
        assert_eq!(LogLevel::from_env(Some("trace")), LogLevel::Error);
        assert_eq!(LogLevel::from_env(Some("")), LogLevel::Error);
        assert_eq!(LogLevel::from_env(None), LogLevel::Error);
    }

    #[test]
    fn log_level_is_ordered_by_severity() {
        assert!(LogLevel::Silent < LogLevel::Error);
        assert!(LogLevel::Error < LogLevel::Info);
        assert!(LogLevel::Info < LogLevel::Debug);
        assert!(LogLevel::Debug < LogLevel::Verbose);
        assert!(LogLevel::Verbose < LogLevel::Trace);
    }

    #[test]
    fn logger_thresholds_and_prefix() {
        assert!(!Logger::new().is_verbose());
        assert!(Logger::verbose().is_verbose());
        assert_eq!(Logger::new().level(), LogLevel::Silent);
        assert_eq!(
            Logger::with_level(LogLevel::Error, "(awg0) ").level(),
            LogLevel::Error
        );
        // `Debug` is below `Verbose`, so a debug logger is not "verbose".
        assert!(!Logger::with_level(LogLevel::Debug, "").is_verbose());
        assert!(Logger::with_level(LogLevel::Verbose, "").is_verbose());
        assert!(!Logger::with_level(LogLevel::Error, "").is_verbose());
    }

    #[test]
    fn logger_silent_discards_without_panicking() {
        let logger = Logger::new();
        logger.verbosef(format_args!("discarded {}", 1));
        logger.errorf(format_args!("discarded {}", 2));
    }

    /// `YYYY/MM/DD HH:MM:SS`, Go's `log.Ldate|log.Ltime`.
    fn is_go_stamp(stamp: &str) -> bool {
        stamp.len() == 19
            && stamp.bytes().enumerate().all(|(at, byte)| match at {
                4 | 7 => byte == b'/',
                10 => byte == b' ',
                13 | 16 => byte == b':',
                _ => byte.is_ascii_digit(),
            })
    }

    /// Every line has Go's layout (`logger.go:39`): the level word and the
    /// interface come first, then the local date and time, then the message,
    /// and nothing after it but the newline.
    #[test]
    fn a_line_has_gos_layout() {
        let logger = Logger::with_level(LogLevel::Trace, "(awg0) ");
        let lines = log_capture::capture_lines(|| {
            logger.errorf(format_args!("IPC error {}: bad", -22));
            logger.infof(format_args!("an informational line"));
            logger.verbosef(format_args!("Device started"));
            logger.tracef(format_args!("a trace line"));
            Logger::verbose().verbosef(format_args!("no interface"));
        });
        let expected = [
            "ERROR: (awg0) | IPC error -22: bad",
            "INFO: (awg0) | an informational line",
            "DEBUG: (awg0) | Device started",
            "TRACE: (awg0) | a trace line",
            "DEBUG: | no interface",
        ];
        assert_eq!(lines.len(), expected.len(), "{lines:?}");
        for (line, expected) in lines.iter().zip(expected) {
            let (head, message) = expected.split_once('|').unwrap();
            let rest = line
                .strip_prefix(head)
                .unwrap_or_else(|| panic!("{line:?} does not start with {head:?}"));
            let (stamp, rest) = rest.split_at(19.min(rest.len()));
            assert!(
                is_go_stamp(stamp),
                "{line:?} has no date and time after {head:?}"
            );
            assert_eq!(rest, format!("{message}\n"), "{line:?}");
        }
    }

    /// A line the level hides is not written, whatever the level.
    #[test]
    fn a_hidden_line_is_not_written() {
        let lines = log_capture::capture_lines(|| {
            let default = Logger::with_level(LogLevel::Error, "(awg0) ");
            default.verbosef(format_args!("hidden"));
            default.infof(format_args!("hidden"));
            Logger::new().errorf(format_args!("hidden"));
        });
        assert!(lines.is_empty(), "{lines:?}");
    }

    /// The messages of what was logged, for comparing in order.
    fn messages(lines: &[(LogLevel, String)]) -> Vec<&str> {
        lines.iter().map(|(_, message)| message.as_str()).collect()
    }

    /// A device's own lines as Go writes them: coming up and going down
    /// (`device.go:179-216`, `:581`), its peers starting and stopping
    /// (`peer.go:192`, `:271`), closing, and a closed device ignoring a
    /// request.
    #[test]
    fn state_changes_and_peers_are_logged_like_go() {
        let (bind, _) = UdpBind::open(0).unwrap();
        let mut device = Device::new(None, Some(bind), Logger::verbose());
        let key = pk(3);
        device.new_peer(key).unwrap();
        let peer = PeerName(&key).to_string();
        let lines = log_capture::capture(|| {
            device.up().unwrap();
            device.down().unwrap();
            device.up().unwrap();
            device.close();
            device.up().unwrap();
        });
        let expected = [
            "UDP bind has been updated".to_string(),
            format!("{peer} - Starting"),
            "Interface state was Down, requested Up, now Up".to_string(),
            format!("{peer} - Stopping"),
            "Interface state was Up, requested Down, now Down".to_string(),
            "UDP bind has been updated".to_string(),
            format!("{peer} - Starting"),
            "Interface state was Down, requested Up, now Up".to_string(),
            "Device closing".to_string(),
            format!("{peer} - Stopping"),
            "Device closed".to_string(),
            "Interface closed, ignored requested state Up".to_string(),
        ];
        assert_eq!(messages(&lines), expected);
    }

    /// Two devices on loopback sockets, each the other's peer, both up and
    /// logging at the verbose level.
    fn handshake_pair() -> (Device, Device, PublicKey, PublicKey) {
        let a_private = PrivateKey::from_bytes([1u8; 32]);
        let b_private = PrivateKey::from_bytes([2u8; 32]);
        let (a_public, b_public) = (a_private.public_key(), b_private.public_key());
        let open = |private: PrivateKey| {
            let (bind, _) = UdpBind::open(0).unwrap();
            let mut device = Device::new(None, Some(bind), Logger::verbose());
            device.set_private_key(private);
            device
        };
        let (mut a, mut b) = (open(a_private), open(b_private));
        let a_port = a.bind.as_ref().unwrap().port();
        let b_port = b.bind.as_ref().unwrap().port();
        for (device, peer, port) in [(&mut a, b_public, b_port), (&mut b, a_public, a_port)] {
            device.new_peer(peer).unwrap();
            let endpoint = Endpoint::parse(&format!("127.0.0.1:{port}")).unwrap();
            device.lookup_peer(&peer).unwrap().set_endpoint(endpoint);
            device.up().unwrap();
        }
        (a, b, a_public, b_public)
    }

    /// Drains `device`'s IPv4 socket until `done` holds, for up to two
    /// seconds.
    fn receive_until(device: &mut Device, done: impl Fn(&Device) -> bool) -> bool {
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            device.recv_from_bind(IpFamily::V4);
            if done(device) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        false
    }

    /// A handshake as Go logs it on both sides (`send.go:96-191`,
    /// `receive.go:425-456`, `:524`): the initiation and its response each
    /// sent and received, then the initiator's first keepalive sent and
    /// received, every line under Go's name for the peer.
    #[test]
    fn a_handshake_is_logged_like_go() {
        let (mut a, mut b, a_public, b_public) = handshake_pair();
        let (a_name, b_name) = (PeerName(&a_public), PeerName(&b_public));

        let sent = log_capture::capture(|| a.send_handshake_initiation(&b_public, false));
        assert_eq!(
            messages(&sent),
            [format!("{b_name} - Sending handshake initiation")]
        );

        let mut answered = false;
        let at_b = log_capture::capture(|| {
            answered = receive_until(&mut b, |b| {
                b.lookup_peer(&a_public)
                    .unwrap()
                    .keypairs()
                    .incoming()
                    .is_some()
            });
        });
        assert!(answered, "B did not take the initiation");
        let expected = [
            format!("{a_name} - Received handshake initiation"),
            format!("{a_name} - Sending handshake response"),
        ];
        assert_eq!(messages(&at_b), expected);

        let mut derived = false;
        let at_a = log_capture::capture(|| {
            derived = receive_until(&mut a, |a| {
                a.lookup_peer(&b_public)
                    .unwrap()
                    .keypairs()
                    .current()
                    .is_some()
            });
        });
        assert!(derived, "A did not take the response");
        let expected = [
            format!("{b_name} - Received handshake response"),
            format!("{b_name} - Sending keepalive packet"),
        ];
        assert_eq!(messages(&at_a), expected);

        let mut confirmed = false;
        let keepalive = log_capture::capture(|| {
            confirmed = receive_until(&mut b, |b| {
                b.lookup_peer(&a_public)
                    .unwrap()
                    .keypairs()
                    .current()
                    .is_some()
            });
        });
        assert!(confirmed, "B did not take the keepalive");
        let expected = [format!("{a_name} - Receiving keepalive packet")];
        assert_eq!(messages(&keepalive), expected);
    }

    /// Under load an initiation without a cookie is answered with a cookie
    /// reply, which Go logs on both sides (`send.go:242`, `receive.go:348`).
    #[test]
    fn cookie_replies_are_logged_like_go() {
        let (mut a, mut b, _, b_public) = handshake_pair();
        let a_port = a.bind.as_ref().unwrap().port();
        let b_port = b.bind.as_ref().unwrap().port();
        b.under_load_until = Some(Instant::now() + Duration::from_secs(60));
        a.send_handshake_initiation(&b_public, false);

        let mut denied = false;
        let at_b = log_capture::capture(|| {
            denied = receive_until(&mut b, |b| b.handshake_backlog > 0);
        });
        assert!(denied, "B did not take the initiation");
        let expected = [format!(
            "Sending cookie response for denied handshake message for 127.0.0.1:{a_port}"
        )];
        assert_eq!(messages(&at_b), expected);

        let mut received = false;
        let at_a = log_capture::capture(|| {
            received = receive_until(&mut a, |a| a.handshake_backlog > 0);
        });
        assert!(received, "A did not take the cookie reply");
        let expected = [format!("Receiving cookie response from 127.0.0.1:{b_port}")];
        assert_eq!(messages(&at_a), expected);
    }

    #[test]
    fn both_cookie_challenges_complete_on_retry_and_confirm_the_session() {
        use crate::device::noise::HANDSHAKE_INITIATION_RATE;
        use crate::device::timers::TimerKind::RetransmitHandshake;

        let (mut a, mut b, a_key, b_key) = handshake_pair();
        let under_load = Some(Instant::now() + Duration::from_secs(60));
        a.under_load_until = under_load;
        b.under_load_until = under_load;

        let retry = |a: &mut Device| {
            let when = a.timers().deadline(&b_key, RetransmitHandshake).unwrap();
            // Advance the timer and its send-side minimum interval together.
            a.lookup_peer(&b_key).unwrap().clear_last_sent_handshake();
            assert_eq!(a.fire_due_timers(when), 1);
            assert!(a.timers().is_pending(&b_key, RetransmitHandshake));
        };

        // B challenges A's initiation. No session exists yet.
        a.send_handshake_initiation(&b_key, false);
        assert!(receive_until(&mut b, |b| b.handshake_backlog > 0));
        assert!(receive_until(&mut a, |a| a.handshake_backlog > 0));
        assert!(a
            .lookup_peer(&b_key)
            .unwrap()
            .cookie_generator()
            .has_cookie());
        assert!(b
            .lookup_peer(&a_key)
            .unwrap()
            .keypairs()
            .incoming()
            .is_none());

        // With a valid MAC2 on the retry, B responds and derives a pending
        // keypair. A now challenges that response at the keypair's index.
        retry(&mut a);
        assert!(receive_until(&mut b, |b| b.handshake_backlog > 0));
        assert!(b
            .lookup_peer(&a_key)
            .unwrap()
            .keypairs()
            .incoming()
            .is_some());
        assert!(receive_until(&mut a, |a| a.handshake_backlog > 0));
        assert!(a
            .lookup_peer(&b_key)
            .unwrap()
            .keypairs()
            .current()
            .is_none());
        assert!(receive_until(&mut b, |b| b.handshake_backlog > 0));
        assert!(b
            .lookup_peer(&a_key)
            .unwrap()
            .cookie_generator()
            .has_cookie());

        // A real retry is seconds later. Respect the responder's minimum
        // initiation interval and TAI64N timestamp granularity on loopback.
        std::thread::sleep(HANDSHAKE_INITIATION_RATE + Duration::from_millis(1));
        retry(&mut a);
        assert!(receive_until(&mut b, |b| b.handshake_backlog > 0));
        assert!(receive_until(&mut a, |a| a.handshake_backlog > 0));
        assert!(receive_until(&mut b, |b| b
            .lookup_peer(&a_key)
            .unwrap()
            .keypairs()
            .current()
            .is_some()));
        for (device, key) in [(&a, b_key), (&b, a_key)] {
            let peer = device.lookup_peer(&key).unwrap();
            assert!(peer.keypairs().current().is_some());
            assert!(peer.keypairs().incoming().is_none());
            assert!(peer.last_handshake_nanos() > 0);
            assert_eq!(peer.handshake_attempts(), 0);
            assert!(!device.timers().is_pending(&key, RetransmitHandshake));
        }
    }

    #[test]
    fn response_cookie_requires_a_fresh_pending_session_and_matching_sender() {
        use crate::device::cookie::COOKIE_REFRESH_TIME;
        use crate::device::noise::MESSAGE_COOKIE_REPLY_SIZE;

        let (mut a, mut b, a_key, b_key) = handshake_pair();
        a.under_load_until = Some(Instant::now() + Duration::from_secs(60));
        a.send_handshake_initiation(&b_key, false);
        assert!(receive_until(&mut b, |b| b.handshake_backlog > 0));
        assert!(receive_until(&mut a, |a| a.handshake_backlog > 0));
        let mut reply = [0; MESSAGE_COOKIE_REPLY_SIZE];
        let (len, source) = b
            .bind
            .as_ref()
            .unwrap()
            .recv(IpFamily::V4, &mut reply)
            .unwrap();
        assert_eq!(len, reply.len());
        let pair = b
            .lookup_peer(&a_key)
            .unwrap()
            .keypairs()
            .incoming()
            .unwrap()
            .clone();
        let now = Instant::now();
        let mut damaged = reply;
        damaged[len - 1] ^= 1;
        let wrong_source = Endpoint::parse("127.0.0.2:51820").unwrap();
        for (msg, from, when) in [
            (&damaged, source.clone(), now),
            (&reply, wrong_source, now),
            (&reply, source.clone(), pair.created() + COOKIE_REFRESH_TIME),
        ] {
            b.handle_cookie_reply(msg, from, when);
            let generator = b.lookup_peer(&a_key).unwrap().cookie_generator();
            assert!(!generator.has_cookie());
            assert_eq!(
                generator.pending_response(),
                Some((pair.local_index(), source.to_socket_addr()))
            );
        }

        // Confirmation closes the response challenge window.
        assert!(b
            .lookup_peer(&a_key)
            .unwrap()
            .received_with_keypair(pair.local_index())
            .is_some());
        b.handle_cookie_reply(&reply, source, now);
        assert!(!b
            .lookup_peer(&a_key)
            .unwrap()
            .cookie_generator()
            .has_cookie());
    }

    #[test]
    fn default_mtu_matches_amnezia_clients() {
        // Amnezia's clients default the TUN MTU to 1280, not Go's 1420; AWG 3.1
        // padding/trailers need the headroom (see DEFAULT_MTU docs).
        assert_eq!(DEFAULT_MTU, 1280);
    }

    /// New sockets drop every cached source before the next send, as
    /// `BindUpdate` does (`device.go:566-570`): after a down and up, and
    /// after a new listen port.
    #[test]
    fn new_sockets_drop_cached_sources() {
        let (bind, _) = UdpBind::open(0).unwrap();
        let mut device = Device::new(None, Some(bind), Logger::new());
        let key = PublicKey::from_bytes([3u8; 32]);
        device.new_peer(key).unwrap();
        let mut endpoint = Endpoint::parse("127.0.0.1:9").unwrap();
        endpoint.set_src(crate::conn::Source::new("127.0.0.1".parse().unwrap(), 1));
        device.up().unwrap();
        device
            .lookup_peer(&key)
            .unwrap()
            .set_endpoint(endpoint.clone());
        assert!(!device.lookup_peer(&key).unwrap().clear_src_on_tx());

        device.down().unwrap();
        device.up().unwrap();
        assert!(
            device.lookup_peer(&key).unwrap().clear_src_on_tx(),
            "down and up"
        );

        device.lookup_peer(&key).unwrap().set_endpoint(endpoint);
        device.ipc_set_listen_port(0).unwrap();
        assert!(
            device.lookup_peer(&key).unwrap().clear_src_on_tx(),
            "a new listen port"
        );
    }

    /// H3 fix round 1 (important finding): a source cleared because the
    /// sockets were rebound (a new listen port, or `up` after `down`; Go's
    /// `BindUpdate`, `device.go:566-570`) is logged with that reason, not
    /// "route changed" — the two are unrelated triggers that used to share
    /// one hardcoded word because the mark itself carried no provenance.
    #[test]
    fn a_source_cleared_by_new_sockets_is_logged_as_sockets_rebound() {
        let (bind, _) = UdpBind::open(0).unwrap();
        let (_b, b_port) = UdpBind::open(0).unwrap();
        let mut device = Device::new(None, Some(bind), Logger::verbose());
        let key = PublicKey::from_bytes([4u8; 32]);
        device.new_peer(key).unwrap();
        let mut endpoint = Endpoint::parse(&format!("127.0.0.1:{b_port}")).unwrap();
        endpoint.set_src(crate::conn::Source::new(
            "127.0.0.2".parse().unwrap(),
            loopback_index(),
        ));
        device.up().unwrap();
        device
            .lookup_peer(&key)
            .unwrap()
            .set_endpoint(endpoint.clone());

        // A new listen port rebinds the sockets (`BindUpdate`), marking every
        // peer's source for clearing before the next send.
        device.ipc_set_listen_port(0).unwrap();
        let lines = log_capture::capture(|| {
            device
                .send_peer_buffers(&key, &[vec![7u8; 8]], &endpoint)
                .unwrap();
        });
        let name = PeerName(&key).to_string();
        let expected = format!("{name} - Clearing sticky source 127.0.0.2: sockets rebound");
        assert!(messages(&lines).contains(&expected.as_str()), "{lines:?}");
    }

    /// New sockets bring back a route watch that is gone while the loop
    /// runs, as Go opens its listener in every `BindUpdate`
    /// (`device.go:550-555`); without a loop there is nothing to watch for.
    #[test]
    fn new_sockets_bring_back_the_route_watch() {
        use crate::device::run::{close_raw, epoll_create1};
        let (bind, _) = UdpBind::open(0).unwrap();
        let mut device = Device::new(None, Some(bind), Logger::new());
        device.up().unwrap();
        device.down().unwrap();
        device.up().unwrap();
        assert!(device.route_watch.is_none(), "no loop, no watch");

        let poll_fd = epoll_create1().unwrap();
        device.poll_fd = poll_fd;
        device.down().unwrap();
        device.up().unwrap();
        assert!(device.route_watch.is_some(), "down and up");
        device.route_watch = None;
        device.ipc_set_listen_port(0).unwrap();
        assert!(device.route_watch.is_some(), "a new listen port");

        device.stop_route_watch();
        device.deregister_device_fds();
        device.poll_fd = -1;
        close_raw(poll_fd);
    }
}

#[cfg(test)]
mod peer_handles {
    use super::*;

    /// A worker holding a peer handle must be able to keep using it after the
    /// control thread removes the peer: removal stops the peer, it does not
    /// pull it out from under the handle.
    #[test]
    fn a_handle_outlives_removal_from_the_table() {
        let mut device = Device::new(None, None, Logger::new());
        let key = PublicKey::from_bytes([7u8; 32]);
        device.new_peer(key).unwrap();
        let handle = device.peer_handle(&key).expect("handle");
        handle.start(&AwgParams::default());
        assert!(handle.is_running());

        assert!(device.remove_peer(&key));
        assert!(device.lookup_peer(&key).is_none(), "gone from the table");
        assert!(device.peer_handle(&key).is_none());

        // The handle is still a whole peer, just stopped.
        assert!(!handle.is_running(), "removal stops the peer");
        assert_eq!(handle.public_key(), key);
        assert!(handle.current_keypair().is_none());
    }

    #[test]
    fn ipc_set_listen_port_preserves_live_bind_on_bind_failure() {
        // Hold a port without SO_REUSEADDR on both IPv4 and IPv6 so
        // UdpBind::open(occupied_port) fails with EADDRINUSE.
        let (s6, s4, occupied_port) = match std::net::UdpSocket::bind(("::", 0)) {
            Ok(s6) => {
                let port = s6.local_addr().unwrap().port();
                let s4 = std::net::UdpSocket::bind(("0.0.0.0", port)).ok();
                (Some(s6), s4, port)
            }
            Err(_) => {
                let s4 = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
                let port = s4.local_addr().unwrap().port();
                (None, Some(s4), port)
            }
        };

        let (bind, initial_port) = UdpBind::open(0).unwrap();
        assert_ne!(initial_port, occupied_port);
        let mut device = Device::new(None, Some(bind), Logger::new());
        device.up().unwrap();
        assert_eq!(device.listen_port, initial_port);
        let original_bind_ptr = Arc::as_ptr(device.bind.as_ref().expect("live bind"));

        let err = device.ipc_set_listen_port(occupied_port).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
        assert_eq!(
            device.listen_port, initial_port,
            "failed rebind must preserve the previous listen_port"
        );
        let surviving_bind = device
            .bind
            .as_ref()
            .expect("failed rebind must keep existing live bind open");
        assert_eq!(Arc::as_ptr(surviving_bind), original_bind_ptr);

        // Verify the surviving socket actually still receives UDP traffic.
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        probe
            .send_to(b"still-alive", ("127.0.0.1", initial_port))
            .unwrap();
        let mut rx_buf = [0u8; 64];
        let (n, _from) = surviving_bind
            .recv(crate::conn::IpFamily::V4, &mut rx_buf)
            .unwrap();
        assert_eq!(&rx_buf[..n], b"still-alive");

        drop((s6, s4));
    }

    #[test]
    fn ipc_set_listen_port_same_port_keeps_live_bind() {
        let (bind, initial_port) = UdpBind::open(0).unwrap();
        let mut device = Device::new(None, Some(bind), Logger::new());
        device.up().unwrap();
        // Keep a strong reference alive so pointer equality cannot false-pass
        // via allocator reuse if the bind were dropped and recreated.
        let original_bind = Arc::clone(device.bind.as_ref().expect("live bind"));

        device.ipc_set_listen_port(initial_port).unwrap();
        assert_eq!(device.listen_port, initial_port);
        assert!(
            Arc::ptr_eq(device.bind.as_ref().expect("live bind"), &original_bind),
            "re-specifying the active non-zero port must not tear down the live bind"
        );
    }

    /// Expected raw OS error from `UdpBind::non_socket_for_test().set_mark(...)`:
    /// native Linux checks the fd first and returns `ENOTSOCK`; `qemu-user`
    /// intercepts unsupported `SO_MARK` in `do_setsockopt` before invoking the
    /// host syscall and returns `ENOPROTOOPT`.
    fn expected_non_socket_set_mark_errno() -> i32 {
        let errno = UdpBind::non_socket_for_test()
            .set_mark(1)
            .unwrap_err()
            .raw_os_error()
            .expect("non-socket set_mark must return an OS error");
        assert!(
            matches!(errno, libc::ENOTSOCK | libc::ENOPROTOOPT),
            "unexpected non-socket set_mark errno: {errno}"
        );
        errno
    }

    #[test]
    fn ipc_set_fwmark_failure_preserves_existing_fwmark() {
        let expected_errno = expected_non_socket_set_mark_errno();
        let mut device = Device::new(None, Some(UdpBind::non_socket_for_test()), Logger::new());
        device.up().unwrap();
        assert_eq!(device.ipc_fwmark(), 0);

        let err = device.ipc_set_fwmark(0x1234).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(expected_errno));
        assert_eq!(device.ipc_fwmark(), 0);
    }

    #[test]
    fn ipc_update_bind_combined_port_and_failing_fwmark_preserves_original_bind() {
        let (bind, initial_port) = UdpBind::open(0).unwrap();
        let mut device = Device::new(None, Some(bind), Logger::new());
        device.up().unwrap();
        let original_bind = Arc::clone(device.bind.as_ref().expect("live bind"));

        let (field, err) = device
            .ipc_update_bind_with_mark_fn(Some(0), Some(0x1234), false, |_bind, _mark| {
                Err(io::Error::from_raw_os_error(libc::EPERM))
            })
            .unwrap_err();
        assert_eq!(field, "fwmark");
        assert_eq!(err.raw_os_error(), Some(libc::EPERM));
        assert_eq!(device.listen_port, initial_port);
        assert_eq!(device.fwmark, 0);
        assert!(
            Arc::ptr_eq(device.bind.as_ref().expect("live bind"), &original_bind),
            "failed combined listen_port+fwmark update must keep the original live bind"
        );

        // Verify the surviving socket still receives UDP traffic.
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        probe
            .send_to(b"still-up", ("127.0.0.1", initial_port))
            .unwrap();
        let mut rx_buf = [0u8; 64];
        let (n, _from) = original_bind
            .recv(crate::conn::IpFamily::V4, &mut rx_buf)
            .unwrap();
        assert_eq!(&rx_buf[..n], b"still-up");
    }

    #[test]
    fn format_timestamp_uses_time_t_and_handles_post_y2038() {
        let check_shape = |ts: &str| {
            let bytes = ts.as_bytes();
            assert_eq!(bytes.len(), 19, "unexpected timestamp shape: {ts:?}");
            assert_eq!(bytes[4], b'/');
            assert_eq!(bytes[7], b'/');
            assert_eq!(bytes[10], b' ');
            assert_eq!(bytes[13], b':');
            assert_eq!(bytes[16], b':');
        };

        let epoch = format_timestamp_secs(0);
        check_shape(&epoch);

        // 2049-03-22 UTC (> 2^31 - 1): must not wrap back to 1913 on 64-bit time_t.
        let future = format_timestamp_secs(2_500_000_000);
        check_shape(&future);
        #[allow(deprecated)]
        let time_t_size = std::mem::size_of::<libc::time_t>();
        if time_t_size >= 8 {
            let year: i32 = future[..4].parse().unwrap();
            assert_eq!(year, 2049, "unexpected post-Y2038 year in {future:?}");
        }
    }

    #[test]
    fn device_up_applies_down_configured_listen_port_and_fwmark() {
        // 1. Pre-existing bind + fixed listen_port configured while Down.
        let (initial_bind, initial_port) = UdpBind::open(0).unwrap();
        let (probe_bind, target_port) = UdpBind::open(0).unwrap();
        assert_ne!(initial_port, target_port);
        probe_bind.close().unwrap();

        let mut device = Device::new(None, Some(initial_bind), Logger::new());
        let initial_bind_ref = Arc::clone(device.bind.as_ref().unwrap());
        device.ipc_set_listen_port(target_port).unwrap();
        assert!(device.is_down());
        assert_eq!(device.ipc_listen_port(), target_port);

        device.up().unwrap();
        assert_eq!(device.ipc_listen_port(), target_port);
        let live_bind = device.bind.as_ref().expect("live bind after up");
        assert!(!Arc::ptr_eq(live_bind, &initial_bind_ref));
        assert_eq!(live_bind.port(), target_port);

        // Verify the newly bound port actually receives packets.
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sender
            .send_to(b"rebound-on-up", ("127.0.0.1", target_port))
            .unwrap();
        let mut rx_buf = [0u8; 32];
        let (n, _) = live_bind
            .recv(crate::conn::IpFamily::V4, &mut rx_buf)
            .unwrap();
        assert_eq!(&rx_buf[..n], b"rebound-on-up");

        // 2. Pre-existing bind + listen_port=0 configured while Down must open
        // a fresh socket and update listen_port to its actual ephemeral port.
        let (bind2, port2) = UdpBind::open(0).unwrap();
        let mut device2 = Device::new(None, Some(bind2), Logger::new());
        let bind2_ref = Arc::clone(device2.bind.as_ref().unwrap());
        device2.ipc_set_listen_port(0).unwrap();
        device2.up().unwrap();
        let live2 = device2.bind.as_ref().expect("live bind");
        assert!(!Arc::ptr_eq(live2, &bind2_ref));
        assert_ne!(live2.port(), 0);
        assert_eq!(device2.ipc_listen_port(), live2.port());
        let _ = port2;

        // 3. Pre-existing bind + fwmark configured while Down must be applied on up().
        let expected_errno = expected_non_socket_set_mark_errno();
        let mut device3 = Device::new(None, Some(UdpBind::non_socket_for_test()), Logger::new());
        device3.ipc_set_fwmark(0x55).unwrap();
        let err = device3.up().unwrap_err();
        assert_eq!(
            err.raw_os_error(),
            Some(expected_errno),
            "Device::up() must apply Down-configured fwmark to pre-existing bind"
        );
        assert!(device3.is_down(), "failed up() must roll back to Down");

        // Verify mark_fn receives the Down-configured fwmark cleanly without
        // recreating the bind when the port was unchanged.
        let (bind4, port4) = UdpBind::open(0).unwrap();
        let mut device4 = Device::new(None, Some(bind4), Logger::new());
        let bind4_ref = Arc::clone(device4.bind.as_ref().unwrap());
        device4.ipc_set_fwmark(0x77).unwrap();
        let mut seen_mark = None;
        device4
            .open_bind_with_mark_fn(|_bind, mark| {
                seen_mark = Some(mark);
                Ok(())
            })
            .unwrap();
        assert_eq!(seen_mark, Some(0x77));
        assert_eq!(device4.bind_fwmark, 0x77);
        assert_eq!(device4.ipc_listen_port(), port4);
        assert!(
            Arc::ptr_eq(device4.bind.as_ref().unwrap(), &bind4_ref),
            "unchanged port keeps existing bind while applying Down-configured fwmark"
        );
    }

    #[test]
    fn open_bind_restores_ephemeral_listen_port_on_fwmark_failure() {
        let (bind, _port) = UdpBind::open(0).unwrap();
        let mut device = Device::new(None, Some(bind), Logger::new());
        device.ipc_set_listen_port(0).unwrap();
        device.ipc_set_fwmark(0x99).unwrap();

        let err = device
            .open_bind_with_mark_fn(|_bind, _mark| Err(io::Error::from_raw_os_error(libc::EPERM)))
            .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EPERM));
        assert_eq!(
            device.ipc_listen_port(),
            0,
            "failed apply_fwmark must not leak the temporary ephemeral port"
        );
        assert!(device.bind.is_none());
        assert_eq!(device.bind_fwmark, 0);
    }

    #[test]
    fn ipc_set_and_get_unmaps_ipv4_mapped_ipv6_endpoint() {
        let mut device = Device::new(None, None, Logger::new());
        let peer_hex = PublicKey::from_bytes([0x11; 32]).to_hex();
        let body = format!("public_key={peer_hex}\nendpoint=[::ffff:192.0.2.1]:51820\n\n");
        device.ipc_set(&body).unwrap();
        let got = device.ipc_get().unwrap();
        assert!(
            got.contains("endpoint=192.0.2.1:51820\n"),
            "ipc_get must render unmapped IPv4 endpoint, got:\n{got}"
        );
        assert!(
            !got.contains("::ffff:"),
            "ipc_get must not emit IPv4-mapped IPv6 address:\n{got}"
        );
    }

    #[test]
    fn awg_params_validate_rejects_handshake_size_collisions() {
        // S1 + 148 == S2 + 92 (16 + 148 == 72 + 92 == 164)
        let mut p = AwgParams::default();
        p.s1 = 16;
        p.s2 = 72;
        assert!(
            p.validate().unwrap_err().contains("collide"),
            "S1+148 == S2+92 must be rejected"
        );

        // S1 + 148 == S3 + 64 (16 + 148 == 100 + 64 == 164)
        let mut p = AwgParams::default();
        p.s1 = 16;
        p.s3 = 100;
        assert!(
            p.validate().unwrap_err().contains("collide"),
            "S1+148 == S3+64 must be rejected"
        );

        // S2 + 92 == S3 + 64 (16 + 92 == 44 + 64 == 108)
        let mut p = AwgParams::default();
        p.s2 = 16;
        p.s3 = 44;
        assert!(
            p.validate().unwrap_err().contains("collide"),
            "S2+92 == S3+64 must be rejected"
        );

        // Distinct wire sizes remain accepted (including defaults).
        assert!(AwgParams::default().validate().is_ok());
        let mut ok = AwgParams::default();
        ok.s1 = 16;
        ok.s2 = 24;
        ok.s3 = 32;
        ok.s4 = 20;
        assert!(ok.validate().is_ok());
    }

    #[test]
    fn awg_params_validate_rejects_zero_lower_bound_timing_ranges() {
        const ZERO_FIVE: UintRange = UintRange::from_u32(0, 5);
        for (name, setter) in [
            (
                "rekey_after_time",
                (|p: &mut AwgParams| p.rekey_after_time = ZERO_FIVE) as fn(&mut AwgParams),
            ),
            ("rekey_timeout", |p| p.rekey_timeout = ZERO_FIVE),
            ("reject_after_time", |p| p.reject_after_time = ZERO_FIVE),
            ("keepalive_timeout", |p| p.keepalive_timeout = ZERO_FIVE),
            ("max_handshake_attempts", |p| {
                p.max_handshake_attempts = ZERO_FIVE
            }),
        ] {
            let mut p = AwgParams::default();
            setter(&mut p);
            let err = p.validate().unwrap_err();
            assert!(
                err.contains(name),
                "expected {name} in validation error, got: {err}"
            );
        }

        // `0` (disabled) and `1-5` (positive lower bound) are accepted;
        // `content_padding_addition` may still start at 0 (`0-100`).
        let mut valid = AwgParams::default();
        valid.rekey_after_time = UintRange::from_u32(1, 5);
        valid.rekey_timeout = UintRange::from_u32(1, 5);
        valid.reject_after_time = UintRange::from_u32(1, 5);
        valid.keepalive_timeout = UintRange::from_u32(1, 5);
        valid.max_handshake_attempts = UintRange::from_u32(1, 5);
        valid.content_padding_addition = UintRange::from_u32(0, 100);
        assert!(valid.validate().is_ok());
    }

    #[test]
    fn awg_params_debug_redacts_header_protection_key() {
        let hp = HeaderCipherKey::from_bytes([0x5a; 32]);
        let hex = hp.to_hex();
        let mut p = AwgParams::default();
        p.header_protection_key = hp;
        let dbg = format!("{p:?}");
        assert!(
            !dbg.contains(&hex),
            "AwgParams Debug leaked header_protection_key: {dbg}"
        );
        assert!(dbg.contains("<redacted>"));
    }

    #[test]
    fn device_close_and_params_mut_drop_cached_and_published_snapshots() {
        // 1. On a single-worker device (`workers == 1`), `params_mut()` must
        //    immediately clear `self.snapshot` so the old `Arc<AwgParams>`
        //    (and its `header_protection_key`) is dropped and zeroized.
        let mut inline_dev = Device::new(None, None, Logger::new());
        {
            let p = inline_dev.params_mut();
            p.s1 = 16;
            p.s2 = 24;
            p.s3 = 32;
            p.s4 = 20;
            p.header_protection_key = HeaderCipherKey::from_bytes([0x5au8; 32]);
        }
        let weak_params = {
            let snap = inline_dev.snapshot();
            assert!(!snap.params().header_protection_key.is_zero());
            Arc::downgrade(&snap.params)
        };
        assert!(inline_dev.snapshot.is_some());
        assert!(weak_params.upgrade().is_some());

        inline_dev.params_mut().header_protection_key.clear();
        assert!(
            inline_dev.snapshot.is_none(),
            "params_mut() must clear cached Device::snapshot"
        );
        assert!(
            weak_params.upgrade().is_none(),
            "old Arc<AwgParams> must be dropped immediately on params_mut()"
        );

        // 2. On a multi-worker device (`workers == 2`), `Device::close()` must
        //    clear `self.snapshot`, `self.published`, and replace
        //    `self.data.snapshot` with `Snapshot::empty()` so no live copy of
        //    `header_protection_key` remains reachable.
        let peer_key = PublicKey::from_bytes([7; 32]);
        let mut threaded_dev = Device::new(None, None, Logger::new());
        threaded_dev.set_workers(2);
        threaded_dev.set_private_key(PrivateKey::from_bytes([0x44u8; 32]));
        threaded_dev.new_peer(peer_key).unwrap();
        {
            let p = threaded_dev.params_mut();
            p.s1 = 16;
            p.s2 = 24;
            p.s3 = 32;
            p.s4 = 20;
            p.header_protection_key = HeaderCipherKey::from_bytes([0x99u8; 32]);
        }
        threaded_dev.publish_snapshot();
        let (weak_snap, weak_hp_params) = {
            let pub_snap = threaded_dev
                .published_snapshot()
                .expect("published snapshot");
            assert!(!pub_snap.params().header_protection_key.is_zero());
            (Arc::downgrade(pub_snap), Arc::downgrade(&pub_snap.params))
        };

        threaded_dev.close();
        assert!(
            threaded_dev.snapshot.is_none(),
            "Device::close() must clear cached self.snapshot"
        );
        assert!(
            threaded_dev.published_snapshot().is_none(),
            "Device::close() must clear self.published"
        );
        let after_data = threaded_dev.data.snapshot();
        assert!(
            after_data.params().header_protection_key.is_zero(),
            "Device::close() must publish Snapshot::empty() to DataShared"
        );
        assert!(after_data.mac1_key().is_none());
        assert!(after_data.peer(&peer_key).is_none());
        assert!(
            weak_snap.upgrade().is_none(),
            "old Snapshot must be dropped on Device::close()"
        );
        assert!(
            weak_hp_params.upgrade().is_none(),
            "old Arc<AwgParams> must be dropped on Device::close()"
        );
    }

    #[test]
    fn same_port_rebind_with_unchanged_fwmark_is_noop_while_changed_fwmark_updates() {
        let (bind, port) = UdpBind::open(0).unwrap();
        let mut device = Device::new(None, Some(bind), Logger::verbose());
        device.up().unwrap();
        assert_eq!(device.listen_port, port);

        let peer_key = PublicKey::from_bytes([0x41u8; 32]);
        device.new_peer(peer_key).unwrap();
        let peer = device.peer_handle(&peer_key).unwrap();
        let mut ep = crate::conn::Endpoint::parse("192.0.2.1:51820").unwrap();
        ep.set_src(crate::conn::Source::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
            1,
        ));
        peer.set_endpoint(ep);
        assert_eq!(peer.clear_src_if_marked(), None);

        // Re-setting the exact same non-zero port and unchanged fwmark must not
        // clear peer sticky sources or log "UDP bind has been updated".
        let lines = log_capture::capture(|| {
            let need_register = device
                .ipc_update_bind_with_mark_fn(Some(port), Some(0), false, |_, _| {
                    panic!("apply_mark must not be called when fwmark is unchanged");
                })
                .unwrap();
            assert!(!need_register);
        });
        assert!(lines.is_empty(), "expected no logs, got {lines:?}");
        assert_eq!(peer.clear_src_if_marked(), None);

        // Changing fwmark on the same non-zero port must apply mark, clear sticky
        // sources, and log "UDP bind has been updated".
        let mut applied = None;
        let lines = log_capture::capture(|| {
            let need_register = device
                .ipc_update_bind_with_mark_fn(Some(port), Some(42), false, |_, mark| {
                    applied = Some(mark);
                    Ok(())
                })
                .unwrap();
            assert!(!need_register);
        });
        assert_eq!(applied, Some(42));
        let msgs: Vec<&str> = lines.iter().map(|(_, m)| m.as_str()).collect();
        assert_eq!(msgs, ["UDP bind has been updated"]);
        assert_eq!(
            peer.clear_src_if_marked(),
            Some(crate::device::peer::ClearSrcReason::SocketsRebound)
        );
    }

    #[test]
    fn device_close_drains_queued_events() {
        let mut device = Device::new(None, None, Logger::new());
        let sender = device.event_sender();
        for i in 0..5u8 {
            sender
                .send(crate::device::queue::Event::Write { packet: vec![i] })
                .unwrap();
        }
        assert_eq!(device.queue.drain_batch(), 5);
        assert_eq!(device.queue.len(), 5);
        // Queue additional events directly in the channel too.
        sender
            .send(crate::device::queue::Event::Write { packet: vec![99] })
            .unwrap();

        device.close();
        assert!(device.queue.is_empty());
        assert_eq!(device.queue.drain_batch(), 0);
    }

    #[test]
    fn bulk_ipc_set_and_private_key_rotation_defer_dh_and_preserve_atomicity() {
        use std::fmt::Write as _;

        let mut device = Device::new(None, None, Logger::new());
        let priv_a1 = PrivateKey::from_bytes([0x11u8; 32]);
        let priv_a2 = PrivateKey::from_bytes([0x12u8; 32]);
        let priv_b = PrivateKey::from_bytes([0x22u8; 32]);
        let pub_b = priv_b.public_key();
        let hex_key = |bytes: &[u8; 32]| {
            let mut out = String::with_capacity(64);
            for b in bytes {
                let _ = write!(&mut out, "{b:02x}");
            }
            out
        };

        // 1. Bulk UAPI `set` adding 2,000 peers performs 0 X25519 ops for peers.
        let mut req = format!("private_key={}\n", hex_key(priv_a1.as_bytes()));
        let mut peer_keys = Vec::with_capacity(2000);
        for i in 1..=2000u32 {
            let mut raw = [0u8; 32];
            raw[..4].copy_from_slice(&i.to_le_bytes());
            raw[31] = 0x40;
            let key = PublicKey::from_bytes(raw);
            peer_keys.push(key);
            let _ = writeln!(&mut req, "public_key={}", hex_key(&raw));
        }
        crate::crypto::reset_x25519_op_count();
        device.ipc_set(&req).unwrap();
        assert_eq!(device.peer_count(), 2000);
        assert!(
            crate::crypto::x25519_op_count() <= 4,
            "bulk peer add must not run per-peer X25519 DH (executed {} ops)",
            crate::crypto::x25519_op_count()
        );
        for key in &peer_keys {
            assert!(
                !device
                    .lookup_peer(key)
                    .unwrap()
                    .handshake()
                    .static_static_ready
            );
        }

        // 2. Bulk UAPI `set` remains atomic on failure (invalid trailing peer).
        let mut bad_req = format!("private_key={}\n", hex_key(priv_a2.as_bytes()));
        let extra_key = PublicKey::from_bytes([0xeeu8; 32]);
        let _ = writeln!(&mut bad_req, "public_key={}", hex_key(&[0xeeu8; 32]));
        bad_req.push_str("public_key=not_valid_hex\n");
        assert!(device.ipc_set(&bad_req).is_err());
        assert_eq!(device.ipc_private_key(), priv_a1);
        assert!(device.lookup_peer(&extra_key).is_none());
        assert_eq!(device.peer_count(), 2000);

        // 3. Handshake between two lazy-DH devices computes & caches static_static,
        //    and rotating private_key invalidates + lazily recomputes cleanly.
        let (bind_a, _port_a) = UdpBind::open(0).unwrap();
        let (bind_b, port_b) = UdpBind::open(0).unwrap();
        let mut dev_a = Device::new(None, Some(bind_a), Logger::new());
        let mut dev_b = Device::new(None, Some(bind_b), Logger::new());
        dev_a.set_private_key(priv_a1);
        dev_b.set_private_key(priv_b);
        let pub_a1 = priv_a1.public_key();
        dev_a.new_peer(pub_b).unwrap();
        dev_b.new_peer(pub_a1).unwrap();
        dev_a
            .lookup_peer(&pub_b)
            .unwrap()
            .set_endpoint(crate::conn::Endpoint::parse(&format!("127.0.0.1:{port_b}")).unwrap());
        dev_a.up().unwrap();
        dev_b.up().unwrap();
        assert!(
            !dev_a
                .lookup_peer(&pub_b)
                .unwrap()
                .handshake()
                .static_static_ready
        );
        assert!(
            !dev_b
                .lookup_peer(&pub_a1)
                .unwrap()
                .handshake()
                .static_static_ready
        );

        dev_a.send_handshake_initiation(&pub_b, false);
        assert!(
            dev_a
                .lookup_peer(&pub_b)
                .unwrap()
                .handshake()
                .static_static_ready
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            dev_b.recv_from_bind(crate::conn::IpFamily::V4);
            if dev_b
                .lookup_peer(&pub_a1)
                .unwrap()
                .keypairs()
                .incoming()
                .is_some()
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(
            dev_b
                .lookup_peer(&pub_a1)
                .unwrap()
                .handshake()
                .static_static_ready
        );
        assert!(dev_b
            .lookup_peer(&pub_a1)
            .unwrap()
            .keypairs()
            .incoming()
            .is_some());

        // Rotate dev_a's private key: O(1) invalidation (0 X25519 ops), then
        // subsequent handshake recomputes lazily and completes.
        crate::crypto::reset_x25519_op_count();
        dev_a.set_private_key(priv_a2);
        assert!(
            crate::crypto::x25519_op_count() <= 1,
            "key rotation must not run per-peer X25519 DH"
        );
        assert!(
            !dev_a
                .lookup_peer(&pub_b)
                .unwrap()
                .handshake()
                .static_static_ready
        );
        let pub_a2 = priv_a2.public_key();
        dev_b.remove_peer(&pub_a1);
        dev_b.new_peer(pub_a2).unwrap();
        dev_b.start_peer(&pub_a2);

        // Wait past REKEY_TIMEOUT or reset last_sent_handshake so initiation sends now.
        dev_a.lookup_peer(&pub_b).unwrap().start(&dev_a.params);
        dev_a
            .lookup_peer(&pub_b)
            .unwrap()
            .set_last_sent_handshake(Instant::now() - Duration::from_secs(10));
        dev_a.send_handshake_initiation(&pub_b, false);
        assert!(
            dev_a
                .lookup_peer(&pub_b)
                .unwrap()
                .handshake()
                .static_static_ready
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            dev_b.recv_from_bind(crate::conn::IpFamily::V4);
            if dev_b
                .lookup_peer(&pub_a2)
                .unwrap()
                .keypairs()
                .incoming()
                .is_some()
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(
            dev_b
                .lookup_peer(&pub_a2)
                .unwrap()
                .handshake()
                .static_static_ready
        );
        assert!(dev_b
            .lookup_peer(&pub_a2)
            .unwrap()
            .keypairs()
            .incoming()
            .is_some());
    }
}
