//! WireGuard UAPI text protocol + UNIX-domain socket server (T1.13).
//!
//! This ports `device/uapi.go` (`IpcGetOperation`/`IpcSetOperation` +
//! `handleDeviceLine`/`handlePeerLine`) and `ipc/uapi_unix.go` (socket setup and
//! error codes) of `amneziawg-go`.
//!
//! **Integration (v1 ruling):** the UDS server runs **inline in the
//! single-threaded epoll loop** (`run.rs`); there is no IPC thread and no
//! `ipcMutex`. `run.rs` registers the listener/client fds and calls
//! [`Device::ipc_get`]/[`Device::ipc_set`] synchronously. Reads and writes are
//! non-blocking and buffered so a slow client cannot stall the loop.
//!
//! **Atomicity deviation:** Go applies most `set` keys as it parses them and
//! only stages `H1`-`H4`/`S1`-`S4`/`header_protection_key` in `ipcSetDevice`.
//! This port parses the whole request into a staging struct, validates it, and
//! commits only when every line is valid (the brief's v1 ruling). The error
//! code for the first offending line still matches Go; on error device state is
//! left unchanged (stronger than Go). The only commit steps that can still fail
//! are binding the listen port / setting `fwmark` (mapped to `EADDRINUSE`, like
//! Go) and hitting the peer limit.

use std::ffi::{CString, OsStr, OsString};
use std::fmt;
use std::io;
use std::net::IpAddr;
use std::os::fd::RawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{Duration, Instant};

use crate::awg::relay::Relay;
use crate::awg::ObfChain;
use crate::conn::Endpoint;
use crate::crypto::{HeaderCipherKey, PresharedKey, PrivateKey, PublicKey};
use crate::device::allowedips::IpPrefix;
use crate::device::device::{Device, Logger};
use crate::device::peer::PeerName;
use crate::util::{UintRange, ZeroizeGuard};

/// Maximum number of UAPI clients serviced at once. Go serves every connection
/// in its own goroutine (`main.go:238-247`). Here an idle client costs one
/// descriptor and one table entry, holds no buffer and is found in O(1), so
/// the cap only bounds what a runaway local client can pin: 4096 connections
/// at a few KiB of kernel memory each. [`uapi_client_limit`] lowers it when
/// the open-file limit would run out first.
const MAX_UAPI_CLIENTS: usize = 4096;

/// The fixed cap this limit replaced; still kept as a test sanity threshold.
#[cfg(test)]
const MIN_UAPI_CLIENTS: usize = 64;

/// Maximum input bytes read per epoll wake from a single UAPI client.
const MAX_UAPI_READ_PER_WAKE: usize = 1 << 20;

/// Maximum pipelined UAPI requests parsed and executed per epoll wake for a single client.
const MAX_UAPI_REQUESTS_PER_WAKE: usize = 64;

/// Synchronizes process-global `umask(0o077)` around UNIX socket creation in
/// [`UapiListener::bind`].
static UMASK_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct UmaskGuard {
    _lock: std::sync::MutexGuard<'static, ()>,
    old_umask: libc::mode_t,
}

impl UmaskGuard {
    fn push(mask: libc::mode_t) -> UmaskGuard {
        let lock = UMASK_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // SAFETY: serialized among Rust callers by `UMASK_LOCK`; `Drop` restores `old_umask`.
        let old_umask = unsafe { libc::umask(mask) };
        UmaskGuard {
            _lock: lock,
            old_umask,
        }
    }
}

impl Drop for UmaskGuard {
    fn drop(&mut self) {
        // SAFETY: `old_umask` came from the matching `umask` call in `push`
        // while `_lock` remains held.
        unsafe { libc::umask(self.old_umask) };
    }
}

/// Descriptors left for everything else the process holds open (TUN, sockets,
/// epoll, eventfd, signalfd, the socket watch, the data threads'), so clients
/// alone never exhaust the open-file limit: at `EMFILE` the level-triggered
/// listener could not be drained and the loop would spin.
const RESERVED_FDS: u64 = 64;

/// Maximum `accept4` calls per loop iteration. Bounds how long a connection
/// flood can monopolize the single-threaded loop; excess pending connections
/// are drained on the next iteration (the listener is level-triggered).
const MAX_UAPI_ACCEPTS_PER_LOOP: usize = 128;

/// Maximum buffered request size per client before the connection is dropped.
///
/// A `set` is validated whole before anything is committed, so it is buffered
/// whole; Go applies it line by line as it reads and has no cap
/// (`uapi.go:249`). A `set` of the 65536-peer limit (Go's `MaxPeers`) at the
/// ~300 bytes per peer of a typical configuration (keys, endpoint, keepalive,
/// two allowed IPs) is about 19 MiB, and a full IPv4 routing table as allowed
/// IPs (~1M prefixes) about 25 MiB: 64 MiB covers both. The buffer grows only
/// as the client sends and leaves with the request, so memory stays
/// proportional to the request; the cap only stops a runaway client.
pub(crate) const MAX_UAPI_REQUEST: usize = 64 << 20;

/// Aggregate buffered input+output bytes permitted across all connected UAPI
/// clients at once, bounding worst-case memory even at [`MAX_UAPI_CLIENTS`].
pub(crate) const MAX_UAPI_TOTAL_BYTES: usize = 128 << 20;

/// Maximum idle duration (no bytes read or written) before a UAPI client is
/// closed and reaped.
pub(crate) const UAPI_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Backoff before re-arming `EPOLLIN` on the UAPI listener after
/// `EMFILE`/`ENFILE` when no active client closes sooner.
const UAPI_ACCEPT_RETRY_BACKOFF: Duration = Duration::from_millis(250);

/// A UAPI protocol error, carrying the Go error code (a **negative** `errno`,
/// exactly as printed on the wire by `uapi.go:783`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpcError {
    code: i64,
    message: String,
}

impl IpcError {
    /// `IpcErrorIO` (`uapi_unix.go:20`) = `-EIO`.
    pub const IO: i64 = -(libc::EIO as i64);
    /// `IpcErrorProtocol` (`uapi_unix.go:21`) = `-EPROTO`.
    pub const PROTOCOL: i64 = -(libc::EPROTO as i64);
    /// `IpcErrorInvalid` (`uapi_unix.go:22`) = `-EINVAL`.
    pub const INVALID: i64 = -(libc::EINVAL as i64);
    /// `IpcErrorPortInUse` (`uapi_unix.go:23`) = `-EADDRINUSE`.
    pub const PORT_IN_USE: i64 = -(libc::EADDRINUSE as i64);
    /// `IpcErrorUnknown` (`uapi_unix.go:24`) = `-ENOANO` (`-55`).
    pub const UNKNOWN: i64 = -55;

    /// Builds an error with an explicit code.
    pub fn new(code: i64, message: impl Into<String>) -> Self {
        IpcError {
            code,
            message: message.into(),
        }
    }

    /// `-EIO` wrapper.
    pub fn io(message: impl Into<String>) -> Self {
        IpcError::new(Self::IO, message)
    }

    /// `-EPROTO` wrapper.
    pub fn protocol(message: impl Into<String>) -> Self {
        IpcError::new(Self::PROTOCOL, message)
    }

    /// `-EINVAL` wrapper.
    pub fn invalid(message: impl Into<String>) -> Self {
        IpcError::new(Self::INVALID, message)
    }

    /// `-EADDRINUSE` wrapper.
    pub fn port_in_use(message: impl Into<String>) -> Self {
        IpcError::new(Self::PORT_IN_USE, message)
    }

    /// The Go error code (negative `errno`), as printed after `errno=`.
    pub fn code(&self) -> i64 {
        self.code
    }

    /// Alias of [`IpcError::code`], since Go stores an errno here.
    pub fn errno(&self) -> i64 {
        self.code
    }

    /// The human-readable message (not sent on the wire).
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for IpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IPC error {}: {}", self.code, self.message)
    }
}

impl std::error::Error for IpcError {}

/// Renders one `key=value\n` line (`sendf`/`keyf` in `uapi.go`).
fn push_line(out: &mut String, key: &str, value: &str) {
    out.push_str(key);
    out.push('=');
    out.push_str(value);
    out.push('\n');
}

/// Renders `key=<unsigned>\n` (Go `fmt.Fprintf(..., "%d", uint)`).
fn push_uint(out: &mut String, key: &str, value: u64) {
    out.push_str(key);
    out.push('=');
    out.push_str(&value.to_string());
    out.push('\n');
}

/// Renders `key=<signed>\n` (Go `fmt.Fprintf(..., "%d", int64)`).
fn push_int(out: &mut String, key: &str, value: i64) {
    out.push_str(key);
    out.push('=');
    out.push_str(&value.to_string());
    out.push('\n');
}

/// Renders `key=0|1\n` (`boolf` in `uapi.go`).
fn push_bool(out: &mut String, key: &str, value: bool) {
    push_line(out, key, if value { "1" } else { "0" });
}

impl Device {
    /// `IpcGetOperation` (`uapi.go:51-230`): the exact `get` text, device keys
    /// first in Go's order, then one block per peer. The `errno=0` terminator is
    /// **not** included here — it is appended by the wire server
    /// (`IpcHandle`, `uapi.go:785`), exactly as Go's `IpcGet` (`uapi.go:724`).
    pub fn ipc_get(&self) -> Result<String, IpcError> {
        let mut out = String::new();

        let private = self.ipc_private_key();
        if !private.is_zero() {
            push_line(&mut out, "private_key", &private.to_hex());
        }

        let port = self.ipc_listen_port();
        if port != 0 {
            push_uint(&mut out, "listen_port", port as u64);
        }

        let fwmark = self.ipc_fwmark();
        if fwmark != 0 {
            push_uint(&mut out, "fwmark", fwmark as u64);
        }

        let params = self.params();
        if params.jc != 0 {
            push_uint(&mut out, "jc", params.jc as u64);
        }
        if params.jmin != 0 {
            push_uint(&mut out, "jmin", params.jmin as u64);
        }
        if params.jmax != 0 {
            push_uint(&mut out, "jmax", params.jmax as u64);
        }
        if params.s1 != 0 {
            push_uint(&mut out, "s1", params.s1 as u64);
        }
        if params.s2 != 0 {
            push_uint(&mut out, "s2", params.s2 as u64);
        }
        if params.s3 != 0 {
            push_uint(&mut out, "s3", params.s3 as u64);
        }
        if params.s4 != 0 {
            push_uint(&mut out, "s4", params.s4 as u64);
        }
        if !params.h1.is_zero() {
            push_line(&mut out, "h1", &params.h1.to_string());
        }
        if !params.h2.is_zero() {
            push_line(&mut out, "h2", &params.h2.to_string());
        }
        if !params.h3.is_zero() {
            push_line(&mut out, "h3", &params.h3.to_string());
        }
        if !params.h4.is_zero() {
            push_line(&mut out, "h4", &params.h4.to_string());
        }

        for (i, chain) in params.ipackets.iter().enumerate() {
            if let Some(chain) = chain {
                push_line(&mut out, &format!("i{}", i + 1), chain.spec());
            }
        }

        if !params.header_protection_key.is_zero() {
            push_line(
                &mut out,
                "header_protection_key",
                &params.header_protection_key.to_hex(),
            );
        }
        if !params.content_padding_addition.is_zero() {
            push_line(
                &mut out,
                "content_padding_addition",
                &params.content_padding_addition.to_string(),
            );
        }
        if !params.rekey_after_time.is_zero() {
            push_line(
                &mut out,
                "rekey_after_time",
                &params.rekey_after_time.to_string(),
            );
        }
        if !params.rekey_timeout.is_zero() {
            push_line(&mut out, "rekey_timeout", &params.rekey_timeout.to_string());
        }
        if !params.reject_after_time.is_zero() {
            push_line(
                &mut out,
                "reject_after_time",
                &params.reject_after_time.to_string(),
            );
        }
        if !params.keepalive_timeout.is_zero() {
            push_line(
                &mut out,
                "keepalive_timeout",
                &params.keepalive_timeout.to_string(),
            );
        }
        if !params.max_handshake_attempts.is_zero() {
            push_line(
                &mut out,
                "max_handshake_attempts",
                &params.max_handshake_attempts.to_string(),
            );
        }
        push_bool(&mut out, "random_trailers", params.random_trailers);
        push_bool(&mut out, "disable_cookies", params.disable_cookies);

        for (key, peer) in self.ipc_peers() {
            push_line(&mut out, "public_key", &key.to_hex());
            push_line(
                &mut out,
                "preshared_key",
                &peer.handshake().preshared_key.to_hex(),
            );
            out.push_str("protocol_version=1\n");

            if let Some(endpoint) = peer.endpoint() {
                push_line(&mut out, "endpoint", &endpoint.to_socket_addr().to_string());
            }

            let nanos = peer.last_handshake_nanos();
            push_int(&mut out, "last_handshake_time_sec", nanos / 1_000_000_000);
            push_int(&mut out, "last_handshake_time_nsec", nanos % 1_000_000_000);
            push_uint(&mut out, "tx_bytes", peer.tx_bytes());
            push_uint(&mut out, "rx_bytes", peer.rx_bytes());

            let keepalive = peer.persistent_keepalive_interval();
            if !keepalive.is_zero() {
                push_line(
                    &mut out,
                    "persistent_keepalive_interval",
                    &keepalive.to_string(),
                );
            }

            if let Some(relay) = self.relays.get(key) {
                if let Some(key) = relay.key() {
                    push_line(&mut out, "relay_key", &ZeroizeGuard::new(key.to_hex()));
                }
                if !relay.path().is_empty() {
                    let path = ZeroizeGuard::new(crate::util::hex_encode(relay.path()));
                    push_line(&mut out, "relay_path", &path);
                }
            }
            for prefix in self.ipc_allowed_ips_for(key) {
                push_line(&mut out, "allowed_ip", &format_prefix(prefix));
            }
        }

        Ok(out)
    }

    /// `IpcSetOperation` (`uapi.go:234-303`). Accepts a body containing
    /// `key=value` lines terminated by a blank line (or EOF), parses it into a
    /// staging struct and commits atomically.
    ///
    /// Error codes mirror Go exactly: `-EPROTO` for a line without `=`,
    /// `-EINVAL` for malformed/unknown keys and validation failures,
    /// `-EADDRINUSE` for a failed port rebind/`SO_MARK` update.
    ///
    /// Every error is logged at the error level, as Go's deferred log does
    /// (`uapi.go:238-242`). At the verbose level a request that is applied
    /// logs Go's lines for what it changes; a rejected one changes nothing, so
    /// it logs none of them.
    pub fn ipc_set(&mut self, text: &str) -> Result<(), IpcError> {
        let result = self.ipc_set_operation(text);
        if let Err(err) = &result {
            self.logger().errorf(format_args!("{err}"));
        }
        result
    }

    /// [`Device::ipc_set`] but for its error line.
    fn ipc_set_operation(&mut self, text: &str) -> Result<(), IpcError> {
        let mut stage = Stage::default();
        stage.verbose = self.logger().is_verbose();
        let mut device_config = true;
        let mut current: Option<StagedPeer> = None;

        // lines() strips CR only when paired with LF. Reject any remaining
        // CR before a field parser can accept it as part of a text value.
        for (line_idx, line) in text.lines().enumerate() {
            let line_no = line_idx + 1;
            if line.contains('\r') {
                return Err(IpcError::invalid(format!("bare CR at line {line_no}")));
            }
            if line.is_empty() {
                // Blank line terminates the operation (`uapi.go:252-260`).
                if let Some(peer) = current.take() {
                    stage.finish_peer(peer);
                }
                return stage.commit(self);
            }

            let (key, value) = line.split_once('=').ok_or_else(|| {
                IpcError::protocol(format!("failed to parse line {line_no}: missing '='"))
            })?;

            if key == "public_key" {
                device_config = false;
                if let Some(peer) = current.take() {
                    stage.finish_peer(peer);
                }
                if !stage.live_seeded {
                    stage.live_seeded = true;
                    if !stage.replace_peers {
                        for (key, _) in self.ipc_peers() {
                            stage.live_keys.insert(*key);
                        }
                    }
                }
                current = Some(self.stage_public_key(value, &stage)?);
                continue;
            }

            if device_config {
                stage_device_line(&mut stage, key, value, line_no)?;
            } else {
                let peer = current
                    .as_mut()
                    .ok_or_else(|| IpcError::protocol("peer key before public_key".to_string()))?;
                stage_peer_line(peer, key, value, line_no)?;
            }
        }

        // EOF without a blank line still commits (Go `uapi.go:293-297`).
        if let Some(peer) = current.take() {
            stage.finish_peer(peer);
        }
        stage.commit(self)
    }

    /// Starts a peer block (`handlePublicKeyLine`, `uapi.go:577-608`).
    fn stage_public_key(&self, value: &str, stage: &Stage) -> Result<StagedPeer, IpcError> {
        let public_key = PublicKey::from_hex(value)
            .map_err(|err| IpcError::invalid(format!("failed to get peer by public key: {err}")))?;
        // Go applies `private_key` immediately, so the dummy test uses the key
        // in effect after this request's `private_key` line (device.go:...).
        let effective_public = stage
            .private_public_key
            .unwrap_or_else(|| self.device_public_key());
        let dummy = public_key == effective_public;
        // `stage.live_keys` mirrors the device's peer set as prior blocks in
        // this request would leave it (including `replace_peers`/`remove`).
        let exists = stage.live_keys.contains(&public_key);

        let mut peer = StagedPeer::default();
        peer.public_key = public_key;
        peer.dummy = dummy;
        peer.exists = exists;
        peer.verbose = stage.verbose;
        if !dummy && !exists {
            // Go creates the peer on this line (`uapi.go:600-606`).
            peer.note("UAPI: Created");
        }
        Ok(peer)
    }
}

/// One peer block being built during `ipc_set`.
struct StagedPeer {
    public_key: PublicKey,
    dummy: bool,
    exists: bool,
    preshared_key: Option<PresharedKey>,
    relay: Option<Box<Relay>>,
    endpoint: Option<Endpoint>,
    keepalive: Option<UintRange>,
    /// `allowed_ip`/`replace_allowed_ips` in encounter order (`uapi.go:676-710`).
    allowed_ops: Vec<AllowedIpOp>,
    removed: bool,
    update_only: bool,
    /// Whether `notes` are kept: only when the logger shows them.
    verbose: bool,
    /// Go's verbose line for each line of the block (`uapi.go:577-710`), in
    /// request order, each marked when Go prints it for its placeholder peer
    /// (see [`StagedPeer::dropped`]).
    notes: Vec<(bool, &'static str)>,
    /// Where `notes` splits when `remove=true` actually removes the peer
    /// (`uapi.go:630-640`): `notes[..removed_at]` logs before
    /// `device.remove_peer` runs, the rest after (H4.4). Recorded when the
    /// removing line is staged, rather than found later by searching `notes`
    /// for its text, which only works because no other note shares it.
    removed_at: Option<usize>,
}

/// An ordered allowed-IP mutation within one peer block.
enum AllowedIpOp {
    Replace,
    Add(IpPrefix),
    Remove(IpPrefix),
}

impl Default for StagedPeer {
    fn default() -> Self {
        StagedPeer {
            public_key: PublicKey::from_bytes([0u8; 32]),
            dummy: false,
            exists: false,
            preshared_key: None,
            relay: None,
            endpoint: None,
            keepalive: None,
            allowed_ops: Vec::new(),
            removed: false,
            update_only: false,
            verbose: false,
            notes: Vec::new(),
            removed_at: None,
        }
    }
}

impl fmt::Debug for StagedPeer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StagedPeer")
            .field("public_key", &self.public_key)
            .field("dummy", &self.dummy)
            .field("exists", &self.exists)
            .field(
                "preshared_key",
                &self.preshared_key.as_ref().map(|_| "<redacted>"),
            )
            .field("endpoint", &self.endpoint)
            .field("keepalive", &self.keepalive)
            .field("removed", &self.removed)
            .field("update_only", &self.update_only)
            .finish_non_exhaustive()
    }
}

impl Drop for StagedPeer {
    fn drop(&mut self) {
        if let Some(psk) = &mut self.preshared_key {
            psk.clear();
        }
    }
}

impl StagedPeer {
    /// Whether Go has swapped the block's peer for its placeholder by now
    /// (`peer.dummy`, `uapi.go:586-597`, `:620-640`): the device's own key,
    /// `remove=true`, or `update_only` for a peer that did not exist. Go's log
    /// names the placeholder by its all-zero key.
    fn dropped(&self) -> bool {
        self.dummy || self.removed || (self.update_only && !self.exists)
    }

    /// Keeps Go's verbose line for the line just parsed.
    fn note(&mut self, line: &'static str) {
        if self.verbose {
            self.notes.push((self.dropped(), line));
        }
    }
}

/// Go's line for `remove=true`: Go removes the peer as it logs it.
const REMOVING_NOTE: &str = "UAPI: Removing";

/// Device-level staging for one `ipc_set`.
#[derive(Default)]
struct Stage {
    private_key: Option<PrivateKey>,
    private_public_key: Option<PublicKey>,
    listen_port: Option<u16>,
    fwmark: Option<u32>,
    replace_peers: bool,
    jc: Option<u32>,
    jmin: Option<u32>,
    jmax: Option<u32>,
    s: [Option<u32>; 4],
    h: [Option<UintRange>; 4],
    ipackets: [Option<Option<ObfChain>>; 5],
    header_protection_key: Option<HeaderCipherKey>,
    content_padding_addition: Option<UintRange>,
    rekey_after_time: Option<UintRange>,
    rekey_timeout: Option<UintRange>,
    reject_after_time: Option<UintRange>,
    keepalive_timeout: Option<UintRange>,
    max_handshake_attempts: Option<UintRange>,
    random_trailers: Option<bool>,
    disable_cookies: Option<bool>,
    peers: Vec<StagedPeer>,
    /// Peer keys as the device's peer set would look after the blocks staged so
    /// far (seeded from the live device on the first peer block).
    live_keys: std::collections::HashSet<PublicKey>,
    live_seeded: bool,
    /// Whether `notes` are kept: only when the logger shows them.
    verbose: bool,
    /// Go's verbose lines for the device keys committed with the parameters
    /// (`uapi.go:305-551`), in request order. The listen port, the mark and
    /// the peer removal are logged at their own commit steps.
    notes: Vec<&'static str>,
}

impl fmt::Debug for Stage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Stage")
            .field(
                "private_key",
                &self.private_key.as_ref().map(|_| "<redacted>"),
            )
            .field("listen_port", &self.listen_port)
            .field("fwmark", &self.fwmark)
            .field("replace_peers", &self.replace_peers)
            .field(
                "header_protection_key",
                &self.header_protection_key.as_ref().map(|_| "<redacted>"),
            )
            .field("peers", &self.peers.len())
            .finish_non_exhaustive()
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        if let Some(key) = &mut self.private_key {
            key.clear();
        }
        if let Some(key) = &mut self.header_protection_key {
            key.clear();
        }
    }
}

impl Stage {
    /// Keeps Go's verbose line for the device key just parsed.
    fn note(&mut self, line: &'static str) {
        if self.verbose {
            self.notes.push(line);
        }
    }

    /// Records the logical effect of a completed peer block and queues it for
    /// commit. `handlePostConfig` (`uapi.go:561-575`) is where Go's device peer
    /// set updates for a block, so subsequent `public_key` lookups must observe
    /// it.
    fn finish_peer(&mut self, peer: StagedPeer) {
        if !peer.dummy {
            if peer.removed || (peer.update_only && !peer.exists) {
                self.live_keys.remove(&peer.public_key);
            } else {
                self.live_keys.insert(peer.public_key);
            }
        }
        self.peers.push(peer);
    }
    /// Validates and applies every staged change (`mergeWithDevice` +
    /// `handlePostConfig`). Called once, after all lines parsed.
    fn commit(mut self, device: &mut Device) -> Result<(), IpcError> {
        // 1. Build the candidate params and run Go's cross-field validation
        //    before touching anything (`uapi.go:824-859`).
        let mut params = device.params().clone();
        if let Some(v) = self.jc {
            params.jc = v;
        }
        if let Some(v) = self.jmin {
            params.jmin = v;
        }
        if let Some(v) = self.jmax {
            params.jmax = v;
        }
        if let Some(v) = self.s[0] {
            params.s1 = v;
        }
        if let Some(v) = self.s[1] {
            params.s2 = v;
        }
        if let Some(v) = self.s[2] {
            params.s3 = v;
        }
        if let Some(v) = self.s[3] {
            params.s4 = v;
        }
        if let Some(v) = self.h[0] {
            params.h1 = v;
        }
        if let Some(v) = self.h[1] {
            params.h2 = v;
        }
        if let Some(v) = self.h[2] {
            params.h3 = v;
        }
        if let Some(v) = self.h[3] {
            params.h4 = v;
        }
        for (i, chain) in self.ipackets.iter_mut().enumerate() {
            if let Some(chain) = chain.take() {
                params.ipackets[i] = chain;
            }
        }
        if let Some(v) = self.header_protection_key {
            params.header_protection_key = v;
        }
        if let Some(v) = self.content_padding_addition {
            params.content_padding_addition = v;
        }
        if let Some(v) = self.rekey_after_time {
            params.rekey_after_time = v;
        }
        if let Some(v) = self.rekey_timeout {
            params.rekey_timeout = v;
        }
        if let Some(v) = self.reject_after_time {
            params.reject_after_time = v;
        }
        if let Some(v) = self.keepalive_timeout {
            params.keepalive_timeout = v;
        }
        if let Some(v) = self.max_handshake_attempts {
            params.max_handshake_attempts = v;
        }
        if let Some(v) = self.random_trailers {
            params.random_trailers = v;
        }
        if let Some(v) = self.disable_cookies {
            params.disable_cookies = v;
        }
        params
            .validate()
            .map_err(|err| IpcError::invalid(format!("failed to merge with device: {err}")))?;
        self.validate_peers(device, params.s1)?;

        // 2. Bind-side effects first as one atomic operation: these are the
        //    only fallible commits, so a failure leaves the live bind, port,
        //    fwmark, and remaining state untouched. Re-registering device fds /
        //    restarting data threads is deferred until keys, params, and peers
        //    are committed and published. Go logs each requested update before
        //    trying it (`uapi.go:323`, `:339`).
        let logger = device.logger();
        if self.listen_port.is_some() {
            logger.verbosef(format_args!("UAPI: Updating listen port"));
        }
        if self.fwmark.is_some() {
            logger.verbosef(format_args!("UAPI: Updating fwmark"));
        }
        let rebound = if self.listen_port.is_some() || self.fwmark.is_some() {
            device
                .ipc_update_bind_deferred(self.listen_port, self.fwmark)
                .map_err(|(field, err)| match field {
                    "fwmark" => IpcError::port_in_use(format!("failed to update fwmark: {err}")),
                    _ => IpcError::port_in_use(format!("failed to set listen_port: {err}")),
                })?
        } else {
            false
        };

        // 3. Replace peers, then commit keys and the AWG params.
        if self.replace_peers {
            logger.verbosef(format_args!("UAPI: Removing all peers"));
            device.remove_all_peers();
        }
        for line in &self.notes {
            logger.verbosef(format_args!("{line}"));
        }
        if let Some(private_key) = self.private_key {
            device.set_private_key(private_key);
        }
        *device.params_mut() = params;

        // 4. Peers, in request order (`handlePostConfig` per block). Go merges
        //    the staged header and padding fields as the request ends, just
        //    before it starts the last block's peer (`uapi.go:252-258`).
        let count = self.peers.len();
        let mut peer_result = Ok(());
        let mut flush_staged = Vec::new();
        for (index, peer) in self.peers.drain(..).enumerate() {
            match apply_peer(device, peer) {
                Ok(action) => {
                    if index + 1 == count {
                        log_merge(logger);
                    }
                    match action {
                        PeerPostAction::None => {}
                        PeerPostAction::Start(key) => device.start_peer(&key),
                        PeerPostAction::FlushStaged(key) => flush_staged.push(key),
                    }
                }
                Err(err) => {
                    peer_result = Err(err);
                    break;
                }
            }
        }
        if peer_result.is_ok() && count == 0 {
            log_merge(logger);
        }
        device.publish_snapshot();
        if rebound {
            device.register_device_fds();
        }
        if peer_result.is_ok() {
            for key in flush_staged {
                device.send_staged_packets(&key);
            }
        }
        peer_result
    }

    /// Simulate peer blocks before touching live state. Resolve omitted
    /// relay fields from the previous block for this peer or its live config.
    fn validate_peers(&mut self, device: &Device, s1: u32) -> Result<(), IpcError> {
        if device.is_closed() {
            return Err(IpcError::invalid(format!(
                "failed to apply UAPI config: {}",
                crate::device::device::DeviceError::Closed
            )));
        }
        if self.peers.is_empty() && (self.s[0].is_none() || device.relays.is_empty()) {
            return Ok(());
        }
        let mut sim: std::collections::HashMap<PublicKey, Option<&Relay>> = if self.replace_peers {
            std::collections::HashMap::new()
        } else {
            device
                .ipc_peers()
                .map(|(key, _)| (*key, device.relays.get(key).map(Box::as_ref)))
                .collect()
        };
        if let Some(private_key) = self.private_key {
            if private_key != device.ipc_private_key() {
                if let Some(public_key) = self.private_public_key {
                    sim.remove(&public_key);
                }
            }
        }
        let limit = device.max_peers();
        // The base S1 bound was already checked by AwgParams::validate.
        let room = crate::device::device::MAX_UDP_PAYLOAD_V4
            - crate::device::noise::MESSAGE_INITIATION_SIZE
            - s1 as usize;
        let validate_relay = |relay: &Relay| {
            if relay.tail_len() > room {
                return Err(IpcError::invalid(
                    "S1 and relay path exceed the UDP payload limit",
                ));
            }
            Ok(())
        };
        for peer in &mut self.peers {
            if peer.dummy || (peer.update_only && !peer.exists) {
                continue;
            }
            if peer.removed {
                sim.remove(&peer.public_key);
                continue;
            }
            if sim.len() >= limit && !sim.contains_key(&peer.public_key) {
                return Err(IpcError::invalid(format!(
                    "failed to create new peer: {}",
                    crate::device::device::DeviceError::TooManyPeers
                )));
            }
            let current = sim.entry(peer.public_key).or_default();
            if let Some(relay) = peer.relay.as_deref_mut() {
                if let Some(previous) = current {
                    relay.inherit(previous);
                }
                *current = Some(relay);
            }
            // A keepalive may start an initiation at the end of each block.
            if let Some(relay) = current {
                validate_relay(relay)?;
            }
        }
        // Changes to the device padding also affect untouched peers.
        if self.s[0].is_some() && !device.relays.is_empty() {
            for relay in sim.values().flatten() {
                validate_relay(relay)?;
            }
        }
        Ok(())
    }
}

/// `mergeWithDevice` logs these for every request it merges, whatever the
/// request held (`uapi.go:840-874`).
fn log_merge(logger: Logger) {
    if !logger.is_verbose() {
        return;
    }
    for field in ["h1", "h2", "h3", "h4", "s1", "s2", "s3", "s4"] {
        logger.verbosef(format_args!("UAPI: Updating {field} padding"));
    }
    logger.verbosef(format_args!("UAPI: Updating header protection key"));
}

/// Logs a block's lines as Go prints them, `peer(xxxx…xxxx) - <line>`, those
/// Go prints for its placeholder peer under the all-zero key.
fn log_peer_notes(logger: Logger, peer: &StagedPeer, notes: &[(bool, &'static str)]) {
    let placeholder = PublicKey::from_bytes([0u8; 32]);
    for &(dropped, line) in notes {
        let key = if dropped {
            &placeholder
        } else {
            &peer.public_key
        };
        logger.verbosef(format_args!("{} - {line}", PeerName(key)));
    }
}

enum PeerPostAction {
    None,
    Start(PublicKey),
    FlushStaged(PublicKey),
}

/// Applies one staged peer block (the peer lines, logged as Go logs them) and
/// returns whether the peer should be started (new on a running device) or have
/// any staged packets flushed (existing peer updated on a running device).
fn apply_peer(device: &mut Device, mut peer: StagedPeer) -> Result<PeerPostAction, IpcError> {
    let logger = device.logger();
    if peer.dummy {
        log_peer_notes(logger, &peer, &peer.notes);
        return Ok(PeerPostAction::None);
    }
    if peer.update_only && !peer.exists {
        // Go removes the just-created placeholder and marks it dummy.
        log_peer_notes(logger, &peer, &peer.notes);
        return Ok(PeerPostAction::None);
    }
    if peer.removed {
        // Go removes the peer on its `remove=true` line (`uapi.go:630-640`), so
        // the peer's stop line comes before the lines after it. `removed_at`
        // was recorded when that line was staged (H4.4).
        let removing = peer.removed_at.unwrap_or(0);
        let (before, after) = peer.notes.split_at(removing);
        log_peer_notes(logger, &peer, before);
        device.remove_peer(&peer.public_key);
        log_peer_notes(logger, &peer, after);
        return Ok(PeerPostAction::None);
    }

    let newly_created = device.lookup_peer(&peer.public_key).is_none();
    if newly_created {
        device
            .new_peer(peer.public_key)
            .map_err(|err| IpcError::invalid(format!("failed to create new peer: {err}")))?;
    }
    log_peer_notes(logger, &peer, &peer.notes);

    if let Some(relay) = peer.relay.take() {
        if relay.key().is_none() && relay.path().is_empty() {
            device.relays.remove(&peer.public_key);
        } else {
            device.relays.insert(peer.public_key, relay);
        }
    }
    if let Some(preshared_key) = peer.preshared_key {
        if let Some(entry) = device.lookup_peer(&peer.public_key) {
            entry.set_preshared_key(preshared_key);
        }
    }
    if let Some(endpoint) = peer.endpoint.take() {
        if let Some(entry) = device.lookup_peer(&peer.public_key) {
            entry.set_endpoint(endpoint);
        }
    }
    if let Some(keepalive) = peer.keepalive {
        let old = device
            .lookup_peer(&peer.public_key)
            .map(|entry| entry.persistent_keepalive_interval())
            .unwrap_or_else(|| UintRange::from_u32(0, 0));
        if let Some(entry) = device.lookup_peer(&peer.public_key) {
            entry.set_persistent_keepalive_interval(keepalive);
        }
        // `pkaOn`: turned on from off (`uapi.go:671-674`).
        if old.is_zero() && !keepalive.is_zero() && device.is_up() {
            device.send_keepalive(&peer.public_key);
        }
    }
    // Apply allowed-IP mutations in encounter order (`uapi.go:676-710`); a
    // later `replace_allowed_ips` must clear earlier adds and vice versa.
    for op in peer.allowed_ops.drain(..) {
        match op {
            AllowedIpOp::Replace => device.ipc_clear_allowed_ips(&peer.public_key),
            AllowedIpOp::Add(prefix) => device.add_allowed_ip(&peer.public_key, prefix),
            AllowedIpOp::Remove(prefix) => device.remove_allowed_ip(&peer.public_key, prefix),
        }
    }

    if !device.is_up() {
        Ok(PeerPostAction::None)
    } else if newly_created {
        Ok(PeerPostAction::Start(peer.public_key))
    } else {
        Ok(PeerPostAction::FlushStaged(peer.public_key))
    }
}

/// `handleDeviceLine` (`uapi.go:305-551`), validation only. A key that Go logs
/// as it applies it leaves Go's line in `stage.notes`.
fn stage_device_line(
    stage: &mut Stage,
    key: &str,
    value: &str,
    line_no: usize,
) -> Result<(), IpcError> {
    match key {
        "private_key" => {
            let key = PrivateKey::from_maybe_zero_hex(value)
                .map_err(|err| IpcError::invalid(format!("failed to set private_key: {err}")))?;
            stage.private_public_key = Some(key.public_key());
            stage.private_key = Some(key);
            stage.note("UAPI: Updating private key");
        }
        "listen_port" => {
            stage.listen_port = Some(parse_u16(value).ok_or_else(|| {
                IpcError::invalid(format!("failed to parse listen_port on line {line_no}"))
            })?);
        }
        "fwmark" => {
            stage.fwmark =
                Some(parse_u32(value).ok_or_else(|| {
                    IpcError::invalid(format!("invalid fwmark on line {line_no}"))
                })?);
        }
        "replace_peers" => {
            if value != "true" {
                return Err(IpcError::invalid(format!(
                    "failed to set replace_peers, invalid value on line {line_no}"
                )));
            }
            stage.replace_peers = true;
        }
        "jc" => {
            stage.jc = Some(parse_u32(value).ok_or_else(|| {
                IpcError::invalid(format!("failed to parse jc on line {line_no}"))
            })?);
            stage.note("UAPI: Updating junk count");
        }
        "jmin" => {
            stage.jmin = Some(parse_u32(value).ok_or_else(|| {
                IpcError::invalid(format!("failed to parse jmin on line {line_no}"))
            })?);
            stage.note("UAPI: Updating junk min");
        }
        "jmax" => {
            stage.jmax = Some(parse_u32(value).ok_or_else(|| {
                IpcError::invalid(format!("failed to parse jmax on line {line_no}"))
            })?);
            stage.note("UAPI: Updating junk max");
        }
        "s1" | "s2" | "s3" | "s4" => {
            let index = (key.as_bytes()[1] - b'1') as usize;
            stage.s[index] = Some(parse_u16(value).ok_or_else(|| {
                IpcError::invalid(format!("failed to parse {key} on line {line_no}"))
            })? as u32);
        }
        "h1" | "h2" | "h3" | "h4" => {
            let index = (key.as_bytes()[1] - b'1') as usize;
            stage.h[index] = Some(UintRange::from_str(value).map_err(|err| {
                IpcError::invalid(format!(
                    "failed to parse {}: {err}",
                    key.to_ascii_uppercase()
                ))
            })?);
        }
        "i1" | "i2" | "i3" | "i4" | "i5" => {
            let index = (key.as_bytes()[1] - b'1') as usize;
            // T2.3: validate by building the real chain (Go `newObfChain`).
            // Only the original spec string is stored (`obfChain.Spec`) so
            // `get` round-trips byte-for-byte; no randomness is drawn.
            let chain = ObfChain::parse(value).map_err(|_| {
                IpcError::invalid(format!(
                    "failed to parse {} on line {line_no}",
                    key.to_ascii_uppercase()
                ))
            })?;
            stage.ipackets[index] = Some(chain);
        }
        "header_protection_key" => {
            let key = HeaderCipherKey::from_hex(value).map_err(|err| {
                IpcError::invalid(format!("failed to set header_protection_key: {err}"))
            })?;
            stage.header_protection_key = Some(key);
        }
        "content_padding_addition" => {
            stage.content_padding_addition = Some(UintRange::from_str(value).map_err(|err| {
                IpcError::invalid(format!("failed to parse content_padding_addition: {err}"))
            })?);
            stage.note("UAPI: Updating content padding addition");
        }
        "rekey_after_time" => {
            stage.rekey_after_time = Some(UintRange::from_str(value).map_err(|err| {
                IpcError::invalid(format!("failed to parse rekey after time: {err}"))
            })?);
            stage.note("UAPI: Updating rekey after time");
        }
        "rekey_timeout" => {
            stage.rekey_timeout = Some(UintRange::from_str(value).map_err(|err| {
                IpcError::invalid(format!("failed to parse rekey timeout: {err}"))
            })?);
            stage.note("UAPI: Updating rekey timeout");
        }
        "reject_after_time" => {
            stage.reject_after_time = Some(UintRange::from_str(value).map_err(|err| {
                IpcError::invalid(format!("failed to parse reject after time: {err}"))
            })?);
            stage.note("UAPI: Updating reject after time");
        }
        "keepalive_timeout" => {
            stage.keepalive_timeout = Some(UintRange::from_str(value).map_err(|err| {
                IpcError::invalid(format!("failed to parse keepalive timeout: {err}"))
            })?);
            stage.note("UAPI: Updating keepalive timeout");
        }
        "max_handshake_attempts" => {
            stage.max_handshake_attempts = Some(UintRange::from_str(value).map_err(|err| {
                IpcError::invalid(format!("failed to parse max handshake attempts: {err}"))
            })?);
            stage.note("UAPI: Updating max handshake attempts");
        }
        "random_trailers" => {
            stage.random_trailers = Some(parse_bool(value).ok_or_else(|| {
                IpcError::invalid(format!("failed to parse random trailers on line {line_no}"))
            })?);
            stage.note("UAPI: Updating random trailers");
        }
        "disable_cookies" => {
            stage.disable_cookies = Some(parse_bool(value).ok_or_else(|| {
                IpcError::invalid(format!("failed to parse disable cookies on line {line_no}"))
            })?);
            stage.note("UAPI: Updating disable cookies");
        }
        _ => {
            return Err(IpcError::invalid(format!(
                "invalid UAPI device key on line {line_no}"
            )));
        }
    }
    Ok(())
}

/// `handlePeerLine` (`uapi.go:610-722`), validation only. Each line Go logs
/// leaves Go's line in the block's notes.
fn stage_peer_line(
    peer: &mut StagedPeer,
    key: &str,
    value: &str,
    line_no: usize,
) -> Result<(), IpcError> {
    match key {
        "update_only" => {
            if value != "true" {
                return Err(IpcError::invalid(format!(
                    "failed to set update only, invalid value on line {line_no}"
                )));
            }
            peer.update_only = true;
        }
        "remove" => {
            if value != "true" {
                return Err(IpcError::invalid(format!(
                    "failed to set remove, invalid value on line {line_no}"
                )));
            }
            // Go logs and removes only a peer it has not dropped already.
            if !peer.dropped() {
                peer.note(REMOVING_NOTE);
                peer.removed_at = Some(peer.notes.len());
            }
            peer.removed = true;
        }
        "preshared_key" => {
            peer.preshared_key =
                Some(PresharedKey::from_hex(value).map_err(|err| {
                    IpcError::invalid(format!("failed to set preshared key: {err}"))
                })?);
            peer.note("UAPI: Updating preshared key");
        }
        "relay_key" => {
            let key = HeaderCipherKey::from_hex(value)
                .map_err(|_| IpcError::invalid(format!("invalid relay key on line {line_no}")))?;
            peer.relay.get_or_insert_default().set_key(key);
            peer.note("UAPI: Updating relay_key");
        }
        "relay_path" => {
            peer.relay
                .get_or_insert_default()
                .set_path(value)
                .map_err(|_| IpcError::invalid(format!("invalid relay path on line {line_no}")))?;
            peer.note("UAPI: Updating relay_path");
        }
        "endpoint" => {
            // Match `netip.ParseAddrPort`: numeric `ip:port` (including
            // bracketed scoped IPv6 `[fe80::1%3]:port`), no DNS.
            let endpoint = Endpoint::parse_numeric(value).map_err(|_| {
                IpcError::invalid(format!(
                    "failed to set endpoint on line {line_no}: invalid address"
                ))
            })?;
            peer.endpoint = Some(endpoint);
            peer.note("UAPI: Updating endpoint");
        }
        "persistent_keepalive_interval" => {
            let range = UintRange::from_str(value).map_err(|err| {
                IpcError::invalid(format!(
                    "failed to set persistent keepalive interval: {err}"
                ))
            })?;
            if !range.is_zero() && range.lo() == 0 {
                return Err(IpcError::invalid(
                    "failed to set persistent keepalive interval: lower bound must be at least 1 when enabled",
                ));
            }
            peer.keepalive = Some(range);
            peer.note("UAPI: Updating persistent keepalive interval");
        }
        "replace_allowed_ips" => {
            if value != "true" {
                return Err(IpcError::invalid(format!(
                    "failed to replace allowedips, invalid value on line {line_no}"
                )));
            }
            peer.allowed_ops.push(AllowedIpOp::Replace);
            peer.note("UAPI: Removing all allowedips");
        }
        "allowed_ip" => {
            let (add, prefix) = match value.strip_prefix('-') {
                Some(rest) => (false, rest),
                None => (true, value),
            };
            let prefix = parse_prefix(prefix).map_err(|()| {
                IpcError::invalid(format!("failed to set allowed ip on line {line_no}"))
            })?;
            if add {
                peer.allowed_ops.push(AllowedIpOp::Add(prefix));
                peer.note("UAPI: Adding allowedip");
            } else {
                peer.allowed_ops.push(AllowedIpOp::Remove(prefix));
                peer.note("UAPI: Removing allowedip");
            }
        }
        "protocol_version" => {
            if value != "1" {
                return Err(IpcError::invalid(format!(
                    "invalid protocol version on line {line_no}"
                )));
            }
        }
        _ => {
            return Err(IpcError::invalid(format!(
                "invalid UAPI peer key on line {line_no}"
            )));
        }
    }
    Ok(())
}

/// Go `strconv.ParseUint(s, 10, bits)`: decimal digits only (no sign).
fn parse_uint(value: &str, max: u64) -> Option<u64> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let number: u64 = value.parse().ok()?;
    (number <= max).then_some(number)
}

fn parse_u16(value: &str) -> Option<u16> {
    parse_uint(value, u16::MAX as u64).map(|number| number as u16)
}

fn parse_u32(value: &str) -> Option<u32> {
    parse_uint(value, u32::MAX as u64).map(|number| number as u32)
}

/// Go `strconv.ParseBool`.
fn parse_bool(value: &str) -> Option<bool> {
    match value {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
        _ => None,
    }
}

/// Parses a decimal CIDR prefix length (`0` or `[1-9][0-9]*`, in `0..=max`),
/// rejecting signs (`+0`, `-1`) and leading zeros (`00`, `08`).
pub(crate) fn parse_prefix_len(text: &str, max: u8) -> Option<u8> {
    if text.is_empty()
        || !text.bytes().all(|b| b.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return None;
    }
    text.parse::<u8>().ok().filter(|len| *len <= max)
}

/// Parses `addr/len` with an unsigned canonical decimal prefix length in range.
fn parse_prefix(value: &str) -> Result<IpPrefix, ()> {
    let (addr, cidr) = value.split_once('/').ok_or(())?;
    match addr.parse::<IpAddr>().map_err(|_| ())? {
        IpAddr::V4(addr) => {
            let cidr = parse_prefix_len(cidr, 32).ok_or(())?;
            Ok(IpPrefix::V4(addr, cidr))
        }
        IpAddr::V6(addr) => {
            let cidr = parse_prefix_len(cidr, 128).ok_or(())?;
            Ok(IpPrefix::V6(addr, cidr))
        }
    }
}

/// Renders an [`IpPrefix`] like Go's `netip.Prefix.String()`.
fn format_prefix(prefix: IpPrefix) -> String {
    format!("{}/{}", prefix.addr(), prefix.cidr())
}

/// A non-blocking UAPI UNIX-domain listener (`UAPIOpen`, `uapi_unix.go:35-66`).
pub struct UapiListener {
    fd: RawFd,
    path: PathBuf,
    /// `(st_dev, st_ino)` of our bound socket file (`lstat`), verified before
    /// unlinking in `Drop` even when [`UapiListener::watch_socket`] was not
    /// installed or failed.
    file: Option<(u64, u64)>,
    /// Clients served at once ([`uapi_client_limit`] when created).
    max_clients: usize,
    /// The watch on the socket file, once [`UapiListener::watch_socket`] has
    /// set it up.
    watch: Option<SocketWatch>,
}

/// An inotify watch on the socket file (`UAPIListen`,
/// `ipc/uapi_linux.go:75-113`).
struct SocketWatch {
    fd: RawFd,
}

/// Clients to serve at once under the open-file limit `soft_limit`: up to
/// [`MAX_UAPI_CLIENTS`], leaving [`RESERVED_FDS`] for the process itself and
/// clamping at `>= 1` even under a tiny `RLIMIT_NOFILE`.
fn uapi_client_limit(soft_limit: u64) -> usize {
    let available = soft_limit.saturating_sub(RESERVED_FDS);
    usize::try_from(available)
        .unwrap_or(usize::MAX)
        .clamp(1, MAX_UAPI_CLIENTS)
}

/// The process's open-file limit (`RLIMIT_NOFILE`).
fn open_file_limit() -> io::Result<libc::rlimit> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `getrlimit` writes into a valid `rlimit`.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(limit)
}

/// Raises the soft open-file limit to the hard one, as every Go program does
/// at startup (`syscall/rlimit.go`): a soft limit of 1024 would otherwise hold
/// the UAPI clients below what Go serves. Failures are ignored, as in Go.
pub fn raise_open_file_limit() {
    if let Ok(mut limit) = open_file_limit() {
        if limit.rlim_cur < limit.rlim_max {
            limit.rlim_cur = limit.rlim_max;
            // SAFETY: `setrlimit` reads a valid `rlimit`.
            unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) };
        }
    }
}

/// `(st_dev, st_ino)` of `path` itself (`lstat`).
fn file_identity(path: &Path) -> io::Result<(u64, u64)> {
    let metadata = std::fs::symlink_metadata(path)?;
    Ok((metadata.dev(), metadata.ino()))
}

/// `(st_dev, st_ino)` of `path` (`lstat`), verifying it is a UNIX socket (not
/// a regular file, symlink, FIFO, or directory).
fn socket_identity(path: &Path) -> io::Result<(u64, u64)> {
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is not a unix socket",
        ));
    }
    Ok((metadata.dev(), metadata.ino()))
}

/// Reads and discards everything pending on the non-blocking `fd`.
fn drain_fd(fd: RawFd) {
    let mut buffer = [0u8; 4096];
    // SAFETY: `fd` is an open non-blocking descriptor; `buffer` is valid.
    while unsafe { libc::read(fd, buffer.as_mut_ptr() as *mut libc::c_void, buffer.len()) } > 0 {}
}

fn getsockopt_int(fd: RawFd, opt: libc::c_int) -> io::Result<libc::c_int> {
    let mut val: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `val` is a valid `c_int` buffer whose byte size is passed in `len`.
    if unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            opt,
            (&mut val as *mut libc::c_int).cast(),
            &mut len,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    if len as usize != std::mem::size_of::<libc::c_int>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unexpected getsockopt option length",
        ));
    }
    Ok(val)
}

fn unix_socket_bound_path(fd: RawFd) -> io::Result<PathBuf> {
    // SAFETY: `libc::sockaddr_un` is plain C data initialized by `getsockname`.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    let max_len = std::mem::size_of::<libc::sockaddr_un>();
    let mut len = max_len as libc::socklen_t;
    // SAFETY: `addr` is a valid `sockaddr_un` buffer of size `len`.
    if unsafe {
        libc::getsockname(
            fd,
            (&mut addr as *mut libc::sockaddr_un).cast::<libc::sockaddr>(),
            &mut len,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    let len = len as usize;
    if len > max_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "from_fd: bound socket address was truncated",
        ));
    }
    if addr.sun_family as libc::c_int != libc::AF_UNIX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "from_fd: expected an AF_UNIX socket",
        ));
    }
    let path_offset = std::mem::offset_of!(libc::sockaddr_un, sun_path);
    if len <= path_offset {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "from_fd: socket is not bound to a filesystem path",
        ));
    }
    let raw_len = (len - path_offset).min(addr.sun_path.len());
    // SAFETY: `addr.sun_path` contains `raw_len` initialized bytes written by `getsockname`.
    let raw_bytes =
        unsafe { std::slice::from_raw_parts(addr.sun_path.as_ptr().cast::<u8>(), raw_len) };
    // Leading NUL byte indicates a Linux abstract-namespace Unix socket rather
    // than a filesystem entry.
    if raw_bytes.is_empty() || raw_bytes[0] == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "from_fd: socket is not bound to a filesystem path",
        ));
    }
    let end = raw_bytes
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(raw_bytes.len());
    if end == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "from_fd: socket is not bound to a filesystem path",
        ));
    }
    Ok(PathBuf::from(OsStr::from_bytes(&raw_bytes[..end])))
}

/// Returns `(canonical_parent_dir, file_name)` for a filesystem socket path,
/// resolving intermediate directory symlinks (e.g. `/var/run` -> `/run`)
/// without following a symlink at the final component.
fn canonical_socket_entry(path: &Path) -> io::Result<(PathBuf, OsString)> {
    let file_name = path
        .file_name()
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "from_fd: socket path has no file name",
            )
        })?
        .to_os_string();
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let canonical_parent = std::fs::canonicalize(parent)?;
    Ok((canonical_parent, file_name))
}

/// Verifies that `fd` is bound to the filesystem pathname named by `path` and
/// returns the current `(st_dev, st_ino)` socket identity at `path`.
///
/// Note that on Linux `getsockname(2)` returns the historical pathname passed
/// to `bind(2)`, which may now name a replacement listener if the original
/// socket entry was unlinked and rebound. Callers must therefore compare the
/// returned identity against a bind-time `(st_dev, st_ino)` before assuming
/// filesystem `unlink` ownership.
fn verify_bound_socket_path(fd: RawFd, path: &Path) -> io::Result<(u64, u64)> {
    let bound_path = unix_socket_bound_path(fd)?;
    let bound_entry = canonical_socket_entry(&bound_path).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "from_fd: bound socket path does not match supplied path",
        )
    })?;
    let supplied_entry = canonical_socket_entry(path).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "from_fd: supplied socket path does not match bound socket",
        )
    })?;
    if bound_entry != supplied_entry {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "from_fd: socket is bound to a different path",
        ));
    }
    let bound_id = socket_identity(&bound_path).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "from_fd: bound socket path does not refer to a unix socket",
        )
    })?;
    let supplied_id = socket_identity(path).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "from_fd: supplied path does not refer to a unix socket",
        )
    })?;
    if bound_id != supplied_id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "from_fd: socket identity does not match supplied path",
        ));
    }
    Ok(supplied_id)
}

/// Validates that `dir` is an existing directory (not a symlink) owned by the
/// current effective user and not group- or world-writable.
fn validate_uapi_dir(dir: &Path) -> io::Result<()> {
    let raw = dir.as_os_str().as_bytes();
    let trimmed = if raw.iter().all(|&b| b == b'/') && !raw.is_empty() {
        &raw[..1]
    } else {
        let mut end = raw.len();
        while end > 0 && raw[end - 1] == b'/' {
            end -= 1;
        }
        &raw[..end]
    };
    let leaf = Path::new(OsStr::from_bytes(trimmed));
    let meta = std::fs::symlink_metadata(leaf)?;
    if !meta.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "UAPI socket directory must be a directory (not a symlink or file)",
        ));
    }
    if (meta.mode() & 0o022) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "UAPI socket directory must not be group- or world-writable",
        ));
    }
    // SAFETY: `geteuid` has no preconditions and always succeeds.
    if meta.uid() != unsafe { libc::geteuid() } {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "UAPI socket directory is not owned by the current user",
        ));
    }
    Ok(())
}

/// Creates `dir` recursively with mode `0o755` and validates its ownership and
/// permissions with [`validate_uapi_dir`].
fn create_uapi_dir(dir: &Path) -> io::Result<()> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(dir)?;
    validate_uapi_dir(dir)
}

impl UapiListener {
    /// The UAPI socket path for `iface` under `dir` (`sockPath`, `uapi_unix.go:31`).
    pub fn socket_path(iface: &str, dir: &Path) -> PathBuf {
        dir.join(format!("{iface}.sock"))
    }

    /// Returns the owned bind-time `(st_dev, st_ino)` identity of the socket
    /// filesystem entry, if ownership was established (via [`Self::bind`] or
    /// [`Self::from_fd_with_identity`]). When `None`, `Drop` closes only the
    /// file descriptor and never unlinks `path`.
    pub fn file_identity(&self) -> Option<(u64, u64)> {
        self.file
    }

    /// Wraps an already-listening UAPI socket fd (T1.14 `WG_UAPI_FD`),
    /// analogous to Go's `UAPIListen(name, file)` wrapping `net.FileListener`.
    /// No `bind`/`listen` is performed, but the fd is validated as a listening
    /// `AF_UNIX` `SOCK_STREAM` socket whose bound pathname matches `path` and
    /// set close-on-exec and non-blocking; the run loop's `accept_uapi_clients`
    /// depends on `EAGAIN` to stop draining.
    ///
    /// Because Linux `getsockname(2)` only reports the bind-time pathname
    /// string and cannot prove that a replacement listener has not rebound the
    /// same pathname since, this constructor does **not** claim filesystem
    /// `unlink` ownership (`file_identity() == None`). Use
    /// [`Self::from_fd_with_identity`] when handing off a listener whose
    /// bind-time `(st_dev, st_ino)` was captured at bind time.
    pub fn from_fd(fd: RawFd, path: PathBuf) -> io::Result<UapiListener> {
        Self::from_fd_inner(fd, path, None)
    }

    /// Like [`Self::from_fd`], but verifies that the current socket at `path`
    /// still has the bind-time `(st_dev, st_ino)` identity `expected_file`
    /// before claiming ownership for [`Self::watch_socket`] and `Drop` unlink.
    pub fn from_fd_with_identity(
        fd: RawFd,
        path: PathBuf,
        expected_file: (u64, u64),
    ) -> io::Result<UapiListener> {
        Self::from_fd_inner(fd, path, Some(expected_file))
    }

    fn from_fd_inner(
        fd: RawFd,
        path: PathBuf,
        expected_file: Option<(u64, u64)>,
    ) -> io::Result<UapiListener> {
        if fd < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("from_fd: negative file descriptor {fd}"),
            ));
        }
        // Verify that `fd` is a listening `AF_UNIX` `SOCK_STREAM` socket bound
        // to `path` so an invalid or mismatched `WG_UAPI_FD` fails cleanly at
        // startup without taking ownership of (and later unlinking) an
        // unrelated socket path.
        // SAFETY: `libc::stat` is plain C data initialized by `fstat`.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `fd` is non-negative and `st` is a valid output buffer.
        if unsafe { libc::fstat(fd, &mut st) } < 0 {
            return Err(io::Error::last_os_error());
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFSOCK {
            return Err(io::Error::from_raw_os_error(libc::ENOTSOCK));
        }
        if getsockopt_int(fd, libc::SO_DOMAIN)? != libc::AF_UNIX {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "from_fd: expected an AF_UNIX socket",
            ));
        }
        if getsockopt_int(fd, libc::SO_TYPE)? != libc::SOCK_STREAM {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "from_fd: expected a SOCK_STREAM socket",
            ));
        }
        if getsockopt_int(fd, libc::SO_ACCEPTCONN)? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "from_fd: expected a listening socket",
            ));
        }
        let actual_file = verify_bound_socket_path(fd, &path)?;
        let owned_file = match expected_file {
            Some(expected) => {
                if actual_file != expected {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "from_fd: socket at supplied path does not match expected identity",
                    ));
                }
                Some(expected)
            }
            None => None,
        };
        set_cloexec(fd)?;
        set_nonblocking(fd)?;
        Ok(UapiListener::new(fd, path, owned_file))
    }

    /// Binds `<dir>/<iface>.sock`, creating `dir` with mode 0755 and the socket
    /// with mode 0700 (via `umask 077`), cleaning up a stale socket on
    /// `EADDRINUSE` only when the existing entry is a UNIX socket that refuses
    /// connection (`ECONNREFUSED`).
    pub fn bind(iface: &str, dir: &Path) -> io::Result<UapiListener> {
        if iface.is_empty() || iface.contains('/') || iface.contains('\0') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid interface name",
            ));
        }
        create_uapi_dir(dir)?;
        let path = UapiListener::socket_path(iface, dir);
        let path_bytes = path.as_os_str().as_bytes();
        if path_bytes.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "socket path contains NUL byte",
            ));
        }
        if path_bytes.len() >= 108 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "socket path too long",
            ));
        }

        let _umask = UmaskGuard::push(0o077);
        // SAFETY: plain syscall creating a non-blocking close-on-exec Unix stream socket.
        let fd = unsafe {
            libc::socket(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }

        let addr = sockaddr_un(&path);
        let mut result = bind_unix(fd, &addr).and_then(|()| listen_unix(fd));
        if let Err(err) = result.as_ref() {
            if err.raw_os_error() == Some(libc::EADDRINUSE) {
                match std::fs::symlink_metadata(&path) {
                    Ok(meta) if !meta.file_type().is_socket() => {
                        result = Err(io::Error::new(
                            io::ErrorKind::AddrInUse,
                            "existing path is not a unix socket",
                        ));
                    }
                    Ok(_) => match probe_unix(&path) {
                        Ok(()) => {
                            result = Err(io::Error::new(
                                io::ErrorKind::AddrInUse,
                                "unix socket in use",
                            ));
                        }
                        Err(probe_err) if probe_err.raw_os_error() == Some(libc::ECONNREFUSED) => {
                            let _ = std::fs::remove_file(&path);
                            result = bind_unix(fd, &addr).and_then(|()| listen_unix(fd));
                        }
                        Err(probe_err) if probe_err.raw_os_error() == Some(libc::ENOENT) => {
                            result = bind_unix(fd, &addr).and_then(|()| listen_unix(fd));
                        }
                        Err(probe_err) => {
                            result = Err(probe_err);
                        }
                    },
                    Err(meta_err) if meta_err.kind() == io::ErrorKind::NotFound => {
                        result = bind_unix(fd, &addr).and_then(|()| listen_unix(fd));
                    }
                    Err(meta_err) => {
                        result = Err(meta_err);
                    }
                }
            }
        }
        let file = if result.is_ok() {
            match socket_identity(&path) {
                Ok(id) => Some(id),
                Err(err) => {
                    result = Err(err);
                    None
                }
            }
        } else {
            None
        };
        drop(_umask);

        match result {
            Ok(()) => Ok(UapiListener::new(fd, path, file)),
            Err(err) => {
                // SAFETY: `fd` was opened in this function and is not stored anywhere.
                unsafe { libc::close(fd) };
                Err(err)
            }
        }
    }

    /// The listening fd (for epoll).
    pub fn fd(&self) -> RawFd {
        self.fd
    }

    /// The bound socket path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn new(fd: RawFd, path: PathBuf, file: Option<(u64, u64)>) -> UapiListener {
        let soft_limit = open_file_limit().map_or(u64::MAX, |limit| limit.rlim_cur);
        UapiListener {
            fd,
            path,
            file,
            max_clients: uapi_client_limit(soft_limit),
            watch: None,
        }
    }

    /// Watches the socket file so that the run loop can close the device once
    /// it is deleted, as `UAPIListen` does (`ipc/uapi_linux.go:75-113`), with
    /// `IN_ATTRIB | IN_DELETE | IN_DELETE_SELF | IN_DONT_FOLLOW`. Unlinking a
    /// socket that is still bound raises `IN_ATTRIB` (its link count drops);
    /// the inode itself lives on until the listener is closed.
    ///
    /// Fails with `NotFound` when the file is gone or has already been replaced.
    pub fn watch_socket(&mut self) -> io::Result<()> {
        let Some(expected) = self.file else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "UAPI socket is missing",
            ));
        };
        let path = CString::new(self.path.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in socket path"))?;
        // SAFETY: plain syscall.
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mask = libc::IN_ATTRIB | libc::IN_DELETE | libc::IN_DELETE_SELF | libc::IN_DONT_FOLLOW;
        // The identity is checked once the watch is in place, as Go `Lstat`s
        // after adding it, so a deletion or replacement in between cannot go
        // unnoticed.
        // SAFETY: `fd` is an inotify descriptor; `path` is NUL-terminated.
        let verified = if unsafe { libc::inotify_add_watch(fd, path.as_ptr(), mask) } < 0 {
            Err(io::Error::last_os_error())
        } else {
            match socket_identity(&self.path) {
                Ok(current) if current == expected => Ok(()),
                Ok(_) => Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "UAPI socket was replaced",
                )),
                Err(err) if err.kind() == io::ErrorKind::InvalidInput => Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "UAPI socket was replaced",
                )),
                Err(err) => Err(err),
            }
        };
        match verified {
            Ok(()) => {
                if let Some(old) = self.watch.replace(SocketWatch { fd }) {
                    // SAFETY: the replaced watch owned its descriptor.
                    unsafe { libc::close(old.fd) };
                }
                Ok(())
            }
            Err(err) => {
                // SAFETY: `fd` is ours and not stored anywhere.
                unsafe { libc::close(fd) };
                Err(err)
            }
        }
    }

    /// The watch's inotify descriptor (for epoll), if there is a watch.
    pub fn watch_fd(&self) -> Option<RawFd> {
        self.watch.as_ref().map(|watch| watch.fd)
    }

    /// Consumes the watch's pending events and tells whether the socket file
    /// is gone: deleted, or replaced by another file at the same path. An
    /// attribute change (`chmod`, `touch`) leaves it in place. Go stops at the
    /// first event of any kind: its watcher reads the inotify descriptor into
    /// a zero-length buffer, which fails with `EINVAL` once an event is queued.
    pub fn socket_removed(&self) -> bool {
        let Some(watch) = self.watch.as_ref() else {
            return false;
        };
        drain_fd(watch.fd);
        let Some(expected) = self.file else {
            return true;
        };
        match file_identity(&self.path) {
            Ok(file) => file != expected,
            Err(err) => matches!(err.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)),
        }
    }

    /// Accepts one client, returning a non-blocking connection.
    pub fn accept(&self) -> io::Result<UapiConn> {
        // SAFETY: `fd` is a listening socket; null address output is allowed.
        let fd = unsafe {
            libc::accept4(
                self.fd,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            )
        };
        if fd < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(UapiConn::new(fd))
        }
    }
}

impl Drop for UapiListener {
    fn drop(&mut self) {
        // SAFETY: `fd` is owned by this listener.
        unsafe { libc::close(self.fd) };
        if let Some(watch) = self.watch.take() {
            // SAFETY: the watch owns its descriptor.
            unsafe { libc::close(watch.fd) };
        }
        // Unlink only while the path still names the `(st_dev, st_ino)` we
        // bound, even when `watch_socket()` was not installed or failed.
        if let Some(expected) = self.file {
            if file_identity(&self.path).ok() == Some(expected) {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }
}

/// One accepted UAPI client. Buffers partial requests and pending responses so
/// the loop never blocks on it.
pub struct UapiConn {
    fd: RawFd,
    in_buf: Vec<u8>,
    /// Start offset of unparsed bytes in `in_buf` so pipelined requests do
    /// not trigger O(N^2) `Vec::drain` shifts.
    in_pos: usize,
    out_buf: Vec<u8>,
    /// Start offset of unsent bytes in `out_buf`.
    out_pos: usize,
    /// How far into `in_buf` the end of the first line has been searched for
    /// (the bytes before it hold no `\n`), so that a line arriving over many
    /// reads is scanned once rather than once per read.
    line_scanned: usize,
    /// How far into `in_buf` the end of a pending `set` body has been searched
    /// for, so that a large body arriving over many reads is scanned once
    /// rather than once per read.
    scanned: usize,
    /// Last parse batch stopped at `MAX_UAPI_REQUESTS_PER_WAKE`.
    parsed_capped: bool,
    /// Peer closed its write side; drain responses then close.
    read_closed: bool,
    /// No response for a malformed operation; close after flushing.
    close_on_drain: bool,
    closed: bool,
    /// Last time this connection was accepted or made socket I/O progress.
    last_activity: Instant,
    /// Bytes the request searches have looked at (a test pins it to linear).
    #[cfg(test)]
    examined: usize,
}

impl UapiConn {
    fn new(fd: RawFd) -> UapiConn {
        UapiConn {
            fd,
            in_buf: Vec::new(),
            in_pos: 0,
            out_buf: Vec::new(),
            out_pos: 0,
            line_scanned: 0,
            scanned: 0,
            parsed_capped: false,
            read_closed: false,
            close_on_drain: false,
            closed: false,
            last_activity: Instant::now(),
            #[cfg(test)]
            examined: 0,
        }
    }

    /// The client fd (for epoll).
    pub fn fd(&self) -> RawFd {
        self.fd
    }

    /// Whether the connection is finished and should be reaped.
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Whether a response is still pending (EPOLLOUT interest).
    pub fn has_pending_output(&self) -> bool {
        self.out_pos < self.out_buf.len()
    }

    /// Total bytes currently held in this client's input and output buffers.
    fn buffered_bytes(&self) -> usize {
        self.in_buf.len().saturating_add(self.out_buf.len())
    }

    /// Marks the connection closed and wipes and drops both buffers immediately.
    fn close_and_clear(&mut self) {
        self.closed = true;
        crate::util::volatile_zero(&mut self.in_buf);
        self.in_buf = Vec::new();
        self.in_pos = 0;
        self.line_scanned = 0;
        self.scanned = 0;
        crate::util::volatile_zero(&mut self.out_buf);
        self.out_buf = Vec::new();
        self.out_pos = 0;
    }

    /// Whether parsing stopped at the per-wake request cap with buffered bytes remaining.
    fn has_unparsed_requests(&self) -> bool {
        !self.closed
            && !self.close_on_drain
            && self.parsed_capped
            && self.in_pos < self.in_buf.len()
    }

    fn compact_in_buf(&mut self) {
        if self.in_pos == 0 {
            return;
        }
        let remaining = self.in_buf.len() - self.in_pos;
        if remaining == 0 {
            crate::util::volatile_zero(&mut self.in_buf);
            self.in_buf = Vec::new();
            self.in_pos = 0;
            self.line_scanned = 0;
            self.scanned = 0;
            return;
        }
        self.in_buf.copy_within(self.in_pos.., 0);
        crate::util::volatile_zero(&mut self.in_buf[remaining..]);
        self.in_buf.truncate(remaining);
        self.line_scanned = self.line_scanned.saturating_sub(self.in_pos);
        self.scanned = self.scanned.saturating_sub(self.in_pos);
        self.in_pos = 0;
    }

    fn compact_out_buf(&mut self) {
        if self.out_pos == 0 {
            return;
        }
        let remaining = self.out_buf.len() - self.out_pos;
        if remaining == 0 {
            crate::util::volatile_zero(&mut self.out_buf);
            self.out_buf = Vec::new();
            self.out_pos = 0;
            return;
        }
        self.out_buf.copy_within(self.out_pos.., 0);
        crate::util::volatile_zero(&mut self.out_buf[remaining..]);
        self.out_buf.truncate(remaining);
        self.out_pos = 0;
    }

    /// Reads up to [`MAX_UAPI_READ_PER_WAKE`] available bytes without blocking,
    /// closing the connection if per-client ([`MAX_UAPI_REQUEST`]) or aggregate
    /// (`max_total_bytes`) buffer limits would be exceeded.
    fn read_available(&mut self, max_total_bytes: usize) {
        if self.closed || self.close_on_drain || self.read_closed {
            return;
        }
        if self.in_pos >= self.in_buf.len() / 2 && self.in_pos > 4096 {
            self.compact_in_buf();
        }
        let mut read_this_wake = 0usize;
        let mut buffer = crate::util::ZeroizeGuard::new([0u8; 4096]);
        while read_this_wake < MAX_UAPI_READ_PER_WAKE {
            let chunk_len = buffer.len().min(MAX_UAPI_READ_PER_WAKE - read_this_wake);
            // SAFETY: `fd` is an open non-blocking stream socket; `buffer[..chunk_len]` is valid.
            let n =
                unsafe { libc::read(self.fd, buffer.as_mut_ptr() as *mut libc::c_void, chunk_len) };
            if n > 0 {
                let n = n as usize;
                self.last_activity = Instant::now();
                let live_in = self.in_buf.len() - self.in_pos;
                let live_out = self.out_buf.len() - self.out_pos;
                let next_in = live_in.saturating_add(n);
                if next_in > MAX_UAPI_REQUEST || next_in.saturating_add(live_out) > max_total_bytes
                {
                    self.close_and_clear();
                    return;
                }
                if self.in_buf.len().saturating_add(n) > MAX_UAPI_REQUEST
                    || self
                        .in_buf
                        .len()
                        .saturating_add(n)
                        .saturating_add(self.out_buf.len())
                        > max_total_bytes
                {
                    self.compact_in_buf();
                    self.compact_out_buf();
                }
                self.in_buf.extend_from_slice(&buffer[..n]);
                read_this_wake += n;
                continue;
            }
            if n == 0 {
                self.read_closed = true;
                return;
            }
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EAGAIN) => return,
                Some(libc::EINTR) => continue,
                _ => {
                    self.close_and_clear();
                    return;
                }
            }
        }
    }

    /// The first `\n` in the input buffer at or after `from`.
    fn find_newline(&mut self, from: usize) -> Option<usize> {
        let found = self
            .in_buf
            .get(from..)?
            .iter()
            .position(|&byte| byte == b'\n');
        #[cfg(test)]
        {
            self.examined += found.map_or(self.in_buf.len() - from, |index| index + 1);
        }
        found.map(|index| from + index)
    }

    /// Parses the next complete UAPI request from `self.in_buf` without copying
    /// `set=1` bodies. Call [`UapiConn::finish_parse_batch`] after draining a
    /// wake's batch to wipe and compact consumed input bytes.
    fn next_request(&mut self) -> Option<ParsedUapiRequest> {
        if self.closed || self.close_on_drain {
            return None;
        }
        let start = self.in_pos;
        // The first line, searched from where the last read left off.
        let search_from = self.line_scanned.max(start);
        let Some(newline) = self.find_newline(search_from) else {
            self.line_scanned = self.in_buf.len();
            return None;
        };
        self.line_scanned = newline;
        let header = &self.in_buf[start..newline];

        if header == b"set=1" {
            // The body ends at its first empty line (`"\n\n"` or `"\n\r\n"`)
            // from the header's own newline on, or at EOF once read-closed.
            let from = self.scanned.max(newline);
            let end = find_set_body_end(&self.in_buf, from);
            #[cfg(test)]
            {
                self.examined += end.unwrap_or(self.in_buf.len()) - from;
            }
            match end {
                Some(end) => {
                    self.in_pos = end;
                    self.line_scanned = end;
                    self.scanned = end;
                    Some(ParsedUapiRequest::Set(newline + 1..end))
                }
                None if self.read_closed => {
                    let end = self.in_buf.len();
                    self.in_pos = end;
                    self.line_scanned = end;
                    self.scanned = end;
                    Some(ParsedUapiRequest::Set(newline + 1..end))
                }
                None => {
                    // The last 2 bytes may be the start of `"\n\n"` or `"\n\r\n"`.
                    self.scanned = self.in_buf.len().saturating_sub(2).max(newline);
                    None
                }
            }
        } else if header == b"get=1" {
            if self.in_buf.len() < newline + 2 {
                return None;
            }
            let next = self.in_buf[newline + 1];
            self.in_pos = newline + 2;
            self.line_scanned = self.in_pos;
            self.scanned = self.in_pos;
            if next != b'\n' {
                // `IpcHandle` reports a trailing byte as EINVAL and keeps
                // the connection open (`uapi.go:757-768`).
                Some(ParsedUapiRequest::InvalidGetTrailing(next))
            } else {
                Some(ParsedUapiRequest::Get)
            }
        } else {
            // Unknown operation: log without echoing raw bytes (a caller
            // might accidentally pipe a config starting with `private_key=`)
            // and close without a response (`uapi.go:770-772`).
            self.close_on_drain = true;
            crate::util::volatile_zero(&mut self.in_buf);
            self.in_buf = Vec::new();
            self.in_pos = 0;
            self.line_scanned = 0;
            self.scanned = 0;
            Some(ParsedUapiRequest::InvalidOperation)
        }
    }

    /// Wipes and compacts or frees consumed bytes in `in_buf` at the end of a
    /// parsing batch.
    fn finish_parse_batch(&mut self) {
        if self.closed {
            return;
        }
        if self.in_pos >= self.in_buf.len() {
            // An idle connection holds no buffer.
            crate::util::volatile_zero(&mut self.in_buf);
            self.in_buf = Vec::new();
            self.in_pos = 0;
            self.line_scanned = 0;
            self.scanned = 0;
        } else if self.in_pos >= self.in_buf.len() / 2 && self.in_pos > 4096 {
            self.compact_in_buf();
        } else if self.in_pos > 0 {
            crate::util::volatile_zero(&mut self.in_buf[..self.in_pos]);
        }
    }

    /// Extracts up to [`MAX_UAPI_REQUESTS_PER_WAKE`] complete requests from the input buffer.
    #[cfg(test)]
    fn parse_requests(&mut self) -> Vec<UapiRequest> {
        self.parsed_capped = false;
        if self.closed || self.close_on_drain {
            return Vec::new();
        }
        let mut requests = Vec::new();
        while requests.len() < MAX_UAPI_REQUESTS_PER_WAKE {
            let Some(request) = self.next_request() else {
                break;
            };
            let converted = match request {
                ParsedUapiRequest::Set(range) => match std::str::from_utf8(&self.in_buf[range]) {
                    Ok(body) => UapiRequest::Set(body.to_owned()),
                    Err(_) => UapiRequest::InvalidSetUtf8,
                },
                ParsedUapiRequest::Get => UapiRequest::Get,
                ParsedUapiRequest::InvalidGetTrailing(_) => UapiRequest::InvalidGetTrailing,
                ParsedUapiRequest::InvalidOperation => UapiRequest::InvalidOperation,
            };
            requests.push(converted);
        }
        if requests.len() >= MAX_UAPI_REQUESTS_PER_WAKE
            && !self.closed
            && !self.close_on_drain
            && self.in_pos < self.in_buf.len()
        {
            self.parsed_capped = true;
        }
        self.finish_parse_batch();
        requests
    }

    #[cfg(test)]
    fn push_response(&mut self, bytes: &[u8]) {
        self.push_response_with_budget(bytes, MAX_UAPI_TOTAL_BYTES);
    }

    /// Queues response bytes, closing the connection if the buffer would exceed
    /// [`MAX_UAPI_REQUEST`] or the aggregate `max_total_bytes` budget.
    fn push_response_with_budget(&mut self, bytes: &[u8], max_total_bytes: usize) {
        let live_in = self.in_buf.len() - self.in_pos;
        let pending = self.out_buf.len() - self.out_pos;
        let Some(next_out) = pending.checked_add(bytes.len()) else {
            self.close_and_clear();
            return;
        };
        if next_out > MAX_UAPI_REQUEST
            || live_in
                .checked_add(next_out)
                .is_none_or(|total| total > max_total_bytes)
        {
            self.close_and_clear();
            return;
        }
        if self.out_buf.len().saturating_add(bytes.len()) > MAX_UAPI_REQUEST
            || self
                .in_buf
                .len()
                .saturating_add(self.out_buf.len())
                .saturating_add(bytes.len())
                > max_total_bytes
        {
            self.compact_in_buf();
            self.compact_out_buf();
        }
        self.out_buf.extend_from_slice(bytes);
    }

    /// Writes as much of `out_buf` as the socket accepts, without blocking and
    /// without raising `SIGPIPE` (`MSG_NOSIGNAL`).
    fn flush(&mut self) {
        if self.closed {
            crate::util::volatile_zero(&mut self.out_buf);
            self.out_buf = Vec::new();
            self.out_pos = 0;
            return;
        }
        while self.out_pos < self.out_buf.len() {
            let remaining = &self.out_buf[self.out_pos..];
            // SAFETY: `fd` is an open non-blocking stream socket; `remaining` is valid.
            let n = unsafe {
                libc::send(
                    self.fd,
                    remaining.as_ptr() as *const libc::c_void,
                    remaining.len(),
                    libc::MSG_NOSIGNAL,
                )
            };
            if n > 0 {
                self.out_pos += n as usize;
                self.last_activity = Instant::now();
                continue;
            }
            if n == 0 {
                break;
            }
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EAGAIN) => break,
                Some(libc::EINTR) => continue,
                _ => {
                    self.close_and_clear();
                    return;
                }
            }
        }
        if self.out_pos >= self.out_buf.len() {
            // An idle connection holds no buffer, not even after a large `get`.
            crate::util::volatile_zero(&mut self.out_buf);
            self.out_buf = Vec::new();
            self.out_pos = 0;
            if self.close_on_drain || (self.read_closed && !self.has_unparsed_requests()) {
                self.closed = true;
            }
        } else if self.out_pos >= self.out_buf.len() / 2 && self.out_pos > 4096 {
            self.compact_out_buf();
        }
    }
}

impl fmt::Debug for UapiConn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UapiConn")
            .field("fd", &self.fd)
            .field("in_len", &self.in_buf.len().saturating_sub(self.in_pos))
            .field("out_len", &self.out_buf.len().saturating_sub(self.out_pos))
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

impl Drop for UapiConn {
    fn drop(&mut self) {
        crate::util::volatile_zero(&mut self.in_buf);
        crate::util::volatile_zero(&mut self.out_buf);
        // SAFETY: `fd` is owned by this connection.
        unsafe { libc::close(self.fd) };
    }
}

/// Zero-copy parsed UAPI operation referencing `UapiConn::in_buf` for `Set`.
enum ParsedUapiRequest {
    Set(std::ops::Range<usize>),
    Get,
    InvalidGetTrailing(u8),
    InvalidOperation,
}

/// One parsed UAPI operation (test helper). Wipes `Set` payloads on drop so
/// keys do not linger in heap memory.
#[cfg(test)]
enum UapiRequest {
    Set(String),
    /// A `set=1` body containing invalid UTF-8 bytes.
    InvalidSetUtf8,
    Get,
    /// A `get` followed by a trailing byte instead of its blank line.
    InvalidGetTrailing,
    /// An operation line other than `get=1` or `set=1` (raw bytes omitted).
    InvalidOperation,
}

#[cfg(test)]
impl Drop for UapiRequest {
    fn drop(&mut self) {
        if let UapiRequest::Set(body) = self {
            crate::util::volatile_zero_string(body);
        }
    }
}

/// The end (exclusive) of the first terminating blank line (`"\n\n"` or
/// `"\n\r\n"`) in `buf` at or after `from`, or `None` if there is none yet.
fn find_set_body_end(buf: &[u8], from: usize) -> Option<usize> {
    let tail = buf.get(from..)?;
    for (index, &byte) in tail.iter().enumerate() {
        if byte != b'\n' {
            continue;
        }
        match tail.get(index + 1) {
            Some(&b'\n') => return Some(from + index + 2),
            Some(&b'\r') if tail.get(index + 2) == Some(&b'\n') => {
                return Some(from + index + 3);
            }
            _ => {}
        }
    }
    None
}

/// A byte as Go's `%q` prints it (`fmt` hands the byte's code point to
/// `strconv.QuoteRune`): a single-quoted literal with Go's escapes, such as
/// `'x'`, `'\n'`, `'\x00'` or `''`.
fn go_quote_byte(byte: u8) -> String {
    let escaped = match byte {
        0x07 => "\\a".to_string(),
        0x08 => "\\b".to_string(),
        0x0c => "\\f".to_string(),
        b'\n' => "\\n".to_string(),
        b'\r' => "\\r".to_string(),
        b'\t' => "\\t".to_string(),
        0x0b => "\\v".to_string(),
        b'\\' => "\\\\".to_string(),
        b'\'' => "\\'".to_string(),
        0x20..=0x7e => char::from(byte).to_string(),
        0x00..=0x1f | 0x7f => format!("\\x{byte:02x}"),
        // Go does not count U+0080-U+00A0 or the soft hyphen as printable.
        0x80..=0xa0 | 0xad => format!("\\u{byte:04x}"),
        _ => char::from(byte).to_string(),
    };
    format!("'{escaped}'")
}

/// Builds a `sockaddr_un` for `path`.
fn sockaddr_un(path: &Path) -> libc::sockaddr_un {
    // SAFETY: a zeroed `sockaddr_un` is a valid all-zero address.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (slot, byte) in addr
        .sun_path
        .iter_mut()
        .zip(path.as_os_str().as_bytes().iter())
    {
        *slot = *byte as libc::c_char;
    }
    addr
}

fn bind_unix(fd: RawFd, addr: &libc::sockaddr_un) -> io::Result<()> {
    // SAFETY: `fd` is an open socket; `addr` is a valid sockaddr_un.
    let rc = unsafe {
        libc::bind(
            fd,
            addr as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn listen_unix(fd: RawFd) -> io::Result<()> {
    // SAFETY: `fd` is a bound socket.
    let rc = unsafe { libc::listen(fd, 128) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Sets `FD_CLOEXEC` on `fd`.
fn set_cloexec(fd: RawFd) -> io::Result<()> {
    // SAFETY: `fcntl` on an open fd.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if flags & libc::FD_CLOEXEC != 0 {
        return Ok(());
    }
    // SAFETY: `fcntl` on an open fd.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Sets `O_NONBLOCK` on `fd` (Go `syscall.SetNonblock`).
fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    // SAFETY: `fcntl` on an open fd.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if flags & libc::O_NONBLOCK != 0 {
        return Ok(());
    }
    // SAFETY: `fcntl` on an open fd.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Whether an existing socket at `path` accepts connections (i.e. is live).
fn probe_unix(path: &Path) -> io::Result<()> {
    match connect_unix_nonblocking(path) {
        Ok(_) => Ok(()),
        // A full backlog still means the listener is live.
        Err(err) if matches!(err.raw_os_error(), Some(libc::EINPROGRESS | libc::EAGAIN)) => Ok(()),
        Err(err) => Err(err),
    }
}

/// Connect without waiting for space in a full UAPI listen queue.
pub(crate) fn connect_unix_nonblocking(path: &Path) -> io::Result<std::os::unix::net::UnixStream> {
    use std::os::fd::FromRawFd;

    let path_bytes = path.as_os_str().as_bytes();
    if path_bytes.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path contains NUL byte",
        ));
    }
    if path_bytes.len() >= 108 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "path too long"));
    }
    // SAFETY: plain syscall creating a non-blocking close-on-exec Unix stream socket.
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: socket returned a new descriptor and ownership passes to the stream.
    let stream = unsafe { std::os::unix::net::UnixStream::from_raw_fd(fd) };
    let addr = sockaddr_un(path);
    loop {
        // SAFETY: `fd` is an open Unix socket; `addr` is a valid `sockaddr_un`.
        let rc = unsafe {
            libc::connect(
                fd,
                &addr as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
            )
        };
        if rc == 0 {
            return Ok(stream);
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

impl Device {
    /// Binds the UAPI UDS for `iface` under `dir` and remembers it for the run
    /// loop. A previously bound listener is replaced (and unlinked).
    pub fn bind_uapi(&mut self, iface: &str, dir: &Path) -> io::Result<()> {
        self.uapi_accept_retry_at = None;
        self.uapi_listener = Some(UapiListener::bind(iface, dir)?);
        Ok(())
    }

    /// Installs an already-constructed UAPI listener (T1.14): either a freshly
    /// bound socket or one wrapping `WG_UAPI_FD` ([`UapiListener::from_fd`]).
    /// The run loop owns and services it; [`Device::close`] releases it.
    pub fn set_uapi_listener(&mut self, listener: UapiListener) {
        self.uapi_accept_retry_at = None;
        self.uapi_listener = Some(listener);
    }

    /// Accepts pending UAPI clients (called by the run loop when the listener
    /// is readable).
    ///
    /// The backlog is always drained: connections beyond the listener's client
    /// limit ([`uapi_client_limit`]) are accepted and immediately closed,
    /// otherwise a full client table would leave the level-triggered listener
    /// permanently readable and spin the loop. Work per call is bounded by
    /// [`MAX_UAPI_ACCEPTS_PER_LOOP`]; the loop re-enters while the listener is
    /// still readable.
    pub fn accept_uapi_clients(&mut self) {
        for _ in 0..MAX_UAPI_ACCEPTS_PER_LOOP {
            let (result, max_clients, listener_fd) = match self.uapi_listener.as_ref() {
                Some(listener) => (listener.accept(), listener.max_clients, listener.fd()),
                None => return,
            };
            match result {
                Ok(conn) => {
                    if self.uapi_clients.len() >= max_clients {
                        // Drop (closes the fd) without servicing; `Drop` on
                        // `UapiConn` reaps it.
                        drop(conn);
                    } else {
                        if self.poll_fd() >= 0 {
                            crate::device::run::epoll_add_ignore(self.poll_fd(), conn.fd());
                        }
                        self.uapi_clients.insert(conn.fd(), conn);
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => return,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) if matches!(err.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) => {
                    self.pause_uapi_accept(&err, listener_fd, Instant::now());
                    return;
                }
                Err(_) => return,
            }
        }
    }

    /// Pauses listener `EPOLLIN` on `EMFILE`/`ENFILE` (even with 0 active
    /// clients, avoiding level-triggered epoll spin) and arms a bounded retry
    /// deadline so accepts resume even if no existing client closes.
    fn pause_uapi_accept(&mut self, err: &io::Error, listener_fd: RawFd, now: Instant) {
        self.logger()
            .errorf(format_args!("UAPI accept failed: {err}"));
        self.uapi_accept_retry_at = Some(now + UAPI_ACCEPT_RETRY_BACKOFF);
        if self.poll_fd() >= 0 {
            crate::device::run::epoll_mod_ignore(self.poll_fd(), listener_fd, 0);
        }
    }

    /// Re-arms listener `EPOLLIN` once an `EMFILE`/`ENFILE` retry backoff has
    /// elapsed.
    pub(crate) fn resume_uapi_accept_if_due(&mut self, now: Instant) {
        if self.uapi_accept_retry_at.is_some_and(|at| now >= at) {
            self.resume_uapi_accept();
        }
    }

    fn resume_uapi_accept(&mut self) {
        if self.uapi_accept_retry_at.take().is_some() {
            let poll_fd = self.poll_fd();
            if poll_fd >= 0 {
                if let Some(listener) = self.uapi_listener.as_ref() {
                    crate::device::run::epoll_mod_ignore(
                        poll_fd,
                        listener.fd(),
                        libc::EPOLLIN as u32,
                    );
                }
            }
        }
    }

    /// Closes and reaps any UAPI clients that have exceeded
    /// `self.uapi_idle_timeout` without socket I/O progress.
    pub(crate) fn reap_idle_uapi_clients(&mut self, now: Instant) {
        if self.uapi_clients.is_empty() {
            return;
        }
        let timeout = self.uapi_idle_timeout;
        let expired: Vec<RawFd> = self
            .uapi_clients
            .iter()
            .filter_map(|(&fd, conn)| {
                (now.saturating_duration_since(conn.last_activity) >= timeout).then_some(fd)
            })
            .collect();
        for fd in expired {
            if let Some(conn) = self.uapi_clients.remove(&fd) {
                self.uapi_buffered_bytes = self
                    .uapi_buffered_bytes
                    .saturating_sub(conn.buffered_bytes());
                drop(conn);
                self.reap_uapi_client(fd);
            }
        }
    }

    /// Next deadline at which the run loop must wake for UAPI housekeeping
    /// (idle client timeout or `EMFILE`/`ENFILE` accept backoff).
    pub(crate) fn next_uapi_deadline(&self) -> Option<Instant> {
        let timeout = self.uapi_idle_timeout;
        let idle = self
            .uapi_clients
            .values()
            .map(|conn| conn.last_activity + timeout)
            .min();
        match (idle, self.uapi_accept_retry_at) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Whether the UAPI socket file is gone ([`UapiListener::socket_removed`];
    /// called by the run loop when the socket watch is readable). Nothing can
    /// reach the device then, so the loop closes it, as Go ends the daemon
    /// (`ipc/uapi_linux.go:75-113`, `main.go:238-259`).
    pub fn uapi_socket_removed(&self) -> bool {
        self.uapi_listener
            .as_ref()
            .is_some_and(UapiListener::socket_removed)
    }

    /// `IpcHandle`'s answer to a failed operation, which it logs first
    /// (`uapi.go:776-786`): a `set` is logged a second time here, after
    /// [`Device::ipc_set`], as Go logs it twice.
    fn ipc_error_response(&self, err: &IpcError) -> Vec<u8> {
        self.logger().errorf(format_args!("{err}"));
        format!("errno={}\n\n", err.code()).into_bytes()
    }

    /// Reads and services one client connection (called by the run loop when
    /// the client fd is readable or writable).
    pub fn service_uapi_client(&mut self, fd: RawFd) {
        let Some(mut conn) = self.uapi_clients.remove(&fd) else {
            return;
        };
        self.uapi_buffered_bytes = self
            .uapi_buffered_bytes
            .saturating_sub(conn.buffered_bytes());
        let conn_budget = self
            .uapi_max_total_bytes
            .saturating_sub(self.uapi_buffered_bytes);

        conn.read_available(conn_budget);
        if conn.is_closed() {
            self.reap_uapi_client(fd);
            return;
        }

        conn.parsed_capped = false;
        if !conn.is_closed() && !conn.close_on_drain {
            let mut processed = 0usize;
            while processed < MAX_UAPI_REQUESTS_PER_WAKE {
                let Some(request) = conn.next_request() else {
                    break;
                };
                processed += 1;
                let mut response = match request {
                    ParsedUapiRequest::Set(range) => {
                        match std::str::from_utf8(&conn.in_buf[range]) {
                            Ok(body) => match self.ipc_set(body) {
                                Ok(()) => b"errno=0\n\n".to_vec(),
                                Err(err) => self.ipc_error_response(&err),
                            },
                            Err(_) => {
                                let err = IpcError::invalid("invalid UTF-8 in UAPI set request");
                                self.ipc_error_response(&err)
                            }
                        }
                    }
                    ParsedUapiRequest::Get => match self.ipc_get() {
                        Ok(text) => {
                            let mut response = text.into_bytes();
                            response.extend_from_slice(b"errno=0\n\n");
                            response
                        }
                        Err(err) => self.ipc_error_response(&err),
                    },
                    ParsedUapiRequest::InvalidGetTrailing(byte) => {
                        let err = IpcError::invalid(format!(
                            "trailing character in UAPI get: {}",
                            go_quote_byte(byte)
                        ));
                        self.ipc_error_response(&err)
                    }
                    ParsedUapiRequest::InvalidOperation => {
                        self.logger().errorf(format_args!("invalid UAPI operation"));
                        break;
                    }
                };
                conn.push_response_with_budget(&response, conn_budget);
                crate::util::volatile_zero(&mut response);
                if conn.is_closed() {
                    break;
                }
            }
            if processed >= MAX_UAPI_REQUESTS_PER_WAKE
                && !conn.is_closed()
                && !conn.close_on_drain
                && conn.in_pos < conn.in_buf.len()
            {
                conn.parsed_capped = true;
            }
            conn.finish_parse_batch();
        }

        if !conn.is_closed() {
            conn.flush();
        }
        if conn.is_closed() {
            self.reap_uapi_client(fd);
            return;
        }

        let poll_fd = self.poll_fd();
        if poll_fd >= 0 {
            let mut events = if conn.has_pending_output() {
                libc::EPOLLOUT as u32
            } else {
                0
            };
            if !conn.read_closed && !conn.close_on_drain {
                events |= libc::EPOLLIN as u32;
            }
            crate::device::run::epoll_mod_ignore(poll_fd, fd, events);
        }
        if conn.has_unparsed_requests() && !self.uapi_pending.contains(&fd) {
            self.uapi_pending.push_back(fd);
        }
        self.uapi_buffered_bytes = self
            .uapi_buffered_bytes
            .saturating_add(conn.buffered_bytes());
        self.uapi_clients.insert(fd, conn);
    }

    /// Services one pending batch for any UAPI clients that stopped at the
    /// per-wake request cap in a previous iteration.
    pub(crate) fn service_pending_uapi(&mut self) {
        let count = self.uapi_pending.len();
        for _ in 0..count {
            if self.is_closed() {
                break;
            }
            let Some(fd) = self.uapi_pending.pop_front() else {
                break;
            };
            if self.uapi_clients.contains_key(&fd) {
                self.service_uapi_client(fd);
            }
        }
    }

    fn reap_uapi_client(&mut self, fd: RawFd) {
        self.uapi_pending.retain(|&queued| queued != fd);
        let poll_fd = self.poll_fd();
        if poll_fd >= 0 {
            crate::device::run::epoll_del_ignore(poll_fd, fd);
        }
        self.resume_uapi_accept();
    }

    /// Releases the UAPI listener and every client connection. Called from
    /// [`Device::close`].
    pub(crate) fn close_uapi(&mut self) {
        let poll_fd = self.poll_fd();
        if poll_fd >= 0 {
            if let Some(listener) = self.uapi_listener.as_ref() {
                crate::device::run::epoll_del_ignore(poll_fd, listener.fd());
                if let Some(watch_fd) = listener.watch_fd() {
                    crate::device::run::epoll_del_ignore(poll_fd, watch_fd);
                }
            }
            for conn in self.uapi_clients.values() {
                crate::device::run::epoll_del_ignore(poll_fd, conn.fd());
            }
        }
        self.uapi_pending.clear();
        self.uapi_accept_retry_at = None;
        self.uapi_buffered_bytes = 0;
        self.uapi_clients.clear();
        self.uapi_listener = None;
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::thread;
    use std::time::Duration;

    use super::*;
    use crate::device::device::{log_capture, LogLevel, Logger};
    use crate::device::peer::PeerName;
    use crate::device::queue::{Event, EventSender};

    const PRIVATE_HEX: &str = "a0b1c2d3e4f5061728394a5b6c7d8e9f00112233445566778899aabbccddee5f";
    const PUBLIC_HEX: &str = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9";
    const PSK_HEX: &str = "2222222222222222222222222222222222222222222222222222222222222222";
    const HEADER_KEY_HEX: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    fn device() -> Device {
        Device::new(None, None, Logger::new())
    }

    /// A UAPI `set` body: `key=value` lines followed by the terminating blank
    /// line (the `set=1` header is added by the socket client).
    fn body(lines: &[&str]) -> String {
        let mut text = String::new();
        for line in lines {
            text.push_str(line);
            text.push('\n');
        }
        text.push('\n');
        text
    }

    fn config(lines: &[&str]) -> String {
        let mut text = String::from("set=1\n");
        text.push_str(&body(lines));
        text
    }

    fn public_key(byte: u8) -> PublicKey {
        PublicKey::from_bytes([byte; 32])
    }

    fn temp_dir(tag: &str) -> PathBuf {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("awg-ipc-{}-{}-{}", tag, std::process::id(), unique))
    }

    #[test]
    fn fresh_device_get_matches_go() {
        let expected = "h1=1\nh2=2\nh3=3\nh4=4\nrandom_trailers=0\ndisable_cookies=0\n";
        assert_eq!(device().ipc_get().unwrap(), expected);
    }

    #[test]
    fn relay_get_and_partial_updates_follow_peer_blocks() {
        let mut dev = device();
        let peer = format!("public_key={PUBLIC_HEX}");
        let other = format!("public_key={}", public_key(7).to_hex());
        let key = format!("relay_key={HEADER_KEY_HEX}");
        let conf = crate::config::ConfigFile::parse(&body(&[
            &peer,
            &key,
            "relay_path=FF0000",
            "allowed_ip=192.0.2.0/24",
            &other,
            "relay_path=01",
        ]))
        .unwrap();
        conf.validate().unwrap();
        conf.apply(&mut dev).unwrap();
        let out = dev.ipc_get().unwrap();
        assert!(out.contains(&format!(
            "{key}\nrelay_path=ff0000\nallowed_ip=192.0.2.0/24\n"
        )));
        assert!(out.contains("relay_path=01\n"));
        assert_eq!(out.matches("relay_key=").count(), 1);

        dev.ipc_set(&body(&[&peer, "relay_path=77", &other, &key]))
            .unwrap();
        let out = dev.ipc_get().unwrap();
        assert!(out.contains(&format!("{key}\nrelay_path=77\n")));
        assert!(out.contains(&format!("{key}\nrelay_path=01\n")));
        let zero = format!("relay_key={}", "00".repeat(32));
        dev.ipc_set(&body(&[&peer, &zero, &other, "relay_path="]))
            .unwrap();
        let out = dev.ipc_get().unwrap();
        assert!(out.contains("relay_path=77\n"));
        assert_eq!(out.matches("relay_key=").count(), 1);
        assert_eq!(out.matches("relay_path=").count(), 1);

        dev.ipc_set(&body(&[
            &peer,
            "remove=true",
            &peer,
            &key,
            &other,
            "remove=true",
        ]))
        .unwrap();
        assert!(!dev.ipc_get().unwrap().contains("relay_path="));
        dev.ipc_set(&body(&["replace_peers=true", &peer, "relay_path=22"]))
            .unwrap();
        assert!(!dev.ipc_get().unwrap().contains("relay_key="));
    }

    #[test]
    fn relay_rejects_bad_fields_without_a_partial_commit() {
        let mut dev = device();
        let peer = format!("public_key={PUBLIC_HEX}");
        let key = format!("relay_key={HEADER_KEY_HEX}");
        dev.ipc_set(&body(&[&peer, &key, "relay_path=aa"])).unwrap();
        let before = dev.ipc_get().unwrap();
        for bad in [
            "relay_path=gg",
            "relay_path=1",
            "relay_key=",
            "relay_key=01",
            &format!("relay_path={}", "00".repeat(65)),
            &format!("relay_key={}", "xx".repeat(32)),
        ] {
            let err = dev
                .ipc_set(&body(&["s1=15", &peer, "relay_path=00", &peer, bad]))
                .unwrap_err();
            assert_eq!(err.code(), -i64::from(libc::EINVAL));
            assert!(!err.to_string().contains(bad));
            assert_eq!(dev.ipc_get().unwrap(), before);
        }
    }

    #[test]
    fn relay_checks_live_and_staged_paths_against_udp_limit() {
        let mut dev = device();
        let peer = format!("public_key={PUBLIC_HEX}");
        let key = format!("relay_key={HEADER_KEY_HEX}");
        let path = format!("relay_path={}", "ff".repeat(64));
        dev.ipc_set(&body(&["s1=65359", &peer, &path])).unwrap();
        assert!(dev.ipc_set(&body(&[&peer, &key])).is_err());
        dev.ipc_set(&body(&["s1=65295", &peer, &key])).unwrap();
        let before = dev.ipc_get().unwrap();
        assert!(dev.ipc_set("s1=65296\n").is_err());
        assert_eq!(dev.ipc_get().unwrap(), before);
        dev.ipc_set(&body(&["s1=65359", &peer, "relay_path="]))
            .unwrap();
        assert!(dev
            .ipc_set(&body(&["replace_peers=true", &peer, &path, &peer, &key]))
            .is_err());
        dev.ipc_set(&body(&["s1=65295", &peer, &path])).unwrap();
        dev.ipc_set(&body(&["s1=65359", &peer, "remove=true"]))
            .unwrap();
    }

    #[test]
    fn golden_full_config_set_then_get() {
        let mut device = device();

        let lines = [
            &format!("private_key={PRIVATE_HEX}"),
            "listen_port=51820",
            "fwmark=1234",
            "replace_peers=true",
            "jc=5",
            "jmin=500",
            "jmax=1000",
            "s1=15",
            "s2=18",
            "s3=20",
            "s4=25",
            "h1=123456-123500",
            "h2=67543-67550",
            "h3=123123-123200",
            "h4=32345-32350",
            "i1=<b 0xf6ab3267fa><r 10>",
            "i2=<t>",
            "i3=<d>",
            "i4=<ds>",
            "i5=<b 0x0102><dz 2>",
            &format!("header_protection_key={HEADER_KEY_HEX}"),
            "content_padding_addition=10-20",
            "rekey_after_time=100-200",
            "rekey_timeout=5-10",
            "reject_after_time=180-200",
            "keepalive_timeout=10-15",
            "max_handshake_attempts=18",
            "random_trailers=true",
            "disable_cookies=true",
            &format!("public_key={PUBLIC_HEX}"),
            &format!("preshared_key={PSK_HEX}"),
            "endpoint=192.0.2.1:51820",
            "persistent_keepalive_interval=25",
            "allowed_ip=10.11.0.0/16",
            "allowed_ip=10.11.12.0/24",
        ];
        let lines: Vec<&str> = lines.to_vec();
        device.ipc_set(&body(&lines)).unwrap();

        let expected = format!(
            "private_key={PRIVATE_HEX}\n\
             listen_port=51820\n\
             fwmark=1234\n\
             jc=5\n\
             jmin=500\n\
             jmax=1000\n\
             s1=15\n\
             s2=18\n\
             s3=20\n\
             s4=25\n\
             h1=123456-123500\n\
             h2=67543-67550\n\
             h3=123123-123200\n\
             h4=32345-32350\n\
             i1=<b 0xf6ab3267fa><r 10>\n\
             i2=<t>\n\
             i3=<d>\n\
             i4=<ds>\n\
             i5=<b 0x0102><dz 2>\n\
             header_protection_key={HEADER_KEY_HEX}\n\
             content_padding_addition=10-20\n\
             rekey_after_time=100-200\n\
             rekey_timeout=5-10\n\
             reject_after_time=180-200\n\
             keepalive_timeout=10-15\n\
             max_handshake_attempts=18\n\
             random_trailers=1\n\
             disable_cookies=1\n\
             public_key={PUBLIC_HEX}\n\
             preshared_key={PSK_HEX}\n\
             protocol_version=1\n\
             endpoint=192.0.2.1:51820\n\
             last_handshake_time_sec=0\n\
             last_handshake_time_nsec=0\n\
             tx_bytes=0\n\
             rx_bytes=0\n\
             persistent_keepalive_interval=25\n\
             allowed_ip=10.11.0.0/16\n\
             allowed_ip=10.11.12.0/24\n"
        );
        assert_eq!(device.ipc_get().unwrap(), expected);
    }

    #[test]
    fn rejects_bad_private_key_hex() {
        let mut device = device();
        let err = device.ipc_set(&body(&["private_key=not-hex"])).unwrap_err();
        assert_eq!(err.code(), IpcError::INVALID);
    }

    #[test]
    fn rejects_bad_listen_port_and_fwmark() {
        let mut device = device();
        assert_eq!(
            device
                .ipc_set(&body(&["listen_port=70000"]))
                .unwrap_err()
                .code(),
            IpcError::INVALID
        );
        assert_eq!(
            device
                .ipc_set(&body(&["listen_port=abc"]))
                .unwrap_err()
                .code(),
            IpcError::INVALID
        );
        assert_eq!(
            device
                .ipc_set(&body(&["fwmark=4294967296"]))
                .unwrap_err()
                .code(),
            IpcError::INVALID
        );
    }

    #[test]
    fn rejects_unknown_device_key() {
        let mut device = device();
        assert_eq!(
            device.ipc_set(&body(&["bogus=1"])).unwrap_err().code(),
            IpcError::INVALID
        );
    }

    #[test]
    fn rejects_unknown_peer_key() {
        let mut device = device();
        let err = device
            .ipc_set(&body(&[&format!("public_key={PUBLIC_HEX}"), "bogus=1"]))
            .unwrap_err();
        assert_eq!(err.code(), IpcError::INVALID);
    }

    #[test]
    fn rejects_boolean_and_protocol_values_other_than_expected() {
        let mut device = device();
        for line in [
            "replace_peers=false",
            "update_only=false",
            "remove=false",
            "replace_allowed_ips=false",
            "protocol_version=2",
            "random_trailers=maybe",
            "disable_cookies=maybe",
        ] {
            // Skip peer-only keys unless we open a peer block first.
            let text = if matches!(
                line,
                "update_only=false"
                    | "remove=false"
                    | "replace_allowed_ips=false"
                    | "protocol_version=2"
            ) {
                body(&[&format!("public_key={PUBLIC_HEX}"), line])
            } else {
                body(&[line])
            };
            assert_eq!(
                device.ipc_set(&text).unwrap_err().code(),
                IpcError::INVALID,
                "line {line} should be rejected"
            );
        }
    }

    #[test]
    fn rejects_line_without_equals() {
        let mut device = device();
        assert_eq!(
            device.ipc_set(&body(&["garbage-line"])).unwrap_err().code(),
            IpcError::PROTOCOL
        );
    }

    #[test]
    fn rejects_invalid_endpoint() {
        let mut device = device();
        let err = device
            .ipc_set(&body(&[
                &format!("public_key={PUBLIC_HEX}"),
                "endpoint=not-an-address",
            ]))
            .unwrap_err();
        assert_eq!(err.code(), IpcError::INVALID);
    }

    #[test]
    fn allowed_ip_removal_only_removes_exact_prefix() {
        let mut device = device();
        device
            .ipc_set(&body(&[
                &format!("public_key={PUBLIC_HEX}"),
                "allowed_ip=10.0.0.0/8",
                "allowed_ip=10.1.0.0/16",
            ]))
            .unwrap();
        device
            .ipc_set(&body(&[
                &format!("public_key={PUBLIC_HEX}"),
                "allowed_ip=-10.0.0.0/8",
            ]))
            .unwrap();

        let text = device.ipc_get().unwrap();
        assert!(text.contains("allowed_ip=10.1.0.0/16\n"));
        assert!(!text.contains("allowed_ip=10.0.0.0/8\n"));
    }

    #[test]
    fn parse_prefix_rejects_signed_and_leading_zero_prefix_lengths() {
        for bad in [
            "::/+0",
            "2001:db8::/+64",
            "0.0.0.0/+0",
            "192.0.2.0/+24",
            "::/00",
            "0.0.0.0/00",
            "192.0.2.0/08",
            "2001:db8::/064",
            "::/0x0",
            "10.0.0.0/-8",
            "::/129",
            "10.0.0.0/33",
            "10.0.0.0/",
        ] {
            assert!(
                parse_prefix(bad).is_err(),
                "expected parse_prefix to reject {bad:?}"
            );
            let mut dev = device();
            let err = dev
                .ipc_set(&body(&[
                    &format!("public_key={PUBLIC_HEX}"),
                    &format!("allowed_ip={bad}"),
                ]))
                .unwrap_err();
            assert_eq!(err.code(), IpcError::INVALID, "for {bad:?}");
        }

        for good in [
            "::/0",
            "0:0:0:0:0:0:0:0/0",
            "2001:0db8:0:0::/64",
            "0.0.0.0/0",
            "192.0.2.5/24",
            "::ffff:192.0.2.1/120",
        ] {
            assert!(
                parse_prefix(good).is_ok(),
                "expected parse_prefix to accept {good:?}"
            );
        }
    }

    #[test]
    fn update_only_on_new_peer_is_a_noop() {
        let mut device = device();
        let key = public_key(7);
        device
            .ipc_set(&body(&[
                &format!("public_key={}", key.to_hex()),
                "update_only=true",
                "endpoint=1.2.3.4:5",
            ]))
            .unwrap();
        assert!(device.lookup_peer(&key).is_none());
    }

    #[test]
    fn remove_removes_existing_peer() {
        let mut device = device();
        let key = public_key(7);
        device.new_peer(key).unwrap();
        device
            .ipc_set(&body(&[
                &format!("public_key={}", key.to_hex()),
                "remove=true",
            ]))
            .unwrap();
        assert!(device.lookup_peer(&key).is_none());
    }

    #[test]
    fn replace_allowed_ips_clears_previous_routes() {
        let mut device = device();
        let key = public_key(7);
        device
            .ipc_set(&body(&[
                &format!("public_key={}", key.to_hex()),
                "allowed_ip=10.0.0.0/8",
                "allowed_ip=10.1.0.0/16",
            ]))
            .unwrap();
        device
            .ipc_set(&body(&[
                &format!("public_key={}", key.to_hex()),
                "replace_allowed_ips=true",
                "allowed_ip=10.9.0.0/16",
            ]))
            .unwrap();

        let text = device.ipc_get().unwrap();
        assert!(text.contains("allowed_ip=10.9.0.0/16\n"));
        assert!(!text.contains("allowed_ip=10.0.0.0/8\n"));
        assert!(!text.contains("allowed_ip=10.1.0.0/16\n"));
    }

    #[test]
    fn header_overlap_is_rejected() {
        let mut device = device();
        assert_eq!(
            device
                .ipc_set(&body(&["h1=100-200", "h2=150-250"]))
                .unwrap_err()
                .code(),
            IpcError::INVALID
        );
        // A non-overlapping pair is accepted.
        assert!(device.ipc_set(&body(&["h1=100-200", "h2=250-300"])).is_ok());
    }

    #[test]
    fn header_protection_requires_s_at_least_12() {
        let mut device = device();
        assert_eq!(
            device
                .ipc_set(&body(&[
                    &format!("header_protection_key={HEADER_KEY_HEX}"),
                    "s1=5",
                ]))
                .unwrap_err()
                .code(),
            IpcError::INVALID
        );
        assert!(device
            .ipc_set(&body(&[
                &format!("header_protection_key={HEADER_KEY_HEX}"),
                "s1=12",
                "s2=12",
                "s3=12",
                "s4=12",
            ]))
            .is_ok());
    }

    #[test]
    fn junk_size_order_is_checked_after_the_merge() {
        // With junk on, `jmin > jmax` used to be accepted and made every
        // initiation draw a multi-gigabyte junk packet (R1); it is rejected and
        // nothing applies.
        let mut device = device();
        let err = device
            .ipc_set(&body(&["jc=3", "jmin=200", "jmax=50"]))
            .unwrap_err();
        assert_eq!(err.code(), IpcError::INVALID);
        assert_eq!(
            (
                device.params().jc,
                device.params().jmin,
                device.params().jmax
            ),
            (0, 0, 0)
        );

        // Checked on the merged values, so `jc`, `jmin` and `jmax` may come in
        // any order in one request, and both bounds can rise past the stored
        // `jmax`.
        for lines in [
            ["jc=5", "jmin=100", "jmax=200"],
            ["jmin=100", "jc=5", "jmax=200"],
            ["jmax=200", "jmin=100", "jc=5"],
        ] {
            let mut device = self::device();
            device.ipc_set(&body(&lines)).unwrap();
            assert_eq!(
                (
                    device.params().jc,
                    device.params().jmin,
                    device.params().jmax
                ),
                (5, 100, 200)
            );
        }
        device
            .ipc_set(&body(&["jc=5", "jmin=100", "jmax=200"]))
            .unwrap();
        device.ipc_set(&body(&["jmin=500", "jmax=1000"])).unwrap();
        assert_eq!((device.params().jmin, device.params().jmax), (500, 1000));

        // Raising `jmin` alone past the stored `jmax` is rejected.
        assert_eq!(
            device.ipc_set(&body(&["jmin=1001"])).unwrap_err().code(),
            IpcError::INVALID
        );
        assert_eq!((device.params().jmin, device.params().jmax), (500, 1000));

        // `jmin == jmax` stays legal: every junk packet is `jmin` bytes.
        device.ipc_set(&body(&["jmin=1000"])).unwrap();
        assert_eq!((device.params().jmin, device.params().jmax), (1000, 1000));
    }

    #[test]
    fn junk_sizes_are_free_while_junk_is_off() {
        // With `jc = 0` no junk is drawn, so `jmax` above `MAX_JUNK_SIZE` is
        // accepted as long as `jmin <= jmax` (matching upstream `08fe3d33`).
        let mut device = device();
        assert_eq!(
            device
                .ipc_set(&body(&["jmin=200", "jmax=50"]))
                .unwrap_err()
                .code(),
            IpcError::INVALID
        );
        device
            .ipc_set(&body(&["jmin=60000", "jmax=70000"]))
            .unwrap();
        assert_eq!(
            (
                device.params().jc,
                device.params().jmin,
                device.params().jmax
            ),
            (0, 60000, 70000)
        );

        // Turning junk on over oversized bounds is rejected, and nothing applies...
        assert_eq!(
            device.ipc_set(&body(&["jc=3"])).unwrap_err().code(),
            IpcError::INVALID
        );
        assert_eq!(device.params().jc, 0);
        // ...unless the same request brings them back in range.
        device
            .ipc_set(&body(&["jmax=300", "jc=3", "jmin=200"]))
            .unwrap();
        assert_eq!(
            (
                device.params().jc,
                device.params().jmin,
                device.params().jmax
            ),
            (3, 200, 300)
        );

        // Turning it off again still enforces `jmin <= jmax`.
        assert_eq!(
            device
                .ipc_set(&body(&["jc=0", "jmin=400"]))
                .unwrap_err()
                .code(),
            IpcError::INVALID
        );
        assert_eq!(
            (
                device.params().jc,
                device.params().jmin,
                device.params().jmax
            ),
            (3, 200, 300)
        );
        device
            .ipc_set(&body(&["jc=0", "jmin=400", "jmax=70000"]))
            .unwrap();
        assert_eq!(
            (
                device.params().jc,
                device.params().jmin,
                device.params().jmax
            ),
            (0, 400, 70000)
        );
    }

    #[test]
    fn junk_count_and_size_have_upper_bounds() {
        let mut device = device();
        for lines in [
            &["jc=1", "jmax=65508"][..],
            &["jc=1", "jmax=70000"],
            &["jmin=65508", "jmax=65508", "jc=1"],
            &["jc=129"],
            &["jc=4294967295"],
        ] {
            assert_eq!(
                device.ipc_set(&body(lines)).unwrap_err().code(),
                IpcError::INVALID,
                "{lines:?} should be rejected"
            );
        }
        assert_eq!(
            (
                device.params().jc,
                device.params().jmin,
                device.params().jmax
            ),
            (0, 0, 0)
        );

        device
            .ipc_set(&body(&["jc=128", "jmin=65507", "jmax=65507"]))
            .unwrap();
        assert_eq!(
            (
                device.params().jc,
                device.params().jmin,
                device.params().jmax
            ),
            (128, 65507, 65507)
        );
    }

    #[test]
    fn set_is_atomic_on_error() {
        let mut device = device();
        let existing = public_key(1);
        let staged = public_key(2);
        device.new_peer(existing).unwrap();
        let before_public = device.device_public_key();

        let err = device
            .ipc_set(&body(&[
                &format!("private_key={PRIVATE_HEX}"),
                "replace_peers=true",
                &format!("public_key={}", staged.to_hex()),
                "bogus=1",
            ]))
            .unwrap_err();
        assert_eq!(err.code(), IpcError::INVALID);

        // Nothing from the failed request was applied.
        assert_eq!(device.device_public_key(), before_public);
        assert!(device.lookup_peer(&existing).is_some());
        assert!(device.lookup_peer(&staged).is_none());
        assert_eq!(device.peer_count(), 1);
    }

    #[test]
    fn failed_validation_leaves_private_key_unchanged() {
        let mut device = device();
        let before = device.device_public_key();
        assert_eq!(
            device
                .ipc_set(&body(&[
                    &format!("private_key={PRIVATE_HEX}"),
                    "h1=10-20",
                    "h2=15-25",
                ]))
                .unwrap_err()
                .code(),
            IpcError::INVALID
        );
        assert_eq!(device.device_public_key(), before);
    }

    #[test]
    fn uds_end_to_end_set_then_get() {
        let dir = temp_dir("e2e");
        let _ = std::fs::remove_dir_all(&dir);
        let mut device = device();
        device.bind_uapi("awgtest0", &dir).unwrap();
        let path = dir.join("awgtest0.sock");
        assert!(path.exists());

        let mut client = UnixStream::connect(&path).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        // Accept the connection into the device's client set, then service it
        // synchronously (the run loop does the same via epoll).
        let conn = device.uapi_listener.as_ref().unwrap().accept().unwrap();
        let fd = conn.fd();
        device.uapi_clients.insert(fd, conn);

        // set=1 with an AWG key and one peer.
        let request = config(&[
            &format!("private_key={PRIVATE_HEX}"),
            "replace_peers=true",
            "s1=16",
            &format!("public_key={PUBLIC_HEX}"),
            &format!("preshared_key={PSK_HEX}"),
            "endpoint=192.0.2.9:1234",
            "persistent_keepalive_interval=25",
            "allowed_ip=10.0.0.0/8",
        ]);
        client.write_all(request.as_bytes()).unwrap();
        device.service_uapi_client(fd);

        let mut response = [0u8; 32];
        let n = client.read(&mut response).unwrap();
        assert_eq!(&response[..n], b"errno=0\n\n");

        // get=1.
        client.write_all(b"get=1\n\n").unwrap();
        device.service_uapi_client(fd);

        let mut got = Vec::new();
        let mut chunk = [0u8; 256];
        loop {
            let n = client.read(&mut chunk).unwrap();
            assert!(n > 0, "server closed before errno terminator");
            got.extend_from_slice(&chunk[..n]);
            if got.ends_with(b"errno=0\n\n") {
                break;
            }
        }
        let text = String::from_utf8(got).unwrap();
        assert!(text.starts_with("private_key="));
        assert!(text.contains("s1=16\n"));
        assert!(text.contains(&format!("public_key={PUBLIC_HEX}\n")));
        assert!(text.contains(&format!("preshared_key={PSK_HEX}\n")));
        assert!(text.contains("endpoint=192.0.2.9:1234\n"));
        assert!(text.contains("allowed_ip=10.0.0.0/8\n"));
        assert!(text.ends_with("errno=0\n\n"));

        drop(client);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn uds_rejects_bad_set_with_errno() {
        let dir = temp_dir("e2e-bad");
        let _ = std::fs::remove_dir_all(&dir);
        let mut device = device();
        device.bind_uapi("awgbad", &dir).unwrap();
        let path = dir.join("awgbad.sock");

        let mut client = UnixStream::connect(&path).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let conn = device.uapi_listener.as_ref().unwrap().accept().unwrap();
        let fd = conn.fd();
        device.uapi_clients.insert(fd, conn);

        client
            .write_all(config(&["private_key=not-hex"]).as_bytes())
            .unwrap();
        device.service_uapi_client(fd);

        let mut response = [0u8; 32];
        let n = client.read(&mut response).unwrap();
        assert_eq!(&response[..n], b"errno=-22\n\n");

        drop(client);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Go's `%q` for a byte (`strconv.QuoteRune`): a printable character as
    /// it is, Go's named escapes, `\x` for the other ASCII controls, `\u` for
    /// the Latin-1 controls and the non-printing no-break space and soft
    /// hyphen.
    #[test]
    fn a_byte_is_quoted_as_gos_q_quotes_it() {
        let cases = [
            (b'x', "'x'"),
            (b' ', "' '"),
            (b'"', "'\"'"),
            (b'\'', "'\\''"),
            (b'\\', "'\\\\'"),
            (b'\n', "'\\n'"),
            (b'\t', "'\\t'"),
            (0x07, "'\\a'"),
            (0x0b, "'\\v'"),
            (0x00, "'\\x00'"),
            (0x1b, "'\\x1b'"),
            (0x7f, "'\\x7f'"),
            (0x85, "'\\u0085'"),
            (0xa0, "'\\u00a0'"),
            (0xad, "'\\u00ad'"),
            (0xe9, "'é'"),
            (0xff, "'ÿ'"),
        ];
        for (byte, quoted) in cases {
            assert_eq!(go_quote_byte(byte), quoted, "byte {byte:#04x}");
        }
    }

    /// The messages of what was logged, for comparing in order.
    fn messages(lines: &[(LogLevel, String)]) -> Vec<&str> {
        lines.iter().map(|(_, message)| message.as_str()).collect()
    }

    /// A rejected `set` is logged at the error level, the default one, as
    /// `IpcSetOperation` logs it (`uapi.go:238-242`): `IPC error <errno>:
    /// <reason>`, and nothing else.
    #[test]
    fn a_rejected_set_is_logged_at_error() {
        let logger = Logger::with_level(LogLevel::Error, "(awg0) ");
        let mut device = Device::new(None, None, logger);
        let mut result = None;
        let lines = log_capture::capture(|| {
            result = Some(device.ipc_set(&body(&["jc=5", "private_key=not-hex"])));
        });
        let err = result.unwrap().unwrap_err();
        assert_eq!(lines, [(LogLevel::Error, err.to_string())]);
        let expected = "IPC error -22: failed to set private_key: ";
        assert!(lines[0].1.starts_with(expected), "{lines:?}");
    }

    /// A rejected `set` changes nothing here (parity audit row 24), so none of
    /// Go's `UAPI: Updating ...` lines are logged for it, only the error.
    #[test]
    fn a_rejected_set_logs_only_its_error() {
        let mut device = Device::new(None, None, Logger::verbose());
        let lines = log_capture::capture(|| {
            let private_key = format!("private_key={PRIVATE_HEX}");
            let _ = device.ipc_set(&body(&[&private_key, "jc=5", "h1=5", "h2=5"]));
        });
        let error = "IPC error -22: failed to merge with device: headers must not overlap";
        assert_eq!(lines, [(LogLevel::Error, error.to_string())]);
    }

    /// Over the socket a rejected `set` is logged twice, as Go logs it in
    /// `IpcSetOperation` and again in `IpcHandle` (`uapi.go:238-242`, `:782`);
    /// a `get` with a trailing byte once, the byte as Go's `%q` prints it; an
    /// unknown operation as `invalid UAPI operation` (`uapi.go:771`).
    #[test]
    fn failed_operations_over_the_socket_are_logged_like_go() {
        let dir = temp_dir("e2e-log");
        let _ = std::fs::remove_dir_all(&dir);
        let logger = Logger::with_level(LogLevel::Error, "(awg0) ");
        let mut device = Device::new(None, None, logger);
        device.bind_uapi("awglog", &dir).unwrap();
        let mut client = UnixStream::connect(dir.join("awglog.sock")).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let conn = device.uapi_listener.as_ref().unwrap().accept().unwrap();
        let fd = conn.fd();
        device.uapi_clients.insert(fd, conn);

        let mut response = [0u8; 32];
        let lines = log_capture::capture(|| {
            client
                .write_all(config(&["private_key=not-hex"]).as_bytes())
                .unwrap();
            device.service_uapi_client(fd);
            let n = client.read(&mut response).unwrap();
            assert_eq!(&response[..n], b"errno=-22\n\n");

            client.write_all(b"get=1\nx").unwrap();
            device.service_uapi_client(fd);
            let n = client.read(&mut response).unwrap();
            assert_eq!(&response[..n], b"errno=-22\n\n");

            client.write_all(b"foo=1\n").unwrap();
            device.service_uapi_client(fd);
            let n = client.read(&mut response).unwrap();
            assert_eq!(n, 0, "an unknown operation is closed without a reply");
        });

        let set_error = lines
            .first()
            .map(|(_, line)| line.clone())
            .unwrap_or_default();
        let expected = "IPC error -22: failed to set private_key: ";
        assert!(set_error.starts_with(expected), "{lines:?}");
        let trailing = "IPC error -22: trailing character in UAPI get: 'x'";
        let expected = [
            (LogLevel::Error, set_error.clone()),
            (LogLevel::Error, set_error),
            (LogLevel::Error, trailing.to_string()),
            (LogLevel::Error, "invalid UAPI operation".to_string()),
        ];
        assert_eq!(lines, expected);

        drop(client);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Go's verbose lines for a `set` (`uapi.go:305-722`, `:840-874`) in Go's
    /// words and, for a request in the order `awg` sends one, in Go's order
    /// except for the private key, which is committed after the socket and
    /// the peer removal here: the device keys, the peer's lines under Go's
    /// name for it, the merge, then the new peer's start, its first keepalive
    /// and the handshake that keepalive needs.
    #[test]
    fn a_set_logs_gos_verbose_lines() {
        let (bind, _) = crate::conn::UdpBind::open(0).unwrap();
        let mut device = Device::new(None, Some(bind), Logger::verbose());
        device.up().unwrap();
        let peer = PeerName(&PublicKey::from_hex(PUBLIC_HEX).unwrap()).to_string();
        let lines = log_capture::capture(|| {
            let request = body(&[
                &format!("private_key={PRIVATE_HEX}"),
                "listen_port=0",
                "replace_peers=true",
                "jc=0",
                "s1=16",
                &format!("public_key={PUBLIC_HEX}"),
                "endpoint=127.0.0.1:9",
                "persistent_keepalive_interval=25",
                "replace_allowed_ips=true",
                "allowed_ip=10.0.0.0/8",
                "allowed_ip=-10.0.0.0/8",
            ]);
            device.ipc_set(&request).unwrap();
        });

        let mut expected: Vec<String> = [
            "UAPI: Updating listen port",
            "UDP bind has been updated",
            "UAPI: Removing all peers",
            "UAPI: Updating private key",
            "UAPI: Updating junk count",
        ]
        .map(String::from)
        .to_vec();
        for line in [
            "UAPI: Created",
            "UAPI: Updating endpoint",
            "UAPI: Updating persistent keepalive interval",
            "UAPI: Removing all allowedips",
            "UAPI: Adding allowedip",
            "UAPI: Removing allowedip",
        ] {
            expected.push(format!("{peer} - {line}"));
        }
        for field in ["h1", "h2", "h3", "h4", "s1", "s2", "s3", "s4"] {
            expected.push(format!("UAPI: Updating {field} padding"));
        }
        expected.push("UAPI: Updating header protection key".to_string());
        for line in [
            "Starting",
            "Sending keepalive packet",
            "Sending handshake initiation",
        ] {
            expected.push(format!("{peer} - {line}"));
        }
        assert_eq!(messages(&lines), expected);
        let levels = lines.iter().all(|(level, _)| *level == LogLevel::Verbose);
        assert!(levels, "{lines:?}");
    }

    /// The lines of a block Go drops carry Go's placeholder name, the all-zero
    /// key: a block for the device's own key, and what follows `remove=true`.
    /// Removing a running peer stops it (`peer.go:271`) before the next line.
    #[test]
    fn dropped_peer_blocks_log_under_gos_placeholder_name() {
        let mut device = Device::new(None, None, Logger::verbose());
        let private_key = format!("private_key={PRIVATE_HEX}");
        let public_key = format!("public_key={PUBLIC_HEX}");
        device.ipc_set(&body(&[&private_key, &public_key])).unwrap();
        device.up().unwrap();
        let own = PrivateKey::from_maybe_zero_hex(PRIVATE_HEX)
            .unwrap()
            .public_key();
        let peer = PeerName(&PublicKey::from_hex(PUBLIC_HEX).unwrap()).to_string();
        let placeholder = PeerName(&PublicKey::from_bytes([0u8; 32])).to_string();
        let lines = log_capture::capture(|| {
            let request = body(&[
                &format!("public_key={}", own.to_hex()),
                "endpoint=192.0.2.1:1",
                &public_key,
                "remove=true",
                "allowed_ip=10.0.0.0/8",
            ]);
            device.ipc_set(&request).unwrap();
        });

        let mut expected = vec![
            format!("{placeholder} - UAPI: Updating endpoint"),
            format!("{peer} - UAPI: Removing"),
            format!("{peer} - Stopping"),
            format!("{placeholder} - UAPI: Adding allowedip"),
        ];
        for field in ["h1", "h2", "h3", "h4", "s1", "s2", "s3", "s4"] {
            expected.push(format!("UAPI: Updating {field} padding"));
        }
        expected.push("UAPI: Updating header protection key".to_string());
        assert_eq!(messages(&lines), expected);
        assert!(device
            .lookup_peer(&PublicKey::from_hex(PUBLIC_HEX).unwrap())
            .is_none());
    }

    /// H4.4: the split between a removed peer's own-name lines and what
    /// follows under Go's placeholder name comes from where `remove=true`
    /// was actually staged (`StagedPeer::removed_at`), not from searching
    /// `notes` for its text. A note that happens to read exactly like Go's
    /// removing line, staged *before* the real one, must not move the split
    /// to right after itself: with a text search, the running peer's
    /// `Stopping` (logged when `remove_peer` runs, between the two halves)
    /// would land between the lookalike and the real removing line instead
    /// of after both.
    #[test]
    fn removing_splits_at_the_staged_position_not_a_lookalike_note() {
        let mut device = Device::new(None, None, Logger::verbose());
        let key = PublicKey::from_hex(PUBLIC_HEX).unwrap();
        device.up().unwrap();
        device.new_peer(key).unwrap();
        device.start_peer(&key);
        let mut peer = StagedPeer::default();
        peer.public_key = key;
        peer.exists = true;
        peer.verbose = true;
        // A lookalike note staged before the real "remove" line: splitting at
        // the first text match would cut right after this one instead.
        peer.notes.push((false, REMOVING_NOTE));
        stage_peer_line(&mut peer, "remove", "true", 1).unwrap();
        stage_peer_line(&mut peer, "endpoint", "192.0.2.9:51820", 2).unwrap();

        let lines = log_capture::capture(|| {
            apply_peer(&mut device, peer).unwrap();
        });
        let peer_name = PeerName(&key).to_string();
        let placeholder = PeerName(&PublicKey::from_bytes([0u8; 32])).to_string();
        let expected = vec![
            format!("{peer_name} - {REMOVING_NOTE}"),
            format!("{peer_name} - {REMOVING_NOTE}"),
            format!("{peer_name} - Stopping"),
            format!("{placeholder} - UAPI: Updating endpoint"),
        ];
        assert_eq!(messages(&lines), expected);
    }

    /// A connection over one end of a socket pair; tests feed it through
    /// `in_buf` directly.
    fn test_conn() -> UapiConn {
        use std::os::fd::IntoRawFd;
        let (ours, _theirs) = UnixStream::pair().unwrap();
        UapiConn::new(ours.into_raw_fd())
    }

    /// What `parse_requests` returned, in a comparable form.
    fn describe(requests: &[UapiRequest]) -> Vec<String> {
        requests
            .iter()
            .map(|request| match request {
                UapiRequest::Set(body) => format!("set {body:?}"),
                UapiRequest::InvalidSetUtf8 => "invalid set utf8".to_string(),
                UapiRequest::Get => "get".to_string(),
                UapiRequest::InvalidGetTrailing => "get with a trailing byte".to_string(),
                UapiRequest::InvalidOperation => "invalid op".to_string(),
            })
            .collect()
    }

    #[test]
    fn requests_split_across_reads_parse_as_whole() {
        let stream = b"get=1\n\nset=1\na=b\nc=d\n\nget=1\nxset=1\n\nget=1\n\n";
        let mut whole = test_conn();
        whole.in_buf.extend_from_slice(stream);
        let expected = describe(&whole.parse_requests());
        assert_eq!(expected.len(), 5, "{expected:?}");

        // Byte by byte, so every search stops and resumes mid-line.
        let mut split = test_conn();
        let mut got = Vec::new();
        for &byte in stream.iter() {
            split.in_buf.push(byte);
            got.extend(describe(&split.parse_requests()));
        }
        assert_eq!(got, expected);
        assert!(split.in_buf.is_empty());
    }

    #[test]
    fn request_searches_look_at_each_byte_once() {
        // A first line or a `set` body that arrives over many reads is
        // searched from where the last read stopped. Searching the first line
        // from the start of the buffer on every read made the work quadratic,
        // up to the 64 MiB request cap.
        const READS: usize = 256;
        const CHUNK: usize = 4096;

        // A first line that never ends.
        let mut conn = test_conn();
        for _ in 0..READS {
            conn.in_buf.extend_from_slice(&[b'a'; CHUNK]);
            assert!(conn.parse_requests().is_empty());
        }
        let received = conn.in_buf.len();
        assert!(
            conn.examined <= 2 * received,
            "{} bytes examined for {received} received",
            conn.examined
        );

        // A `set` body that never ends.
        let mut conn = test_conn();
        conn.in_buf.extend_from_slice(b"set=1\n");
        for _ in 0..READS {
            conn.in_buf
                .extend_from_slice(&b"key=value\n".repeat(CHUNK / 10));
            assert!(conn.parse_requests().is_empty());
        }
        let received = conn.in_buf.len();
        assert!(
            conn.examined <= 2 * received,
            "{} bytes examined for {received} received",
            conn.examined
        );
    }

    #[test]
    fn uapi_listener_from_fd_sets_nonblocking() {
        use std::os::fd::IntoRawFd;

        // A listener bound by `std` is blocking, exactly like a `WG_UAPI_FD`
        // handed in by a supervisor. Go's `net.FileListener` flips it to
        // non-blocking; `accept_uapi_clients` relies on `EAGAIN` to stop
        // draining, so `from_fd` must do the same or the loop hangs.
        let dir = temp_dir("from-fd");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("iffd.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let fd = listener.into_raw_fd();
        let uapi = UapiListener::from_fd(fd, path.clone()).unwrap();

        // SAFETY: `uapi.fd()` is an open socket.
        let flags = unsafe { libc::fcntl(uapi.fd(), libc::F_GETFL) };
        assert!(flags >= 0);
        assert_ne!(
            flags & libc::O_NONBLOCK,
            0,
            "a WG_UAPI_FD listener must be switched to non-blocking"
        );

        drop(uapi);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_registers_and_closes_uapi_listener() {
        let dir = temp_dir("run");
        let _ = std::fs::remove_dir_all(&dir);
        let mut device = device();
        device.bind_uapi("ifrun", &dir).unwrap();
        let path = dir.join("ifrun.sock");
        assert!(path.exists());

        device.event_sender().send(Event::Close).unwrap();
        device.run().unwrap();

        assert!(device.is_closed());
        assert!(
            !path.exists(),
            "listener socket should be unlinked on close"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Closes the device when dropped, even when a client thread panics, so a
    /// failing test ends instead of hanging in `run`: queues [`Event::Close`]
    /// and wakes the loop through `conn`, a connection the loop services.
    struct CloseGuard {
        events: EventSender,
        conn: UnixStream,
        path: PathBuf,
    }

    impl Drop for CloseGuard {
        fn drop(&mut self) {
            let _ = self.events.send(Event::Close);
            // Wake via BOTH the pre-connected client (needed when a test
            // unlinks `self.path`) AND a fresh connect to the listener fd
            // (needed when `reap_idle_uapi_clients` closes `self.conn` right
            // after `write_all` succeeds, which would otherwise discard the
            // buffered bytes and leave `Event::Close` stranded in
            // `epoll_wait(-1)`).
            let _ = self.conn.write_all(b"get=1\n\n");
            if let Ok(mut wake) = UnixStream::connect(&self.path) {
                let _ = wake.write_all(b"get=1\n\n");
            }
        }
    }

    /// Runs `device` on this thread while `client` talks to the socket at
    /// `path` from another, then closes it. Returns what `client` returned.
    fn run_with_client<T: Send + 'static>(
        device: &mut Device,
        path: &Path,
        client: impl FnOnce(&Path) -> T + Send + 'static,
    ) -> T {
        let guard = CloseGuard {
            events: device.event_sender(),
            conn: UnixStream::connect(path).unwrap(),
            path: path.to_path_buf(),
        };
        let path = path.to_path_buf();
        let handle = thread::spawn(move || {
            let _guard = guard;
            client(&path)
        });
        device.run().unwrap();
        handle.join().unwrap()
    }

    /// Reads one reply through the blank line that ends it (no other line of
    /// a reply is empty), or up to EOF or the read timeout.
    fn read_reply(client: &mut UnixStream) -> String {
        let mut reply = Vec::new();
        let mut chunk = [0u8; 65536];
        while !reply.ends_with(b"\n\n") {
            match client.read(&mut chunk) {
                Ok(n) if n > 0 => reply.extend_from_slice(&chunk[..n]),
                _ => break,
            }
        }
        String::from_utf8_lossy(&reply).into_owned()
    }

    #[test]
    fn uds_applies_a_set_far_over_one_mebibyte() {
        // The 6000-peer `set` of `bigset.py` (1.75 MB) hit the old 1 MiB
        // request cap: the connection closed and nothing was applied. Go reads
        // line by line with no cap (`uapi.go:249`). The same size here comes
        // from fewer peers with many allowed IPs, since every new peer costs a
        // Curve25519 operation that is slow in a debug build.
        const PEERS: usize = 256;
        const ALLOWED_IPS: usize = 300;
        let dir = temp_dir("big");
        let _ = std::fs::remove_dir_all(&dir);
        let mut device = device();
        device.bind_uapi("big0", &dir).unwrap();

        let mut request = String::from("set=1\nreplace_peers=true\n");
        for i in 0..PEERS {
            request.push_str(&format!(
                "public_key={:064x}\npreshared_key={:064x}\n\
                 endpoint=198.51.100.{}:51820\n\
                 persistent_keepalive_interval=25\nreplace_allowed_ips=true\n",
                i + 1,
                i + 7,
                i & 255,
            ));
            for j in 0..ALLOWED_IPS {
                request.push_str(&format!("allowed_ip=10.{i}.{}.{}/32\n", j >> 8, j & 255));
            }
        }
        request.push('\n');
        assert!(request.len() > 3 << 19, "{} bytes", request.len());

        let (set_reply, get_reply) =
            run_with_client(&mut device, &dir.join("big0.sock"), move |path| {
                let mut client = UnixStream::connect(path).unwrap();
                client
                    .set_read_timeout(Some(Duration::from_secs(60)))
                    .unwrap();
                if let Err(err) = client.write_all(request.as_bytes()) {
                    return (format!("write failed: {err}"), String::new());
                }
                let set_reply = read_reply(&mut client);
                if client.write_all(b"get=1\n\n").is_err() {
                    return (set_reply, String::new());
                }
                (set_reply, read_reply(&mut client))
            });
        assert_eq!(set_reply, "errno=0\n\n");
        assert_eq!(get_reply.matches("public_key=").count(), PEERS);
        assert_eq!(
            get_reply.matches("allowed_ip=").count(),
            PEERS * ALLOWED_IPS
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn uds_serves_well_over_64_clients_at_once() {
        // Go serves every connection. The old cap of 64 accepted and closed
        // the rest: of `bigset.py`'s 80 clients, 16 got EPIPE.
        const CLIENTS: usize = 1100;
        // Descriptors kept for the tests running beside this one.
        const HEADROOM: u64 = 256;
        // Both ends of every connection live in this process, so 1100 clients
        // need an open-file limit of about 2500. Under a lower hard limit the
        // test takes as many as fit, while that is still well over the old
        // cap, and is skipped below that.
        raise_open_file_limit();
        let limit = open_file_limit().map_or(0, |limit| limit.rlim_cur);
        let fit = usize::try_from(limit.saturating_sub(HEADROOM) / 2).unwrap_or(usize::MAX);
        let clients = CLIENTS.min(fit);
        if clients < 2 * MIN_UAPI_CLIENTS {
            eprintln!("skipped: an open-file limit of {limit} leaves room for {clients} clients");
            return;
        }
        let dir = temp_dir("many");
        let _ = std::fs::remove_dir_all(&dir);
        let mut device = device();
        device.bind_uapi("many0", &dir).unwrap();

        let answered = run_with_client(&mut device, &dir.join("many0.sock"), move |path| {
            // Every client connects before any of them sends a request.
            let mut clients: Vec<UnixStream> = (0..clients)
                .map(|_| UnixStream::connect(path).unwrap())
                .collect();
            clients
                .iter_mut()
                .map(|client| {
                    client
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    client.write_all(b"get=1\n\n").is_ok()
                        && read_reply(client).ends_with("errno=0\n\n")
                })
                .filter(|&answered| answered)
                .count()
        });
        assert_eq!(answered, clients);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn socket_watch_tells_deletion_from_attribute_changes() {
        let dir = temp_dir("watch");
        let _ = std::fs::remove_dir_all(&dir);
        let mut listener = UapiListener::bind("watch0", &dir).unwrap();
        listener.watch_socket().unwrap();
        assert!(listener.watch_fd().is_some());
        let path = dir.join("watch0.sock");
        assert!(!listener.socket_removed(), "nothing happened yet");

        // An attribute change (`IN_ATTRIB`) leaves the socket where it was.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(!listener.socket_removed(), "chmod is not a deletion");

        // Deleted: gone.
        std::fs::remove_file(&path).unwrap();
        assert!(listener.socket_removed(), "the socket was deleted");
        drop(listener);

        // Deleted and replaced by another file: not ours any more, so it is
        // gone for us, and closing the listener must leave the new file alone.
        let mut listener = UapiListener::bind("watch0", &dir).unwrap();
        listener.watch_socket().unwrap();
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"").unwrap();
        assert!(listener.socket_removed(), "another file at the path");
        drop(listener);
        assert!(
            path.exists(),
            "closing unlinked a file that was not its socket"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_closes_the_device_when_the_uapi_socket_is_deleted() {
        // Go watches the socket path and shuts the device down once it is
        // deleted (`ipc/uapi_linux.go:75-113`). Ours kept running with no way
        // to reach it (row 5).
        let dir = temp_dir("deleted");
        let _ = std::fs::remove_dir_all(&dir);
        let mut listener = UapiListener::bind("del0", &dir).unwrap();
        listener.watch_socket().unwrap();
        let path = dir.join("del0.sock");
        let mut device = device();
        device.set_uapi_listener(listener);

        let (alive, closed) = run_with_client(&mut device, &path, |path| {
            let mut client = UnixStream::connect(path).unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            // An attribute change alone keeps the device running.
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
            thread::sleep(Duration::from_millis(50));
            client.write_all(b"get=1\n\n").unwrap();
            let alive = read_reply(&mut client).ends_with("errno=0\n\n");

            // Deleting the socket closes the device, and with it every
            // connection. If it does not, the read times out and the guard
            // closes the device instead.
            std::fs::remove_file(path).unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let closed = matches!(client.read(&mut [0u8; 1]), Ok(0));
            (alive, closed)
        });
        assert!(alive, "an attribute change closed the device");
        assert!(closed, "deleting the socket did not close the device");
        assert!(device.is_closed());
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn obf_chain_rejects_bad_builder_arguments() {
        let mut device = device();
        // Values that Go's `newObfChain` builders reject (`obf_*.go`):
        // `<b zz>`/`<b 0xzz>` bad hex, `<b>`/`<r>`/`<dz>` empty arg,
        // `<b abc>` odd hex, `<r abc>`/`<rc abc>`/`<rd abc>`/`<dz abc>`
        // non-numeric, `<x 1>` unknown tag, `<missing` unterminated, `<>` empty.
        // Beyond Go (R2): a negative or oversized length, which Go accepts and
        // then crashes on (or allocates for) at the first initiation.
        for spec in [
            "<b zz>",
            "<b 0xzz>",
            "<b 0Xab>",
            "<b>",
            "<b abc>",
            "<r>",
            "<r abc>",
            "<rc abc>",
            "<rd abc>",
            "<dz abc>",
            "<r 99999999999999999999>",
            "<x 1>",
            "<missing",
            "<>",
            "<r -5>",
            "<rc -1>",
            "<rd -1>",
            "<dz -1>",
            "<r -5><r 10>",
            "<r 65508>",
            "<r 1000000000>",
            "<r 40000><r 40000>",
        ] {
            let err = device.ipc_set(&body(&[&format!("i1={spec}")])).unwrap_err();
            assert_eq!(
                err.code(),
                IpcError::INVALID,
                "spec {spec:?} should be rejected"
            );
        }
    }

    #[test]
    fn obf_chain_accepts_valid_builder_arguments() {
        let mut device = device();
        // Valid per tag: `b` even hex (with/without 0x), `r`/`rc`/`rd`/`dz`
        // a decimal length in Go's `Atoi` grammar within 0..=65507, `t`/`d`/`ds`
        // ignore the argument. An empty spec means "no chain" (Go `nil`).
        for spec in [
            "<b 0xab>",
            "<b ab>",
            "<b aa bb>",
            "<t>",
            "<t 1>",
            "<r 10>",
            "<r 0>",
            "<r +5>",
            "<r 65507>",
            "<rc 4>",
            "<rd 4>",
            "<d>",
            "<ds>",
            "<dz 2>",
            "",
        ] {
            device
                .ipc_set(&body(&[&format!("i1={spec}")]))
                .unwrap_or_else(|err| panic!("spec {spec:?} should be accepted: {err}"));
        }
        // The stored spec round-trips through `get`.
        device.ipc_set(&body(&["i1=<b 0xab><r 10>"])).unwrap();
        assert!(device.ipc_get().unwrap().contains("i1=<b 0xab><r 10>\n"));
    }

    #[test]
    fn allowed_ip_line_order_is_preserved() {
        let mut device = device();
        let key = public_key(7);
        let peer = format!("public_key={}", key.to_hex());

        // remove-then-add: the remove is a no-op (absent), then the add lands.
        device
            .ipc_set(&body(&[
                &peer,
                "allowed_ip=-10.0.0.0/8",
                "allowed_ip=10.0.0.0/8",
            ]))
            .unwrap();
        assert!(device
            .ipc_get()
            .unwrap()
            .contains("allowed_ip=10.0.0.0/8\n"));

        // add-then-replace: the replace clears the earlier add.
        device
            .ipc_set(&body(&[
                &peer,
                "allowed_ip=198.51.100.0/24",
                "replace_allowed_ips=true",
            ]))
            .unwrap();
        assert!(!device
            .ipc_get()
            .unwrap()
            .contains("allowed_ip=198.51.100.0/24\n"));

        // replace-then-add: the add lands after the clear.
        device
            .ipc_set(&body(&[
                &peer,
                "replace_allowed_ips=true",
                "allowed_ip=10.0.0.0/8",
            ]))
            .unwrap();
        assert!(device
            .ipc_get()
            .unwrap()
            .contains("allowed_ip=10.0.0.0/8\n"));
    }

    #[test]
    fn update_only_sees_peer_created_earlier_in_same_request() {
        let mut device = device();
        let key = public_key(7);
        let peer = format!("public_key={}", key.to_hex());
        device
            .ipc_set(&body(&[
                "replace_peers=true",
                &peer,
                "endpoint=1.2.3.4:5",
                &peer,
                "update_only=true",
                "endpoint=5.6.7.8:9",
                "persistent_keepalive_interval=25",
            ]))
            .unwrap();

        let entry = device
            .lookup_peer(&key)
            .expect("peer created earlier must be seen by the update_only block");
        assert_eq!(
            entry.endpoint().unwrap().to_socket_addr().to_string(),
            "5.6.7.8:9"
        );
        assert_eq!(
            entry.persistent_keepalive_interval(),
            UintRange::from_u32(25, 25)
        );
    }

    #[test]
    fn dummy_peer_check_uses_private_key_applied_in_same_request() {
        let mut device = device();
        let private = PrivateKey::from_bytes([9u8; 32]);
        let public = private.public_key();
        device
            .ipc_set(&body(&[
                &format!("private_key={}", private.to_hex()),
                &format!("public_key={}", public.to_hex()),
                "endpoint=1.2.3.4:5",
            ]))
            .unwrap();

        // The block matches the device's own (new) public key, so Go treats it
        // as a dummy and adds no peer.
        assert!(device.lookup_peer(&public).is_none());
        assert_eq!(device.device_public_key(), public);
    }

    #[test]
    fn accept_cap_drains_backlog_and_closes_excess() {
        let dir = temp_dir("cap");
        let _ = std::fs::remove_dir_all(&dir);
        let mut device = device();
        device.bind_uapi("cap0", &dir).unwrap();
        let path = dir.join("cap0.sock");
        // A small limit stands in for the real one of thousands.
        const LIMIT: usize = 8;
        device.uapi_listener.as_mut().unwrap().max_clients = LIMIT;

        let mut clients = Vec::new();
        for _ in 0..(LIMIT + 5) {
            clients.push(UnixStream::connect(&path).unwrap());
        }
        device.accept_uapi_clients();
        assert_eq!(device.uapi_clients.len(), LIMIT);

        // The backlog is fully drained (no permanently-readable listener).
        match device.uapi_listener.as_ref().unwrap().accept() {
            Err(err) => assert_eq!(err.kind(), io::ErrorKind::WouldBlock),
            Ok(_) => panic!("backlog not drained"),
        }

        // Excess connections were closed server-side: their reads return EOF,
        // while the kept clients simply have nothing to read.
        let mut eofs = 0;
        for client in clients.iter_mut() {
            client.set_nonblocking(true).unwrap();
            let mut byte = [0u8; 1];
            match client.read(&mut byte) {
                Ok(0) => eofs += 1,
                Ok(_) => {}
                Err(err) => {
                    assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
                }
            }
        }
        assert_eq!(eofs, 5, "excess connections should be closed");

        drop(clients);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // The full limit is well over 1024, checked when the tests compile.
    const _: () = assert!(MAX_UAPI_CLIENTS >= 1024);

    #[test]
    fn client_limit_follows_the_open_file_limit() {
        // With descriptors to spare, the full limit.
        assert_eq!(uapi_client_limit(u64::MAX), MAX_UAPI_CLIENTS);
        assert_eq!(uapi_client_limit(1 << 20), MAX_UAPI_CLIENTS);
        // A soft limit of 1024 that cannot be raised leaves room for the rest
        // of the process.
        assert_eq!(uapi_client_limit(1024), 1024 - RESERVED_FDS as usize);
        // Low RLIMIT_NOFILE subtracts RESERVED_FDS and floors at 1 (does not exceed soft_limit).
        assert_eq!(uapi_client_limit(100), 100 - RESERVED_FDS as usize);
        assert_eq!(uapi_client_limit(RESERVED_FDS), 1);
        assert_eq!(uapi_client_limit(0), 1);
    }

    #[test]
    fn uapi_rejects_jmin_greater_than_jmax_and_preserves_state() {
        let mut device = device();

        // Even with jc=0 (default), jmin > jmax must be rejected and leave state untouched.
        let err = device.ipc_set(&body(&["jmin=100", "jmax=50"])).unwrap_err();
        assert_eq!(err.code(), IpcError::INVALID);
        assert_eq!(
            (
                device.params().jc,
                device.params().jmin,
                device.params().jmax
            ),
            (0, 0, 0)
        );

        // Configure valid baseline jc=2 jmin=10 jmax=100.
        device
            .ipc_set(&body(&["jc=2", "jmin=10", "jmax=100"]))
            .unwrap();
        assert_eq!(
            (
                device.params().jc,
                device.params().jmin,
                device.params().jmax
            ),
            (2, 10, 100)
        );

        // Raising jmin alone above stored jmax fails and preserves prior jc/jmin/jmax.
        let err = device.ipc_set(&body(&["jmin=150"])).unwrap_err();
        assert_eq!(err.code(), IpcError::INVALID);
        assert_eq!(
            (
                device.params().jc,
                device.params().jmin,
                device.params().jmax
            ),
            (2, 10, 100)
        );

        // Invalid pair (with jc unchanged) fails and preserves prior jc/jmin/jmax.
        let err = device
            .ipc_set(&body(&["jc=4", "jmin=100", "jmax=50"]))
            .unwrap_err();
        assert_eq!(err.code(), IpcError::INVALID);
        assert_eq!(
            (
                device.params().jc,
                device.params().jmin,
                device.params().jmax
            ),
            (2, 10, 100)
        );

        // Raising both bounds at once above stored jmax=100 succeeds.
        device.ipc_set(&body(&["jmin=500", "jmax=1000"])).unwrap();
        assert_eq!(
            (
                device.params().jc,
                device.params().jmin,
                device.params().jmax
            ),
            (2, 500, 1000)
        );

        // jmin == jmax stays legal.
        device.ipc_set(&body(&["jmin=1000"])).unwrap();
        assert_eq!(
            (
                device.params().jc,
                device.params().jmin,
                device.params().jmax
            ),
            (2, 1000, 1000)
        );

        // Disabling jc=0 with jmin > jmax is also rejected and preserves state.
        let err = device
            .ipc_set(&body(&["jc=0", "jmin=200", "jmax=100"]))
            .unwrap_err();
        assert_eq!(err.code(), IpcError::INVALID);
        assert_eq!(
            (
                device.params().jc,
                device.params().jmin,
                device.params().jmax
            ),
            (2, 1000, 1000)
        );

        // Disabling jc=0 with jmin == jmax succeeds.
        device
            .ipc_set(&body(&["jc=0", "jmin=200", "jmax=200"]))
            .unwrap();
        assert_eq!(
            (
                device.params().jc,
                device.params().jmin,
                device.params().jmax
            ),
            (0, 200, 200)
        );
    }

    #[test]
    fn uapi_header_protection_padding_error_names_exact_s_param() {
        let mut device = device();
        let err = device
            .ipc_set(&body(&[
                &format!("header_protection_key={HEADER_KEY_HEX}"),
                "s1=24",
                "s2=24",
                "s3=4",
                "s4=24",
            ]))
            .unwrap_err();
        assert_eq!(err.code(), IpcError::INVALID);
        let msg = err.to_string();
        assert!(msg.contains("S3"), "expected S3 in error, got: {msg}");
        assert!(
            msg.contains("at least 12"),
            "expected 'at least 12' in error, got: {msg}"
        );
        assert!(
            msg.contains("got 4"),
            "expected 'got 4' in error, got: {msg}"
        );

        for (idx, lines) in [
            ("S1", ["s1=1", "s2=24", "s3=24", "s4=24"]),
            ("S2", ["s1=24", "s2=2", "s3=24", "s4=24"]),
            ("S3", ["s1=24", "s2=24", "s3=3", "s4=24"]),
            ("S4", ["s1=24", "s2=24", "s3=24", "s4=11"]),
        ] {
            let mut d = self::device();
            let key_line = format!("header_protection_key={HEADER_KEY_HEX}");
            let req = body(&[&key_line, lines[0], lines[1], lines[2], lines[3]]);
            let msg = d.ipc_set(&req).unwrap_err().to_string();
            assert!(msg.contains(idx), "expected {idx} in error, got: {msg}");
        }
    }

    #[test]
    fn uapi_listener_bind_rejects_interior_nul() {
        let dir = temp_dir("nul-iface");
        let _ = std::fs::remove_dir_all(&dir);
        let err = match UapiListener::bind("awg\0bad", &dir) {
            Err(err) => err,
            Ok(_) => panic!("expected invalid interface error for NUL byte"),
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn uapi_conn_does_not_read_or_parse_after_closed_or_close_on_drain() {
        use std::io::Write;
        let dir = temp_dir("close-drain");
        let _ = std::fs::remove_dir_all(&dir);
        let mut device = device();
        device.bind_uapi("awgdrain", &dir).unwrap();
        let mut client = UnixStream::connect(dir.join("awgdrain.sock")).unwrap();
        let conn = device.uapi_listener.as_ref().unwrap().accept().unwrap();
        let fd = conn.fd();
        device.uapi_clients.insert(fd, conn);

        // 1. Send an invalid op followed by a valid get=1, then send another get=1.
        client.write_all(b"bogus=1\nget=1\n\n").unwrap();
        device.service_uapi_client(fd);
        let _ = client.write_all(b"get=1\n\n");
        if device.uapi_clients.contains_key(&fd) {
            device.service_uapi_client(fd);
        }
        client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let mut buf = [0u8; 64];
        // Must have closed without executing the subsequent get=1.
        let n = client.read(&mut buf).unwrap_or(0);
        assert_eq!(n, 0, "got unexpected reply: {:?}", &buf[..n]);
        assert!(!device.uapi_clients.contains_key(&fd));

        // 2. Directly verify read_available + parse_requests ignore data once closed.
        let mut conn = test_conn();
        conn.closed = true;
        conn.in_buf.extend_from_slice(b"get=1\n\n");
        assert!(conn.parse_requests().is_empty());

        let mut conn2 = test_conn();
        conn2.close_on_drain = true;
        conn2.in_buf.extend_from_slice(b"get=1\n\n");
        assert!(conn2.parse_requests().is_empty());

        drop(client);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn uapi_conn_caps_out_buf_at_max_uapi_request() {
        let mut conn = test_conn();
        let big = vec![b'a'; (MAX_UAPI_REQUEST / 2) + 16];
        conn.push_response(&big);
        assert!(!conn.is_closed());
        conn.push_response(&big);
        assert!(
            conn.is_closed(),
            "out_buf must be capped at MAX_UAPI_REQUEST"
        );
    }

    #[test]
    fn uapi_conn_processes_over_64_pipelined_requests_without_stalling() {
        const TOTAL: usize = MAX_UAPI_REQUESTS_PER_WAKE * 2 + 17;
        let dir = temp_dir("pipelined-cap");
        let _ = std::fs::remove_dir_all(&dir);
        let mut device = device();
        device.bind_uapi("pipe0", &dir).unwrap();
        let path = dir.join("pipe0.sock");

        let count = run_with_client(&mut device, &path, |path| {
            let mut client = UnixStream::connect(path).unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let batch = b"get=1\n\n".repeat(TOTAL);
            client.write_all(&batch).unwrap();
            client.shutdown(std::net::Shutdown::Write).unwrap();

            let mut all = String::new();
            client.read_to_string(&mut all).unwrap();
            all.matches("errno=0\n\n").count()
        });
        assert_eq!(count, TOTAL);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn full_unix_backlog_is_live_but_cannot_serve_a_readiness_request() {
        use std::os::fd::AsRawFd;
        let dir = temp_dir("full-backlog");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("live.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        // SAFETY: the listener owns an open Unix socket. A zero backlog on
        // Linux admits a single pending connection before returning EAGAIN.
        assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 0) }, 0);
        let _pending = connect_unix_nonblocking(&path).unwrap();
        let err = connect_unix_nonblocking(&path).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        assert!(probe_unix(&path).is_ok());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn probe_unix_distinguishes_live_unaccepted_listener_from_stale_socket() {
        let dir = temp_dir("probe");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let live_path = dir.join("live.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&live_path).unwrap();
        assert!(probe_unix(&live_path).is_ok());

        let stale_path = dir.join("stale.sock");
        let stale = std::os::unix::net::UnixListener::bind(&stale_path).unwrap();
        drop(stale);
        assert!(probe_unix(&stale_path).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ipc_set_failed_listen_port_leaves_live_port_and_device_state_unchanged() {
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

        let (bind, initial_port) = crate::conn::UdpBind::open(0).unwrap();
        assert_ne!(initial_port, occupied_port);
        let mut dev = Device::new(None, Some(bind), Logger::new());
        dev.up().unwrap();
        let initial_key = dev.device_public_key();

        let err = dev
            .ipc_set(&format!(
                "listen_port={occupied_port}\nprivate_key={}\n\n",
                "11".repeat(32)
            ))
            .unwrap_err();
        assert_eq!(err.code, IpcError::PORT_IN_USE);
        assert_eq!(dev.ipc_listen_port(), initial_port);
        assert_eq!(dev.device_public_key(), initial_key);
        drop((s6, s4));
    }

    #[test]
    fn malformed_uapi_errors_and_logs_never_leak_secret_material() {
        const SENTINEL: &str = "SYNTHETIC_SECRET_MARKER_9F3A7C";
        const SENTINEL_B64: &str = "U1lOVEhFVElDX1NFQ1JFVF9NQVJLRVJfOUYzQTdD123=";

        let logger = Logger::with_level(LogLevel::Error, "(redact) ");
        let mut dev = Device::new(None, None, logger);

        let peer_prefix = format!("public_key={PUBLIC_HEX}");
        let cases: Vec<(i64, String)> = vec![
            (
                IpcError::PROTOCOL,
                body(&[&format!("private_key {SENTINEL}")]),
            ),
            (IpcError::INVALID, body(&[SENTINEL_B64])),
            (
                IpcError::INVALID,
                body(&[&peer_prefix, &format!("{SENTINEL}=1")]),
            ),
            (
                IpcError::INVALID,
                body(&[&format!("listen_port=51820private_key={SENTINEL}")]),
            ),
            (IpcError::INVALID, body(&[&format!("i1=<x {SENTINEL}>")])),
            (
                IpcError::INVALID,
                body(&[&peer_prefix, &format!("endpoint={SENTINEL}")]),
            ),
            (
                IpcError::INVALID,
                body(&[&peer_prefix, &format!("allowed_ip={SENTINEL}")]),
            ),
        ];

        for (expected_code, req) in cases {
            let mut captured_err = None;
            let lines = log_capture::capture(|| {
                captured_err = Some(dev.ipc_set(&req).unwrap_err());
            });
            let err = captured_err.unwrap();
            assert_eq!(err.code(), expected_code);
            let msg = err.to_string();
            assert!(
                !msg.contains(SENTINEL) && !msg.contains("U1lOVEhFVElDX1NFQ1JFVA"),
                "error leaked secret: {msg}"
            );
            for (_, line) in &lines {
                assert!(
                    !line.contains(SENTINEL) && !line.contains("U1lOVEhFVElDX1NFQ1JFVA"),
                    "log leaked secret: {line}"
                );
            }
        }

        // Piping a config line directly to the UAPI socket as an unknown operation
        // must never log the raw header line.
        let dir = temp_dir("redact-op");
        let _ = std::fs::remove_dir_all(&dir);
        dev.bind_uapi("redact0", &dir).unwrap();
        let mut client = UnixStream::connect(dir.join("redact0.sock")).unwrap();
        let conn = dev.uapi_listener.as_ref().unwrap().accept().unwrap();
        let fd = conn.fd();
        dev.uapi_clients.insert(fd, conn);
        let lines = log_capture::capture(|| {
            client
                .write_all(format!("private_key={SENTINEL}\n").as_bytes())
                .unwrap();
            dev.service_uapi_client(fd);
        });
        assert_eq!(
            lines,
            [(LogLevel::Error, "invalid UAPI operation".to_string())]
        );
        for (_, line) in &lines {
            assert!(!line.contains(SENTINEL), "op log leaked secret: {line}");
        }
        drop(client);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn uapi_listener_bind_refuses_to_unlink_regular_file_symlink_or_unprobeable_socket() {
        let dir = temp_dir("bind-safe");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(&dir)
            .unwrap();

        // 1. Regular file at <dir>/<iface>.sock must NEVER be unlinked.
        let regular_path = dir.join("reg0.sock");
        std::fs::write(&regular_path, b"keep-me").unwrap();
        let err = UapiListener::bind("reg0", &dir).err().expect("must fail");
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
        assert_eq!(std::fs::read(&regular_path).unwrap(), b"keep-me");

        // 2. Symlink pointing at a stale socket must NEVER be unlinked.
        let target = dir.join("stale-target.sock");
        {
            let _stale = std::os::unix::net::UnixListener::bind(&target).unwrap();
        }
        let link_path = dir.join("sym0.sock");
        std::os::unix::fs::symlink(&target, &link_path).unwrap();
        let err = UapiListener::bind("sym0", &dir).err().expect("must fail");
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
        assert!(
            std::fs::symlink_metadata(&link_path)
                .unwrap()
                .file_type()
                .is_symlink(),
            "symlink must remain untouched"
        );

        // 3. Socket that fails probe with EACCES (e.g. another user's live socket)
        // must NOT be unlinked. (Root bypasses mode 0000 permissions.)
        // SAFETY: plain syscall with no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            let eacces_path = dir.join("eacces0.sock");
            let _live = std::os::unix::net::UnixListener::bind(&eacces_path).unwrap();
            std::fs::set_permissions(&eacces_path, std::fs::Permissions::from_mode(0o000)).unwrap();
            let err = UapiListener::bind("eacces0", &dir)
                .err()
                .expect("must fail");
            assert_eq!(err.raw_os_error(), Some(libc::EACCES));
            assert!(
                std::fs::symlink_metadata(&eacces_path).is_ok(),
                "unprobeable socket must not be unlinked"
            );
            let _ = std::fs::set_permissions(&eacces_path, std::fs::Permissions::from_mode(0o600));
            drop(_live);
        }

        // 4. Genuine stale socket (ECONNREFUSED) IS cleaned up and replaced.
        let stale_path = dir.join("stale0.sock");
        {
            let _stale = std::os::unix::net::UnixListener::bind(&stale_path).unwrap();
        }
        let bound = UapiListener::bind("stale0", &dir).unwrap();
        assert!(probe_unix(&stale_path).is_ok());
        drop(bound);
        assert!(!stale_path.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn uapi_listener_drop_verifies_identity_even_without_watch_socket() {
        let dir = temp_dir("drop-nowatch");
        let _ = std::fs::remove_dir_all(&dir);

        // Without calling `watch_socket()` (simulating ENOSPC watch failure),
        // replacing the path with a new socket or regular file must prevent
        // Drop from unlinking the replacement.
        let listener = UapiListener::bind("nw0", &dir).unwrap();
        let path = dir.join("nw0.sock");
        std::fs::remove_file(&path).unwrap();
        let replacement = UapiListener::bind("nw0", &dir).unwrap();

        drop(listener);
        assert!(
            std::fs::symlink_metadata(&path).is_ok(),
            "old listener Drop must not unlink replacement daemon's socket"
        );
        assert!(probe_unix(&path).is_ok());

        drop(replacement);
        assert!(
            !path.exists(),
            "replacement listener Drop should unlink its own socket"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn uapi_listener_watch_socket_rejects_symlink_replacement() {
        let dir = temp_dir("watch-sym");
        let _ = std::fs::remove_dir_all(&dir);
        let mut listener = UapiListener::bind("ws0", &dir).unwrap();
        let path = dir.join("ws0.sock");
        let decoy = dir.join("decoy.sock");
        let _decoy_listener = std::os::unix::net::UnixListener::bind(&decoy).unwrap();

        // Replace our socket with a symlink to decoy before `watch_socket()` runs.
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&decoy, &path).unwrap();
        let err = listener.watch_socket().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);

        drop(listener);
        assert!(
            std::fs::symlink_metadata(&path).is_ok(),
            "Drop must not remove symlink replacement"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn uapi_listener_from_fd_sets_cloexec_and_nonblocking_and_guards_drop() {
        use std::os::fd::IntoRawFd;

        let dir = temp_dir("from-fd-cloexec");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("fd0.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let fd = listener.into_raw_fd();
        // Clear FD_CLOEXEC explicitly to simulate a supervisor-inherited fd.
        // SAFETY: `fd` is open.
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_SETFD, 0) }, 0);

        let uapi = UapiListener::from_fd(fd, path.clone()).unwrap();
        // SAFETY: `uapi.fd()` is open.
        let fd_flags = unsafe { libc::fcntl(uapi.fd(), libc::F_GETFD) };
        let fl_flags = unsafe { libc::fcntl(uapi.fd(), libc::F_GETFL) };
        assert_ne!(fd_flags & libc::FD_CLOEXEC, 0, "FD_CLOEXEC must be set");
        assert_ne!(fl_flags & libc::O_NONBLOCK, 0, "O_NONBLOCK must be set");

        // Replacing the path before Drop must prevent unlinking the replacement.
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"new-owner").unwrap();
        drop(uapi);
        assert_eq!(std::fs::read(&path).unwrap(), b"new-owner");

        assert!(UapiListener::from_fd(-1, path).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ipc_set_is_atomic_on_too_many_peers_and_closed_device() {
        let (bind, initial_port) = crate::conn::UdpBind::open(0).unwrap();
        let mut dev = Device::new(None, Some(bind), Logger::new());
        dev.set_max_peers(2);
        dev.up().unwrap();

        let p1 = public_key(1);
        let p2 = public_key(2);
        let p3 = public_key(3);
        dev.new_peer(p1).unwrap();
        let initial_key = dev.device_public_key();

        // 1. Direct overflow past max_peers must fail BEFORE rebinding port,
        // changing private_key, replacing peers, or mutating AWG params.
        let err = dev
            .ipc_set(&body(&[
                &format!("private_key={PRIVATE_HEX}"),
                "listen_port=0",
                "s1=16",
                &format!("public_key={}", p2.to_hex()),
                &format!("public_key={}", p3.to_hex()),
            ]))
            .unwrap_err();
        assert_eq!(err.code(), IpcError::INVALID);
        assert_eq!(dev.ipc_listen_port(), initial_port);
        assert_eq!(dev.device_public_key(), initial_key);
        assert_eq!(dev.params().s1, 0);
        assert_eq!(dev.peer_count(), 1);
        assert!(dev.lookup_peer(&p1).is_some());
        assert!(dev.lookup_peer(&p2).is_none());

        // 2. Peak count exceeding max_peers even if a later block removes p1
        // must also fail atomically without touching device state.
        let err = dev
            .ipc_set(&body(&[
                "s1=24",
                &format!("public_key={}", p2.to_hex()),
                &format!("public_key={}", p3.to_hex()),
                &format!("public_key={}", p1.to_hex()),
                "remove=true",
            ]))
            .unwrap_err();
        assert_eq!(err.code(), IpcError::INVALID);
        assert_eq!(dev.params().s1, 0);
        assert_eq!(dev.peer_count(), 1);
        assert!(dev.lookup_peer(&p1).is_some());

        // 3. Removing p1 BEFORE adding p2 and p3 stays within max_peers=2 and succeeds.
        dev.ipc_set(&body(&[
            &format!("public_key={}", p1.to_hex()),
            "remove=true",
            &format!("public_key={}", p2.to_hex()),
            &format!("public_key={}", p3.to_hex()),
        ]))
        .unwrap();
        assert_eq!(dev.peer_count(), 2);
        assert!(dev.lookup_peer(&p1).is_none());
        assert!(dev.lookup_peer(&p2).is_some());
        assert!(dev.lookup_peer(&p3).is_some());

        // 4. Closed device rejects ipc_set atomically without mutating state.
        dev.close();
        let closed_key = dev.device_public_key();
        let err = dev
            .ipc_set(&body(&[
                &format!("private_key={PRIVATE_HEX}"),
                "s1=32",
                &format!("public_key={}", p1.to_hex()),
            ]))
            .unwrap_err();
        assert_eq!(err.code(), IpcError::INVALID);
        assert_eq!(dev.device_public_key(), closed_key);
        assert_eq!(dev.params().s1, 0);
        assert_eq!(dev.peer_count(), 0);
    }

    #[test]
    fn ipc_set_with_scoped_link_local_ipv6_round_trips_through_ipc_get() {
        let mut dev = device();
        dev.ipc_set(&body(&[
            &format!("public_key={PUBLIC_HEX}"),
            "endpoint=[fe80::1%3]:51820",
        ]))
        .unwrap();
        let got = dev.ipc_get().unwrap();
        assert!(
            got.contains("endpoint=[fe80::1%3]:51820\n"),
            "ipc_get output missing scoped endpoint:\n{got}"
        );

        // Feed the exact emitted endpoint back into `ipc_set`.
        let mut dev2 = device();
        let endpoint_line = got
            .lines()
            .find(|line| line.starts_with("endpoint="))
            .expect("endpoint line");
        dev2.ipc_set(&body(&[&format!("public_key={PUBLIC_HEX}"), endpoint_line]))
            .unwrap();
        assert_eq!(
            dev2.lookup_peer(&PublicKey::from_hex(PUBLIC_HEX).unwrap())
                .unwrap()
                .endpoint()
                .unwrap()
                .to_string(),
            "[fe80::1%3]:51820"
        );
    }

    #[test]
    fn uapi_set_rejects_invalid_utf8_in_single_and_pipelined_requests() {
        let dir = temp_dir("utf8");
        let _ = std::fs::remove_dir_all(&dir);
        let mut dev = device();
        dev.bind_uapi("utf80", &dir).unwrap();
        let mut client = UnixStream::connect(dir.join("utf80.sock")).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let conn = dev.uapi_listener.as_ref().unwrap().accept().unwrap();
        let fd = conn.fd();
        dev.uapi_clients.insert(fd, conn);

        // 1. Single-request path (`start == 0 && end == in_buf.len()`).
        client.write_all(b"set=1\ni1=<r 4>\xff\n\n").unwrap();
        dev.service_uapi_client(fd);
        assert_eq!(read_reply(&mut client), "errno=-22\n\n");
        assert!(dev.params().ipackets[0].is_none());

        // 2. Pipelined multi-request path followed by a valid `get=1`.
        client
            .write_all(b"set=1\ni1=<r 4>\xfe\x80\n\nget=1\n\n")
            .unwrap();
        dev.service_uapi_client(fd);
        let pipelined = read_reply(&mut client);
        assert!(
            pipelined.starts_with("errno=-22\n\n") && pipelined.ends_with("errno=0\n\n"),
            "unexpected pipelined replies: {pipelined:?}"
        );
        assert!(dev.params().ipackets[0].is_none());

        drop(client);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn uapi_aggregate_buffer_cap_and_epipe_flush_are_enforced() {
        let dir = temp_dir("agg-cap");
        let _ = std::fs::remove_dir_all(&dir);
        let mut dev = device();
        dev.uapi_max_total_bytes = 8192;
        dev.bind_uapi("agg0", &dir).unwrap();
        let path = dir.join("agg0.sock");

        let mut c1 = UnixStream::connect(&path).unwrap();
        dev.accept_uapi_clients();
        assert_eq!(dev.uapi_clients.len(), 1);
        let fd1 = *dev.uapi_clients.keys().next().unwrap();

        let mut c2 = UnixStream::connect(&path).unwrap();
        dev.accept_uapi_clients();
        assert_eq!(dev.uapi_clients.len(), 2);
        let fd2 = *dev.uapi_clients.keys().find(|&&fd| fd != fd1).unwrap();

        // Client 1 holds an incomplete 5 KiB `set=1` request (under the 8 KiB cap).
        let chunk = vec![b'a'; 5000];
        c1.write_all(b"set=1\n").unwrap();
        c1.write_all(&chunk).unwrap();
        dev.service_uapi_client(fd1);
        assert!(
            dev.uapi_clients.contains_key(&fd1),
            "client 1 under aggregate cap should remain open"
        );
        assert!(dev.uapi_buffered_bytes >= 5000);

        // Client 2 sends 5 KiB, pushing aggregate buffered bytes over 8 KiB -> closed!
        c2.write_all(b"set=1\n").unwrap();
        c2.write_all(&chunk).unwrap();
        dev.service_uapi_client(fd2);
        assert!(
            !dev.uapi_clients.contains_key(&fd2),
            "client exceeding aggregate buffer cap must be closed"
        );
        assert!(dev.uapi_buffered_bytes <= dev.uapi_max_total_bytes);

        // `flush` against a closed peer must close cleanly via MSG_NOSIGNAL (no SIGPIPE).
        use std::os::fd::IntoRawFd;
        let (ours, theirs) = UnixStream::pair().unwrap();
        ours.set_nonblocking(true).unwrap();
        drop(theirs);
        let mut conn = UapiConn::new(ours.into_raw_fd());
        conn.push_response(b"errno=0\n\n");
        conn.flush();
        assert!(conn.is_closed());

        drop((c1, c2));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn uapi_idle_timeout_and_emfile_backoff_work_without_spin_or_permanent_pause() {
        let dir = temp_dir("idle-emfile");
        let _ = std::fs::remove_dir_all(&dir);
        let mut dev = device();
        dev.uapi_idle_timeout = Duration::from_millis(80);
        dev.bind_uapi("idle0", &dir).unwrap();
        let path = dir.join("idle0.sock");

        // 1. EMFILE with 0 active clients still pauses listener and arms backoff deadline.
        let listener_fd = dev.uapi_listener.as_ref().unwrap().fd();
        let t0 = Instant::now();
        dev.pause_uapi_accept(&io::Error::from_raw_os_error(libc::EMFILE), listener_fd, t0);
        assert!(dev.uapi_accept_retry_at.is_some());
        assert_eq!(
            dev.next_uapi_deadline(),
            Some(t0 + UAPI_ACCEPT_RETRY_BACKOFF)
        );
        // Backoff elapsing resumes accept even with no clients closing.
        dev.resume_uapi_accept_if_due(t0 + UAPI_ACCEPT_RETRY_BACKOFF);
        assert!(dev.uapi_accept_retry_at.is_none());

        // 2. Idle client is automatically reaped in `Device::run`.
        let reaped = run_with_client(&mut dev, &path, |path| {
            let mut idle = UnixStream::connect(path).unwrap();
            idle.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut buf = [0u8; 1];
            matches!(idle.read(&mut buf), Ok(0))
        });
        assert!(reaped, "idle UAPI client must be closed after idle timeout");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ipc_set_publishes_updated_snapshot_after_rebind_and_peer_commit() {
        let (bind, initial_port) = crate::conn::UdpBind::open(0).unwrap();
        let mut dev = Device::new(None, Some(bind), Logger::new());
        dev.set_workers(2);
        dev.up().unwrap();
        dev.publish_snapshot();
        let peer_key = PublicKey::from_hex(PUBLIC_HEX).unwrap();
        let before = dev.snapshot();
        assert_eq!(before.params().s1, 0);
        assert!(before.peer(&peer_key).is_none());

        dev.ipc_set(&body(&[
            "listen_port=0",
            &format!("private_key={PRIVATE_HEX}"),
            "s1=24",
            &format!("public_key={PUBLIC_HEX}"),
        ]))
        .unwrap();
        assert_ne!(dev.ipc_listen_port(), 0);
        let _ = initial_port;
        let published = dev
            .published_snapshot()
            .expect("snapshot must be published");
        assert_eq!(published.params().s1, 24);
        assert!(published.peer(&peer_key).is_some());
    }

    #[test]
    fn ipc_set_rejects_zero_lower_bound_ranges_and_signed_plus_ranges() {
        let mut dev = Device::new(None, None, Logger::new());
        for line in [
            "rekey_after_time=0-5",
            "rekey_timeout=0-5",
            "reject_after_time=0-10",
            "keepalive_timeout=0-1",
            "max_handshake_attempts=0-3",
            "content_padding_addition=10-+200",
            "h1=+1",
        ] {
            let err = dev.ipc_set(&format!("{line}\n\n")).unwrap_err();
            assert_eq!(err.code(), IpcError::INVALID, "{line} should fail EINVAL");
        }

        let bad_keepalive =
            format!("public_key={PUBLIC_HEX}\npersistent_keepalive_interval=0-1\n\n");
        let err = dev.ipc_set(&bad_keepalive).unwrap_err();
        assert_eq!(err.code(), IpcError::INVALID);
        assert!(dev
            .lookup_peer(&PublicKey::from_hex(PUBLIC_HEX).unwrap())
            .is_none());

        // `0` (disable) and `1-5` remain valid for persistent_keepalive_interval.
        let ok_keepalive =
            format!("public_key={PUBLIC_HEX}\npersistent_keepalive_interval=1-5\n\n");
        dev.ipc_set(&ok_keepalive).unwrap();
        let disable_keepalive =
            format!("public_key={PUBLIC_HEX}\npersistent_keepalive_interval=0\n\n");
        dev.ipc_set(&disable_keepalive).unwrap();
    }

    #[test]
    fn stage_staged_peer_and_uapi_conn_redact_debug_and_wipe_buffers() {
        let priv_key = PrivateKey::from_bytes([0x31; 32]);
        let hp_key = HeaderCipherKey::from_bytes([0x32; 32]);
        let psk = PresharedKey::from_bytes([0x33; 32]);

        let mut peer = StagedPeer::default();
        peer.preshared_key = Some(psk);
        let peer_dbg = format!("{peer:?}");
        assert!(!peer_dbg.contains(&psk.to_hex()));
        assert!(peer_dbg.contains("<redacted>"));

        let mut stage = Stage::default();
        stage.private_key = Some(priv_key);
        stage.header_protection_key = Some(hp_key);
        stage.peers.push(peer);
        let stage_dbg = format!("{stage:?}");
        assert!(!stage_dbg.contains(&priv_key.to_hex()));
        assert!(!stage_dbg.contains(&hp_key.to_hex()));
        assert!(stage_dbg.contains("<redacted>"));

        const SENTINEL: &[u8] = b"SYNTHETIC_UAPI_CONN_SECRET_88F1";
        let mut conn = test_conn();
        conn.in_buf.extend_from_slice(SENTINEL);
        conn.out_buf.extend_from_slice(SENTINEL);
        let conn_dbg = format!("{conn:?}");
        assert!(!conn_dbg.contains("SYNTHETIC_UAPI_CONN_SECRET_88F1"));

        conn.close_and_clear();
        assert!(conn.in_buf.is_empty());
        assert!(conn.out_buf.is_empty());
        assert!(conn.is_closed());
    }

    #[test]
    fn uapi_listener_from_fd_rejects_non_socket_fds_with_enotsock() {
        let dir = temp_dir("from-fd-enotsock");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("bad.sock");

        // 1. Pipe fd must be rejected with ENOTSOCK.
        let mut fds = [-1 as libc::c_int; 2];
        // SAFETY: `fds` is a valid 2-int buffer for `pipe2`.
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        let pipe_err = UapiListener::from_fd(fds[0], path.clone())
            .err()
            .expect("pipe fd must be rejected");
        assert_eq!(
            pipe_err.raw_os_error(),
            Some(libc::ENOTSOCK),
            "pipe fd must fail with ENOTSOCK, got: {pipe_err}"
        );
        // SAFETY: both ends were opened by `pipe2` above and not taken by `from_fd`.
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }

        // 2. Regular file fd must also be rejected with ENOTSOCK.
        use std::os::fd::AsRawFd;
        let reg_path = dir.join("regular.txt");
        let file = std::fs::File::create(&reg_path).unwrap();
        let file_err = UapiListener::from_fd(file.as_raw_fd(), path)
            .err()
            .expect("regular file fd must be rejected");
        assert_eq!(
            file_err.raw_os_error(),
            Some(libc::ENOTSOCK),
            "regular file fd must fail with ENOTSOCK, got: {file_err}"
        );
        drop(file);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn uapi_listener_from_fd_requires_listening_unix_stream_socket() {
        use std::net::{TcpListener, UdpSocket};
        use std::os::fd::{AsRawFd, IntoRawFd};
        use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};

        let dir = temp_dir("from-fd-sock-kind");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("uapi.sock");

        // 1. UDP socket must be rejected (wrong domain + type + not listening).
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let err = UapiListener::from_fd(udp.as_raw_fd(), sock_path.clone())
            .err()
            .expect("UDP socket must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("AF_UNIX"), "got: {err}");
        drop(udp);

        // 2. Listening TCP socket must be rejected (wrong domain).
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let err = UapiListener::from_fd(tcp.as_raw_fd(), sock_path.clone())
            .err()
            .expect("TCP listener must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("AF_UNIX"), "got: {err}");
        drop(tcp);

        // 3. Unix datagram socket must be rejected (wrong type).
        let udgram = UnixDatagram::unbound().unwrap();
        let err = UapiListener::from_fd(udgram.as_raw_fd(), sock_path.clone())
            .err()
            .expect("Unix datagram socket must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("SOCK_STREAM"), "got: {err}");
        drop(udgram);

        // 4. Non-listening Unix stream sockets (unbound and connected) must be rejected.
        // SAFETY: valid socket(2) call; fd is closed below.
        let unbound =
            unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        assert!(unbound >= 0);
        let err = UapiListener::from_fd(unbound, sock_path.clone())
            .err()
            .expect("unbound Unix stream socket must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("listening"), "got: {err}");
        // SAFETY: `unbound` is owned by this test and not taken by `from_fd`.
        unsafe {
            libc::close(unbound);
        }

        let (stream_a, stream_b) = UnixStream::pair().unwrap();
        let err = UapiListener::from_fd(stream_a.as_raw_fd(), sock_path.clone())
            .err()
            .expect("connected non-listening Unix stream socket must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("listening"), "got: {err}");
        drop(stream_a);
        drop(stream_b);

        // 5. Valid inherited listening Unix stream socket succeeds and accepts clients.
        let listener = UnixListener::bind(&sock_path).unwrap();
        let uapi = UapiListener::from_fd(listener.into_raw_fd(), sock_path.clone())
            .expect("listening Unix stream socket must be accepted");
        let client = UnixStream::connect(&sock_path).unwrap();
        let accepted = uapi
            .accept()
            .expect("inherited UapiListener must accept client");
        drop(accepted);
        drop(client);
        drop(uapi);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn uapi_listener_from_fd_verifies_bound_socket_path() {
        use std::os::fd::{AsRawFd, IntoRawFd};
        use std::os::unix::net::{UnixListener, UnixStream};

        let dir = temp_dir("from-fd-bound-path");
        let _ = std::fs::remove_dir_all(&dir);
        let real_dir = dir.join("real");
        std::fs::create_dir_all(&real_dir).unwrap();
        let link_dir = dir.join("link");
        std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();

        let path_a = real_dir.join("a.sock");
        let path_b = real_dir.join("b.sock");
        let listener_a = UnixListener::bind(&path_a).unwrap();
        let listener_b = UnixListener::bind(&path_b).unwrap();

        // 1. Pairing listener A's fd with listener B's path must fail and leave
        //    listener B's socket file intact and reachable.
        let err = UapiListener::from_fd(listener_a.as_raw_fd(), path_b.clone())
            .err()
            .expect("mismatched listener fd and path must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("different path"), "got: {err}");
        let client_b = UnixStream::connect(&path_b)
            .expect("unrelated listener B must remain reachable after rejected from_fd");
        let (accepted_b, _) = listener_b
            .accept()
            .expect("listener B must still accept clients");
        drop(accepted_b);
        drop(client_b);
        let client_a =
            UnixStream::connect(&path_a).expect("listener A must remain untouched and reachable");
        let (accepted_a, _) = listener_a
            .accept()
            .expect("listener A must still accept clients");
        drop(accepted_a);
        drop(client_a);

        // 2. Abstract-namespace listening Unix socket must be rejected without
        //    disturbing listener B's path.
        // SAFETY: valid socket(2)/bind(2)/listen(2) for Linux abstract AF_UNIX socket.
        let abstract_fd =
            unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        assert!(abstract_fd >= 0);
        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        let abs_name = format!("amnezia-rs-test-abstract-{}", std::process::id());
        let abs_bytes = abs_name.as_bytes();
        let path_offset = std::mem::offset_of!(libc::sockaddr_un, sun_path);
        // SAFETY: leading NUL byte + ASCII name fits inside `sun_path`.
        unsafe {
            let dst = addr.sun_path.as_mut_ptr().cast::<u8>();
            *dst = 0;
            std::ptr::copy_nonoverlapping(abs_bytes.as_ptr(), dst.add(1), abs_bytes.len());
        }
        let bind_len = (path_offset + 1 + abs_bytes.len()) as libc::socklen_t;
        // SAFETY: `addr` holds a valid Linux abstract `sockaddr_un` of length `bind_len`.
        assert_eq!(
            unsafe {
                libc::bind(
                    abstract_fd,
                    (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
                    bind_len,
                )
            },
            0
        );
        // SAFETY: `abstract_fd` is bound and open.
        assert_eq!(unsafe { libc::listen(abstract_fd, 4) }, 0);
        let err = UapiListener::from_fd(abstract_fd, path_b.clone())
            .err()
            .expect("abstract-namespace listener must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("filesystem path"), "got: {err}");
        // SAFETY: `abstract_fd` is owned by this test.
        unsafe { libc::close(abstract_fd) };
        let client_b2 = UnixStream::connect(&path_b)
            .expect("listener B must still be reachable after abstract socket rejection");
        let (accepted_b2, _) = listener_b.accept().unwrap();
        drop(accepted_b2);
        drop(client_b2);

        // 3. Final-component symlink or hard link to listener A must be rejected
        //    so Drop cannot unlink an alias entry.
        let sym_path = real_dir.join("sym_a.sock");
        std::os::unix::fs::symlink(&path_a, &sym_path).unwrap();
        let err = UapiListener::from_fd(listener_a.as_raw_fd(), sym_path.clone())
            .err()
            .expect("symlink alias path must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(std::fs::symlink_metadata(&sym_path).is_ok());

        let hard_path = real_dir.join("hard_a.sock");
        std::fs::hard_link(&path_a, &hard_path).unwrap();
        let err = UapiListener::from_fd(listener_a.as_raw_fd(), hard_path.clone())
            .err()
            .expect("hard-link alias path must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(std::fs::symlink_metadata(&hard_path).is_ok());

        // 4. Intermediate directory symlink alias (like `/var/run` -> `/run`)
        //    pointing to the exact bound socket entry must succeed:
        //    - `from_fd` (without bind-time identity) accepts and serves it,
        //      but does NOT claim unlink ownership (`file_identity() == None`).
        //    - `from_fd_with_identity` with the captured bind-time identity
        //      accepts, claims ownership, and unlinks `a.sock` on drop while
        //      leaving listener B reachable.
        let via_link = link_dir.join("a.sock");
        let id_a = socket_identity(&path_a).unwrap();
        let uapi_a_owned =
            UapiListener::from_fd_with_identity(listener_a.into_raw_fd(), via_link.clone(), id_a)
                .expect("directory symlink alias with matching bind-time identity must succeed");
        assert_eq!(uapi_a_owned.file_identity(), Some(id_a));
        let client_link = UnixStream::connect(&via_link).unwrap();
        let accepted_link = uapi_a_owned.accept().unwrap();
        drop(accepted_link);
        drop(client_link);
        drop(uapi_a_owned);

        // Dropping uapi_a_owned must unlink a.sock while leaving listener B reachable.
        assert!(!path_a.exists(), "a.sock should be unlinked on Drop");
        let client_b3 = UnixStream::connect(&path_b)
            .expect("listener B must remain reachable after listener A drops");
        let (accepted_b3, _) = listener_b.accept().unwrap();
        drop(accepted_b3);
        drop(client_b3);
        drop(listener_b);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn uapi_listener_from_fd_does_not_unlink_replacement_listener_at_same_path() {
        use std::os::fd::{AsRawFd, IntoRawFd};
        use std::os::unix::net::{UnixListener, UnixStream};

        let dir = temp_dir("from-fd-same-path-replacement");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("shared.sock");

        // Bind listener A, capture its bind-time identity, then unlink and bind
        // replacement listener B at the exact same pathname.
        let listener_a = UnixListener::bind(&sock_path).unwrap();
        let id_a = socket_identity(&sock_path).unwrap();
        std::fs::remove_file(&sock_path).unwrap();
        let listener_b = UnixListener::bind(&sock_path).unwrap();
        let id_b = socket_identity(&sock_path).unwrap();
        assert_ne!(id_a, id_b, "replacement listener must get a distinct inode");

        // 1. With bind-time identity handoff (`from_fd_with_identity`), the
        //    stale descriptor from listener A must be rejected outright.
        let err =
            UapiListener::from_fd_with_identity(listener_a.as_raw_fd(), sock_path.clone(), id_a)
                .err()
                .expect("stale descriptor must be rejected when socket inode changed");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("expected identity"), "got: {err}");
        let client_b1 = UnixStream::connect(&sock_path)
            .expect("replacement listener B must stay reachable after rejected handoff");
        let (accepted_b1, _) = listener_b.accept().unwrap();
        drop(accepted_b1);
        drop(client_b1);

        // 2. Without bind-time identity (`from_fd`), wrapping listener A's
        //    stale fd must NOT claim unlink ownership; dropping the wrapper
        //    must leave replacement listener B's socket entry intact and reachable.
        let stale_wrapper = UapiListener::from_fd(listener_a.into_raw_fd(), sock_path.clone())
            .expect("from_fd validates descriptor type and bound pathname");
        assert_eq!(
            stale_wrapper.file_identity(),
            None,
            "from_fd without bind-time identity must not claim unlink ownership"
        );
        drop(stale_wrapper);

        assert!(
            sock_path.exists(),
            "dropping unowned wrapper must not unlink replacement listener's socket"
        );
        assert_eq!(socket_identity(&sock_path).unwrap(), id_b);
        let client_b2 = UnixStream::connect(&sock_path)
            .expect("replacement listener B must remain reachable after stale wrapper drops");
        let (accepted_b2, _) = listener_b.accept().unwrap();
        drop(accepted_b2);
        drop(client_b2);

        // 3. Matching bind-time identity for listener B succeeds, can be
        //    watched, and cleanly unlinks its own socket on Drop.
        let mut owned_b =
            UapiListener::from_fd_with_identity(listener_b.into_raw_fd(), sock_path.clone(), id_b)
                .expect("matching bind-time identity for listener B must succeed");
        assert_eq!(owned_b.file_identity(), Some(id_b));
        owned_b
            .watch_socket()
            .expect("owned inherited listener must support watch_socket");
        drop(owned_b);
        assert!(
            !sock_path.exists(),
            "owned listener B should unlink its own socket on Drop"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn uapi_listener_bind_creates_0755_dir_under_zero_umask_and_rejects_unsafe_dirs() {
        let dir = temp_dir("dir-perm-0755");
        let _ = std::fs::remove_dir_all(&dir);
        let nested = dir.join("sub");
        {
            let _umask = UmaskGuard::push(0o000);
            create_uapi_dir(&nested).unwrap();
            let dir_mode = std::fs::symlink_metadata(&dir).unwrap().mode() & 0o777;
            let nested_mode = std::fs::symlink_metadata(&nested).unwrap().mode() & 0o777;
            assert_eq!(dir_mode, 0o755);
            assert_eq!(nested_mode, 0o755);
        }
        let listener = UapiListener::bind("perm0", &nested).unwrap();
        let sock_mode = std::fs::symlink_metadata(listener.path()).unwrap().mode() & 0o777;
        assert_eq!(sock_mode, 0o700);
        drop(listener);
        let _ = std::fs::remove_dir_all(&dir);

        // Reject group-writable (0775) and world-writable (0777) directories.
        for bad_mode in [0o775, 0o777] {
            let bad_dir = temp_dir(&format!("dir-bad-{bad_mode:o}"));
            let _ = std::fs::remove_dir_all(&bad_dir);
            std::fs::create_dir_all(&bad_dir).unwrap();
            std::fs::set_permissions(&bad_dir, std::fs::Permissions::from_mode(bad_mode)).unwrap();
            let err = UapiListener::bind("bad0", &bad_dir)
                .err()
                .expect("must fail");
            assert_eq!(
                err.kind(),
                io::ErrorKind::PermissionDenied,
                "mode {bad_mode:o}: {err}"
            );
            let _ = std::fs::remove_dir_all(&bad_dir);
        }

        // Reject symlink directory (even with trailing slash).
        let base = temp_dir("dir-sym");
        let _ = std::fs::remove_dir_all(&base);
        let real_dir = base.join("real");
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(&real_dir)
            .unwrap();
        let sym_dir = base.join("sym");
        std::os::unix::fs::symlink(&real_dir, &sym_dir).unwrap();
        for candidate in [
            sym_dir.clone(),
            PathBuf::from(format!("{}/", sym_dir.display())),
        ] {
            let err = UapiListener::bind("symdir0", &candidate)
                .err()
                .expect("symlink dir must fail");
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn pipelined_set_requests_execute_zero_copy_in_order_and_wipe_in_buf() {
        let dir = temp_dir("pipelined-set");
        let _ = std::fs::remove_dir_all(&dir);
        let mut dev = device();
        dev.bind_uapi("pset0", &dir).unwrap();
        let mut client = UnixStream::connect(dir.join("pset0.sock")).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let conn = dev.uapi_listener.as_ref().unwrap().accept().unwrap();
        let fd = conn.fd();
        dev.uapi_clients.insert(fd, conn);

        let batch = format!(
            "set=1\nprivate_key={PRIVATE_HEX}\ns1=16\n\n\
             set=1\ns1=24\npublic_key={PUBLIC_HEX}\n\n"
        );
        client.write_all(batch.as_bytes()).unwrap();
        dev.service_uapi_client(fd);

        let reply = read_reply(&mut client);
        assert_eq!(reply, "errno=0\n\nerrno=0\n\n");
        assert_eq!(dev.params().s1, 24);
        assert!(dev
            .lookup_peer(&PublicKey::from_hex(PUBLIC_HEX).unwrap())
            .is_some());

        let conn_after = dev.uapi_clients.get(&fd).unwrap();
        assert!(conn_after.in_buf.is_empty());
        assert_eq!(conn_after.in_pos, 0);

        drop(client);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn uapi_socket_rejects_crlf_operation_headers_and_accepts_crlf_set_bodies() {
        // 1. CRLF operation headers (`set=1\r\n`, `get=1\r\n`) are rejected as
        //    InvalidOperation with no response and the connection closed.
        for bad_req in [
            b"set=1\r\ns1=16\r\n\r\n".as_slice(),
            b"get=1\r\n\r\n".as_slice(),
        ] {
            let dir = temp_dir("crlf-hdr");
            let _ = std::fs::remove_dir_all(&dir);
            let mut dev = device();
            dev.bind_uapi("crlfh0", &dir).unwrap();
            let mut client = UnixStream::connect(dir.join("crlfh0.sock")).unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            let conn = dev.uapi_listener.as_ref().unwrap().accept().unwrap();
            let fd = conn.fd();
            dev.uapi_clients.insert(fd, conn);

            client.write_all(bad_req).unwrap();
            dev.service_uapi_client(fd);
            let mut buf = [0u8; 64];
            let n = client.read(&mut buf).unwrap_or(0);
            assert_eq!(n, 0, "expected no reply for {bad_req:?}");
            assert!(!dev.uapi_clients.contains_key(&fd));

            drop(client);
            let _ = std::fs::remove_dir_all(&dir);
        }

        // 2. CRLF `set=1` body (including byte-by-byte arrival across reads) is
        //    accepted and commits with `errno=0\n\n`.
        let crlf_stream = format!("set=1\nprivate_key={PRIVATE_HEX}\r\ns1=16\r\n\r\n");
        let mut whole = test_conn();
        whole.in_buf.extend_from_slice(crlf_stream.as_bytes());
        let expected = describe(&whole.parse_requests());
        assert_eq!(expected.len(), 1);

        let mut split = test_conn();
        let mut got = Vec::new();
        for &byte in crlf_stream.as_bytes() {
            split.in_buf.push(byte);
            got.extend(describe(&split.parse_requests()));
        }
        assert_eq!(got, expected);
        assert!(split.in_buf.is_empty());

        let dir = temp_dir("crlf-body");
        let _ = std::fs::remove_dir_all(&dir);
        let mut dev = device();
        dev.bind_uapi("crlfb0", &dir).unwrap();
        let path = dir.join("crlfb0.sock");
        let reply = run_with_client(&mut dev, &path, move |path| {
            let mut client = UnixStream::connect(path).unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            for byte in crlf_stream.as_bytes() {
                client.write_all(&[*byte]).unwrap();
            }
            read_reply(&mut client)
        });
        assert_eq!(reply, "errno=0\n\n");
        assert_eq!(dev.params().s1, 16);
        assert_eq!(
            dev.device_public_key(),
            PrivateKey::from_maybe_zero_hex(PRIVATE_HEX)
                .unwrap()
                .public_key()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ipc_set_rejects_bare_cr_atomically() {
        for eol in ["\n", "\r\n"] {
            let mut dev = device();
            dev.ipc_set(&format!("s1=16{eol}i1=<r 4>{eol}{eol}"))
                .unwrap();
            let before = dev.ipc_get().unwrap();
            assert!(before.contains("s1=16\n"));
            assert!(before.contains("i1=<r 4>\n"));

            for bad_line in [
                "i1=<r 8>\rtext\n\n",
                "s2=1\r2\n\n",
                "i1=<r 8>\r\r\n\r\n",
                "i1=<r 8>\r",
                "s2=12\r",
            ] {
                let err = dev.ipc_set(&format!("s1=24{eol}{bad_line}")).unwrap_err();
                assert_eq!(err.code(), IpcError::INVALID);
                assert!(err.message().contains("bare CR at line 2"));
                assert_eq!(dev.ipc_get().unwrap(), before);
            }
        }
    }

    #[test]
    fn uapi_socket_eof_terminated_set_commits_on_write_shutdown() {
        for (label, payload, expected_s1) in [
            (
                "trailing-lf",
                format!("set=1\nprivate_key={PRIVATE_HEX}\ns1=16\n"),
                16u32,
            ),
            (
                "no-trailing-lf",
                format!("set=1\nprivate_key={PRIVATE_HEX}\ns1=24"),
                24u32,
            ),
        ] {
            let dir = temp_dir(&format!("eof-set-{label}"));
            let _ = std::fs::remove_dir_all(&dir);
            let mut dev = device();
            dev.bind_uapi("eofset0", &dir).unwrap();
            let path = dir.join("eofset0.sock");

            let reply = run_with_client(&mut dev, &path, move |path| {
                let mut client = UnixStream::connect(path).unwrap();
                client
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                client.write_all(payload.as_bytes()).unwrap();
                client.shutdown(std::net::Shutdown::Write).unwrap();

                let mut all = String::new();
                client.read_to_string(&mut all).unwrap();
                all
            });

            assert_eq!(reply, "errno=0\n\n", "{label}");
            assert_eq!(dev.params().s1, expected_s1, "{label}");
            assert_eq!(
                dev.device_public_key(),
                PrivateKey::from_maybe_zero_hex(PRIVATE_HEX)
                    .unwrap()
                    .public_key(),
                "{label}"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn ipc_set_flushes_staged_packets_when_updating_existing_running_peer() {
        use crate::conn::UdpBind;
        use crate::device::noise::DerivedKeypair;
        use crate::device::peer::Keypair;
        use std::net::UdpSocket;
        use std::time::Instant;

        let (bind, _port) = UdpBind::open(0).unwrap();
        let rx_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        rx_sock
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let rx_port = rx_sock.local_addr().unwrap().port();

        let mut dev = Device::new(None, Some(bind), Logger::new());
        let peer_pub = public_key(1);
        dev.new_peer(peer_pub).unwrap();
        dev.up().unwrap();
        dev.start_peer(&peer_pub);

        dev.lookup_peer(&peer_pub).unwrap().keypairs_mut().rotate(
            Keypair::from_derived(
                &DerivedKeypair {
                    send_key: [0x11u8; 32],
                    recv_key: [0x22u8; 32],
                    is_initiator: true,
                },
                Instant::now(),
                1,
                2,
            ),
            true,
        );

        // Stage a packet before the peer has an endpoint.
        dev.stage_packets(&peer_pub, vec![vec![0x45u8; 20]]);
        assert!(!dev.lookup_peer(&peer_pub).unwrap().staged_is_empty());

        // Updating the existing peer's endpoint via ipc_set must flush staged packets.
        dev.ipc_set(&format!(
            "public_key={}\nendpoint=127.0.0.1:{rx_port}\n\n",
            peer_pub.to_hex()
        ))
        .unwrap();

        assert!(
            dev.lookup_peer(&peer_pub).unwrap().staged_is_empty(),
            "updating existing running peer should flush staged packets"
        );
        let mut buf = [0u8; 256];
        let n = rx_sock
            .recv(&mut buf)
            .expect("expected flushed encrypted packet on UDP socket");
        assert!(n > 0);
    }
}
