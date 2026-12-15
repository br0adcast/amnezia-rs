//! Container runtime supervision, `memfd` secret handoff, UAPI readiness
//! probing, signal forwarding, and deterministic ownership-tracked teardown.

use std::fmt;
use std::fs::OpenOptions;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant};

use crate::config::ConfigFile;
use crate::container::analyze::{analyze_profile, AnalyzedProfile, EffectiveConfig};
use crate::container::cmd::{is_executable_file, CmdRunner, OsRunner, OsSysFs, SysFs};
use crate::container::env::{ContainerEnv, ContainerMode};
use crate::container::firewall::{
    configure_mss, configure_nat, enable_forwarding, probe_firewall_tools,
};
use crate::container::mtu::{log_mtu, select_mtu, MtuInput};
use crate::container::profile::{select_profile_with_options, ProfileSource};
use crate::container::route::{
    apply_phase1_routes, apply_phase2_routes, block_full_tunnel_defaults,
    block_full_tunnel_defaults_if_safe, ipv6_disabled_in_kernel, ipv6_disabled_on_iface,
    probe_underlay_ifs, probe_underlay_mtu, AppliedRoutes,
};
use crate::container::{AppliedState, ContainerError, LogSink, StdoutLog};

/// Default directory for AmneziaWG UAPI Unix sockets (`awg` CLI compatible).
pub const DEFAULT_UAPI_DIR: &str = "/var/run/amneziawg";

/// Default in-memory directory for fallback temporary config files.
pub const RUNTIME_DIR_DEFAULT: &str = "/dev/shm/amnezia-rs";

const UAPI_PROBE_TIMEOUT: Duration = Duration::from_millis(200);
// The longest setting emitted by ipc_get is an I1–I5 spec plus its framing.
const UAPI_PROBE_LINE_BYTES: usize = crate::awg::obfchain::MAX_SPEC_LEN + b"i1=\n".len();
const READINESS_TICK_SLEEP: Duration = Duration::from_millis(100);

static STOP_SIGNAL: AtomicI32 = AtomicI32::new(0);
static DAEMON_PID: AtomicI32 = AtomicI32::new(0);

/// Exit outcome of a supervised daemon process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonExit {
    Code(i32),
    Signal(i32),
}

impl DaemonExit {
    /// Converts the exit status into a shell-compatible exit code (`128 + sig`
    /// when terminated by a signal).
    pub fn exit_code(self) -> i32 {
        match self {
            DaemonExit::Code(c) => c,
            DaemonExit::Signal(s) => 128 + s,
        }
    }
}

fn exit_from_status(status: ExitStatus) -> DaemonExit {
    if let Some(code) = status.code() {
        DaemonExit::Code(code)
    } else if let Some(sig) = status.signal() {
        DaemonExit::Signal(sig)
    } else {
        DaemonExit::Code(1)
    }
}

/// Handle to a running daemon child process.
pub trait DaemonHandle {
    fn pid(&self) -> u32;
    fn try_wait(&mut self) -> io::Result<Option<DaemonExit>>;
    fn wait(&mut self) -> io::Result<DaemonExit>;
    fn send_signal(&mut self, sig: i32) -> io::Result<()>;
}

/// How the startup UAPI configuration is handed off to the daemon child.
pub enum ConfigHandoff<'a> {
    /// In-memory `memfd` passed on fd `3` via `WG_CONFIG_FD=3` (no `--config`).
    Memfd(&'a ConfigFile),
    /// Existing or temporary file path passed via `--config <PATH>`.
    FilePath(&'a Path),
}

/// Parameters required to launch the supervised daemon child.
pub struct DaemonLaunchSpec<'a> {
    pub bin: &'a Path,
    pub iface: &'a str,
    pub log_level: &'a str,
    pub wg_mtu: u32,
    pub handoff: ConfigHandoff<'a>,
}

/// Abstraction over resolving and spawning the daemon binary.
pub trait DaemonSpawner {
    fn resolve_self_exe(&self) -> io::Result<PathBuf>;
    fn is_executable(&self, path: &Path) -> bool;
    fn spawn(&mut self, spec: &DaemonLaunchSpec<'_>) -> io::Result<Box<dyn DaemonHandle>>;
}

/// Abstraction over process stop-signal registration and daemon PID tracking.
pub trait StopSignal {
    fn received(&self) -> Option<i32>;
    fn set_daemon_pid(&self, pid: i32);
    fn clear_daemon_pid(&self);
}

/// Abstraction over UAPI readiness probing and poll interval sleeping.
pub trait ReadinessProbe {
    fn uapi_ready(&mut self, socket_path: &Path) -> bool;
    fn sleep_tick(&mut self);
}

/// Runtime options controlling UAPI socket discovery and profile DNS resolution.
#[derive(Debug, Clone)]
pub struct RuntimeOptions {
    pub uapi_dir: PathBuf,
    pub allow_dns: bool,
}

impl Default for RuntimeOptions {
    fn default() -> Self {
        Self {
            uapi_dir: PathBuf::from(DEFAULT_UAPI_DIR),
            allow_dns: true,
        }
    }
}

/// Probes `socket_path` with a UAPI `get=1\n\n` request and returns `true` iff
/// the daemon replies with a complete UAPI response ending in `errno=0`.
///
/// In `amnezia-rs`, `open_tun` -> `open_uapi` -> `device.up()` -> `config.apply()`
/// (binding `listen_port`) all run before `device.run()` begins accepting UAPI
/// connections. A `get=1` reply ending with `errno=0` therefore proves that the
/// TUN device, UAPI socket, startup config, `listen_port` bind, and live event
/// loop are all active.
pub fn probe_uapi_ready(socket_path: &Path) -> bool {
    let deadline = Instant::now() + UAPI_PROBE_TIMEOUT;
    let Ok(mut stream) = crate::ipc::connect_unix_nonblocking(socket_path) else {
        return false;
    };
    // A fresh socket has space for this small request. Retry the probe on
    // the next supervised tick if the connection or write cannot progress.
    if stream.write_all(b"get=1\n\n").is_err() || stream.set_nonblocking(false).is_err() {
        return false;
    }

    read_ready_reply(|buf| {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        stream.set_read_timeout(Some(remaining))?;
        stream.read(buf)
    }) && Instant::now() <= deadline
}

/// Retain at most one incomplete field. Scan only newly read bytes for LF,
/// including when a long field is split across many short reads.
fn read_ready_reply(mut read: impl FnMut(&mut [u8]) -> io::Result<usize>) -> bool {
    let mut storage = crate::util::ZeroizeGuard::new(vec![0u8; UAPI_PROBE_LINE_BYTES]);
    let buf = storage.as_mut_slice();
    let mut pending = 0;
    let mut success = false;
    loop {
        let n = match read(&mut buf[pending..]) {
            // Preserve the EOF form only after a complete status line.
            Ok(0) => return success && pending == 0,
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        };
        let end = pending + n;
        let mut start = 0;
        for (offset, &byte) in buf[pending..end].iter().enumerate() {
            if byte != b'\n' {
                continue;
            }
            let i = pending + offset;
            let line = &buf[start..i];
            if line.is_empty() {
                return success;
            }
            if success || std::str::from_utf8(line).is_err() {
                return false;
            }
            if line.starts_with(b"errno=") {
                if line != b"errno=0" {
                    return false;
                }
                success = true;
            }
            start = i + 1;
        }
        pending = end - start;
        if pending == buf.len() {
            return false;
        }
        if start != 0 && pending != 0 {
            buf.copy_within(start..end, 0);
        }
    }
}

/// Writes an already-validated [`ConfigFile`] into an anonymous in-memory file
/// (`memfd_create`, `MFD_CLOEXEC`) rewound to offset `0`.
pub fn stage_config_memfd(config: &ConfigFile) -> io::Result<OwnedFd> {
    // SAFETY: static NUL-terminated name; `MFD_CLOEXEC` keeps the fd closed
    // across unrelated execs until explicitly duplicated for the daemon child.
    let fd = unsafe { libc::memfd_create(c"amnezia-rs-config".as_ptr(), libc::MFD_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was just returned open and exclusively owned by `memfd_create`.
    let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
    config.write_to(&mut file)?;
    file.seek(SeekFrom::Start(0))?;
    Ok(OwnedFd::from(file))
}

/// Occupies any closed descriptors `<= max_fd` with `/dev/null` (`O_CLOEXEC`)
/// while spawning so `Command`'s internal exec-error pipe never lands on a
/// target fd overwritten in `pre_exec`.
pub fn reserve_low_fds_through(max_fd: RawFd) -> io::Result<Vec<OwnedFd>> {
    let mut reserved = Vec::new();
    loop {
        let fd = loop {
            // SAFETY: static C-string path; `O_CLOEXEC` keeps placeholder fds out of exec.
            let fd = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
            if fd >= 0 {
                break fd;
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EINTR) {
                return Err(err);
            }
        };
        // SAFETY: `fd` was just returned open and exclusively owned by `libc::open`.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        if fd > max_fd {
            break;
        }
        reserved.push(owned);
    }
    Ok(reserved)
}

#[derive(Debug)]
struct MemfdStageError(io::Error);

impl fmt::Display for MemfdStageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for MemfdStageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

fn is_memfd_stage_error(err: &io::Error) -> bool {
    err.get_ref()
        .is_some_and(|inner| inner.is::<MemfdStageError>())
}

/// Production [`DaemonHandle`] backed by [`std::process::Child`].
pub struct OsDaemonHandle {
    child: Child,
}

impl DaemonHandle for OsDaemonHandle {
    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn try_wait(&mut self) -> io::Result<Option<DaemonExit>> {
        self.child.try_wait().map(|opt| opt.map(exit_from_status))
    }

    fn wait(&mut self) -> io::Result<DaemonExit> {
        self.child.wait().map(exit_from_status)
    }

    fn send_signal(&mut self, sig: i32) -> io::Result<()> {
        let pid = self.child.id() as libc::pid_t;
        if pid <= 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid daemon pid",
            ));
        }
        // SAFETY: `pid` is a positive child PID and `sig` is a signal number.
        if unsafe { libc::kill(pid, sig) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// Production [`DaemonSpawner`] supporting both `WG_CONFIG_FD=3` memfd handoff
/// and `--config <PATH>` handoff.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsDaemonSpawner;

impl DaemonSpawner for OsDaemonSpawner {
    fn resolve_self_exe(&self) -> io::Result<PathBuf> {
        std::env::current_exe()
    }

    fn is_executable(&self, path: &Path) -> bool {
        is_executable_file(path)
    }

    fn spawn(&mut self, spec: &DaemonLaunchSpec<'_>) -> io::Result<Box<dyn DaemonHandle>> {
        let mut cmd = Command::new(spec.bin);
        cmd.arg("-f")
            .arg(spec.iface)
            .env("LOG_LEVEL", spec.log_level)
            .env("WG_MTU", spec.wg_mtu.to_string())
            .env_remove("AWG_KEY");

        match spec.handoff {
            ConfigHandoff::FilePath(path) => {
                cmd.arg("--config").arg(path).env_remove("WG_CONFIG_FD");
                let child = cmd.spawn()?;
                Ok(Box::new(OsDaemonHandle { child }))
            }
            ConfigHandoff::Memfd(config) => {
                let memfd = stage_config_memfd(config)
                    .map_err(|err| io::Error::new(err.kind(), MemfdStageError(err)))?;
                let memfd_raw_fd = memfd.as_raw_fd();
                let reserved = reserve_low_fds_through(3)?;
                cmd.env("WG_CONFIG_FD", "3");

                // SAFETY: the `pre_exec` hook runs between `fork` and `exec`,
                // allocates nothing, and calls only async-signal-safe `fcntl`,
                // `dup2`, and `close`.
                unsafe {
                    cmd.pre_exec(move || {
                        if memfd_raw_fd == 3 {
                            let flags = libc::fcntl(3, libc::F_GETFD);
                            if flags < 0 {
                                return Err(io::Error::last_os_error());
                            }
                            if (flags & libc::FD_CLOEXEC) != 0
                                && libc::fcntl(3, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0
                            {
                                return Err(io::Error::last_os_error());
                            }
                        } else {
                            loop {
                                if libc::dup2(memfd_raw_fd, 3) >= 0 {
                                    break;
                                }
                                let err = io::Error::last_os_error();
                                if err.raw_os_error() != Some(libc::EINTR) {
                                    return Err(err);
                                }
                            }
                            if memfd_raw_fd > 3 {
                                libc::close(memfd_raw_fd);
                            }
                        }
                        Ok(())
                    });
                }

                let child = cmd.spawn()?;
                drop(memfd);
                drop(reserved);
                Ok(Box::new(OsDaemonHandle { child }))
            }
        }
    }
}

/// Production [`ReadinessProbe`] backed by [`probe_uapi_ready`] and 100 ms ticks.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsReadinessProbe;

impl ReadinessProbe for OsReadinessProbe {
    fn uapi_ready(&mut self, socket_path: &Path) -> bool {
        probe_uapi_ready(socket_path)
    }

    fn sleep_tick(&mut self) {
        std::thread::sleep(READINESS_TICK_SLEEP);
    }
}

fn is_dev_shm_tmpfs(mounts_text: &str) -> bool {
    mounts_text.lines().any(|line| {
        let mut fields = line.split_whitespace();
        let _dev = fields.next();
        let mount_point = fields.next();
        let fstype = fields.next();
        mount_point == Some("/dev/shm") && fstype == Some("tmpfs")
    })
}

/// RAII guard for a mode-`0600` temporary config file in `runtime_dir`.
///
/// Removed explicitly right after daemon readiness and guaranteed to be removed
/// on any error, early return, or unwind via [`Drop`].
pub struct TempSecretFile {
    path: PathBuf,
    removed: bool,
}

impl TempSecretFile {
    /// Creates `runtime_dir` with mode `0700`, warns if `RUNTIME_DIR_DEFAULT`
    /// is not backed by `tmpfs`, and writes `config` to `<runtime_dir>/<iface>.conf`
    /// with mode `0600`.
    pub fn create(
        runtime_dir: &Path,
        iface: &str,
        config: &ConfigFile,
        log: &mut dyn LogSink,
    ) -> Result<Self, ContainerError> {
        if runtime_dir == Path::new(RUNTIME_DIR_DEFAULT) {
            let is_tmpfs = std::fs::read_to_string("/proc/mounts")
                .map(|m| is_dev_shm_tmpfs(&m))
                .unwrap_or(false);
            if !is_tmpfs {
                log.log(
                    "WARN: /dev/shm is not a tmpfs here, so the converted profile and its private",
                );
                log.log(
                    "      key are written to the container's root filesystem (the router's flash)",
                );
                log.log("      until cleaned up after startup.");
            }
        }

        std::fs::create_dir_all(runtime_dir).map_err(|err| {
            ContainerError::Daemon(format!("cannot create {}: {err}", runtime_dir.display()))
        })?;
        std::fs::set_permissions(runtime_dir, std::fs::Permissions::from_mode(0o700)).map_err(
            |err| {
                ContainerError::Daemon(format!(
                    "cannot chmod 0700 {}: {err}",
                    runtime_dir.display()
                ))
            },
        )?;

        let conf_path = runtime_dir.join(format!("{iface}.conf"));
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&conf_path)
            .map_err(|err| {
                ContainerError::Daemon(format!("cannot create {}: {err}", conf_path.display()))
            })?;

        let guard = Self {
            path: conf_path,
            removed: false,
        };
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .and_then(|()| config.write_to(&mut file))
            .and_then(|()| file.flush())
            .map_err(|err| {
                ContainerError::Daemon(format!("cannot write {}: {err}", guard.path.display()))
            })?;

        Ok(guard)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Removes the temporary secret file immediately.
    pub fn remove_now(&mut self) {
        if !self.removed {
            let _ = std::fs::remove_file(&self.path);
            self.removed = true;
        }
    }
}

impl Drop for TempSecretFile {
    fn drop(&mut self) {
        self.remove_now();
    }
}

extern "C" fn handle_stop_signal(sig: libc::c_int) {
    let _ = STOP_SIGNAL.compare_exchange(0, sig, Ordering::SeqCst, Ordering::SeqCst);
    let pid = DAEMON_PID.load(Ordering::SeqCst);
    if pid > 0 {
        // SAFETY: `kill(2)` is async-signal-safe per POSIX.
        unsafe {
            libc::kill(pid, sig);
        }
    }
}

/// Restores the previous `SIGTERM`/`SIGINT` signal handlers on drop.
pub struct SignalGuard {
    old_term: libc::sigaction,
    old_int: libc::sigaction,
}

impl Drop for SignalGuard {
    fn drop(&mut self) {
        DAEMON_PID.store(0, Ordering::SeqCst);
        // SAFETY: `old_term` and `old_int` were returned by `libc::sigaction`.
        unsafe {
            libc::sigaction(libc::SIGTERM, &self.old_term, std::ptr::null_mut());
            libc::sigaction(libc::SIGINT, &self.old_int, std::ptr::null_mut());
        }
    }
}

/// Production [`StopSignal`] installing async-signal-safe `SIGTERM` and
/// `SIGINT` handlers without `SA_RESTART`.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsStopSignal;

impl OsStopSignal {
    /// Installs `SIGTERM` and `SIGINT` handlers that record the first signal
    /// and immediately forward it to any registered daemon PID.
    pub fn install() -> io::Result<(Self, SignalGuard)> {
        STOP_SIGNAL.store(0, Ordering::SeqCst);
        DAEMON_PID.store(0, Ordering::SeqCst);

        // SAFETY: `sigaction` is plain POD; handler matches C `extern "C" fn(c_int)`.
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = handle_stop_signal as *const () as usize;
            if libc::sigemptyset(&mut sa.sa_mask) < 0 {
                return Err(io::Error::last_os_error());
            }
            sa.sa_flags = 0;

            let mut old_term: libc::sigaction = std::mem::zeroed();
            if libc::sigaction(libc::SIGTERM, &sa, &mut old_term) < 0 {
                return Err(io::Error::last_os_error());
            }

            let mut old_int: libc::sigaction = std::mem::zeroed();
            if libc::sigaction(libc::SIGINT, &sa, &mut old_int) < 0 {
                let err = io::Error::last_os_error();
                libc::sigaction(libc::SIGTERM, &old_term, std::ptr::null_mut());
                return Err(err);
            }

            Ok((Self, SignalGuard { old_term, old_int }))
        }
    }
}

impl StopSignal for OsStopSignal {
    fn received(&self) -> Option<i32> {
        let sig = STOP_SIGNAL.load(Ordering::SeqCst);
        (sig != 0).then_some(sig)
    }

    fn set_daemon_pid(&self, pid: i32) {
        DAEMON_PID.store(pid, Ordering::SeqCst);
        let sig = STOP_SIGNAL.load(Ordering::SeqCst);
        if sig > 0 && pid > 0 {
            // SAFETY: forward any signal that arrived between spawn and PID registration.
            unsafe {
                libc::kill(pid, sig);
            }
        }
    }

    fn clear_daemon_pid(&self) {
        DAEMON_PID.store(0, Ordering::SeqCst);
    }
}

struct SetupCtx<'a> {
    env: &'a ContainerEnv,
    effective: &'a EffectiveConfig,
    applied: AppliedState,
    temp_secret: Option<TempSecretFile>,
    runner: &'a mut dyn CmdRunner,
    sysfs: &'a mut dyn SysFs,
    stop: &'a dyn StopSignal,
    log: &'a mut dyn LogSink,
}

impl<'a> SetupCtx<'a> {
    fn preserve_guards(&self) -> bool {
        self.effective.client_full_tunnel
    }

    fn arm_full_tunnel_guards_if_needed(&mut self) {
        if self.preserve_guards() {
            if let Err(err) = block_full_tunnel_defaults(
                self.effective.full_tunnel_intent(),
                self.env.mode,
                self.env.block_unrouted_family,
                &self.env.proc_sys_ipv6,
                self.runner,
                self.sysfs,
                &mut self.applied.routes,
            ) {
                self.log.log(&format!(
                    "ERROR: fail-closed routing could not be established: {err}"
                ));
            }
        }
    }

    fn abort_if_stopping_before_daemon(&mut self) -> Option<i32> {
        let sig = self.stop.received()?;
        self.log.log("aborting setup because stop was requested");
        self.arm_full_tunnel_guards_if_needed();
        if let Some(mut temp) = self.temp_secret.take() {
            temp.remove_now();
        }
        let preserve = self.preserve_guards();
        self.applied
            .teardown(self.runner, self.sysfs, preserve, self.log);
        Some(128 + sig)
    }

    /// Reaping a child also disarms signal forwarding and removes its handle.
    fn poll_daemon(
        &mut self,
        daemon: &mut Option<Box<dyn DaemonHandle>>,
    ) -> Result<Option<DaemonExit>, i32> {
        let Some(handle) = daemon.as_mut() else {
            // A successful external launcher may already have exited.
            return Ok(None);
        };
        match handle.try_wait() {
            Ok(Some(exit)) => {
                self.stop.clear_daemon_pid();
                *daemon = None;
                Ok(Some(exit))
            }
            Ok(None) => Ok(None),
            Err(err) => Err(self.fail_setup(
                &format!("failed to poll daemon status: {err}"),
                1,
                daemon.take(),
            )),
        }
    }

    fn abort_with_daemon(&mut self, sig: i32, daemon: Option<Box<dyn DaemonHandle>>) -> i32 {
        self.log.log("aborting setup because stop was requested");
        self.arm_full_tunnel_guards_if_needed();
        let rc = if let Some(mut handle) = daemon {
            let fwd = if sig > 0 { sig } else { libc::SIGTERM };
            let _ = handle.send_signal(fwd);
            let exit = wait_reaping(&mut *handle);
            self.stop.clear_daemon_pid();
            exit.map_or(128 + fwd, DaemonExit::exit_code)
        } else {
            128 + sig
        };
        if let Some(mut temp) = self.temp_secret.take() {
            temp.remove_now();
        }
        let preserve = self.preserve_guards();
        self.applied
            .teardown(self.runner, self.sysfs, preserve, self.log);
        rc
    }

    fn fail_setup(&mut self, msg: &str, rc: i32, daemon: Option<Box<dyn DaemonHandle>>) -> i32 {
        self.log.log(&format!("FATAL: {msg}"));
        self.arm_full_tunnel_guards_if_needed();
        if let Some(mut handle) = daemon {
            let _ = handle.send_signal(libc::SIGTERM);
            let _ = wait_reaping(&mut *handle);
            self.stop.clear_daemon_pid();
        }
        if let Some(mut temp) = self.temp_secret.take() {
            temp.remove_now();
        }
        let preserve = self.preserve_guards();
        self.applied
            .teardown(self.runner, self.sysfs, preserve, self.log);
        rc
    }
}

fn wait_reaping(handle: &mut dyn DaemonHandle) -> io::Result<DaemonExit> {
    loop {
        match handle.wait() {
            Ok(exit) => return Ok(exit),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
}

fn parse_positive_decimal(raw: &str) -> Option<u32> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    trimmed.parse::<u32>().ok().filter(|&v| v > 0)
}

fn read_actual_tun_mtu(
    sys_class_net: &Path,
    iface: &str,
    default_mtu: u32,
    runner: &mut dyn CmdRunner,
    sysfs: &dyn SysFs,
) -> u32 {
    if let Ok(raw) = sysfs.read_to_string(&sys_class_net.join(iface).join("mtu")) {
        if let Some(mtu) = parse_positive_decimal(&raw) {
            return mtu;
        }
    }
    if let Ok(out) = runner.run("ip", &["-o", "link", "show", iface]) {
        if out.success() {
            let mut toks = out.stdout.split_whitespace();
            while let Some(tok) = toks.next() {
                if tok == "mtu" {
                    if let Some(mtu) = toks.next().and_then(parse_positive_decimal) {
                        return mtu;
                    }
                }
            }
        }
    }
    default_mtu
}

fn log_cmd_stdout(runner: &mut dyn CmdRunner, args: &[&str], log: &mut dyn LogSink) {
    if let Ok(out) = runner.run("ip", args) {
        if out.success() {
            for line in out.stdout.lines() {
                if !line.is_empty() {
                    log.log(line);
                }
            }
        }
    }
}

fn spawn_daemon(
    supervising_self: bool,
    bin: &Path,
    source: &ProfileSource,
    config: &ConfigFile,
    mtu: u32,
    ctx: &mut SetupCtx<'_>,
    spawner: &mut dyn DaemonSpawner,
) -> Result<Box<dyn DaemonHandle>, String> {
    let nat_str = ctx.env.nat.as_str();
    let block_str = if ctx.env.block_unrouted_family {
        "on"
    } else {
        "off"
    };
    ctx.log.log(&format!(
        "mode: {} (nat: {nat_str}, block_unrouted_family: {block_str})",
        ctx.env.mode
    ));

    if supervising_self {
        ctx.log.log(&format!(
            "starting: {} -f {} (WG_CONFIG_FD, LOG_LEVEL={})",
            bin.display(),
            ctx.env.iface,
            ctx.env.log_level
        ));
        let memfd_spec = DaemonLaunchSpec {
            bin,
            iface: &ctx.env.iface,
            log_level: &ctx.env.log_level,
            wg_mtu: mtu,
            handoff: ConfigHandoff::Memfd(config),
        };
        match spawner.spawn(&memfd_spec) {
            Ok(handle) => return Ok(handle),
            Err(err) if is_memfd_stage_error(&err) => {
                ctx.log.log(&format!(
                    "WARN: memfd_create unavailable ({err}); falling back to temporary runtime config file"
                ));
                let temp =
                    TempSecretFile::create(&ctx.env.runtime_dir, &ctx.env.iface, config, ctx.log)
                        .map_err(|e| e.to_string())?;
                ctx.log.log(&format!(
                    "starting: {} -f {} --config {} (LOG_LEVEL={})",
                    bin.display(),
                    ctx.env.iface,
                    temp.path().display(),
                    ctx.env.log_level
                ));
                ctx.temp_secret = Some(temp);
                let path = ctx.temp_secret.as_ref().unwrap().path().to_path_buf();
                let file_spec = DaemonLaunchSpec {
                    bin,
                    iface: &ctx.env.iface,
                    log_level: &ctx.env.log_level,
                    wg_mtu: mtu,
                    handoff: ConfigHandoff::FilePath(&path),
                };
                return spawner
                    .spawn(&file_spec)
                    .map_err(|e| format!("failed to start daemon: {e}"));
            }
            Err(err) => return Err(format!("failed to start daemon: {err}")),
        }
    }

    let handoff_path = match source {
        ProfileSource::RawUapiFile { path } | ProfileSource::BakedFile { path } => path.clone(),
        ProfileSource::VpnKeyEnv { .. } | ProfileSource::ConvertedFile { .. } => {
            let temp =
                TempSecretFile::create(&ctx.env.runtime_dir, &ctx.env.iface, config, ctx.log)
                    .map_err(|e| e.to_string())?;
            let path = temp.path().to_path_buf();
            ctx.temp_secret = Some(temp);
            path
        }
    };

    ctx.log.log(&format!(
        "starting: {} -f {} --config {} (LOG_LEVEL={})",
        bin.display(),
        ctx.env.iface,
        handoff_path.display(),
        ctx.env.log_level
    ));
    let spec = DaemonLaunchSpec {
        bin,
        iface: &ctx.env.iface,
        log_level: &ctx.env.log_level,
        wg_mtu: mtu,
        handoff: ConfigHandoff::FilePath(&handoff_path),
    };
    spawner
        .spawn(&spec)
        .map_err(|e| format!("failed to start daemon: {e}"))
}

fn arm_pre_setup_guards_if_safe(
    intent: crate::container::FullTunnelIntent,
    env: &ContainerEnv,
    runner: &mut dyn CmdRunner,
    sysfs: &dyn SysFs,
    log: &mut dyn LogSink,
) {
    if env.mode == ContainerMode::Client && intent.any() {
        let mut guard_routes = AppliedRoutes::default();
        if let Err(err) = block_full_tunnel_defaults_if_safe(
            intent,
            env.mode,
            env.block_unrouted_family,
            &env.iface,
            &env.proc_sys_ipv6,
            runner,
            sysfs,
            &mut guard_routes,
        ) {
            log.log(&format!(
                "ERROR: fail-closed routing could not be established: {err}"
            ));
        }
    }
}

/// Runs the container runtime entrypoint using real OS dependencies.
pub fn run_container(iface_arg: Option<&str>) -> i32 {
    let mut log = StdoutLog;
    let (stop, _guard) = match OsStopSignal::install() {
        Ok(pair) => pair,
        Err(err) => {
            log.log(&format!("FATAL: failed to install signal handlers: {err}"));
            return 1;
        }
    };
    let mut runner = OsRunner;
    let mut sysfs = OsSysFs;
    let mut spawner = OsDaemonSpawner;
    let mut probe = OsReadinessProbe;
    let options = RuntimeOptions::default();
    run_container_with(
        iface_arg,
        &|k| std::env::var(k).ok(),
        &mut runner,
        &mut sysfs,
        &mut spawner,
        &stop,
        &mut probe,
        &options,
        &mut log,
    )
}

/// Runs the full container setup, daemon supervision, and deterministic
/// ownership-tracked teardown with injectable dependencies.
#[allow(clippy::too_many_arguments)]
pub fn run_container_with(
    iface_arg: Option<&str>,
    env_lookup: &dyn Fn(&str) -> Option<String>,
    runner: &mut dyn CmdRunner,
    sysfs: &mut dyn SysFs,
    spawner: &mut dyn DaemonSpawner,
    stop: &dyn StopSignal,
    probe: &mut dyn ReadinessProbe,
    options: &RuntimeOptions,
    log: &mut dyn LogSink,
) -> i32 {
    let mut env = match ContainerEnv::from_lookup(iface_arg, env_lookup) {
        Ok(env) => env,
        Err(err) => {
            log.log(&format!("FATAL: {err}"));
            return 1;
        }
    };

    let supervising_self = env.awg_bin.is_none();
    let bin = match &env.awg_bin {
        Some(custom_bin) => {
            if !spawner.is_executable(custom_bin) {
                log.log(&format!(
                    "FATAL: daemon {} not found or not executable",
                    custom_bin.display()
                ));
                return 1;
            }
            custom_bin.clone()
        }
        None => match spawner.resolve_self_exe() {
            Ok(exe) => exe,
            Err(err) => {
                log.log(&format!("FATAL: cannot resolve amnezia-rs binary: {err}"));
                return 1;
            }
        },
    };

    let selected = match select_profile_with_options(&mut env, options.allow_dns, log) {
        Ok(sel) => sel,
        Err(err) => {
            log.log(&format!("FATAL: {err}"));
            return 1;
        }
    };

    if let Some(sig) = stop.received() {
        log.log("aborting setup because stop was requested");
        return 128 + sig;
    }

    if !sysfs.exists(Path::new("/dev/net/tun")) {
        log.log(&format!(
            "WARN: /dev/net/tun is missing; the daemon may fail to create {}",
            env.iface
        ));
    }

    let analyzed = match analyze_profile(selected, env.mode, &env.iface) {
        Ok(analyzed) => analyzed,
        Err(analyzed_err) => {
            log.log(&format!("FATAL: {analyzed_err}"));
            arm_pre_setup_guards_if_safe(analyzed_err.full_tunnel_intent, &env, runner, sysfs, log);
            return 1;
        }
    };

    let AnalyzedProfile {
        source,
        source_label: _,
        config,
        effective,
        addresses,
        tunnel_v6,
    } = analyzed;
    let mut config = Some(config);

    let underlay_ifs = probe_underlay_ifs(runner);
    let underlay_mtu =
        probe_underlay_mtu(&effective, &underlay_ifs, &env.sys_class_net, runner, sysfs);
    let mtu_input = MtuInput {
        underlay: underlay_mtu,
        outer: effective.outer_headers(),
        s1: effective.params.s1,
        s2: effective.params.s2,
        s3: effective.params.s3,
        s4: effective.params.s4,
        content_padding_max: effective.params.content_padding_max,
        tunnel_v6,
    };
    let config_mtu = config.as_ref().and_then(|c| c.mtu);
    let mtu_decision = match select_mtu(env.wg_mtu.as_deref(), config_mtu, mtu_input) {
        Ok(dec) => dec,
        Err(err) => {
            log.log(&format!("FATAL: {err}"));
            if effective.client_full_tunnel {
                arm_pre_setup_guards_if_safe(
                    effective.full_tunnel_intent(),
                    &env,
                    runner,
                    sysfs,
                    log,
                );
            }
            return 1;
        }
    };
    log_mtu(&mtu_decision, mtu_input, &env.iface, log);

    if matches!(runner.run("ip", &["link", "show", &env.iface]), Ok(o) if o.success()) {
        log.log(&format!(
            "FATAL: {} already exists before daemon start",
            env.iface
        ));
        return 1;
    }

    if let Some(sig) = stop.received() {
        log.log("aborting setup because stop was requested");
        if effective.client_full_tunnel {
            arm_pre_setup_guards_if_safe(effective.full_tunnel_intent(), &env, runner, sysfs, log);
        }
        return 128 + sig;
    }

    let mut ctx = SetupCtx {
        env: &env,
        effective: &effective,
        applied: AppliedState::new(env.proc_sys_ipv6.clone()),
        temp_secret: None,
        runner,
        sysfs,
        stop,
        log,
    };

    let phase1 = match apply_phase1_routes(
        ctx.effective,
        ctx.env.mode,
        ctx.env.block_unrouted_family,
        &ctx.env.iface,
        &ctx.env.proc_sys_ipv6,
        &ctx.env.sys_class_net,
        ctx.runner,
        ctx.sysfs,
        &mut ctx.applied.routes,
        ctx.log,
    ) {
        Ok(p1) => p1,
        Err(err) => return ctx.fail_setup(&err.to_string(), 1, None),
    };

    if let Some(rc) = ctx.abort_if_stopping_before_daemon() {
        return rc;
    }

    let mut live_daemon: Option<Box<dyn DaemonHandle>> = match spawn_daemon(
        supervising_self,
        &bin,
        &source,
        config.as_ref().expect("config still present before launch"),
        mtu_decision.mtu,
        &mut ctx,
        spawner,
    ) {
        Ok(handle) => Some(handle),
        Err(msg) => return ctx.fail_setup(&msg, 1, None),
    };

    let daemon_pid = live_daemon.as_ref().expect("daemon just spawned").pid();
    ctx.stop.set_daemon_pid(daemon_pid as i32);
    ctx.log.log(&format!("daemon pid={daemon_pid}"));

    let socket_path = options.uapi_dir.join(format!("{}.sock", ctx.env.iface));
    let mut tick: u32 = 0;
    let mut early_exit: Option<DaemonExit> = None;

    loop {
        if let Some(sig) = ctx.stop.received() {
            return ctx.abort_with_daemon(sig, live_daemon.take());
        }

        match ctx.poll_daemon(&mut live_daemon) {
            Ok(Some(exit)) => {
                let raw_rc = exit.exit_code();
                let link_present = matches!(
                    ctx.runner.run("ip", &["link", "show", &ctx.env.iface]),
                    Ok(o) if o.success()
                );
                if supervising_self || raw_rc != 0 || !link_present {
                    let early_rc = if raw_rc != 0 { raw_rc } else { 1 };
                    let reason = if !link_present {
                        format!(
                            "daemon exited with status {raw_rc} before {} appeared",
                            ctx.env.iface
                        )
                    } else {
                        format!(
                            "daemon exited with status {raw_rc} before {} UAPI became ready",
                            ctx.env.iface
                        )
                    };
                    return ctx.fail_setup(&reason, early_rc, None);
                }
                // An external launcher may exit successfully after creating the link.
                early_exit = Some(exit);
                break;
            }
            Ok(None) => {}
            Err(rc) => return rc,
        }

        let link_present = matches!(
            ctx.runner.run("ip", &["link", "show", &ctx.env.iface]),
            Ok(o) if o.success()
        );
        let ready = link_present && (!supervising_self || probe.uapi_ready(&socket_path));
        if ready {
            break;
        }

        tick += 1;
        if tick >= ctx.env.tun_wait_ticks {
            let reason = if !link_present {
                format!(
                    "{} did not appear (timed out after {}x0.1s)",
                    ctx.env.iface, ctx.env.tun_wait_ticks
                )
            } else {
                format!(
                    "{} UAPI socket did not become ready (timed out after {}x0.1s)",
                    ctx.env.iface, ctx.env.tun_wait_ticks
                )
            };
            return ctx.fail_setup(&reason, 1, live_daemon.take());
        }

        probe.sleep_tick();
    }

    ctx.log.log(&format!("{} is present", ctx.env.iface));
    if supervising_self {
        ctx.log
            .log(&format!("uapi: {} ready", socket_path.display()));
    }
    if let Some(mut temp) = ctx.temp_secret.take() {
        temp.remove_now();
    }
    drop(config.take());

    let tun_mtu = read_actual_tun_mtu(
        &ctx.env.sys_class_net,
        &ctx.env.iface,
        mtu_decision.mtu,
        ctx.runner,
        ctx.sysfs,
    );

    if let Some(sig) = ctx.stop.received() {
        return ctx.abort_with_daemon(sig, live_daemon.take());
    }

    match ctx.runner.run("ip", &["link", "set", &ctx.env.iface, "up"]) {
        Ok(out) if out.success() => {
            let detail = out.combined_trimmed();
            if !detail.is_empty() {
                ctx.log.log(&detail);
            }
        }
        Ok(out) => {
            return ctx.fail_setup(
                &format!(
                    "could not set {} up: {}",
                    ctx.env.iface,
                    out.combined_trimmed()
                ),
                1,
                live_daemon.take(),
            );
        }
        Err(err) => {
            return ctx.fail_setup(
                &format!("could not set {} up: {err}", ctx.env.iface),
                1,
                live_daemon.take(),
            );
        }
    }

    log_cmd_stdout(ctx.runner, &["-o", "link", "show", &ctx.env.iface], ctx.log);
    log_cmd_stdout(ctx.runner, &["-o", "addr", "show", &ctx.env.iface], ctx.log);

    for addr in &addresses {
        if addr.is_empty() {
            continue;
        }
        if addr.contains(':')
            && ipv6_disabled_on_iface(ctx.sysfs, &ctx.env.proc_sys_ipv6, &ctx.env.iface, tun_mtu)
        {
            if ipv6_disabled_in_kernel(ctx.sysfs, &ctx.env.proc_sys_ipv6) {
                ctx.log.log(&format!(
                    "WARN: skipping IPv6 address {addr}: kernel IPv6 is disabled"
                ));
            } else if tun_mtu < 1280 {
                ctx.log.log(&format!(
                    "WARN: skipping IPv6 address {addr}: {} MTU ({tun_mtu}) is below IPv6 minimum 1280",
                    ctx.env.iface
                ));
            } else {
                ctx.log.log(&format!(
                    "WARN: skipping IPv6 address {addr}: IPv6 is disabled on {}",
                    ctx.env.iface
                ));
            }
            continue;
        }

        ctx.log.log(&format!("addr: {addr} dev {}", ctx.env.iface));
        match ctx
            .runner
            .run("ip", &["addr", "add", addr, "dev", &ctx.env.iface])
        {
            Ok(out) if out.success() => {
                let detail = out.combined_trimmed();
                if !detail.is_empty() {
                    ctx.log.log(&detail);
                }
            }
            Ok(out) => {
                let detail = out.combined_trimmed();
                if detail.contains("File exists")
                    || detail.contains("Address already assigned")
                    || detail.contains("address already assigned")
                {
                    ctx.log.log(&format!(
                        "addr: {addr} already present on {}",
                        ctx.env.iface
                    ));
                } else {
                    return ctx.fail_setup(
                        &format!("could not add addr {addr} on {}: {detail}", ctx.env.iface),
                        1,
                        live_daemon.take(),
                    );
                }
            }
            Err(err) => {
                return ctx.fail_setup(
                    &format!("could not add addr {addr} on {}: {err}", ctx.env.iface),
                    1,
                    live_daemon.take(),
                );
            }
        }
    }
    log_cmd_stdout(ctx.runner, &["-o", "addr", "show", &ctx.env.iface], ctx.log);

    let have_v4 = matches!(
        ctx.runner
            .run("ip", &["-4", "addr", "show", "dev", &ctx.env.iface, "scope", "global"]),
        Ok(o) if o.success() && o.stdout.contains("inet ")
    );
    let have_v6 =
        !ipv6_disabled_on_iface(ctx.sysfs, &ctx.env.proc_sys_ipv6, &ctx.env.iface, tun_mtu)
            && matches!(
                ctx.runner
                    .run("ip", &["-6", "addr", "show", "dev", &ctx.env.iface, "scope", "global"]),
                Ok(o) if o.success() && o.stdout.contains("inet6")
            );
    ctx.log.log(if have_v4 {
        "tunnel IPv4: address present"
    } else {
        "tunnel IPv4: no IPv4 address in this profile"
    });
    ctx.log.log(if have_v6 {
        "tunnel IPv6: address present"
    } else {
        "tunnel IPv6: no global address in this profile"
    });

    if let Some(sig) = ctx.stop.received() {
        return ctx.abort_with_daemon(sig, live_daemon.take());
    }

    let tools = probe_firewall_tools(ctx.env.nat, have_v6, ctx.runner);
    if let Err(err) = configure_nat(
        ctx.env.mode,
        ctx.env.nat,
        &ctx.env.iface,
        &addresses,
        &underlay_ifs,
        have_v4,
        have_v6,
        &tools,
        ctx.runner,
        &mut ctx.applied.firewall,
        ctx.log,
    ) {
        return ctx.fail_setup(&err.to_string(), 1, live_daemon.take());
    }
    configure_mss(
        &ctx.env.iface,
        tun_mtu,
        have_v6,
        &tools,
        ctx.runner,
        &mut ctx.applied.firewall,
        ctx.log,
    );

    if let Some(sig) = ctx.stop.received() {
        return ctx.abort_with_daemon(sig, live_daemon.take());
    }

    if let Err(err) = apply_phase2_routes(
        ctx.effective,
        ctx.env.mode,
        ctx.env.block_unrouted_family,
        phase1,
        &ctx.env.iface,
        have_v4,
        have_v6,
        tun_mtu,
        &ctx.env.proc_sys_ipv6,
        ctx.runner,
        ctx.sysfs,
        &mut ctx.applied.routes,
        ctx.log,
    ) {
        return ctx.fail_setup(&err.to_string(), 1, live_daemon.take());
    }

    if let Some(sig) = ctx.stop.received() {
        return ctx.abort_with_daemon(sig, live_daemon.take());
    }

    enable_forwarding(
        have_v6,
        &ctx.env.proc_sys_ipv6,
        ctx.sysfs,
        &mut ctx.applied.sysctls,
        ctx.log,
    );

    ctx.log.log("state after setup:");
    log_cmd_stdout(ctx.runner, &["route", "show"], ctx.log);
    if !ipv6_disabled_in_kernel(ctx.sysfs, &ctx.env.proc_sys_ipv6) {
        log_cmd_stdout(ctx.runner, &["-6", "route", "show"], ctx.log);
    }

    // Forwarding and diagnostics can outlive the daemon. Check for a stop
    // after polling as well, since the signal can arrive during try_wait.
    match ctx.poll_daemon(&mut live_daemon) {
        Ok(Some(exit)) => early_exit = Some(exit),
        Ok(None) => {}
        Err(rc) => return rc,
    }
    if let Some(sig) = ctx.stop.received() {
        return ctx.abort_with_daemon(sig, live_daemon.take());
    }
    if let Some(exit) = early_exit {
        let rc = exit.exit_code();
        if supervising_self || rc != 0 {
            return ctx.fail_setup(
                &format!("daemon exited with status {rc} before setup completed"),
                rc.max(1),
                None,
            );
        }
    }

    ctx.log.log(&format!(
        "ready: {} up and policy installed (pid={daemon_pid})",
        ctx.env.iface
    ));
    ctx.log.log(&format!(
        "setup complete; waiting on daemon pid={daemon_pid}"
    ));

    let exit = match early_exit {
        Some(exit) => exit,
        None => match wait_reaping(&mut *live_daemon.take().expect("live daemon to wait on")) {
            Ok(exit) => exit,
            Err(err) => {
                ctx.log.log(&format!(
                    "WARN: wait on daemon pid={daemon_pid} failed: {err}"
                ));
                DaemonExit::Code(1)
            }
        },
    };
    ctx.stop.clear_daemon_pid();
    if let Some(sig) = ctx.stop.received() {
        let sig_name = if sig == libc::SIGINT { "INT" } else { "TERM" };
        ctx.log.log(&format!(
            "stop requested (SIG{sig_name}); daemon pid={daemon_pid} exited"
        ));
    }
    let preserve_guards = ctx.preserve_guards();
    ctx.applied
        .teardown(ctx.runner, ctx.sysfs, preserve_guards, ctx.log);

    let rc = exit.exit_code();
    ctx.log.log(&format!("daemon exited rc={rc}"));
    rc
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container::cmd::{CmdOutput, MockRunner, MockSysFs};
    use crate::container::VecLog;
    use crate::crypto::PrivateKey;
    use std::cell::RefCell;
    use std::collections::{HashMap, VecDeque};
    use std::os::fd::IntoRawFd;
    use std::os::unix::net::UnixListener;
    use std::rc::Rc;
    use std::sync::atomic::AtomicU64;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn tempdir(prefix: &str) -> PathBuf {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("awg-rt-{prefix}-{}-{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn ok_out(stdout: &str) -> CmdOutput {
        CmdOutput {
            status_code: 0,
            stdout: stdout.to_string(),
            stderr: String::new(),
        }
    }

    fn fail_out(stderr: &str) -> CmdOutput {
        CmdOutput {
            status_code: 1,
            stdout: String::new(),
            stderr: stderr.to_string(),
        }
    }

    fn priv_hex(seed: u8) -> String {
        PrivateKey::from_bytes([seed; 32]).to_hex()
    }

    fn pub_hex(seed: u8) -> String {
        PrivateKey::from_bytes([seed; 32]).public_key().to_hex()
    }

    fn client_full_conf() -> String {
        format!(
            "[Interface]\nPrivateKey = {}\nAddress = 10.8.0.2/24, fd00::2/64\n\n\
             [Peer]\nPublicKey = {}\nEndpoint = 198.51.100.7:51820\nAllowedIPs = 0.0.0.0/0, ::/0\n",
            priv_hex(1),
            pub_hex(2)
        )
    }

    fn client_split_conf() -> String {
        format!(
            "[Interface]\nPrivateKey = {}\nAddress = 10.8.0.2/24\n\n\
             [Peer]\nPublicKey = {}\nEndpoint = 198.51.100.7:51820\nAllowedIPs = 10.20.0.0/16\n",
            priv_hex(1),
            pub_hex(2)
        )
    }

    fn server_conf() -> String {
        format!(
            "[Interface]\nPrivateKey = {}\nAddress = 10.9.0.1/24\nListenPort = 51820\n\n\
             [Peer]\nPublicKey = {}\nAllowedIPs = 10.9.0.2/32\n",
            priv_hex(3),
            pub_hex(4)
        )
    }

    #[derive(Default)]
    struct MockDaemonState {
        signals_sent: Vec<i32>,
        try_waits: VecDeque<io::Result<Option<DaemonExit>>>,
        wait_result: Option<io::Result<DaemonExit>>,
        on_try_wait: Option<Box<dyn FnOnce()>>,
        on_wait: Option<Box<dyn FnMut()>>,
        waited: bool,
    }

    struct MockDaemonHandle {
        pid: u32,
        state: Rc<RefCell<MockDaemonState>>,
    }

    impl DaemonHandle for MockDaemonHandle {
        fn pid(&self) -> u32 {
            self.pid
        }

        fn try_wait(&mut self) -> io::Result<Option<DaemonExit>> {
            let mut st = self.state.borrow_mut();
            if let Some(cb) = st.on_try_wait.take() {
                cb();
            }
            st.try_waits.pop_front().unwrap_or(Ok(None))
        }

        fn wait(&mut self) -> io::Result<DaemonExit> {
            let mut st = self.state.borrow_mut();
            st.waited = true;
            if let Some(mut cb) = st.on_wait.take() {
                drop(st);
                cb();
                st = self.state.borrow_mut();
            }
            st.wait_result.take().unwrap_or(Ok(DaemonExit::Code(0)))
        }

        fn send_signal(&mut self, sig: i32) -> io::Result<()> {
            self.state.borrow_mut().signals_sent.push(sig);
            Ok(())
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum HandoffKind {
        Memfd,
        FilePath(PathBuf),
    }

    #[derive(Debug, Clone)]
    struct RecordedSpawn {
        bin: PathBuf,
        iface: String,
        log_level: String,
        wg_mtu: u32,
        handoff: HandoffKind,
    }

    struct MockDaemonSpawner {
        self_exe: PathBuf,
        executables: Vec<PathBuf>,
        spawns: Vec<RecordedSpawn>,
        spawn_errors: VecDeque<io::Error>,
        handle_state: Rc<RefCell<MockDaemonState>>,
        on_spawn: Option<Box<dyn FnMut()>>,
    }

    impl MockDaemonSpawner {
        fn new() -> Self {
            Self {
                self_exe: PathBuf::from("/usr/local/bin/amnezia-rs"),
                executables: Vec::new(),
                spawns: Vec::new(),
                spawn_errors: VecDeque::new(),
                handle_state: Rc::new(RefCell::new(MockDaemonState::default())),
                on_spawn: None,
            }
        }
    }

    impl DaemonSpawner for MockDaemonSpawner {
        fn resolve_self_exe(&self) -> io::Result<PathBuf> {
            Ok(self.self_exe.clone())
        }

        fn is_executable(&self, path: &Path) -> bool {
            self.executables.iter().any(|p| p == path)
        }

        fn spawn(&mut self, spec: &DaemonLaunchSpec<'_>) -> io::Result<Box<dyn DaemonHandle>> {
            if let Some(err) = self.spawn_errors.pop_front() {
                return Err(err);
            }
            let handoff = match spec.handoff {
                ConfigHandoff::Memfd(_) => HandoffKind::Memfd,
                ConfigHandoff::FilePath(p) => HandoffKind::FilePath(p.to_path_buf()),
            };
            self.spawns.push(RecordedSpawn {
                bin: spec.bin.to_path_buf(),
                iface: spec.iface.to_string(),
                log_level: spec.log_level.to_string(),
                wg_mtu: spec.wg_mtu,
                handoff,
            });
            if let Some(cb) = self.on_spawn.as_mut() {
                cb();
            }
            Ok(Box::new(MockDaemonHandle {
                pid: 4242,
                state: Rc::clone(&self.handle_state),
            }))
        }
    }

    struct MockStopSignal {
        sig: RefCell<Option<i32>>,
        trigger_after_set_pid: RefCell<Option<i32>>,
        pid_history: RefCell<Vec<Option<i32>>>,
    }

    impl MockStopSignal {
        fn none() -> Self {
            Self {
                sig: RefCell::new(None),
                trigger_after_set_pid: RefCell::new(None),
                pid_history: RefCell::new(Vec::new()),
            }
        }

        fn preset(sig: i32) -> Self {
            Self {
                sig: RefCell::new(Some(sig)),
                trigger_after_set_pid: RefCell::new(None),
                pid_history: RefCell::new(Vec::new()),
            }
        }

        fn trigger_on_set_pid(sig: i32) -> Self {
            Self {
                sig: RefCell::new(None),
                trigger_after_set_pid: RefCell::new(Some(sig)),
                pid_history: RefCell::new(Vec::new()),
            }
        }
    }

    impl StopSignal for MockStopSignal {
        fn received(&self) -> Option<i32> {
            *self.sig.borrow()
        }

        fn set_daemon_pid(&self, pid: i32) {
            self.pid_history.borrow_mut().push(Some(pid));
            if let Some(sig) = self.trigger_after_set_pid.borrow_mut().take() {
                *self.sig.borrow_mut() = Some(sig);
            }
        }

        fn clear_daemon_pid(&self) {
            self.pid_history.borrow_mut().push(None);
        }
    }

    struct MockReadinessProbe {
        responses: VecDeque<bool>,
        default_ready: bool,
        probed_paths: Vec<PathBuf>,
        sleeps: u32,
    }

    impl MockReadinessProbe {
        fn always(ready: bool) -> Self {
            Self {
                responses: VecDeque::new(),
                default_ready: ready,
                probed_paths: Vec::new(),
                sleeps: 0,
            }
        }
    }

    impl ReadinessProbe for MockReadinessProbe {
        fn uapi_ready(&mut self, socket_path: &Path) -> bool {
            self.probed_paths.push(socket_path.to_path_buf());
            self.responses.pop_front().unwrap_or(self.default_ready)
        }

        fn sleep_tick(&mut self) {
            self.sleeps += 1;
        }
    }

    fn base_sysfs(iface: &str) -> MockSysFs {
        let mut sysfs = MockSysFs::new();
        sysfs.add_file("/dev/net/tun", "");
        sysfs.add_file("/sys/class/net/eth0/mtu", "1500\n");
        sysfs.add_file(format!("/sys/class/net/{iface}/mtu"), "1280\n");
        sysfs.add_file("/proc/sys/net/ipv4/ip_forward", "0\n");
        sysfs.add_file("/proc/sys/net/ipv6/conf/all/disable_ipv6", "0\n");
        sysfs.add_file("/proc/sys/net/ipv6/conf/all/forwarding", "0\n");
        sysfs.add_file(
            format!("/proc/sys/net/ipv6/conf/{iface}/disable_ipv6"),
            "0\n",
        );
        sysfs
    }

    fn env_map(pairs: Vec<(&str, String)>) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> =
            pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
        move |k| map.get(k).cloned()
    }

    fn standard_runner(
        iface: &str,
        link_flag: Rc<RefCell<bool>>,
        fail_v4_default_replace: bool,
    ) -> MockRunner {
        let has_default_v4 = Rc::new(RefCell::new(true));
        let has_default_v6 = Rc::new(RefCell::new(true));
        let iface_name = iface.to_string();
        let mut runner = MockRunner::with_commands(&["ip", "iptables", "ip6tables"]);
        runner.set_handler(move |prog, args| match (prog, args) {
            ("ip", ["link", "show", name]) if *name == iface_name => {
                if *link_flag.borrow() {
                    Ok(ok_out(&format!("5: {name}: <POINTOPOINT,UP> mtu 1280\n")))
                } else {
                    Ok(fail_out("Device does not exist"))
                }
            }
            ("ip", ["route", "show", "default"]) => {
                if *has_default_v4.borrow() {
                    Ok(ok_out("default via 172.17.0.1 dev eth0\n"))
                } else {
                    Ok(ok_out(""))
                }
            }
            ("ip", ["route", "del", "default"]) => {
                *has_default_v4.borrow_mut() = false;
                Ok(ok_out(""))
            }
            ("ip", ["-6", "route", "show", "default"]) => {
                if *has_default_v6.borrow() {
                    Ok(ok_out("default via fe80::1 dev eth0\n"))
                } else {
                    Ok(ok_out(""))
                }
            }
            ("ip", ["-6", "route", "del", "default"]) => {
                *has_default_v6.borrow_mut() = false;
                Ok(ok_out(""))
            }
            ("ip", ["route", "get", "198.51.100.7"]) => Ok(ok_out(
                "198.51.100.7 via 172.17.0.1 dev eth0 src 172.17.0.2\n",
            )),
            ("ip", ["route", "replace", "0.0.0.0/0", "dev", _]) if fail_v4_default_replace => {
                Ok(fail_out("RTNETLINK answers: Operation not permitted"))
            }
            ("ip", ["route", "show"]) | ("ip", ["-6", "route", "show"]) => Ok(ok_out("")),
            ("ip", ["route", "show", "exact", _]) | ("ip", ["-6", "route", "show", "exact", _]) => {
                Ok(ok_out(""))
            }
            ("ip", ["-4", "addr", "show", "dev", _, "scope", "global"]) => {
                Ok(ok_out("5: awg0    inet 10.8.0.2/24 scope global awg0\n"))
            }
            ("ip", ["-6", "addr", "show", "dev", _, "scope", "global"]) => {
                Ok(ok_out("5: awg0    inet6 fd00::2/64 scope global\n"))
            }
            ("iptables", ["-t", _, "-L", _]) | ("ip6tables", ["-t", _, "-L", _]) => Ok(ok_out("")),
            ("iptables", ["-t", _, "-C", ..]) | ("ip6tables", ["-t", _, "-C", ..]) => {
                Ok(fail_out("No chain/target/match"))
            }
            ("iptables", ["-t", _, "-S", _]) | ("ip6tables", ["-t", _, "-S", _]) => Ok(ok_out("")),
            _ => Ok(ok_out("")),
        });
        runner
    }

    fn probe_reply(reply: &[u8]) -> bool {
        let dir = tempdir("uapi-response");
        let sock = dir.join("test.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let ready = std::thread::scope(|scope| {
            scope.spawn(|| {
                let (mut conn, _) = listener.accept().unwrap();
                let mut request = [0; 7];
                conn.read_exact(&mut request).unwrap();
                assert_eq!(&request, b"get=1\n\n");
                // The probe can close as soon as it sees an invalid response.
                let _ = conn.write_all(reply);
            });
            probe_uapi_ready(&sock)
        });
        std::fs::remove_dir_all(dir).unwrap();
        ready
    }

    #[test]
    fn probe_uapi_ready_accepts_valid_and_rejects_errors() {
        assert!(probe_reply(b"private_key=00\nerrno=0\n\n"));
        assert!(!probe_reply(b"errno=-22\n\n"));
        assert!(!probe_reply(b"private_key=00\n"));
        let dir = tempdir("uapi-probe");
        assert!(!probe_uapi_ready(&dir.join("missing.sock")));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn readiness_accepts_large_peer_dumps() {
        let mut reply = b"protocol_version=1\nrx_bytes=0\ntx_bytes=0\n".repeat(30_000);
        reply.extend_from_slice(b"errno=0\n\n");
        // Exercise the parser without imposing a wall-clock limit under emulation.
        let mut input = reply.as_slice();
        assert!(read_ready_reply(|buf| input.read(buf)));
    }

    #[test]
    fn readiness_checks_maximum_field_length() {
        let max = crate::awg::obfchain::MAX_SPEC_LEN;
        for len in [max, max + 1] {
            // The first field puts the large one across a buffer boundary.
            let reply = format!("jc=1\ni1={}\nerrno=0\n\n", "x".repeat(len));
            let mut input = reply.as_bytes();
            assert_eq!(read_ready_reply(|buf| input.read(buf)), len == max);
        }
    }

    #[test]
    fn readiness_handles_split_status_and_multibyte_values() {
        let reply = b"i1=\xc3\xa9\nerrno=0\n\n";
        for split in 1..reply.len() {
            let mut chunks = [&reply[..split], &reply[split..]].into_iter();
            assert!(read_ready_reply(|buf| {
                let chunk = chunks.next().unwrap_or_default();
                buf[..chunk.len()].copy_from_slice(chunk);
                Ok(chunk.len())
            }));
        }
    }

    #[test]
    fn readiness_rejects_stalled_replies() {
        let dir = tempdir("uapi-stall");
        let sock = dir.join("test.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut request = [0; 7];
            conn.read_exact(&mut request).unwrap();
            conn.write_all(b"errno=0\n").unwrap();
            // Keep the response open. A stalled probe must close its side first.
            conn.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            assert_eq!(conn.read(&mut [0]).unwrap(), 0);
        });
        assert!(!probe_uapi_ready(&sock));
        server.join().unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn readiness_requires_a_terminal_success_line() {
        assert!(probe_reply(b"errno=0\n"));
        assert!(!probe_reply(b"errno=0"));
        assert!(!probe_reply(b"errno=0\nerrno=-22\n\n"));
        assert!(!probe_reply(b"errno=-22\nerrno=0\n\n"));
        assert!(!probe_reply(b"errno=0\nrx_bytes=0\n\n"));
        assert!(!probe_reply(b"i1=\xff\nerrno=0\n\n"));
    }

    #[test]
    fn stage_config_memfd_round_trip() {
        let raw = format!("mtu=1360\nprivate_key={}\n", priv_hex(9));
        let cfg = ConfigFile::parse(&raw).unwrap();
        let fd = stage_config_memfd(&cfg).unwrap();
        // SAFETY: `fd` is an open owned file descriptor.
        let file = unsafe { std::fs::File::from_raw_fd(fd.into_raw_fd()) };
        let round_tripped = ConfigFile::read_file(file).unwrap();
        assert_eq!(round_tripped, cfg);
    }

    #[test]
    fn happy_path_client_full_tunnel_memfd_uapi_and_fail_closed_teardown() {
        let root = tempdir("client-full");
        let cfg_dir = root.join("config");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        std::fs::write(cfg_dir.join("client.conf"), client_full_conf()).unwrap();

        let mut sysfs = base_sysfs("awg0");
        let mut spawner = MockDaemonSpawner::new();
        let link_ready = Rc::new(RefCell::new(false));
        let link_flag = Rc::clone(&link_ready);
        spawner.on_spawn = Some(Box::new(move || {
            *link_flag.borrow_mut() = true;
        }));
        let mut runner = standard_runner("awg0", Rc::clone(&link_ready), false);

        let stop = MockStopSignal::none();
        let mut probe = MockReadinessProbe::always(true);
        let uapi_dir = root.join("uapi");
        let options = RuntimeOptions {
            uapi_dir: uapi_dir.clone(),
            allow_dns: false,
        };
        let lookup = env_map(vec![("AWG_CONFIG_DIR", cfg_dir.display().to_string())]);
        let mut log = VecLog::new();

        let rc = run_container_with(
            None,
            &lookup,
            &mut runner,
            &mut sysfs,
            &mut spawner,
            &stop,
            &mut probe,
            &options,
            &mut log,
        );

        assert_eq!(rc, 0);
        assert_eq!(spawner.spawns.len(), 1);
        assert_eq!(
            spawner.spawns[0].bin,
            PathBuf::from("/usr/local/bin/amnezia-rs")
        );
        assert_eq!(spawner.spawns[0].iface, "awg0");
        assert_eq!(spawner.spawns[0].log_level, "info");
        assert_eq!(spawner.spawns[0].wg_mtu, 1280);
        assert_eq!(spawner.spawns[0].handoff, HandoffKind::Memfd);
        assert_eq!(probe.probed_paths, vec![uapi_dir.join("awg0.sock")]);
        assert!(log.contains("uapi: "));
        assert!(log.contains("ready: awg0 up and policy installed (pid=4242)"));
        assert!(log.contains("daemon exited rc=0"));

        // Teardown deleted owned tunnel routes, owned NAT/MSS rules, and flipped sysctls.
        assert!(runner
            .calls
            .iter()
            .any(|(p, a)| p == "ip" && a == &vec!["route", "del", "0.0.0.0/0", "dev", "awg0"]));
        assert!(runner.calls.iter().any(|(p, a)| {
            p == "ip" && a == &vec!["-6", "route", "del", "::/0", "dev", "awg0"]
        }));
        assert!(runner
            .calls
            .iter()
            .any(|(p, a)| p == "iptables" && a.contains(&"-D".to_string())));
        assert!(runner
            .calls
            .iter()
            .any(|(p, a)| p == "ip6tables" && a.contains(&"-D".to_string())));
        // Full-tunnel teardown must preserve owned endpoint pins and unreachable guards.
        assert!(!runner.calls.iter().any(|(p, a)| p == "ip"
            && a.starts_with(&["route".into(), "del".into(), "198.51.100.7/32".into()])));
        assert!(
            !runner
                .calls
                .iter()
                .any(|(_, a)| a.contains(&"unreachable".to_string())
                    && a.contains(&"del".to_string()))
        );
        assert_eq!(sysfs.get_file("/proc/sys/net/ipv4/ip_forward"), Some("0"));
        assert_eq!(
            sysfs.get_file("/proc/sys/net/ipv6/conf/all/forwarding"),
            Some("0")
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn happy_path_server_mode_preserves_operator_rules_and_preexisting_ip_forward() {
        let root = tempdir("server-mode");
        let cfg_dir = root.join("config");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        std::fs::write(cfg_dir.join("server.conf"), server_conf()).unwrap();

        let mut sysfs = base_sysfs("awg0");
        sysfs.add_file("/proc/sys/net/ipv4/ip_forward", "1\n");

        let mut spawner = MockDaemonSpawner::new();
        let link_ready = Rc::new(RefCell::new(false));
        let link_flag = Rc::clone(&link_ready);
        spawner.on_spawn = Some(Box::new(move || {
            *link_flag.borrow_mut() = true;
        }));
        let link_flag_r = Rc::clone(&link_ready);

        let mut runner = MockRunner::with_commands(&["ip", "iptables"]);
        runner.set_handler(move |prog, args| match (prog, args) {
            ("ip", ["link", "show", "awg0"]) => {
                if *link_flag_r.borrow() {
                    Ok(ok_out("5: awg0: <POINTOPOINT,UP> mtu 1280\n"))
                } else {
                    Ok(fail_out("not found"))
                }
            }
            ("ip", ["route", "show", "default"]) => Ok(ok_out("default via 172.17.0.1 dev eth0\n")),
            ("ip", ["-4", "addr", "show", "dev", "awg0", "scope", "global"]) => {
                Ok(ok_out("5: awg0    inet 10.9.0.1/24 scope global awg0\n"))
            }
            ("ip", ["-6", "addr", "show", "dev", "awg0", "scope", "global"]) => Ok(ok_out("")),
            ("iptables", ["-t", _, "-C", ..]) => Ok(fail_out("missing")),
            ("iptables", ["-t", "nat", "-S", "POSTROUTING"]) => Ok(ok_out(
                "-P POSTROUTING ACCEPT\n-A POSTROUTING -o docker0 -j MASQUERADE\n",
            )),
            _ => Ok(ok_out("")),
        });

        let stop = MockStopSignal::none();
        let mut probe = MockReadinessProbe::always(true);
        let options = RuntimeOptions {
            uapi_dir: root.join("uapi"),
            allow_dns: false,
        };
        let lookup = env_map(vec![
            ("AWG_CONFIG_DIR", cfg_dir.display().to_string()),
            ("AWG_MODE", "server".to_string()),
        ]);
        let mut log = VecLog::new();

        let rc = run_container_with(
            None,
            &lookup,
            &mut runner,
            &mut sysfs,
            &mut spawner,
            &stop,
            &mut probe,
            &options,
            &mut log,
        );

        assert_eq!(rc, 0);
        // Tagged server NAT installed and later deleted on teardown.
        assert!(runner.calls.iter().any(|(p, a)| {
            p == "iptables"
                && a == &vec![
                    "-t",
                    "nat",
                    "-A",
                    "POSTROUTING",
                    "-o",
                    "eth0",
                    "-m",
                    "comment",
                    "--comment",
                    "amnezia-rs:server-nat:awg0",
                    "-j",
                    "MASQUERADE",
                ]
        }));
        assert!(runner.calls.iter().any(|(p, a)| {
            p == "iptables"
                && a == &vec![
                    "-t",
                    "nat",
                    "-D",
                    "POSTROUTING",
                    "-o",
                    "eth0",
                    "-m",
                    "comment",
                    "--comment",
                    "amnezia-rs:server-nat:awg0",
                    "-j",
                    "MASQUERADE",
                ]
        }));
        // Pre-existing docker0 operator rule is never deleted.
        assert!(!runner
            .calls
            .iter()
            .any(|(_, a)| a.contains(&"docker0".to_string()) && a.contains(&"-D".to_string())));
        // Owned tunnel route deleted on teardown.
        assert!(runner.calls.iter().any(|(p, a)| {
            p == "ip" && a == &vec!["route", "del", "10.9.0.2/32", "dev", "awg0"]
        }));
        // Pre-existing ip_forward=1 is preserved!
        assert_eq!(sysfs.get_file("/proc/sys/net/ipv4/ip_forward"), Some("1\n"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn preexisting_iface_refuses_without_flushing_or_blocking_routes() {
        let root = tempdir("preexisting-iface");
        let cfg_dir = root.join("config");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        std::fs::write(cfg_dir.join("client.conf"), client_full_conf()).unwrap();

        let mut sysfs = base_sysfs("awg0");
        let mut runner = standard_runner("awg0", Rc::new(RefCell::new(true)), false);
        let mut spawner = MockDaemonSpawner::new();
        let stop = MockStopSignal::none();
        let mut probe = MockReadinessProbe::always(true);
        let options = RuntimeOptions {
            uapi_dir: root.join("uapi"),
            allow_dns: false,
        };
        let lookup = env_map(vec![("AWG_CONFIG_DIR", cfg_dir.display().to_string())]);
        let mut log = VecLog::new();

        let rc = run_container_with(
            None,
            &lookup,
            &mut runner,
            &mut sysfs,
            &mut spawner,
            &stop,
            &mut probe,
            &options,
            &mut log,
        );

        assert_eq!(rc, 1);
        assert!(log.contains("FATAL: awg0 already exists before daemon start"));
        assert!(spawner.spawns.is_empty());
        assert!(!runner
            .calls
            .iter()
            .any(|(p, a)| p == "ip"
                && (a.contains(&"del".into()) || a.contains(&"unreachable".into()))));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn invalid_wg_mtu_blocks_full_tunnel_when_safe_only() {
        let root = tempdir("bad-mtu");
        let cfg_dir = root.join("config");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        std::fs::write(cfg_dir.join("client.conf"), client_full_conf()).unwrap();

        // 1. Full tunnel + interface absent -> blocks defaults.
        let mut sysfs = base_sysfs("awg0");
        let mut runner = standard_runner("awg0", Rc::new(RefCell::new(false)), false);
        let mut spawner = MockDaemonSpawner::new();
        let stop = MockStopSignal::none();
        let mut probe = MockReadinessProbe::always(true);
        let options = RuntimeOptions {
            uapi_dir: root.join("uapi"),
            allow_dns: false,
        };
        let lookup = env_map(vec![
            ("AWG_CONFIG_DIR", cfg_dir.display().to_string()),
            ("WG_MTU", "10".to_string()),
        ]);
        let mut log = VecLog::new();
        let rc = run_container_with(
            None,
            &lookup,
            &mut runner,
            &mut sysfs,
            &mut spawner,
            &stop,
            &mut probe,
            &options,
            &mut log,
        );
        assert_eq!(rc, 1);
        assert!(runner
            .calls
            .iter()
            .any(|(p, a)| p == "ip" && a == &vec!["route", "replace", "unreachable", "0.0.0.0/0"]));
        assert!(runner.calls.iter().any(|(p, a)| {
            p == "ip" && a == &vec!["-6", "route", "replace", "unreachable", "::/0"]
        }));

        // 2. Full tunnel + interface already exists -> does NOT block defaults.
        let mut runner2 = standard_runner("awg0", Rc::new(RefCell::new(true)), false);
        let mut log2 = VecLog::new();
        let rc2 = run_container_with(
            None,
            &lookup,
            &mut runner2,
            &mut sysfs,
            &mut spawner,
            &stop,
            &mut probe,
            &options,
            &mut log2,
        );
        assert_eq!(rc2, 1);
        assert!(!runner2
            .calls
            .iter()
            .any(|(_, a)| a.contains(&"unreachable".to_string())));

        // 3. Split tunnel + interface absent -> does NOT block defaults.
        std::fs::write(cfg_dir.join("client.conf"), client_split_conf()).unwrap();
        let mut runner3 = standard_runner("awg0", Rc::new(RefCell::new(false)), false);
        let mut log3 = VecLog::new();
        let rc3 = run_container_with(
            None,
            &lookup,
            &mut runner3,
            &mut sysfs,
            &mut spawner,
            &stop,
            &mut probe,
            &options,
            &mut log3,
        );
        assert_eq!(rc3, 1);
        assert!(!runner3
            .calls
            .iter()
            .any(|(_, a)| a.contains(&"unreachable".to_string())));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn early_daemon_crash_fails_closed_and_maps_exit_code() {
        let root = tempdir("early-crash");
        let cfg_dir = root.join("config");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        std::fs::write(cfg_dir.join("client.conf"), client_full_conf()).unwrap();

        for (exit_code, expected_rc) in [(42, 42), (0, 1)] {
            let mut sysfs = base_sysfs("awg0");
            let mut runner = standard_runner("awg0", Rc::new(RefCell::new(false)), false);
            let mut spawner = MockDaemonSpawner::new();
            spawner
                .handle_state
                .borrow_mut()
                .try_waits
                .push_back(Ok(Some(DaemonExit::Code(exit_code))));
            let stop = MockStopSignal::none();
            let mut probe = MockReadinessProbe::always(true);
            let options = RuntimeOptions {
                uapi_dir: root.join("uapi"),
                allow_dns: false,
            };
            let lookup = env_map(vec![("AWG_CONFIG_DIR", cfg_dir.display().to_string())]);
            let mut log = VecLog::new();

            let rc = run_container_with(
                None,
                &lookup,
                &mut runner,
                &mut sysfs,
                &mut spawner,
                &stop,
                &mut probe,
                &options,
                &mut log,
            );
            assert_eq!(rc, expected_rc);
            assert!(log.contains(&format!(
                "daemon exited with status {exit_code} before awg0 appeared"
            )));
            assert!(runner.calls.iter().any(|(p, a)| {
                p == "ip" && a == &vec!["route", "replace", "unreachable", "0.0.0.0/0"]
            }));
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn link_and_uapi_timeouts_kill_daemon_and_fail_closed() {
        let root = tempdir("timeouts");
        let cfg_dir = root.join("config");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        std::fs::write(cfg_dir.join("client.conf"), client_full_conf()).unwrap();

        // 1. Link timeout.
        let mut sysfs = base_sysfs("awg0");
        let mut runner = standard_runner("awg0", Rc::new(RefCell::new(false)), false);
        let mut spawner = MockDaemonSpawner::new();
        let stop = MockStopSignal::none();
        let mut probe = MockReadinessProbe::always(true);
        let options = RuntimeOptions {
            uapi_dir: root.join("uapi"),
            allow_dns: false,
        };
        let lookup = env_map(vec![
            ("AWG_CONFIG_DIR", cfg_dir.display().to_string()),
            ("AWG_TUN_WAIT_TICKS", "3".to_string()),
        ]);
        let mut log = VecLog::new();
        let rc = run_container_with(
            None,
            &lookup,
            &mut runner,
            &mut sysfs,
            &mut spawner,
            &stop,
            &mut probe,
            &options,
            &mut log,
        );
        assert_eq!(rc, 1);
        assert!(log.contains("FATAL: awg0 did not appear (timed out after 3x0.1s)"));
        assert_eq!(
            spawner.handle_state.borrow().signals_sent,
            vec![libc::SIGTERM]
        );
        assert!(spawner.handle_state.borrow().waited);
        assert_eq!(probe.sleeps, 2);

        // 2. Link appears, UAPI never becomes ready.
        let mut spawner2 = MockDaemonSpawner::new();
        let link_ready = Rc::new(RefCell::new(false));
        let link_flag = Rc::clone(&link_ready);
        spawner2.on_spawn = Some(Box::new(move || {
            *link_flag.borrow_mut() = true;
        }));
        let mut runner2 = standard_runner("awg0", Rc::clone(&link_ready), false);
        let mut probe2 = MockReadinessProbe::always(false);
        let mut log2 = VecLog::new();
        let rc2 = run_container_with(
            None,
            &lookup,
            &mut runner2,
            &mut sysfs,
            &mut spawner2,
            &stop,
            &mut probe2,
            &options,
            &mut log2,
        );
        assert_eq!(rc2, 1);
        assert!(
            log2.contains("FATAL: awg0 UAPI socket did not become ready (timed out after 3x0.1s)")
        );
        assert_eq!(
            spawner2.handle_state.borrow().signals_sent,
            vec![libc::SIGTERM]
        );
        assert!(runner2.calls.iter().any(|(p, a)| {
            p == "ip" && a == &vec!["route", "replace", "unreachable", "0.0.0.0/0"]
        }));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn readiness_is_not_announced_after_final_setup_is_cancelled_or_child_exits() {
        enum Interrupt {
            Stop,
            StopDuringPoll,
            Exit(i32),
        }
        struct SetupLog {
            log: VecLog,
            stop: Rc<MockStopSignal>,
            child: Rc<RefCell<MockDaemonState>>,
            interrupt: Interrupt,
        }
        impl LogSink for SetupLog {
            fn log(&mut self, msg: &str) {
                if msg == "state after setup:" {
                    match self.interrupt {
                        Interrupt::Stop => *self.stop.sig.borrow_mut() = Some(libc::SIGTERM),
                        Interrupt::StopDuringPoll => {
                            let stop = Rc::clone(&self.stop);
                            self.child.borrow_mut().on_try_wait = Some(Box::new(move || {
                                *stop.sig.borrow_mut() = Some(libc::SIGTERM);
                            }));
                        }
                        Interrupt::Exit(code) => self
                            .child
                            .borrow_mut()
                            .try_waits
                            .push_back(Ok(Some(DaemonExit::Code(code)))),
                    }
                }
                self.log.log(msg);
            }
        }

        let root = tempdir("late-stop");
        let cfg_dir = root.join("config");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        std::fs::write(cfg_dir.join("client.conf"), client_split_conf()).unwrap();
        let lookup = env_map(vec![("AWG_CONFIG_DIR", cfg_dir.display().to_string())]);

        for interrupt in [
            Interrupt::Stop,
            Interrupt::StopDuringPoll,
            Interrupt::Exit(0),
            Interrupt::Exit(42),
        ] {
            let stop = Rc::new(MockStopSignal::none());
            let mut spawner = MockDaemonSpawner::new();
            let link = Rc::new(RefCell::new(false));
            let mut runner = standard_runner("awg0", Rc::clone(&link), false);
            spawner.on_spawn = Some(Box::new(move || *link.borrow_mut() = true));
            let mut log = SetupLog {
                log: VecLog::new(),
                stop: Rc::clone(&stop),
                child: Rc::clone(&spawner.handle_state),
                interrupt,
            };
            let rc = run_container_with(
                None,
                &lookup,
                &mut runner,
                &mut base_sysfs("awg0"),
                &mut spawner,
                stop.as_ref(),
                &mut MockReadinessProbe::always(true),
                &RuntimeOptions::default(),
                &mut log,
            );
            assert!(log.log.contains("state after setup:"));
            assert!(!log.log.contains("ready: awg0"));
            assert!(!log
                .log
                .lines
                .iter()
                .any(|line| line.starts_with("setup complete;")));
            assert_eq!(*stop.pid_history.borrow(), [Some(4242), None]);
            if let Interrupt::Exit(code) = log.interrupt {
                assert_eq!(rc, code.max(1));
                assert!(!spawner.handle_state.borrow().waited);
                assert!(spawner.handle_state.borrow().signals_sent.is_empty());
            } else {
                assert!(log.log.contains("aborting setup"));
                assert!(spawner.handle_state.borrow().waited);
                assert_eq!(spawner.handle_state.borrow().signals_sent, [libc::SIGTERM]);
            }
            assert!(runner.calls.iter().any(|(p, args)| {
                p == "ip" && args == &["route", "del", "10.20.0.0/16", "dev", "awg0"]
            }));
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn partial_setup_failure_kills_daemon_and_tears_down_preserving_guards() {
        let root = tempdir("partial-fail");
        let cfg_dir = root.join("config");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        std::fs::write(cfg_dir.join("client.conf"), client_full_conf()).unwrap();

        let mut sysfs = base_sysfs("awg0");
        let mut spawner = MockDaemonSpawner::new();
        let link_ready = Rc::new(RefCell::new(false));
        let link_flag = Rc::clone(&link_ready);
        spawner.on_spawn = Some(Box::new(move || {
            *link_flag.borrow_mut() = true;
        }));

        // Fail during Phase 2 route installation for `0.0.0.0/0` AFTER NAT/MSS rules were installed!
        let mut runner = standard_runner("awg0", Rc::clone(&link_ready), true);

        let stop = MockStopSignal::none();
        let mut probe = MockReadinessProbe::always(true);
        let options = RuntimeOptions {
            uapi_dir: root.join("uapi"),
            allow_dns: false,
        };
        let lookup = env_map(vec![("AWG_CONFIG_DIR", cfg_dir.display().to_string())]);
        let mut log = VecLog::new();

        let rc = run_container_with(
            None,
            &lookup,
            &mut runner,
            &mut sysfs,
            &mut spawner,
            &stop,
            &mut probe,
            &options,
            &mut log,
        );

        assert_eq!(rc, 1);
        assert!(log.contains("FATAL: could not install route 0.0.0.0/0 dev awg0"));
        assert_eq!(
            spawner.handle_state.borrow().signals_sent,
            vec![libc::SIGTERM]
        );
        assert!(spawner.handle_state.borrow().waited);
        // Owned firewall rules torn down.
        assert!(runner
            .calls
            .iter()
            .any(|(p, a)| p == "iptables" && a.contains(&"-D".to_string())));
        // Fail-closed unreachable guards installed & endpoint pin preserved.
        assert!(runner.calls.iter().any(|(p, a)| {
            p == "ip" && a == &vec!["route", "replace", "unreachable", "0.0.0.0/0"]
        }));
        assert!(!runner.calls.iter().any(|(p, a)| {
            p == "ip" && a.starts_with(&["route".into(), "del".into(), "198.51.100.7/32".into()])
        }));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn stop_signals_before_and_after_daemon_launch() {
        let root = tempdir("stop-signals");
        let cfg_dir = root.join("config");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        std::fs::write(cfg_dir.join("client.conf"), client_full_conf()).unwrap();
        let lookup = env_map(vec![("AWG_CONFIG_DIR", cfg_dir.display().to_string())]);
        let options = RuntimeOptions {
            uapi_dir: root.join("uapi"),
            allow_dns: false,
        };

        // 1. Pre-launch SIGINT -> 130, SIGTERM -> 143.
        for (sig, expected_rc) in [(libc::SIGINT, 130), (libc::SIGTERM, 143)] {
            let mut sysfs = base_sysfs("awg0");
            let mut runner = standard_runner("awg0", Rc::new(RefCell::new(false)), false);
            let mut spawner = MockDaemonSpawner::new();
            let stop = MockStopSignal::preset(sig);
            let mut probe = MockReadinessProbe::always(true);
            let mut log = VecLog::new();
            let rc = run_container_with(
                None,
                &lookup,
                &mut runner,
                &mut sysfs,
                &mut spawner,
                &stop,
                &mut probe,
                &options,
                &mut log,
            );
            assert_eq!(rc, expected_rc);
            assert!(spawner.spawns.is_empty());
            assert!(log.contains("aborting setup because stop was requested"));
        }

        // 2. Stop arriving right after daemon launch (when daemon PID is registered).
        let mut sysfs = base_sysfs("awg0");
        let mut runner = standard_runner("awg0", Rc::new(RefCell::new(false)), false);
        let mut spawner = MockDaemonSpawner::new();
        spawner.handle_state.borrow_mut().wait_result = Some(Ok(DaemonExit::Signal(libc::SIGTERM)));
        let stop = MockStopSignal::trigger_on_set_pid(libc::SIGTERM);
        let mut probe = MockReadinessProbe::always(true);
        let mut log = VecLog::new();
        let rc = run_container_with(
            None,
            &lookup,
            &mut runner,
            &mut sysfs,
            &mut spawner,
            &stop,
            &mut probe,
            &options,
            &mut log,
        );
        assert_eq!(rc, 143);
        assert_eq!(
            spawner.handle_state.borrow().signals_sent,
            vec![libc::SIGTERM]
        );
        assert!(spawner.handle_state.borrow().waited);
        assert!(runner.calls.iter().any(|(p, a)| {
            p == "ip" && a == &vec!["route", "replace", "unreachable", "0.0.0.0/0"]
        }));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn memfd_unavailable_falls_back_to_temp_secret_file_and_cleans_up() {
        let root = tempdir("memfd-fallback");
        let cfg_dir = root.join("config");
        let rt_dir = root.join("runtime");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        std::fs::write(cfg_dir.join("client.conf"), client_split_conf()).unwrap();

        let mut sysfs = base_sysfs("awg0");
        let mut spawner = MockDaemonSpawner::new();
        spawner.spawn_errors.push_back(io::Error::new(
            io::ErrorKind::Unsupported,
            MemfdStageError(io::Error::from_raw_os_error(libc::ENOSYS)),
        ));
        let link_ready = Rc::new(RefCell::new(false));
        let link_flag = Rc::clone(&link_ready);
        spawner.on_spawn = Some(Box::new(move || {
            *link_flag.borrow_mut() = true;
        }));
        let link_flag_r = Rc::clone(&link_ready);

        let mut runner = MockRunner::with_commands(&["ip", "iptables"]);
        runner.set_handler(move |prog, args| match (prog, args) {
            ("ip", ["link", "show", "awg0"]) => {
                if *link_flag_r.borrow() {
                    Ok(ok_out("5: awg0: <POINTOPOINT,UP> mtu 1280\n"))
                } else {
                    Ok(fail_out("missing"))
                }
            }
            ("ip", ["route", "show", "default"]) => Ok(ok_out("default via 172.17.0.1 dev eth0\n")),
            ("ip", ["-4", "addr", "show", "dev", "awg0", "scope", "global"]) => {
                Ok(ok_out("5: awg0    inet 10.8.0.2/24 scope global awg0\n"))
            }
            ("ip", ["-6", "addr", "show", "dev", "awg0", "scope", "global"]) => Ok(ok_out("")),
            ("iptables", ["-t", _, "-C", ..]) => Ok(fail_out("missing")),
            _ => Ok(ok_out("")),
        });

        let stop = MockStopSignal::none();
        let mut probe = MockReadinessProbe::always(true);
        let options = RuntimeOptions {
            uapi_dir: root.join("uapi"),
            allow_dns: false,
        };
        let lookup = env_map(vec![
            ("AWG_CONFIG_DIR", cfg_dir.display().to_string()),
            ("AWG_RUNTIME_DIR", rt_dir.display().to_string()),
        ]);
        let mut log = VecLog::new();

        let rc = run_container_with(
            None,
            &lookup,
            &mut runner,
            &mut sysfs,
            &mut spawner,
            &stop,
            &mut probe,
            &options,
            &mut log,
        );

        assert_eq!(rc, 0);
        assert!(log.contains("WARN: memfd_create unavailable"));
        assert_eq!(spawner.spawns.len(), 1);
        assert_eq!(
            spawner.spawns[0].handoff,
            HandoffKind::FilePath(rt_dir.join("awg0.conf"))
        );
        assert!(
            !rt_dir.join("awg0.conf").exists(),
            "temporary secret file must be cleaned up after readiness"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn guard_failure_logs_error_on_startup_failure_and_stop_cancellation() {
        let root = tempdir("guard-fail");
        let cfg_dir = root.join("config");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        std::fs::write(cfg_dir.join("client.conf"), client_full_conf()).unwrap();
        let options = RuntimeOptions {
            uapi_dir: root.join("uapi"),
            allow_dns: false,
        };

        // 1. Pre-setup startup failure (WG_MTU=10) when `ip route replace unreachable` fails.
        {
            let mut sysfs = base_sysfs("awg0");
            let mut spawner = MockDaemonSpawner::new();
            let mut runner = MockRunner::with_commands(&["ip", "iptables", "ip6tables"]);
            runner.set_handler(|prog, args| match (prog, args) {
                ("ip", ["link", "show", "awg0"]) => Ok(fail_out("Device does not exist")),
                ("ip", ["route", "show", "default"]) => {
                    Ok(ok_out("default via 172.17.0.1 dev eth0\n"))
                }
                ("ip", ["route", "del", "default"]) => Ok(ok_out("")),
                ("ip", ["route", "replace", "unreachable", "0.0.0.0/0"]) => {
                    Ok(fail_out("RTNETLINK answers: Operation not permitted"))
                }
                _ => Ok(ok_out("")),
            });
            let stop = MockStopSignal::none();
            let mut probe = MockReadinessProbe::always(true);
            let lookup = env_map(vec![
                ("AWG_CONFIG_DIR", cfg_dir.display().to_string()),
                ("WG_MTU", "10".to_string()),
            ]);
            let mut log = VecLog::new();
            let rc = run_container_with(
                None,
                &lookup,
                &mut runner,
                &mut sysfs,
                &mut spawner,
                &stop,
                &mut probe,
                &options,
                &mut log,
            );
            assert_eq!(rc, 1);
            assert!(log.contains("ERROR: fail-closed routing could not be established:"));
        }

        // 2. Mid-setup startup failure (early daemon crash) when `ip route show default` fails.
        {
            let mut sysfs = base_sysfs("awg0");
            let mut spawner = MockDaemonSpawner::new();
            let post_launch = Rc::new(RefCell::new(false));
            let post_launch_spawn = Rc::clone(&post_launch);
            spawner.on_spawn = Some(Box::new(move || {
                *post_launch_spawn.borrow_mut() = true;
            }));
            spawner
                .handle_state
                .borrow_mut()
                .try_waits
                .push_back(Ok(Some(DaemonExit::Code(42))));
            let mut has_default_v4 = true;
            let mut has_default_v6 = true;
            let post_launch_r = Rc::clone(&post_launch);
            let mut runner = MockRunner::with_commands(&["ip", "iptables", "ip6tables"]);
            runner.set_handler(move |prog, args| match (prog, args) {
                ("ip", ["link", "show", "awg0"]) => Ok(fail_out("Device does not exist")),
                ("ip", ["route", "get", "198.51.100.7"]) => {
                    Ok(ok_out("198.51.100.7 via 172.17.0.1 dev eth0\n"))
                }
                ("ip", ["route", "show", "default"]) => {
                    if *post_launch_r.borrow() {
                        Ok(fail_out("rtnetlink permission denied"))
                    } else if has_default_v4 {
                        Ok(ok_out("default via 172.17.0.1 dev eth0\n"))
                    } else {
                        Ok(ok_out(""))
                    }
                }
                ("ip", ["route", "del", "default"]) => {
                    has_default_v4 = false;
                    Ok(ok_out(""))
                }
                ("ip", ["-6", "route", "show", "default"]) => {
                    if has_default_v6 {
                        Ok(ok_out("default via fe80::1 dev eth0\n"))
                    } else {
                        Ok(ok_out(""))
                    }
                }
                ("ip", ["-6", "route", "del", "default"]) => {
                    has_default_v6 = false;
                    Ok(ok_out(""))
                }
                _ => Ok(ok_out("")),
            });
            let stop = MockStopSignal::none();
            let mut probe = MockReadinessProbe::always(true);
            let lookup = env_map(vec![("AWG_CONFIG_DIR", cfg_dir.display().to_string())]);
            let mut log = VecLog::new();
            let rc = run_container_with(
                None,
                &lookup,
                &mut runner,
                &mut sysfs,
                &mut spawner,
                &stop,
                &mut probe,
                &options,
                &mut log,
            );
            assert_eq!(rc, 42);
            assert!(log.contains("ERROR: fail-closed routing could not be established:"));
        }

        // 3. Stop-signal cancellation after daemon launch when `ip route show default` fails,
        //    and direct SetupCtx check verifying guard_v4_armed stays false.
        {
            let mut sysfs = base_sysfs("awg0");
            let mut spawner = MockDaemonSpawner::new();
            let post_launch = Rc::new(RefCell::new(false));
            let post_launch_spawn = Rc::clone(&post_launch);
            spawner.on_spawn = Some(Box::new(move || {
                *post_launch_spawn.borrow_mut() = true;
            }));
            spawner.handle_state.borrow_mut().wait_result =
                Some(Ok(DaemonExit::Signal(libc::SIGTERM)));
            let mut has_default_v4 = true;
            let mut has_default_v6 = true;
            let post_launch_r = Rc::clone(&post_launch);
            let mut runner = MockRunner::with_commands(&["ip", "iptables", "ip6tables"]);
            runner.set_handler(move |prog, args| match (prog, args) {
                ("ip", ["link", "show", "awg0"]) => Ok(fail_out("Device does not exist")),
                ("ip", ["route", "get", "198.51.100.7"]) => {
                    Ok(ok_out("198.51.100.7 via 172.17.0.1 dev eth0\n"))
                }
                ("ip", ["route", "show", "default"]) => {
                    if *post_launch_r.borrow() {
                        Ok(fail_out("rtnetlink error"))
                    } else if has_default_v4 {
                        Ok(ok_out("default via 172.17.0.1 dev eth0\n"))
                    } else {
                        Ok(ok_out(""))
                    }
                }
                ("ip", ["route", "del", "default"]) => {
                    has_default_v4 = false;
                    Ok(ok_out(""))
                }
                ("ip", ["-6", "route", "show", "default"]) => {
                    if has_default_v6 {
                        Ok(ok_out("default via fe80::1 dev eth0\n"))
                    } else {
                        Ok(ok_out(""))
                    }
                }
                ("ip", ["-6", "route", "del", "default"]) => {
                    has_default_v6 = false;
                    Ok(ok_out(""))
                }
                _ => Ok(ok_out("")),
            });
            let stop = MockStopSignal::trigger_on_set_pid(libc::SIGTERM);
            let mut probe = MockReadinessProbe::always(true);
            let lookup = env_map(vec![("AWG_CONFIG_DIR", cfg_dir.display().to_string())]);
            let mut log = VecLog::new();
            let rc = run_container_with(
                None,
                &lookup,
                &mut runner,
                &mut sysfs,
                &mut spawner,
                &stop,
                &mut probe,
                &options,
                &mut log,
            );
            assert_eq!(rc, 143);
            assert!(log.contains("ERROR: fail-closed routing could not be established:"));

            // Verify SetupCtx::arm_full_tunnel_guards_if_needed leaves guard_v4_armed == false.
            let env = ContainerEnv::from_lookup(None, &lookup).unwrap();
            let uapi_conf = format!(
                "private_key={}\npublic_key={}\nendpoint=198.51.100.7:51820\nallowed_ip=0.0.0.0/0\n",
                priv_hex(1),
                pub_hex(2)
            );
            let (_, eff) = crate::container::analyze::analyze_config_text(
                &uapi_conf,
                "c",
                ContainerMode::Client,
            )
            .unwrap();
            let mut ctx_runner = MockRunner::with_commands(&["ip"]);
            ctx_runner.set_handler(|_, args| match args {
                ["route", "show", "default"] => Ok(fail_out("rtnetlink error")),
                _ => Ok(ok_out("")),
            });
            let mut ctx_log = VecLog::new();
            let mut ctx = SetupCtx {
                env: &env,
                effective: &eff,
                applied: AppliedState::new(env.proc_sys_ipv6.clone()),
                temp_secret: None,
                runner: &mut ctx_runner,
                sysfs: &mut sysfs,
                stop: &stop,
                log: &mut ctx_log,
            };
            ctx.arm_full_tunnel_guards_if_needed();
            assert!(!ctx.applied.routes.guard_v4_armed);
            assert!(ctx_log.contains("ERROR: fail-closed routing could not be established:"));
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn split_tunnel_rollback_deletes_owned_route_and_preserves_conflicting_operator_route() {
        let root = tempdir("split-conflict-rollback");
        let cfg_dir = root.join("config");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        let conf = format!(
            "[Interface]\nPrivateKey = {}\nAddress = 10.8.0.2/24\n\n\
             [Peer]\nPublicKey = {}\nEndpoint = 198.18.0.7:51820\nAllowedIPs = 198.51.100.0/24, 203.0.113.0/24\n",
            priv_hex(1),
            pub_hex(2)
        );
        std::fs::write(cfg_dir.join("split.conf"), conf).unwrap();

        let mut sysfs = base_sysfs("awg0");
        let mut spawner = MockDaemonSpawner::new();
        let link_ready = Rc::new(RefCell::new(false));
        let link_flag = Rc::clone(&link_ready);
        spawner.on_spawn = Some(Box::new(move || {
            *link_flag.borrow_mut() = true;
        }));
        let link_flag_r = Rc::clone(&link_ready);

        let mut runner = MockRunner::with_commands(&["ip", "iptables"]);
        runner.set_handler(move |prog, args| match (prog, args) {
            ("ip", ["link", "show", "awg0"]) => {
                if *link_flag_r.borrow() {
                    Ok(ok_out("5: awg0: <POINTOPOINT,UP> mtu 1280\n"))
                } else {
                    Ok(fail_out("Device does not exist"))
                }
            }
            ("ip", ["route", "show", "default"]) => Ok(ok_out("default via 172.17.0.1 dev eth0\n")),
            ("ip", ["route", "show", "exact", "203.0.113.0/24"]) => {
                Ok(ok_out("203.0.113.0/24 via 192.0.2.1 dev eth0\n"))
            }
            ("ip", ["route", "show", "exact", _]) => Ok(ok_out("")),
            ("ip", ["-4", "addr", "show", "dev", "awg0", "scope", "global"]) => {
                Ok(ok_out("5: awg0    inet 10.8.0.2/24 scope global awg0\n"))
            }
            ("ip", ["-6", "addr", "show", "dev", "awg0", "scope", "global"]) => Ok(ok_out("")),
            ("iptables", ["-t", _, "-C", ..]) => Ok(fail_out("missing")),
            _ => Ok(ok_out("")),
        });

        let stop = MockStopSignal::none();
        let mut probe = MockReadinessProbe::always(true);
        let options = RuntimeOptions {
            uapi_dir: root.join("uapi"),
            allow_dns: false,
        };
        let lookup = env_map(vec![("AWG_CONFIG_DIR", cfg_dir.display().to_string())]);
        let mut log = VecLog::new();

        let rc = run_container_with(
            None,
            &lookup,
            &mut runner,
            &mut sysfs,
            &mut spawner,
            &stop,
            &mut probe,
            &options,
            &mut log,
        );

        assert_eq!(rc, 1);
        assert!(
            log.contains("FATAL: refusing to overwrite pre-existing IPv4 route for 203.0.113.0/24")
        );
        // First owned tunnel route was installed exclusively via `route add` and rolled back on failure.
        assert!(runner.calls.iter().any(|(p, a)| {
            p == "ip" && a == &vec!["route", "add", "198.51.100.0/24", "dev", "awg0"]
        }));
        assert!(runner.calls.iter().any(|(p, a)| {
            p == "ip" && a == &vec!["route", "del", "198.51.100.0/24", "dev", "awg0"]
        }));
        // Conflicting operator route was NEVER added, replaced, or deleted.
        assert!(!runner.calls.iter().any(|(p, a)| {
            p == "ip"
                && (a.starts_with(&["route".into(), "add".into()])
                    || a.starts_with(&["route".into(), "replace".into()])
                    || a.starts_with(&["route".into(), "del".into()]))
                && a.contains(&"203.0.113.0/24".to_string())
        }));

        let _ = std::fs::remove_dir_all(&root);
    }
}
