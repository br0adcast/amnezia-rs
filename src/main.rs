//! `amnezia-rs` binary entry point (T1.14).
//!
//! Ports `third_party/amneziawg-go/main.go` 1:1:
//! `--version` (`:61-64`), `warning()` (`:34-58`), argument/env handling
//! (`:68-96`), `LOG_LEVEL` (`:100-110`), TUN setup (`:114-141`), UAPI setup
//! (`:157-176`), daemonization via self re-exec with fds 3/4 (`:179-223`), and
//! the foreground device + run loop (`:225-268`).
//!
//! Rust-specific extension: `amnezia-rs [-f|--foreground] IFACE [--config FILE]`
//! applies a UAPI `set` body from `FILE` at startup (`config.rs`); a first line
//! `mtu=N` of `FILE` sets the TUN MTU when `WG_MTU` does not.
//!
//! Also supports a Rust-only `convert` subcommand (T2.7). Only bare
//! `amnezia-rs convert ...` (where `argv[1]` is literally `"convert"`) invokes
//! the subcommand; `amnezia-rs -- convert` or `amnezia-rs -f convert` starts
//! an interface named `convert`.

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use amnezia_rs::config::{parse_mtu, ConfigFile};
use amnezia_rs::conn::{IpFamily, UdpBind};
use amnezia_rs::container::runtime::{reserve_low_fds_through, run_container, stage_config_memfd};
use amnezia_rs::convert::{convert_with_options, ConvertOptions, MAX_INPUT_BYTES};
use amnezia_rs::device::device::{Device, LogLevel, Logger, DEFAULT_MTU};
use amnezia_rs::ipc::UapiListener;
use amnezia_rs::tun::Tun;

const ENV_WG_TUN_FD: &str = "WG_TUN_FD";
const ENV_WG_UAPI_FD: &str = "WG_UAPI_FD";
/// Internal `(st_dev, st_ino)` identity passed alongside `WG_UAPI_FD` across
/// `daemonize()` re-exec so the child verifies the socket path still names the
/// listener bound by the parent before claiming `watch_socket`/`Drop` ownership.
const ENV_WG_UAPI_FILE_ID: &str = "WG_UAPI_FILE_ID";
/// Internal descriptor passed from the daemonizing parent to the re-exec'd
/// child carrying the pre-validated `--config` payload (avoids re-reading
/// FIFOs/process substitutions or hitting parent/child TOCTOU).
const ENV_WG_CONFIG_FD: &str = "WG_CONFIG_FD";
const ENV_WG_PROCESS_FOREGROUND: &str = "WG_PROCESS_FOREGROUND";
/// TUN MTU override (decimal bytes). Not in Go's `main.go` — AWG 3.1 padding
/// needs a lower MTU than Go's 1420, and we have no `wg-quick` to set it. It
/// wins over a `--config` file's `mtu=` line.
const ENV_WG_MTU: &str = "WG_MTU";
const ENV_LOG_LEVEL: &str = "LOG_LEVEL";
/// Data-path threads (decimal). `1` keeps the whole data path on the device's
/// own thread; unset or empty means one per CPU, at most
/// [`DEFAULT_MAX_WORKERS`].
const ENV_WG_WORKERS: &str = "WG_WORKERS";
/// Ceiling for the default of [`ENV_WG_WORKERS`]. Two crypto threads measured
/// best for a tunnel, with one TCP stream and with four: the sending and the
/// receiving thread seal and open queued work themselves while they wait, so
/// more pool threads only add hand-offs and cross-core traffic (on a 12-core
/// host, 2 beat 4, 6 and 8 in both throughput and CPU per Gbit/s).
const DEFAULT_MAX_WORKERS: usize = 2;
/// Largest value accepted from [`ENV_WG_WORKERS`].
const MAX_WORKERS: usize = 64;
/// UDP segmentation offload: `0` turns it off (one datagram per send, no
/// coalesced receives); unset, empty or `1` keeps it where the kernel has it.
const ENV_WG_UDP_OFFLOAD: &str = "WG_UDP_OFFLOAD";

/// UAPI socket directory (`ipc/uapi_unix.go:29`).
const UAPI_DIR: &str = "/var/run/amneziawg";

/// `ExitSetupSuccess` (`main.go:25`).
const EXIT_SETUP_SUCCESS: i32 = 0;
/// `ExitSetupFailed` (`main.go:26`).
const EXIT_SETUP_FAILED: i32 = 1;

/// Parsed command line.
#[derive(Debug, PartialEq, Eq)]
struct Cli {
    foreground: bool,
    iface: String,
    config: Option<PathBuf>,
}

/// Parsed `convert` subcommand.
#[derive(Debug, PartialEq, Eq)]
struct ConvertCli {
    /// The file to read; `-` reads standard input.
    input: PathBuf,
    /// Where to write the `--config` text; `None` means stdout.
    out: Option<PathBuf>,
    /// Where to write the tunnel addresses, one line of CIDRs.
    address_out: Option<PathBuf>,
    /// `--no-mtu`: leave the profile's MTU out of the `--config` text.
    no_mtu: bool,
    /// `--no-dns`: refuse peer endpoints that require DNS resolution.
    no_dns: bool,
}

/// Parsed `container` subcommand.
#[derive(Debug, PartialEq, Eq)]
struct ContainerCli {
    iface: Option<String>,
}

/// The outcome of parsing `argv`.
#[derive(Debug, PartialEq, Eq)]
enum Parsed {
    /// `--version` alone.
    Version,
    /// `-h`/`--help`: print usage and exit 0 (Rust CLI extension).
    Help,
    /// Bad/absent arguments: print usage and exit 0 (Go `printUsage(); return`).
    Usage,
    /// Run the daemon.
    Run(Cli),
    /// `convert --help`/`-h`: print the subcommand usage and exit 0.
    ConvertHelp,
    /// Bad `convert` arguments: print the message + usage and exit 1.
    ConvertError(String),
    /// Run the `convert` subcommand and exit.
    Convert(ConvertCli),
    /// `container --help`/`-h`: print the subcommand usage and exit 0.
    ContainerHelp,
    /// Bad `container` arguments: print the message + usage and exit 1.
    ContainerError(String),
    /// Run the `container` subcommand and exit.
    Container(ContainerCli),
}

/// Parses `argv` (including `argv[0]`).
///
/// Mirrors Go's switch (`main.go:68-92`) extended with `-h`/`--help` and an
/// optional trailing `--config FILE`. Any malformed combination yields
/// [`Parsed::Usage`], exactly as Go prints usage and returns (exit 0).
fn parse_args(argv: &[OsString]) -> Parsed {
    if argv.len() == 2 && argv[1] == "--version" {
        return Parsed::Version;
    }
    if argv.len() == 2 && (argv[1] == "-h" || argv[1] == "--help") {
        return Parsed::Help;
    }

    let rest = match argv.get(1..) {
        Some(rest) => rest,
        None => return Parsed::Usage,
    };
    if rest.is_empty() {
        return Parsed::Usage;
    }

    // Rust-only subcommand: `amnezia-rs convert <file.json> [--out FILE]`.
    if rest[0] == "convert" {
        return parse_convert(&rest[1..]);
    }

    // Rust-only subcommand: `amnezia-rs container [IFACE]`.
    if rest[0] == "container" {
        return parse_container(&rest[1..]);
    }

    let mut index = 0;
    let foreground = if rest[0] == "-f" || rest[0] == "--foreground" {
        index = 1;
        true
    } else {
        false
    };

    let allow_dash_iface = if rest.get(index).is_some_and(|arg| arg == "--") {
        index += 1;
        true
    } else {
        false
    };

    if index >= rest.len() {
        return Parsed::Usage;
    }
    let Some(iface) = rest[index].to_str() else {
        return Parsed::Usage;
    };
    if iface.is_empty() || (!allow_dash_iface && iface.starts_with('-')) {
        return Parsed::Usage;
    }
    index += 1;

    let mut config = None;
    while index < rest.len() {
        if rest[index] != "--config" || config.is_some() {
            return Parsed::Usage;
        }
        index += 1;
        if index >= rest.len() {
            return Parsed::Usage;
        }
        let cfg_bytes = rest[index].as_os_str().as_bytes();
        if cfg_bytes.is_empty() || cfg_bytes.starts_with(b"-") {
            return Parsed::Usage;
        }
        config = Some(PathBuf::from(&rest[index]));
        index += 1;
    }

    Parsed::Run(Cli {
        foreground,
        iface: iface.to_string(),
        config,
    })
}

/// Parses the arguments after `convert`:
/// `[--] <INPUT|-> [--out FILE] [--address-out FILE] [--no-mtu] [--no-dns]`,
/// the options in any order, each at most once.
///
/// `-h`/`--help` alone prints the subcommand usage and exits 0. Anything else
/// malformed yields [`Parsed::ConvertError`] (stderr + exit 1).
fn parse_convert(args: &[OsString]) -> Parsed {
    if args.len() == 1 && (args[0] == "-h" || args[0] == "--help") {
        return Parsed::ConvertHelp;
    }
    let mut index = 0;
    let allow_dash_input = if args.first().is_some_and(|arg| arg == "--") {
        index = 1;
        true
    } else {
        false
    };
    let Some(first) = args.get(index) else {
        return Parsed::ConvertError(
            "convert requires an input: a file, or - for standard input".to_string(),
        );
    };
    let first_bytes = first.as_os_str().as_bytes();
    if first_bytes.is_empty() {
        return Parsed::ConvertError("convert: invalid input path".to_string());
    }
    if !allow_dash_input && first_bytes.starts_with(b"-") && first_bytes != b"-" {
        return Parsed::ConvertError(format!(
            "convert: missing input (got option {:?})",
            first.to_string_lossy()
        ));
    }

    let mut cli = ConvertCli {
        input: PathBuf::from(first),
        out: None,
        address_out: None,
        no_mtu: false,
        no_dns: false,
    };
    index += 1;
    while index < args.len() {
        let arg = &args[index];
        index += 1;
        let name = arg.to_string_lossy();
        if arg == "--no-mtu" {
            if cli.no_mtu {
                return Parsed::ConvertError("convert: --no-mtu given twice".to_string());
            }
            cli.no_mtu = true;
            continue;
        }
        if arg == "--no-dns" {
            if cli.no_dns {
                return Parsed::ConvertError("convert: --no-dns given twice".to_string());
            }
            cli.no_dns = true;
            continue;
        }
        let slot = if arg == "--out" {
            &mut cli.out
        } else if arg == "--address-out" {
            &mut cli.address_out
        } else {
            return Parsed::ConvertError(format!("convert: unexpected argument {name:?}"));
        };
        if slot.is_some() {
            return Parsed::ConvertError(format!("convert: {name} given twice"));
        }
        let Some(value) = args.get(index) else {
            return Parsed::ConvertError(format!("convert: {name} requires a file argument"));
        };
        let value_bytes = value.as_os_str().as_bytes();
        if value_bytes.is_empty() || value_bytes.starts_with(b"-") {
            return Parsed::ConvertError(format!(
                "convert: {name} requires a file argument (got option {:?})",
                value.to_string_lossy()
            ));
        }
        *slot = Some(PathBuf::from(value));
        index += 1;
    }
    Parsed::Convert(cli)
}

/// Parses the arguments after `container`: `[IFACE]`.
fn parse_container(args: &[OsString]) -> Parsed {
    if args.is_empty() {
        return Parsed::Container(ContainerCli { iface: None });
    }
    if args.len() > 1 {
        return Parsed::ContainerError(format!(
            "container: unexpected extra argument {:?}",
            args[1].to_string_lossy()
        ));
    }
    let arg = &args[0];
    if arg == "-h" || arg == "--help" {
        return Parsed::ContainerHelp;
    }
    let bytes = arg.as_os_str().as_bytes();
    if bytes.starts_with(b"-") {
        return Parsed::ContainerError(format!(
            "container: unexpected option {:?}",
            arg.to_string_lossy()
        ));
    }
    match arg.to_str() {
        Some(s) => Parsed::Container(ContainerCli {
            iface: Some(s.to_string()),
        }),
        None => Parsed::ContainerError(format!(
            "container: interface name {:?} is not valid UTF-8",
            arg.to_string_lossy()
        )),
    }
}

/// Parses a non-negative decimal `RawFd` (`0..=i32::MAX`) from an environment
/// variable, rejecting signs (`+`/`-`) and values that would wrap negative.
fn parse_fd(value: &str) -> Result<RawFd, String> {
    let digits = !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit());
    match value.parse::<RawFd>() {
        Ok(fd) if digits && fd >= 0 => Ok(fd),
        _ => Err(format!("invalid file descriptor {value:?}")),
    }
}

/// Go `log.Ldate|log.Ltime`-style version banner (`main.go:62`).
fn format_version() -> String {
    format!(
        "amnezia-rs {}\n\nUserspace AmneziaWG daemon for {}-{}.\nInformation available at https://amnezia.org\n",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        go_arch(),
    )
}

/// `runtime.GOARCH` names (`main.go:62`).
fn go_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "386",
        "arm" => "arm",
        other => other,
    }
}

/// Whether the daemonized child keeps stdout/stderr (`main.go:185`):
/// `LOG_LEVEL` is set (non-empty) and not `silent`.
fn should_keep_stdio(log_level_set: bool, level: LogLevel) -> bool {
    log_level_set && level != LogLevel::Silent
}

fn main() {
    let argv: Vec<OsString> = std::env::args_os().collect();
    let code = real_main(&argv);
    std::process::exit(code);
}

fn real_main(argv: &[OsString]) -> i32 {
    let program = || {
        argv.first()
            .map(OsString::as_os_str)
            .unwrap_or_else(|| OsStr::new("amnezia-rs"))
    };
    match parse_args(argv) {
        Parsed::Version => {
            print!("{}", format_version());
            EXIT_SETUP_SUCCESS
        }
        Parsed::Help => {
            print_usage(program());
            EXIT_SETUP_SUCCESS
        }
        // Go prints the kernel-support warning before argument validation
        // (`main.go:66`), so it precedes the usage text as well as the daemon
        // start. It is suppressed in the re-exec'd child by
        // `WG_PROCESS_FOREGROUND=1`, exactly like Go.
        Parsed::Usage => {
            warning();
            print_usage(program());
            EXIT_SETUP_SUCCESS
        }
        Parsed::Run(cli) => {
            warning();
            run(cli)
        }
        Parsed::ConvertHelp => {
            println!("{}", convert_usage(program()));
            EXIT_SETUP_SUCCESS
        }
        Parsed::ConvertError(message) => {
            eprintln!("{}: {message}", program().to_string_lossy());
            eprintln!("{}", convert_usage(program()));
            EXIT_SETUP_FAILED
        }
        Parsed::Convert(cli) => run_convert(&cli),
        Parsed::ContainerHelp => {
            print_container_usage(program());
            EXIT_SETUP_SUCCESS
        }
        Parsed::ContainerError(message) => {
            eprintln!("amnezia-rs: {message}");
            eprintln!("{}", container_usage(program()));
            EXIT_SETUP_FAILED
        }
        Parsed::Container(cli) => run_container(cli.iface.as_deref()),
    }
}

// Kept for parity with Go's `printUsage` (`main.go:35-37`), extended with
// `--config`, `--version`/`-h`/`--help`, and the Rust-only `convert` and
// `container` subcommands.
fn format_usage(program: &OsStr) -> String {
    let prog = program.to_string_lossy();
    format!(
        "Usage: {prog} [-f/--foreground] INTERFACE-NAME [--config FILE]\n\
         \x20      {prog} container [IFACE]\n\
         \x20      {prog} convert <INPUT|-> [--out FILE] [--address-out FILE] [--no-mtu] [--no-dns]\n\
         \x20      {prog} --version | -h | --help\n"
    )
}

fn print_usage(program: &OsStr) {
    print!("{}", format_usage(program));
}

/// Usage text for the `container` subcommand.
fn container_usage(program: &OsStr) -> String {
    format!(
        "Usage: {0} container [IFACE]\n\n\
         Runs the container entrypoint: selects and validates the profile, derives\n\
         MTU, installs fail-closed routes/NAT/MSS rules, supervises {0} -f IFACE,\n\
         and tears down container-owned state on exit.\n\n\
         Environment variables:\n\
         \x20 AWG_IFACE                 Interface name fallback when IFACE is omitted (default: awg0)\n\
         \x20 AWG_MODE                  client (default) or server\n\
         \x20 AWG_NAT                   auto (default), on, or off\n\
         \x20 AWG_BLOCK_UNROUTED_FAMILY on (default) or off\n\
         \x20 AWG_CONFIG_DIR            Profile directory (default: /config)\n\
         \x20 AWG_CONF                  Baked profile fallback (default: /etc/amneziawg/<iface>.conf)\n\
         \x20 AWG_KEY                   Inline vpn://, JSON, or .conf profile (overrides AWG_CONFIG_DIR)\n\
         \x20 AWG_ADDR                  Comma/space-separated tunnel CIDRs override\n\
         \x20 AWG_TUN_WAIT_TICKS        Readiness poll ticks of 0.1s (default: 100)\n\
         \x20 AWG_BIN                   Override daemon binary path\n\
         \x20 AWG_RUNTIME_DIR           Fallback temp config dir (default: /dev/shm/amnezia-rs)\n\
         \x20 WG_MTU                    Explicit tunnel MTU override (68..65535)\n\
         \x20 LOG_LEVEL                 Daemon log level (default: info)",
        program.to_string_lossy()
    )
}

fn print_container_usage(program: &OsStr) {
    println!("{}", container_usage(program));
}

/// Usage text for the `convert` subcommand.
fn convert_usage(program: &OsStr) -> String {
    format!(
        "Usage: {0} convert <INPUT|-> [--out FILE] [--address-out FILE] [--no-mtu] [--no-dns]\n\n\
         Converts a vpn:// key, an Amnezia JSON export, or a client/server .conf\n\
         file into a --config file: a first line mtu=N when the profile names an\n\
         MTU, then a UAPI `set` body. INPUT - reads standard input. Without --out\n\
         the text goes to stdout; --address-out writes the tunnel addresses as one\n\
         line of CIDRs; --no-mtu leaves the MTU line out; --no-dns refuses\n\
         endpoints that require DNS resolution. Files are written with mode 0600.\n\
         Both outputs must be new or regular files. Symlinks at the final path\n\
         component are rejected. Only --out may replace the input file.",
        program.to_string_lossy()
    )
}

/// RAII wrapper that volatile-zeros a raw input string buffer on drop so
/// private keys read by `convert` do not linger in process memory.
struct SecretString(String);

impl std::ops::Deref for SecretString {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        // SAFETY: writing `0` bytes keeps valid UTF-8 before `clear()`.
        unsafe {
            let bytes = self.0.as_bytes_mut();
            let ptr = bytes.as_mut_ptr();
            for i in 0..bytes.len() {
                core::ptr::write_volatile(ptr.add(i), 0);
            }
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        self.0.clear();
    }
}

/// Runs `amnezia-rs convert`: reads the input, converts and validates it
/// (the T1.13 UAPI parser), then writes the results and says on stderr what
/// it read. Nothing is written unless the conversion succeeded.
fn run_convert(cli: &ConvertCli) -> i32 {
    let fail = |message: String| {
        eprintln!("amnezia-rs convert: {message}");
        EXIT_SETUP_FAILED
    };
    let text = match read_convert_input(&cli.input) {
        Ok(text) => SecretString(text),
        Err(message) => return fail(message),
    };
    let conversion = match convert_with_options(
        &text,
        ConvertOptions {
            keep_mtu: !cli.no_mtu,
            allow_dns: !cli.no_dns,
        },
    ) {
        Ok(conversion) => conversion,
        Err(err) => return fail(err.to_string()),
    };
    if cli.address_out.is_some() && conversion.addresses.is_empty() {
        return fail(
            "no tunnel address in the input (Address in a .conf file, client_ip in an export)"
                .to_string(),
        );
    }
    if let (Some(out), Some(addr_out)) = (&cli.out, &cli.address_out) {
        if same_destination(out, addr_out) {
            return fail(format!(
                "--out ({}) and --address-out ({}) refer to the same destination",
                out.display(),
                addr_out.display()
            ));
        }
    }
    if let Some(addr_out) = &cli.address_out {
        if cli.input != Path::new("-") && same_destination(&cli.input, addr_out) {
            return fail(format!(
                "input ({}) and --address-out ({}) refer to the same file",
                cli.input.display(),
                addr_out.display()
            ));
        }
    }
    // Check both paths before staging either file or emitting the profile to stdout.
    for path in cli.out.iter().chain(&cli.address_out) {
        if let Err(message) = validate_output_path(path) {
            return fail(message);
        }
    }
    let staged_out = match &cli.out {
        Some(path) => match stage_private(path, &conversion.config) {
            Ok(staged) => Some(staged),
            Err(message) => return fail(message),
        },
        None => None,
    };
    let staged_addr = match &cli.address_out {
        Some(path) => {
            let text = format!("{}\n", conversion.addresses.join(" "));
            match stage_private(path, &text) {
                Ok(staged) => Some(staged),
                Err(message) => return fail(message),
            }
        }
        None => None,
    };
    match (staged_out, staged_addr) {
        (Some(out), Some(addr)) => {
            if let Err(message) = commit_staged_pair(out, addr) {
                return fail(message);
            }
        }
        (Some(out), None) => {
            if let Err(message) = out.commit() {
                return fail(message);
            }
        }
        (None, Some(addr)) => {
            if let Err(message) = write_stdout(&conversion.config) {
                return fail(message);
            }
            if let Err(message) = addr.commit() {
                return fail(message);
            }
        }
        (None, None) => {
            if let Err(message) = write_stdout(&conversion.config) {
                return fail(message);
            }
        }
    }
    eprintln!("note: input: {}", conversion.input.describe());
    if let (true, Some(mtu)) = (cli.no_mtu, conversion.mtu) {
        eprintln!("note: mtu {mtu} from the profile left out");
    }
    for note in &conversion.notes {
        eprintln!("note: {note}");
    }
    for warning in &conversion.warnings {
        eprintln!("warning: {warning}");
    }
    EXIT_SETUP_SUCCESS
}

/// Returns whether two paths resolve to the same file or directory entry
/// (catching identical paths, relative aliases like `dir/./f`, symlinks, and
/// hardlinks).
fn same_destination(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    if a == b {
        return true;
    }
    if let (Ok(ma), Ok(mb)) = (std::fs::metadata(a), std::fs::metadata(b)) {
        if ma.dev() == mb.dev() && ma.ino() == mb.ino() {
            return true;
        }
    }
    match (resolve_destination(a), resolve_destination(b)) {
        (Some(ra), Some(rb)) => ra == rb,
        _ => false,
    }
}

/// Canonicalizes an existing path or its existing parent directory joined with
/// its final file name.
fn resolve_destination(path: &Path) -> Option<PathBuf> {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return Some(canon);
    }
    let name = path.file_name()?;
    let canon_parent = std::fs::canonicalize(output_parent(path)).ok()?;
    Some(canon_parent.join(name))
}

/// A mode-`0600` temporary file staged in the destination's directory, cleaned
/// up automatically on drop unless [`StagedPrivateFile::commit`] renames it
/// atomically into place.
struct StagedPrivateFile {
    temp_path: PathBuf,
    dest_path: PathBuf,
    committed: bool,
}

impl Drop for StagedPrivateFile {
    fn drop(&mut self) {
        if !self.committed {
            let _ = std::fs::remove_file(&self.temp_path);
        }
    }
}

impl StagedPrivateFile {
    fn commit(mut self) -> Result<(), String> {
        std::fs::rename(&self.temp_path, &self.dest_path)
            .map_err(|err| format!("failed to write {}: {err}", self.dest_path.display()))?;
        self.committed = true;
        Ok(())
    }
}

/// Allocates an unpredictable sibling path in `parent` using a bounded prefix
/// of `file_name`, `tag`, the process ID, and 128 bits of OS randomness.
///
/// The resulting filename stays well below Linux's 255-byte `NAME_MAX` even
/// when the destination filename itself is 255 bytes.
fn next_sibling_path(
    parent: &Path,
    file_name: &std::ffi::OsStr,
    tag: &str,
) -> Result<PathBuf, String> {
    const MAX_PREFIX_BYTES: usize = 64;
    const MAX_TOTAL_BYTES: usize = 200;

    let mut rand_bytes = [0u8; 16];
    getrandom::fill(&mut rand_bytes)
        .map_err(|err| format!("OS random source unavailable: {err}"))?;
    let rand = u128::from_ne_bytes(rand_bytes);
    let pid = std::process::id();
    let suffix = format!(".amnezia-rs-{tag}.{pid}.{rand:032x}");

    let lossy = file_name.to_string_lossy();
    let max_prefix = MAX_PREFIX_BYTES.min(MAX_TOTAL_BYTES.saturating_sub(1 + suffix.len()));
    let mut end = lossy.len().min(max_prefix);
    while end > 0 && !lossy.is_char_boundary(end) {
        end -= 1;
    }
    let prefix = &lossy[..end];
    Ok(parent.join(format!(".{prefix}{suffix}")))
}

/// Commits two staged files, rolling back `first` (restoring its prior inode
/// via a same-directory hardlink backup if it existed, or removing it if it
/// was newly created) if renaming `second` fails.
///
/// Refuses to replace an existing `first` destination if creating its rollback
/// backup fails, and surfaces any rollback failure in the returned error.
fn commit_staged_pair(first: StagedPrivateFile, second: StagedPrivateFile) -> Result<(), String> {
    commit_staged_pair_with_ops(
        first,
        second,
        |src, dst| std::fs::hard_link(src, dst),
        |src, dst| std::fs::rename(src, dst),
        |path| std::fs::remove_file(path),
    )
}

fn commit_staged_pair_with_ops<B, R, U>(
    mut first: StagedPrivateFile,
    second: StagedPrivateFile,
    mut make_backup: B,
    mut rollback_rename: R,
    mut rollback_remove: U,
) -> Result<(), String>
where
    B: FnMut(&Path, &Path) -> io::Result<()>,
    R: FnMut(&Path, &Path) -> io::Result<()>,
    U: FnMut(&Path) -> io::Result<()>,
{
    let first_parent = output_parent(&first.dest_path);
    let first_name = first.dest_path.file_name().ok_or_else(|| {
        format!(
            "failed to write {}: invalid destination path",
            first.dest_path.display()
        )
    })?;

    let mut backup_path: Option<PathBuf> = None;
    match std::fs::symlink_metadata(&first.dest_path) {
        Ok(_) => {
            let mut last_err = None;
            for _ in 0..64 {
                let candidate = next_sibling_path(first_parent, first_name, "bak")?;
                match make_backup(&first.dest_path, &candidate) {
                    Ok(()) => {
                        backup_path = Some(candidate);
                        break;
                    }
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                        last_err = Some(err);
                    }
                    Err(err) => {
                        return Err(format!(
                            "failed to back up {} before replacing it: {err}",
                            first.dest_path.display()
                        ));
                    }
                }
            }
            if backup_path.is_none() {
                let err = last_err.unwrap_or_else(|| {
                    io::Error::new(io::ErrorKind::AlreadyExists, "backup path collision")
                });
                return Err(format!(
                    "failed to back up {} before replacing it: {err}",
                    first.dest_path.display()
                ));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(format!(
                "failed to write {}: {err}",
                first.dest_path.display()
            ));
        }
    }

    if let Err(err) = std::fs::rename(&first.temp_path, &first.dest_path) {
        if let Some(bak) = backup_path {
            let _ = std::fs::remove_file(bak);
        }
        return Err(format!(
            "failed to write {}: {err}",
            first.dest_path.display()
        ));
    }
    first.committed = true;

    match second.commit() {
        Ok(()) => {
            if let Some(bak) = backup_path {
                let _ = std::fs::remove_file(bak);
            }
            Ok(())
        }
        Err(err) => {
            if let Some(bak) = backup_path {
                if let Err(rollback_err) = rollback_rename(&bak, &first.dest_path) {
                    return Err(format!(
                        "{err}; additionally failed to roll back {} from backup {}: {rollback_err}",
                        first.dest_path.display(),
                        bak.display()
                    ));
                }
            } else if let Err(rollback_err) = rollback_remove(&first.dest_path) {
                return Err(format!(
                    "{err}; additionally failed to remove partially committed {}: {rollback_err}",
                    first.dest_path.display()
                ));
            }
            Err(err)
        }
    }
}

fn output_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// Rename replaces the final directory entry itself. Reject symlinks there,
/// including dangling ones, and all other non-regular files.
fn validate_output_path(path: &Path) -> Result<(), String> {
    let raw = path.as_os_str().as_bytes();
    if path.file_name().is_none() || raw.ends_with(b"/") || raw.ends_with(b"/.") {
        return Err(format!(
            "failed to write {}: destination path must name a file",
            path.display()
        ));
    }
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => Ok(()),
        Ok(_) => Err(format!(
            "failed to write {}: destination must be a regular file",
            path.display()
        )),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            // ENOENT may also mean a missing parent directory.
            std::fs::metadata(output_parent(path))
                .map(|_| ())
                .map_err(|err| format!("failed to write {}: {err}", path.display()))
        }
        Err(err) => Err(format!("failed to write {}: {err}", path.display())),
    }
}

/// Stages `text` into a fresh `0600` sibling file without truncating an
/// existing destination or leaving a permission window.
fn stage_private(path: &Path, text: &str) -> Result<StagedPrivateFile, String> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let parent = output_parent(path);
    let file_name = path.file_name().ok_or_else(|| {
        format!(
            "failed to write {}: invalid destination path",
            path.display()
        )
    })?;

    for _ in 0..64 {
        let temp_path = next_sibling_path(parent, file_name, "tmp")?;
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp_path)
        {
            Ok(mut file) => {
                let staged = StagedPrivateFile {
                    temp_path,
                    dest_path: path.to_path_buf(),
                    committed: false,
                };
                file.set_permissions(std::fs::Permissions::from_mode(0o600))
                    .and_then(|()| file.write_all(text.as_bytes()))
                    .and_then(|()| file.flush())
                    .map_err(|err| format!("failed to write {}: {err}", path.display()))?;
                return Ok(staged);
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(format!("failed to write {}: {err}", path.display())),
        }
    }
    Err(format!(
        "failed to write {}: could not allocate temporary file",
        path.display()
    ))
}

/// The input file, or standard input for `-`, read up to one byte past
/// [`MAX_INPUT_BYTES`], so that `convert` refuses an oversized input instead
/// of reading a truncated one. Size is checked before UTF-8 decoding so an
/// oversized valid UTF-8 input truncated mid-codepoint reports the size limit.
fn read_convert_input(path: &Path) -> Result<String, String> {
    let stdin = path == Path::new("-");
    let name = if stdin {
        "standard input".to_string()
    } else {
        path.display().to_string()
    };
    if stdin {
        read_convert_reader(io::stdin().lock(), &name)
    } else {
        let file =
            std::fs::File::open(path).map_err(|err| format!("failed to read {name}: {err}"))?;
        if let Ok(meta) = file.metadata() {
            if meta.is_file() && meta.len() > MAX_INPUT_BYTES as u64 {
                return Err(format!("{name} exceeds the {MAX_INPUT_BYTES}-byte limit"));
            }
        }
        read_convert_reader(file, &name)
    }
}

fn read_convert_reader<R: io::Read>(reader: R, name: &str) -> Result<String, String> {
    use std::io::Read;
    let limit = MAX_INPUT_BYTES as u64 + 1;
    let mut bytes = Vec::new();
    reader
        .take(limit)
        .read_to_end(&mut bytes)
        .map_err(|err| format!("failed to read {name}: {err}"))?;
    if bytes.len() > MAX_INPUT_BYTES {
        return Err(format!("{name} exceeds the {MAX_INPUT_BYTES}-byte limit"));
    }
    String::from_utf8(bytes).map_err(|_| format!("{name} is not UTF-8 text"))
}

/// Writes `text` to standard output.
fn write_stdout(text: &str) -> Result<(), String> {
    use std::io::Write;
    let mut stdout = io::stdout();
    stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
        .map_err(|err| format!("failed to write stdout: {err}"))
}

const WARNING_BANNER: &str = "\
┌──────────────────────────────────────────────────────────────┐
│                                                              │
│       Running amnezia-rs is not required because this        │
│       kernel has first class support for AmneziaWG. For      │
│       information on installing the kernel module,           │
│       please visit:                                          │
│ https://github.com/amnezia-vpn/amneziawg-linux-kernel-module │
│                                                              │
└──────────────────────────────────────────────────────────────┘
";

/// `warning()` (`main.go:39-58`). Linux only (the whole crate is Linux-only).
#[cfg(target_os = "linux")]
fn warning() {
    if std::env::var(ENV_WG_PROCESS_FOREGROUND).as_deref() == Ok("1") {
        return;
    }
    eprint!("{WARNING_BANNER}");
}

#[cfg(not(target_os = "linux"))]
fn warning() {}

fn run(cli: Cli) -> i32 {
    // Every Go program raises its soft open-file limit to the hard one at
    // startup (`syscall/rlimit.go`); a soft limit of 1024 would otherwise hold
    // the UAPI clients below what Go serves.
    amnezia_rs::ipc::raise_open_file_limit();

    // Foreground if the flag is set or the parent daemon passed
    // `WG_PROCESS_FOREGROUND=1` (`main.go:94-96`).
    let is_reexec_child = std::env::var(ENV_WG_PROCESS_FOREGROUND).as_deref() == Ok("1");
    let foreground = cli.foreground || is_reexec_child;

    let log_level_value = std::env::var(ENV_LOG_LEVEL).ok();
    let log_level = LogLevel::from_env(log_level_value.as_deref());
    // Go's `os.Getenv("LOG_LEVEL") != ""` treats an empty value as unset.
    let log_level_set = log_level_value
        .as_deref()
        .is_some_and(|value| !value.is_empty());

    // The `--config` file is read and syntactically validated before the TUN
    // exists, so invalid UAPI/AWG config fails before creating interfaces or
    // daemonizing; its `mtu=` line also sets the TUN MTU, and its body is
    // applied after `up()`, below. Without `-f`, `daemonize()` hands the
    // already-loaded config to the child via a private memfd (`WG_CONFIG_FD=5`)
    // so FIFOs, process substitutions (`<(...)`), and parent/child TOCTOU are
    // handled safely.
    let mut config: Option<(PathBuf, ConfigFile)> = match &cli.config {
        Some(path) => {
            let loaded = if is_reexec_child {
                match read_fd_env(ENV_WG_CONFIG_FD) {
                    Ok(Some(fd)) => load_config_fd(fd),
                    Ok(None) => load_config(path),
                    Err(err) => Err(err.into()),
                }
            } else {
                load_config(path)
            };
            match loaded {
                Ok(config) => Some((path.clone(), config)),
                Err(err) => {
                    eprintln!("amnezia-rs: {err} ({})", path.display());
                    return EXIT_SETUP_FAILED;
                }
            }
        }
        None if foreground => match read_fd_env(ENV_WG_CONFIG_FD) {
            Ok(Some(fd)) => match load_config_fd(fd) {
                Ok(config) => Some((PathBuf::from("<WG_CONFIG_FD>"), config)),
                Err(err) => {
                    eprintln!("amnezia-rs: {err} (<WG_CONFIG_FD>)");
                    return EXIT_SETUP_FAILED;
                }
            },
            Ok(None) => None,
            Err(err) => {
                eprintln!("amnezia-rs: {err}");
                return EXIT_SETUP_FAILED;
            }
        },
        None => None,
    };

    // Open the TUN device (or use the supplied fd). The real interface name is
    // recovered from the device before the logger is built (`main.go:114-146`).
    let mtu = match resolve_mtu(config.as_ref().and_then(|(_, config)| config.mtu)) {
        Ok(mtu) => mtu,
        Err(err) => {
            eprintln!("amnezia-rs: {err}");
            return EXIT_SETUP_FAILED;
        }
    };
    let workers = match resolve_workers() {
        Ok(workers) => workers,
        Err(err) => {
            eprintln!("amnezia-rs: {err}");
            return EXIT_SETUP_FAILED;
        }
    };
    match resolve_udp_offload_from(std::env::var(ENV_WG_UDP_OFFLOAD).ok().as_deref()) {
        Ok(enabled) => amnezia_rs::conn::set_udp_offload(enabled),
        Err(err) => {
            eprintln!("amnezia-rs: {err}");
            return EXIT_SETUP_FAILED;
        }
    }
    let tun_result = open_tun(&cli.iface, mtu);
    let iface = match tun_result {
        Ok(ref tun) => tun.name().to_string(),
        Err(_) => cli.iface.clone(),
    };

    let prefix: &'static str = Box::leak(format!("({iface}) ").into_boxed_str());
    let logger = Logger::with_level(log_level, prefix);
    logger.verbosef(format_args!(
        "Starting amnezia-rs version {}",
        env!("CARGO_PKG_VERSION")
    ));

    let tun = match tun_result {
        Ok(tun) => tun,
        Err(err) => {
            logger.errorf(format_args!("Failed to create TUN device: {err}"));
            return EXIT_SETUP_FAILED;
        }
    };

    // Open the UAPI socket (or use the supplied fd) (`main.go:157-176`).
    let uapi = match open_uapi(&iface) {
        Ok(listener) => listener,
        Err(err) => {
            logger.errorf(format_args!("UAPI listen error: {err}"));
            return EXIT_SETUP_FAILED;
        }
    };

    // Daemonize by re-executing ourselves with fds 3/4 (`main.go:179-223`).
    // `process::exit` is mandatory here: returning would drop `uapi`, whose
    // `Drop` unlinks the socket the child is listening on. Go's
    // `process.Release(); return` leaves the fds alone.
    if !foreground {
        return match daemonize(
            &tun,
            &uapi,
            config.as_ref().map(|(path, cfg)| (path.as_path(), cfg)),
            log_level,
            log_level_set,
        ) {
            Ok(()) => std::process::exit(EXIT_SETUP_SUCCESS),
            Err(err) => {
                logger.errorf(format_args!("Failed to daemonize: {err}"));
                EXIT_SETUP_FAILED
            }
        };
    }

    // `UAPIListen` (`ipc/uapi_linux.go:75-113`): watch the socket file so that
    // deleting it shuts the device down. The daemonizing parent above never
    // serves the socket, so it does not watch it either, as in Go. External
    // supervisors passing `WG_UAPI_FD` without a verified bind-time identity
    // retain ownership of the socket path lifecycle (`file_identity() == None`).
    let mut uapi = uapi;
    if uapi.file_identity().is_some() {
        match uapi.watch_socket() {
            Ok(()) => {}
            // Deleted already: nothing could ever reach the device.
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                logger.errorf(format_args!("Failed to listen on uapi socket: {err}"));
                return EXIT_SETUP_FAILED;
            }
            // Go refuses to start without the watch; a tunnel that merely goes on
            // running after its socket is deleted is the lesser harm.
            Err(err) => logger.errorf(format_args!("Failed to watch the UAPI socket: {err}")),
        }
    }

    let (bind, _port) = match UdpBind::open(0) {
        Ok(pair) => pair,
        Err(err) => {
            logger.errorf(format_args!("Failed to open UDP bind: {err}"));
            return EXIT_SETUP_FAILED;
        }
    };
    let sends = bind.tx_offload(IpFamily::V4) || bind.tx_offload(IpFamily::V6);
    let receives = bind.rx_offload(IpFamily::V4) || bind.rx_offload(IpFamily::V6);
    logger.verbosef(format_args!(
        "{}",
        amnezia_rs::conn::offload_line(sends, receives)
    ));

    // `run()` (T1.12) already services `Device::uapi_listener` (T1.13), so no
    // signature change was needed: main just installs the listener on the
    // device before the loop starts.
    // Go logs the two lines as the device and the UAPI listener come into
    // being (`main.go:226-249`).
    let mut device = Device::new(Some(tun), Some(bind), logger);
    logger.verbosef(format_args!("Device started"));
    device.set_uapi_listener(uapi);
    logger.verbosef(format_args!("UAPI listener started"));
    device.set_workers(workers);

    // Go's TUN reports the interface up as soon as it exists and the device
    // comes up on that event (`tun/tun_linux.go:78-98`, `device/tun.go:41-44`);
    // here the device comes up now, and the link watch logs the same line for
    // each later notification that finds the TUN running, acting on none.
    logger.verbosef(format_args!("Interface up requested"));
    if device.up().is_err() {
        // `up` has logged why, as Go's `upLocked` does (`device.go:212-216`).
        device.close();
        return EXIT_SETUP_FAILED;
    }

    // `--config` is applied after `up()` so peers added by the file start
    // immediately and a configured `listen_port` rebinds, exactly as a `set`
    // arriving right after daemon start would. Consume, wipe (`ConfigFile`'s
    // `Drop`), and drop the plaintext config before entering `device.run()` so
    // startup keys do not sit in heap memory for the daemon's lifetime.
    if let Some((path, config)) = config.take() {
        let apply_result = config.apply(&mut device);
        drop(config);
        if let Err(err) = apply_result {
            // Config errors are a startup failure: report on stderr (the Go
            // logger writes to stdout, but this file is a Rust-only extension)
            // and exit 1. No private key material is included in the message.
            eprintln!("amnezia-rs: {err} ({})", path.display());
            device.close();
            return EXIT_SETUP_FAILED;
        }
    }

    let result = device.run();
    // `Device::close` is idempotent and releases TUN, bind and UAPI.
    device.close();

    match result {
        Ok(()) => {
            logger.verbosef(format_args!("Shutting down"));
            EXIT_SETUP_SUCCESS
        }
        Err(err) => {
            logger.errorf(format_args!("Device run error: {err}"));
            EXIT_SETUP_FAILED
        }
    }
}

/// Reads a decimal fd from `name`, treating unset/empty as `None`
/// (`os.Getenv(...) == ""` guards in `main.go`).
fn read_fd_env(name: &str) -> io::Result<Option<RawFd>> {
    let value = std::env::var(name).ok();
    parse_fd_env(value.as_deref())
}

/// Pure parsing half of [`read_fd_env`]: unset/empty → `None`, otherwise a
/// decimal `u32` exactly like Go's `strconv.ParseUint(s, 10, 32)`.
fn parse_fd_env(value: Option<&str>) -> io::Result<Option<RawFd>> {
    match value {
        Some(value) if !value.is_empty() => parse_fd(value)
            .map(Some)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err)),
        _ => Ok(None),
    }
}

/// Reads an internal `<dev>:<ino>` socket identity from `name`.
fn read_file_id_env(name: &str) -> io::Result<Option<(u64, u64)>> {
    let value = std::env::var(name).ok();
    parse_file_id_env(value.as_deref())
}

fn parse_file_id_env(value: Option<&str>) -> io::Result<Option<(u64, u64)>> {
    let Some(raw) = value.filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let Some((dev_s, ino_s)) = raw.split_once(':') else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid {ENV_WG_UAPI_FILE_ID}: {raw}"),
        ));
    };
    let valid_dec = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if !valid_dec(dev_s) || !valid_dec(ino_s) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid {ENV_WG_UAPI_FILE_ID}: {raw}"),
        ));
    }
    let dev = dev_s.parse::<u64>().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid {ENV_WG_UAPI_FILE_ID}: {raw}"),
        )
    })?;
    let ino = ino_s.parse::<u64>().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid {ENV_WG_UAPI_FILE_ID}: {raw}"),
        )
    })?;
    Ok(Some((dev, ino)))
}

/// Reads and pre-validates a `--config` file before opening interfaces or daemonizing.
fn load_config(path: &Path) -> Result<ConfigFile, amnezia_rs::config::ConfigError> {
    let config = ConfigFile::read(path)?;
    config.validate()?;
    Ok(config)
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

/// Reads and validates a `--config` payload inherited from the daemonizing
/// parent via `WG_CONFIG_FD`, closing the descriptor before returning.
fn load_config_fd(fd: RawFd) -> Result<ConfigFile, amnezia_rs::config::ConfigError> {
    if fd < 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid config file descriptor {fd}"),
        )
        .into());
    }
    set_cloexec(fd)?;
    // SAFETY: `fd` was passed to this re-exec'd child via `WG_CONFIG_FD` and
    // is consumed and closed exclusively here.
    let file = unsafe { std::fs::File::from_raw_fd(fd) };
    let config = ConfigFile::read_file(file)?;
    config.validate()?;
    Ok(config)
}

/// Whether `Tun::create_vnet` should fall back to `Tun::create` (no `IFF_VNET_HDR`).
fn should_fallback_no_vnet(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(libc::EINVAL | libc::EOPNOTSUPP))
}

/// `tun.CreateTUN` / `CreateTUNFromFile` (`main.go:114-134`) with the resolved
/// MTU.
fn open_tun(iface: &str, mtu: u32) -> io::Result<Tun> {
    match read_fd_env(ENV_WG_TUN_FD)? {
        Some(fd) => Tun::from_fd(fd, mtu),
        None => match Tun::create_vnet(iface, mtu) {
            Ok(tun) => Ok(tun),
            // A kernel without `IFF_VNET_HDR` on TUN (or without the header-size
            // ioctl) costs the receive path its write coalescing, and nothing
            // else. Do not mask real failures like `EPERM` or `EBUSY`.
            Err(err) if should_fallback_no_vnet(&err) => {
                eprintln!(
                    "amnezia-rs: no vnet_hdr on {iface} ({err}); \
                     falling back to one write per packet"
                );
                Tun::create(iface, mtu)
            }
            Err(err) => Err(err),
        },
    }
}

/// Resolves the TUN MTU: `WG_MTU` when set and not empty, else the `--config`
/// file's `mtu=` line (`config_mtu`), else [`DEFAULT_MTU`].
fn resolve_mtu(config_mtu: Option<u32>) -> io::Result<u32> {
    let value = std::env::var(ENV_WG_MTU).ok();
    resolve_mtu_from(value.as_deref(), config_mtu)
}

/// Pure half of [`resolve_mtu`] (testable without touching the environment).
/// An invalid `WG_MTU` is an error, never a fall-back to the config: the
/// operator asked for something else. The rule is [`parse_mtu`]'s, so `0`
/// ("leave the kernel value alone") and what no TUN device takes are refused.
fn resolve_mtu_from(value: Option<&str>, config_mtu: Option<u32>) -> io::Result<u32> {
    match value {
        Some(value) if !value.is_empty() => parse_mtu(value).map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid WG_MTU: {err}"),
            )
        }),
        _ => Ok(config_mtu.unwrap_or(DEFAULT_MTU)),
    }
}

/// Resolves the data-path thread count from `WG_WORKERS` (unset/empty → one
/// per CPU, at most [`DEFAULT_MAX_WORKERS`]).
fn resolve_workers() -> io::Result<usize> {
    let value = std::env::var(ENV_WG_WORKERS).ok();
    let cpus = std::thread::available_parallelism().map_or(1, |cpus| cpus.get());
    resolve_workers_from(value.as_deref(), cpus)
}

/// Pure half of [`resolve_workers`] (testable without touching the environment).
fn resolve_workers_from(value: Option<&str>, cpus: usize) -> io::Result<usize> {
    match value {
        Some(value) if !value.is_empty() => {
            parse_workers(value).map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))
        }
        _ => Ok(cpus.clamp(1, DEFAULT_MAX_WORKERS)),
    }
}

/// Parses a decimal `WG_WORKERS`: unsigned ASCII digits only, at least 1, at
/// most [`MAX_WORKERS`].
fn parse_workers(value: &str) -> Result<usize, String> {
    let digits = !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit());
    let workers: usize = if digits {
        value
            .parse()
            .map_err(|_| format!("invalid WG_WORKERS: {value} (expected a positive integer)"))?
    } else {
        return Err(format!(
            "invalid WG_WORKERS: {value} (expected a positive integer)"
        ));
    };
    if workers == 0 {
        return Err("invalid WG_WORKERS: must be at least 1".to_string());
    }
    if workers > MAX_WORKERS {
        return Err(format!("invalid WG_WORKERS: must be at most {MAX_WORKERS}"));
    }
    Ok(workers)
}

/// Parses `WG_UDP_OFFLOAD`: unset, empty or `1` keeps the offload, `0` turns
/// it off.
fn resolve_udp_offload_from(value: Option<&str>) -> io::Result<bool> {
    match value {
        None | Some("") | Some("1") => Ok(true),
        Some("0") => Ok(false),
        Some(other) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid WG_UDP_OFFLOAD: {other} (expected 0 or 1)"),
        )),
    }
}

/// `ipc.UAPIOpen` / supplied fd (`main.go:157-171`). When `WG_UAPI_FILE_ID` is
/// also supplied (our own `daemonize()` handoff), verifies the bind-time
/// `(st_dev, st_ino)` identity before claiming `watch_socket`/`Drop` ownership.
fn open_uapi(iface: &str) -> io::Result<UapiListener> {
    match read_fd_env(ENV_WG_UAPI_FD)? {
        Some(fd) => {
            let path = UapiListener::socket_path(iface, Path::new(UAPI_DIR));
            match read_file_id_env(ENV_WG_UAPI_FILE_ID)? {
                Some(expected) => UapiListener::from_fd_with_identity(fd, path, expected),
                None => UapiListener::from_fd(fd, path),
            }
        }
        None => UapiListener::bind(iface, Path::new(UAPI_DIR)),
    }
}

/// Descriptors and verified socket ownership passed to the daemonized child.
#[derive(Clone, Copy)]
struct ChildFds {
    tun: RawFd,
    uapi: RawFd,
    uapi_file_id: Option<(u64, u64)>,
    config: Option<RawFd>,
}
/// `os.StartProcess` of ourselves with fds 3/4 (and optional config memfd on
/// fd 5) (`main.go:179-223`).
fn daemonize(
    tun: &Tun,
    uapi: &UapiListener,
    config: Option<(&Path, &ConfigFile)>,
    log_level: LogLevel,
    log_level_set: bool,
) -> io::Result<()> {
    let exe = std::env::current_exe()?;
    let argv: Vec<OsString> = std::env::args_os().collect();
    let staged_config = match config {
        Some((path, cfg)) => match stage_config_memfd(cfg) {
            Ok(fd) => Some(fd),
            Err(err) => {
                // Fallback for kernels or seccomp sandboxes that disallow `memfd_create`.
                // Note: omitting `WG_CONFIG_FD` makes the re-exec'd child re-read
                // `--config` from disk, which reintroduces a parent/child TOCTOU window.
                if std::fs::metadata(path).is_ok_and(|meta| meta.is_file()) {
                    eprintln!(
                        "warning: memfd_create failed ({err}); daemon child will re-read --config {} from path",
                        path.display()
                    );
                    None
                } else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "--config {} is not a regular file and memfd_create failed ({err}); \
                             use -f/--foreground",
                            path.display()
                        ),
                    ));
                }
            }
        },
        None => None,
    };
    let mut command = build_child_command(
        &exe,
        &argv,
        ChildFds {
            tun: tun.fd(),
            uapi: uapi.fd(),
            uapi_file_id: uapi.file_identity(),
            config: staged_config.as_ref().map(AsRawFd::as_raw_fd),
        },
        log_level,
        log_level_set,
    )?;
    // Go's `process.Release()`: never wait, the parent exits immediately.
    let child = spawn_with_reserved_fds(&mut command)?;
    drop(child);
    drop(staged_config);
    Ok(())
}

fn spawn_with_reserved_fds(command: &mut Command) -> io::Result<std::process::Child> {
    let _reserved = reserve_low_fds_through(5)?;
    command.spawn()
}

/// The arguments after `argv[0]`.
///
/// `Command` derives the child's `argv[0]` from the program (or an explicit
/// [`std::os::unix::process::CommandExt::arg0`]), so only the trailing
/// arguments may be passed via [`Command::args`].
fn child_args(argv: &[OsString]) -> &[OsString] {
    argv.get(1..).unwrap_or_default()
}

/// Builds the child `Command`: same argv, `WG_TUN_FD=3`, `WG_UAPI_FD=4`,
/// optional `WG_CONFIG_FD=5`, `WG_PROCESS_FOREGROUND=1`, `/dev/null` stdin,
/// and stdout/stderr kept only when `LOG_LEVEL` is set and not silent
/// (`main.go:180-204`).
///
/// Exposed separately from [`daemonize`] so the env/stdio wiring is unit
/// testable without spawning.
fn build_child_command(
    exe: &Path,
    argv: &[OsString],
    fds: ChildFds,
    log_level: LogLevel,
    log_level_set: bool,
) -> io::Result<Command> {
    let mut command = Command::new(exe);
    // Go passes `os.Executable()` as the program and `os.Args` (which includes
    // `argv[0]`) as the argument vector (`main.go:212-216`). `Command::new`
    // already sets the child's `argv[0]` to the program path, so passing the
    // full `argv` here would duplicate it and the child would mis-parse its
    // first argument as the interface name. Set `argv[0]` explicitly and pass
    // only the trailing arguments.
    if let Some(arg0) = argv.first() {
        command.arg0(arg0);
    }
    command.args(child_args(argv));
    command.env(ENV_WG_TUN_FD, "3");
    command.env(ENV_WG_UAPI_FD, "4");
    if let Some((dev, ino)) = fds.uapi_file_id {
        command.env(ENV_WG_UAPI_FILE_ID, format!("{dev}:{ino}"));
    } else {
        command.env_remove(ENV_WG_UAPI_FILE_ID);
    }
    if fds.config.is_some() {
        command.env(ENV_WG_CONFIG_FD, "5");
    } else {
        command.env_remove(ENV_WG_CONFIG_FD);
    }
    command.env(ENV_WG_PROCESS_FOREGROUND, "1");

    command.stdin(Stdio::from(open_dev_null()?));
    if should_keep_stdio(log_level_set, log_level) {
        command.stdout(Stdio::inherit());
        command.stderr(Stdio::inherit());
    } else {
        command.stdout(Stdio::from(open_dev_null()?));
        command.stderr(Stdio::from(open_dev_null()?));
    }

    configure_child_fds(&mut command, fds.tun, fds.uapi, fds.config);
    Ok(command)
}

/// `/dev/null` opened read-write (usable as stdin and as stdout/stderr).
fn open_dev_null() -> io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")
}

/// Registers the `pre_exec` hook that detaches the child into its own session
/// (`setsid`) and moves the inherited TUN/UAPI (and optional config) fds to
/// 3/4(/5).
///
/// `pre_exec` forces `std::process` to use `fork`+`exec` rather than
/// `posix_spawn`; between the two it runs only async-signal-safe syscalls.
fn configure_child_fds(
    command: &mut Command,
    tun_fd: RawFd,
    uapi_fd: RawFd,
    config_fd: Option<RawFd>,
) {
    // SAFETY: the closure only calls `setsid`/`fcntl`/`dup2`/`close` between
    // fork and exec and allocates nothing.
    unsafe {
        command.pre_exec(move || {
            detach_session()?;
            dup_child_fds(tun_fd, uapi_fd, config_fd)
        });
    }
}

/// Creates a new session for the daemonized child so closing the parent's
/// controlling terminal / SSH session (`SIGHUP`) does not terminate it.
fn detach_session() -> io::Result<()> {
    // SAFETY: `setsid` is async-signal-safe and takes no arguments.
    if unsafe { libc::setsid() } < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EPERM) {
            return Err(err);
        }
    }
    Ok(())
}

/// # Safety
/// `src` must be an open file descriptor and `dst` a valid descriptor number
/// in an async-signal-safe pre-exec context.
unsafe fn dup2_retry(src: RawFd, dst: RawFd) -> io::Result<()> {
    loop {
        // SAFETY: caller guarantees `src` is open and `dst` is valid.
        if unsafe { libc::dup2(src, dst) } >= 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINTR) {
            return Err(err);
        }
    }
}

/// Child half of the re-exec: duplicate the inherited TUN/UAPI (and optional
/// config) fds to 3, 4 (and 5) and close any non-target source descriptors.
///
/// The TUN fd is opened `O_CLOEXEC`, the UAPI socket `SOCK_CLOEXEC`, and the
/// config memfd `MFD_CLOEXEC`, so `dup2` (which clears `CLOEXEC`) passes them
/// across `exec`. The sources are first moved above 8 with `F_DUPFD_CLOEXEC`
/// so that if a source already equals 3, 4, or 5 the moves cannot clobber each
/// other. Any original source fd above the active target range is closed so
/// supervisor-inherited fds without `FD_CLOEXEC` do not leak across `exec`.
fn dup_child_fds(tun_fd: RawFd, uapi_fd: RawFd, config_fd: Option<RawFd>) -> io::Result<()> {
    // SAFETY: fds inherited from the parent; all calls are async-signal-safe.
    unsafe {
        let tun_tmp = libc::fcntl(tun_fd, libc::F_DUPFD_CLOEXEC, 8);
        if tun_tmp < 0 {
            return Err(io::Error::last_os_error());
        }
        let uapi_tmp = libc::fcntl(uapi_fd, libc::F_DUPFD_CLOEXEC, 8);
        if uapi_tmp < 0 {
            let err = io::Error::last_os_error();
            libc::close(tun_tmp);
            return Err(err);
        }
        let cfg_tmp = match config_fd {
            Some(fd) => {
                let tmp = libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 8);
                if tmp < 0 {
                    let err = io::Error::last_os_error();
                    libc::close(tun_tmp);
                    libc::close(uapi_tmp);
                    return Err(err);
                }
                Some(tmp)
            }
            None => None,
        };

        let mut result = dup2_retry(tun_tmp, 3).and_then(|()| dup2_retry(uapi_tmp, 4));
        if let (Ok(()), Some(tmp)) = (&result, cfg_tmp) {
            result = dup2_retry(tmp, 5);
        }

        libc::close(tun_tmp);
        libc::close(uapi_tmp);
        if let Some(tmp) = cfg_tmp {
            libc::close(tmp);
        }

        if result.is_ok() {
            let max_target = if config_fd.is_some() { 5 } else { 4 };
            if tun_fd > max_target {
                libc::close(tun_fd);
            }
            if uapi_fd > max_target && uapi_fd != tun_fd {
                libc::close(uapi_fd);
            }
            if let Some(cfg_fd) = config_fd {
                if cfg_fd > max_target && cfg_fd != tun_fd && cfg_fd != uapi_fd {
                    libc::close(cfg_fd);
                }
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::OwnedFd;

    fn argv(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn version_alone_is_recognized() {
        assert_eq!(
            parse_args(&argv(&["amnezia-rs", "--version"])),
            Parsed::Version
        );
    }

    #[test]
    fn version_with_extra_args_is_usage() {
        assert_eq!(
            parse_args(&argv(&["amnezia-rs", "--version", "x"])),
            Parsed::Usage
        );
    }

    #[test]
    fn help_flags_are_recognized() {
        assert_eq!(parse_args(&argv(&["amnezia-rs", "-h"])), Parsed::Help);
        assert_eq!(parse_args(&argv(&["amnezia-rs", "--help"])), Parsed::Help);
        // Go has no help flag, so anything longer falls through to usage.
        assert_eq!(
            parse_args(&argv(&["amnezia-rs", "--help", "x"])),
            Parsed::Usage
        );
    }

    #[test]
    fn plain_interface_runs_foreground_false() {
        assert_eq!(
            parse_args(&argv(&["amnezia-rs", "awg0"])),
            Parsed::Run(Cli {
                foreground: false,
                iface: "awg0".to_string(),
                config: None,
            })
        );
    }

    #[test]
    fn short_and_long_foreground_flags() {
        for flag in ["-f", "--foreground"] {
            assert_eq!(
                parse_args(&argv(&["amnezia-rs", flag, "awg0"])),
                Parsed::Run(Cli {
                    foreground: true,
                    iface: "awg0".to_string(),
                    config: None,
                })
            );
        }
    }

    #[test]
    fn missing_interface_is_usage() {
        assert_eq!(parse_args(&argv(&["amnezia-rs"])), Parsed::Usage);
        assert_eq!(parse_args(&argv(&["amnezia-rs", "-f"])), Parsed::Usage);
    }

    #[test]
    fn too_many_args_is_usage() {
        assert_eq!(
            parse_args(&argv(&["amnezia-rs", "awg0", "extra"])),
            Parsed::Usage
        );
        assert_eq!(
            parse_args(&argv(&["amnezia-rs", "-f", "awg0", "extra"])),
            Parsed::Usage
        );
    }

    #[test]
    fn config_after_interface_is_parsed() {
        assert_eq!(
            parse_args(&argv(&["amnezia-rs", "awg0", "--config", "/etc/awg.conf"])),
            Parsed::Run(Cli {
                foreground: false,
                iface: "awg0".to_string(),
                config: Some(PathBuf::from("/etc/awg.conf")),
            })
        );
        assert_eq!(
            parse_args(&argv(&[
                "amnezia-rs",
                "--foreground",
                "awg0",
                "--config",
                "/etc/awg.conf",
            ])),
            Parsed::Run(Cli {
                foreground: true,
                iface: "awg0".to_string(),
                config: Some(PathBuf::from("/etc/awg.conf")),
            })
        );
    }

    #[test]
    fn config_without_value_is_usage() {
        assert_eq!(
            parse_args(&argv(&["amnezia-rs", "awg0", "--config"])),
            Parsed::Usage
        );
        assert_eq!(
            parse_args(&argv(&["amnezia-rs", "awg0", "--config", "-f"])),
            Parsed::Usage
        );
        assert_eq!(
            parse_args(&argv(&["amnezia-rs", "awg0", "--config", "--help"])),
            Parsed::Usage
        );
    }

    #[test]
    fn unknown_flags_are_usage_unless_preceded_by_double_dash() {
        for bad in [
            vec!["amnezia-rs", "--bogus"],
            vec!["amnezia-rs", "-V"],
            vec!["amnezia-rs", "-f", "--help"],
            vec!["amnezia-rs", "-f", "-x"],
            vec!["amnezia-rs", "--config", "/etc/awg.conf"],
            vec!["amnezia-rs", "--"],
            vec!["amnezia-rs", "-f", "--"],
            vec!["amnezia-rs", ""],
        ] {
            assert_eq!(
                parse_args(&argv(&bad)),
                Parsed::Usage,
                "expected Usage for {bad:?}"
            );
        }

        // `--` explicitly permits a literal `-`-prefixed interface name.
        assert_eq!(
            parse_args(&argv(&["amnezia-rs", "--", "-dash0"])),
            Parsed::Run(Cli {
                foreground: false,
                iface: "-dash0".to_string(),
                config: None,
            })
        );
        assert_eq!(
            parse_args(&argv(&[
                "amnezia-rs",
                "-f",
                "--",
                "-dash0",
                "--config",
                "/etc/awg.conf",
            ])),
            Parsed::Run(Cli {
                foreground: true,
                iface: "-dash0".to_string(),
                config: Some(PathBuf::from("/etc/awg.conf")),
            })
        );
    }

    #[test]
    fn convert_subcommand_parses_input_and_options() {
        assert_eq!(
            parse_args(&argv(&["amnezia-rs", "convert", "export.json"])),
            Parsed::Convert(ConvertCli {
                input: PathBuf::from("export.json"),
                out: None,
                address_out: None,
                no_mtu: false,
                no_dns: false,
            })
        );
        assert_eq!(
            parse_args(&argv(&[
                "amnezia-rs",
                "convert",
                "-",
                "--no-mtu",
                "--no-dns",
                "--address-out",
                "a",
                "--out",
                "o",
            ])),
            Parsed::Convert(ConvertCli {
                input: PathBuf::from("-"),
                out: Some(PathBuf::from("o")),
                address_out: Some(PathBuf::from("a")),
                no_mtu: true,
                no_dns: true,
            })
        );
    }

    #[test]
    fn convert_help_flags_are_recognized() {
        assert_eq!(
            parse_args(&argv(&["amnezia-rs", "convert", "--help"])),
            Parsed::ConvertHelp
        );
        assert_eq!(
            parse_args(&argv(&["amnezia-rs", "convert", "-h"])),
            Parsed::ConvertHelp
        );
    }

    #[test]
    fn convert_usage_names_the_mtu_line() {
        // The output is a `--config` file: a UAPI `set` refuses its `mtu=` line.
        let usage = convert_usage(OsStr::new("amnezia-rs"));
        assert!(usage.contains("--config file"), "{usage}");
        assert!(usage.contains("mtu=N"), "{usage}");
        assert!(usage.contains("server .conf"), "{usage}");
    }

    #[test]
    fn usage_and_warning_banner_text_are_accurate() {
        let usage = format_usage(OsStr::new("amnezia-rs"));
        assert!(usage.contains("container [IFACE]"), "{usage}");
        assert!(usage.contains("--version"), "{usage}");
        assert!(usage.contains("-h"), "{usage}");
        assert!(usage.contains("--help"), "{usage}");

        assert!(WARNING_BANNER.contains("amnezia-rs"), "{WARNING_BANNER}");
        assert!(!WARNING_BANNER.contains("amneziawg-go"), "{WARNING_BANNER}");
        for line in WARNING_BANNER.lines() {
            assert_eq!(
                line.chars().count(),
                64,
                "misaligned warning banner line: {line:?}"
            );
            assert!(
                !line.starts_with('|') && !line.ends_with('|'),
                "ASCII '|' border typo in line: {line:?}"
            );
        }
    }

    #[test]
    fn convert_accepts_non_utf8_input_and_double_dash_prefix() {
        use std::os::unix::ffi::OsStringExt;

        let non_utf8 = OsString::from_vec(b"/tmp/profile-\xff.conf".to_vec());
        let args = vec![
            OsString::from("amnezia-rs"),
            OsString::from("convert"),
            non_utf8.clone(),
        ];
        assert_eq!(
            parse_args(&args),
            Parsed::Convert(ConvertCli {
                input: PathBuf::from(non_utf8),
                out: None,
                address_out: None,
                no_mtu: false,
                no_dns: false,
            })
        );

        assert_eq!(
            parse_args(&argv(&["amnezia-rs", "convert", "--", "-weird.conf"])),
            Parsed::Convert(ConvertCli {
                input: PathBuf::from("-weird.conf"),
                out: None,
                address_out: None,
                no_mtu: false,
                no_dns: false,
            })
        );
    }

    #[test]
    fn convert_bad_arguments_are_errors() {
        for bad in [
            vec!["amnezia-rs", "convert"],
            vec!["amnezia-rs", "convert", "--"],
            vec!["amnezia-rs", "convert", ""],
            vec!["amnezia-rs", "convert", "--out"],
            vec!["amnezia-rs", "convert", "--out", "b"],
            vec!["amnezia-rs", "convert", "a.json", "extra"],
            vec!["amnezia-rs", "convert", "a.json", "--out"],
            vec!["amnezia-rs", "convert", "a.json", "--out", "--no-mtu"],
            vec!["amnezia-rs", "convert", "a.json", "--out", "--address-out"],
            vec!["amnezia-rs", "convert", "a.json", "--out", "-"],
            vec!["amnezia-rs", "convert", "a.json", "--out", ""],
            vec!["amnezia-rs", "convert", "a.json", "--out", "b", "c"],
            vec![
                "amnezia-rs",
                "convert",
                "a.json",
                "--out",
                "b",
                "--out",
                "c",
            ],
            vec!["amnezia-rs", "convert", "a.json", "--address-out"],
            vec![
                "amnezia-rs",
                "convert",
                "a.json",
                "--address-out",
                "--no-mtu",
            ],
            vec!["amnezia-rs", "convert", "a.json", "--address-out", "-h"],
            vec![
                "amnezia-rs",
                "convert",
                "a.json",
                "--address-out",
                "x",
                "--address-out",
                "y",
            ],
            vec!["amnezia-rs", "convert", "a.json", "--no-mtu", "--no-mtu"],
            vec!["amnezia-rs", "convert", "a.json", "--no-dns", "--no-dns"],
            vec!["amnezia-rs", "convert", "a.json", "--out", "--no-dns"],
        ] {
            assert!(
                matches!(parse_args(&argv(&bad)), Parsed::ConvertError(_)),
                "expected convert error for {bad:?}"
            );
        }
    }

    #[test]
    fn parse_fd_accepts_valid_and_rejects_invalid() {
        assert_eq!(parse_fd("0").unwrap(), 0);
        assert_eq!(parse_fd("3").unwrap(), 3);
        assert_eq!(parse_fd("2147483647").unwrap(), i32::MAX);
        for bad in [
            "",
            "+3",
            "+0",
            " 3",
            "3 ",
            "abc",
            "-1",
            "2147483648",
            "4294967295",
            "4294967296",
        ] {
            assert!(
                parse_fd(bad).is_err(),
                "expected parse_fd to reject {bad:?}"
            );
        }
    }

    #[test]
    fn fd_env_parsing_matrix() {
        assert_eq!(parse_fd_env(None).unwrap(), None);
        assert_eq!(parse_fd_env(Some("")).unwrap(), None);
        assert_eq!(parse_fd_env(Some("3")).unwrap(), Some(3));
        assert_eq!(parse_fd_env(Some("4")).unwrap(), Some(4));
        assert!(parse_fd_env(Some("x")).is_err());
        assert!(parse_fd_env(Some("0x3")).is_err());
        assert!(parse_fd_env(Some("-1")).is_err());
    }

    #[test]
    fn mtu_env_parsing_matrix() {
        // Unset/empty -> Amnezia-compatible default (1280), not Go's 1420.
        assert_eq!(resolve_mtu_from(None, None).unwrap(), DEFAULT_MTU);
        assert_eq!(resolve_mtu_from(Some(""), None).unwrap(), DEFAULT_MTU);
        assert_eq!(DEFAULT_MTU, 1280);
        // Explicit override.
        assert_eq!(resolve_mtu_from(Some("1420"), None).unwrap(), 1420);
        assert_eq!(resolve_mtu_from(Some("1280"), None).unwrap(), 1280);
        // Rejects zero / non-numeric / negative, and what no TUN device takes
        // (`config::parse_mtu`).
        for bad in ["0", "abc", "-1", "+1280", "67", "65536"] {
            let err = resolve_mtu_from(Some(bad), None).unwrap_err();
            assert!(
                err.to_string().starts_with("invalid WG_MTU: "),
                "{bad}: {err}"
            );
        }
    }

    #[test]
    fn mtu_precedence_is_env_then_config_then_default() {
        assert_eq!(resolve_mtu_from(None, Some(1400)).unwrap(), 1400);
        // An empty `WG_MTU` is unset (Go's `os.Getenv(...) == ""`), so the
        // config's `mtu=` line still counts.
        assert_eq!(resolve_mtu_from(Some(""), Some(1400)).unwrap(), 1400);
        assert_eq!(resolve_mtu_from(Some("1300"), Some(1400)).unwrap(), 1300);
        // An invalid `WG_MTU` is an error, not a fall-back to the config.
        assert!(resolve_mtu_from(Some("abc"), Some(1400)).is_err());
    }

    #[test]
    fn workers_env_parsing_matrix() {
        // Unset/empty -> one per CPU, clamped to 1..=DEFAULT_MAX_WORKERS.
        assert_eq!(resolve_workers_from(None, 2).unwrap(), 2);
        assert_eq!(resolve_workers_from(None, 4).unwrap(), DEFAULT_MAX_WORKERS);
        assert_eq!(
            resolve_workers_from(Some(""), 16).unwrap(),
            DEFAULT_MAX_WORKERS
        );
        assert_eq!(resolve_workers_from(None, 1).unwrap(), 1);
        assert_eq!(resolve_workers_from(None, 0).unwrap(), 1);
        // Explicit value wins over the CPU count, the inline path included.
        assert_eq!(resolve_workers_from(Some("1"), 8).unwrap(), 1);
        assert_eq!(resolve_workers_from(Some("12"), 2).unwrap(), 12);
        assert_eq!(resolve_workers_from(Some("64"), 2).unwrap(), MAX_WORKERS);
        // Rejects zero / too many / non-numeric / signed.
        for bad in ["0", "65", "four", "-1", "+1", "+2", " 2"] {
            assert!(
                resolve_workers_from(Some(bad), 8).is_err(),
                "expected WG_WORKERS={bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn udp_offload_env_parsing_matrix() {
        assert!(resolve_udp_offload_from(None).unwrap());
        assert!(resolve_udp_offload_from(Some("")).unwrap());
        assert!(resolve_udp_offload_from(Some("1")).unwrap());
        assert!(!resolve_udp_offload_from(Some("0")).unwrap());
        assert!(resolve_udp_offload_from(Some("yes")).is_err());
        assert!(resolve_udp_offload_from(Some("2")).is_err());
    }

    #[test]
    fn should_keep_stdio_matches_go() {
        assert!(!should_keep_stdio(false, LogLevel::Error));
        assert!(should_keep_stdio(true, LogLevel::Error));
        assert!(should_keep_stdio(true, LogLevel::Verbose));
        assert!(!should_keep_stdio(true, LogLevel::Silent));
    }

    #[test]
    fn version_banner_mentions_the_binary() {
        let version = format_version();
        assert!(version.starts_with("amnezia-rs "));
        assert!(version.contains("Userspace AmneziaWG daemon for "));
    }

    #[test]
    fn child_args_have_no_duplicated_program_name() {
        // Go passes `os.Args` (argv[0] included); Rust's `Command` already sets
        // argv[0] from the program, so only the trailing args must be passed or
        // the re-exec'd child sees a duplicated program name and prints usage.
        assert_eq!(
            child_args(&argv(&["amnezia-rs", "-f", "awg0"])),
            argv(&["-f", "awg0"]).as_slice()
        );
        assert_eq!(
            child_args(&argv(&["amnezia-rs", "awg0", "--config", "/c"])),
            argv(&["awg0", "--config", "/c"]).as_slice()
        );
        assert!(child_args(&argv(&["amnezia-rs"])).is_empty());
        assert!(child_args(&[]).is_empty());
    }

    #[test]
    fn child_command_environment_matches_go() {
        let command = build_child_command(
            Path::new("/usr/bin/amnezia-rs"),
            &argv(&["amnezia-rs", "-f", "awg0"]),
            ChildFds {
                tun: -1,
                uapi: -1,
                uapi_file_id: None,
                config: None,
            },
            LogLevel::Error,
            false,
        )
        .unwrap();
        let envs: std::collections::HashMap<_, _> = command
            .get_envs()
            .map(|(key, value)| {
                (
                    key.to_string_lossy().into_owned(),
                    value.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect();
        assert_eq!(envs.get(ENV_WG_TUN_FD).unwrap().as_deref(), Some("3"));
        assert_eq!(envs.get(ENV_WG_UAPI_FD).unwrap().as_deref(), Some("4"));
        assert_eq!(envs.get(ENV_WG_UAPI_FILE_ID).unwrap().as_deref(), None);
        assert_eq!(envs.get(ENV_WG_CONFIG_FD).unwrap().as_deref(), None);
        assert_eq!(
            envs.get(ENV_WG_PROCESS_FOREGROUND).unwrap().as_deref(),
            Some("1")
        );
        assert_eq!(command.get_program(), OsStr::new("/usr/bin/amnezia-rs"));
        // Only `argv[1..]`; `argv[0]` is set via `arg0` (not inspectable here).
        let args: Vec<_> = command.get_args().collect();
        assert_eq!(args, argv(&["-f", "awg0"]));

        // When bind-time socket identity and staged config memfd are supplied,
        // WG_UAPI_FILE_ID and WG_CONFIG_FD=5 are propagated.
        let with_cfg = build_child_command(
            Path::new("/usr/bin/amnezia-rs"),
            &argv(&["amnezia-rs", "awg0", "--config", "/dev/fd/63"]),
            ChildFds {
                tun: -1,
                uapi: -1,
                uapi_file_id: Some((42, 9001)),
                config: Some(9),
            },
            LogLevel::Error,
            false,
        )
        .unwrap();
        let cfg_env = with_cfg
            .get_envs()
            .find(|(k, _)| *k == OsStr::new(ENV_WG_CONFIG_FD))
            .and_then(|(_, v)| v.map(|v| v.to_string_lossy().into_owned()));
        assert_eq!(cfg_env.as_deref(), Some("5"));
        let id_env = with_cfg
            .get_envs()
            .find(|(k, _)| *k == OsStr::new(ENV_WG_UAPI_FILE_ID))
            .and_then(|(_, v)| v.map(|v| v.to_string_lossy().into_owned()));
        assert_eq!(id_env.as_deref(), Some("42:9001"));
    }

    #[test]
    fn uapi_file_id_env_parsing_matrix() {
        assert_eq!(parse_file_id_env(None).unwrap(), None);
        assert_eq!(parse_file_id_env(Some("")).unwrap(), None);
        assert_eq!(
            parse_file_id_env(Some("12:3456")).unwrap(),
            Some((12, 3456))
        );
        assert_eq!(
            parse_file_id_env(Some("0:18446744073709551615")).unwrap(),
            Some((0, u64::MAX))
        );
        for bad in [
            "12",
            "12:",
            ":34",
            "12:34:56",
            "+12:34",
            "-1:2",
            "abc:1",
            "1:18446744073709551616",
        ] {
            assert!(
                parse_file_id_env(Some(bad)).is_err(),
                "expected {bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn stage_config_memfd_and_load_config_fd_round_trip() {
        use std::os::fd::IntoRawFd;

        let raw = format!("mtu=1380\nprivate_key={}\n", "11".repeat(32));
        let cfg = ConfigFile::parse(&raw).unwrap();
        let memfd = stage_config_memfd(&cfg).unwrap();
        // Verify MFD_CLOEXEC was set on creation.
        // SAFETY: `memfd` is an open owned descriptor.
        let flags = unsafe { libc::fcntl(memfd.as_raw_fd(), libc::F_GETFD) };
        assert_ne!(flags & libc::FD_CLOEXEC, 0);

        let loaded = load_config_fd(memfd.into_raw_fd()).unwrap();
        assert_eq!(loaded, cfg);
        assert!(load_config_fd(-1).is_err());
    }

    #[test]
    fn daemon_child_detaches_session_maps_fds_and_closes_non_target_sources() {
        use std::io::Write;
        use std::os::unix::net::UnixStream;

        let (tun, mut tun_peer) = UnixStream::pair().unwrap();
        let (uapi, mut uapi_peer) = UnixStream::pair().unwrap();
        tun_peer.write_all(b"TUN\n").unwrap();
        tun_peer.shutdown(std::net::Shutdown::Write).unwrap();
        uapi_peer.write_all(b"UAPI\n").unwrap();
        uapi_peer.shutdown(std::net::Shutdown::Write).unwrap();

        let raw_cfg = format!("mtu=1400\nprivate_key={}\n", "22".repeat(32));
        let cfg = ConfigFile::parse(&raw_cfg).unwrap();
        let cfg_memfd = stage_config_memfd(&cfg).unwrap();

        // Duplicate `tun` to an fd > 5 with FD_CLOEXEC cleared to verify
        // `dup_child_fds` closes non-target source descriptors before exec.
        // SAFETY: `tun` is open; `src_tun` is wrapped in `OwnedFd` right below.
        let src_tun = unsafe {
            let fd = libc::fcntl(tun.as_raw_fd(), libc::F_DUPFD, 12);
            assert!(fd >= 12);
            OwnedFd::from_raw_fd(fd)
        };
        let leaked_fd_num = src_tun.as_raw_fd();

        // SAFETY: `getsid(0)` has no preconditions.
        let parent_sid = unsafe { libc::getsid(0) };
        assert!(parent_sid > 0);

        let script = format!(
            "read t <&3; read u <&4; c=$(cat <&5); \
             if [ -e /proc/$$/fd/{leaked_fd_num} ]; then leaked=YES; else leaked=NO; fi; \
             stat=$(cat /proc/$$/stat); \
             printf '%s|%s|%s|%s|%s' \"$t\" \"$u\" \"$leaked\" \"$c\" \"$stat\""
        );
        let mut command = build_child_command(
            Path::new("/bin/sh"),
            &argv(&["amnezia-rs", "-c", &script]),
            ChildFds {
                tun: src_tun.as_raw_fd(),
                uapi: uapi.as_raw_fd(),
                uapi_file_id: None,
                config: Some(cfg_memfd.as_raw_fd()),
            },
            LogLevel::Error,
            true,
        )
        .unwrap();
        command.stdout(Stdio::piped());
        command.stderr(Stdio::piped());
        let output = spawn_with_reserved_fds(&mut command)
            .unwrap()
            .wait_with_output()
            .unwrap();
        assert!(
            output.status.success(),
            "child failed: status={:?} stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        let parts: Vec<&str> = stdout.splitn(5, '|').collect();
        assert_eq!(parts.len(), 5, "unexpected output: {stdout:?}");
        assert_eq!(parts[0], "TUN");
        assert_eq!(parts[1], "UAPI");
        assert_eq!(
            parts[2], "NO",
            "source fd {leaked_fd_num} must be closed before exec"
        );
        assert_eq!(parts[3], raw_cfg.trim_end_matches('\n'));

        // Parse `(pid, sid)` from `/proc/self/stat`: fields after closing `)`
        // are state(0), ppid(1), pgrp(2), session(3).
        let stat = parts[4];
        let pid_str = stat.split_whitespace().next().unwrap();
        let after_comm = stat.rsplit_once(')').unwrap().1;
        let fields: Vec<&str> = after_comm.split_whitespace().collect();
        let child_pid: libc::pid_t = pid_str.parse().unwrap();
        let child_sid: libc::pid_t = fields[3].parse().unwrap();
        assert_eq!(
            child_sid, child_pid,
            "daemonized child must be its own session leader (setsid)"
        );
        assert_ne!(
            child_sid, parent_sid,
            "daemonized child must be detached from parent's session"
        );
    }

    /// Proves the `pre_exec` hook lands the inherited TUN/UAPI fds on 3 and 4
    /// (and does not swap them): the child reads `TUN` from fd 3 and `UAPI` from
    /// fd 4. Ignored by default because it spawns `/bin/sh`; run with
    /// `cargo test --bin amnezia-rs -- --ignored`.
    #[test]
    #[ignore = "spawns /bin/sh; run explicitly with --ignored"]
    fn dup_child_fds_maps_tun_to_3_and_uapi_to_4() {
        use std::io::Write;
        use std::os::unix::net::UnixStream;

        let (tun, mut tun_peer) = UnixStream::pair().unwrap();
        let (uapi, mut uapi_peer) = UnixStream::pair().unwrap();
        tun_peer.write_all(b"TUN\n").unwrap();
        tun_peer.shutdown(std::net::Shutdown::Write).unwrap();
        uapi_peer.write_all(b"UAPI\n").unwrap();
        uapi_peer.shutdown(std::net::Shutdown::Write).unwrap();

        let mut command = Command::new("/bin/sh");
        command
            .arg("-c")
            .arg("read t <&3; read u <&4; printf '%s:%s' \"$t\" \"$u\"");
        configure_child_fds(&mut command, tun.as_raw_fd(), uapi.as_raw_fd(), None);
        let output = command.output().unwrap();
        assert!(output.status.success(), "child failed: {output:?}");
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            "TUN:UAPI",
            "fd 3 must carry the TUN stream and fd 4 the UAPI stream"
        );
    }

    /// End-to-end check of [`build_child_command`]: the spawned child sees only
    /// the trailing args (no duplicated `argv[0]`), the fd env vars, and the
    /// TUN/UAPI fds on 3/4. Ignored by default because it spawns `/bin/sh`.
    #[test]
    #[ignore = "spawns /bin/sh; run explicitly with --ignored"]
    fn build_child_command_passes_trailing_args_env_and_fds() {
        use std::os::unix::net::UnixStream;

        let (tun, _tun_peer) = UnixStream::pair().unwrap();
        let (uapi, _uapi_peer) = UnixStream::pair().unwrap();
        let script = "printf '%s %s %s' \"$WG_TUN_FD\" \"$WG_UAPI_FD\" \"$WG_PROCESS_FOREGROUND\"";
        let mut command = build_child_command(
            Path::new("/bin/sh"),
            // `argv[0]` is the program name; only `-c <script>` is forwarded.
            &argv(&["amnezia-rs", "-c", script]),
            ChildFds {
                tun: tun.as_raw_fd(),
                uapi: uapi.as_raw_fd(),
                uapi_file_id: None,
                config: None,
            },
            LogLevel::Error,
            true,
        )
        .unwrap();
        command.stdout(Stdio::piped());
        let output = command.output().unwrap();
        assert!(output.status.success(), "child failed: {output:?}");
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            "3 4 1",
            "child must see WG_TUN_FD=3, WG_UAPI_FD=4, WG_PROCESS_FOREGROUND=1"
        );
    }

    #[test]
    fn load_config_rejects_invalid_uapi_syntax_upfront() {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "awg-main-config-{}-{:?}.conf",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::write(&path, "private_key=not-hex\n").unwrap();
        let err = load_config(&path).unwrap_err();
        let _ = std::fs::remove_file(&path);
        assert!(matches!(err, amnezia_rs::config::ConfigError::Ipc(_)));
    }

    #[test]
    fn should_fallback_no_vnet_only_for_einval_and_eopnotsupp() {
        assert!(should_fallback_no_vnet(&io::Error::from_raw_os_error(
            libc::EINVAL
        )));
        assert!(should_fallback_no_vnet(&io::Error::from_raw_os_error(
            libc::EOPNOTSUPP
        )));
        assert!(!should_fallback_no_vnet(&io::Error::from_raw_os_error(
            libc::EPERM
        )));
        assert!(!should_fallback_no_vnet(&io::Error::from_raw_os_error(
            libc::EBUSY
        )));
        assert!(!should_fallback_no_vnet(&io::Error::new(
            io::ErrorKind::InvalidInput,
            "bad name"
        )));
    }

    #[test]
    fn reserve_low_fds_through_fills_gaps_up_to_limit() {
        let reserved = reserve_low_fds_through(4).unwrap();
        for owned in &reserved {
            assert!(owned.as_raw_fd() <= 4);
        }
        // Opening another fd while `reserved` is held must receive fd > 4.
        // SAFETY: static C-string path; fd is closed via `OwnedFd`.
        let next = unsafe {
            let fd = libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
            assert!(fd >= 0);
            OwnedFd::from_raw_fd(fd)
        };
        assert!(next.as_raw_fd() > 4, "got fd {}", next.as_raw_fd());
        drop(next);
        drop(reserved);
    }

    #[test]
    fn commit_staged_pair_rolls_back_first_when_second_rename_fails() {
        let dir = std::env::temp_dir().join(format!("awg-commit-rollback-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Case 1: Pre-existing first output is restored verbatim on second rename failure.
        let out = dir.join("awg0.conf");
        let addr = dir.join("awg0.addr");
        std::fs::write(&out, "original-profile").unwrap();
        let staged_out = stage_private(&out, "replacement-profile").unwrap();
        let staged_addr = stage_private(&addr, "10.8.0.2/32\n").unwrap();
        // Force second rename to fail at commit time (EISDIR).
        std::fs::create_dir(&addr).unwrap();
        assert!(commit_staged_pair(staged_out, staged_addr).is_err());
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "original-profile");
        let _ = std::fs::remove_dir(&addr);
        let _ = std::fs::remove_file(&out);

        // Case 2: Newly created first output is unlinked on second rename failure.
        let staged_out = stage_private(&out, "fresh-profile").unwrap();
        let staged_addr = stage_private(&addr, "10.8.0.2/32\n").unwrap();
        std::fs::create_dir(&addr).unwrap();
        assert!(commit_staged_pair(staged_out, staged_addr).is_err());
        assert!(!out.exists(), "newly created --out must be rolled back");
        let _ = std::fs::remove_dir(&addr);
        let remaining: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
        assert!(
            remaining.is_empty(),
            "no temporary or backup files should remain"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn commit_staged_pair_aborts_before_replace_when_backup_fails() {
        let dir =
            std::env::temp_dir().join(format!("awg-commit-backup-fail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let out = dir.join("awg0.conf");
        let addr = dir.join("awg0.addr");
        std::fs::write(&out, "original-profile").unwrap();
        std::fs::write(&addr, "10.0.0.1/32\n").unwrap();

        // Non-AlreadyExists backup failure (e.g. filesystem without hardlink support).
        let staged_out = stage_private(&out, "replacement-profile").unwrap();
        let staged_addr = stage_private(&addr, "10.8.0.2/32\n").unwrap();
        let err = commit_staged_pair_with_ops(
            staged_out,
            staged_addr,
            |_, _| Err(io::Error::from_raw_os_error(libc::EPERM)),
            |src, dst| std::fs::rename(src, dst),
            |path| std::fs::remove_file(path),
        )
        .unwrap_err();
        assert!(
            err.contains("failed to back up"),
            "expected backup failure message, got: {err}"
        );
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "original-profile");
        assert_eq!(std::fs::read_to_string(&addr).unwrap(), "10.0.0.1/32\n");

        // Exhausted AlreadyExists retries must also abort before replacing either file.
        let staged_out = stage_private(&out, "replacement-profile").unwrap();
        let staged_addr = stage_private(&addr, "10.8.0.2/32\n").unwrap();
        let mut attempts = 0usize;
        let err = commit_staged_pair_with_ops(
            staged_out,
            staged_addr,
            |_, _| {
                attempts += 1;
                Err(io::Error::new(io::ErrorKind::AlreadyExists, "collision"))
            },
            |src, dst| std::fs::rename(src, dst),
            |path| std::fs::remove_file(path),
        )
        .unwrap_err();
        assert_eq!(attempts, 64);
        assert!(
            err.contains("failed to back up"),
            "expected backup collision message, got: {err}"
        );
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "original-profile");
        assert_eq!(std::fs::read_to_string(&addr).unwrap(), "10.0.0.1/32\n");

        let mut names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, vec!["awg0.addr", "awg0.conf"]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn commit_staged_pair_surfaces_rollback_failures() {
        let dir =
            std::env::temp_dir().join(format!("awg-commit-rollback-err-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let out = dir.join("awg0.conf");
        let addr = dir.join("awg0.addr");

        // Case 1: Rollback rename failure when replacing an existing file.
        std::fs::write(&out, "original-profile").unwrap();
        let staged_out = stage_private(&out, "replacement-profile").unwrap();
        let staged_addr = stage_private(&addr, "10.8.0.2/32\n").unwrap();
        std::fs::create_dir(&addr).unwrap();
        let err = commit_staged_pair_with_ops(
            staged_out,
            staged_addr,
            |src, dst| std::fs::hard_link(src, dst),
            |_, _| Err(io::Error::other("simulated rollback rename failure")),
            |path| std::fs::remove_file(path),
        )
        .unwrap_err();
        assert!(
            err.contains("additionally failed to roll back")
                && err.contains("simulated rollback rename failure"),
            "expected rollback rename failure in error, got: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Case 2: Rollback unlink failure when creating a new file.
        let staged_out = stage_private(&out, "fresh-profile").unwrap();
        let staged_addr = stage_private(&addr, "10.8.0.2/32\n").unwrap();
        std::fs::create_dir(&addr).unwrap();
        let err = commit_staged_pair_with_ops(
            staged_out,
            staged_addr,
            |src, dst| std::fs::hard_link(src, dst),
            |src, dst| std::fs::rename(src, dst),
            |_| Err(io::Error::other("simulated rollback unlink failure")),
        )
        .unwrap_err();
        assert!(
            err.contains("additionally failed to remove partially committed")
                && err.contains("simulated rollback unlink failure"),
            "expected rollback unlink failure in error, got: {err}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn next_sibling_path_uses_random_hex_and_bounds_long_filenames() {
        let parent = Path::new("/tmp");
        let p1 = next_sibling_path(parent, OsStr::new("awg0.conf"), "tmp").unwrap();
        let p2 = next_sibling_path(parent, OsStr::new("awg0.conf"), "tmp").unwrap();
        assert_ne!(p1, p2, "sibling paths must be randomized");
        let n1 = p1.file_name().unwrap().to_str().unwrap();
        let hex = n1.rsplit('.').next().unwrap();
        assert_eq!(hex.len(), 32, "expected 128-bit hex suffix in {n1:?}");
        assert!(
            hex.bytes().all(|b| b.is_ascii_hexdigit()),
            "non-hex suffix in {n1:?}"
        );

        // 255-byte ASCII destination name and multi-byte UTF-8 destination name
        // must both produce sibling filenames well under Linux NAME_MAX (255).
        let long_ascii = "a".repeat(255);
        let long_utf8 = format!("a{}", "é".repeat(120));
        for long_name in [long_ascii.as_str(), long_utf8.as_str()] {
            let sibling = next_sibling_path(parent, OsStr::new(long_name), "tmp").unwrap();
            let name_bytes = sibling.file_name().unwrap().as_bytes();
            assert!(
                name_bytes.len() <= 200,
                "sibling name length {} too close to NAME_MAX for {long_name:?}",
                name_bytes.len()
            );
        }

        // Actually staging and committing a 255-byte filename succeeds on disk.
        let dir = std::env::temp_dir().join(format!("awg-long-sibling-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("x".repeat(255));
        let staged = stage_private(&dest, "payload\n").unwrap();
        staged.commit().unwrap();
        assert_eq!(std::fs::read_to_string(&dest).unwrap(), "payload\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_convert_input_checks_size_before_utf8_decoding() {
        // Place a 4-byte UTF-8 character across the MAX_INPUT_BYTES + 1 boundary
        // so `take(MAX_INPUT_BYTES + 1)` slices it mid-codepoint.
        let mut oversized = "a".repeat(MAX_INPUT_BYTES - 1);
        oversized.push('😀');
        assert!(oversized.len() > MAX_INPUT_BYTES);

        // Stream path (same path used for stdin / pipes).
        let err = read_convert_reader(io::Cursor::new(oversized.as_bytes()), "standard input")
            .unwrap_err();
        assert!(
            err.contains("exceeds") && err.contains("limit") && !err.contains("UTF-8"),
            "oversized valid UTF-8 stream should report size limit, got: {err}"
        );

        // Regular file path.
        let dir = std::env::temp_dir().join(format!("awg-oversized-utf8-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("big.conf");
        std::fs::write(&path, &oversized).unwrap();
        let err = read_convert_input(&path).unwrap_err();
        assert!(
            err.contains("exceeds") && err.contains("limit") && !err.contains("UTF-8"),
            "oversized valid UTF-8 file should report size limit, got: {err}"
        );

        // Exact limit of valid UTF-8 succeeds.
        let exact = "a".repeat(MAX_INPUT_BYTES);
        let ok = read_convert_reader(io::Cursor::new(exact.as_bytes()), "standard input").unwrap();
        assert_eq!(ok.len(), MAX_INPUT_BYTES);

        // Non-UTF-8 within limit still reports UTF-8 error.
        let err =
            read_convert_reader(io::Cursor::new(&[0xff, 0xfe][..]), "standard input").unwrap_err();
        assert!(err.contains("not UTF-8"), "got: {err}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn container_subcommand_parsing_and_iface_disambiguation() {
        use std::os::unix::ffi::OsStringExt;

        assert_eq!(
            parse_args(&argv(&["amnezia-rs", "container"])),
            Parsed::Container(ContainerCli { iface: None })
        );
        assert_eq!(
            parse_args(&argv(&["amnezia-rs", "container", "awg1"])),
            Parsed::Container(ContainerCli {
                iface: Some("awg1".to_string())
            })
        );
        assert_eq!(
            parse_args(&argv(&["amnezia-rs", "container", ""])),
            Parsed::Container(ContainerCli {
                iface: Some(String::new())
            })
        );
        assert_eq!(
            parse_args(&argv(&["amnezia-rs", "container", "--help"])),
            Parsed::ContainerHelp
        );
        assert_eq!(
            parse_args(&argv(&["amnezia-rs", "container", "-h"])),
            Parsed::ContainerHelp
        );
        assert!(matches!(
            parse_args(&argv(&["amnezia-rs", "container", "--bad"])),
            Parsed::ContainerError(_)
        ));
        assert!(matches!(
            parse_args(&argv(&["amnezia-rs", "container", "a", "b"])),
            Parsed::ContainerError(_)
        ));

        let non_utf8 = OsString::from_vec(b"awg\xff".to_vec());
        assert!(matches!(
            parse_args(&[
                OsString::from("amnezia-rs"),
                OsString::from("container"),
                non_utf8,
            ]),
            Parsed::ContainerError(_)
        ));

        // `-- container` and `-f container` start an interface named `container`.
        assert_eq!(
            parse_args(&argv(&["amnezia-rs", "--", "container"])),
            Parsed::Run(Cli {
                foreground: false,
                iface: "container".to_string(),
                config: None,
            })
        );
        assert_eq!(
            parse_args(&argv(&["amnezia-rs", "-f", "container"])),
            Parsed::Run(Cli {
                foreground: true,
                iface: "container".to_string(),
                config: None,
            })
        );

        let cusage = container_usage(OsStr::new("amnezia-rs"));
        assert!(cusage.contains("AWG_MODE"), "{cusage}");
        assert!(cusage.contains("WG_MTU"), "{cusage}");
        assert!(cusage.contains("LOG_LEVEL"), "{cusage}");
    }
}
