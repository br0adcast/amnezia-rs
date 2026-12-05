//! Container startup planning, profile selection, UAPI configuration
//! analysis, and MTU derivation for `amnezia-rs container`.
//!
//! Note: container routes configured from the analyzed profile are startup-only;
//! live `awg set` updates modify daemon state only.

pub mod analyze;
pub mod cmd;
pub mod env;
pub mod firewall;
pub mod mtu;
pub mod profile;
pub mod route;
pub mod runtime;

use std::fmt;
use std::path::PathBuf;

/// Sink for `[entrypoint]` log messages.
///
/// Production code prints `[entrypoint] <msg>` to stdout via [`StdoutLog`];
/// unit tests capture exact lines deterministically via [`VecLog`].
pub trait LogSink {
    fn log(&mut self, msg: &str);
}

/// Production [`LogSink`] printing `[entrypoint] {msg}` to standard output.
#[derive(Debug, Default, Clone, Copy)]
pub struct StdoutLog;

impl LogSink for StdoutLog {
    fn log(&mut self, msg: &str) {
        println!("[entrypoint] {msg}");
    }
}

/// In-memory [`LogSink`] capturing emitted log lines for tests.
#[derive(Debug, Default, Clone)]
pub struct VecLog {
    pub lines: Vec<String>,
}

impl VecLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn contains(&self, needle: &str) -> bool {
        self.lines.iter().any(|line| line.contains(needle))
    }
}

impl LogSink for VecLog {
    fn log(&mut self, msg: &str) {
        self.lines.push(msg.to_string());
    }
}

/// Whether the analyzed profile intends full-tunnel routing for IPv4 and/or
/// IPv6, preserved across analysis errors so client fail-closed teardown can
/// still block underlay default routes when needed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FullTunnelIntent {
    pub full_v4: bool,
    pub full_v6: bool,
}

impl FullTunnelIntent {
    pub fn any(self) -> bool {
        self.full_v4 || self.full_v6
    }
}

/// Errors produced by container environment parsing, profile discovery,
/// UAPI config analysis, and MTU selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContainerError {
    InvalidConfig(String),
    Profile(String),
    Uapi(String),
    ExactEndpointConflict {
        prefix: String,
        endpoint: String,
        iface: String,
    },
    MissingFullTunnelEndpoint,
    InvalidMtu(String),
    Route(String),
    Firewall(String),
    Daemon(String),
}

impl fmt::Display for ContainerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ContainerError::InvalidConfig(msg)
            | ContainerError::Profile(msg)
            | ContainerError::Uapi(msg)
            | ContainerError::InvalidMtu(msg)
            | ContainerError::Route(msg)
            | ContainerError::Firewall(msg)
            | ContainerError::Daemon(msg) => f.write_str(msg),
            ContainerError::ExactEndpointConflict {
                prefix,
                endpoint,
                iface,
            } => write!(
                f,
                "allowed_ip {prefix} matches active peer endpoint {endpoint} (would loop outer UDP into {iface})"
            ),
            ContainerError::MissingFullTunnelEndpoint => {
                f.write_str("full-tunnel routing requires a numeric peer endpoint (got none)")
            }
        }
    }
}

impl std::error::Error for ContainerError {}

/// Error returned during profile/config analysis along with any best-effort
/// full-tunnel intent detected before or alongside the failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnalyzedError {
    pub error: ContainerError,
    pub full_tunnel_intent: FullTunnelIntent,
}

impl fmt::Display for AnalyzedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.error)
    }
}

impl std::error::Error for AnalyzedError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

/// Combined ownership-tracked container state for routes, firewall rules, and
/// forwarding sysctls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedState {
    pub routes: route::AppliedRoutes,
    pub firewall: firewall::AppliedFirewall,
    pub sysctls: firewall::AppliedSysctls,
}

impl AppliedState {
    pub fn new(proc_sys_ipv6: PathBuf) -> Self {
        Self {
            routes: route::AppliedRoutes::default(),
            firewall: firewall::AppliedFirewall::default(),
            sysctls: firewall::AppliedSysctls::new(proc_sys_ipv6),
        }
    }

    /// Reverts container-owned sysctls, firewall rules, and non-guard routes.
    pub fn teardown(
        &mut self,
        runner: &mut dyn cmd::CmdRunner,
        sysfs: &mut dyn cmd::SysFs,
        preserve_full_tunnel_guards: bool,
        log: &mut dyn LogSink,
    ) {
        self.sysctls.teardown(sysfs, log);
        self.firewall.teardown(runner, log);
        self.routes
            .teardown(runner, preserve_full_tunnel_guards, log);
    }
}
