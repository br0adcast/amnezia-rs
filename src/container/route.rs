//! Two-phase fail-closed routing engine and ownership-tracked route teardown.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use crate::container::analyze::{format_prefix, EffectiveConfig, Ipv6Endpoint};
use crate::container::cmd::{CmdOutput, CmdRunner, SysFs};
use crate::container::env::{validate_iface, ContainerMode};
use crate::container::{ContainerError, FullTunnelIntent, LogSink};
use crate::device::allowedips::IpPrefix;

/// IP address family for `ip` route commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpFamily {
    V4,
    V6,
}

impl IpFamily {
    /// Optional `-6` flag for `ip`.
    pub fn ip_flag(self) -> Option<&'static str> {
        match self {
            IpFamily::V4 => None,
            IpFamily::V6 => Some("-6"),
        }
    }

    /// Human-readable family label for diagnostics.
    pub fn label(self) -> &'static str {
        match self {
            IpFamily::V4 => "IPv4",
            IpFamily::V6 => "IPv6",
        }
    }
}

/// Default-route underlay egress interfaces probed before route modification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnderlayIfs {
    pub v4: Option<String>,
    pub v6: Option<String>,
}

impl UnderlayIfs {
    /// Preferred IPv6 egress interface for server NAT, falling back to IPv4.
    pub fn server_v6(&self) -> Option<&str> {
        self.v6.as_deref().or(self.v4.as_deref())
    }
}

/// Underlay nexthop extracted from `ip route` output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nexthop {
    pub via: Option<String>,
    pub dev: Option<String>,
    pub onlink: bool,
}

/// Resolution result for an endpoint host route pin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EndpointNexthop {
    AlreadyPinned(Nexthop),
    Resolved(Nexthop),
}

/// Route installed by this container (`ip [-6] route add/replace <args...>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedRoute {
    pub family: IpFamily,
    pub args: Vec<String>,
}

/// Container-owned routing state tracked for idempotent teardown.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AppliedRoutes {
    pub owned_pins: Vec<OwnedRoute>,
    pub owned_tunnel_routes: Vec<OwnedRoute>,
    pub guard_v4_armed: bool,
    pub guard_v6_armed: bool,
}

impl AppliedRoutes {
    /// Deletes container-owned tunnel routes (and owned endpoint pins unless
    /// `preserve_full_tunnel_guards` is set) in reverse installation order.
    pub fn teardown(
        &mut self,
        runner: &mut dyn CmdRunner,
        preserve_full_tunnel_guards: bool,
        _log: &mut dyn LogSink,
    ) {
        for route in self.owned_tunnel_routes.drain(..).rev() {
            let _ = del_route(&route, runner);
        }
        if !preserve_full_tunnel_guards {
            for pin in self.owned_pins.drain(..).rev() {
                let _ = del_route(&pin, runner);
            }
        }
    }
}

/// Phase 1 decision flags passed to Phase 2 routing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Phase1Outcome {
    pub block_or_replace_v4: bool,
    pub block_or_replace_v6: bool,
}

fn run_ip(fam: IpFamily, args: &[&str], runner: &mut dyn CmdRunner) -> std::io::Result<CmdOutput> {
    match fam.ip_flag() {
        Some(flag) => {
            let mut full = Vec::with_capacity(args.len() + 1);
            full.push(flag);
            full.extend_from_slice(args);
            runner.run("ip", &full)
        }
        None => runner.run("ip", args),
    }
}

fn add_route(fam: IpFamily, args: &[String], runner: &mut dyn CmdRunner) -> bool {
    let mut cmd_args = Vec::with_capacity(args.len() + 2);
    cmd_args.push("route");
    cmd_args.push("add");
    for arg in args {
        cmd_args.push(arg.as_str());
    }
    matches!(run_ip(fam, &cmd_args, runner), Ok(out) if out.success())
}

fn replace_route(fam: IpFamily, args: &[String], runner: &mut dyn CmdRunner) -> bool {
    let mut cmd_args = Vec::with_capacity(args.len() + 2);
    cmd_args.push("route");
    cmd_args.push("replace");
    for arg in args {
        cmd_args.push(arg.as_str());
    }
    matches!(run_ip(fam, &cmd_args, runner), Ok(out) if out.success())
}

fn del_route(route: &OwnedRoute, runner: &mut dyn CmdRunner) -> bool {
    let mut cmd_args = Vec::with_capacity(route.args.len() + 2);
    cmd_args.push("route");
    cmd_args.push("del");
    for arg in &route.args {
        cmd_args.push(arg.as_str());
    }
    matches!(run_ip(route.family, &cmd_args, runner), Ok(out) if out.success())
}

/// Returns `true` when IPv6 is disabled in the kernel (`proc_sys_ipv6` missing
/// or `conf/all/disable_ipv6 == 1`).
pub fn ipv6_disabled_in_kernel(sysfs: &dyn SysFs, proc_sys_ipv6: &Path) -> bool {
    !sysfs.is_dir(proc_sys_ipv6)
        || sysfs
            .read_to_string(&proc_sys_ipv6.join("conf/all/disable_ipv6"))
            .map(|s| s.trim() == "1")
            .unwrap_or(false)
}

/// Returns `true` when IPv6 cannot be configured on `iface` (kernel disabled,
/// `conf/<iface>/disable_ipv6 == 1`, or `tun_mtu < 1280`).
pub fn ipv6_disabled_on_iface(
    sysfs: &dyn SysFs,
    proc_sys_ipv6: &Path,
    iface: &str,
    tun_mtu: u32,
) -> bool {
    ipv6_disabled_in_kernel(sysfs, proc_sys_ipv6)
        || sysfs
            .read_to_string(&proc_sys_ipv6.join("conf").join(iface).join("disable_ipv6"))
            .map(|s| s.trim() == "1")
            .unwrap_or(false)
        || tun_mtu < 1280
}

/// Resolves an IPv6 `%zone` token (interface name or numeric ifindex) to a
/// validated Linux interface name, returning `None` if unknown or invalid.
pub fn resolve_zone_token(
    zone: &str,
    sys_class_net: &Path,
    runner: &mut dyn CmdRunner,
    sysfs: &dyn SysFs,
) -> Option<String> {
    if zone.is_empty() {
        return None;
    }
    if !zone.bytes().all(|b| b.is_ascii_digit()) {
        return validate_iface(zone).then(|| zone.to_string());
    }
    let idx: u32 = zone.parse().ok()?;
    if idx == 0 {
        return None;
    }

    if sys_class_net == Path::new("/sys/class/net") {
        if let Ok(out) = runner.run("ip", &["-o", "link", "show"]) {
            if out.success() && !out.stdout.trim().is_empty() {
                let prefix = format!("{idx}:");
                for line in out.stdout.lines() {
                    let mut toks = line.split_whitespace();
                    if toks.next() == Some(prefix.as_str()) {
                        if let Some(raw_name) = toks.next() {
                            let no_colon = raw_name.strip_suffix(':').unwrap_or(raw_name);
                            let name = no_colon.split_once('@').map_or(no_colon, |(n, _)| n);
                            if !name.is_empty() && validate_iface(name) {
                                return Some(name.to_string());
                            }
                        }
                        return None;
                    }
                }
                return None;
            }
        }
    }

    let mut entries = sysfs.list_dir(sys_class_net).ok()?;
    entries.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
    for entry in entries {
        let Ok(raw_idx) = sysfs.read_to_string(&entry.join("ifindex")) else {
            continue;
        };
        let Ok(val) = raw_idx.trim().parse::<u32>() else {
            continue;
        };
        if val == idx {
            let name = entry.file_name()?.to_str()?;
            return validate_iface(name).then(|| name.to_string());
        }
    }
    None
}

/// Resolves a numeric IPv6 `scope_id` (`ifindex`) to a validated interface name.
pub fn resolve_zone_dev(
    scope_id: u32,
    sys_class_net: &Path,
    runner: &mut dyn CmdRunner,
    sysfs: &dyn SysFs,
) -> Option<String> {
    resolve_zone_token(&scope_id.to_string(), sys_class_net, runner, sysfs)
}

/// Parses the `dev <iface>` from the first line starting with `"default"` in
/// `ip route show default` output (ignoring non-default lines emitted by BusyBox).
pub fn parse_default_dev(output: &str) -> Option<String> {
    for line in output.lines() {
        let mut toks = line.split_whitespace();
        if toks.next() != Some("default") {
            continue;
        }
        while let Some(tok) = toks.next() {
            if tok == "dev" {
                if let Some(dev) = toks.next() {
                    return Some(dev.to_string());
                }
            }
        }
    }
    None
}

/// Probes IPv4 and IPv6 default underlay egress interfaces.
pub fn probe_underlay_ifs(runner: &mut dyn CmdRunner) -> UnderlayIfs {
    let v4 = run_ip(IpFamily::V4, &["route", "show", "default"], runner)
        .ok()
        .filter(CmdOutput::success)
        .and_then(|o| parse_default_dev(&o.stdout));
    let v6 = run_ip(IpFamily::V6, &["route", "show", "default"], runner)
        .ok()
        .filter(CmdOutput::success)
        .and_then(|o| parse_default_dev(&o.stdout));
    UnderlayIfs { v4, v6 }
}

fn route_get_dev(fam: IpFamily, target: &str, runner: &mut dyn CmdRunner) -> Option<String> {
    let out = run_ip(fam, &["route", "get", target], runner).ok()?;
    if !out.success() {
        return None;
    }
    let first_line = out.stdout.lines().next()?;
    let mut toks = first_line.split_whitespace();
    toks.next()?;
    while let Some(tok) = toks.next() {
        if tok == "dev" {
            if let Some(dev) = toks.next() {
                return Some(dev.to_string());
            }
        }
    }
    None
}

/// Selects the tightest applicable underlay MTU across active endpoints,
/// defaulting to `1500` when no interface MTU is readable.
pub fn probe_underlay_mtu(
    eff: &EffectiveConfig,
    underlay_ifs: &UnderlayIfs,
    sys_class_net: &Path,
    runner: &mut dyn CmdRunner,
    sysfs: &dyn SysFs,
) -> u32 {
    let mut min_mtu: Option<u32> = None;
    let consider_if = |dev: Option<&str>, min_mtu: &mut Option<u32>| {
        let Some(dev) = dev.filter(|d| !d.is_empty()) else {
            return;
        };
        let Ok(raw) = sysfs.read_to_string(&sys_class_net.join(dev).join("mtu")) else {
            return;
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
            return;
        }
        if let Ok(mtu) = trimmed.parse::<u32>() {
            if mtu > 0 {
                *min_mtu = Some(min_mtu.map_or(mtu, |cur| cur.min(mtu)));
            }
        }
    };

    for ep in &eff.endpoints_v4 {
        let dev = route_get_dev(IpFamily::V4, &ep.to_string(), runner);
        let chosen = dev
            .as_deref()
            .or(underlay_ifs.v4.as_deref())
            .or(underlay_ifs.v6.as_deref());
        consider_if(chosen, &mut min_mtu);
    }

    for ep in &eff.endpoints_v6 {
        let dev = match ep.scope_id {
            Some(id) => resolve_zone_dev(id.get(), sys_class_net, runner, sysfs),
            None => route_get_dev(IpFamily::V6, &ep.addr.to_string(), runner),
        };
        let chosen = dev
            .as_deref()
            .or(underlay_ifs.v6.as_deref())
            .or(underlay_ifs.v4.as_deref());
        consider_if(chosen, &mut min_mtu);
    }

    if min_mtu.is_none() {
        consider_if(
            underlay_ifs.v4.as_deref().or(underlay_ifs.v6.as_deref()),
            &mut min_mtu,
        );
    }

    min_mtu.unwrap_or(1500)
}

fn parse_nexthop_tokens<'a>(mut toks: impl Iterator<Item = &'a str>) -> Nexthop {
    let mut via = None;
    let mut dev = None;
    let mut onlink = false;
    while let Some(tok) = toks.next() {
        match tok {
            "via" => {
                if let Some(v) = toks.next() {
                    via = Some(v.to_string());
                }
            }
            "dev" => {
                if let Some(d) = toks.next() {
                    dev = Some(d.to_string());
                }
            }
            "onlink" => {
                onlink = true;
            }
            _ => {}
        }
    }
    Nexthop { via, dev, onlink }
}

/// Extracts the nexthop of the first `default` route for `fam`.
pub fn default_route_nexthop(fam: IpFamily, runner: &mut dyn CmdRunner) -> Option<Nexthop> {
    let out = run_ip(fam, &["route", "show", "default"], runner).ok()?;
    if !out.success() {
        return None;
    }
    for line in out.stdout.lines() {
        let mut toks = line.split_whitespace();
        if toks.next() != Some("default") {
            continue;
        }
        let nh = parse_nexthop_tokens(toks);
        if nh.via.is_some() || nh.dev.is_some() {
            return Some(nh);
        }
    }
    None
}

/// Returns `true` when `ip [-6] route show` contains a route via `gw` on `dev`
/// marked `onlink`.
pub fn route_needs_onlink(fam: IpFamily, gw: &str, dev: &str, runner: &mut dyn CmdRunner) -> bool {
    if gw.is_empty() || dev.is_empty() {
        return false;
    }
    let Ok(out) = run_ip(fam, &["route", "show"], runner) else {
        return false;
    };
    if !out.success() {
        return false;
    }
    for line in out.stdout.lines() {
        let nh = parse_nexthop_tokens(line.split_whitespace());
        if nh.via.as_deref() == Some(gw) && nh.dev.as_deref() == Some(dev) && nh.onlink {
            return true;
        }
    }
    false
}

/// Resolves how to pin `ep` via its underlay nexthop, detecting pre-existing
/// non-tunnel pins without taking ownership of them.
pub fn resolve_endpoint_nexthop(
    fam: IpFamily,
    ep: &str,
    iface: &str,
    runner: &mut dyn CmdRunner,
) -> Option<EndpointNexthop> {
    let host = match fam {
        IpFamily::V4 => format!("{ep}/32"),
        IpFamily::V6 => format!("{ep}/128"),
    };

    let existing = inspect_exact_routes(fam, &host, runner).ok()?;
    if let Some(line) = existing.first() {
        let mut tokens = line.split_whitespace();
        if is_special_route_type(tokens.next()?) {
            return None;
        }
        let nh = parse_nexthop_tokens(tokens);
        if (nh.via.is_none() && nh.dev.is_none())
            || nh.dev.as_deref() == Some(iface)
            || nh.dev.as_deref() == Some("lo")
        {
            return None;
        }
        return Some(EndpointNexthop::AlreadyPinned(nh));
    }

    if let Ok(out) = run_ip(fam, &["route", "get", ep], runner) {
        if out.success() {
            if let Some(first_line) = out.stdout.lines().next() {
                let mut toks = first_line.split_whitespace();
                if let Some(first) = toks.next() {
                    if matches!(first, "local" | "broadcast") {
                        return None;
                    }
                    if !matches!(first, "unreachable" | "blackhole" | "prohibit" | "throw") {
                        let mut nh = parse_nexthop_tokens(toks);
                        if nh.dev.as_deref() == Some(iface) || nh.dev.as_deref() == Some("lo") {
                            return None;
                        }
                        if nh.via.is_some() || nh.dev.is_some() {
                            if !nh.onlink {
                                if let (Some(via), Some(dev)) = (&nh.via, &nh.dev) {
                                    if route_needs_onlink(fam, via, dev, runner) {
                                        nh.onlink = true;
                                    }
                                }
                            }
                            return Some(EndpointNexthop::Resolved(nh));
                        }
                    }
                }
            }
        }
    }

    let nh = default_route_nexthop(fam, runner)?;
    if nh.dev.as_deref() == Some(iface) || nh.dev.as_deref() == Some("lo") {
        return None;
    }
    Some(EndpointNexthop::Resolved(nh))
}

fn has_default_route(fam: IpFamily, runner: &mut dyn CmdRunner) -> Result<bool, ContainerError> {
    let out = run_ip(fam, &["route", "show", "default"], runner).map_err(|err| {
        ContainerError::Route(format!(
            "failed to inspect {} default route: {err}",
            fam.label()
        ))
    })?;
    if !out.success() {
        return Err(ContainerError::Route(format!(
            "could not inspect {} default route (exit {})",
            fam.label(),
            out.status_code
        )));
    }
    Ok(out
        .stdout
        .lines()
        .any(|line| line.split_whitespace().next() == Some("default")))
}

/// Removes all existing regular default routes for `fam` (up to 32 tries).
pub fn flush_default_routes(
    fam: IpFamily,
    runner: &mut dyn CmdRunner,
    strict: bool,
) -> Result<(), ContainerError> {
    for _ in 0..32 {
        if !has_default_route(fam, runner)? {
            break;
        }
        if !matches!(run_ip(fam, &["route", "del", "default"], runner), Ok(o) if o.success()) {
            break;
        }
    }
    if strict && has_default_route(fam, runner)? {
        return Err(ContainerError::Route(format!(
            "could not remove existing {} underlay default route",
            fam.label()
        )));
    }
    Ok(())
}

/// Flushes underlay defaults and installs `unreachable` guards for full-tunnel
/// client families so a surviving sidecar namespace never fails open.
#[allow(clippy::too_many_arguments)]
pub fn block_full_tunnel_defaults(
    intent: FullTunnelIntent,
    mode: ContainerMode,
    block_unrouted_family: bool,
    proc_sys_ipv6: &Path,
    runner: &mut dyn CmdRunner,
    sysfs: &dyn SysFs,
    state: &mut AppliedRoutes,
) -> Result<(), ContainerError> {
    if mode != ContainerMode::Client || !intent.any() {
        return Ok(());
    }
    let mut errors = Vec::new();
    let mut block_family = |fam: IpFamily, prefix: &str| {
        let flush_res = flush_default_routes(fam, runner, true);
        let guard_res = run_ip(fam, &["route", "replace", "unreachable", prefix], runner);
        let guard_ok = matches!(&guard_res, Ok(o) if o.success());
        if flush_res.is_ok() && guard_ok {
            match fam {
                IpFamily::V4 => state.guard_v4_armed = true,
                IpFamily::V6 => state.guard_v6_armed = true,
            }
        }
        if let Err(err) = flush_res {
            errors.push(err.to_string());
        }
        match guard_res {
            Ok(out) if out.success() => {}
            Ok(out) => {
                let detail = out.combined_trimmed();
                if detail.is_empty() {
                    errors.push(format!(
                        "could not install {} unreachable guard for {prefix} (exit {})",
                        fam.label(),
                        out.status_code
                    ));
                } else {
                    errors.push(format!(
                        "could not install {} unreachable guard for {prefix}: {detail}",
                        fam.label()
                    ));
                }
            }
            Err(err) => {
                errors.push(format!(
                    "failed to install {} unreachable guard for {prefix}: {err}",
                    fam.label()
                ));
            }
        }
    };

    if intent.full_v4 || block_unrouted_family {
        block_family(IpFamily::V4, "0.0.0.0/0");
    }
    if !ipv6_disabled_in_kernel(sysfs, proc_sys_ipv6) && (intent.full_v6 || block_unrouted_family) {
        block_family(IpFamily::V6, "::/0");
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(ContainerError::Route(errors.join("; ")))
    }
}

/// Pre-daemon fail-closed guard: blocks underlay defaults unless `iface`
/// already exists (preserving an existing live tunnel).
#[allow(clippy::too_many_arguments)]
pub fn block_full_tunnel_defaults_if_safe(
    intent: FullTunnelIntent,
    mode: ContainerMode,
    block_unrouted_family: bool,
    iface: &str,
    proc_sys_ipv6: &Path,
    runner: &mut dyn CmdRunner,
    sysfs: &dyn SysFs,
    state: &mut AppliedRoutes,
) -> Result<(), ContainerError> {
    if mode != ContainerMode::Client || !intent.any() {
        return Ok(());
    }
    if matches!(runner.run("ip", &["link", "show", iface]), Ok(o) if o.success()) {
        return Ok(());
    }
    block_full_tunnel_defaults(
        intent,
        mode,
        block_unrouted_family,
        proc_sys_ipv6,
        runner,
        sysfs,
        state,
    )
}

fn format_already_pinned_desc(nh: &Nexthop) -> String {
    let mut s = String::new();
    if let Some(via) = &nh.via {
        s.push_str("via ");
        s.push_str(via);
        if nh.dev.is_some() {
            s.push(' ');
        }
    }
    if let Some(dev) = &nh.dev {
        s.push_str("dev ");
        s.push_str(dev);
    }
    if nh.onlink {
        s.push_str(" onlink");
    }
    s
}

fn build_pin_args(host: String, nh: &Nexthop) -> Option<(Vec<String>, String)> {
    match (&nh.via, &nh.dev, nh.onlink) {
        (Some(via), Some(dev), true) => Some((
            vec![
                host,
                "via".into(),
                via.clone(),
                "dev".into(),
                dev.clone(),
                "onlink".into(),
            ],
            format!("via {via} dev {dev} onlink"),
        )),
        (Some(via), Some(dev), false) => Some((
            vec![host, "via".into(), via.clone(), "dev".into(), dev.clone()],
            format!("via {via} dev {dev}"),
        )),
        (Some(via), None, _) => Some((vec![host, "via".into(), via.clone()], format!("via {via}"))),
        (None, Some(dev), _) => Some((vec![host, "dev".into(), dev.clone()], format!("dev {dev}"))),
        (None, None, _) => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn pin_unscoped_endpoint(
    fam: IpFamily,
    ep: &str,
    reason: &str,
    iface: &str,
    runner: &mut dyn CmdRunner,
    state: &mut AppliedRoutes,
    log: &mut dyn LogSink,
) -> Result<(), ContainerError> {
    let host = match fam {
        IpFamily::V4 => format!("{ep}/32"),
        IpFamily::V6 => format!("{ep}/128"),
    };
    let resolved = resolve_endpoint_nexthop(fam, ep, iface, runner).ok_or_else(|| {
        ContainerError::Route(format!(
            "no {} underlay route to pin endpoint {ep} for {reason}",
            fam.label()
        ))
    })?;
    match resolved {
        EndpointNexthop::AlreadyPinned(nh) => {
            let desc = format_already_pinned_desc(&nh);
            log.log(&format!(
                "{reason}: endpoint {ep} already pinned via underlay ({desc})"
            ));
        }
        EndpointNexthop::Resolved(nh) => {
            let Some((args, desc)) = build_pin_args(host, &nh) else {
                return Err(ContainerError::Route(format!(
                    "no {} underlay route to pin endpoint {ep} for {reason}",
                    fam.label()
                )));
            };
            log.log(&format!("{reason}: pinning endpoint {ep} {desc}"));
            if !add_route(fam, &args, runner) {
                if resolve_endpoint_nexthop(fam, ep, iface, runner)
                    == Some(EndpointNexthop::AlreadyPinned(nh))
                {
                    log.log(&format!(
                        "{reason}: endpoint {ep} already pinned via underlay ({desc})"
                    ));
                    return Ok(());
                }
                return Err(ContainerError::Route(format!(
                    "could not pin endpoint {ep}"
                )));
            }
            state.owned_pins.push(OwnedRoute { family: fam, args });
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn pin_v6_endpoint(
    ep: Ipv6Endpoint,
    reason: &str,
    iface: &str,
    sys_class_net: &Path,
    runner: &mut dyn CmdRunner,
    sysfs: &dyn SysFs,
    pinned_v6: &mut BTreeSet<Ipv6Endpoint>,
    state: &mut AppliedRoutes,
    log: &mut dyn LogSink,
) -> Result<(), ContainerError> {
    if !pinned_v6.insert(ep) {
        return Ok(());
    }
    if let Some(id) = ep.scope_id {
        let dev = resolve_zone_dev(id.get(), sys_class_net, runner, sysfs).ok_or_else(|| {
            ContainerError::Route(format!(
                "unknown IPv6 endpoint scope zone '{id}' for endpoint {ep}"
            ))
        })?;
        if dev == iface || dev == "lo" {
            return Err(ContainerError::Route(format!(
                "IPv6 endpoint {ep} scope zone resolves to disallowed device {dev}"
            )));
        }
        let host = format!("{}/128", ep.addr);
        if let Some(pin) = install_direct_route(IpFamily::V6, &host, &dev, runner, log)? {
            log.log(&format!(
                "{reason}: pinned scoped endpoint {} dev {dev} (zone {id})",
                ep.addr
            ));
            state.owned_pins.push(pin);
        }
        return Ok(());
    }
    pin_unscoped_endpoint(
        IpFamily::V6,
        &ep.addr.to_string(),
        reason,
        iface,
        runner,
        state,
        log,
    )
}

/// Phase 1 routing (before daemon launch): pins required endpoints and flushes
/// underlay default routes in client full-tunnel mode.
#[allow(clippy::too_many_arguments)]
pub fn apply_phase1_routes(
    eff: &EffectiveConfig,
    mode: ContainerMode,
    block_unrouted_family: bool,
    iface: &str,
    proc_sys_ipv6: &Path,
    sys_class_net: &Path,
    runner: &mut dyn CmdRunner,
    sysfs: &dyn SysFs,
    state: &mut AppliedRoutes,
    log: &mut dyn LogSink,
) -> Result<Phase1Outcome, ContainerError> {
    let mut outcome = Phase1Outcome::default();
    if eff.client_full_tunnel {
        if eff.full_v4 || block_unrouted_family {
            outcome.block_or_replace_v4 = true;
        }
        if eff.full_v6 || block_unrouted_family {
            if ipv6_disabled_in_kernel(sysfs, proc_sys_ipv6) {
                log.log("default ::/0: kernel IPv6 is disabled; no IPv6 underlay leak possible");
            } else {
                outcome.block_or_replace_v6 = true;
            }
        }
    }

    let (pin_list_v4, pin_list_v6) = if mode == ContainerMode::Server {
        (&eff.pin_eps_nondef_v4, &eff.pin_eps_nondef_v6)
    } else {
        (&eff.pin_eps_v4, &eff.pin_eps_v6)
    };

    let mut pinned_v4 = BTreeSet::new();
    let mut pinned_v6 = BTreeSet::new();

    if outcome.block_or_replace_v4 {
        for &ep in &eff.endpoints_v4 {
            if pinned_v4.insert(ep) {
                pin_unscoped_endpoint(
                    IpFamily::V4,
                    &ep.to_string(),
                    "full-tunnel IPv4",
                    iface,
                    runner,
                    state,
                    log,
                )?;
            }
        }
    }
    for &ep in pin_list_v4 {
        if pinned_v4.insert(ep) {
            pin_unscoped_endpoint(
                IpFamily::V4,
                &ep.to_string(),
                "endpoint-overlap IPv4",
                iface,
                runner,
                state,
                log,
            )?;
        }
    }

    if outcome.block_or_replace_v6 {
        for &ep in &eff.endpoints_v6 {
            pin_v6_endpoint(
                ep,
                "full-tunnel IPv6",
                iface,
                sys_class_net,
                runner,
                sysfs,
                &mut pinned_v6,
                state,
                log,
            )?;
        }
    }
    if !ipv6_disabled_in_kernel(sysfs, proc_sys_ipv6) {
        for &ep in pin_list_v6 {
            pin_v6_endpoint(
                ep,
                "endpoint-overlap IPv6",
                iface,
                sys_class_net,
                runner,
                sysfs,
                &mut pinned_v6,
                state,
                log,
            )?;
        }
    }

    if outcome.block_or_replace_v4 {
        flush_default_routes(IpFamily::V4, runner, true)?;
    }
    if outcome.block_or_replace_v6 {
        flush_default_routes(IpFamily::V6, runner, true)?;
    }

    Ok(outcome)
}

const SPECIAL_ROUTE_TYPES: &[&str] = &[
    "unreachable",
    "blackhole",
    "prohibit",
    "throw",
    "local",
    "broadcast",
    "anycast",
    "multicast",
    "nat",
];

fn is_special_route_type(tok: &str) -> bool {
    SPECIAL_ROUTE_TYPES.contains(&tok)
}

fn mask_v4(addr: Ipv4Addr, cidr: u8) -> Option<Ipv4Addr> {
    if cidr > 32 {
        return None;
    }
    let mask = if cidr == 0 { 0 } else { !0u32 << (32 - cidr) };
    Some(Ipv4Addr::from(u32::from(addr) & mask))
}

fn mask_v6(addr: Ipv6Addr, cidr: u8) -> Option<Ipv6Addr> {
    if cidr > 128 {
        return None;
    }
    let mask = if cidr == 0 { 0 } else { !0u128 << (128 - cidr) };
    Some(Ipv6Addr::from(u128::from(addr) & mask))
}

fn parse_canonical_prefix(raw: &str) -> Option<(IpAddr, u8)> {
    if let Some((ip_str, len_str)) = raw.split_once('/') {
        let addr: IpAddr = ip_str.parse().ok()?;
        let cidr: u8 = len_str.parse().ok()?;
        match addr {
            IpAddr::V4(v4) => Some((IpAddr::V4(mask_v4(v4, cidr)?), cidr)),
            IpAddr::V6(v6) => Some((IpAddr::V6(mask_v6(v6, cidr)?), cidr)),
        }
    } else {
        let addr: IpAddr = raw.parse().ok()?;
        match addr {
            IpAddr::V4(v4) => Some((IpAddr::V4(v4), 32)),
            IpAddr::V6(v6) => Some((IpAddr::V6(v6), 128)),
        }
    }
}

fn route_line_matches_prefix(line: &str, prefix: &str) -> bool {
    let mut toks = line.split_whitespace();
    let Some(first) = toks.next() else {
        return false;
    };
    let dest = if is_special_route_type(first) {
        let Some(next) = toks.next() else {
            return false;
        };
        next
    } else {
        first
    };

    let Some(want) = parse_canonical_prefix(prefix) else {
        return false;
    };
    if dest == "default" {
        return want.1 == 0
            && match want.0 {
                IpAddr::V4(v4) => v4 == Ipv4Addr::UNSPECIFIED,
                IpAddr::V6(v6) => v6 == Ipv6Addr::UNSPECIFIED,
            };
    }
    parse_canonical_prefix(dest) == Some(want)
}

fn inspect_exact_routes(
    fam: IpFamily,
    prefix: &str,
    runner: &mut dyn CmdRunner,
) -> Result<Vec<String>, ContainerError> {
    let out = run_ip(fam, &["route", "show", "exact", prefix], runner).map_err(|err| {
        ContainerError::Route(format!(
            "failed to inspect existing {} route for {prefix}: {err}",
            fam.label()
        ))
    })?;
    if !out.success() {
        let detail = out.combined_trimmed();
        return Err(ContainerError::Route(if detail.is_empty() {
            format!(
                "could not inspect existing {} route for {prefix} (exit {})",
                fam.label(),
                out.status_code
            )
        } else {
            format!(
                "could not inspect existing {} route for {prefix}: {detail}",
                fam.label()
            )
        }));
    }
    Ok(out
        .stdout
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && route_line_matches_prefix(line, prefix))
        .map(str::to_string)
        .collect())
}

fn is_identical_direct_route(line: &str, iface: &str) -> bool {
    let mut toks = line.split_whitespace();
    let Some(first) = toks.next() else {
        return false;
    };
    if is_special_route_type(first) {
        return false;
    }
    let mut has_dev = false;
    while let Some(tok) = toks.next() {
        match tok {
            "via" | "nexthop" => return false,
            "dev" => {
                if toks.next() != Some(iface) {
                    return false;
                }
                has_dev = true;
            }
            _ => {}
        }
    }
    has_dev
}

fn check_existing_non_default_routes(
    fam: IpFamily,
    prefix: &str,
    iface: &str,
    existing: &[String],
    log: &mut dyn LogSink,
) -> Result<bool, ContainerError> {
    if existing.is_empty() {
        return Ok(false);
    }
    if let Some(conflict) = existing
        .iter()
        .find(|line| !is_identical_direct_route(line, iface))
    {
        return Err(ContainerError::Route(format!(
            "refusing to overwrite pre-existing {} route for {prefix}: {conflict}",
            fam.label()
        )));
    }
    log.log(&format!(
        "route: {prefix} dev {iface} already present; preserving original ownership"
    ));
    Ok(true)
}

fn install_tunnel_route(
    fam: IpFamily,
    prefix: &str,
    iface: &str,
    runner: &mut dyn CmdRunner,
    state: &mut AppliedRoutes,
    log: &mut dyn LogSink,
) -> Result<(), ContainerError> {
    if let Some(route) = install_direct_route(fam, prefix, iface, runner, log)? {
        state.owned_tunnel_routes.push(route);
    }
    Ok(())
}

/// Returns ownership only for routes installed here. Tunnel prefixes and
/// scoped IPv6 pins both require a direct route through a specific device.
fn install_direct_route(
    fam: IpFamily,
    prefix: &str,
    iface: &str,
    runner: &mut dyn CmdRunner,
    log: &mut dyn LogSink,
) -> Result<Option<OwnedRoute>, ContainerError> {
    let is_default = prefix == "0.0.0.0/0" || prefix == "::/0";
    if !is_default {
        let existing = inspect_exact_routes(fam, prefix, runner)?;
        if check_existing_non_default_routes(fam, prefix, iface, &existing, log)? {
            return Ok(None);
        }
    }

    let args = vec![prefix.to_string(), "dev".to_string(), iface.to_string()];
    if is_default {
        log.log(&format!("route: {prefix} dev {iface}"));
        if !replace_route(fam, &args, runner) {
            return Err(ContainerError::Route(format!(
                "could not install route {prefix} dev {iface}"
            )));
        }
    } else {
        // Use exclusive kernel insertion (`ip [-6] route add`, `NLM_F_CREATE | NLM_F_EXCL`)
        // so a route created concurrently after inspection cannot be overwritten or
        // claimed for teardown.
        if !add_route(fam, &args, runner) {
            let existing = inspect_exact_routes(fam, prefix, runner)?;
            if check_existing_non_default_routes(fam, prefix, iface, &existing, log)? {
                return Ok(None);
            }
            return Err(ContainerError::Route(format!(
                "could not install route {prefix} dev {iface}"
            )));
        }
        log.log(&format!("route: {prefix} dev {iface}"));
    }
    Ok(Some(OwnedRoute { family: fam, args }))
}

fn install_unreachable_guard(
    fam: IpFamily,
    prefix: &str,
    err_msg: &str,
    runner: &mut dyn CmdRunner,
    state: &mut AppliedRoutes,
) -> Result<(), ContainerError> {
    let args = vec!["unreachable".to_string(), prefix.to_string()];
    if !replace_route(fam, &args, runner) {
        return Err(ContainerError::Route(err_msg.to_string()));
    }
    match fam {
        IpFamily::V4 => state.guard_v4_armed = true,
        IpFamily::V6 => state.guard_v6_armed = true,
    }
    Ok(())
}

/// Phase 2 routing (after TUN, NAT, and MSS): installs tunnel routes and
/// fail-closed `unreachable` guards.
#[allow(clippy::too_many_arguments)]
pub fn apply_phase2_routes(
    eff: &EffectiveConfig,
    mode: ContainerMode,
    block_unrouted_family: bool,
    phase1: Phase1Outcome,
    iface: &str,
    have_v4: bool,
    have_v6: bool,
    tun_mtu: u32,
    proc_sys_ipv6: &Path,
    runner: &mut dyn CmdRunner,
    sysfs: &dyn SysFs,
    state: &mut AppliedRoutes,
    log: &mut dyn LogSink,
) -> Result<(), ContainerError> {
    let mut installed_default = false;
    let has_lit_v4_def = eff
        .allowed_ips
        .iter()
        .any(|p| matches!(p, IpPrefix::V4(addr, 0) if *addr == Ipv4Addr::UNSPECIFIED));
    let has_lit_v6_def = eff
        .allowed_ips
        .iter()
        .any(|p| matches!(p, IpPrefix::V6(_, 0)));

    if eff.client_full_tunnel {
        if eff.full_v4 {
            if have_v4 {
                if has_lit_v4_def {
                    install_tunnel_route(IpFamily::V4, "0.0.0.0/0", iface, runner, state, log)?;
                } else {
                    install_unreachable_guard(
                        IpFamily::V4,
                        "0.0.0.0/0",
                        "could not install fail-closed IPv4 guard (unreachable 0.0.0.0/0)",
                        runner,
                        state,
                    )?;
                }
                installed_default = true;
            } else {
                log.log(&format!(
                    "WARN: IPv4 full-tunnel requested but {iface} has no IPv4 address; blocking IPv4 default (unreachable) to prevent underlay fallback"
                ));
                install_unreachable_guard(
                    IpFamily::V4,
                    "0.0.0.0/0",
                    "could not block IPv4 default route (unreachable 0.0.0.0/0)",
                    runner,
                    state,
                )?;
            }
        } else if phase1.block_or_replace_v4 {
            log.log("full-tunnel: blocking unrouted IPv4 default (unreachable 0.0.0.0/0; set AWG_BLOCK_UNROUTED_FAMILY=off to allow IPv4 underlay)");
            install_unreachable_guard(
                IpFamily::V4,
                "0.0.0.0/0",
                "could not block unrouted IPv4 default route (unreachable 0.0.0.0/0)",
                runner,
                state,
            )?;
        } else {
            log.log("WARN: full-tunnel IPv6 requested without IPv4; leaving IPv4 underlay open (AWG_BLOCK_UNROUTED_FAMILY=off)");
        }

        if eff.full_v6 {
            if !ipv6_disabled_in_kernel(sysfs, proc_sys_ipv6) {
                if have_v6 {
                    if has_lit_v6_def {
                        install_tunnel_route(IpFamily::V6, "::/0", iface, runner, state, log)?;
                    } else {
                        install_unreachable_guard(
                            IpFamily::V6,
                            "::/0",
                            "could not install fail-closed IPv6 guard (unreachable ::/0)",
                            runner,
                            state,
                        )?;
                    }
                    installed_default = true;
                } else {
                    log.log(&format!(
                        "WARN: IPv6 full-tunnel requested but {iface} has no global IPv6 address; blocking IPv6 default (unreachable) to prevent underlay fallback"
                    ));
                    install_unreachable_guard(
                        IpFamily::V6,
                        "::/0",
                        "could not block IPv6 default route (unreachable ::/0)",
                        runner,
                        state,
                    )?;
                }
            }
        } else if phase1.block_or_replace_v6 {
            log.log("full-tunnel: blocking unrouted IPv6 default (unreachable ::/0; set AWG_BLOCK_UNROUTED_FAMILY=off to allow IPv6 underlay)");
            install_unreachable_guard(
                IpFamily::V6,
                "::/0",
                "could not block unrouted IPv6 default route (unreachable ::/0)",
                runner,
                state,
            )?;
        } else if !block_unrouted_family {
            log.log("WARN: full-tunnel IPv4 requested without IPv6; leaving IPv6 underlay open (AWG_BLOCK_UNROUTED_FAMILY=off)");
        }
    }

    for &prefix in &eff.allowed_ips {
        let pfx_str = format_prefix(prefix);
        if prefix.cidr() == 0 {
            if mode == ContainerMode::Server {
                log.log(&format!(
                    "WARN: server mode ignoring default allowed_ip {pfx_str} (would break underlay)"
                ));
            }
            continue;
        }
        if eff.is_defcover(prefix) {
            if mode == ContainerMode::Server {
                log.log(&format!(
                    "WARN: server mode ignoring default-covering allowed_ip {pfx_str} (would break underlay)"
                ));
                continue;
            }
            match prefix {
                IpPrefix::V6(..) => {
                    if ipv6_disabled_in_kernel(sysfs, proc_sys_ipv6) || !have_v6 {
                        continue;
                    }
                }
                IpPrefix::V4(..) => {
                    if !have_v4 {
                        continue;
                    }
                }
            }
        }

        match prefix {
            IpPrefix::V6(..) => {
                if ipv6_disabled_on_iface(sysfs, proc_sys_ipv6, iface, tun_mtu) {
                    if ipv6_disabled_in_kernel(sysfs, proc_sys_ipv6) {
                        log.log(&format!(
                            "WARN: skipping IPv6 route {pfx_str}: kernel IPv6 is disabled"
                        ));
                    } else if tun_mtu < 1280 {
                        log.log(&format!(
                            "WARN: skipping IPv6 route {pfx_str}: {iface} MTU ({tun_mtu}) is below IPv6 minimum 1280"
                        ));
                    } else {
                        log.log(&format!(
                            "WARN: skipping IPv6 route {pfx_str}: IPv6 is disabled on {iface}"
                        ));
                    }
                    continue;
                }
                install_tunnel_route(IpFamily::V6, &pfx_str, iface, runner, state, log)?;
            }
            IpPrefix::V4(..) => {
                install_tunnel_route(IpFamily::V4, &pfx_str, iface, runner, state, log)?;
            }
        }
    }

    if eff.client_full_tunnel && !installed_default {
        return Err(ContainerError::Route(format!(
            "full-tunnel default route(s) requested, but {iface} has no matching tunnel address family"
        )));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container::analyze::analyze_config_text;
    use crate::container::cmd::{MockRunner, MockSysFs};
    use crate::container::VecLog;
    use crate::crypto::PrivateKey;

    fn peer_key(seed: u8) -> String {
        PrivateKey::from_bytes([seed; 32]).public_key().to_hex()
    }

    fn base_uapi(peers_block: &str) -> String {
        let privk = PrivateKey::from_bytes([1; 32]).to_hex();
        format!("private_key={privk}\n{peers_block}")
    }

    #[test]
    fn ipv6_disabled_checks_kernel_iface_and_mtu() {
        let mut sysfs = MockSysFs::new();
        let proc6 = Path::new("/proc/sys/net/ipv6");

        // Missing directory => kernel disabled.
        assert!(ipv6_disabled_in_kernel(&sysfs, proc6));
        assert!(ipv6_disabled_on_iface(&sysfs, proc6, "awg0", 1280));

        // Directory present, all/disable_ipv6=0, awg0/disable_ipv6=0.
        sysfs.add_file("/proc/sys/net/ipv6/conf/all/disable_ipv6", "0\n");
        sysfs.add_file("/proc/sys/net/ipv6/conf/awg0/disable_ipv6", "0\n");
        assert!(!ipv6_disabled_in_kernel(&sysfs, proc6));
        assert!(!ipv6_disabled_on_iface(&sysfs, proc6, "awg0", 1280));
        assert!(ipv6_disabled_on_iface(&sysfs, proc6, "awg0", 1279));

        // Interface disabled.
        sysfs.add_file("/proc/sys/net/ipv6/conf/awg0/disable_ipv6", "1\n");
        assert!(!ipv6_disabled_in_kernel(&sysfs, proc6));
        assert!(ipv6_disabled_on_iface(&sysfs, proc6, "awg0", 1420));

        // Kernel disabled via all/disable_ipv6=1.
        sysfs.add_file("/proc/sys/net/ipv6/conf/all/disable_ipv6", "1\n");
        assert!(ipv6_disabled_in_kernel(&sysfs, proc6));
    }

    #[test]
    fn resolve_zone_token_and_dev_cases() {
        let mut runner = MockRunner::new();
        let mut sysfs = MockSysFs::new();
        let default_scn = Path::new("/sys/class/net");
        let custom_scn = Path::new("/tmp/fake-sys-class-net");

        assert_eq!(
            resolve_zone_token("", default_scn, &mut runner, &sysfs),
            None
        );
        assert_eq!(
            resolve_zone_token("../bad", default_scn, &mut runner, &sysfs),
            None
        );
        assert_eq!(
            resolve_zone_token("eth0", default_scn, &mut runner, &sysfs),
            Some("eth0".to_string())
        );
        assert_eq!(
            resolve_zone_token("0", default_scn, &mut runner, &sysfs),
            None
        );

        // Numeric ifindex via `ip -o link show` stripping `@ifN`.
        runner.push_ok("1: lo: <LOOPBACK> mtu 65536\n2: eth0@if17: <BROADCAST,UP> mtu 1500\n");
        assert_eq!(
            resolve_zone_dev(2, default_scn, &mut runner, &sysfs),
            Some("eth0".to_string())
        );
        runner.push_ok("1: lo: <LOOPBACK>\n");
        assert_eq!(resolve_zone_dev(99, default_scn, &mut runner, &sysfs), None);

        // Custom sys_class_net lookup by ifindex.
        sysfs.add_file("/tmp/fake-sys-class-net/lo/ifindex", "1\n");
        sysfs.add_file("/tmp/fake-sys-class-net/wg-ext/ifindex", "07\n");
        assert_eq!(
            resolve_zone_dev(7, custom_scn, &mut runner, &sysfs),
            Some("wg-ext".to_string())
        );
        assert_eq!(resolve_zone_dev(42, custom_scn, &mut runner, &sysfs), None);
    }

    #[test]
    fn parse_default_dev_handles_busybox_non_default_lines() {
        let busybox_out = "\
10.0.0.0/24 dev eth0 proto kernel scope link src 10.0.0.2
192.168.1.0/24 via 10.0.0.1 dev eth0
default via 172.17.0.1 dev eth1 metric 100
default via 172.18.0.1 dev eth2 metric 200
";
        assert_eq!(parse_default_dev(busybox_out), Some("eth1".to_string()));
        assert_eq!(parse_default_dev("10.0.0.0/24 dev eth0\n"), None);
    }

    #[test]
    fn probe_underlay_mtu_picks_tightest_and_defaults_to_1500() {
        let pk1 = peer_key(2);
        let pk2 = peer_key(3);
        let text = base_uapi(&format!(
            "public_key={pk1}\nendpoint=198.51.100.7:51820\nallowed_ip=0.0.0.0/0\n\
             public_key={pk2}\nendpoint=[fe80::1%3]:51820\nallowed_ip=::/0\n"
        ));
        let (_, eff) = analyze_config_text(&text, "test.conf", ContainerMode::Client).unwrap();

        let mut sysfs = MockSysFs::new();
        let scn = Path::new("/sys/class/net");
        sysfs.add_file("/sys/class/net/eth0/mtu", "1500\n");
        sysfs.add_file("/sys/class/net/eth1/mtu", "1400\n");
        sysfs.add_file("/sys/class/net/eth1/ifindex", "3\n");

        let mut runner = MockRunner::new();
        runner.set_handler(|_, args| {
            let stdout = match args {
                ["route", "get", "198.51.100.7"] => {
                    "198.51.100.7 via 10.0.0.1 dev eth0 src 10.0.0.2\n"
                }
                ["-o", "link", "show"] => "3: eth1@if9: <UP> mtu 1400\n",
                _ => "",
            };
            Ok(CmdOutput {
                status_code: 0,
                stdout: stdout.to_string(),
                stderr: String::new(),
            })
        });
        let ifs = UnderlayIfs {
            v4: Some("eth0".to_string()),
            v6: None,
        };
        assert_eq!(
            probe_underlay_mtu(&eff, &ifs, scn, &mut runner, &sysfs),
            1400
        );

        // Fallback to 1500 when no MTU files exist.
        let empty_sysfs = MockSysFs::new();
        assert_eq!(
            probe_underlay_mtu(&eff, &ifs, scn, &mut runner, &empty_sysfs),
            1500
        );
    }

    #[test]
    fn resolve_endpoint_nexthop_covers_all_cases() {
        let mut runner = MockRunner::new();

        // 1. Pre-existing non-tunnel host pin -> AlreadyPinned.
        runner.push_ok("198.51.100.7 via 10.0.0.1 dev eth0\n");
        assert_eq!(
            resolve_endpoint_nexthop(IpFamily::V4, "198.51.100.7", "awg0", &mut runner),
            Some(EndpointNexthop::AlreadyPinned(Nexthop {
                via: Some("10.0.0.1".to_string()),
                dev: Some("eth0".to_string()),
                onlink: false,
            }))
        );

        // 2. P2P dev ppp0 without gateway.
        runner.push_ok(""); // route show exact
        runner.push_ok("198.51.100.8 dev ppp0 src 100.64.0.1\n");
        assert_eq!(
            resolve_endpoint_nexthop(IpFamily::V4, "198.51.100.8", "awg0", &mut runner),
            Some(EndpointNexthop::Resolved(Nexthop {
                via: None,
                dev: Some("ppp0".to_string()),
                onlink: false,
            }))
        );

        // 3. Onlink gateway detected via `ip route show`.
        runner.push_ok(""); // route show exact
        runner.push_ok("198.51.100.9 via 169.254.1.1 dev eth0 src 10.0.0.2\n");
        runner.push_ok("default via 169.254.1.1 dev eth0 onlink\n");
        assert_eq!(
            resolve_endpoint_nexthop(IpFamily::V4, "198.51.100.9", "awg0", &mut runner),
            Some(EndpointNexthop::Resolved(Nexthop {
                via: Some("169.254.1.1".to_string()),
                dev: Some("eth0".to_string()),
                onlink: true,
            }))
        );

        // 4. `local` and `broadcast` reject WITHOUT falling back to default_route_nexthop.
        for kind in ["local", "broadcast"] {
            runner.push_ok(""); // route show exact
            runner.push_ok(&format!("{kind} 127.0.0.1 dev lo src 127.0.0.1\n"));
            assert_eq!(
                resolve_endpoint_nexthop(IpFamily::V4, "127.0.0.1", "awg0", &mut runner),
                None
            );
        }

        // 5. `unreachable` falls back to higher-metric default route.
        runner.calls.clear();
        runner.push_ok(""); // route show exact
        runner.push_ok("unreachable 198.51.100.10\n");
        runner.push_ok("default via 10.0.0.1 dev eth0 metric 100\n");
        assert_eq!(
            resolve_endpoint_nexthop(IpFamily::V4, "198.51.100.10", "awg0", &mut runner),
            Some(EndpointNexthop::Resolved(Nexthop {
                via: Some("10.0.0.1".to_string()),
                dev: Some("eth0".to_string()),
                onlink: false,
            }))
        );

        // 6. `dev lo` or `dev awg0` rejects without fallback.
        for bad_dev in ["lo", "awg0"] {
            runner.push_ok(""); // route show exact
            runner.push_ok(&format!("198.51.100.11 dev {bad_dev}\n"));
            assert_eq!(
                resolve_endpoint_nexthop(IpFamily::V4, "198.51.100.11", "awg0", &mut runner),
                None
            );
        }
    }

    fn setup_sysfs_dual_stack() -> MockSysFs {
        let mut sysfs = MockSysFs::new();
        sysfs.add_file("/proc/sys/net/ipv6/conf/all/disable_ipv6", "0\n");
        sysfs.add_file("/proc/sys/net/ipv6/conf/awg0/disable_ipv6", "0\n");
        sysfs
    }

    #[test]
    fn phase1_and_phase2_client_v4_only_block_unrouted_on_vs_off() {
        let pk = peer_key(2);
        let text = base_uapi(&format!(
            "public_key={pk}\nendpoint=198.51.100.7:51820\nallowed_ip=0.0.0.0/0\n"
        ));
        let (_, eff) = analyze_config_text(&text, "c.conf", ContainerMode::Client).unwrap();
        let sysfs = setup_sysfs_dual_stack();
        let proc6 = Path::new("/proc/sys/net/ipv6");
        let scn = Path::new("/sys/class/net");

        // block_unrouted_family = true
        let mut runner = MockRunner::new();
        let mut v4_defaults = 1usize;
        let mut v6_defaults = 1usize;
        runner.set_handler(move |_, args| {
            let stdout = match args {
                ["route", "show", "exact", _] => String::new(),
                ["route", "get", "198.51.100.7"] => {
                    "198.51.100.7 via 10.0.0.1 dev eth0 src 10.0.0.2\n".to_string()
                }
                ["route", "show"] => String::new(),
                ["route", "show", "default"] => {
                    if v4_defaults > 0 {
                        "default via 10.0.0.1 dev eth0\n".to_string()
                    } else {
                        String::new()
                    }
                }
                ["route", "del", "default"] => {
                    v4_defaults = v4_defaults.saturating_sub(1);
                    String::new()
                }
                ["-6", "route", "show", "default"] => {
                    if v6_defaults > 0 {
                        "default via fe80::1 dev eth0\n".to_string()
                    } else {
                        String::new()
                    }
                }
                ["-6", "route", "del", "default"] => {
                    v6_defaults = v6_defaults.saturating_sub(1);
                    String::new()
                }
                _ => String::new(),
            };
            Ok(CmdOutput {
                status_code: 0,
                stdout,
                stderr: String::new(),
            })
        });

        let mut state = AppliedRoutes::default();
        let mut log = VecLog::new();
        let p1 = apply_phase1_routes(
            &eff,
            ContainerMode::Client,
            true,
            "awg0",
            proc6,
            scn,
            &mut runner,
            &sysfs,
            &mut state,
            &mut log,
        )
        .unwrap();
        assert_eq!(
            p1,
            Phase1Outcome {
                block_or_replace_v4: true,
                block_or_replace_v6: true,
            }
        );
        assert_eq!(state.owned_pins.len(), 1);
        assert_eq!(
            state.owned_pins[0],
            OwnedRoute {
                family: IpFamily::V4,
                args: vec![
                    "198.51.100.7/32".into(),
                    "via".into(),
                    "10.0.0.1".into(),
                    "dev".into(),
                    "eth0".into()
                ],
            }
        );

        apply_phase2_routes(
            &eff,
            ContainerMode::Client,
            true,
            p1,
            "awg0",
            true,
            false,
            1280,
            proc6,
            &mut runner,
            &sysfs,
            &mut state,
            &mut log,
        )
        .unwrap();
        assert!(!state.guard_v4_armed);
        assert!(state.guard_v6_armed);
        assert_eq!(
            state.owned_tunnel_routes,
            vec![OwnedRoute {
                family: IpFamily::V4,
                args: vec!["0.0.0.0/0".into(), "dev".into(), "awg0".into()],
            }]
        );
        assert!(runner.calls.iter().any(|(p, a)| {
            p == "ip" && a == &vec!["-6", "route", "replace", "unreachable", "::/0"]
        }));

        // block_unrouted_family = false leaves IPv6 open.
        let mut runner2 = MockRunner::new();
        runner2.set_handler(|_, args| {
            let stdout = match args {
                ["route", "get", "198.51.100.7"] => {
                    "198.51.100.7 via 10.0.0.1 dev eth0\n".to_string()
                }
                _ => String::new(),
            };
            Ok(CmdOutput {
                status_code: 0,
                stdout,
                stderr: String::new(),
            })
        });
        let mut state2 = AppliedRoutes::default();
        let mut log2 = VecLog::new();
        let p1_off = apply_phase1_routes(
            &eff,
            ContainerMode::Client,
            false,
            "awg0",
            proc6,
            scn,
            &mut runner2,
            &sysfs,
            &mut state2,
            &mut log2,
        )
        .unwrap();
        assert!(!p1_off.block_or_replace_v6);
        apply_phase2_routes(
            &eff,
            ContainerMode::Client,
            false,
            p1_off,
            "awg0",
            true,
            false,
            1280,
            proc6,
            &mut runner2,
            &sysfs,
            &mut state2,
            &mut log2,
        )
        .unwrap();
        assert!(!state2.guard_v6_armed);
        assert!(log2.contains("leaving IPv6 underlay open"));
    }

    #[test]
    fn phase2_split_default_installs_unreachable_guard_beneath_splits() {
        let pk = peer_key(2);
        let text = base_uapi(&format!(
            "public_key={pk}\nendpoint=198.51.100.7:51820\nallowed_ip=0.0.0.0/1\nallowed_ip=128.0.0.0/1\n"
        ));
        let (_, eff) = analyze_config_text(&text, "split.conf", ContainerMode::Client).unwrap();
        let sysfs = setup_sysfs_dual_stack();
        let proc6 = Path::new("/proc/sys/net/ipv6");
        let scn = Path::new("/sys/class/net");
        let mut runner = MockRunner::new();
        runner.set_handler(|_, args| {
            let stdout = match args {
                ["route", "get", "198.51.100.7"] => {
                    "198.51.100.7 via 10.0.0.1 dev eth0\n".to_string()
                }
                _ => String::new(),
            };
            Ok(CmdOutput {
                status_code: 0,
                stdout,
                stderr: String::new(),
            })
        });

        let mut state = AppliedRoutes::default();
        let mut log = VecLog::new();
        let p1 = apply_phase1_routes(
            &eff,
            ContainerMode::Client,
            true,
            "awg0",
            proc6,
            scn,
            &mut runner,
            &sysfs,
            &mut state,
            &mut log,
        )
        .unwrap();
        apply_phase2_routes(
            &eff,
            ContainerMode::Client,
            true,
            p1,
            "awg0",
            true,
            false,
            1280,
            proc6,
            &mut runner,
            &sysfs,
            &mut state,
            &mut log,
        )
        .unwrap();

        assert!(state.guard_v4_armed);
        assert!(state.guard_v6_armed);
        assert_eq!(state.owned_tunnel_routes.len(), 2);
        assert!(runner.calls.iter().any(|(p, a)| {
            p == "ip" && a == &vec!["route", "replace", "unreachable", "0.0.0.0/0"]
        }));

        // Teardown preserving guards deletes the two split routes and keeps pins + guards.
        runner.calls.clear();
        state.teardown(&mut runner, true, &mut log);
        assert!(state.owned_tunnel_routes.is_empty());
        assert_eq!(state.owned_pins.len(), 1);
        assert_eq!(
            runner.calls,
            vec![
                (
                    "ip".into(),
                    vec![
                        "route".into(),
                        "del".into(),
                        "128.0.0.0/1".into(),
                        "dev".into(),
                        "awg0".into()
                    ]
                ),
                (
                    "ip".into(),
                    vec![
                        "route".into(),
                        "del".into(),
                        "0.0.0.0/1".into(),
                        "dev".into(),
                        "awg0".into()
                    ]
                ),
            ]
        );
    }

    #[test]
    fn phase1_pins_v6_endpoint_before_blocking_v6_default() {
        let pk = peer_key(2);
        let text = base_uapi(&format!(
            "public_key={pk}\nendpoint=[2001:db8::9]:51820\nallowed_ip=0.0.0.0/0\n"
        ));
        let (_, eff) = analyze_config_text(&text, "v6ep.conf", ContainerMode::Client).unwrap();
        let sysfs = setup_sysfs_dual_stack();
        let proc6 = Path::new("/proc/sys/net/ipv6");
        let scn = Path::new("/sys/class/net");
        let mut runner = MockRunner::new();
        runner.set_handler(|_, args| {
            let stdout = match args {
                ["-6", "route", "get", "2001:db8::9"] => {
                    "2001:db8::9 from :: via fe80::1 dev eth0\n".to_string()
                }
                _ => String::new(),
            };
            Ok(CmdOutput {
                status_code: 0,
                stdout,
                stderr: String::new(),
            })
        });

        let mut state = AppliedRoutes::default();
        let mut log = VecLog::new();
        let p1 = apply_phase1_routes(
            &eff,
            ContainerMode::Client,
            true,
            "awg0",
            proc6,
            scn,
            &mut runner,
            &sysfs,
            &mut state,
            &mut log,
        )
        .unwrap();
        assert!(p1.block_or_replace_v6);
        assert_eq!(state.owned_pins.len(), 1);
        assert_eq!(state.owned_pins[0].family, IpFamily::V6);
        assert_eq!(
            state.owned_pins[0].args,
            vec!["2001:db8::9/128", "via", "fe80::1", "dev", "eth0"]
        );
    }

    #[test]
    fn dual_stack_low_mtu_or_disabled_iface_blocks_v6_and_skips_v6_routes() {
        let pk = peer_key(2);
        let text = base_uapi(&format!(
            "public_key={pk}\nendpoint=198.51.100.7:51820\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\nallowed_ip=fd00:1::/64\n"
        ));
        let (_, eff) = analyze_config_text(&text, "dual.conf", ContainerMode::Client).unwrap();
        let mut sysfs = setup_sysfs_dual_stack();
        sysfs.add_file("/proc/sys/net/ipv6/conf/awg0/disable_ipv6", "1\n");
        let proc6 = Path::new("/proc/sys/net/ipv6");
        let scn = Path::new("/sys/class/net");
        let mut runner = MockRunner::new();
        runner.set_handler(|_, args| {
            let stdout = match args {
                ["route", "get", "198.51.100.7"] => {
                    "198.51.100.7 via 10.0.0.1 dev eth0\n".to_string()
                }
                _ => String::new(),
            };
            Ok(CmdOutput {
                status_code: 0,
                stdout,
                stderr: String::new(),
            })
        });

        let mut state = AppliedRoutes::default();
        let mut log = VecLog::new();
        let p1 = apply_phase1_routes(
            &eff,
            ContainerMode::Client,
            true,
            "awg0",
            proc6,
            scn,
            &mut runner,
            &sysfs,
            &mut state,
            &mut log,
        )
        .unwrap();
        apply_phase2_routes(
            &eff,
            ContainerMode::Client,
            true,
            p1,
            "awg0",
            true,
            false,
            1200,
            proc6,
            &mut runner,
            &sysfs,
            &mut state,
            &mut log,
        )
        .unwrap();

        assert!(state.guard_v6_armed);
        assert!(log.contains("skipping IPv6 route fd00:1::/64"));
        assert_eq!(state.owned_tunnel_routes.len(), 1);
    }

    #[test]
    fn scoped_v6_endpoint_pinning_and_validation_errors() {
        let pk = peer_key(2);
        let text = base_uapi(&format!(
            "public_key={pk}\nendpoint=[fe80::1%2]:51820\nallowed_ip=0.0.0.0/0\n"
        ));
        let (_, eff) = analyze_config_text(&text, "scoped.conf", ContainerMode::Client).unwrap();
        assert_eq!(eff.endpoints_v6.len(), 1);
        let mut eff_scoped = eff.clone();

        let sysfs = setup_sysfs_dual_stack();
        let proc6 = Path::new("/proc/sys/net/ipv6");
        let scn = Path::new("/sys/class/net");
        let mut runner = MockRunner::new();
        runner.set_handler(|_, args| {
            let stdout = match args {
                ["-o", "link", "show"] => "2: eth0: <UP>\n3: lo: <LOOPBACK>\n",
                _ => "",
            };
            Ok(CmdOutput {
                status_code: 0,
                stdout: stdout.to_string(),
                stderr: String::new(),
            })
        });

        let mut state = AppliedRoutes::default();
        let mut log = VecLog::new();
        apply_phase1_routes(
            &eff_scoped,
            ContainerMode::Client,
            true,
            "awg0",
            proc6,
            scn,
            &mut runner,
            &sysfs,
            &mut state,
            &mut log,
        )
        .unwrap();
        assert_eq!(
            state.owned_pins[0],
            OwnedRoute {
                family: IpFamily::V6,
                args: vec!["fe80::1/128".into(), "dev".into(), "eth0".into()],
            }
        );

        // Disallowed device (`lo`) fails.
        let id_3 = std::num::NonZeroU32::new(3).unwrap();
        eff_scoped.endpoints_v6[0].scope_id = Some(id_3);
        let err = apply_phase1_routes(
            &eff_scoped,
            ContainerMode::Client,
            true,
            "awg0",
            proc6,
            scn,
            &mut runner,
            &sysfs,
            &mut state,
            &mut log,
        )
        .unwrap_err();
        assert!(err.to_string().contains("disallowed device lo"));

        // Unknown scope zone fails.
        let id_99 = std::num::NonZeroU32::new(99).unwrap();
        eff_scoped.endpoints_v6[0].scope_id = Some(id_99);
        let err = apply_phase1_routes(
            &eff_scoped,
            ContainerMode::Client,
            true,
            "awg0",
            proc6,
            scn,
            &mut runner,
            &sysfs,
            &mut state,
            &mut log,
        )
        .unwrap_err();
        assert!(err.to_string().contains("unknown IPv6 endpoint scope zone"));
    }

    #[test]
    fn endpoint_pin_borrows_only_a_matching_concurrent_route() {
        for (route, accept) in [
            ("198.51.100.7 dev eth0 metric 10", true),
            ("198.51.100.7 dev eth1", false),
            ("blackhole 198.51.100.7", false),
        ] {
            let mut runner = MockRunner::new();
            runner.push_ok(""); // no exact route yet
            runner.push_ok("198.51.100.7 dev eth0");
            runner.push_fail(2, "File exists");
            runner.push_ok(route);
            let mut log = VecLog::new();
            let mut state = AppliedRoutes::default();
            let result = pin_unscoped_endpoint(
                IpFamily::V4,
                "198.51.100.7",
                "overlap",
                "awg0",
                &mut runner,
                &mut state,
                &mut log,
            );
            assert_eq!(result.is_ok(), accept, "{route}");
            assert!(state.owned_pins.is_empty());
            assert_eq!(
                runner.calls[2].1.join(" "),
                "route add 198.51.100.7/32 dev eth0"
            );
            assert_eq!(
                runner.calls[3].1.join(" "),
                "route show exact 198.51.100.7/32"
            );
        }
    }

    #[test]
    fn scoped_v6_endpoint_preserves_preexisting_and_concurrent_routes() {
        for zone in ["lo", "2"] {
            // Profile parsing resolves the name "lo" to its index. Model the
            // underlay interface for the resulting index via the mock runner.
            let text = base_uapi(&format!(
                "public_key={}\nendpoint=[fe80::1%{zone}]:51820\nallowed_ip=fe80::/96\n",
                peer_key(2)
            ));
            let (_, eff) =
                analyze_config_text(&text, "scoped.conf", ContainerMode::Client).unwrap();
            let idx = eff.endpoints_v6[0].scope_id.unwrap();
            for (route, accept) in [
                ("fe80::1 dev eth0 proto static metric 123 pref high", true),
                ("fe80::1/128 dev eth1 metric 123", false),
                ("fe80::1 via fe80::2 dev eth0", false),
                ("unreachable fe80::1 metric 123", false),
            ] {
                for concurrent in [false, true] {
                    let mut runner = MockRunner::new();
                    runner.push_ok(&format!("{idx}: eth0: <UP>\n"));
                    if concurrent {
                        runner.push_ok("");
                        runner.push_fail(2, "File exists");
                    }
                    runner.push_ok(route);
                    let mut log = VecLog::new();
                    let mut state = AppliedRoutes::default();
                    let result = apply_phase1_routes(
                        &eff,
                        ContainerMode::Client,
                        true,
                        "awg0",
                        Path::new("/proc/sys/net/ipv6"),
                        Path::new("/sys/class/net"),
                        &mut runner,
                        &setup_sysfs_dual_stack(),
                        &mut state,
                        &mut log,
                    );
                    assert_eq!(result.is_ok(), accept, "{route} concurrent={concurrent}");
                    assert!(state.owned_pins.is_empty());
                    state.teardown(&mut runner, false, &mut log);
                    let calls: Vec<_> = runner.calls.iter().map(|(_, a)| a.join(" ")).collect();
                    let mut expected = vec!["-o link show", "-6 route show exact fe80::1/128"];
                    if concurrent {
                        expected.extend([
                            "-6 route add fe80::1/128 dev eth0",
                            "-6 route show exact fe80::1/128",
                        ]);
                    }
                    assert_eq!(calls, expected);
                }
            }
        }
    }

    #[test]
    fn server_mode_skips_default_and_defcover_and_pins_only_nondef() {
        let pk1 = peer_key(2);
        let pk2 = peer_key(3);
        let text = base_uapi(&format!(
            "public_key={pk1}\nendpoint=198.51.100.7:51820\nallowed_ip=0.0.0.0/1\nallowed_ip=128.0.0.0/1\n\
             public_key={pk2}\nendpoint=10.20.0.5:51820\nallowed_ip=10.20.0.0/24\n"
        ));
        let (_, eff) = analyze_config_text(&text, "srv.conf", ContainerMode::Server).unwrap();
        assert_eq!(
            eff.pin_eps_nondef_v4,
            vec!["10.20.0.5".parse::<Ipv4Addr>().unwrap()]
        );

        let sysfs = setup_sysfs_dual_stack();
        let proc6 = Path::new("/proc/sys/net/ipv6");
        let scn = Path::new("/sys/class/net");
        let mut runner = MockRunner::new();
        runner.set_handler(|_, args| {
            let stdout = match args {
                ["route", "get", "10.20.0.5"] => "10.20.0.5 via 172.16.0.1 dev eth0\n".to_string(),
                _ => String::new(),
            };
            Ok(CmdOutput {
                status_code: 0,
                stdout,
                stderr: String::new(),
            })
        });

        let mut state = AppliedRoutes::default();
        let mut log = VecLog::new();
        let p1 = apply_phase1_routes(
            &eff,
            ContainerMode::Server,
            true,
            "awg0",
            proc6,
            scn,
            &mut runner,
            &sysfs,
            &mut state,
            &mut log,
        )
        .unwrap();
        assert_eq!(state.owned_pins.len(), 1);
        assert_eq!(state.owned_pins[0].args[0], "10.20.0.5/32");

        apply_phase2_routes(
            &eff,
            ContainerMode::Server,
            true,
            p1,
            "awg0",
            true,
            false,
            1420,
            proc6,
            &mut runner,
            &sysfs,
            &mut state,
            &mut log,
        )
        .unwrap();
        assert!(log.contains("server mode ignoring default-covering allowed_ip 0.0.0.0/1"));
        assert!(log.contains("server mode ignoring default-covering allowed_ip 128.0.0.0/1"));
        assert_eq!(
            state.owned_tunnel_routes,
            vec![OwnedRoute {
                family: IpFamily::V4,
                args: vec!["10.20.0.0/24".into(), "dev".into(), "awg0".into()],
            }]
        );
    }

    #[test]
    fn block_full_tunnel_defaults_if_safe_and_teardown_ownership() {
        let sysfs = setup_sysfs_dual_stack();
        let proc6 = Path::new("/proc/sys/net/ipv6");
        let intent = FullTunnelIntent {
            full_v4: true,
            full_v6: false,
        };

        // Pre-existing interface -> do NOT flush or block.
        let mut runner = MockRunner::new();
        let mut state = AppliedRoutes::default();
        runner.push_ok("3: awg0: <POINTOPOINT,UP>\n");
        block_full_tunnel_defaults_if_safe(
            intent,
            ContainerMode::Client,
            true,
            "awg0",
            proc6,
            &mut runner,
            &sysfs,
            &mut state,
        )
        .unwrap();
        assert!(!state.guard_v4_armed);
        assert_eq!(runner.calls.len(), 1);

        // Absent interface -> flush & install unreachable guards.
        let mut runner2 = MockRunner::new();
        runner2.set_handler(|_, args| match args {
            ["link", "show", "awg0"] => Ok(CmdOutput {
                status_code: 1,
                stdout: String::new(),
                stderr: "Device \"awg0\" does not exist.".into(),
            }),
            _ => Ok(CmdOutput {
                status_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            }),
        });
        block_full_tunnel_defaults_if_safe(
            intent,
            ContainerMode::Client,
            true,
            "awg0",
            proc6,
            &mut runner2,
            &sysfs,
            &mut state,
        )
        .unwrap();
        assert!(state.guard_v4_armed);
        assert!(state.guard_v6_armed);

        // AlreadyPinned endpoint is NEVER recorded in owned_pins and NEVER deleted on teardown.
        let pk = peer_key(2);
        let text = base_uapi(&format!(
            "public_key={pk}\nendpoint=198.51.100.7:51820\nallowed_ip=198.51.100.0/24\n"
        ));
        let (_, eff) = analyze_config_text(&text, "split.conf", ContainerMode::Client).unwrap();
        let mut runner3 = MockRunner::new();
        runner3.set_handler(|_, args| {
            let stdout = match args {
                ["route", "show", "exact", "198.51.100.7/32"] => {
                    "198.51.100.7 via 10.0.0.1 dev eth0\n".to_string()
                }
                _ => String::new(),
            };
            Ok(CmdOutput {
                status_code: 0,
                stdout,
                stderr: String::new(),
            })
        });
        let mut state3 = AppliedRoutes::default();
        let mut log3 = VecLog::new();
        let p1 = apply_phase1_routes(
            &eff,
            ContainerMode::Client,
            true,
            "awg0",
            proc6,
            Path::new("/sys/class/net"),
            &mut runner3,
            &sysfs,
            &mut state3,
            &mut log3,
        )
        .unwrap();
        assert!(state3.owned_pins.is_empty());
        assert!(log3.contains("already pinned via underlay"));
        apply_phase2_routes(
            &eff,
            ContainerMode::Client,
            true,
            p1,
            "awg0",
            true,
            false,
            1420,
            proc6,
            &mut runner3,
            &sysfs,
            &mut state3,
            &mut log3,
        )
        .unwrap();
        runner3.calls.clear();
        state3.teardown(&mut runner3, false, &mut log3);
        assert_eq!(
            runner3.calls,
            vec![(
                "ip".into(),
                vec![
                    "route".into(),
                    "del".into(),
                    "198.51.100.0/24".into(),
                    "dev".into(),
                    "awg0".into()
                ]
            )]
        );
        // Idempotent second call issues no commands.
        runner3.calls.clear();
        state3.teardown(&mut runner3, false, &mut log3);
        assert!(runner3.calls.is_empty());
    }

    #[test]
    fn route_line_matching_and_identical_direct_route_detection() {
        assert!(route_line_matches_prefix(
            "203.0.113.5 via 10.0.0.1 dev eth0",
            "203.0.113.5/32"
        ));
        assert!(route_line_matches_prefix(
            "203.0.113.5/32 dev awg0",
            "203.0.113.5/32"
        ));
        assert!(route_line_matches_prefix(
            "2001:db8::5 dev awg0 metric 1024",
            "2001:db8:0:0::5/128"
        ));
        assert!(route_line_matches_prefix(
            "2001:db8::/48 dev awg0",
            "2001:db8:0::/48"
        ));
        assert!(route_line_matches_prefix(
            "default via 192.0.2.1 dev eth0",
            "0.0.0.0/0"
        ));
        assert!(route_line_matches_prefix(
            "default via fe80::1 dev eth0",
            "::/0"
        ));
        assert!(route_line_matches_prefix(
            "unreachable 203.0.113.0/24",
            "203.0.113.0/24"
        ));
        assert!(!route_line_matches_prefix(
            "198.51.100.7 via 172.30.0.1 dev eth0",
            "192.0.2.0/24"
        ));
        assert!(!route_line_matches_prefix(
            "198.51.100.7 via 172.30.0.1 dev eth0",
            "198.51.100.0/24"
        ));

        assert!(is_identical_direct_route("203.0.113.0/24 dev awg0", "awg0"));
        assert!(is_identical_direct_route(
            "10.8.0.0/24 dev awg0 proto kernel scope link src 10.8.0.1",
            "awg0"
        ));
        assert!(!is_identical_direct_route(
            "203.0.113.0/24 via 192.0.2.1 dev eth0",
            "eth0"
        ));
        assert!(!is_identical_direct_route(
            "203.0.113.0/24 via 192.0.2.1 dev awg0",
            "awg0"
        ));
        assert!(!is_identical_direct_route(
            "203.0.113.0/24 dev eth0",
            "awg0"
        ));
        assert!(!is_identical_direct_route(
            "unreachable 203.0.113.0/24 dev awg0",
            "awg0"
        ));
        assert!(!is_identical_direct_route(
            "203.0.113.0/24 nexthop dev awg0 weight 1",
            "awg0"
        ));
    }

    #[test]
    fn phase2_refuses_conflicting_preexisting_v4_and_v6_routes_without_modifying_them() {
        let pk = peer_key(2);
        let sysfs = setup_sysfs_dual_stack();
        let proc6 = Path::new("/proc/sys/net/ipv6");

        // Conflicting IPv4 route.
        let text_v4 = base_uapi(&format!(
            "public_key={pk}\nendpoint=198.51.100.7:51820\nallowed_ip=203.0.113.0/24\n"
        ));
        let (_, eff_v4) = analyze_config_text(&text_v4, "c4.conf", ContainerMode::Client).unwrap();
        let mut runner_v4 = MockRunner::new();
        runner_v4.set_handler(|_, args| match args {
            ["route", "show", "exact", "203.0.113.0/24"] => Ok(CmdOutput {
                status_code: 0,
                stdout: "203.0.113.0/24 via 192.0.2.1 dev eth0\n".to_string(),
                stderr: String::new(),
            }),
            _ => Ok(CmdOutput {
                status_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            }),
        });
        let mut state_v4 = AppliedRoutes::default();
        let mut log_v4 = VecLog::new();
        let err = apply_phase2_routes(
            &eff_v4,
            ContainerMode::Client,
            true,
            Phase1Outcome::default(),
            "awg0",
            true,
            false,
            1420,
            proc6,
            &mut runner_v4,
            &sysfs,
            &mut state_v4,
            &mut log_v4,
        )
        .unwrap_err();
        assert!(err
            .to_string()
            .contains("refusing to overwrite pre-existing IPv4 route for 203.0.113.0/24"));
        assert!(state_v4.owned_tunnel_routes.is_empty());
        state_v4.teardown(&mut runner_v4, false, &mut log_v4);
        assert!(!runner_v4.calls.iter().any(|(p, a)| {
            p == "ip"
                && (a.starts_with(&["route".into(), "add".into()])
                    || a.starts_with(&["route".into(), "replace".into()])
                    || a.starts_with(&["route".into(), "del".into()]))
                && a.contains(&"203.0.113.0/24".to_string())
        }));

        // Conflicting IPv6 route.
        let text_v6 = base_uapi(&format!(
            "public_key={pk}\nendpoint=198.51.100.7:51820\nallowed_ip=2001:db8:42::/48\n"
        ));
        let (_, eff_v6) = analyze_config_text(&text_v6, "c6.conf", ContainerMode::Client).unwrap();
        let mut runner_v6 = MockRunner::new();
        runner_v6.set_handler(|_, args| match args {
            ["-6", "route", "show", "exact", "2001:db8:42::/48"] => Ok(CmdOutput {
                status_code: 0,
                stdout: "unreachable 2001:db8:42::/48 dev lo metric 1024\n".to_string(),
                stderr: String::new(),
            }),
            _ => Ok(CmdOutput {
                status_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            }),
        });
        let mut state_v6 = AppliedRoutes::default();
        let mut log_v6 = VecLog::new();
        let err6 = apply_phase2_routes(
            &eff_v6,
            ContainerMode::Client,
            true,
            Phase1Outcome::default(),
            "awg0",
            false,
            true,
            1420,
            proc6,
            &mut runner_v6,
            &sysfs,
            &mut state_v6,
            &mut log_v6,
        )
        .unwrap_err();
        assert!(err6
            .to_string()
            .contains("refusing to overwrite pre-existing IPv6 route for 2001:db8:42::/48"));
        assert!(state_v6.owned_tunnel_routes.is_empty());
        state_v6.teardown(&mut runner_v6, false, &mut log_v6);
        assert!(!runner_v6.calls.iter().any(|(p, a)| {
            p == "ip"
                && (a.contains(&"add".to_string())
                    || a.contains(&"replace".to_string())
                    || a.contains(&"del".to_string()))
                && a.contains(&"2001:db8:42::/48".to_string())
        }));
    }

    #[test]
    fn phase2_preserves_already_present_identical_and_kernel_connected_routes() {
        let pk = peer_key(2);
        let text = base_uapi(&format!(
            "public_key={pk}\nendpoint=198.51.100.7:51820\nallowed_ip=203.0.113.0/24\nallowed_ip=10.8.0.0/24\n"
        ));
        let (_, eff) = analyze_config_text(&text, "ident.conf", ContainerMode::Client).unwrap();
        let sysfs = setup_sysfs_dual_stack();
        let proc6 = Path::new("/proc/sys/net/ipv6");
        let mut runner = MockRunner::new();
        runner.set_handler(|_, args| match args {
            ["route", "show", "exact", "203.0.113.0/24"] => Ok(CmdOutput {
                status_code: 0,
                stdout: "203.0.113.0/24 dev awg0\n".to_string(),
                stderr: String::new(),
            }),
            ["route", "show", "exact", "10.8.0.0/24"] => Ok(CmdOutput {
                status_code: 0,
                stdout: "10.8.0.0/24 dev awg0 proto kernel scope link src 10.8.0.1\n".to_string(),
                stderr: String::new(),
            }),
            _ => Ok(CmdOutput {
                status_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            }),
        });

        let mut state = AppliedRoutes::default();
        let mut log = VecLog::new();
        apply_phase2_routes(
            &eff,
            ContainerMode::Client,
            true,
            Phase1Outcome::default(),
            "awg0",
            true,
            false,
            1420,
            proc6,
            &mut runner,
            &sysfs,
            &mut state,
            &mut log,
        )
        .unwrap();

        assert!(state.owned_tunnel_routes.is_empty());
        assert!(log.contains(
            "route: 203.0.113.0/24 dev awg0 already present; preserving original ownership"
        ));
        assert!(log.contains(
            "route: 10.8.0.0/24 dev awg0 already present; preserving original ownership"
        ));
        assert!(!runner.calls.iter().any(|(p, a)| {
            p == "ip"
                && (a.starts_with(&["route".into(), "add".into()])
                    || a.starts_with(&["route".into(), "replace".into()]))
        }));

        runner.calls.clear();
        state.teardown(&mut runner, false, &mut log);
        assert!(runner.calls.is_empty());
    }

    #[test]
    fn phase2_non_default_route_uses_exclusive_add_and_handles_toctou_conflict_v4_and_v6() {
        use std::cell::Cell;

        let pk = peer_key(2);
        let sysfs = setup_sysfs_dual_stack();
        let proc6 = Path::new("/proc/sys/net/ipv6");

        // IPv4: first prefix installs via `route add`; second prefix appears
        // concurrently after inspection, causing `route add` to fail with EEXIST.
        let text_v4 = base_uapi(&format!(
            "public_key={pk}\nendpoint=198.18.0.7:51820\nallowed_ip=198.51.100.0/24\nallowed_ip=203.0.113.0/24\n"
        ));
        let (_, eff_v4) =
            analyze_config_text(&text_v4, "race4.conf", ContainerMode::Client).unwrap();
        let seen_v4_exact = Cell::new(0usize);
        let mut runner_v4 = MockRunner::new();
        runner_v4.set_handler(move |_, args| match args {
            ["route", "show", "exact", "203.0.113.0/24"] => {
                let n = seen_v4_exact.get();
                seen_v4_exact.set(n + 1);
                if n == 0 {
                    Ok(CmdOutput {
                        status_code: 0,
                        stdout: String::new(),
                        stderr: String::new(),
                    })
                } else {
                    Ok(CmdOutput {
                        status_code: 0,
                        stdout: "203.0.113.0/24 via 192.0.2.1 dev eth0\n".to_string(),
                        stderr: String::new(),
                    })
                }
            }
            ["route", "add", "203.0.113.0/24", "dev", "awg0"] => Ok(CmdOutput {
                status_code: 2,
                stdout: String::new(),
                stderr: "RTNETLINK answers: File exists\n".to_string(),
            }),
            _ => Ok(CmdOutput {
                status_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            }),
        });
        let mut state_v4 = AppliedRoutes::default();
        let mut log_v4 = VecLog::new();
        let err_v4 = apply_phase2_routes(
            &eff_v4,
            ContainerMode::Client,
            true,
            Phase1Outcome::default(),
            "awg0",
            true,
            false,
            1420,
            proc6,
            &mut runner_v4,
            &sysfs,
            &mut state_v4,
            &mut log_v4,
        )
        .unwrap_err();
        assert!(err_v4
            .to_string()
            .contains("refusing to overwrite pre-existing IPv4 route for 203.0.113.0/24"));
        assert!(runner_v4.calls.iter().any(|(p, a)| {
            p == "ip" && a == &vec!["route", "add", "198.51.100.0/24", "dev", "awg0"]
        }));
        assert!(runner_v4.calls.iter().any(|(p, a)| {
            p == "ip" && a == &vec!["route", "add", "203.0.113.0/24", "dev", "awg0"]
        }));
        assert!(!runner_v4.calls.iter().any(|(p, a)| {
            p == "ip"
                && a.starts_with(&["route".into(), "replace".into()])
                && (a.contains(&"198.51.100.0/24".to_string())
                    || a.contains(&"203.0.113.0/24".to_string()))
        }));
        assert_eq!(state_v4.owned_tunnel_routes.len(), 1);
        assert_eq!(state_v4.owned_tunnel_routes[0].args[0], "198.51.100.0/24");

        state_v4.teardown(&mut runner_v4, false, &mut log_v4);
        assert!(runner_v4.calls.iter().any(|(p, a)| {
            p == "ip" && a == &vec!["route", "del", "198.51.100.0/24", "dev", "awg0"]
        }));
        assert!(!runner_v4.calls.iter().any(|(p, a)| {
            p == "ip"
                && a.starts_with(&["route".into(), "del".into()])
                && a.contains(&"203.0.113.0/24".to_string())
        }));

        // IPv6: concurrent operator route appears after inspection.
        let text_v6 = base_uapi(&format!(
            "public_key={pk}\nendpoint=198.18.0.7:51820\nallowed_ip=2001:db8:41::/48\nallowed_ip=2001:db8:42::/48\n"
        ));
        let (_, eff_v6) =
            analyze_config_text(&text_v6, "race6.conf", ContainerMode::Client).unwrap();
        let seen_v6_exact = Cell::new(0usize);
        let mut runner_v6 = MockRunner::new();
        runner_v6.set_handler(move |_, args| match args {
            ["-6", "route", "show", "exact", "2001:db8:42::/48"] => {
                let n = seen_v6_exact.get();
                seen_v6_exact.set(n + 1);
                if n == 0 {
                    Ok(CmdOutput {
                        status_code: 0,
                        stdout: String::new(),
                        stderr: String::new(),
                    })
                } else {
                    Ok(CmdOutput {
                        status_code: 0,
                        stdout: "2001:db8:42::/48 via fe80::1 dev eth0 metric 1024\n".to_string(),
                        stderr: String::new(),
                    })
                }
            }
            ["-6", "route", "add", "2001:db8:42::/48", "dev", "awg0"] => Ok(CmdOutput {
                status_code: 2,
                stdout: String::new(),
                stderr: "RTNETLINK answers: File exists\n".to_string(),
            }),
            _ => Ok(CmdOutput {
                status_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            }),
        });
        let mut state_v6 = AppliedRoutes::default();
        let mut log_v6 = VecLog::new();
        let err_v6 = apply_phase2_routes(
            &eff_v6,
            ContainerMode::Client,
            true,
            Phase1Outcome::default(),
            "awg0",
            false,
            true,
            1420,
            proc6,
            &mut runner_v6,
            &sysfs,
            &mut state_v6,
            &mut log_v6,
        )
        .unwrap_err();
        assert!(err_v6
            .to_string()
            .contains("refusing to overwrite pre-existing IPv6 route for 2001:db8:42::/48"));
        assert!(!runner_v6.calls.iter().any(|(p, a)| {
            p == "ip"
                && a.contains(&"replace".to_string())
                && (a.contains(&"2001:db8:41::/48".to_string())
                    || a.contains(&"2001:db8:42::/48".to_string()))
        }));
        state_v6.teardown(&mut runner_v6, false, &mut log_v6);
        assert!(runner_v6.calls.iter().any(|(p, a)| {
            p == "ip" && a == &vec!["-6", "route", "del", "2001:db8:41::/48", "dev", "awg0"]
        }));
        assert!(!runner_v6.calls.iter().any(|(p, a)| {
            p == "ip"
                && a.contains(&"del".to_string())
                && a.contains(&"2001:db8:42::/48".to_string())
        }));
    }

    #[test]
    fn phase2_non_default_route_toctou_identical_and_non_conflict_failures() {
        use std::cell::Cell;

        let pk = peer_key(2);
        let sysfs = setup_sysfs_dual_stack();
        let proc6 = Path::new("/proc/sys/net/ipv6");

        // Concurrent identical direct route on `awg0`: succeeds without taking ownership.
        let text = base_uapi(&format!(
            "public_key={pk}\nendpoint=198.18.0.7:51820\nallowed_ip=203.0.113.0/24\n"
        ));
        let (_, eff) =
            analyze_config_text(&text, "race_ident.conf", ContainerMode::Client).unwrap();
        let seen = Cell::new(0usize);
        let mut runner = MockRunner::new();
        runner.set_handler(move |_, args| match args {
            ["route", "show", "exact", "203.0.113.0/24"] => {
                let n = seen.get();
                seen.set(n + 1);
                Ok(CmdOutput {
                    status_code: 0,
                    stdout: if n == 0 {
                        String::new()
                    } else {
                        "203.0.113.0/24 dev awg0\n".to_string()
                    },
                    stderr: String::new(),
                })
            }
            ["route", "add", "203.0.113.0/24", "dev", "awg0"] => Ok(CmdOutput {
                status_code: 2,
                stdout: String::new(),
                stderr: "RTNETLINK answers: File exists\n".to_string(),
            }),
            _ => Ok(CmdOutput {
                status_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            }),
        });
        let mut state = AppliedRoutes::default();
        let mut log = VecLog::new();
        apply_phase2_routes(
            &eff,
            ContainerMode::Client,
            true,
            Phase1Outcome::default(),
            "awg0",
            true,
            false,
            1420,
            proc6,
            &mut runner,
            &sysfs,
            &mut state,
            &mut log,
        )
        .unwrap();
        assert!(state.owned_tunnel_routes.is_empty());
        assert!(log.contains(
            "route: 203.0.113.0/24 dev awg0 already present; preserving original ownership"
        ));
        runner.calls.clear();
        state.teardown(&mut runner, false, &mut log);
        assert!(runner.calls.is_empty());

        // Non-conflict `route add` failure (e.g. ENETDOWN) with empty re-check fails closed.
        let mut runner_err = MockRunner::new();
        runner_err.set_handler(|_, args| match args {
            ["route", "add", "203.0.113.0/24", "dev", "awg0"] => Ok(CmdOutput {
                status_code: 2,
                stdout: String::new(),
                stderr: "RTNETLINK answers: Network is down\n".to_string(),
            }),
            _ => Ok(CmdOutput {
                status_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            }),
        });
        let mut state_err = AppliedRoutes::default();
        let mut log_err = VecLog::new();
        let err = apply_phase2_routes(
            &eff,
            ContainerMode::Client,
            true,
            Phase1Outcome::default(),
            "awg0",
            true,
            false,
            1420,
            proc6,
            &mut runner_err,
            &sysfs,
            &mut state_err,
            &mut log_err,
        )
        .unwrap_err();
        assert!(err
            .to_string()
            .contains("could not install route 203.0.113.0/24 dev awg0"));
        assert!(state_err.owned_tunnel_routes.is_empty());
    }

    #[test]
    fn inspect_exact_routes_propagates_nonzero_exit_and_io_error() {
        let mut runner_exit = MockRunner::new();
        runner_exit.push_fail(2, "netlink failure");
        let err_exit =
            inspect_exact_routes(IpFamily::V4, "203.0.113.0/24", &mut runner_exit).unwrap_err();
        assert!(err_exit
            .to_string()
            .contains("could not inspect existing IPv4 route for 203.0.113.0/24"));

        let mut runner_io = MockRunner::new();
        runner_io.push_response(Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "ip missing",
        )));
        let err_io =
            inspect_exact_routes(IpFamily::V4, "203.0.113.0/24", &mut runner_io).unwrap_err();
        assert!(err_io
            .to_string()
            .contains("failed to inspect existing IPv4 route for 203.0.113.0/24"));
    }

    #[test]
    fn flush_default_routes_strict_propagates_inspection_failures() {
        // Nonzero exit on `ip route show default` -> Err.
        let mut runner_exit = MockRunner::new();
        runner_exit.push_fail(1, "permission denied");
        let err_exit = flush_default_routes(IpFamily::V4, &mut runner_exit, true).unwrap_err();
        assert!(err_exit
            .to_string()
            .contains("could not inspect IPv4 default route"));

        // IO error on `ip route show default` -> Err.
        let mut runner_io = MockRunner::new();
        runner_io.push_response(Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "ip not found",
        )));
        let err_io = flush_default_routes(IpFamily::V4, &mut runner_io, true).unwrap_err();
        assert!(err_io
            .to_string()
            .contains("failed to inspect IPv4 default route"));

        // Inspection failure AFTER loop (on strict re-check) also returns Err.
        let mut runner_after = MockRunner::new();
        runner_after.push_ok("default via 192.0.2.1 dev eth0\n");
        runner_after.push_fail(1, "del failed");
        runner_after.push_fail(1, "show failed");
        let err_after = flush_default_routes(IpFamily::V4, &mut runner_after, true).unwrap_err();
        assert!(err_after
            .to_string()
            .contains("could not inspect IPv4 default route"));
    }

    #[test]
    fn block_full_tunnel_defaults_failure_modes_and_per_family_arming() {
        let sysfs = setup_sysfs_dual_stack();
        let proc6 = Path::new("/proc/sys/net/ipv6");
        let intent_v4_only_flag = FullTunnelIntent {
            full_v4: true,
            full_v6: false,
        };

        // 1. `ip route show default` fails (nonzero exit) -> Err, guard_v4_armed stays false,
        //    and `unreachable` replace was still attempted (defense in depth).
        let mut runner1 = MockRunner::new();
        runner1.set_handler(|_, args| match args {
            ["route", "show", "default"] => Ok(CmdOutput {
                status_code: 2,
                stdout: String::new(),
                stderr: "rtnetlink error".into(),
            }),
            _ => Ok(CmdOutput {
                status_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            }),
        });
        let mut state1 = AppliedRoutes::default();
        let err1 = block_full_tunnel_defaults(
            intent_v4_only_flag,
            ContainerMode::Client,
            false,
            proc6,
            &mut runner1,
            &sysfs,
            &mut state1,
        )
        .unwrap_err();
        assert!(!state1.guard_v4_armed);
        assert!(err1
            .to_string()
            .contains("could not inspect IPv4 default route"));
        assert!(runner1.calls.iter().any(|(p, a)| {
            p == "ip" && a == &vec!["route", "replace", "unreachable", "0.0.0.0/0"]
        }));

        // 2. `ip route show default` IO error -> Err, guard_v4_armed stays false.
        let mut runner1b = MockRunner::new();
        runner1b.set_handler(|_, args| match args {
            ["route", "show", "default"] => Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "ip missing",
            )),
            _ => Ok(CmdOutput {
                status_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            }),
        });
        let mut state1b = AppliedRoutes::default();
        let err1b = block_full_tunnel_defaults(
            intent_v4_only_flag,
            ContainerMode::Client,
            false,
            proc6,
            &mut runner1b,
            &sysfs,
            &mut state1b,
        )
        .unwrap_err();
        assert!(!state1b.guard_v4_armed);
        assert!(err1b
            .to_string()
            .contains("failed to inspect IPv4 default route"));

        // 3. `ip route del default` fails AND `ip route replace unreachable 0.0.0.0/0` fails.
        let mut runner2 = MockRunner::new();
        runner2.set_handler(|_, args| match args {
            ["route", "show", "default"] => Ok(CmdOutput {
                status_code: 0,
                stdout: "default via 192.0.2.1 dev eth0\n".into(),
                stderr: String::new(),
            }),
            ["route", "del", "default"] => Ok(CmdOutput {
                status_code: 2,
                stdout: String::new(),
                stderr: "Operation not permitted".into(),
            }),
            ["route", "replace", "unreachable", "0.0.0.0/0"] => Ok(CmdOutput {
                status_code: 2,
                stdout: String::new(),
                stderr: "Operation not permitted".into(),
            }),
            _ => Ok(CmdOutput {
                status_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            }),
        });
        let mut state2 = AppliedRoutes::default();
        let err2 = block_full_tunnel_defaults(
            intent_v4_only_flag,
            ContainerMode::Client,
            false,
            proc6,
            &mut runner2,
            &sysfs,
            &mut state2,
        )
        .unwrap_err();
        assert!(!state2.guard_v4_armed);
        assert!(err2
            .to_string()
            .contains("could not remove existing IPv4 underlay default route"));
        assert!(err2
            .to_string()
            .contains("could not install IPv4 unreachable guard for 0.0.0.0/0"));

        // 4. `flush_default_routes` fails while `unreachable` succeeds -> Err and guard_v4_armed stays false.
        let mut runner3 = MockRunner::new();
        runner3.set_handler(|_, args| match args {
            ["route", "show", "default"] => Ok(CmdOutput {
                status_code: 0,
                stdout: "default via 192.0.2.1 dev eth0\n".into(),
                stderr: String::new(),
            }),
            ["route", "del", "default"] => Ok(CmdOutput {
                status_code: 2,
                stdout: String::new(),
                stderr: "Operation not permitted".into(),
            }),
            _ => Ok(CmdOutput {
                status_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            }),
        });
        let mut state3 = AppliedRoutes::default();
        let err3 = block_full_tunnel_defaults(
            intent_v4_only_flag,
            ContainerMode::Client,
            false,
            proc6,
            &mut runner3,
            &sysfs,
            &mut state3,
        )
        .unwrap_err();
        assert!(!state3.guard_v4_armed);
        assert!(err3
            .to_string()
            .contains("could not remove existing IPv4 underlay default route"));

        // 5. IPv4 guard fails while IPv6 guard succeeds -> guard_v4_armed == false, guard_v6_armed == true, Err reports IPv4.
        let mut runner4 = MockRunner::new();
        runner4.set_handler(|_, args| match args {
            ["route", "replace", "unreachable", "0.0.0.0/0"] => Ok(CmdOutput {
                status_code: 2,
                stdout: String::new(),
                stderr: "Operation not permitted".into(),
            }),
            _ => Ok(CmdOutput {
                status_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            }),
        });
        let mut state4 = AppliedRoutes::default();
        let err4 = block_full_tunnel_defaults(
            intent_v4_only_flag,
            ContainerMode::Client,
            true,
            proc6,
            &mut runner4,
            &sysfs,
            &mut state4,
        )
        .unwrap_err();
        assert!(!state4.guard_v4_armed);
        assert!(state4.guard_v6_armed);
        assert!(err4.to_string().contains("IPv4"));
    }
}
