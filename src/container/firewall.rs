//! Firewall (NAT, bidirectional TCP MSS clamping) and sysctl forwarding engine
//! with explicit ownership tracking for clean teardown.

use std::path::{Path, PathBuf};

use crate::container::cmd::{CmdRunner, SysFs};
use crate::container::env::{ContainerMode, NatMode};
use crate::container::route::{ipv6_disabled_in_kernel, UnderlayIfs};
use crate::container::{ContainerError, LogSink};

/// An iptables/ip6tables rule added by this container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedIptablesRule {
    pub tool: String,
    pub table: &'static str,
    pub args: Vec<String>,
}

/// Container-owned firewall rules tracked for reverse-order teardown.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AppliedFirewall {
    pub owned_rules: Vec<OwnedIptablesRule>,
}

impl AppliedFirewall {
    /// Records an iptables rule installed by this container.
    pub fn record(&mut self, tool: &str, table: &'static str, args: Vec<String>) {
        self.owned_rules.push(OwnedIptablesRule {
            tool: tool.to_string(),
            table,
            args,
        });
    }

    /// Deletes container-owned rules in reverse installation order, logging
    /// warnings on failure and clearing `owned_rules` for idempotency.
    pub fn teardown(&mut self, runner: &mut dyn CmdRunner, log: &mut dyn LogSink) {
        for rule in self.owned_rules.drain(..).rev() {
            let mut cmd_args = Vec::with_capacity(rule.args.len() + 3);
            cmd_args.push("-t");
            cmd_args.push(rule.table);
            cmd_args.push("-D");
            for arg in &rule.args {
                cmd_args.push(arg.as_str());
            }
            match runner.run(&rule.tool, &cmd_args) {
                Ok(out) if out.success() => {}
                Ok(out) => {
                    let detail = out.combined_trimmed();
                    if detail.is_empty() {
                        log.log(&format!(
                            "WARN: {} -t {} -D {} failed during teardown (rc={})",
                            rule.tool,
                            rule.table,
                            rule.args.join(" "),
                            out.status_code
                        ));
                    } else {
                        log.log(&format!(
                            "WARN: {} -t {} -D {} failed during teardown: {detail}",
                            rule.tool,
                            rule.table,
                            rule.args.join(" ")
                        ));
                    }
                }
                Err(err) => {
                    log.log(&format!(
                        "WARN: {} -t {} -D {} failed during teardown: {err}",
                        rule.tool,
                        rule.table,
                        rule.args.join(" ")
                    ));
                }
            }
        }
    }
}

/// Forwarding sysctl flip state tracked so teardown restores `"0"` only for
/// sysctls flipped from non-`"1"` to `"1"` by this container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedSysctls {
    pub ipv4_forward_flipped: bool,
    pub ipv6_forward_flipped: bool,
    pub proc_sys_ipv6: PathBuf,
}

impl AppliedSysctls {
    pub fn new(proc_sys_ipv6: PathBuf) -> Self {
        Self {
            ipv4_forward_flipped: false,
            ipv6_forward_flipped: false,
            proc_sys_ipv6,
        }
    }

    /// Reverts container-owned forwarding sysctl flips back to `"0"`.
    pub fn teardown(&mut self, sysfs: &mut dyn SysFs, log: &mut dyn LogSink) {
        if self.ipv4_forward_flipped {
            if let Err(err) = sysfs.write(Path::new("/proc/sys/net/ipv4/ip_forward"), "0") {
                log.log(&format!(
                    "WARN: could not restore net.ipv4.ip_forward to 0: {err}"
                ));
            }
            self.ipv4_forward_flipped = false;
        }
        if self.ipv6_forward_flipped {
            let path = self.proc_sys_ipv6.join("conf/all/forwarding");
            if let Err(err) = sysfs.write(&path, "0") {
                log.log(&format!(
                    "WARN: could not restore net.ipv6.conf.all.forwarding to 0: {err}"
                ));
            }
            self.ipv6_forward_flipped = false;
        }
    }
}

/// Probed iptables/ip6tables binaries per table.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FirewallTools {
    pub nat4: Option<String>,
    pub nat6: Option<String>,
    pub mangle4: Option<String>,
    pub mangle6: Option<String>,
}

/// Parses an `iptables -S` line starting with `"-A "` into literal argv tokens
/// (without the leading `"-A"`), handling double-quoted arguments with `\"`
/// and `\\` unescaping without invoking any shell.
pub fn parse_iptables_rule_spec(line: &str) -> Option<Vec<String>> {
    let line = line.strip_suffix('\r').unwrap_or(line);
    let mut rest = line.strip_prefix("-A ")?;
    let mut tokens = Vec::new();

    loop {
        rest = rest.trim_start_matches(' ');
        if rest.is_empty() {
            break;
        }
        if let Some(after_open) = rest.strip_prefix('"') {
            let mut tok = String::new();
            let mut chars = after_open.chars();
            while let Some(ch) = chars.next() {
                match ch {
                    '\\' => match chars.next() {
                        Some('"') => tok.push('"'),
                        Some('\\') => tok.push('\\'),
                        Some(other) => {
                            tok.push('\\');
                            tok.push(other);
                        }
                        None => tok.push('\\'),
                    },
                    '"' => break,
                    other => tok.push(other),
                }
            }
            tokens.push(tok);
            rest = chars.as_str();
        } else if let Some(pos) = rest.find(' ') {
            tokens.push(rest[..pos].to_string());
            rest = &rest[pos + 1..];
        } else {
            tokens.push(rest.to_string());
            rest = "";
        }
    }

    if tokens.is_empty() {
        None
    } else {
        Some(tokens)
    }
}

/// Probes `primary` then `fallback` for `table`/`chain` usability.
pub fn probe_ipt_table(
    table: &str,
    chain: &str,
    primary: &str,
    fallback: &str,
    runner: &mut dyn CmdRunner,
) -> Option<String> {
    for tool in [primary, fallback] {
        if runner.command_exists(tool)
            && matches!(runner.run(tool, &["-t", table, "-L", chain]), Ok(o) if o.success())
        {
            return Some(tool.to_string());
        }
    }
    None
}

/// Probes `-t nat` and `-t mangle` tools independently for IPv4 and IPv6.
pub fn probe_firewall_tools(
    nat: NatMode,
    have_v6: bool,
    runner: &mut dyn CmdRunner,
) -> FirewallTools {
    let nat4 = if nat != NatMode::Off {
        probe_ipt_table("nat", "POSTROUTING", "iptables-legacy", "iptables", runner)
    } else {
        None
    };
    let nat6 = if nat != NatMode::Off && have_v6 {
        probe_ipt_table(
            "nat",
            "POSTROUTING",
            "ip6tables-legacy",
            "ip6tables",
            runner,
        )
    } else {
        None
    };
    let mangle4 = probe_ipt_table("mangle", "FORWARD", "iptables-legacy", "iptables", runner);
    let mangle6 = if have_v6 {
        probe_ipt_table("mangle", "FORWARD", "ip6tables-legacy", "ip6tables", runner)
    } else {
        None
    };
    FirewallTools {
        nat4,
        nat6,
        mangle4,
        mangle6,
    }
}

fn ipt_check(tool: &str, table: &str, args: &[&str], runner: &mut dyn CmdRunner) -> bool {
    let mut cmd_args = Vec::with_capacity(args.len() + 3);
    cmd_args.push("-t");
    cmd_args.push(table);
    cmd_args.push("-C");
    cmd_args.extend_from_slice(args);
    matches!(runner.run(tool, &cmd_args), Ok(o) if o.success())
}

fn ipt_append(
    tool: &str,
    table: &'static str,
    args: &[&str],
    runner: &mut dyn CmdRunner,
    applied: &mut AppliedFirewall,
) -> bool {
    let mut cmd_args = Vec::with_capacity(args.len() + 3);
    cmd_args.push("-t");
    cmd_args.push(table);
    cmd_args.push("-A");
    cmd_args.extend_from_slice(args);
    if matches!(runner.run(tool, &cmd_args), Ok(o) if o.success()) {
        applied.record(tool, table, args.iter().map(|s| (*s).to_string()).collect());
        true
    } else {
        false
    }
}

fn ipt_list_chain(
    tool: &str,
    table: &str,
    chain: &str,
    runner: &mut dyn CmdRunner,
) -> Vec<Vec<String>> {
    let Ok(out) = runner.run(tool, &["-t", table, "-S", chain]) else {
        return Vec::new();
    };
    if !out.success() {
        return Vec::new();
    }
    out.stdout
        .lines()
        .filter_map(parse_iptables_rule_spec)
        .collect()
}

fn ipt_delete_tokens(
    tool: &str,
    table: &str,
    tokens: &[String],
    runner: &mut dyn CmdRunner,
) -> bool {
    let mut cmd_args = Vec::with_capacity(tokens.len() + 3);
    cmd_args.push("-t");
    cmd_args.push(table);
    cmd_args.push("-D");
    for tok in tokens {
        cmd_args.push(tok.as_str());
    }
    matches!(runner.run(tool, &cmd_args), Ok(o) if o.success())
}

fn arg_after<'a>(tokens: &'a [String], flag: &str) -> Option<&'a str> {
    let mut iter = tokens.iter();
    while let Some(tok) = iter.next() {
        if tok == flag {
            return iter.next().map(String::as_str);
        }
    }
    None
}

fn nat_fail_or_warn(nat: NatMode, msg: &str, log: &mut dyn LogSink) -> Result<(), ContainerError> {
    if nat == NatMode::On {
        Err(ContainerError::Firewall(format!("{msg} (AWG_NAT=on)")))
    } else {
        log.log(&format!("WARN: {msg}"));
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum KeepClientNat<'a> {
    Snat(&'a str),
    Masq,
}

fn prune_stale_client_nat(
    tool: &str,
    label: &str,
    iface: &str,
    keep: KeepClientNat<'_>,
    runner: &mut dyn CmdRunner,
    log: &mut dyn LogSink,
) {
    for tokens in ipt_list_chain(tool, "nat", "POSTROUTING", runner) {
        if tokens.first().map(String::as_str) != Some("POSTROUTING")
            || tokens.get(1).map(String::as_str) != Some("-o")
            || tokens.get(2).map(String::as_str) != Some(iface)
        {
            continue;
        }
        if let Some(w) = tokens
            .windows(4)
            .find(|w| w[0] == "-j" && w[1] == "SNAT" && w[2] == "--to-source")
        {
            let src = w[3].as_str();
            if keep == KeepClientNat::Snat(src) {
                continue;
            }
            if ipt_delete_tokens(tool, "nat", &tokens, runner) {
                log.log(&format!(
                    "{label}: dropped stale SNAT rule to {src} on {iface} ({tool})"
                ));
            } else {
                log.log(&format!(
                    "WARN: {tool} could not drop stale SNAT rule to {src} on {iface}"
                ));
            }
        } else if tokens
            .windows(2)
            .any(|w| w[0] == "-j" && w[1] == "MASQUERADE")
            && tokens.last().map(String::as_str) == Some("MASQUERADE")
        {
            if keep == KeepClientNat::Masq {
                continue;
            }
            if ipt_delete_tokens(tool, "nat", &tokens, runner) {
                log.log(&format!(
                    "{label}: dropped stale MASQUERADE rule on {iface} ({tool})"
                ));
            } else {
                log.log(&format!(
                    "WARN: {tool} could not drop stale MASQUERADE rule on {iface}"
                ));
            }
        }
    }
}

/// Configures client-mode outbound SNAT (preferred for IPv4) or MASQUERADE
/// (preferred for IPv6) on `iface`.
#[allow(clippy::too_many_arguments)]
pub fn configure_client_nat(
    iface: &str,
    addrs: &[String],
    have_v4: bool,
    have_v6: bool,
    nat: NatMode,
    tools: &FirewallTools,
    runner: &mut dyn CmdRunner,
    applied: &mut AppliedFirewall,
    log: &mut dyn LogSink,
) -> Result<(), ContainerError> {
    let mut snat_src: Option<&str> = None;
    let mut snat6_src: Option<&str> = None;
    for addr in addrs {
        if addr.is_empty() {
            continue;
        }
        let host = addr.split('/').next().unwrap_or(addr);
        if addr.contains(':') {
            if snat6_src.is_none() {
                snat6_src = Some(host);
            }
        } else if snat_src.is_none() {
            snat_src = Some(host);
        }
    }

    if have_v4 || !have_v6 {
        if let Some(tool) = tools.nat4.as_deref() {
            let masq_args = ["POSTROUTING", "-o", iface, "-j", "MASQUERADE"];
            if let Some(src) = snat_src {
                let snat_args = ["POSTROUTING", "-o", iface, "-j", "SNAT", "--to-source", src];
                if ipt_check(tool, "nat", &snat_args, runner) {
                    prune_stale_client_nat(
                        tool,
                        "nat",
                        iface,
                        KeepClientNat::Snat(src),
                        runner,
                        log,
                    );
                    log.log(&format!(
                        "nat: SNAT to {src} on {iface} already present ({tool})"
                    ));
                } else if ipt_append(tool, "nat", &snat_args, runner, applied) {
                    prune_stale_client_nat(
                        tool,
                        "nat",
                        iface,
                        KeepClientNat::Snat(src),
                        runner,
                        log,
                    );
                    log.log(&format!("nat: SNAT to {src} on {iface} enabled ({tool})"));
                } else if ipt_check(tool, "nat", &masq_args, runner) {
                    prune_stale_client_nat(tool, "nat", iface, KeepClientNat::Masq, runner, log);
                    log.log(&format!(
                        "nat: masquerade on {iface} already present ({tool}; SNAT was refused)"
                    ));
                } else if ipt_append(tool, "nat", &masq_args, runner, applied) {
                    prune_stale_client_nat(tool, "nat", iface, KeepClientNat::Masq, runner, log);
                    log.log(&format!(
                        "nat: masquerade on {iface} enabled ({tool}; SNAT was refused)"
                    ));
                } else {
                    nat_fail_or_warn(
                        nat,
                        &format!("{tool} could not add a source-NAT rule on {iface}"),
                        log,
                    )?;
                }
            } else if ipt_check(tool, "nat", &masq_args, runner) {
                prune_stale_client_nat(tool, "nat", iface, KeepClientNat::Masq, runner, log);
                log.log(&format!(
                    "nat: MASQUERADE on {iface} already present ({tool})"
                ));
            } else if ipt_append(tool, "nat", &masq_args, runner, applied) {
                prune_stale_client_nat(tool, "nat", iface, KeepClientNat::Masq, runner, log);
                log.log(&format!("nat: MASQUERADE on {iface} enabled ({tool})"));
            } else {
                nat_fail_or_warn(
                    nat,
                    &format!("{tool} could not add a source-NAT rule on {iface}"),
                    log,
                )?;
            }
        } else {
            nat_fail_or_warn(
                nat,
                "no usable iptables (nft/legacy) here; forwarded traffic keeps its LAN source",
                log,
            )?;
        }
    }

    if have_v6 {
        if let Some(tool) = tools.nat6.as_deref() {
            let masq_args = ["POSTROUTING", "-o", iface, "-j", "MASQUERADE"];
            if ipt_check(tool, "nat", &masq_args, runner) {
                prune_stale_client_nat(tool, "nat6", iface, KeepClientNat::Masq, runner, log);
                log.log(&format!(
                    "nat6: masquerade on {iface} already present ({tool})"
                ));
            } else if ipt_append(tool, "nat", &masq_args, runner, applied) {
                prune_stale_client_nat(tool, "nat6", iface, KeepClientNat::Masq, runner, log);
                log.log(&format!("nat6: masquerade on {iface} enabled ({tool})"));
            } else if let Some(src6) = snat6_src {
                let snat_args = [
                    "POSTROUTING",
                    "-o",
                    iface,
                    "-j",
                    "SNAT",
                    "--to-source",
                    src6,
                ];
                if ipt_check(tool, "nat", &snat_args, runner) {
                    prune_stale_client_nat(
                        tool,
                        "nat6",
                        iface,
                        KeepClientNat::Snat(src6),
                        runner,
                        log,
                    );
                    log.log(&format!(
                        "nat6: SNAT to {src6} on {iface} already present ({tool}; masquerade was refused)"
                    ));
                } else if ipt_append(tool, "nat", &snat_args, runner, applied) {
                    prune_stale_client_nat(
                        tool,
                        "nat6",
                        iface,
                        KeepClientNat::Snat(src6),
                        runner,
                        log,
                    );
                    log.log(&format!(
                        "nat6: SNAT to {src6} on {iface} enabled ({tool}; masquerade was refused)"
                    ));
                } else {
                    nat_fail_or_warn(
                        nat,
                        &format!("{tool} could not add masquerade or SNAT rule on {iface}"),
                        log,
                    )?;
                }
            } else {
                nat_fail_or_warn(
                    nat,
                    &format!("{tool} could not add masquerade rule on {iface}"),
                    log,
                )?;
            }
        } else {
            nat_fail_or_warn(
                nat,
                "no usable ip6tables; forwarded IPv6 keeps its LAN source",
                log,
            )?;
        }
    }

    Ok(())
}

fn prune_stale_server_nat(
    tool: &str,
    label: &str,
    keep_egress: &str,
    tag: &str,
    runner: &mut dyn CmdRunner,
    log: &mut dyn LogSink,
) {
    for tokens in ipt_list_chain(tool, "nat", "POSTROUTING", runner) {
        if tokens.first().map(String::as_str) != Some("POSTROUTING") {
            continue;
        }
        let has_tag = tokens
            .windows(4)
            .any(|w| w[0] == "-m" && w[1] == "comment" && w[2] == "--comment" && w[3] == tag);
        let has_masq = tokens
            .windows(2)
            .any(|w| w[0] == "-j" && w[1] == "MASQUERADE");
        if !has_tag || !has_masq {
            continue;
        }
        let Some(dev) = arg_after(&tokens, "-o") else {
            continue;
        };
        if dev == keep_egress {
            continue;
        }
        if ipt_delete_tokens(tool, "nat", &tokens, runner) {
            log.log(&format!(
                "{label}: dropped stale masquerade rule on egress {dev} ({tool})"
            ));
        } else {
            log.log(&format!(
                "WARN: {tool} could not drop stale masquerade rule on egress {dev}"
            ));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn ensure_server_egress_masq(
    tool: &str,
    label: &str,
    egress_if: &str,
    tag: &str,
    nat: NatMode,
    runner: &mut dyn CmdRunner,
    applied: &mut AppliedFirewall,
    log: &mut dyn LogSink,
) -> Result<(), ContainerError> {
    let untagged_args = ["POSTROUTING", "-o", egress_if, "-j", "MASQUERADE"];
    let tagged_args = [
        "POSTROUTING",
        "-o",
        egress_if,
        "-m",
        "comment",
        "--comment",
        tag,
        "-j",
        "MASQUERADE",
    ];

    if ipt_check(tool, "nat", &untagged_args, runner) {
        prune_stale_server_nat(tool, label, egress_if, tag, runner, log);
        log.log(&format!(
            "{label}: masquerade on egress {egress_if} already present ({tool})"
        ));
        return Ok(());
    }

    if ipt_check(tool, "nat", &tagged_args, runner) {
        prune_stale_server_nat(tool, label, egress_if, tag, runner, log);
        applied.record(
            tool,
            "nat",
            tagged_args.iter().map(|s| (*s).to_string()).collect(),
        );
        log.log(&format!(
            "{label}: masquerade on egress {egress_if} already present ({tool})"
        ));
        return Ok(());
    }

    if ipt_append(tool, "nat", &tagged_args, runner, applied) {
        prune_stale_server_nat(tool, label, egress_if, tag, runner, log);
        log.log(&format!(
            "{label}: masquerade on egress {egress_if} enabled ({tool})"
        ));
        return Ok(());
    }

    if ipt_append(tool, "nat", &untagged_args, runner, applied) {
        prune_stale_server_nat(tool, label, egress_if, tag, runner, log);
        log.log(&format!(
            "{label}: masquerade on egress {egress_if} enabled ({tool})"
        ));
        return Ok(());
    }

    nat_fail_or_warn(
        nat,
        &format!("{tool} could not add masquerade rule on {egress_if}"),
        log,
    )
}

/// Configures server-mode outbound MASQUERADE on the underlay egress interface,
/// tagging rules with `amnezia-rs:server-nat:<iface>` so stale egress rules
/// across restarts are pruned without touching operator rules.
#[allow(clippy::too_many_arguments)]
pub fn configure_server_nat(
    iface: &str,
    underlay_ifs: &UnderlayIfs,
    have_v4: bool,
    have_v6: bool,
    nat: NatMode,
    tools: &FirewallTools,
    runner: &mut dyn CmdRunner,
    applied: &mut AppliedFirewall,
    log: &mut dyn LogSink,
) -> Result<(), ContainerError> {
    let tag = format!("amnezia-rs:server-nat:{iface}");

    if have_v4 || !have_v6 {
        match (underlay_ifs.v4.as_deref(), tools.nat4.as_deref()) {
            (None, _) => {
                nat_fail_or_warn(
                    nat,
                    "nat: no default egress interface found; skipping outbound MASQUERADE",
                    log,
                )?;
            }
            (Some(egress_if), Some(tool)) => {
                ensure_server_egress_masq(tool, "nat", egress_if, &tag, nat, runner, applied, log)?;
            }
            (Some(_), None) => {
                nat_fail_or_warn(
                    nat,
                    "no usable iptables (nft/legacy) here; VPN client traffic keeps its tunnel source",
                    log,
                )?;
            }
        }
    }

    if have_v6 {
        match (underlay_ifs.server_v6(), tools.nat6.as_deref()) {
            (None, _) => {
                nat_fail_or_warn(
                    nat,
                    "nat6: no IPv6 egress interface found; skipping outbound MASQUERADE",
                    log,
                )?;
            }
            (Some(egress6_if), Some(tool)) => {
                ensure_server_egress_masq(
                    tool, "nat6", egress6_if, &tag, nat, runner, applied, log,
                )?;
            }
            (Some(_), None) => {
                nat_fail_or_warn(
                    nat,
                    "no usable ip6tables; forwarded IPv6 keeps its tunnel source",
                    log,
                )?;
            }
        }
    }

    Ok(())
}

/// Dispatches NAT configuration according to `nat` and `mode`.
#[allow(clippy::too_many_arguments)]
pub fn configure_nat(
    mode: ContainerMode,
    nat: NatMode,
    iface: &str,
    addrs: &[String],
    underlay_ifs: &UnderlayIfs,
    have_v4: bool,
    have_v6: bool,
    tools: &FirewallTools,
    runner: &mut dyn CmdRunner,
    applied: &mut AppliedFirewall,
    log: &mut dyn LogSink,
) -> Result<(), ContainerError> {
    if nat == NatMode::Off {
        log.log("nat: disabled (AWG_NAT=off)");
        return Ok(());
    }
    match mode {
        ContainerMode::Server => configure_server_nat(
            iface,
            underlay_ifs,
            have_v4,
            have_v6,
            nat,
            tools,
            runner,
            applied,
            log,
        ),
        ContainerMode::Client => configure_client_nat(
            iface, addrs, have_v4, have_v6, nat, tools, runner, applied, log,
        ),
    }
}

fn prune_stale_mss_out(
    tool: &str,
    fam: &str,
    iface: &str,
    keep_mss: Option<&str>,
    runner: &mut dyn CmdRunner,
    log: &mut dyn LogSink,
) {
    for tokens in ipt_list_chain(tool, "mangle", "FORWARD", runner) {
        if tokens.first().map(String::as_str) != Some("FORWARD")
            || tokens.get(1).map(String::as_str) != Some("-o")
            || tokens.get(2).map(String::as_str) != Some(iface)
        {
            continue;
        }
        let Some(w) = tokens
            .windows(4)
            .find(|w| w[0] == "-j" && w[1] == "TCPMSS" && w[2] == "--set-mss")
        else {
            continue;
        };
        let mss = w[3].as_str();
        if keep_mss == Some(mss) {
            continue;
        }
        if ipt_delete_tokens(tool, "mangle", &tokens, runner) {
            log.log(&format!(
                "mss {fam}: dropped stale outbound rule for {mss} on {iface} ({tool})"
            ));
        } else {
            log.log(&format!(
                "WARN: {tool} could not drop stale outbound rule for {mss} on {iface}"
            ));
        }
    }
}

/// Clamps TCP MSS on SYN packets leaving through `iface`, preferring
/// `--clamp-mss-to-pmtu` and falling back to `--set-mss (tun_mtu - overhead)`.
#[allow(clippy::too_many_arguments)]
pub fn clamp_mss_out(
    tool: &str,
    fam: &str,
    iface: &str,
    tun_mtu: u32,
    overhead: u32,
    runner: &mut dyn CmdRunner,
    applied: &mut AppliedFirewall,
    log: &mut dyn LogSink,
) -> bool {
    if tool.is_empty() {
        return false;
    }
    let pmtu_args = [
        "FORWARD",
        "-o",
        iface,
        "-p",
        "tcp",
        "--tcp-flags",
        "SYN,RST",
        "SYN",
        "-j",
        "TCPMSS",
        "--clamp-mss-to-pmtu",
    ];
    if ipt_check(tool, "mangle", &pmtu_args, runner) {
        prune_stale_mss_out(tool, fam, iface, None, runner, log);
        log.log(&format!(
            "mss {fam}: clamp-to-pmtu rule already present ({tool})"
        ));
        return true;
    }
    if ipt_append(tool, "mangle", &pmtu_args, runner, applied) {
        prune_stale_mss_out(tool, fam, iface, None, runner, log);
        log.log(&format!(
            "mss {fam}: clamped to path MTU on {iface} ({tool})"
        ));
        return true;
    }

    let fixed = tun_mtu.saturating_sub(overhead).to_string();
    prune_stale_mss_out(tool, fam, iface, Some(&fixed), runner, log);
    let fixed_args = [
        "FORWARD",
        "-o",
        iface,
        "-p",
        "tcp",
        "--tcp-flags",
        "SYN,RST",
        "SYN",
        "-j",
        "TCPMSS",
        "--set-mss",
        fixed.as_str(),
    ];
    if ipt_check(tool, "mangle", &fixed_args, runner) {
        log.log(&format!(
            "mss {fam}: fixed rule for {fixed} already present ({tool})"
        ));
        return true;
    }
    if ipt_append(tool, "mangle", &fixed_args, runner, applied) {
        log.log(&format!(
            "mss {fam}: set to {fixed} on {iface} ({tool}; pmtu clamping unavailable)"
        ));
        return true;
    }

    log.log(&format!(
        "WARN: {tool} could not clamp the TCP MSS on {iface}; large segments may stall"
    ));
    false
}

/// Clamps TCP MSS on SYN packets arriving from `iface` using `--set-mss`,
/// pruning any stale inbound `--set-mss` rules from earlier starts.
#[allow(clippy::too_many_arguments)]
pub fn clamp_mss_in(
    tool: &str,
    fam: &str,
    iface: &str,
    tun_mtu: u32,
    overhead: u32,
    runner: &mut dyn CmdRunner,
    applied: &mut AppliedFirewall,
    log: &mut dyn LogSink,
) -> bool {
    if tool.is_empty() {
        return false;
    }
    let fixed = tun_mtu.saturating_sub(overhead).to_string();

    for tokens in ipt_list_chain(tool, "mangle", "FORWARD", runner) {
        if tokens.first().map(String::as_str) != Some("FORWARD")
            || tokens.get(1).map(String::as_str) != Some("-i")
            || tokens.get(2).map(String::as_str) != Some(iface)
        {
            continue;
        }
        let Some(w) = tokens
            .windows(4)
            .find(|w| w[0] == "-j" && w[1] == "TCPMSS" && w[2] == "--set-mss")
        else {
            continue;
        };
        let mss = w[3].as_str();
        if mss == fixed {
            continue;
        }
        if ipt_delete_tokens(tool, "mangle", &tokens, runner) {
            log.log(&format!(
                "mss {fam}: dropped the rule for {mss} on SYNs from {iface}, left by an earlier start ({tool})"
            ));
        } else {
            log.log(&format!(
                "WARN: {tool} could not drop the rule for {mss} on SYNs from {iface}"
            ));
        }
    }

    let fixed_args = [
        "FORWARD",
        "-i",
        iface,
        "-p",
        "tcp",
        "--tcp-flags",
        "SYN,RST",
        "SYN",
        "-j",
        "TCPMSS",
        "--set-mss",
        fixed.as_str(),
    ];
    if ipt_check(tool, "mangle", &fixed_args, runner) {
        log.log(&format!(
            "mss {fam}: fixed rule for {fixed} on SYNs from {iface} already present ({tool})"
        ));
        return true;
    }
    if ipt_append(tool, "mangle", &fixed_args, runner, applied) {
        log.log(&format!(
            "mss {fam}: set to {fixed} on SYNs from {iface} ({tool})"
        ));
        return true;
    }

    log.log(&format!(
        "WARN: {tool} could not clamp the TCP MSS of SYNs from {iface}; uploads may stall"
    ));
    false
}

/// Configures bidirectional TCP MSS clamping on `iface` for IPv4 (and IPv6 when
/// `have_v6` is true).
pub fn configure_mss(
    iface: &str,
    tun_mtu: u32,
    have_v6: bool,
    tools: &FirewallTools,
    runner: &mut dyn CmdRunner,
    applied: &mut AppliedFirewall,
    log: &mut dyn LogSink,
) {
    if let Some(tool) = tools.mangle4.as_deref() {
        clamp_mss_out(tool, "ipv4", iface, tun_mtu, 40, runner, applied, log);
        clamp_mss_in(tool, "ipv4", iface, tun_mtu, 40, runner, applied, log);
    } else {
        log.log(&format!(
            "WARN: no usable iptables mangle table; IPv4 TCP MSS will not be clamped on {iface}"
        ));
    }
    if have_v6 {
        if let Some(tool) = tools.mangle6.as_deref() {
            clamp_mss_out(tool, "ipv6", iface, tun_mtu, 60, runner, applied, log);
            clamp_mss_in(tool, "ipv6", iface, tun_mtu, 60, runner, applied, log);
        } else {
            log.log(&format!(
                "WARN: no usable ip6tables mangle table; IPv6 TCP MSS will not be clamped on {iface}"
            ));
        }
    }
}

/// Enables IPv4 forwarding (and IPv6 forwarding when `have_v6` and kernel IPv6
/// is enabled), recording only sysctls that were flipped from non-`"1"` to `"1"`.
pub fn enable_forwarding(
    have_v6: bool,
    proc_sys_ipv6: &Path,
    sysfs: &mut dyn SysFs,
    applied: &mut AppliedSysctls,
    log: &mut dyn LogSink,
) {
    let ip4_fwd = Path::new("/proc/sys/net/ipv4/ip_forward");
    let prior_v4 = sysfs.read_to_string(ip4_fwd).ok();
    if prior_v4.as_deref().map(str::trim) == Some("1") {
        log.log("ip_forward already enabled (1)");
    } else if sysfs.write(ip4_fwd, "1").is_ok() {
        if prior_v4.as_deref().map(str::trim) == Some("0") {
            applied.ipv4_forward_flipped = true;
        }
        log.log("ip_forward enabled (1)");
    } else {
        log.log("WARN: could not set net.ipv4.ip_forward (read-only /proc/sys? Pass --sysctl net.ipv4.ip_forward=1)");
    }

    if have_v6 && !ipv6_disabled_in_kernel(sysfs, proc_sys_ipv6) {
        let ip6_fwd = proc_sys_ipv6.join("conf/all/forwarding");
        let prior_v6 = sysfs.read_to_string(&ip6_fwd).ok();
        if prior_v6.as_deref().map(str::trim) == Some("1") {
            log.log("ipv6 forwarding already enabled (1)");
        } else if sysfs.write(&ip6_fwd, "1").is_ok() {
            if prior_v6.as_deref().map(str::trim) == Some("0") {
                applied.ipv6_forward_flipped = true;
            }
            log.log("ipv6 forwarding enabled (1)");
        } else {
            log.log("WARN: could not set net.ipv6.conf.all.forwarding (read-only /proc/sys? Pass --sysctl net.ipv6.conf.all.forwarding=1)");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container::cmd::{CmdOutput, MockRunner, MockSysFs};
    use crate::container::{AppliedState, VecLog};

    fn ok() -> CmdOutput {
        CmdOutput {
            status_code: 0,
            stdout: String::new(),
            stderr: String::new(),
        }
    }

    fn fail() -> CmdOutput {
        CmdOutput {
            status_code: 1,
            stdout: String::new(),
            stderr: String::new(),
        }
    }

    #[test]
    fn parse_iptables_rule_spec_handles_quotes_escapes_and_metachars() {
        let spec = r#"-A FORWARD -i awg0 -p tcp -m comment --comment "hello \"world\" * $(echo PWNED)" --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1360"#;
        let parsed = parse_iptables_rule_spec(spec).unwrap();
        assert_eq!(
            parsed,
            vec![
                "FORWARD",
                "-i",
                "awg0",
                "-p",
                "tcp",
                "-m",
                "comment",
                "--comment",
                r#"hello "world" * $(echo PWNED)"#,
                "--tcp-flags",
                "SYN,RST",
                "SYN",
                "-j",
                "TCPMSS",
                "--set-mss",
                "1360",
            ]
        );

        let backslash_spec = r#"-A POSTROUTING -o eth0 -m comment --comment "a\\b" -j MASQUERADE"#;
        assert_eq!(
            parse_iptables_rule_spec(backslash_spec).unwrap(),
            vec![
                "POSTROUTING",
                "-o",
                "eth0",
                "-m",
                "comment",
                "--comment",
                r"a\b",
                "-j",
                "MASQUERADE"
            ]
        );

        assert_eq!(parse_iptables_rule_spec("-P FORWARD ACCEPT"), None);
        assert_eq!(parse_iptables_rule_spec("-A "), None);
    }

    #[test]
    fn probe_firewall_tools_probes_nat_and_mangle_independently() {
        let mut runner = MockRunner::with_commands(&["iptables-legacy", "iptables", "ip6tables"]);
        runner.set_handler(|prog, args| {
            let ok_cmd = match (prog, args) {
                // iptables-legacy fails on nat, iptables also fails on nat,
                // while iptables-legacy succeeds on mangle!
                ("iptables-legacy", ["-t", "mangle", "-L", "FORWARD"]) => true,
                ("ip6tables", ["-t", "nat", "-L", "POSTROUTING"]) => true,
                ("ip6tables", ["-t", "mangle", "-L", "FORWARD"]) => true,
                _ => false,
            };
            Ok(if ok_cmd { ok() } else { fail() })
        });

        let tools = probe_firewall_tools(NatMode::Auto, true, &mut runner);
        assert_eq!(tools.nat4, None);
        assert_eq!(tools.mangle4.as_deref(), Some("iptables-legacy"));
        assert_eq!(tools.nat6.as_deref(), Some("ip6tables"));
        assert_eq!(tools.mangle6.as_deref(), Some("ip6tables"));

        // NatMode::Off skips nat probing completely while probing mangle.
        runner.calls.clear();
        let tools_off = probe_firewall_tools(NatMode::Off, false, &mut runner);
        assert_eq!(tools_off.nat4, None);
        assert_eq!(tools_off.mangle4.as_deref(), Some("iptables-legacy"));
        assert!(!runner.calls.iter().any(|(_, a)| a.contains(&"nat".into())));
    }

    #[test]
    fn client_nat_snat_pruning_masq_fallback_and_modes() {
        let tools = FirewallTools {
            nat4: Some("iptables".into()),
            nat6: Some("ip6tables".into()),
            mangle4: None,
            mangle6: None,
        };
        let addrs = vec!["10.8.0.2/24".into(), "fd00::2/64".into()];

        // 1. IPv4 SNAT + stale SNAT/MASQ pruning + IPv6 MASQ.
        let mut runner = MockRunner::new();
        runner.set_handler(|prog, args| match (prog, args) {
            ("iptables", ["-t", "nat", "-C", ..]) => Ok(fail()),
            ("iptables", ["-t", "nat", "-A", ..]) => Ok(ok()),
            ("iptables", ["-t", "nat", "-S", "POSTROUTING"]) => Ok(CmdOutput {
                status_code: 0,
                stdout: "\
-P POSTROUTING ACCEPT
-A POSTROUTING -o awg0 -j SNAT --to-source 10.9.0.2
-A POSTROUTING -o awg0 -j SNAT --to-source 10.8.0.2
-A POSTROUTING -o awg0 -j MASQUERADE
-A POSTROUTING -o docker0 -j MASQUERADE
"
                .into(),
                stderr: String::new(),
            }),
            ("ip6tables", ["-t", "nat", "-C", ..]) => Ok(fail()),
            _ => Ok(ok()),
        });
        let mut applied = AppliedFirewall::default();
        let mut log = VecLog::new();
        configure_client_nat(
            "awg0",
            &addrs,
            true,
            true,
            NatMode::On,
            &tools,
            &mut runner,
            &mut applied,
            &mut log,
        )
        .unwrap();

        assert_eq!(applied.owned_rules.len(), 2);
        assert!(runner.calls.iter().any(|(p, a)| {
            p == "iptables"
                && a == &vec![
                    "-t",
                    "nat",
                    "-D",
                    "POSTROUTING",
                    "-o",
                    "awg0",
                    "-j",
                    "SNAT",
                    "--to-source",
                    "10.9.0.2",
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
                    "awg0",
                    "-j",
                    "MASQUERADE",
                ]
        }));
        // Unrelated docker0 rule never deleted.
        assert!(!runner
            .calls
            .iter()
            .any(|(_, a)| a.contains(&"docker0".to_string())));

        // 2. IPv4 SNAT refused, MASQUERADE already present -> preserved without claiming ownership!
        let mut runner2 = MockRunner::new();
        runner2.set_handler(|_, args| match args {
            ["-t", "nat", "-C", "POSTROUTING", "-o", "awg0", "-j", "SNAT", ..] => Ok(fail()),
            ["-t", "nat", "-A", "POSTROUTING", "-o", "awg0", "-j", "SNAT", ..] => Ok(fail()),
            ["-t", "nat", "-C", "POSTROUTING", "-o", "awg0", "-j", "MASQUERADE"] => Ok(ok()),
            ["-t", "nat", "-S", "POSTROUTING"] => Ok(CmdOutput {
                status_code: 0,
                stdout: "-A POSTROUTING -o awg0 -j MASQUERADE\n".into(),
                stderr: String::new(),
            }),
            _ => Ok(ok()),
        });
        let mut applied2 = AppliedFirewall::default();
        let mut log2 = VecLog::new();
        configure_client_nat(
            "awg0",
            &addrs,
            true,
            false,
            NatMode::Auto,
            &tools,
            &mut runner2,
            &mut applied2,
            &mut log2,
        )
        .unwrap();
        assert!(applied2.owned_rules.is_empty());
        assert!(log2.contains("SNAT was refused"));

        // 3. IPv6 MASQUERADE refused -> SNAT fallback.
        let mut runner3 = MockRunner::new();
        runner3.set_handler(|prog, args| match (prog, args) {
            ("ip6tables", ["-t", "nat", "-C", "POSTROUTING", "-o", "awg0", "-j", "MASQUERADE"]) => {
                Ok(fail())
            }
            ("ip6tables", ["-t", "nat", "-A", "POSTROUTING", "-o", "awg0", "-j", "MASQUERADE"]) => {
                Ok(fail())
            }
            ("ip6tables", ["-t", "nat", "-C", "POSTROUTING", "-o", "awg0", "-j", "SNAT", ..]) => {
                Ok(fail())
            }
            _ => Ok(ok()),
        });
        let mut applied3 = AppliedFirewall::default();
        let mut log3 = VecLog::new();
        configure_client_nat(
            "awg0",
            &addrs,
            false,
            true,
            NatMode::On,
            &tools,
            &mut runner3,
            &mut applied3,
            &mut log3,
        )
        .unwrap();
        assert_eq!(applied3.owned_rules.len(), 1);
        assert!(log3.contains("nat6: SNAT to fd00::2 on awg0 enabled"));

        // 4. Missing tool: AWG_NAT=on fails, AWG_NAT=auto warns.
        let no_tools = FirewallTools::default();
        let mut runner4 = MockRunner::new();
        let mut applied4 = AppliedFirewall::default();
        let mut log4 = VecLog::new();
        let err = configure_client_nat(
            "awg0",
            &addrs,
            true,
            false,
            NatMode::On,
            &no_tools,
            &mut runner4,
            &mut applied4,
            &mut log4,
        )
        .unwrap_err();
        assert!(err.to_string().contains("(AWG_NAT=on)"));

        configure_client_nat(
            "awg0",
            &addrs,
            true,
            false,
            NatMode::Auto,
            &no_tools,
            &mut runner4,
            &mut applied4,
            &mut log4,
        )
        .unwrap();
        assert!(log4.contains("WARN: no usable iptables"));

        // 5. AWG_NAT=off skips NAT while keeping MSS.
        let mut log5 = VecLog::new();
        configure_nat(
            ContainerMode::Client,
            NatMode::Off,
            "awg0",
            &addrs,
            &UnderlayIfs { v4: None, v6: None },
            true,
            false,
            &tools,
            &mut runner4,
            &mut applied4,
            &mut log5,
        )
        .unwrap();
        assert!(log5.contains("nat: disabled (AWG_NAT=off)"));
    }

    #[test]
    fn server_nat_p3_53_tagging_stale_pruning_operator_preservation_and_fallback() {
        let tools = FirewallTools {
            nat4: Some("iptables".into()),
            nat6: None,
            mangle4: None,
            mangle6: None,
        };
        let tag = "amnezia-rs:server-nat:awg0";

        // 1. Egress moved from eth0 -> eth1: adds tagged eth1, prunes stale tagged eth0,
        //    leaves unrelated operator docker0 rule and other-iface tagged rule untouched.
        let mut runner = MockRunner::new();
        runner.set_handler(move |_, args| match args {
            ["-t", "nat", "-C", "POSTROUTING", "-o", "eth1", "-j", "MASQUERADE"] => Ok(fail()),
            ["-t", "nat", "-C", "POSTROUTING", "-o", "eth1", "-m", "comment", ..] => Ok(fail()),
            ["-t", "nat", "-A", "POSTROUTING", "-o", "eth1", "-m", "comment", ..] => Ok(ok()),
            ["-t", "nat", "-S", "POSTROUTING"] => Ok(CmdOutput {
                status_code: 0,
                stdout: format!(
                    "-P POSTROUTING ACCEPT\n\
                     -A POSTROUTING -o docker0 -j MASQUERADE\n\
                     -A POSTROUTING -o eth0 -m comment --comment \"{tag}\" -j MASQUERADE\n\
                     -A POSTROUTING -o eth2 -m comment --comment \"amnezia-rs:server-nat:awg1\" -j MASQUERADE\n\
                     -A POSTROUTING -o eth1 -m comment --comment \"{tag}\" -j MASQUERADE\n"
                ),
                stderr: String::new(),
            }),
            _ => Ok(ok()),
        });
        let mut applied = AppliedFirewall::default();
        let mut log = VecLog::new();
        configure_server_nat(
            "awg0",
            &UnderlayIfs {
                v4: Some("eth1".into()),
                v6: None,
            },
            true,
            false,
            NatMode::On,
            &tools,
            &mut runner,
            &mut applied,
            &mut log,
        )
        .unwrap();

        assert_eq!(applied.owned_rules.len(), 1);
        assert_eq!(
            applied.owned_rules[0].args,
            vec![
                "POSTROUTING",
                "-o",
                "eth1",
                "-m",
                "comment",
                "--comment",
                tag,
                "-j",
                "MASQUERADE",
            ]
        );
        assert!(runner.calls.iter().any(|(_, a)| {
            a == &vec![
                "-t",
                "nat",
                "-D",
                "POSTROUTING",
                "-o",
                "eth0",
                "-m",
                "comment",
                "--comment",
                tag,
                "-j",
                "MASQUERADE",
            ]
        }));
        assert!(!runner
            .calls
            .iter()
            .any(|(_, a)| a.contains(&"docker0".to_string()) || a.contains(&"eth2".to_string())));

        // 2. Pre-existing untagged operator rule on current egress -> preserved WITHOUT ownership.
        let mut runner2 = MockRunner::new();
        runner2.set_handler(|_, args| match args {
            ["-t", "nat", "-C", "POSTROUTING", "-o", "eth1", "-j", "MASQUERADE"] => Ok(ok()),
            ["-t", "nat", "-S", "POSTROUTING"] => Ok(ok()),
            _ => Ok(ok()),
        });
        let mut applied2 = AppliedFirewall::default();
        let mut log2 = VecLog::new();
        configure_server_nat(
            "awg0",
            &UnderlayIfs {
                v4: Some("eth1".into()),
                v6: None,
            },
            true,
            false,
            NatMode::On,
            &tools,
            &mut runner2,
            &mut applied2,
            &mut log2,
        )
        .unwrap();
        assert!(applied2.owned_rules.is_empty());
        assert!(log2.contains("masquerade on egress eth1 already present"));

        // 3. xt_comment refused -> automatic fallback to untagged MASQUERADE (owned).
        let mut runner3 = MockRunner::new();
        runner3.set_handler(|_, args| match args {
            ["-t", "nat", "-C", ..] => Ok(fail()),
            ["-t", "nat", "-A", "POSTROUTING", "-o", "eth1", "-m", "comment", ..] => Ok(fail()),
            ["-t", "nat", "-A", "POSTROUTING", "-o", "eth1", "-j", "MASQUERADE"] => Ok(ok()),
            ["-t", "nat", "-S", "POSTROUTING"] => Ok(ok()),
            _ => Ok(ok()),
        });
        let mut applied3 = AppliedFirewall::default();
        let mut log3 = VecLog::new();
        configure_server_nat(
            "awg0",
            &UnderlayIfs {
                v4: Some("eth1".into()),
                v6: None,
            },
            true,
            false,
            NatMode::On,
            &tools,
            &mut runner3,
            &mut applied3,
            &mut log3,
        )
        .unwrap();
        assert_eq!(applied3.owned_rules.len(), 1);
        assert_eq!(
            applied3.owned_rules[0].args,
            vec!["POSTROUTING", "-o", "eth1", "-j", "MASQUERADE"]
        );
    }

    #[test]
    fn mss_bidirectional_pmtu_and_fixed_fallback_with_stale_pruning() {
        // Outbound pmtu + stale outbound --set-mss pruning; inbound --set-mss + stale pruning.
        let mut runner = MockRunner::new();
        runner.set_handler(|_, args| match args {
            ["-t", "mangle", "-C", ..] => Ok(fail()),
            ["-t", "mangle", "-A", ..] => Ok(ok()),
            ["-t", "mangle", "-S", "FORWARD"] => Ok(CmdOutput {
                status_code: 0,
                stdout: "\
-A FORWARD -o awg0 -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1200
-A FORWARD -i awg0 -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1360
-A FORWARD -i awg0 -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1240
-A FORWARD -o awg01 -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1000
"
                .into(),
                stderr: String::new(),
            }),
            _ => Ok(ok()),
        });
        let tools = FirewallTools {
            nat4: None,
            nat6: None,
            mangle4: Some("iptables".into()),
            mangle6: None,
        };
        let mut applied = AppliedFirewall::default();
        let mut log = VecLog::new();
        configure_mss(
            "awg0",
            1280,
            false,
            &tools,
            &mut runner,
            &mut applied,
            &mut log,
        );

        assert_eq!(applied.owned_rules.len(), 2);
        assert!(runner.calls.iter().any(|(_, a)| {
            a == &vec![
                "-t",
                "mangle",
                "-D",
                "FORWARD",
                "-o",
                "awg0",
                "-p",
                "tcp",
                "-m",
                "tcp",
                "--tcp-flags",
                "SYN,RST",
                "SYN",
                "-j",
                "TCPMSS",
                "--set-mss",
                "1200",
            ]
        }));
        assert!(runner.calls.iter().any(|(_, a)| {
            a == &vec![
                "-t",
                "mangle",
                "-D",
                "FORWARD",
                "-i",
                "awg0",
                "-p",
                "tcp",
                "-m",
                "tcp",
                "--tcp-flags",
                "SYN,RST",
                "SYN",
                "-j",
                "TCPMSS",
                "--set-mss",
                "1360",
            ]
        }));
        assert!(!runner
            .calls
            .iter()
            .any(|(_, a)| a.contains(&"awg01".to_string())));

        // Fallback when pmtu is refused: prunes 1360, keeps 1240.
        let mut runner2 = MockRunner::new();
        runner2.set_handler(|_, args| {
            if args.contains(&"--clamp-mss-to-pmtu") {
                return Ok(fail());
            }
            match args {
                ["-t", "mangle", "-C", ..] => Ok(fail()),
                ["-t", "mangle", "-S", "FORWARD"] => Ok(CmdOutput {
                    status_code: 0,
                    stdout: "\
-A FORWARD -o awg0 -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1360
-A FORWARD -o awg0 -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1240
"
                    .into(),
                    stderr: String::new(),
                }),
                _ => Ok(ok()),
            }
        });
        let mut applied2 = AppliedFirewall::default();
        let mut log2 = VecLog::new();
        assert!(clamp_mss_out(
            "iptables",
            "ipv4",
            "awg0",
            1280,
            40,
            &mut runner2,
            &mut applied2,
            &mut log2
        ));
        assert!(log2.contains("pmtu clamping unavailable"));
        assert!(runner2.calls.iter().any(|(_, a)| {
            a == &vec![
                "-t",
                "mangle",
                "-D",
                "FORWARD",
                "-o",
                "awg0",
                "-p",
                "tcp",
                "-m",
                "tcp",
                "--tcp-flags",
                "SYN,RST",
                "SYN",
                "-j",
                "TCPMSS",
                "--set-mss",
                "1360",
            ]
        }));
        assert!(!runner2.calls.iter().any(|(_, a)| {
            a.first().map(String::as_str) == Some("-t")
                && a.get(2).map(String::as_str) == Some("-D")
                && a.last().map(String::as_str) == Some("1240")
        }));
    }

    #[test]
    fn enable_forwarding_and_sysctls_teardown_ownership() {
        let proc6 = Path::new("/proc/sys/net/ipv6");

        // 1. Pre-existing v4=1, v6=0 -> only v6 flipped and later reverted.
        let mut sysfs = MockSysFs::new();
        sysfs.add_file("/proc/sys/net/ipv4/ip_forward", "1\n");
        sysfs.add_file("/proc/sys/net/ipv6/conf/all/disable_ipv6", "0\n");
        sysfs.add_file("/proc/sys/net/ipv6/conf/all/forwarding", "0\n");
        let mut sysctls = AppliedSysctls::new(proc6.to_path_buf());
        let mut log = VecLog::new();
        enable_forwarding(true, proc6, &mut sysfs, &mut sysctls, &mut log);

        assert!(!sysctls.ipv4_forward_flipped);
        assert!(sysctls.ipv6_forward_flipped);
        assert_eq!(
            sysfs
                .get_file("/proc/sys/net/ipv6/conf/all/forwarding")
                .unwrap(),
            "1"
        );

        sysctls.teardown(&mut sysfs, &mut log);
        assert_eq!(
            sysfs
                .get_file("/proc/sys/net/ipv4/ip_forward")
                .unwrap()
                .trim(),
            "1"
        );
        assert_eq!(
            sysfs
                .get_file("/proc/sys/net/ipv6/conf/all/forwarding")
                .unwrap(),
            "0"
        );
        assert!(!sysctls.ipv6_forward_flipped);

        // 2. Read-only /proc/sys warns gracefully without failing.
        let mut ro_fs = MockSysFs::new();
        ro_fs.add_file("/proc/sys/net/ipv4/ip_forward", "0\n");
        ro_fs.add_file("/proc/sys/net/ipv6/conf/all/disable_ipv6", "0\n");
        ro_fs.add_file("/proc/sys/net/ipv6/conf/all/forwarding", "0\n");
        ro_fs.mark_read_only("/proc/sys");
        let mut ro_sysctls = AppliedSysctls::new(proc6.to_path_buf());
        let mut ro_log = VecLog::new();
        enable_forwarding(true, proc6, &mut ro_fs, &mut ro_sysctls, &mut ro_log);
        assert!(!ro_sysctls.ipv4_forward_flipped);
        assert!(!ro_sysctls.ipv6_forward_flipped);
        assert!(ro_log.contains("read-only /proc/sys?"));
    }

    #[test]
    fn applied_state_teardown_cleanly_reverts_only_owned_state() {
        use crate::container::route::{IpFamily, OwnedRoute};

        let proc6 = PathBuf::from("/proc/sys/net/ipv6");
        let mut sysfs = MockSysFs::new();
        sysfs.add_file("/proc/sys/net/ipv4/ip_forward", "0\n");
        sysfs.add_file("/proc/sys/net/ipv6/conf/all/disable_ipv6", "0\n");
        sysfs.add_file("/proc/sys/net/ipv6/conf/all/forwarding", "1\n");

        let mut state = AppliedState::new(proc6.clone());
        let mut log = VecLog::new();
        enable_forwarding(true, &proc6, &mut sysfs, &mut state.sysctls, &mut log);
        assert!(state.sysctls.ipv4_forward_flipped);
        assert!(!state.sysctls.ipv6_forward_flipped);

        // Record two firewall rules (one NAT, one MSS).
        state.firewall.record(
            "iptables",
            "nat",
            vec![
                "POSTROUTING".into(),
                "-o".into(),
                "awg0".into(),
                "-j".into(),
                "MASQUERADE".into(),
            ],
        );
        state.firewall.record(
            "iptables",
            "mangle",
            vec![
                "FORWARD".into(),
                "-o".into(),
                "awg0".into(),
                "-p".into(),
                "tcp".into(),
                "-j".into(),
                "TCPMSS".into(),
                "--clamp-mss-to-pmtu".into(),
            ],
        );

        // Record one pin and two tunnel routes, with guard armed.
        state.routes.owned_pins.push(OwnedRoute {
            family: IpFamily::V4,
            args: vec![
                "198.51.100.7/32".into(),
                "via".into(),
                "10.0.0.1".into(),
                "dev".into(),
                "eth0".into(),
            ],
        });
        state.routes.owned_tunnel_routes.push(OwnedRoute {
            family: IpFamily::V4,
            args: vec!["0.0.0.0/0".into(), "dev".into(), "awg0".into()],
        });
        state.routes.guard_v4_armed = true;

        let mut runner = MockRunner::new();
        // Simulate first rule delete failing, second succeeding (partial failure).
        runner.push_fail(1, "No chain/target/match by that name");
        state.teardown(&mut runner, &mut sysfs, true, &mut log);

        // Sysctl: v4 reverted to 0, pre-existing v6=1 untouched.
        assert_eq!(
            sysfs.get_file("/proc/sys/net/ipv4/ip_forward").unwrap(),
            "0"
        );
        assert_eq!(
            sysfs
                .get_file("/proc/sys/net/ipv6/conf/all/forwarding")
                .unwrap()
                .trim(),
            "1"
        );
        // Firewall rules deleted in reverse order; failure logged as WARN.
        assert!(log.contains("WARN: iptables -t mangle -D"));
        assert!(state.firewall.owned_rules.is_empty());
        assert_eq!(
            runner.calls,
            vec![
                (
                    "iptables".into(),
                    vec![
                        "-t".into(),
                        "mangle".into(),
                        "-D".into(),
                        "FORWARD".into(),
                        "-o".into(),
                        "awg0".into(),
                        "-p".into(),
                        "tcp".into(),
                        "-j".into(),
                        "TCPMSS".into(),
                        "--clamp-mss-to-pmtu".into(),
                    ]
                ),
                (
                    "iptables".into(),
                    vec![
                        "-t".into(),
                        "nat".into(),
                        "-D".into(),
                        "POSTROUTING".into(),
                        "-o".into(),
                        "awg0".into(),
                        "-j".into(),
                        "MASQUERADE".into(),
                    ]
                ),
                (
                    "ip".into(),
                    vec![
                        "route".into(),
                        "del".into(),
                        "0.0.0.0/0".into(),
                        "dev".into(),
                        "awg0".into(),
                    ]
                ),
            ]
        );
        // Preserved pins when preserve_full_tunnel_guards == true.
        assert_eq!(state.routes.owned_pins.len(), 1);
        assert!(state.routes.guard_v4_armed);

        // Now teardown with preserve_full_tunnel_guards == false removes remaining owned pin.
        runner.calls.clear();
        state.teardown(&mut runner, &mut sysfs, false, &mut log);
        assert_eq!(
            runner.calls,
            vec![(
                "ip".into(),
                vec![
                    "route".into(),
                    "del".into(),
                    "198.51.100.7/32".into(),
                    "via".into(),
                    "10.0.0.1".into(),
                    "dev".into(),
                    "eth0".into(),
                ]
            )]
        );
        assert!(state.routes.owned_pins.is_empty());
    }
}
