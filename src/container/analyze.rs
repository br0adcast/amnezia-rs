//! Single-parse UAPI configuration analysis through [`ConfigFile::parse`] and
//! a staging [`Device`], CIDR cover coalescing, and endpoint-overlap checks.

use std::collections::BTreeMap;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU32;

use crate::config::{ConfigError, ConfigFile, MTU_PREFIX};
use crate::conn::Endpoint;
use crate::container::env::ContainerMode;
use crate::container::profile::{ProfileSource, SelectedProfile};
use crate::container::{AnalyzedError, ContainerError, FullTunnelIntent};
use crate::crypto::PublicKey;
use crate::device::allowedips::IpPrefix;
use crate::device::device::{Device, Logger};
use crate::util::ZeroizeGuard;

/// Parsed IPv6 endpoint host with optional non-zero scope id (`ifindex`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ipv6Endpoint {
    pub addr: Ipv6Addr,
    pub scope_id: Option<NonZeroU32>,
}

impl fmt::Display for Ipv6Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.scope_id {
            Some(id) => write!(f, "{}%{}", self.addr, id),
            None => write!(f, "{}", self.addr),
        }
    }
}

/// Normalized active peer endpoint host (IPv4-mapped IPv6 addresses are
/// unmapped to IPv4 by [`Endpoint`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EndpointHost {
    V4(Ipv4Addr),
    V6(Ipv6Endpoint),
}

impl fmt::Display for EndpointHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EndpointHost::V4(addr) => write!(f, "{addr}"),
            EndpointHost::V6(ep) => write!(f, "{ep}"),
        }
    }
}

/// Obfuscation parameters relevant to container MTU calculation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectiveAwgParams {
    pub s1: u32,
    pub s2: u32,
    pub s3: u32,
    pub s4: u32,
    pub content_padding_max: u32,
    pub random_trailers: bool,
}

/// Active peer extracted from the staging [`Device`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectivePeer {
    pub public_key: PublicKey,
    pub endpoint: Option<EndpointHost>,
    pub allowed_ips: Vec<IpPrefix>,
}

/// An exact `/32` or `/128` `allowed_ip` matching an active peer's endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExactEndpointConflict {
    pub prefix: IpPrefix,
    pub endpoint: EndpointHost,
}

/// Canonical startup-only analysis of an effective UAPI configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveConfig {
    pub params: EffectiveAwgParams,
    pub peers: Vec<EffectivePeer>,
    pub allowed_ips: Vec<IpPrefix>,
    pub full_v4: bool,
    pub full_v6: bool,
    pub defcover: Vec<IpPrefix>,
    pub endpoints_v4: Vec<Ipv4Addr>,
    pub endpoints_v6: Vec<Ipv6Endpoint>,
    pub pin_eps_v4: Vec<Ipv4Addr>,
    pub pin_eps_v6: Vec<Ipv6Endpoint>,
    pub pin_eps_nondef_v4: Vec<Ipv4Addr>,
    pub pin_eps_nondef_v6: Vec<Ipv6Endpoint>,
    pub exact_ep_conflict: Option<ExactEndpointConflict>,
    pub client_full_tunnel: bool,
}

/// Profile selected, parsed, and validated for container startup.
#[derive(Debug)]
pub struct AnalyzedProfile {
    pub source: ProfileSource,
    pub source_label: String,
    pub config: ConfigFile,
    pub effective: EffectiveConfig,
    pub addresses: Vec<String>,
    pub tunnel_v6: bool,
}

impl EffectiveConfig {
    /// Builds [`EffectiveConfig`] from the committed state of a staging [`Device`].
    pub fn from_device(device: &Device, mode: ContainerMode) -> Self {
        let p = device.params();
        let params = EffectiveAwgParams {
            s1: p.s1,
            s2: p.s2,
            s3: p.s3,
            s4: p.s4,
            content_padding_max: p
                .content_padding_addition
                .lo()
                .max(p.content_padding_addition.hi()),
            random_trailers: p.random_trailers,
        };

        let mut peers = Vec::new();
        let mut allowed_ips = Vec::new();
        let mut endpoints_v4 = Vec::new();
        let mut endpoints_v6 = Vec::new();

        for (key, peer) in device.ipc_peers() {
            let endpoint = peer
                .endpoint()
                .map(|ep| endpoint_host_from_socket_addr(ep.to_socket_addr()));
            match endpoint {
                Some(EndpointHost::V4(v4)) => endpoints_v4.push(v4),
                Some(EndpointHost::V6(v6)) => endpoints_v6.push(v6),
                None => {}
            }
            let mut peer_allowed = device.ipc_allowed_ips_for(key);
            peer_allowed.sort_by(cmp_prefix);
            peer_allowed.dedup();
            allowed_ips.extend_from_slice(&peer_allowed);
            peers.push(EffectivePeer {
                public_key: *key,
                endpoint,
                allowed_ips: peer_allowed,
            });
        }

        peers.sort_by(|a, b| a.public_key.as_bytes().cmp(b.public_key.as_bytes()));
        allowed_ips.sort_by(cmp_prefix);
        allowed_ips.dedup();
        endpoints_v4.sort();
        endpoints_v4.dedup();
        endpoints_v6.sort();
        endpoints_v6.dedup();

        let (full_v4, defcover_v4) = analyze_family_cover(&allowed_ips, false);
        let (full_v6, defcover_v6) = analyze_family_cover(&allowed_ips, true);
        let mut defcover = defcover_v4;
        defcover.extend(defcover_v6);
        defcover.sort_by(cmp_prefix);
        defcover.dedup();

        let mut pin_eps_v4 = Vec::new();
        let mut pin_eps_nondef_v4 = Vec::new();
        let mut exact_ep_conflict = None;

        for &ep in &endpoints_v4 {
            let mut need_pin = false;
            let mut need_pin_nondef = false;
            for &pfx in &allowed_ips {
                if !prefix_contains_v4(pfx, ep) {
                    continue;
                }
                if pfx.cidr() == 32 {
                    if exact_ep_conflict.is_none() {
                        exact_ep_conflict = Some(ExactEndpointConflict {
                            prefix: pfx,
                            endpoint: EndpointHost::V4(ep),
                        });
                    }
                } else {
                    need_pin = true;
                    if !contains_prefix(&defcover, pfx) {
                        need_pin_nondef = true;
                    }
                }
            }
            if need_pin {
                pin_eps_v4.push(ep);
            }
            if need_pin_nondef {
                pin_eps_nondef_v4.push(ep);
            }
        }

        let mut pin_eps_v6 = Vec::new();
        let mut pin_eps_nondef_v6 = Vec::new();
        for &ep in &endpoints_v6 {
            let mut need_pin = false;
            let mut need_pin_nondef = false;
            for &pfx in &allowed_ips {
                if !prefix_contains_v6(pfx, ep.addr) {
                    continue;
                }
                if pfx.cidr() == 128 {
                    if exact_ep_conflict.is_none() {
                        exact_ep_conflict = Some(ExactEndpointConflict {
                            prefix: pfx,
                            endpoint: EndpointHost::V6(ep),
                        });
                    }
                } else {
                    need_pin = true;
                    if !contains_prefix(&defcover, pfx) {
                        need_pin_nondef = true;
                    }
                }
            }
            if need_pin {
                pin_eps_v6.push(ep);
            }
            if need_pin_nondef {
                pin_eps_nondef_v6.push(ep);
            }
        }

        let client_full_tunnel = mode == ContainerMode::Client && (full_v4 || full_v6);

        EffectiveConfig {
            params,
            peers,
            allowed_ips,
            full_v4,
            full_v6,
            defcover,
            endpoints_v4,
            endpoints_v6,
            pin_eps_v4,
            pin_eps_v6,
            pin_eps_nondef_v4,
            pin_eps_nondef_v6,
            exact_ep_conflict,
            client_full_tunnel,
        }
    }

    /// Assigning an address also installs a connected route, independently
    /// of AllowedIPs. Protect its covered endpoints in both modes without
    /// changing the peer routes or the default-cover analysis.
    fn account_for_addresses(&mut self, addresses: &[String]) -> Result<(), ContainerError> {
        let mut connected = Vec::new();
        for address in addresses {
            let (ip, len) = crate::convert::parse_tunnel_address(address).ok_or_else(|| {
                ContainerError::InvalidConfig("invalid tunnel address or prefix length".into())
            })?;
            let local_endpoint = match ip {
                std::net::IpAddr::V4(v4) => self.endpoints_v4.binary_search(&v4).is_ok(),
                std::net::IpAddr::V6(v6) => self
                    .endpoints_v6
                    .binary_search_by_key(&v6, |ep| ep.addr)
                    .is_ok(),
            };
            // A local-table entry wins even against a more specific main-table pin.
            if local_endpoint {
                return Err(ContainerError::Route(format!(
                    "tunnel address {ip} matches active peer endpoint"
                )));
            }
            connected.push(IpPrefix::from_addr(ip, len));
        }
        for &ep in &self.endpoints_v4 {
            if connected.iter().any(|&p| prefix_contains_v4(p, ep)) {
                self.pin_eps_v4.push(ep);
                self.pin_eps_nondef_v4.push(ep);
            }
        }
        for &ep in &self.endpoints_v6 {
            if connected.iter().any(|&p| prefix_contains_v6(p, ep.addr)) {
                self.pin_eps_v6.push(ep);
                self.pin_eps_nondef_v6.push(ep);
            }
        }
        for pins in [&mut self.pin_eps_v4, &mut self.pin_eps_nondef_v4] {
            pins.sort_unstable();
            pins.dedup();
        }
        for pins in [&mut self.pin_eps_v6, &mut self.pin_eps_nondef_v6] {
            pins.sort_unstable();
            pins.dedup();
        }
        Ok(())
    }

    pub fn full_tunnel_intent(&self) -> FullTunnelIntent {
        FullTunnelIntent {
            full_v4: self.full_v4,
            full_v6: self.full_v6,
        }
    }

    /// Outer IP + UDP header overhead in bytes (`28` when all active endpoints
    /// are IPv4 and at least one exists; `48` otherwise).
    pub fn outer_headers(&self) -> u32 {
        if !self.endpoints_v4.is_empty() && self.endpoints_v6.is_empty() {
            28
        } else {
            48
        }
    }

    /// Returns `true` if `prefix` is a literal default or part of a
    /// default-covering split set.
    pub fn is_defcover(&self, prefix: IpPrefix) -> bool {
        contains_prefix(&self.defcover, prefix)
    }

    /// Validates mode-specific routing invariants (endpoint-loop conflicts and
    /// full-tunnel endpoint presence).
    pub fn validate_for_mode(
        &self,
        mode: ContainerMode,
        iface: &str,
    ) -> Result<(), ContainerError> {
        if let Some(conflict) = self.exact_ep_conflict {
            return Err(ContainerError::ExactEndpointConflict {
                prefix: format_prefix(conflict.prefix),
                endpoint: conflict.endpoint.to_string(),
                iface: iface.to_string(),
            });
        }
        if mode == ContainerMode::Client
            && (self.full_v4 || self.full_v6)
            && self.endpoints_v4.is_empty()
            && self.endpoints_v6.is_empty()
        {
            return Err(ContainerError::MissingFullTunnelEndpoint);
        }
        Ok(())
    }
}

fn endpoint_host_from_socket_addr(addr: SocketAddr) -> EndpointHost {
    match addr {
        SocketAddr::V4(v4) => EndpointHost::V4(*v4.ip()),
        SocketAddr::V6(v6) => EndpointHost::V6(Ipv6Endpoint {
            addr: *v6.ip(),
            scope_id: NonZeroU32::new(v6.scope_id()),
        }),
    }
}

fn cmp_prefix(a: &IpPrefix, b: &IpPrefix) -> std::cmp::Ordering {
    match (a, b) {
        (IpPrefix::V4(aa, ac), IpPrefix::V4(ba, bc)) => aa.cmp(ba).then_with(|| ac.cmp(bc)),
        (IpPrefix::V4(_, _), IpPrefix::V6(_, _)) => std::cmp::Ordering::Less,
        (IpPrefix::V6(_, _), IpPrefix::V4(_, _)) => std::cmp::Ordering::Greater,
        (IpPrefix::V6(aa, ac), IpPrefix::V6(ba, bc)) => aa.cmp(ba).then_with(|| ac.cmp(bc)),
    }
}

fn contains_prefix(sorted_or_slice: &[IpPrefix], target: IpPrefix) -> bool {
    sorted_or_slice.contains(&target)
}

/// Formats `prefix` as `addr/cidr`.
pub fn format_prefix(prefix: IpPrefix) -> String {
    format!("{}/{}", prefix.addr(), prefix.cidr())
}

/// Returns the 1-based line number of the first CR that is not paired with LF.
pub fn find_bare_cr_line(text: &str) -> Option<usize> {
    text.lines()
        .position(|line| line.contains('\r'))
        .map(|idx| idx + 1)
}

fn mask_msb_128(val: u128, len: u8) -> u128 {
    if len == 0 {
        0
    } else if len >= 128 {
        val
    } else {
        val & (!0u128 << (128 - len))
    }
}

fn prefix_to_msb_128(prefix: IpPrefix, ipv6: bool) -> Option<(IpPrefix, u128, u8)> {
    match (prefix, ipv6) {
        (IpPrefix::V4(addr, cidr), false) => {
            let bits = mask_msb_128((u32::from(addr) as u128) << 96, cidr);
            Some((prefix, bits, cidr))
        }
        (IpPrefix::V6(addr, cidr), true) => {
            let bits = mask_msb_128(u128::from(addr), cidr);
            Some((prefix, bits, cidr))
        }
        _ => None,
    }
}

/// Analyzes full-space coverage for IPv4 (`ipv6 == false`) or IPv6
/// (`ipv6 == true`) and returns `(full, defcover)` where `defcover` contains all
/// literal `/0` prefixes and all non-overlapping or nested split-default cover
/// sets in canonical sorted order.
pub fn analyze_family_cover(prefixes: &[IpPrefix], ipv6: bool) -> (bool, Vec<IpPrefix>) {
    let mut family: Vec<(IpPrefix, u128, u8)> = prefixes
        .iter()
        .filter_map(|&p| prefix_to_msb_128(p, ipv6))
        .collect();
    family.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.2.cmp(&b.2)));
    family.dedup_by(|a, b| a.1 == b.1 && a.2 == b.2);

    let mut full = false;
    let mut defcover = Vec::new();
    for &(pfx, _, len) in &family {
        if len == 0 {
            full = true;
            defcover.push(pfx);
        }
    }

    loop {
        let remaining: Vec<(IpPrefix, u128, u8)> = family
            .iter()
            .copied()
            .filter(|&(pfx, _, len)| len > 0 && !contains_prefix(&defcover, pfx))
            .collect();
        if remaining.is_empty() {
            break;
        }

        // Prune strict sub-prefixes already covered by a shorter remaining prefix.
        let mut map: BTreeMap<(u8, u128), Vec<IpPrefix>> = BTreeMap::new();
        for &(pfx, bits, len) in &remaining {
            let covered = remaining.iter().any(|&(_, other_bits, other_len)| {
                other_len < len && mask_msb_128(bits, other_len) == other_bits
            });
            if !covered {
                map.insert((len, bits), vec![pfx]);
            }
        }

        // Coalesce sibling pairs bottom-up from deepest `len` to root `(0, 0)`.
        let mut root_leaves = None;
        while let Some(((len, bits), mut leaves)) = map.pop_last() {
            if len == 0 {
                root_leaves = Some(leaves);
                break;
            }
            let bit_mask = 1u128 << (128 - len);
            if (bits & bit_mask) != 0 {
                let left_bits = bits & !bit_mask;
                if let Some(mut sib_leaves) = map.remove(&(len, left_bits)) {
                    sib_leaves.append(&mut leaves);
                    map.insert((len - 1, left_bits), sib_leaves);
                }
            }
        }

        if let Some(leaves) = root_leaves {
            full = true;
            defcover.extend(leaves);
        } else {
            break;
        }
    }

    defcover.sort_by(cmp_prefix);
    defcover.dedup();
    (full, defcover)
}

/// Returns `true` iff `prefix` is IPv4 and contains `addr`.
pub fn prefix_contains_v4(prefix: IpPrefix, addr: Ipv4Addr) -> bool {
    match prefix {
        IpPrefix::V4(net, cidr) => {
            if cidr == 0 {
                true
            } else if cidr >= 32 {
                net == addr
            } else {
                let mask = !0u32 << (32 - cidr);
                (u32::from(net) & mask) == (u32::from(addr) & mask)
            }
        }
        IpPrefix::V6(_, _) => false,
    }
}

/// Returns `true` iff `prefix` is IPv6 and contains `addr`.
pub fn prefix_contains_v6(prefix: IpPrefix, addr: Ipv6Addr) -> bool {
    match prefix {
        IpPrefix::V6(net, cidr) => {
            if cidr == 0 {
                true
            } else if cidr >= 128 {
                net == addr
            } else {
                let mask = !0u128 << (128 - cidr);
                (u128::from(net) & mask) == (u128::from(addr) & mask)
            }
        }
        IpPrefix::V4(_, _) => false,
    }
}

/// Best-effort full-tunnel intent detection when `ConfigFile::parse` (due to
/// `mtu=`) or `Device::ipc_set` (e.g. due to non-numeric `endpoint=`) fails in
/// client mode: strips `mtu=` and unparseable `endpoint=` lines and runs the
/// same [`Device::ipc_set`] parser.
fn detect_full_tunnel_intent_on_error(text: &str) -> FullTunnelIntent {
    let mut filtered = ZeroizeGuard::new(String::new());
    for line in text.lines() {
        if line.is_empty() {
            break;
        }
        if line.starts_with(MTU_PREFIX) {
            continue;
        }
        if let Some(ep) = line.strip_prefix("endpoint=") {
            if Endpoint::parse_numeric(ep).is_err() {
                continue;
            }
        }
        filtered.push_str(line);
        filtered.push('\n');
    }
    let mut device = Device::new(None, None, Logger::new());
    if device.ipc_set(&filtered).is_err() {
        return FullTunnelIntent::default();
    }
    let mut all_prefixes = Vec::new();
    for (key, _) in device.ipc_peers() {
        all_prefixes.extend(device.ipc_allowed_ips_for(key));
    }
    FullTunnelIntent {
        full_v4: analyze_family_cover(&all_prefixes, false).0,
        full_v6: analyze_family_cover(&all_prefixes, true).0,
    }
}

/// Parses and applies UAPI configuration text in a single pass through
/// [`ConfigFile::parse`] and a staging [`Device`].
pub fn analyze_config_text(
    text: &str,
    source_label: &str,
    mode: ContainerMode,
) -> Result<(ConfigFile, EffectiveConfig), AnalyzedError> {
    if let Some(line_no) = find_bare_cr_line(text) {
        return Err(AnalyzedError {
            error: ContainerError::Uapi(format!(
                "{source_label} contains bare CR at line {line_no}; only LF or CRLF line endings are supported"
            )),
            full_tunnel_intent: FullTunnelIntent::default(),
        });
    }

    match ConfigFile::parse(text) {
        Ok(cfg) => {
            let mut device = Device::new(None, None, Logger::new());
            match cfg.apply(&mut device) {
                Ok(()) => {
                    let effective = EffectiveConfig::from_device(&device, mode);
                    Ok((cfg, effective))
                }
                Err(err) => {
                    let full_tunnel_intent = if mode == ContainerMode::Client {
                        detect_full_tunnel_intent_on_error(text)
                    } else {
                        FullTunnelIntent::default()
                    };
                    Err(AnalyzedError {
                        error: ContainerError::Uapi(format!("{source_label}: {err}")),
                        full_tunnel_intent,
                    })
                }
            }
        }
        Err(ConfigError::Mtu(reason)) => {
            let mut lines = text.lines();
            let first_line = lines.next().unwrap_or("");
            let first_bad = first_line
                .strip_prefix(MTU_PREFIX)
                .is_some_and(|val| crate::config::parse_mtu(val).is_err());
            let late_line = lines.find(|l| l.starts_with(MTU_PREFIX));
            let msg = if first_bad {
                format!("{source_label} starts with {first_line}, which is not an MTU: {reason}")
            } else if let Some(late) = late_line {
                format!(
                    "{late} is not the first line of {source_label}; the daemon takes a mtu= line only there"
                )
            } else {
                format!("{source_label}: invalid mtu= line: {reason}")
            };
            let full_tunnel_intent = if mode == ContainerMode::Client {
                detect_full_tunnel_intent_on_error(text)
            } else {
                FullTunnelIntent::default()
            };
            Err(AnalyzedError {
                error: ContainerError::InvalidMtu(msg),
                full_tunnel_intent,
            })
        }
        Err(other) => Err(AnalyzedError {
            error: ContainerError::Uapi(format!("{source_label}: {other}")),
            full_tunnel_intent: FullTunnelIntent::default(),
        }),
    }
}

/// Analyzes a [`SelectedProfile`] and validates mode-specific container
/// invariants. Consumes `selected.raw_text` (volatile-zeroed on drop).
pub fn analyze_profile(
    selected: SelectedProfile,
    mode: ContainerMode,
    iface: &str,
) -> Result<AnalyzedProfile, AnalyzedError> {
    let (config, mut effective) =
        analyze_config_text(&selected.raw_text, &selected.source_label, mode)?;
    if let Err(error) = effective
        .validate_for_mode(mode, iface)
        .and_then(|()| effective.account_for_addresses(&selected.addresses))
    {
        return Err(AnalyzedError {
            error,
            full_tunnel_intent: effective.full_tunnel_intent(),
        });
    }
    Ok(AnalyzedProfile {
        source: selected.source,
        source_label: selected.source_label,
        config,
        effective,
        addresses: selected.addresses,
        tunnel_v6: selected.tunnel_v6,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::PrivateKey;
    use std::path::PathBuf;

    fn key_hex(seed: u8) -> (String, String) {
        let privk = PrivateKey::from_bytes([seed; 32]);
        let pubk = privk.public_key();
        (privk.to_hex(), pubk.to_hex())
    }

    fn seq_priv_00_1f_and_pub() -> (String, String) {
        let mut bytes = [0u8; 32];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = i as u8;
        }
        let privk = PrivateKey::from_bytes(bytes);
        (privk.to_hex(), privk.public_key().to_hex())
    }

    fn seq_pub_20_3f() -> (String, String) {
        let mut bytes = [0u8; 32];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = (i + 32) as u8;
        }
        let lower = crate::util::hex_encode(&bytes);
        let upper = lower.to_ascii_uppercase();
        (lower, upper)
    }

    fn v4p(s: &str) -> IpPrefix {
        let (addr, len) = s.split_once('/').unwrap();
        IpPrefix::V4(addr.parse().unwrap(), len.parse().unwrap())
    }

    fn v6p(s: &str) -> IpPrefix {
        let (addr, len) = s.split_once('/').unwrap();
        IpPrefix::V6(addr.parse().unwrap(), len.parse().unwrap())
    }

    #[test]
    fn uapi_single_parse_dedup_self_dummy_remove_and_params() {
        let (syn_priv, syn_self_pub) = seq_priv_00_1f_and_pub();
        let syn_self_pub_upper = syn_self_pub.to_ascii_uppercase();
        let (peer2_lower, peer2_upper) = seq_pub_20_3f();
        let peer3_upper = "AA".repeat(32);
        let peer3_lower = "aa".repeat(32);

        let text = format!(
            "private_key={syn_priv}\n\
             s1=01\n\
             s2=2\n\
             s3=3\n\
             s4=08\n\
             content_padding_addition=01-010\n\
             random_trailers=T\n\
             public_key={syn_self_pub_upper}\n\
             endpoint=192.0.2.55:51820\n\
             allowed_ip=0.0.0.0/0\n\
             public_key={peer2_upper}\n\
             endpoint=198.51.100.7:51820\n\
             allowed_ip=198.51.100.0/24\n\
             public_key={peer2_lower}\n\
             endpoint=203.0.113.9:51820\n\
             allowed_ip=203.0.113.0/24\n\
             public_key={peer3_upper}\n\
             endpoint=192.0.2.99:51820\n\
             allowed_ip=192.0.2.0/24\n\
             public_key={peer3_lower}\n\
             remove=true\n"
        );

        let (_, eff) = analyze_config_text(&text, "test.conf", ContainerMode::Client).unwrap();
        assert_eq!(
            eff.params,
            EffectiveAwgParams {
                s1: 1,
                s2: 2,
                s3: 3,
                s4: 8,
                content_padding_max: 10,
                random_trailers: true,
            }
        );
        assert_eq!(eff.peers.len(), 1);
        assert!(!eff.full_v4);
        assert!(!eff.full_v6);
        assert_eq!(
            eff.allowed_ips,
            vec![v4p("198.51.100.0/24"), v4p("203.0.113.0/24")]
        );
        assert_eq!(
            eff.endpoints_v4,
            vec!["203.0.113.9".parse::<Ipv4Addr>().unwrap()]
        );
        assert_eq!(
            eff.pin_eps_v4,
            vec!["203.0.113.9".parse::<Ipv4Addr>().unwrap()]
        );
        assert_eq!(
            eff.pin_eps_nondef_v4,
            vec!["203.0.113.9".parse::<Ipv4Addr>().unwrap()]
        );
    }

    #[test]
    fn uapi_implicit_zero_self_key_replace_peers_update_only_and_prefix_stealing() {
        let zero_self_pub = PrivateKey::zero().public_key().to_hex();
        let (_, peer_a) = key_hex(10);
        let (_, peer_b) = key_hex(11);
        let (_, peer_c) = key_hex(12);

        // Implicit zero private_key skips dummy peer matching zero public key.
        let text = format!(
            "public_key={zero_self_pub}\n\
             allowed_ip=0.0.0.0/0\n\
             public_key={peer_a}\n\
             allowed_ip=10.0.0.0/8\n\
             allowed_ip=10.1.0.0/16\n\
             replace_peers=true\n"
        );
        // Note: `replace_peers=true` after a peer block is a device-level key so
        // `ipc_set` rejects it as peer key; let's test `replace_peers=true` in
        // device section (before peers) and peer-level ops separately.
        assert!(analyze_config_text(&text, "bad.conf", ContainerMode::Client).is_err());

        let (priv_hex, _) = key_hex(1);
        let text = format!(
            "private_key={priv_hex}\n\
             content_padding_addition=42\n\
             replace_peers=true\n\
             public_key={zero_self_pub}\n\
             allowed_ip=0.0.0.0/0\n\
             public_key={peer_a}\n\
             allowed_ip=10.0.0.0/8\n\
             allowed_ip=10.1.0.0/16\n\
             allowed_ip=-10.1.0.0/16\n\
             public_key={peer_b}\n\
             allowed_ip=10.0.0.0/8\n\
             allowed_ip=10.2.0.0/16\n\
             replace_allowed_ips=true\n\
             allowed_ip=10.3.0.0/16\n\
             public_key={peer_c}\n\
             update_only=true\n\
             allowed_ip=192.168.0.0/16\n\
             public_key={peer_a}\n\
             update_only=true\n\
             allowed_ip=10.4.0.0/16\n"
        );
        let (_, eff) = analyze_config_text(&text, "ops.conf", ContainerMode::Server).unwrap();
        assert_eq!(eff.params.content_padding_max, 42);
        // Zero self-key peer is NOT the device's key (priv_hex is [1;32]), so it stays active!
        // Let's also check implicit zero private_key (no private_key= line at all).
        assert!(eff.full_v4);

        let implicit_zero_text = format!(
            "public_key={zero_self_pub}\n\
             allowed_ip=0.0.0.0/0\n\
             public_key={peer_a}\n\
             allowed_ip=10.0.0.0/8\n\
             allowed_ip=-10.0.0.0/8\n\
             allowed_ip=10.5.0.0/16\n\
             public_key={peer_b}\n\
             allowed_ip=10.5.0.0/16\n\
             public_key={peer_c}\n\
             update_only=true\n\
             allowed_ip=172.16.0.0/12\n\
             public_key={peer_a}\n\
             update_only=true\n\
             allowed_ip=10.6.0.0/16\n"
        );
        let (_, eff2) =
            analyze_config_text(&implicit_zero_text, "implicit.conf", ContainerMode::Server)
                .unwrap();
        // Zero self-key dummy peer skipped!
        assert!(!eff2.full_v4);
        // peer_c (update_only on nonexistent) ignored; peer_b stole 10.5.0.0/16 from peer_a;
        // peer_a kept 10.6.0.0/16 via update_only=true on existing peer.
        assert_eq!(
            eff2.allowed_ips,
            vec![v4p("10.5.0.0/16"), v4p("10.6.0.0/16")]
        );
        assert_eq!(eff2.peers.len(), 2);
        let peer_a_pk = PublicKey::from_hex(&peer_a).unwrap();
        let peer_b_pk = PublicKey::from_hex(&peer_b).unwrap();
        let pa = eff2
            .peers
            .iter()
            .find(|p| p.public_key == peer_a_pk)
            .unwrap();
        let pb = eff2
            .peers
            .iter()
            .find(|p| p.public_key == peer_b_pk)
            .unwrap();
        assert_eq!(pa.allowed_ips, vec![v4p("10.6.0.0/16")]);
        assert_eq!(pb.allowed_ips, vec![v4p("10.5.0.0/16")]);
    }

    #[test]
    fn cidr_cover_exact_split_uneven_incomplete_and_nested_defcover() {
        assert_eq!(
            analyze_family_cover(&[v4p("0.0.0.0/0")], false),
            (true, vec![v4p("0.0.0.0/0")])
        );
        assert_eq!(
            analyze_family_cover(&[v6p("::/0")], true),
            (true, vec![v6p("::/0")])
        );
        assert_eq!(
            analyze_family_cover(
                &[v4p("0.0.0.0/1"), v4p("128.0.0.0/1"), v4p("10.8.0.2/32")],
                false
            ),
            (true, vec![v4p("0.0.0.0/1"), v4p("128.0.0.0/1")])
        );
        assert_eq!(
            analyze_family_cover(&[v6p("::/1"), v6p("8000::/1"), v6p("fd00::2/128")], true),
            (true, vec![v6p("::/1"), v6p("8000::/1")])
        );

        // Uneven multi-level split: /2 + /3 + /4 + /4 + /1 = full cover
        let uneven = vec![
            v4p("0.0.0.0/2"),
            v4p("64.0.0.0/3"),
            v4p("96.0.0.0/4"),
            v4p("112.0.0.0/4"),
            v4p("128.0.0.0/1"),
            v4p("10.0.0.1/32"),
        ];
        let (full, dc) = analyze_family_cover(&uneven, false);
        assert!(full);
        assert_eq!(dc.len(), 5);
        assert!(!dc.contains(&v4p("10.0.0.1/32")));

        // Incomplete split (missing 112.0.0.0/4) -> NOT full
        let incomplete = vec![
            v4p("0.0.0.0/2"),
            v4p("64.0.0.0/3"),
            v4p("96.0.0.0/4"),
            v4p("128.0.0.0/1"),
        ];
        assert_eq!(analyze_family_cover(&incomplete, false), (false, vec![]));

        // Redundant nested split-default cover sets (/1x2 + /2x4) -> ALL 6 in defcover!
        let nested_v4 = vec![
            v4p("0.0.0.0/1"),
            v4p("128.0.0.0/1"),
            v4p("0.0.0.0/2"),
            v4p("64.0.0.0/2"),
            v4p("128.0.0.0/2"),
            v4p("192.0.0.0/2"),
            v4p("10.8.0.2/32"),
        ];
        let (full_n4, dc_n4) = analyze_family_cover(&nested_v4, false);
        assert!(full_n4);
        assert_eq!(dc_n4.len(), 6);
        assert!(!dc_n4.contains(&v4p("10.8.0.2/32")));

        let nested_v6 = vec![
            v6p("::/1"),
            v6p("8000::/1"),
            v6p("::/2"),
            v6p("4000::/2"),
            v6p("8000::/2"),
            v6p("c000::/2"),
            v6p("fd00::2/128"),
        ];
        let (full_n6, dc_n6) = analyze_family_cover(&nested_v6, true);
        assert!(full_n6);
        assert_eq!(dc_n6.len(), 6);
        assert!(!dc_n6.contains(&v6p("fd00::2/128")));
    }

    #[test]
    fn endpoints_unmap_v4_scoped_v6_pins_and_conflicts() {
        let (priv_hex, _) = key_hex(1);
        let (_, p1) = key_hex(2);
        let (_, p2) = key_hex(3);
        let (_, p3) = key_hex(4);

        // IPv4-mapped IPv6 unmaps to v4 -> outer_headers == 28
        let mapped = format!(
            "private_key={priv_hex}\n\
             public_key={p1}\n\
             endpoint=[::ffff:198.51.100.7]:51820\n\
             allowed_ip=198.51.100.0/24\n\
             public_key={p2}\n\
             endpoint=[0:0:0:0:0:FFFF:cb00:7109]:51820\n\
             allowed_ip=203.0.113.0/24\n"
        );
        let (_, eff) = analyze_config_text(&mapped, "mapped.conf", ContainerMode::Client).unwrap();
        assert_eq!(eff.outer_headers(), 28);
        assert_eq!(
            eff.endpoints_v4,
            vec![
                "198.51.100.7".parse::<Ipv4Addr>().unwrap(),
                "203.0.113.9".parse::<Ipv4Addr>().unwrap(),
            ]
        );
        assert!(eff.endpoints_v6.is_empty());
        assert_eq!(eff.pin_eps_v4, eff.endpoints_v4);
        assert_eq!(eff.pin_eps_nondef_v4, eff.endpoints_v4);

        // /32 conflict on unmapped v4
        let conflict_v4 = format!(
            "private_key={priv_hex}\n\
             public_key={p1}\n\
             endpoint=[0:0:0:0:0:FFFF:cb00:7109]:51820\n\
             allowed_ip=203.0.113.9/32\n"
        );
        let (_, eff_c4) =
            analyze_config_text(&conflict_v4, "c4.conf", ContainerMode::Client).unwrap();
        let err = eff_c4
            .validate_for_mode(ContainerMode::Client, "awg0")
            .unwrap_err();
        assert_eq!(
            err,
            ContainerError::ExactEndpointConflict {
                prefix: "203.0.113.9/32".to_string(),
                endpoint: "203.0.113.9".to_string(),
                iface: "awg0".to_string(),
            }
        );

        // Scoped IPv6 (numeric %3 and real loopback %lo), plus pin_eps vs pin_eps_nondef
        let scoped = format!(
            "private_key={priv_hex}\n\
             public_key={p1}\n\
             endpoint=[fe80::1%lo]:51820\n\
             allowed_ip=fe80::/64\n\
             public_key={p2}\n\
             endpoint=[2001:db8::9]:51820\n\
             allowed_ip=::/1\n\
             allowed_ip=8000::/1\n\
             public_key={p3}\n\
             endpoint=[fe80:1::2%3]:51820\n\
             allowed_ip=fe80:1::2/128\n"
        );
        let (_, eff_v6) =
            analyze_config_text(&scoped, "scoped.conf", ContainerMode::Client).unwrap();
        assert_eq!(eff_v6.outer_headers(), 48);
        assert_eq!(eff_v6.endpoints_v6.len(), 3);
        // `fe80::1%lo` (covered by fe80::/64 and 8000::/1) and `2001:db8::9` (covered by ::/1) are
        // in `pin_eps_v6`; `fe80:1::2%3` has an exact /128 conflict (and is covered by 8000::/1
        // so it also appears in `pin_eps_v6`, while only `fe80::1%lo` is covered by non-defcover
        // `fe80::/64` with `cidr < 128`).
        assert_eq!(eff_v6.pin_eps_v6.len(), 3);
        assert_eq!(eff_v6.pin_eps_nondef_v6.len(), 1);
        assert_eq!(
            eff_v6.pin_eps_nondef_v6[0].addr,
            "fe80::1".parse::<Ipv6Addr>().unwrap()
        );
        assert!(eff_v6.pin_eps_nondef_v6[0].scope_id.is_some());
        let err_v6 = eff_v6
            .validate_for_mode(ContainerMode::Client, "awg0")
            .unwrap_err();
        assert_eq!(
            err_v6,
            ContainerError::ExactEndpointConflict {
                prefix: "fe80:1::2/128".to_string(),
                endpoint: "fe80:1::2%3".to_string(),
                iface: "awg0".to_string(),
            }
        );
    }

    #[test]
    fn missing_endpoint_rejected_in_client_full_tunnel_only() {
        let (priv_hex, _) = key_hex(1);
        let (_, p1) = key_hex(2);

        let full_no_ep = format!(
            "private_key={priv_hex}\n\
             public_key={p1}\n\
             allowed_ip=0.0.0.0/0\n"
        );
        let selected = SelectedProfile {
            source: ProfileSource::BakedFile {
                path: PathBuf::from("test.conf"),
            },
            source_label: "test.conf".to_string(),
            raw_text: ZeroizeGuard::new(full_no_ep.clone()),
            addresses: vec![],
            tunnel_v6: false,
        };
        let err = analyze_profile(selected, ContainerMode::Client, "awg0").unwrap_err();
        assert_eq!(err.error, ContainerError::MissingFullTunnelEndpoint);
        assert_eq!(
            err.full_tunnel_intent,
            FullTunnelIntent {
                full_v4: true,
                full_v6: false
            }
        );

        // Allowed in server mode
        let selected_srv = SelectedProfile {
            source: ProfileSource::BakedFile {
                path: PathBuf::from("test.conf"),
            },
            source_label: "test.conf".to_string(),
            raw_text: ZeroizeGuard::new(full_no_ep),
            addresses: vec![],
            tunnel_v6: false,
        };
        assert!(analyze_profile(selected_srv, ContainerMode::Server, "awg0").is_ok());

        // Allowed in client split-tunnel mode
        let split_no_ep = format!(
            "private_key={priv_hex}\n\
             public_key={p1}\n\
             allowed_ip=10.8.0.0/24\n"
        );
        let selected_split = SelectedProfile {
            source: ProfileSource::BakedFile {
                path: PathBuf::from("split.conf"),
            },
            source_label: "split.conf".to_string(),
            raw_text: ZeroizeGuard::new(split_no_ep),
            addresses: vec![],
            tunnel_v6: false,
        };
        assert!(analyze_profile(selected_split, ContainerMode::Client, "awg0").is_ok());
    }

    #[test]
    fn raw_config_accepts_lf_and_crlf_and_rejects_bare_cr() {
        for eol in ["\n", "\r\n"] {
            let text = format!("mtu=1400{eol}s1=16{eol}i1=<r 4>{eol}");
            analyze_config_text(&text, "ok.conf", ContainerMode::Client).unwrap();
        }
        for bad_line in ["s2=1\r2\n", "i1=<r 4>\rtext\n", "i1=<r 4>\r", "s2=12\r"] {
            let text = format!("s1=24\n{bad_line}");
            let err = analyze_config_text(&text, "cr.conf", ContainerMode::Client).unwrap_err();
            assert!(err.error.to_string().contains("bare CR at line 2"));
        }
    }

    #[test]
    fn rejections_and_fail_closed_full_tunnel_intent() {
        let (priv_hex, _) = key_hex(1);
        let (_, p1) = key_hex(2);

        // Trailing content after blank line rejected
        let trailing = format!("private_key={priv_hex}\n\npublic_key={p1}\n");
        let err = analyze_config_text(&trailing, "trail.conf", ContainerMode::Client).unwrap_err();
        assert!(matches!(err.error, ContainerError::Uapi(_)));

        // Invalid first-line mtu= on full-tunnel client config preserves full_v4 intent
        let bad_mtu_full = format!(
            "mtu=bogus\n\
             private_key={priv_hex}\n\
             public_key={p1}\n\
             endpoint=198.51.100.7:51820\n\
             allowed_ip=0.0.0.0/0\n"
        );
        let err =
            analyze_config_text(&bad_mtu_full, "badmtu.conf", ContainerMode::Client).unwrap_err();
        assert!(matches!(err.error, ContainerError::InvalidMtu(_)));
        assert!(err
            .error
            .to_string()
            .contains("badmtu.conf starts with mtu=bogus, which is not an MTU"));
        assert_eq!(
            err.full_tunnel_intent,
            FullTunnelIntent {
                full_v4: true,
                full_v6: false
            }
        );

        // Invalid first-line mtu= on split-tunnel client config has false intent
        let bad_mtu_split = format!(
            "mtu=bogus\n\
             private_key={priv_hex}\n\
             public_key={p1}\n\
             endpoint=198.51.100.7:51820\n\
             allowed_ip=10.8.0.0/24\n"
        );
        let err = analyze_config_text(&bad_mtu_split, "splitmtu.conf", ContainerMode::Client)
            .unwrap_err();
        assert_eq!(err.full_tunnel_intent, FullTunnelIntent::default());

        // Late mtu= on full-tunnel client config preserves full_v4 intent
        let late_mtu = format!(
            "private_key={priv_hex}\n\
             public_key={p1}\n\
             endpoint=198.51.100.7:51820\n\
             allowed_ip=0.0.0.0/1\n\
             allowed_ip=128.0.0.0/1\n\
             mtu=1400\n"
        );
        let err =
            analyze_config_text(&late_mtu, "latemtu.conf", ContainerMode::Client).unwrap_err();
        assert!(err
            .error
            .to_string()
            .contains("mtu=1400 is not the first line of latemtu.conf"));
        assert_eq!(
            err.full_tunnel_intent,
            FullTunnelIntent {
                full_v4: true,
                full_v6: false
            }
        );

        // Non-numeric endpoint rejected with full_tunnel_intent preserved
        let dns_ep = format!(
            "private_key={priv_hex}\n\
             public_key={p1}\n\
             endpoint=vpn.example.com:51820\n\
             allowed_ip=::/0\n"
        );
        let err = analyze_config_text(&dns_ep, "dns.conf", ContainerMode::Client).unwrap_err();
        assert!(matches!(err.error, ContainerError::Uapi(_)));
        assert_eq!(
            err.full_tunnel_intent,
            FullTunnelIntent {
                full_v4: false,
                full_v6: true
            }
        );

        // Bad first-line mtu= combined with late mtu= reports the first-line error
        let both_mtu = format!(
            "mtu=bogus\n\
             private_key={priv_hex}\n\
             mtu=1400\n"
        );
        let err = analyze_config_text(&both_mtu, "both.conf", ContainerMode::Client).unwrap_err();
        assert!(err
            .error
            .to_string()
            .contains("both.conf starts with mtu=bogus, which is not an MTU"));

        // Late mtu= after a blank line still reports the late mtu= error
        let late_after_blank = format!("private_key={priv_hex}\n\nmtu=1400\n");
        let err = analyze_config_text(&late_after_blank, "blankmtu.conf", ContainerMode::Client)
            .unwrap_err();
        assert!(err
            .error
            .to_string()
            .contains("mtu=1400 is not the first line of blankmtu.conf"));

        // Unmasked direct inputs deduplicate cleanly in analyze_family_cover
        let (full_unmasked, dc_unmasked) = analyze_family_cover(
            &[
                v4p("10.0.0.1/1"),
                v4p("5.0.0.0/8"),
                v4p("0.0.0.0/1"),
                v4p("128.0.0.0/1"),
            ],
            false,
        );
        assert!(full_unmasked);
        assert_eq!(dc_unmasked.len(), 2);
    }
}
