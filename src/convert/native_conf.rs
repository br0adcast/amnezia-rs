//! Native `.conf` parser for WireGuard/AmneziaWG client and server profiles.
//!
//! Reads `[Interface]` and `0..N` `[Peer]` sections into a typed [`NativeConf`]
//! structure without flattening into a single-peer JSON object. Supports
//! client exports from the AmneziaVPN app (`ImportController::extractWireGuardConfig`
//! semantics) as well as multi-peer and zero-peer server configurations with
//! `ListenPort` and optional peer `Endpoint` values.

use std::net::{IpAddr, SocketAddr};

use super::{join_host_port, ConvertError, AMNEZIA_AWG_KEYS};

/// Default port appended to an `Endpoint` that names none
/// (`protocols::wireguard::defaultPort`).
const DEFAULT_PORT: u16 = 51820;

/// `[Interface]` keys recognized besides the AmneziaWG keys.
const INTERFACE_KEYS: &[&str] = &["PrivateKey", "Address", "ListenPort", "MTU"];

/// `[Peer]` keys recognized.
const PEER_KEYS: &[&str] = &[
    "PublicKey",
    "PresharedKey",
    "AllowedIPs",
    "Endpoint",
    "PersistentKeepalive",
];

/// Parsed `[Interface]` section of a `.conf` file.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct NativeInterface {
    pub private_key: Option<String>,
    pub listen_port: Option<String>,
    pub addresses: Vec<String>,
    pub mtu: Option<String>,
    pub awg: Vec<(&'static str, String)>,
}

impl NativeInterface {
    /// Returns the parsed AmneziaWG value for canonical key `name` (e.g. `"Jc"`).
    pub(super) fn awg_value(&self, name: &str) -> Option<&str> {
        self.awg
            .iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| value.as_str())
    }

    fn set_awg(&mut self, name: &'static str, value: String) {
        if let Some((_, existing)) = self.awg.iter_mut().find(|(key, _)| *key == name) {
            *existing = value;
        } else {
            self.awg.push((name, value));
        }
    }
}

/// Parsed `[Peer]` section of a `.conf` file.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct NativePeer {
    pub public_key: Option<String>,
    pub preshared_key: Option<String>,
    pub endpoint: Option<String>,
    pub persistent_keepalive: Option<String>,
    pub allowed_ips: Vec<String>,
}

/// Parsed `.conf` file (`[Interface]` and `0..N` `[Peer]` sections).
#[derive(Debug, PartialEq, Eq)]
pub(super) struct NativeConf {
    pub interface: NativeInterface,
    pub peers: Vec<NativePeer>,
}

/// Whether `text` looks like a native `.conf` file (has an `[Interface]`
/// section header, matched case-insensitively on a trimmed line).
pub(super) fn is_native_conf(text: &str) -> bool {
    text.lines()
        .any(|line| line.trim().eq_ignore_ascii_case("[Interface]"))
}

/// Parses a native `.conf` file into [`NativeConf`].
///
/// Lines are `key = value`, split at the first `=`; keys match without regard
/// to case; an empty value leaves a key unset; a later value wins within a
/// section, except for `Address` and `AllowedIPs`, whose lines accumulate (as
/// in `wg-quick`). Blank lines, `#` and `;` comments, `DNS`, and wg-quick
/// hook/table keys the daemon has no use for are skipped.
pub(super) fn read(text: &str) -> Result<NativeConf, ConvertError> {
    enum Section {
        Before,
        Interface,
        Peer,
        Unknown,
    }

    let mut section = Section::Before;
    let mut seen_interface = false;
    let mut interface = NativeInterface::default();
    let mut peers: Vec<NativePeer> = Vec::new();

    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if line.eq_ignore_ascii_case("[Interface]") {
                if seen_interface {
                    return Err(ConvertError::Invalid(
                        "duplicate [Interface] section".to_string(),
                    ));
                }
                seen_interface = true;
                section = Section::Interface;
            } else if line.eq_ignore_ascii_case("[Peer]") {
                peers.push(NativePeer::default());
                section = Section::Peer;
            } else {
                section = Section::Unknown;
            }
            continue;
        }
        let Some((raw_key, raw_value)) = line.split_once('=') else {
            continue;
        };
        let (key, value) = (raw_key.trim(), raw_value.trim());
        if value.is_empty() {
            continue;
        }
        match section {
            Section::Before => {
                return Err(ConvertError::Invalid(
                    "configuration line before [Interface] or [Peer] section".to_string(),
                ));
            }
            Section::Unknown => continue,
            Section::Interface => apply_interface_key(&mut interface, key, value),
            Section::Peer => {
                if let Some(peer) = peers.last_mut() {
                    apply_peer_key(peer, key, value);
                }
            }
        }
    }

    if interface.private_key.is_none() {
        return Err(ConvertError::MissingField("PrivateKey"));
    }
    for peer in &peers {
        if peer.public_key.is_none() {
            return Err(ConvertError::MissingField("PublicKey"));
        }
    }

    Ok(NativeConf { interface, peers })
}

fn apply_interface_key(interface: &mut NativeInterface, key: &str, value: &str) {
    let Some(name) = known_interface_key(key) else {
        return;
    };
    match name {
        "PrivateKey" => interface.private_key = Some(value.to_string()),
        "ListenPort" => interface.listen_port = Some(value.to_string()),
        "Address" => interface.addresses.extend(list(value)),
        "MTU" => interface.mtu = Some(value.to_string()),
        awg_name => interface.set_awg(awg_name, value.to_string()),
    }
}

fn apply_peer_key(peer: &mut NativePeer, key: &str, value: &str) {
    let Some(name) = known_peer_key(key) else {
        return;
    };
    match name {
        "PublicKey" => peer.public_key = Some(value.to_string()),
        "PresharedKey" => peer.preshared_key = Some(value.to_string()),
        "Endpoint" => peer.endpoint = Some(value.to_string()),
        "PersistentKeepalive" => peer.persistent_keepalive = Some(value.to_string()),
        "AllowedIPs" => peer.allowed_ips.extend(list(value)),
        _ => {}
    }
}

/// Canonical `[Interface]` or AWG key in any ASCII case.
fn known_interface_key(key: &str) -> Option<&'static str> {
    INTERFACE_KEYS
        .iter()
        .copied()
        .chain(AMNEZIA_AWG_KEYS.iter().map(|&(name, _)| name))
        .find(|name| name.eq_ignore_ascii_case(key))
}

/// Canonical `[Peer]` key in any ASCII case (`PreSharedKey` matches `PresharedKey`).
fn known_peer_key(key: &str) -> Option<&'static str> {
    PEER_KEYS
        .iter()
        .copied()
        .find(|name| name.eq_ignore_ascii_case(key))
}

/// Comma-separated items of `value`, trimmed, without empty ones.
fn list(value: &str) -> impl Iterator<Item = String> + '_ {
    value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_string)
}

/// `endpoint` with [`DEFAULT_PORT`] when it names no port: a host name, an
/// IPv4 address, or an IPv6 address bare or in brackets.
pub(super) fn with_port(endpoint: &str) -> String {
    if endpoint.parse::<SocketAddr>().is_ok() {
        return endpoint.to_string();
    }
    if let Ok(address) = endpoint.parse::<IpAddr>() {
        return join_host_port(&address.to_string(), DEFAULT_PORT);
    }
    if endpoint.starts_with('[') && endpoint.ends_with(']') {
        return format!("{endpoint}:{DEFAULT_PORT}");
    }
    match endpoint.rsplit_once(':') {
        Some((host, port))
            if !host.is_empty()
                && !port.is_empty()
                && port.bytes().all(|byte| byte.is_ascii_digit()) =>
        {
            endpoint.to_string()
        }
        _ => format!("{endpoint}:{DEFAULT_PORT}"),
    }
}
