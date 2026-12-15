//! Native `.conf` parser for WireGuard/AmneziaWG client and server profiles.
//!
//! Reads `[Interface]` and `0..N` `[Peer]` sections into a typed [`NativeConf`]
//! structure without flattening into a single-peer JSON object. Supports
//! client exports from the AmneziaVPN app (`ImportController::extractWireGuardConfig`
//! semantics) as well as multi-peer and zero-peer server configurations with
//! `ListenPort` and optional peer `Endpoint` values.

use std::fmt;
use std::net::{IpAddr, SocketAddr};

use super::{join_host_port, ConvertError, AMNEZIA_AWG_KEYS};

/// Default port appended to an `Endpoint` that names none
/// (`protocols::wireguard::defaultPort`).
const DEFAULT_PORT: u16 = 51820;

/// `[Interface]` keys recognized besides the AmneziaWG keys.
const INTERFACE_KEYS: &[&str] = &["PrivateKey", "Address", "ListenPort", "FwMark", "MTU"];

/// Documented `wg-quick`-only `[Interface]` keys ignored by the daemon.
const IGNORED_INTERFACE_KEYS: &[&str] = &[
    "DNS",
    "Table",
    "PreUp",
    "PostUp",
    "PreDown",
    "PostDown",
    "SaveConfig",
];

/// `[Peer]` keys recognized.
const PEER_KEYS: &[&str] = &[
    "PublicKey",
    "PresharedKey",
    "RelayKey",
    "RelayPath",
    "AllowedIPs",
    "Endpoint",
    "PersistentKeepalive",
];

/// Parsed `[Interface]` section of a `.conf` file.
///
/// Redacts `private_key` and `HeaderProtectionKey` in [`fmt::Debug`] and
/// volatile-zeros their backing buffers on [`Drop`].
#[derive(Default, PartialEq, Eq)]
pub(super) struct NativeInterface {
    pub private_key: Option<String>,
    pub listen_port: Option<String>,
    pub fwmark: Option<String>,
    pub addresses: Vec<String>,
    pub mtu: Option<String>,
    pub awg: Vec<(&'static str, String)>,
    pub ignored_keys: Vec<&'static str>,
}

impl fmt::Debug for NativeInterface {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_awg: Vec<(&'static str, &str)> = self
            .awg
            .iter()
            .map(|(k, v)| {
                if *k == "HeaderProtectionKey" {
                    (*k, "<redacted>")
                } else {
                    (*k, v.as_str())
                }
            })
            .collect();
        f.debug_struct("NativeInterface")
            .field(
                "private_key",
                &self.private_key.as_ref().map(|_| "<redacted>"),
            )
            .field("listen_port", &self.listen_port)
            .field("fwmark", &self.fwmark)
            .field("addresses", &self.addresses)
            .field("mtu", &self.mtu)
            .field("awg", &redacted_awg)
            .field("ignored_keys", &self.ignored_keys)
            .finish()
    }
}

impl Drop for NativeInterface {
    fn drop(&mut self) {
        if let Some(key) = &mut self.private_key {
            crate::util::volatile_zero_string(key);
        }
        for (k, v) in &mut self.awg {
            if *k == "HeaderProtectionKey" {
                crate::util::volatile_zero_string(v);
            }
        }
    }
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
            if name == "HeaderProtectionKey" {
                crate::util::volatile_zero_string(existing);
            }
            *existing = value;
        } else {
            self.awg.push((name, value));
        }
    }
}

/// Parsed `[Peer]` section of a `.conf` file.
///
/// Redacts and wipes the preshared key and private relay settings.
#[derive(Default, PartialEq, Eq)]
pub(super) struct NativePeer {
    pub public_key: Option<String>,
    pub preshared_key: Option<String>,
    pub relay_key: Option<String>,
    pub relay_path: Option<String>,
    pub endpoint: Option<String>,
    pub persistent_keepalive: Option<String>,
    pub allowed_ips: Vec<String>,
}

impl fmt::Debug for NativePeer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativePeer")
            .field("public_key", &self.public_key)
            .field(
                "preshared_key",
                &self.preshared_key.as_ref().map(|_| "<redacted>"),
            )
            .field("relay_key", &self.relay_key.as_ref().map(|_| "<redacted>"))
            .field(
                "relay_path",
                &self.relay_path.as_ref().map(|_| "<redacted>"),
            )
            .field("endpoint", &self.endpoint)
            .field("persistent_keepalive", &self.persistent_keepalive)
            .field("allowed_ips", &self.allowed_ips)
            .finish()
    }
}

impl Drop for NativePeer {
    fn drop(&mut self) {
        for value in [
            &mut self.preshared_key,
            &mut self.relay_key,
            &mut self.relay_path,
        ]
        .into_iter()
        .flatten()
        {
            crate::util::volatile_zero_string(value);
        }
    }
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

/// Whether `text` appears to be a `.conf` file missing its `[Interface]`
/// section header: contains a `[Peer]` header or a non-comment `key = value`
/// line whose key matches any recognized `.conf` key (case-insensitively).
pub(super) fn looks_like_conf_without_interface(text: &str) -> bool {
    if is_native_conf(text) {
        return false;
    }
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.eq_ignore_ascii_case("[Peer]") {
            return true;
        }
        if let Some((raw_key, _)) = line.split_once('=') {
            let key = raw_key.trim();
            if known_interface_key(key).is_some()
                || ignored_interface_key(key).is_some()
                || known_peer_key(key).is_some()
            {
                return true;
            }
        }
    }
    false
}

/// Parses a native `.conf` file into [`NativeConf`].
///
/// Lines are `key = value`, split at the first `=`; keys match without regard
/// to case; an empty value on a recognized key leaves that key unset; a later
/// value wins within a section, except for `Address` and `AllowedIPs`, whose
/// lines accumulate (as in `wg-quick`). Blank lines, `#` and `;` comments, and
/// documented `wg-quick`-only `[Interface]` keys (`DNS`, `Table`, `PreUp`,
/// `PostUp`, `PreDown`, `PostDown`, `SaveConfig`) are skipped. Unknown section
/// headers, unknown keys, and non-comment lines without `=` fail closed without
/// echoing raw line contents.
pub(super) fn read(text: &str) -> Result<NativeConf, ConvertError> {
    enum Section {
        Before,
        Interface,
        Peer,
    }

    let mut section = Section::Before;
    let mut seen_interface = false;
    let mut interface = NativeInterface::default();
    let mut peers: Vec<NativePeer> = Vec::new();

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') {
            if !line.ends_with(']') {
                return Err(ConvertError::Invalid(format!(
                    "malformed section header on line {line_no} in .conf file"
                )));
            }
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
                return Err(ConvertError::Invalid(format!(
                    "unknown section header on line {line_no} in .conf file"
                )));
            }
            continue;
        }
        let Some((raw_key, raw_value)) = line.split_once('=') else {
            return Err(ConvertError::Invalid(format!(
                "malformed line {line_no} in .conf file: expected key = value"
            )));
        };
        let (key, value) = (raw_key.trim(), raw_value.trim());
        match section {
            Section::Before => {
                return Err(ConvertError::Invalid(
                    "configuration line before [Interface] or [Peer] section".to_string(),
                ));
            }
            Section::Interface => apply_interface_key(&mut interface, key, value, line_no)?,
            Section::Peer => {
                if let Some(peer) = peers.last_mut() {
                    apply_peer_key(peer, key, value, line_no)?;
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

fn apply_interface_key(
    interface: &mut NativeInterface,
    key: &str,
    value: &str,
    line_no: usize,
) -> Result<(), ConvertError> {
    if let Some(name) = known_interface_key(key) {
        if value.is_empty() {
            return Ok(());
        }
        match name {
            "PrivateKey" => interface.private_key = Some(value.to_string()),
            "ListenPort" => interface.listen_port = Some(value.to_string()),
            "FwMark" => interface.fwmark = Some(value.to_string()),
            "Address" => interface.addresses.extend(list(value)),
            "MTU" => interface.mtu = Some(value.to_string()),
            awg_name => interface.set_awg(awg_name, value.to_string()),
        }
        return Ok(());
    }
    if let Some(name) = ignored_interface_key(key) {
        if !value.is_empty() && !interface.ignored_keys.contains(&name) {
            interface.ignored_keys.push(name);
        }
        return Ok(());
    }
    Err(ConvertError::Invalid(format!(
        "unknown [Interface] key on line {line_no} in .conf file"
    )))
}

fn apply_peer_key(
    peer: &mut NativePeer,
    key: &str,
    value: &str,
    line_no: usize,
) -> Result<(), ConvertError> {
    let Some(name) = known_peer_key(key) else {
        return Err(ConvertError::Invalid(format!(
            "unknown [Peer] key on line {line_no} in .conf file"
        )));
    };
    // An empty path explicitly clears the path. An empty key must reach
    // key validation, as a disabled relay uses a full zero key.
    if value.is_empty() && !matches!(name, "RelayPath" | "RelayKey") {
        return Ok(());
    }
    let replace_secret = |field: &mut Option<String>| {
        if let Some(previous) = field {
            crate::util::volatile_zero_string(previous);
        }
        *field = Some(value.to_string());
    };
    match name {
        "PublicKey" => peer.public_key = Some(value.to_string()),
        "PresharedKey" => replace_secret(&mut peer.preshared_key),
        "RelayKey" => replace_secret(&mut peer.relay_key),
        "RelayPath" => replace_secret(&mut peer.relay_path),
        "Endpoint" => peer.endpoint = Some(value.to_string()),
        "PersistentKeepalive" => peer.persistent_keepalive = Some(value.to_string()),
        "AllowedIPs" => peer.allowed_ips.extend(list(value)),
        _ => {}
    }
    Ok(())
}

/// Canonical `[Interface]` or AWG key in any ASCII case.
fn known_interface_key(key: &str) -> Option<&'static str> {
    INTERFACE_KEYS
        .iter()
        .copied()
        .chain(AMNEZIA_AWG_KEYS.iter().map(|&(name, _)| name))
        .find(|name| name.eq_ignore_ascii_case(key))
}

/// Canonical `wg-quick`-only `[Interface]` key in any ASCII case.
fn ignored_interface_key(key: &str) -> Option<&'static str> {
    IGNORED_INTERFACE_KEYS
        .iter()
        .copied()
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

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_PRIV: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    #[test]
    fn ignored_keys_recorded_with_canonical_casing_deduped_and_nonempty() {
        let conf = format!(
            "[Interface]\n\
             PrivateKey = {TEST_PRIV}\n\
             dns = 1.1.1.1\n\
             DNS = 9.9.9.9\n\
             postup = echo one\n\
             PostUp = echo two\n\
             Table =\n\
             PreDown =   \n\
             saveconfig = true\n"
        );
        let parsed = read(&conf).unwrap();
        assert_eq!(
            parsed.interface.ignored_keys,
            vec!["DNS", "PostUp", "SaveConfig"]
        );
        assert!(format!("{:?}", parsed.interface).contains("ignored_keys"));
    }

    #[test]
    fn looks_like_conf_without_interface_detects_missing_header() {
        assert!(looks_like_conf_without_interface(
            "[Peer]\nPublicKey = abc\n"
        ));
        assert!(looks_like_conf_without_interface("[peer]\n"));
        assert!(looks_like_conf_without_interface("PrivateKey = abc\n"));
        assert!(looks_like_conf_without_interface("jc = 4\n"));
        assert!(looks_like_conf_without_interface("dns = 1.1.1.1\n"));
        assert!(looks_like_conf_without_interface(
            "allowedips = 0.0.0.0/0\n"
        ));

        assert!(!looks_like_conf_without_interface(&format!(
            "[Interface]\nPrivateKey = {TEST_PRIV}\n"
        )));
        assert!(!looks_like_conf_without_interface(
            "# PrivateKey = abc\n; [Peer]\nhello world\nfoo = bar\n"
        ));
    }
}
