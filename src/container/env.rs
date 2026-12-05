//! Container environment configuration, interface validation, and address
//! list parsing.

use std::fmt;
use std::path::PathBuf;

use crate::container::ContainerError;
use crate::util::ZeroizeGuard;

/// Container operating mode (`AWG_MODE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerMode {
    Client,
    Server,
}

impl ContainerMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            ContainerMode::Client => "client",
            ContainerMode::Server => "server",
        }
    }
}

impl fmt::Display for ContainerMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Container NAT mode (`AWG_NAT`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatMode {
    Auto,
    On,
    Off,
}

impl NatMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            NatMode::Auto => "auto",
            NatMode::On => "on",
            NatMode::Off => "off",
        }
    }
}

impl fmt::Display for NatMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Validates a Linux network interface name (1..15 chars, `[A-Za-z0-9_]`
/// followed by `[A-Za-z0-9_.-]`, without `".."`).
pub fn validate_iface(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 15 {
        return false;
    }
    if !(bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_') {
        return false;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return false;
    }
    !name.contains("..")
}

/// Parses `AWG_TUN_WAIT_TICKS`, defaulting to `100` when unset, empty, invalid,
/// overflowing `u32`, or `0`. Leading zeros are allowed (e.g. `"05"` -> `5`).
pub fn parse_tun_wait_ticks(raw: Option<&str>) -> u32 {
    let Some(s) = raw else {
        return 100;
    };
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return 100;
    }
    match s.parse::<u32>() {
        Ok(n) if n > 0 => n,
        _ => 100,
    }
}

/// Splits a comma- or whitespace-separated address list, dropping empty
/// tokens and preserving order.
pub fn parse_addresses(raw: &str) -> Vec<String> {
    raw.split(|c: char| c == ',' || c.is_ascii_whitespace())
        .filter(|tok| !tok.is_empty())
        .map(str::to_string)
        .collect()
}

/// Returns `true` if any address in `addrs` is an IPv6 address/CIDR.
pub fn has_ipv6_address(addrs: &[String]) -> bool {
    addrs.iter().any(|addr| addr.contains(':'))
}

/// Parsed container environment settings.
///
/// Redacts `awg_key` in [`fmt::Debug`].
pub struct ContainerEnv {
    pub iface: String,
    pub mode: ContainerMode,
    pub nat: NatMode,
    pub block_unrouted_family: bool,
    pub log_level: String,
    pub config_dir: PathBuf,
    pub conf_path: PathBuf,
    pub addr_file: PathBuf,
    pub runtime_dir: PathBuf,
    pub proc_sys_ipv6: PathBuf,
    pub sys_class_net: PathBuf,
    pub awg_bin: Option<PathBuf>,
    pub awg_key: Option<ZeroizeGuard<String>>,
    pub awg_addr: Option<String>,
    pub wg_mtu: Option<String>,
    pub tun_wait_ticks: u32,
}

impl fmt::Debug for ContainerEnv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContainerEnv")
            .field("iface", &self.iface)
            .field("mode", &self.mode)
            .field("nat", &self.nat)
            .field("block_unrouted_family", &self.block_unrouted_family)
            .field("log_level", &self.log_level)
            .field("config_dir", &self.config_dir)
            .field("conf_path", &self.conf_path)
            .field("addr_file", &self.addr_file)
            .field("runtime_dir", &self.runtime_dir)
            .field("proc_sys_ipv6", &self.proc_sys_ipv6)
            .field("sys_class_net", &self.sys_class_net)
            .field("awg_bin", &self.awg_bin)
            .field("awg_key", &self.awg_key.as_ref().map(|_| "<redacted>"))
            .field("awg_addr", &self.awg_addr)
            .field("wg_mtu", &self.wg_mtu)
            .field("tun_wait_ticks", &self.tun_wait_ticks)
            .finish()
    }
}

impl ContainerEnv {
    /// Builds [`ContainerEnv`] from an optional CLI interface argument and an
    /// environment lookup closure. Empty variable values (`Some("")`) are
    /// treated as unset.
    pub fn from_lookup<F>(iface_arg: Option<&str>, get: F) -> Result<Self, ContainerError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let non_empty = |key: &str| get(key).filter(|v| !v.is_empty());

        let iface = iface_arg
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| non_empty("AWG_IFACE"))
            .unwrap_or_else(|| "awg0".to_string());
        if !validate_iface(&iface) {
            return Err(ContainerError::InvalidConfig(
                "invalid interface name (expected 1..15 chars matching [A-Za-z0-9_][A-Za-z0-9_.-]* without '..')"
                    .to_string(),
            ));
        }

        let mode = match non_empty("AWG_MODE").as_deref().unwrap_or("client") {
            "client" => ContainerMode::Client,
            "server" => ContainerMode::Server,
            val => {
                return Err(ContainerError::InvalidConfig(format!(
                    "AWG_MODE={val} is not supported; expected client or server"
                )));
            }
        };

        let nat = match non_empty("AWG_NAT").as_deref().unwrap_or("auto") {
            "auto" => NatMode::Auto,
            "on" => NatMode::On,
            "off" => NatMode::Off,
            val => {
                return Err(ContainerError::InvalidConfig(format!(
                    "AWG_NAT={val} is not supported; expected auto, on or off"
                )));
            }
        };

        let block_unrouted_family = match non_empty("AWG_BLOCK_UNROUTED_FAMILY")
            .as_deref()
            .unwrap_or("on")
        {
            "on" => true,
            "off" => false,
            val => {
                return Err(ContainerError::InvalidConfig(format!(
                    "AWG_BLOCK_UNROUTED_FAMILY={val} is not supported; expected on or off"
                )));
            }
        };

        let log_level = non_empty("LOG_LEVEL").unwrap_or_else(|| "info".to_string());
        let config_dir =
            PathBuf::from(non_empty("AWG_CONFIG_DIR").unwrap_or_else(|| "/config".to_string()));
        let conf_path = PathBuf::from(
            non_empty("AWG_CONF").unwrap_or_else(|| format!("/etc/amneziawg/{iface}.conf")),
        );
        let addr_file = PathBuf::from(format!("/etc/amneziawg/{iface}.addr"));
        let runtime_dir = PathBuf::from(
            non_empty("AWG_RUNTIME_DIR").unwrap_or_else(|| "/dev/shm/amnezia-rs".to_string()),
        );
        let proc_sys_ipv6 = PathBuf::from(
            non_empty("AWG_PROC_SYS_IPV6").unwrap_or_else(|| "/proc/sys/net/ipv6".to_string()),
        );
        let sys_class_net = PathBuf::from(
            non_empty("AWG_SYS_CLASS_NET").unwrap_or_else(|| "/sys/class/net".to_string()),
        );
        let awg_bin = non_empty("AWG_BIN").map(PathBuf::from);
        let awg_key = non_empty("AWG_KEY").map(ZeroizeGuard::new);
        let awg_addr = non_empty("AWG_ADDR");
        let wg_mtu = non_empty("WG_MTU");
        let tun_wait_ticks = parse_tun_wait_ticks(non_empty("AWG_TUN_WAIT_TICKS").as_deref());

        Ok(ContainerEnv {
            iface,
            mode,
            nat,
            block_unrouted_family,
            log_level,
            config_dir,
            conf_path,
            addr_file,
            runtime_dir,
            proc_sys_ipv6,
            sys_class_net,
            awg_bin,
            awg_key,
            awg_addr,
            wg_mtu,
            tun_wait_ticks,
        })
    }

    /// Builds [`ContainerEnv`] from the current process environment.
    pub fn from_process(iface_arg: Option<&str>) -> Result<Self, ContainerError> {
        Self::from_lookup(iface_arg, |k| std::env::var(k).ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn lookup_from<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        let map: HashMap<&str, &str> = pairs.iter().copied().collect();
        move |k| map.get(k).map(|v| (*v).to_string())
    }

    #[test]
    fn validate_iface_matches_entrypoint_rules() {
        for good in ["awg0", "wg_1", "a", "tun-0.1", "123456789012345"] {
            assert!(validate_iface(good), "expected valid iface {good:?}");
        }
        for bad in [
            "",
            "1234567890123456",
            "../etc/passwd",
            "a/b",
            ".",
            "..",
            ".hidden",
            "-f",
            "a..b",
            "awg 0",
            "awg*",
            "awg?",
        ] {
            assert!(!validate_iface(bad), "expected invalid iface {bad:?}");
        }
    }

    #[test]
    fn parse_tun_wait_ticks_defaults_and_leading_zeros() {
        assert_eq!(parse_tun_wait_ticks(None), 100);
        assert_eq!(parse_tun_wait_ticks(Some("")), 100);
        assert_eq!(parse_tun_wait_ticks(Some("0")), 100);
        assert_eq!(parse_tun_wait_ticks(Some("00")), 100);
        assert_eq!(parse_tun_wait_ticks(Some("05")), 5);
        assert_eq!(parse_tun_wait_ticks(Some("250")), 250);
        assert_eq!(parse_tun_wait_ticks(Some("abc")), 100);
        assert_eq!(parse_tun_wait_ticks(Some("-5")), 100);
        assert_eq!(parse_tun_wait_ticks(Some("+5")), 100);
        assert_eq!(parse_tun_wait_ticks(Some("99999999999999999999")), 100);
    }

    #[test]
    fn parse_addresses_and_ipv6_detection() {
        let addrs = parse_addresses(" 10.8.0.2/24,\t10.8.0.3/32\r\n fd00::2/64 , ");
        assert_eq!(addrs, vec!["10.8.0.2/24", "10.8.0.3/32", "fd00::2/64"]);
        assert!(has_ipv6_address(&addrs));
        assert!(!has_ipv6_address(&parse_addresses(
            "10.8.0.2/24, 192.168.1.2/32"
        )));
        assert!(parse_addresses(" , \t\r\n ").is_empty());
    }

    #[test]
    fn env_defaults_and_overrides() {
        let env = ContainerEnv::from_lookup(None, lookup_from(&[])).unwrap();
        assert_eq!(env.iface, "awg0");
        assert_eq!(env.mode, ContainerMode::Client);
        assert_eq!(env.nat, NatMode::Auto);
        assert!(env.block_unrouted_family);
        assert_eq!(env.log_level, "info");
        assert_eq!(env.config_dir, PathBuf::from("/config"));
        assert_eq!(env.conf_path, PathBuf::from("/etc/amneziawg/awg0.conf"));
        assert_eq!(env.addr_file, PathBuf::from("/etc/amneziawg/awg0.addr"));
        assert_eq!(env.runtime_dir, PathBuf::from("/dev/shm/amnezia-rs"));
        assert_eq!(env.proc_sys_ipv6, PathBuf::from("/proc/sys/net/ipv6"));
        assert_eq!(env.sys_class_net, PathBuf::from("/sys/class/net"));
        assert_eq!(env.tun_wait_ticks, 100);
        assert!(env.awg_key.is_none());

        let env = ContainerEnv::from_lookup(
            Some("wg1"),
            lookup_from(&[
                ("AWG_IFACE", "ignored"),
                ("AWG_MODE", "server"),
                ("AWG_NAT", "off"),
                ("AWG_BLOCK_UNROUTED_FAMILY", "off"),
                ("AWG_TUN_WAIT_TICKS", "05"),
                ("AWG_KEY", ""),
            ]),
        )
        .unwrap();
        assert_eq!(env.iface, "wg1");
        assert_eq!(env.mode, ContainerMode::Server);
        assert_eq!(env.nat, NatMode::Off);
        assert!(!env.block_unrouted_family);
        assert_eq!(env.conf_path, PathBuf::from("/etc/amneziawg/wg1.conf"));
        assert_eq!(env.addr_file, PathBuf::from("/etc/amneziawg/wg1.addr"));
        assert_eq!(env.tun_wait_ticks, 5);
        assert!(env.awg_key.is_none());

        // Empty CLI iface falls back to AWG_IFACE.
        let env =
            ContainerEnv::from_lookup(Some(""), lookup_from(&[("AWG_IFACE", "wg2")])).unwrap();
        assert_eq!(env.iface, "wg2");
    }

    #[test]
    fn env_rejects_invalid_values() {
        let err = ContainerEnv::from_lookup(Some("../bad"), lookup_from(&[])).unwrap_err();
        assert!(matches!(err, ContainerError::InvalidConfig(_)));

        let err =
            ContainerEnv::from_lookup(None, lookup_from(&[("AWG_MODE", "relay")])).unwrap_err();
        assert_eq!(
            err.to_string(),
            "AWG_MODE=relay is not supported; expected client or server"
        );

        let err =
            ContainerEnv::from_lookup(None, lookup_from(&[("AWG_NAT", "maybe")])).unwrap_err();
        assert_eq!(
            err.to_string(),
            "AWG_NAT=maybe is not supported; expected auto, on or off"
        );

        let err =
            ContainerEnv::from_lookup(None, lookup_from(&[("AWG_BLOCK_UNROUTED_FAMILY", "yes")]))
                .unwrap_err();
        assert_eq!(
            err.to_string(),
            "AWG_BLOCK_UNROUTED_FAMILY=yes is not supported; expected on or off"
        );
    }

    #[test]
    fn env_debug_redacts_awg_key() {
        const SENTINEL: &str = "vpn://SYNTHETIC_SECRET_KEY_MATERIAL_91C4";
        let env = ContainerEnv::from_lookup(None, lookup_from(&[("AWG_KEY", SENTINEL)])).unwrap();
        let dbg = format!("{env:?}");
        assert!(!dbg.contains(SENTINEL), "Debug leaked awg_key: {dbg}");
        assert!(
            dbg.contains("Some(\"<redacted>\")"),
            "Debug missing redaction: {dbg}"
        );
    }
}
