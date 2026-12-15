//! Profile discovery and selection (`AWG_KEY`, `/config`, or baked
//! `/etc/amneziawg/<iface>.conf`).

use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::container::env::{has_ipv6_address, parse_addresses, ContainerEnv};
use crate::container::{ContainerError, LogSink};
use crate::convert::{convert_with_options, ConvertOptions, InputKind};
use crate::ipc::MAX_UAPI_REQUEST;
use crate::util::ZeroizeGuard;

/// Where the selected profile originated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileSource {
    VpnKeyEnv { input: InputKind },
    ConvertedFile { path: PathBuf, input: InputKind },
    RawUapiFile { path: PathBuf },
    BakedFile { path: PathBuf },
}

/// Profile text and metadata selected by [`select_profile`].
///
/// Redacts `raw_text` in [`fmt::Debug`].
pub struct SelectedProfile {
    pub source: ProfileSource,
    pub source_label: String,
    pub raw_text: ZeroizeGuard<String>,
    pub addresses: Vec<String>,
    pub tunnel_v6: bool,
}

impl fmt::Debug for SelectedProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SelectedProfile")
            .field("source", &self.source)
            .field("source_label", &self.source_label)
            .field("raw_text", &"<redacted>")
            .field("addresses", &self.addresses)
            .field("tunnel_v6", &self.tunnel_v6)
            .finish()
    }
}

/// Lists candidate profile files in `dir`, ignoring dotfiles (including
/// Kubernetes ConfigMap `..data` entries), `README.txt`, and non-regular
/// entries. Returned paths are sorted lexicographically by filename.
pub fn find_profile_files(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let bytes = name.as_encoded_bytes();
        if bytes.starts_with(b".") || name == "README.txt" {
            continue;
        }
        let path = entry.path();
        if path.is_file() {
            files.push(path);
        }
    }
    files.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
    files
}

/// Returns `true` when `text` is a raw UAPI configuration body (at least one
/// `private_key=` line and no `[Interface]` INI header).
pub fn is_raw_uapi(text: &str) -> bool {
    let mut has_private_key = false;
    for raw_line in text.split('\n') {
        let cleaned;
        let line = if raw_line.contains('\r') {
            cleaned = raw_line.replace('\r', "");
            cleaned.as_str()
        } else {
            raw_line
        };
        if line.starts_with("private_key=") {
            has_private_key = true;
        }
        if line.trim().eq_ignore_ascii_case("[interface]") {
            return false;
        }
    }
    has_private_key
}

fn read_secret_open_file(
    file: std::fs::File,
    path: &Path,
) -> Result<ZeroizeGuard<String>, ContainerError> {
    if let Ok(meta) = file.metadata() {
        if meta.is_file() && meta.len() > MAX_UAPI_REQUEST as u64 {
            return Err(ContainerError::Profile(format!(
                "{} exceeds {} bytes",
                path.display(),
                MAX_UAPI_REQUEST
            )));
        }
    }
    let mut bytes = ZeroizeGuard::new(Vec::new());
    file.take((MAX_UAPI_REQUEST as u64) + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| {
            ContainerError::Profile(format!("failed to read {}: {err}", path.display()))
        })?;
    if bytes.len() > MAX_UAPI_REQUEST {
        return Err(ContainerError::Profile(format!(
            "{} exceeds {} bytes",
            path.display(),
            MAX_UAPI_REQUEST
        )));
    }
    let raw = std::mem::take(&mut *bytes);
    match String::from_utf8(raw) {
        Ok(s) => Ok(ZeroizeGuard::new(s)),
        Err(err) => {
            let mut invalid = err.into_bytes();
            crate::util::volatile_zero(&mut invalid);
            Err(ContainerError::Profile(format!(
                "{} is not valid UTF-8",
                path.display()
            )))
        }
    }
}

fn read_secret_file(path: &Path) -> Result<ZeroizeGuard<String>, ContainerError> {
    let file = std::fs::File::open(path).map_err(|err| {
        ContainerError::Profile(format!("failed to read {}: {err}", path.display()))
    })?;
    read_secret_open_file(file, path)
}

fn log_conversion_details(
    conv: &crate::convert::Conversion,
    source_label: &str,
    log: &mut dyn LogSink,
) {
    log.log(&format!(
        "profile: from {source_label} ({})",
        conv.input.describe()
    ));
    if let Some(m) = conv.mtu {
        log.log(&format!(
            "mtu: {m} from the profile ignored; set WG_MTU to override"
        ));
    }
    for note in &conv.notes {
        if let Some(ep) = note.strip_prefix("endpoint ") {
            log.log(&format!("endpoint: {ep}"));
        } else {
            log.log(note);
        }
    }
    for warn in &conv.warnings {
        log.log(&format!("WARN: {warn}"));
    }
}

/// Selects and prepares the profile according to container precedence rules,
/// allowing DNS resolution during conversion.
pub fn select_profile(
    env: &mut ContainerEnv,
    log: &mut dyn LogSink,
) -> Result<SelectedProfile, ContainerError> {
    select_profile_with_options(env, true, log)
}

/// Selects and prepares the profile according to container precedence rules:
/// `AWG_KEY` -> single file in `config_dir` -> baked `conf_path`.
///
/// Consumes and volatile-zeros `env.awg_key` as soon as conversion finishes.
pub fn select_profile_with_options(
    env: &mut ContainerEnv,
    allow_dns: bool,
    log: &mut dyn LogSink,
) -> Result<SelectedProfile, ContainerError> {
    let awg_key = env.awg_key.take();
    let found_files = find_profile_files(&env.config_dir);

    if let Some(key) = awg_key {
        for p in &found_files {
            log.log(&format!("file {} ignored: AWG_KEY is set", p.display()));
        }
        let conv_res = convert_with_options(
            &key,
            ConvertOptions {
                keep_mtu: false,
                allow_dns,
            },
        );
        drop(key);
        let mut conv = conv_res.map_err(|err| {
            ContainerError::Profile(format!("{err}; could not build the profile from AWG_KEY"))
        })?;

        log_conversion_details(&conv, "AWG_KEY", log);
        log.log(&format!(
            "WARN: AWG_KEY is visible in /export and /container print; a file in {} is not",
            env.config_dir.display()
        ));

        let addresses = match &env.awg_addr {
            Some(a) => parse_addresses(a),
            None => conv.addresses.clone(),
        };
        let tunnel_v6 = has_ipv6_address(&addresses);
        let raw_text = ZeroizeGuard::new(std::mem::take(&mut conv.config));
        return Ok(SelectedProfile {
            source: ProfileSource::VpnKeyEnv { input: conv.input },
            source_label: "AWG_KEY".to_string(),
            raw_text,
            addresses,
            tunnel_v6,
        });
    }

    if found_files.len() > 1 {
        let found_names = found_files
            .iter()
            .filter_map(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(" ");
        return Err(ContainerError::Profile(format!(
            "{} holds {} files ({}); keep only the profile",
            env.config_dir.display(),
            found_files.len(),
            found_names
        )));
    }

    if let Some(path) = found_files.into_iter().next() {
        let raw = read_secret_file(&path)?;
        let source_label = path.display().to_string();
        if is_raw_uapi(&raw) {
            log.log(&format!("profile: raw UAPI {}", path.display()));
            let addresses = env
                .awg_addr
                .as_deref()
                .map(parse_addresses)
                .unwrap_or_default();
            let tunnel_v6 = has_ipv6_address(&addresses);
            return Ok(SelectedProfile {
                source: ProfileSource::RawUapiFile { path },
                source_label,
                raw_text: raw,
                addresses,
                tunnel_v6,
            });
        }

        let conv_res = convert_with_options(
            &raw,
            ConvertOptions {
                keep_mtu: false,
                allow_dns,
            },
        );
        drop(raw);
        let mut conv = conv_res.map_err(|err| {
            ContainerError::Profile(format!(
                "{err}; could not build the profile from {}",
                path.display()
            ))
        })?;

        log_conversion_details(&conv, &source_label, log);
        let addresses = match &env.awg_addr {
            Some(a) => parse_addresses(a),
            None => conv.addresses.clone(),
        };
        let tunnel_v6 = has_ipv6_address(&addresses);
        let raw_text = ZeroizeGuard::new(std::mem::take(&mut conv.config));
        return Ok(SelectedProfile {
            source: ProfileSource::ConvertedFile {
                path,
                input: conv.input,
            },
            source_label,
            raw_text,
            addresses,
            tunnel_v6,
        });
    }

    match std::fs::File::open(&env.conf_path) {
        Ok(file) => {
            let raw_text = read_secret_open_file(file, &env.conf_path)?;
            log.log(&format!("profile: baked {}", env.conf_path.display()));
            let addresses = match &env.awg_addr {
                Some(a) => parse_addresses(a),
                None => std::fs::read_to_string(&env.addr_file)
                    .map(|s| parse_addresses(&s))
                    .unwrap_or_default(),
            };
            let tunnel_v6 = has_ipv6_address(&addresses);
            let source_label = env.conf_path.display().to_string();
            Ok(SelectedProfile {
                source: ProfileSource::BakedFile {
                    path: env.conf_path.clone(),
                },
                source_label,
                raw_text,
                addresses,
                tunnel_v6,
            })
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Err(ContainerError::Profile(
            format!(
                "no profile: put the file or key issued by the AmneziaVPN app into the directory mounted at {}, or set AWG_KEY",
                env.config_dir.display()
            ),
        )),
        Err(err) => Err(ContainerError::Profile(format!(
            "failed to read {}: {err}",
            env.conf_path.display()
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container::VecLog;
    use crate::crypto::PrivateKey;
    use std::sync::atomic::{AtomicU64, Ordering};

    static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    fn tempdir() -> PathBuf {
        let mut dir = std::env::temp_dir();
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        dir.push(format!("awg-profile-test-{}-{seq}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn base_env(root: &Path) -> ContainerEnv {
        let config_dir = root.join("config");
        let etc_dir = root.join("etc");
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::create_dir_all(&etc_dir).unwrap();
        ContainerEnv::from_lookup(None, |k| match k {
            "AWG_CONFIG_DIR" => Some(config_dir.display().to_string()),
            "AWG_CONF" => Some(etc_dir.join("awg0.conf").display().to_string()),
            _ => None,
        })
        .unwrap()
    }

    fn test_priv_hex() -> String {
        PrivateKey::from_bytes([1u8; 32]).to_hex()
    }

    fn test_pub_hex() -> String {
        PrivateKey::from_bytes([2u8; 32]).public_key().to_hex()
    }

    fn test_native_conf() -> String {
        let priv_hex = test_priv_hex();
        let pub_hex = test_pub_hex();
        format!(
            "[Interface]\nPrivateKey = {priv_hex}\nAddress = 10.8.0.2/24, fd00::2/64\nMTU = 1360\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = {pub_hex}\nEndpoint = 198.51.100.7:51820\nAllowedIPs = 0.0.0.0/0, ::/0\n"
        )
    }

    fn test_json_export() -> String {
        let priv_hex = test_priv_hex();
        let pub_hex = test_pub_hex();
        format!(
            r#"{{
                "containers": [{{
                    "container": "amnezia-awg",
                    "AmneziaWG": {{
                        "client_priv_key": "{priv_hex}",
                        "server_pub_key": "{pub_hex}",
                        "hostName": "198.51.100.7",
                        "port": "51820",
                        "client_ip": "10.9.0.2/32",
                        "allowed_ips": ["0.0.0.0/0"]
                    }}
                }}]
            }}"#
        )
    }

    fn pack_vpn_key(payload: &str) -> String {
        let compressed = miniz_oxide::deflate::compress_to_vec_zlib(payload.as_bytes(), 6);
        let mut raw = Vec::with_capacity(4 + compressed.len());
        raw.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        raw.extend_from_slice(&compressed);
        let b64_len = raw.len().div_ceil(3) * 4;
        let mut buf = vec![0u8; b64_len];
        crate::util::base64_raw_encode(&mut buf, &raw);
        let encoded_len = (raw.len() * 4).div_ceil(3);
        let std_b64 = std::str::from_utf8(&buf[..encoded_len]).unwrap();
        let url_b64 = std_b64.replace('+', "-").replace('/', "_");
        format!("vpn://{url_b64}")
    }

    #[test]
    fn find_profile_files_filters_and_sorts() {
        let root = tempdir();
        std::fs::write(root.join("README.txt"), "ignore").unwrap();
        std::fs::write(root.join(".keep"), "ignore").unwrap();
        std::fs::create_dir_all(root.join("..data")).unwrap();
        std::fs::create_dir_all(root.join("subdir")).unwrap();
        std::fs::write(root.join("z.conf"), "z").unwrap();
        std::fs::write(root.join("a.conf"), "a").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(root.join("a.conf"), root.join("b.link")).unwrap();

        let found = find_profile_files(&root);
        let names: Vec<_> = found
            .iter()
            .map(|p| p.file_name().unwrap().to_str().unwrap())
            .collect();
        #[cfg(unix)]
        assert_eq!(names, vec!["a.conf", "b.link", "z.conf"]);

        assert!(find_profile_files(&root.join("missing")).is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn is_raw_uapi_detects_raw_vs_ini_and_crlf() {
        assert!(is_raw_uapi("private_key=abc\npublic_key=def\n"));
        assert!(is_raw_uapi("private_key=abc\r\npublic_key=def\r\n"));
        assert!(!is_raw_uapi("[Interface]\nprivate_key=abc\n"));
        assert!(!is_raw_uapi("  [interface] \r\nprivate_key=abc\r\n"));
        assert!(!is_raw_uapi("{\"client_priv_key\": \"x\"}"));
        assert!(!is_raw_uapi("vpn://abc"));
        assert!(!is_raw_uapi(""));
    }

    #[test]
    fn select_profile_awg_key_takes_precedence_and_clears_key() {
        let root = tempdir();
        let mut env = base_env(&root);
        std::fs::write(env.config_dir.join("client.conf"), test_native_conf()).unwrap();
        std::fs::write(env.config_dir.join("README.txt"), "readme").unwrap();
        env.awg_key = Some(ZeroizeGuard::new(pack_vpn_key(&test_json_export())));

        let mut log = VecLog::new();
        let selected = select_profile_with_options(&mut env, false, &mut log).unwrap();
        assert!(env.awg_key.is_none(), "awg_key must be consumed");
        assert_eq!(
            selected.source,
            ProfileSource::VpnKeyEnv {
                input: InputKind::VpnKey
            }
        );
        assert_eq!(selected.source_label, "AWG_KEY");
        assert_eq!(selected.addresses, vec!["10.9.0.2/32"]);
        assert!(!selected.tunnel_v6);
        assert!(log.contains("client.conf ignored: AWG_KEY is set"));
        assert!(!log.contains("README.txt ignored"));
        assert!(log.contains("profile: from AWG_KEY (vpn key)"));
        assert!(log.contains("WARN: AWG_KEY is visible in /export and /container print"));

        let dbg = format!("{selected:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains(&test_priv_hex()));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn select_profile_awg_key_failure_still_consumes_key_and_redacts() {
        let root = tempdir();
        let mut env = base_env(&root);
        let bad_key = "SYNTHETIC_BAD_KEY_NO_LEAK";
        env.awg_key = Some(ZeroizeGuard::new(bad_key.to_string()));

        let mut log = VecLog::new();
        let err = select_profile_with_options(&mut env, false, &mut log).unwrap_err();
        assert!(env.awg_key.is_none(), "awg_key must be consumed on failure");
        let msg = err.to_string();
        assert!(msg.contains("could not build the profile from AWG_KEY"));
        assert!(!msg.contains(bad_key));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn select_profile_rejects_multiple_files_and_ignores_readme_and_dotfiles() {
        let root = tempdir();
        let mut env = base_env(&root);
        std::fs::write(env.config_dir.join("README.txt"), "doc").unwrap();
        std::fs::write(env.config_dir.join(".keep"), "").unwrap();
        std::fs::write(env.config_dir.join("one.conf"), "a").unwrap();
        std::fs::write(env.config_dir.join("two.conf"), "b").unwrap();

        let mut log = VecLog::new();
        let err = select_profile_with_options(&mut env, false, &mut log).unwrap_err();
        assert!(err
            .to_string()
            .contains("holds 2 files (one.conf two.conf); keep only the profile"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn select_profile_converted_file_and_awg_addr_override() {
        let root = tempdir();
        let mut env = base_env(&root);
        std::fs::write(env.config_dir.join("README.txt"), "doc").unwrap();
        std::fs::write(env.config_dir.join(".dot"), "ignored").unwrap();
        let conf_path = env.config_dir.join("client.conf");
        std::fs::write(&conf_path, test_native_conf()).unwrap();

        let mut log = VecLog::new();
        let selected = select_profile_with_options(&mut env, false, &mut log).unwrap();
        assert_eq!(
            selected.source,
            ProfileSource::ConvertedFile {
                path: conf_path.clone(),
                input: InputKind::NativeConf
            }
        );
        assert_eq!(selected.addresses, vec!["10.8.0.2/24", "fd00::2/64"]);
        assert!(selected.tunnel_v6);
        assert!(!selected.raw_text.starts_with("mtu="));
        assert!(log.contains("profile: from "));
        assert!(log.contains("(.conf file)"));
        assert!(log.contains("mtu: 1360 from the profile ignored; set WG_MTU to override"));
        assert!(log.contains("WARN: ignored wg-quick key DNS"));

        // AWG_ADDR overrides profile addresses.
        env.awg_addr = Some("10.1.0.2/24".to_string());
        let mut log2 = VecLog::new();
        let selected2 = select_profile_with_options(&mut env, false, &mut log2).unwrap();
        assert_eq!(selected2.addresses, vec!["10.1.0.2/24"]);
        assert!(!selected2.tunnel_v6);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn endpoint_pins_follow_effective_connected_prefixes() {
        use crate::container::analyze::analyze_profile;
        use crate::container::env::ContainerMode;

        let root = tempdir();
        let mut env = base_env(&root);
        let text = format!(
            "[Interface]\nPrivateKey = {}\nAddress = 198.51.100.2/24, 2001:db8:1::2/64\n\
             [Peer]\nPublicKey = {}\nEndpoint = 198.51.100.7:51820\nAllowedIPs = 10.1.0.0/16\n\
             [Peer]\nPublicKey = {}\nEndpoint = [2001:db8:1::7]:51820\nAllowedIPs = fd00::/64\n",
            test_priv_hex(),
            test_pub_hex(),
            PrivateKey::from_bytes([3; 32]).public_key().to_hex()
        );
        std::fs::write(env.config_dir.join("client.conf"), text).unwrap();
        for (addr, overlap) in [
            (None, true),
            (Some("198.51.100.2/32, 2001:db8:1::2/128"), false),
            (Some("198.51.100.3/28, 2001:db8:1::3/120"), true),
        ] {
            env.awg_addr = addr.map(str::to_string);
            for mode in [ContainerMode::Client, ContainerMode::Server] {
                let selected =
                    select_profile_with_options(&mut env, false, &mut VecLog::new()).unwrap();
                let eff = analyze_profile(selected, mode, "awg0").unwrap().effective;
                assert_eq!(eff.pin_eps_v4.len(), usize::from(overlap));
                assert_eq!(eff.pin_eps_v6.len(), usize::from(overlap));
                assert_eq!(eff.pin_eps_v4, eff.pin_eps_nondef_v4);
                assert_eq!(eff.pin_eps_v6, eff.pin_eps_nondef_v6);
                assert_eq!(eff.allowed_ips.len(), 2);
                assert!(!eff.full_v4 && !eff.full_v6);
            }
        }
        for addr in ["198.51.100.7/24", "2001:db8:1::7"] {
            env.awg_addr = Some(addr.into());
            let selected =
                select_profile_with_options(&mut env, false, &mut VecLog::new()).unwrap();
            let err = analyze_profile(selected, ContainerMode::Client, "awg0").unwrap_err();
            assert!(err.to_string().contains("matches active peer endpoint"));
        }
        // Some ip implementations read /024 as octal 20. Require decimal
        // CIDRs so the planner and the kernel always use the same prefix.
        env.awg_addr = Some("198.51.100.2/024".into());
        let selected = select_profile_with_options(&mut env, false, &mut VecLog::new()).unwrap();
        let err = analyze_profile(selected, ContainerMode::Client, "awg0").unwrap_err();
        assert!(matches!(err.error, ContainerError::InvalidConfig(_)));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn select_profile_json_export_in_config_dir() {
        let root = tempdir();
        let mut env = base_env(&root);
        let json_path = env.config_dir.join("export.json");
        std::fs::write(&json_path, test_json_export()).unwrap();

        let mut log = VecLog::new();
        let selected = select_profile_with_options(&mut env, false, &mut log).unwrap();
        assert_eq!(
            selected.source,
            ProfileSource::ConvertedFile {
                path: json_path,
                input: InputKind::AmneziaJson
            }
        );
        assert!(log.contains("(Amnezia JSON export)"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn select_profile_raw_uapi_ignores_addr_file_and_uses_awg_addr() {
        let root = tempdir();
        let mut env = base_env(&root);
        let raw_path = env.config_dir.join("raw.uapi");
        let raw_body = format!("mtu=1400\nprivate_key={}\n", test_priv_hex());
        std::fs::write(&raw_path, &raw_body).unwrap();
        env.addr_file = root.join("etc/awg0.addr");
        std::fs::write(&env.addr_file, "10.77.0.2/24\n").unwrap();

        let mut log = VecLog::new();
        let selected = select_profile_with_options(&mut env, false, &mut log).unwrap();
        assert_eq!(
            selected.source,
            ProfileSource::RawUapiFile {
                path: raw_path.clone()
            }
        );
        assert!(selected.addresses.is_empty());
        assert!(!selected.tunnel_v6);
        assert_eq!(*selected.raw_text, raw_body);
        assert!(log.contains("profile: raw UAPI"));

        env.awg_addr = Some("fd00::5/64".to_string());
        let selected2 = select_profile_with_options(&mut env, false, &mut log).unwrap();
        assert_eq!(selected2.addresses, vec!["fd00::5/64"]);
        assert!(selected2.tunnel_v6);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn select_profile_baked_conf_and_addr_file_and_missing_profile() {
        let root = tempdir();
        let mut env = base_env(&root);
        env.addr_file = root.join("etc/awg0.addr");

        // No baked file yet -> missing profile error.
        let mut log = VecLog::new();
        let err = select_profile_with_options(&mut env, false, &mut log).unwrap_err();
        assert!(err.to_string().starts_with("no profile:"));

        // Add baked conf and addr_file.
        let baked_body = format!("private_key={}\n", test_priv_hex());
        std::fs::write(&env.conf_path, &baked_body).unwrap();
        std::fs::write(&env.addr_file, "10.50.0.2/24, fd00:50::2/64\n").unwrap();

        let selected = select_profile_with_options(&mut env, false, &mut log).unwrap();
        assert_eq!(
            selected.source,
            ProfileSource::BakedFile {
                path: env.conf_path.clone()
            }
        );
        assert_eq!(selected.addresses, vec!["10.50.0.2/24", "fd00:50::2/64"]);
        assert!(selected.tunnel_v6);
        assert!(log.contains("profile: baked"));

        // AWG_ADDR overrides baked addr_file.
        env.awg_addr = Some("10.51.0.2/24".to_string());
        let selected2 = select_profile_with_options(&mut env, false, &mut log).unwrap();
        assert_eq!(selected2.addresses, vec!["10.51.0.2/24"]);
        assert!(!selected2.tunnel_v6);

        let _ = std::fs::remove_dir_all(&root);
    }
}
