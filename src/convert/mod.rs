//! `amnezia-rs convert` (T2.7): the AmneziaVPN app's export -> a `--config`
//! file. `config.rs` keeps the daemon's own startup file.

use std::fmt;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};

use crate::config::{parse_mtu, ConfigFile, MTU_PREFIX};
use crate::device::device::{Device, Logger};
use crate::ipc::IpcError;
use crate::util::ZeroizeGuard;

mod json;
mod keys;
mod native_conf;
mod vpn_key;

use keys::key_to_hex;

// ===========================================================================
// T2.7 — `amnezia-rs convert`: Amnezia app JSON export -> UAPI `set` text
// ===========================================================================
//
// Schema source (pinned from the Amnezia VPN client, `amnezia-vpn/amnezia-client`
// `dev` branch at commit `2a8242d3067d1fafcc5e17417c1eb98a430896d9`; the
// repository is **not** vendored under `third_party/`):
//
// * Field key strings: `client/core/utils/constants/configKeys.h:11-104`
//   (`client_priv_key`, `server_pub_key`, `hostName`, `port`, `psk_key`,
//   `allowed_ips`, `persistent_keep_alive`, and the uppercase AWG keys
//   `Jc`/`Jmin`/`Jmax`/`S1..S4`/`H1..H4`/`I1..I5`/`HeaderProtectionKey`/
//   `ContentPaddingAddition`/`RekeyAfterTime`/`RekeyTimeout`/`RejectAfterTime`/
//   `KeepaliveTimeout`/`MaxHandshakeAttempts`/`RandomTrailers`/`DisableCookies`).
// * Client serialization: `client/core/models/protocols/awgProtocolConfig.cpp:208-386`
//   (`AwgClientConfig::toJson`/`fromJson`).
// * Enclosing protocol object: `awgProtocolConfig.cpp:388-415` — server-level
//   AWG params at the top level, the client object in the JSON-encoded
//   `last_config` string.
// * Container nesting: `client/core/models/containerConfig.cpp:25-37`
//   (`{"container": "...", "AmneziaWG": {...}}`; the proto name for `Proto::Awg`
//   is `"AmneziaWG"`, `client/core/protocols/protocolUtils.cpp:63`).
// * Self-hosted export: `client/core/models/selfhosted/selfHostedAdminServerConfig.cpp:83-125`
//   (`{"containers": [...]}`).
//
// The reader accepts the bare client object, the `AmneziaWG` protocol object, a
// container object, or the full self-hosted export; it unwraps as needed.
// `config` (the native INI string) is deliberately ignored: this command is a
// structured-JSON convenience, and the UAPI parser is the single source of
// validation.

/// Failure parsing the dependency-free JSON subset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonParseError {
    /// Byte offset of the failure.
    pub offset: usize,
    /// Human-readable reason.
    pub message: String,
}

impl fmt::Display for JsonParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "malformed JSON at byte {}: {}",
            self.offset, self.message
        )
    }
}

impl std::error::Error for JsonParseError {}

/// Failure converting an Amnezia JSON export into UAPI text.
#[derive(Debug)]
pub enum ConvertError {
    /// The input was not valid JSON.
    Json(JsonParseError),
    /// A required Amnezia field was absent.
    MissingField(&'static str),
    /// A field was present but could not be mapped.
    Invalid(String),
    /// The generated UAPI text was rejected by the T1.13 parser.
    Validation(IpcError),
}

impl fmt::Display for ConvertError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConvertError::Json(err) => write!(f, "{err}"),
            ConvertError::MissingField(field) => {
                write!(f, "missing required field {field:?}")
            }
            ConvertError::Invalid(message) => write!(f, "{message}"),
            ConvertError::Validation(err) => {
                write!(f, "generated UAPI rejected by parser: {err}")
            }
        }
    }
}

impl std::error::Error for ConvertError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ConvertError::Json(err) => Some(err),
            ConvertError::Validation(err) => Some(err),
            ConvertError::MissingField(_) | ConvertError::Invalid(_) => None,
        }
    }
}

impl From<JsonParseError> for ConvertError {
    fn from(err: JsonParseError) -> Self {
        ConvertError::Json(err)
    }
}

/// Maximum accepted JSON input size: 1 MiB, far more than any app export holds.
const MAX_JSON_BYTES: usize = 1 << 20;
/// Maximum JSON nesting depth (bounds the recursive parser's stack use).
const MAX_JSON_DEPTH: usize = 64;

/// Largest input [`convert`] takes: 1 MiB, far more than anything the app issues.
pub const MAX_INPUT_BYTES: usize = MAX_JSON_BYTES;

/// What [`convert`] says about an input it cannot place.
const UNRECOGNISED: &str =
    "unrecognised input: expected a vpn:// key, an Amnezia JSON export or a .conf file";

/// Why [`convert`] refuses an Amnezia subscription key.
const SUBSCRIPTION: &str =
    "Amnezia subscription keys carry no tunnel settings and are not supported";

/// Whether `root` is the JSON of an Amnezia subscription key: a token for
/// Amnezia's servers (`auth_data`, `api_key`, `api_config`) and no tunnel
/// (`containers`), as the app tells them apart (`checkConfigFormat`,
/// `apiUtils.cpp:227-249`).
fn is_subscription(root: &json::Json) -> bool {
    root.get("containers").is_none()
        && ["auth_data", "api_key", "api_config"]
            .iter()
            .any(|key| root.get(key).is_some())
}

/// What [`convert`] read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputKind {
    /// A `vpn://` key.
    VpnKey,
    /// An Amnezia JSON export.
    AmneziaJson,
    /// A native `.conf` file (`[Interface]`, `[Peer]`).
    NativeConf,
}

impl InputKind {
    /// How `convert` and the container log name it.
    pub fn describe(self) -> &'static str {
        match self {
            InputKind::VpnKey => "vpn key",
            InputKind::AmneziaJson => "Amnezia JSON export",
            InputKind::NativeConf => ".conf file",
        }
    }
}

/// Options controlling [`convert_with_options`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConvertOptions {
    /// Write the profile's MTU as a leading `mtu=N` line when present.
    pub keep_mtu: bool,
    /// Allow DNS resolution of non-numeric peer endpoints during conversion.
    pub allow_dns: bool,
}

impl Default for ConvertOptions {
    fn default() -> Self {
        Self {
            keep_mtu: true,
            allow_dns: true,
        }
    }
}

/// The result of [`convert`] or [`convert_with_options`].
///
/// Redacts `config` in [`fmt::Debug`] and volatile-zeros its backing bytes on
/// [`Drop`] so converted private keys and preshared keys do not linger in
/// memory or diagnostic output.
#[derive(Clone, PartialEq, Eq)]
pub struct Conversion {
    /// What was read.
    pub input: InputKind,
    /// The `--config` text: a first line `mtu=N` when asked for and the
    /// profile names an MTU, then the UAPI `set` body.
    pub config: String,
    /// The profile's MTU, whether `config` carries it or not.
    pub mtu: Option<u32>,
    /// The tunnel addresses as CIDRs, in the profile's order; empty when the
    /// profile names none.
    pub addresses: Vec<String>,
    /// Non-fatal warnings (e.g. ignored `wg-quick`-only `[Interface]` keys).
    pub warnings: Vec<String>,
    /// Informational notes (e.g. DNS endpoint resolution results).
    pub notes: Vec<String>,
}

impl fmt::Debug for Conversion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Conversion")
            .field("input", &self.input)
            .field("config", &"<redacted>")
            .field("mtu", &self.mtu)
            .field("addresses", &self.addresses)
            .field("warnings", &self.warnings)
            .field("notes", &self.notes)
            .finish()
    }
}

impl Drop for Conversion {
    fn drop(&mut self) {
        crate::util::volatile_zero_string(&mut self.config);
    }
}

/// Converts what the AmneziaVPN app issues into a `--config` file, validated
/// through the daemon's own parser. `keep_mtu` writes the profile's MTU as
/// the first line; without it the MTU is only reported.
pub fn convert(input: &str, keep_mtu: bool) -> Result<Conversion, ConvertError> {
    convert_with_options(
        input,
        ConvertOptions {
            keep_mtu,
            allow_dns: true,
        },
    )
}

/// Converts what the AmneziaVPN app issues into a `--config` file using the
/// supplied [`ConvertOptions`], validated through the daemon's own parser.
pub fn convert_with_options(
    input: &str,
    options: ConvertOptions,
) -> Result<Conversion, ConvertError> {
    if input.len() > MAX_INPUT_BYTES {
        return Err(ConvertError::Invalid(format!(
            "input is {} bytes, exceeding the {MAX_INPUT_BYTES}-byte limit",
            input.len()
        )));
    }
    let text = input.strip_prefix('\u{feff}').unwrap_or(input).trim();
    let unpacked: ZeroizeGuard<String>;
    let (from_key, text) = if text.starts_with(vpn_key::PREFIX) {
        unpacked = ZeroizeGuard::new(vpn_key::unpack(text)?);
        let stripped = unpacked.strip_prefix('\u{feff}').unwrap_or(&unpacked);
        (true, stripped.trim())
    } else {
        (false, text)
    };
    let kind = |own| if from_key { InputKind::VpnKey } else { own };
    if text.starts_with('{') {
        let root = json::parse(text)?;
        if is_subscription(&root) {
            return Err(ConvertError::Invalid(SUBSCRIPTION.to_string()));
        }
        return convert_json(&root, kind(InputKind::AmneziaJson), options);
    }
    if native_conf::is_native_conf(text) {
        let conf = native_conf::read(text)?;
        return convert_native_conf(kind(InputKind::NativeConf), &conf, options);
    }
    if native_conf::looks_like_conf_without_interface(text) {
        return Err(ConvertError::Invalid(
            "malformed .conf file: missing [Interface] section".to_string(),
        ));
    }
    Err(ConvertError::Invalid(UNRECOGNISED.to_string()))
}

/// The JSON export path: the export's wrappers down to the client and
/// protocol objects, then [`emit_and_validate`].
fn convert_json(
    root: &json::Json,
    input: InputKind,
    options: ConvertOptions,
) -> Result<Conversion, ConvertError> {
    let protocol = locate_protocol_config(root)?;
    let client = locate_client_config(protocol)?;
    let mtu = export_mtu(&client, protocol)?;
    let mut notes = Vec::new();
    let uapi = ZeroizeGuard::new(build_uapi(
        &client,
        protocol,
        options.allow_dns,
        &mut notes,
    )?);
    let addresses = tunnel_addresses(&client, protocol)?;
    emit_and_validate(
        input,
        mtu,
        &uapi,
        addresses,
        Vec::new(),
        notes,
        options.keep_mtu,
    )
}

/// The native `.conf` path (client or server): emits UAPI for `[Interface]`
/// and `0..N` `[Peer]` blocks, then validates via [`emit_and_validate`].
fn convert_native_conf(
    input: InputKind,
    conf: &native_conf::NativeConf,
    options: ConvertOptions,
) -> Result<Conversion, ConvertError> {
    let mtu = match conf.interface.mtu.as_deref() {
        Some(value) => parse_mtu(value.trim_matches([' ', '\t']))
            .map(Some)
            .map_err(|err| {
                ConvertError::Invalid(format!("invalid mtu in the .conf file: {err}"))
            })?,
        None => None,
    };
    let mut notes = Vec::new();
    let uapi = ZeroizeGuard::new(build_native_conf_uapi(conf, options.allow_dns, &mut notes)?);
    let addresses = conf
        .interface
        .addresses
        .iter()
        .map(|entry| cidr(entry))
        .collect::<Result<Vec<_>, _>>()?;
    let warnings = conf
        .interface
        .ignored_keys
        .iter()
        .map(|key| {
            format!("ignored wg-quick key {key} in [Interface] (not executed by amnezia-rs)")
        })
        .collect();
    emit_and_validate(
        input,
        mtu,
        &uapi,
        addresses,
        warnings,
        notes,
        options.keep_mtu,
    )
}

/// Prepends `mtu=` when requested, validates the generated UAPI body through
/// [`Device::ipc_set`], and packages the [`Conversion`].
fn emit_and_validate(
    input: InputKind,
    mtu: Option<u32>,
    uapi: &str,
    addresses: Vec<String>,
    warnings: Vec<String>,
    notes: Vec<String>,
    keep_mtu: bool,
) -> Result<Conversion, ConvertError> {
    let mut config = ZeroizeGuard::new(match mtu {
        Some(mtu) if keep_mtu => format!("{MTU_PREFIX}{mtu}\n"),
        _ => String::new(),
    });
    config.push_str(uapi);
    validate_config(&config)?;
    Ok(Conversion {
        input,
        config: config.into_inner(),
        mtu,
        addresses,
        warnings,
        notes,
    })
}

/// The tunnel addresses: `client_ip` (the app's name for a `.conf` file's
/// `Address`), split on commas, spaces and tabs.
fn tunnel_addresses(client: &json::Json, server: &json::Json) -> Result<Vec<String>, ConvertError> {
    let Some(value) = optional_string(client, server, &["client_ip"])? else {
        return Ok(Vec::new());
    };
    value
        .split([',', ' ', '\t'])
        .filter(|part| !part.is_empty())
        .map(cidr)
        .collect()
}

/// `text` as `address/prefix`; an address without a prefix gets the full
/// length, /32 or /128.
fn cidr(text: &str) -> Result<String, ConvertError> {
    let (address, prefix) = parse_tunnel_address(text).ok_or_else(|| {
        ConvertError::Invalid(format!("tunnel address {text:?} is not an IP address"))
    })?;
    Ok(format!("{address}/{prefix}"))
}

/// Use the same address and prefix rules for profile conversion and for
/// planning connected routes from container address overrides.
pub(crate) fn parse_tunnel_address(text: &str) -> Option<(IpAddr, u8)> {
    let (address, prefix) = match text.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix)),
        None => (text, None),
    };
    let address: IpAddr = address.parse().ok()?;
    let full = if address.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix {
        Some(prefix) => crate::ipc::parse_prefix_len(prefix, full)?,
        None => full,
    };
    Some((address, prefix))
}

/// Amnezia JSON AWG key -> UAPI device key, in emission order (the T1.13 `get`
/// order: junk, paddings, magic headers, i-chain, then the v3 keys).
const AMNEZIA_AWG_KEYS: &[(&str, &str)] = &[
    ("Jc", "jc"),
    ("Jmin", "jmin"),
    ("Jmax", "jmax"),
    ("S1", "s1"),
    ("S2", "s2"),
    ("S3", "s3"),
    ("S4", "s4"),
    ("H1", "h1"),
    ("H2", "h2"),
    ("H3", "h3"),
    ("H4", "h4"),
    ("I1", "i1"),
    ("I2", "i2"),
    ("I3", "i3"),
    ("I4", "i4"),
    ("I5", "i5"),
    ("HeaderProtectionKey", "header_protection_key"),
    ("ContentPaddingAddition", "content_padding_addition"),
    ("RekeyAfterTime", "rekey_after_time"),
    ("RekeyTimeout", "rekey_timeout"),
    ("RejectAfterTime", "reject_after_time"),
    ("KeepaliveTimeout", "keepalive_timeout"),
    ("MaxHandshakeAttempts", "max_handshake_attempts"),
    ("RandomTrailers", "random_trailers"),
    ("DisableCookies", "disable_cookies"),
];

/// Converts an Amnezia app JSON export (AmneziaWG protocol) into the UAPI `set`
/// body accepted by [`Device::ipc_set`], validating it through that parser.
///
/// The returned text contains no `set=1` header, exactly like
/// [`crate::config::apply_uapi_file`] expects. It starts with `private_key=`, or with a
/// Rust-only line `mtu=N` when the export names an MTU (see [`ConfigFile`]).
pub fn convert_amnezia_json(json_text: &str) -> Result<String, ConvertError> {
    if json_text.len() > MAX_JSON_BYTES {
        return Err(ConvertError::Invalid(format!(
            "JSON input is {} bytes, exceeding the {MAX_JSON_BYTES}-byte limit",
            json_text.len()
        )));
    }
    let root = json::parse(json_text)?;
    if is_subscription(&root) {
        return Err(ConvertError::Invalid(SUBSCRIPTION.to_string()));
    }
    let mut conversion = convert_json(&root, InputKind::AmneziaJson, ConvertOptions::default())?;
    Ok(std::mem::take(&mut conversion.config))
}

/// The export's MTU: `mtu` in the client config, which
/// `AwgClientConfig::toJson` writes only when set (`awgProtocolConfig.cpp:250-252`)
/// and AmneziaVPN on Android reads back, using 1280 without one (`Wireguard.kt`
/// `optStringOrNull("mtu")`). An empty value is no value, as there.
fn export_mtu(client: &json::Json, server: &json::Json) -> Result<Option<u32>, ConvertError> {
    let Some(value) = optional_string(client, server, &["mtu"])? else {
        return Ok(None);
    };
    parse_mtu(value.trim_matches([' ', '\t']))
        .map(Some)
        .map_err(|err| ConvertError::Invalid(format!("invalid mtu in the export: {err}")))
}

/// Descends the known Amnezia export wrappers to the `AmneziaWG` protocol
/// object (or returns `root` when already one).
fn locate_protocol_config(root: &json::Json) -> Result<&json::Json, ConvertError> {
    if let Some(containers) = root.get("containers").and_then(json::Json::as_array) {
        for container in containers {
            for key in ["AmneziaWG", "awg"] {
                if let Some(protocol) = container.get(key) {
                    if protocol.as_object().is_some() {
                        return Ok(protocol);
                    }
                }
            }
            let name = container
                .get("container")
                .and_then(json::Json::as_str)
                .unwrap_or("");
            if name.to_ascii_lowercase().contains("awg") {
                return Ok(container);
            }
        }
        return Err(ConvertError::Invalid(
            "no AmneziaWG container found in export".to_string(),
        ));
    }

    for key in ["AmneziaWG", "awg"] {
        if let Some(protocol) = root.get(key) {
            if protocol.as_object().is_some() {
                return Ok(protocol);
            }
        }
    }
    Ok(root)
}

/// Returns the client config object: the JSON-decoded `last_config`, or the
/// protocol object itself when no `last_config` is present.
fn locate_client_config(protocol: &json::Json) -> Result<json::Json, ConvertError> {
    match protocol.get("last_config") {
        Some(json::Json::String(text)) if !text.trim().is_empty() => Ok(json::parse(text)?),
        Some(value) if value.as_object().is_some() => Ok(value.clone()),
        _ => Ok(protocol.clone()),
    }
}

/// Builds the UAPI `set` body from the client/server JSON objects.
fn build_uapi(
    client: &json::Json,
    server: &json::Json,
    allow_dns: bool,
    notes: &mut Vec<String>,
) -> Result<String, ConvertError> {
    let private_key = ZeroizeGuard::new(required_string(
        client,
        server,
        &["client_priv_key", "private_key"],
        "client_priv_key",
    )?);
    let server_public_key = required_string(
        client,
        server,
        &["server_pub_key", "server_public_key"],
        "server_pub_key",
    )?;
    let endpoint = endpoint_string(client, server, allow_dns, notes)?;

    let mut out = ZeroizeGuard::new(String::new());
    push_line(
        &mut out,
        "private_key",
        &key_to_hex(&private_key, "the private key")?,
    )?;
    for (amnezia_key, uapi_key) in AMNEZIA_AWG_KEYS {
        if let Some(raw) = awg_value(client, server, amnezia_key)? {
            let raw = ZeroizeGuard::new(raw);
            let value = format_awg_value(amnezia_key, &raw)?;
            push_line(&mut out, uapi_key, &value)?;
        }
    }

    push_line(
        &mut out,
        "public_key",
        &key_to_hex(&server_public_key, "the server's public key")?,
    )?;
    if let Some(psk) = optional_string(client, server, &["psk_key", "preshared_key"])? {
        let psk = ZeroizeGuard::new(psk);
        push_line(
            &mut out,
            "preshared_key",
            &key_to_hex(&psk, "the preshared key")?,
        )?;
    }
    push_line(&mut out, "endpoint", &endpoint)?;
    if let Some(keepalive) = optional_string(
        client,
        server,
        &["persistent_keep_alive", "persistent_keepalive_interval"],
    )? {
        push_line(&mut out, "persistent_keepalive_interval", &keepalive)?;
    }
    for prefix in allowed_ips(client, server)? {
        push_line(&mut out, "allowed_ip", &prefix)?;
    }
    Ok(out.into_inner())
}

/// Builds the UAPI `set` body from a parsed native `.conf` (`[Interface]` and
/// `0..N` `[Peer]` blocks).
fn build_native_conf_uapi(
    conf: &native_conf::NativeConf,
    allow_dns: bool,
    notes: &mut Vec<String>,
) -> Result<String, ConvertError> {
    let private_key = conf
        .interface
        .private_key
        .as_deref()
        .ok_or(ConvertError::MissingField("PrivateKey"))?;
    let mut out = ZeroizeGuard::new(String::new());
    push_line(
        &mut out,
        "private_key",
        &key_to_hex(private_key, "the private key")?,
    )?;
    if let Some(port) = &conf.interface.listen_port {
        push_line(&mut out, "listen_port", port)?;
    }
    if let Some(fwmark) = &conf.interface.fwmark {
        let formatted = format_fwmark(fwmark)?;
        push_line(&mut out, "fwmark", &formatted)?;
    }
    for (amnezia_key, uapi_key) in AMNEZIA_AWG_KEYS {
        if let Some(raw) = conf.interface.awg_value(amnezia_key) {
            let value = format_awg_value(amnezia_key, raw)?;
            push_line(&mut out, uapi_key, &value)?;
        }
    }

    for peer in &conf.peers {
        let public_key = peer
            .public_key
            .as_deref()
            .ok_or(ConvertError::MissingField("PublicKey"))?;
        push_line(
            &mut out,
            "public_key",
            &key_to_hex(public_key, "the peer's public key")?,
        )?;
        if let Some(psk) = &peer.preshared_key {
            push_line(
                &mut out,
                "preshared_key",
                &key_to_hex(psk, "the preshared key")?,
            )?;
        }
        if let Some(key) = &peer.relay_key {
            push_line(&mut out, "relay_key", &key_to_hex(key, "the relay key")?)?;
        }
        if let Some(path) = &peer.relay_path {
            push_line(&mut out, "relay_path", path)?;
        }
        if let Some(endpoint) = &peer.endpoint {
            let resolved = resolve_endpoint(&native_conf::with_port(endpoint), allow_dns, notes)?;
            push_line(&mut out, "endpoint", &resolved)?;
        }
        if let Some(keepalive) = &peer.persistent_keepalive {
            push_line(&mut out, "persistent_keepalive_interval", keepalive)?;
        }
        for prefix in &peer.allowed_ips {
            let normalized = normalize_allowed_ip(prefix)?;
            push_line(&mut out, "allowed_ip", &normalized)?;
        }
    }
    Ok(out.into_inner())
}

/// Formats a `.conf` `FwMark` value (`off`, `0x...` hex, or unsigned decimal
/// `u32`) as a canonical decimal UAPI `fwmark=` value.
fn format_fwmark(raw: &str) -> Result<String, ConvertError> {
    if raw.contains(['\n', '\r']) {
        return Err(ConvertError::Invalid(
            "the value for fwmark holds a line break, which would add profile lines of its own"
                .to_string(),
        ));
    }
    if raw.contains('\0') {
        return Err(ConvertError::Invalid(
            "the value for fwmark holds a NUL byte".to_string(),
        ));
    }
    let value = raw.trim_matches([' ', '\t']);
    if value.eq_ignore_ascii_case("off") {
        return Ok("0".to_string());
    }
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ConvertError::Invalid("invalid FwMark value".to_string()));
        }
        let mark = u32::from_str_radix(hex, 16)
            .map_err(|_| ConvertError::Invalid("invalid FwMark value".to_string()))?;
        return Ok(mark.to_string());
    }
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ConvertError::Invalid("invalid FwMark value".to_string()));
    }
    let mark: u32 = value
        .parse()
        .map_err(|_| ConvertError::Invalid("invalid FwMark value".to_string()))?;
    Ok(mark.to_string())
}

fn check_allowed_ip_control_chars(raw: &str) -> Result<(), ConvertError> {
    if raw.contains(['\n', '\r']) {
        return Err(ConvertError::Invalid(
            "the value for allowed_ip holds a line break, which would add profile lines of its own"
                .to_string(),
        ));
    }
    if raw.contains('\0') {
        return Err(ConvertError::Invalid(
            "the value for allowed_ip holds a NUL byte".to_string(),
        ));
    }
    Ok(())
}

/// Normalizes an `AllowedIPs` / `allowed_ips` entry: rejects line breaks, NUL
/// bytes, and UAPI `-`-prefixed removal syntax; trims horizontal whitespace;
/// and normalizes bare IPs (e.g. `10.8.0.2` -> `10.8.0.2/32`) to match
/// `wg setconf`. Values with `/` pass through to UAPI CIDR validation.
fn normalize_allowed_ip(raw: &str) -> Result<String, ConvertError> {
    check_allowed_ip_control_chars(raw)?;
    let trimmed = raw.trim_matches([' ', '\t']);
    if trimmed.starts_with('-') {
        return Err(ConvertError::Invalid(
            "allowed_ip removal syntax ('-') is not supported in profiles".to_string(),
        ));
    }
    if !trimmed.contains('/') {
        if let Ok(address) = trimmed.parse::<IpAddr>() {
            let len = if address.is_ipv4() { 32 } else { 128 };
            return Ok(format!("{address}/{len}"));
        }
    }
    Ok(trimmed.to_string())
}

/// Formats an AmneziaWG device field value for UAPI emission.
fn format_awg_value(amnezia_key: &str, raw: &str) -> Result<ZeroizeGuard<String>, ConvertError> {
    match amnezia_key {
        "HeaderProtectionKey" => key_to_hex(raw, "the header protection key"),
        "RandomTrailers" | "DisableCookies" => Ok(ZeroizeGuard::new(
            parse_toggle(amnezia_key, raw)?.to_string(),
        )),
        _ => Ok(ZeroizeGuard::new(raw.to_string())),
    }
}

/// Whether a JSON value should be treated as unset (`null` or
/// horizontal-whitespace-only string) so `client` falls back to `server`.
/// Line breaks and other control characters are NOT treated as unset so they
/// fail closed instead of silently falling back.
fn is_unset(value: &json::Json) -> bool {
    match value {
        json::Json::Null => true,
        json::Json::String(text) => text.trim_matches([' ', '\t']).is_empty(),
        _ => false,
    }
}

/// Extracts a scalar string for `key` from a single JSON object.
///
/// Returns `Ok(None)` when absent or unset (`null` / horizontal whitespace),
/// `Ok(Some(_))` for a scalar (`String`/`Number`/`Bool`), and
/// `Err(ConvertError::Invalid(_))` for a non-scalar (`Array`/`Object`).
fn scalar_on(obj: &json::Json, key: &str) -> Result<Option<String>, ConvertError> {
    let Some(value) = obj.get(key).filter(|value| !is_unset(value)) else {
        return Ok(None);
    };
    value
        .scalar_string()
        .map(Some)
        .ok_or_else(|| ConvertError::Invalid(format!("field {key:?} must be a scalar value")))
}

/// A non-empty scalar for `key`, preferring `client` over `server`, or `None`.
fn scalar(
    client: &json::Json,
    server: &json::Json,
    key: &str,
) -> Result<Option<String>, ConvertError> {
    if let Some(value) = scalar_on(client, key)? {
        return Ok(Some(value));
    }
    scalar_on(server, key)
}

/// First set scalar among `aliases` on a single JSON object.
fn optional_string_on(obj: &json::Json, aliases: &[&str]) -> Result<Option<String>, ConvertError> {
    for alias in aliases {
        if let Some(value) = scalar_on(obj, alias)? {
            return Ok(Some(value));
        }
    }
    Ok(None)
}

/// A non-empty scalar among `aliases`, checking all `aliases` on `client`
/// before falling back to `server`, or a [`ConvertError::MissingField`].
fn required_string(
    client: &json::Json,
    server: &json::Json,
    aliases: &[&str],
    field: &'static str,
) -> Result<String, ConvertError> {
    optional_string(client, server, aliases)?.ok_or(ConvertError::MissingField(field))
}

/// A non-empty scalar among `aliases`, checking all `aliases` on `client`
/// before falling back to `server`, or `None`.
fn optional_string(
    client: &json::Json,
    server: &json::Json,
    aliases: &[&str],
) -> Result<Option<String>, ConvertError> {
    if let Some(value) = optional_string_on(client, aliases)? {
        return Ok(Some(value));
    }
    optional_string_on(server, aliases)
}

/// An AWG field from JSON, mapping toggles to UAPI booleans.
fn awg_value(
    client: &json::Json,
    server: &json::Json,
    key: &str,
) -> Result<Option<String>, ConvertError> {
    scalar(client, server, key)
}

/// Parses an AmneziaWG boolean toggle (`RandomTrailers`, `DisableCookies`) via
/// a strict case-insensitive allowlist (`on`/`true`/`1`/`t` -> `true`;
/// `off`/`false`/`0`/`f` -> `false`). Rejects line breaks, control characters,
/// and unrecognized values without echoing raw input.
fn parse_toggle(key: &str, value: &str) -> Result<bool, ConvertError> {
    if value.contains(['\n', '\r']) {
        return Err(ConvertError::Invalid(format!(
            "the value for {key} holds a line break, which would add profile lines of its own"
        )));
    }
    if value.chars().any(char::is_control) {
        return Err(ConvertError::Invalid(format!(
            "invalid boolean value for {key}: control characters are not allowed"
        )));
    }
    match value.trim_matches(' ').to_ascii_lowercase().as_str() {
        "on" | "true" | "1" | "t" => Ok(true),
        "off" | "false" | "0" | "f" => Ok(false),
        _ => Err(ConvertError::Invalid(format!(
            "invalid boolean value for {key}: expected one of on, off, true, false, 1, 0, t, f"
        ))),
    }
}

/// Parses a peer endpoint port (`1..=65535`) as unsigned ASCII decimal digits,
/// rejecting signs (`+`/`-`), port `0`, floats, and non-digit text.
fn parse_port(text: &str) -> Result<u16, ConvertError> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ConvertError::Invalid(
            "invalid port: expected an integer from 1 to 65535".to_string(),
        ));
    }
    let port: u16 = text.parse().map_err(|_| {
        ConvertError::Invalid("invalid port: expected an integer from 1 to 65535".to_string())
    })?;
    if port == 0 {
        return Err(ConvertError::Invalid(
            "invalid port: expected an integer from 1 to 65535".to_string(),
        ));
    }
    Ok(port)
}

/// Builds a numeric `ip:port` endpoint from `endpoint`, or `hostName` + `port`.
///
/// Prefers `client`'s `endpoint` or `hostName` aliases before falling back to
/// `server`'s `endpoint` or `hostName` aliases so a client override cannot be
/// shadowed by a server `endpoint` or mixed with a server host.
///
/// The UAPI parser accepts numeric `SocketAddr` only (`ipc.rs`, T1.13 note 5:
/// no DNS on the single-threaded loop). The Amnezia `hostName` may be a DNS
/// name, so it is resolved here, at convert time, via `getaddrinfo`
/// ([`ToSocketAddrs`]). The emitted UAPI text stays numeric and Go-compatible.
fn endpoint_string(
    client: &json::Json,
    server: &json::Json,
    allow_dns: bool,
    notes: &mut Vec<String>,
) -> Result<String, ConvertError> {
    const HOST_ALIASES: &[&str] = &["hostName", "host_name", "hostname"];
    let build_host_port = |host: String| -> Result<String, ConvertError> {
        if host.contains(['\n', '\r', '\0']) {
            return Err(ConvertError::Invalid(
                "endpoint host contains invalid control characters".to_string(),
            ));
        }
        let port = required_string(client, server, &["port"], "port")?;
        let port = parse_port(port.trim_matches([' ', '\t']))?;
        Ok(join_host_port(host.trim_matches([' ', '\t']), port))
    };

    let candidate = if let Some(endpoint) = optional_string_on(client, &["endpoint"])? {
        endpoint
    } else if let Some(host) = optional_string_on(client, HOST_ALIASES)? {
        build_host_port(host)?
    } else if let Some(endpoint) = optional_string_on(server, &["endpoint"])? {
        endpoint
    } else {
        let host = optional_string_on(server, HOST_ALIASES)?
            .ok_or(ConvertError::MissingField("hostName"))?;
        build_host_port(host)?
    };
    resolve_endpoint(&candidate, allow_dns, notes)
}

/// Splits `host:port` or `[host]:port` without invoking DNS.
fn split_endpoint_host_port(candidate: &str) -> Option<(&str, &str)> {
    if let Some(rest) = candidate.strip_prefix('[') {
        let (host, port) = rest.split_once("]:")?;
        if host.is_empty() || host.contains(['[', ']']) {
            return None;
        }
        Some((host, port))
    } else {
        let (host, port) = candidate.rsplit_once(':')?;
        if host.is_empty() || host.contains([':', '[', ']']) {
            return None;
        }
        Some((host, port))
    }
}

/// Ensures a resolved peer endpoint has a non-zero port and no IPv6 zone scope.
fn validate_resolved_addr(addr: SocketAddr) -> Result<String, ConvertError> {
    if addr.port() == 0 {
        return Err(ConvertError::Invalid(
            "invalid port: expected an integer from 1 to 65535".to_string(),
        ));
    }
    if matches!(addr, SocketAddr::V6(v6) if v6.scope_id() != 0) {
        return Err(ConvertError::Invalid(
            "scoped IPv6 endpoints (%zone) are not supported".to_string(),
        ));
    }
    Ok(addr.to_string())
}

/// Resolves `candidate` (`host:port`) to a numeric `SocketAddr`.
///
/// A numeric literal is returned as-is; a DNS name is resolved with the first
/// `getaddrinfo` result when `allow_dns` is `true` (recording the mapping in
/// `notes`), or rejected when `allow_dns` is `false`. Rejects control
/// characters, port `0`, signed ports, and scoped IPv6 `%zone` endpoints.
fn resolve_endpoint(
    candidate: &str,
    allow_dns: bool,
    notes: &mut Vec<String>,
) -> Result<String, ConvertError> {
    let candidate = candidate.trim_matches([' ', '\t']);
    if candidate.contains(['\n', '\r', '\0']) {
        return Err(ConvertError::Invalid(
            "endpoint contains invalid control characters".to_string(),
        ));
    }
    if candidate.contains('%') {
        return Err(ConvertError::Invalid(
            "scoped IPv6 endpoints (%zone) are not supported".to_string(),
        ));
    }
    let (host, port_str) = split_endpoint_host_port(candidate).ok_or_else(|| {
        ConvertError::Invalid(format!(
            "invalid endpoint {candidate:?}: expected host:port"
        ))
    })?;
    let port = parse_port(port_str)?;
    let canonical = join_host_port(host, port);
    if let Ok(addr) = canonical.parse::<SocketAddr>() {
        return validate_resolved_addr(addr);
    }
    if !allow_dns {
        return Err(ConvertError::Invalid(format!(
            "endpoint {candidate:?} requires DNS resolution, which is disabled (--no-dns)"
        )));
    }
    match (host, port).to_socket_addrs() {
        Ok(mut addrs) => {
            let addr = addrs.next().ok_or_else(|| {
                ConvertError::Invalid(format!(
                    "endpoint {candidate:?} did not resolve to any address"
                ))
            })?;
            let resolved = validate_resolved_addr(addr)?;
            notes.push(format!("endpoint {canonical} -> {resolved}"));
            Ok(resolved)
        }
        Err(err) => Err(ConvertError::Invalid(format!(
            "failed to resolve endpoint {candidate:?}: {err}"
        ))),
    }
}

/// Brackets an IPv6 literal before appending the port.
fn join_host_port(host: &str, port: u16) -> String {
    if host.starts_with('[') || !host.contains(':') {
        format!("{host}:{port}")
    } else {
        format!("[{host}]:{port}")
    }
}

/// Parses one JSON `allowed_ips` value (`null`, array of strings, or
/// comma/space/tab-separated string) into normalized CIDR prefixes.
fn parse_allowed_ips_value(value: &json::Json) -> Result<Vec<String>, ConvertError> {
    match value {
        json::Json::Null => Ok(Vec::new()),
        json::Json::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let raw = item.as_str().ok_or_else(|| {
                    ConvertError::Invalid("allowed_ips entries must be strings".to_string())
                })?;
                check_allowed_ip_control_chars(raw)?;
                let trimmed = raw.trim_matches([' ', '\t']);
                if !trimmed.is_empty() {
                    out.push(normalize_allowed_ip(trimmed)?);
                }
            }
            Ok(out)
        }
        json::Json::String(text) => {
            check_allowed_ip_control_chars(text)?;
            let mut out = Vec::new();
            for part in text.split([',', ' ', '\t']).filter(|part| !part.is_empty()) {
                out.push(normalize_allowed_ip(part)?);
            }
            Ok(out)
        }
        _ => Err(ConvertError::Invalid(
            "allowed_ips must be an array of strings".to_string(),
        )),
    }
}

/// Allowed IPs as UAPI `allowed_ip` values (an array, or a list separated by
/// commas, spaces or tabs), aligned with `.conf` trimming and bare-IP
/// normalization and rejecting UAPI `-` removal syntax.
///
/// Parses `client.get("allowed_ips")` first (failing closed on invalid types,
/// non-string elements, or control characters); if the parsed list is empty
/// (e.g. `null`, `[]`, `["   "]`, `","`), falls back to `server`.
fn allowed_ips(client: &json::Json, server: &json::Json) -> Result<Vec<String>, ConvertError> {
    if let Some(value) = client.get("allowed_ips") {
        let parsed = parse_allowed_ips_value(value)?;
        if !parsed.is_empty() {
            return Ok(parsed);
        }
    }
    if let Some(value) = server.get("allowed_ips") {
        return parse_allowed_ips_value(value);
    }
    Ok(Vec::new())
}

/// Appends `key=value` as one profile line.
///
/// Every value of the profile passes through here, and a value holding a line
/// break or NUL byte is refused: the profile is line-based, so a line break
/// would become profile lines of its own (`listen_port=`, or a whole second
/// peer with its own `allowed_ip=`, which the container turns into a route),
/// and the validating parser would accept them, each line being well formed.
/// The input is a file or a key someone else issued, so the value is named but
/// never echoed.
fn push_line(out: &mut String, key: &str, value: &str) -> Result<(), ConvertError> {
    if value.contains(['\n', '\r']) {
        return Err(ConvertError::Invalid(format!(
            "the value for {key} holds a line break, which would add profile lines of its own"
        )));
    }
    if value.contains('\0') {
        return Err(ConvertError::Invalid(format!(
            "the value for {key} holds a NUL byte"
        )));
    }
    out.push_str(key);
    out.push('=');
    out.push_str(value);
    out.push('\n');
    Ok(())
}

/// Validates generated text the way `--config` reads it: [`ConfigFile::parse`]
/// takes the `mtu=` line off, and the T1.13 parser (`Device::ipc_set`) the
/// rest.
///
/// A throwaway device is used; `ipc_set` is atomic, so on error nothing is
/// mutated and the caller can safely discard the text.
fn validate_config(text: &str) -> Result<(), ConvertError> {
    let config = ConfigFile::parse(text).map_err(|err| ConvertError::Invalid(err.to_string()))?;
    let mut device = Device::new(None, None, Logger::new());
    device
        .ipc_set(&config.uapi)
        .map_err(ConvertError::Validation)
}

#[cfg(test)]
mod convert_tests {
    use super::*;
    use crate::conn::UdpBind;
    use crate::device::device::{Device, Logger};

    /// Fixture in the real self-hosted export shape from `amnezia-client`
    /// (`SelfHostedAdminServerConfig::toJson`, `containerConfig.cpp:25-37`):
    /// a `containers` array whose `amnezia-awg` entry carries the `AmneziaWG`
    /// protocol object (server-level AWG params) with the JSON-encoded client
    /// config in `last_config` (`awgProtocolConfig.cpp:388-415`).
    const CLIENT_FIXTURE: &str = "amnezia_awg_client.json";

    /// Exact text the fixture must produce: the `mtu=` line from its client
    /// config first, then the UAPI `set` body (device keys first, then the
    /// peer block; no `set=1` header, trailing newline).
    fn golden() -> String {
        format!(
            "mtu=1280\n\
private_key={PRIV}\n\
jc=5\n\
jmin=500\n\
jmax=1000\n\
s1=15\n\
s2=18\n\
s3=20\n\
s4=25\n\
h1=123456-123500\n\
h2=67543-67550\n\
h3=123123-123200\n\
h4=32345-32350\n\
i1=<b 0xf6ab3267fa>\n\
i2=<r 10>\n\
header_protection_key={HPK}\n\
content_padding_addition=10-20\n\
rekey_after_time=100-200\n\
rekey_timeout=5-10\n\
reject_after_time=180-200\n\
keepalive_timeout=10-15\n\
max_handshake_attempts=18\n\
random_trailers=true\n\
disable_cookies=true\n\
public_key={SERVER_PUB}\n\
preshared_key={PSK}\n\
endpoint=192.0.2.1:51820\n\
persistent_keepalive_interval=25\n\
allowed_ip=0.0.0.0/0\n\
allowed_ip=::/0\n"
        )
    }

    /// Builds a 32-byte deterministic base64 test key from `[start..start+32]`.
    fn seq_b64(start: u8) -> String {
        let bytes: [u8; 32] = std::array::from_fn(|i| start.wrapping_add(i as u8));
        let mut dst = [0u8; 44];
        crate::util::base64_raw_encode(&mut dst[..43], &bytes);
        dst[43] = b'=';
        String::from_utf8(dst.to_vec()).unwrap()
    }

    const PRIV: &str = "a0b1c2d3e4f5061728394a5b6c7d8e9f00112233445566778899aabbccddee5f";
    const SERVER_PUB: &str = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9";
    const PSK: &str = "2222222222222222222222222222222222222222222222222222222222222222";
    const HPK: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    #[test]
    fn convert_takes_keys_in_base64_as_the_app_writes_them() {
        // The same export with every key the way the app writes it: base64.
        let export = fixture(CLIENT_FIXTURE)
            .replace(PRIV, "oLHC0+T1BhcoOUpbbH2OnwARIjNEVWZ3iJmqu8zd7l8=")
            .replace(SERVER_PUB, "uU0nuZNNPgilLlLX2n2r+sSE7+N6U4DukIj3rOLvzek=")
            .replace(PSK, "IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI=")
            .replace(HPK, "ABEiM0RVZneImaq7zN3u/wARIjNEVWZ3iJmqu8zd7v8=");
        for hex in [PRIV, SERVER_PUB, PSK, HPK] {
            assert!(!export.contains(hex), "{hex} still in the fixture");
        }
        assert_eq!(convert_amnezia_json(&export).unwrap(), golden());
    }

    fn fixture(name: &str) -> String {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join(name);
        std::fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("read {}: {err}", path.display()))
    }

    fn fake_device() -> Device {
        let (bind, _port) = UdpBind::open(0).unwrap();
        Device::new(None, Some(bind), Logger::new())
    }

    // --- minimal JSON reader (no new dependency) ---

    #[test]
    fn convert_json_parses_objects_arrays_and_scalars() {
        let value = json::parse(r#"{"a":"x","b":[1,2.5,true,false,null],"c":{"d":-3}}"#).unwrap();
        assert_eq!(value.get("a").unwrap().as_str(), Some("x"));
        let array = value.get("b").unwrap().as_array().unwrap();
        assert_eq!(array.len(), 5);
        assert_eq!(array[0].scalar_string().as_deref(), Some("1"));
        assert!(matches!(array[2], json::Json::Bool(true)));
        assert!(matches!(array[3], json::Json::Bool(false)));
        assert!(matches!(array[4], json::Json::Null));
        assert_eq!(
            value
                .get("c")
                .unwrap()
                .get("d")
                .unwrap()
                .scalar_string()
                .as_deref(),
            Some("-3")
        );
    }

    #[test]
    fn convert_json_handles_string_escapes_and_unicode() {
        let value = json::parse(r#"{"s":"a\"b\\c\/d\n\u0041\u00e9\ud83d\ude00"}"#).unwrap();
        assert_eq!(
            value.get("s").unwrap().as_str(),
            Some("a\"b\\c/d\nA\u{e9}\u{1f600}")
        );
    }

    #[test]
    fn convert_json_rejects_malformed_input() {
        for bad in [
            r#"{"a":}"#,
            r#"{"a":1"#,
            r#"[1,]"#,
            r#"tru"#,
            r#""unterminated"#,
            r#"{"a":1} extra"#,
            r#"{"a" 1}"#,
        ] {
            assert!(json::parse(bad).is_err(), "should reject {bad:?}");
        }
    }

    // --- conversion ---

    #[test]
    fn convert_golden_self_hosted_export() {
        let text = convert_amnezia_json(&fixture(CLIENT_FIXTURE)).unwrap();
        assert_eq!(text, golden());
    }

    /// A bare client config (`AwgClientConfig::toJson`) with `extra` members.
    fn client_json(extra: &str) -> String {
        format!(
            r#"{{"client_priv_key":"{PRIV}","server_pub_key":"{SERVER_PUB}","endpoint":"192.0.2.9:1234"{extra}}}"#
        )
    }

    #[test]
    fn convert_carries_the_profile_mtu_as_a_first_line() {
        // `AwgClientConfig::toJson` writes `mtu` into the client config when
        // set (`awgProtocolConfig.cpp:250-252`), as a string; a number is
        // taken too, as for every other scalar.
        for mtu in [r#""1400""#, "1400", r#"" 1400 ""#] {
            let text = convert_amnezia_json(&client_json(&format!(r#","mtu":{mtu}"#))).unwrap();
            assert!(
                text.starts_with(&format!("mtu=1400\nprivate_key={PRIV}\n")),
                "{mtu}: {text}"
            );
        }
    }

    #[test]
    fn convert_without_mtu_starts_with_private_key() {
        // Amnezia writes no `mtu` when it is empty; null is no value either.
        for extra in ["", r#","mtu":"""#, r#","mtu":null"#] {
            let text = convert_amnezia_json(&client_json(extra)).unwrap();
            assert!(
                text.starts_with(&format!("private_key={PRIV}\n")),
                "{extra}: {text}"
            );
            assert!(!text.contains("mtu="), "{extra}: {text}");
        }
    }

    #[test]
    fn convert_rejects_an_invalid_mtu() {
        for mtu in [
            r#""abc""#,
            r#""0""#,
            r#""67""#,
            r#""65536""#,
            r#""-1""#,
            r#""+1400""#,
            "1400.5",
        ] {
            let err = convert_amnezia_json(&client_json(&format!(r#","mtu":{mtu}"#))).unwrap_err();
            assert!(matches!(err, ConvertError::Invalid(_)), "{mtu}: {err}");
            let message = err.to_string();
            assert!(
                message.contains("mtu") && message.contains("expected an integer from 68 to 65535"),
                "{mtu}: {message}"
            );
        }
    }

    #[test]
    fn convert_bare_client_config_accepts_camelcase_hostname() {
        // The bare `AwgClientConfig::toJson` shape uses camelCase `hostName`
        // (`configKeys.h:11`); this is the key authentic exports carry.
        let json = format!(
            r#"{{"client_priv_key":"{PRIV}","server_pub_key":"{SERVER_PUB}","hostName":"192.0.2.1","port":51820,"allowed_ips":["0.0.0.0/0"]}}"#
        );
        let text = convert_amnezia_json(&json).unwrap();
        assert!(text.contains("endpoint=192.0.2.1:51820"), "{text}");
    }

    #[test]
    fn convert_missing_private_key_errors() {
        let json = format!(r#"{{"server_pub_key":"{SERVER_PUB}","endpoint":"192.0.2.1:51820"}}"#);
        let err = convert_amnezia_json(&json).unwrap_err();
        assert!(
            matches!(err, ConvertError::MissingField("client_priv_key")),
            "{err}"
        );
    }

    #[test]
    fn convert_missing_server_public_key_errors() {
        let json = format!(r#"{{"client_priv_key":"{PRIV}","endpoint":"192.0.2.1:51820"}}"#);
        let err = convert_amnezia_json(&json).unwrap_err();
        assert!(
            matches!(err, ConvertError::MissingField("server_pub_key")),
            "{err}"
        );
    }

    #[test]
    fn convert_missing_endpoint_errors() {
        let json = format!(r#"{{"client_priv_key":"{PRIV}","server_pub_key":"{SERVER_PUB}"}}"#);
        let err = convert_amnezia_json(&json).unwrap_err();
        assert!(
            matches!(err, ConvertError::MissingField("hostName")),
            "{err}"
        );
    }

    #[test]
    fn convert_accepts_endpoint_key_instead_of_hostname_port() {
        let json = format!(
            r#"{{"client_priv_key":"{PRIV}","server_pub_key":"{SERVER_PUB}","endpoint":"192.0.2.9:1234"}}"#
        );
        let text = convert_amnezia_json(&json).unwrap();
        assert!(text.contains("endpoint=192.0.2.9:1234"), "{text}");
    }

    #[test]
    fn convert_resolves_dns_hostname_to_numeric_endpoint() {
        // `localhost` is resolvable via /etc/hosts in any environment; the
        // converter must emit a numeric SocketAddr (the UAPI parser rejects DNS).
        let json = format!(
            r#"{{"client_priv_key":"{PRIV}","server_pub_key":"{SERVER_PUB}","hostName":"localhost","port":51820}}"#
        );
        let text = convert_amnezia_json(&json).unwrap();
        let endpoint = text
            .lines()
            .find_map(|line| line.strip_prefix("endpoint="))
            .expect("endpoint line");
        let addr: SocketAddr = endpoint
            .parse()
            .unwrap_or_else(|_| panic!("endpoint {endpoint:?} is not a numeric SocketAddr"));
        assert_eq!(addr.port(), 51820);
    }

    #[test]
    fn convert_unresolvable_hostname_errors() {
        let json = format!(
            r#"{{"client_priv_key":"{PRIV}","server_pub_key":"{SERVER_PUB}","hostName":"no such host","port":51820}}"#
        );
        let err = convert_amnezia_json(&json).unwrap_err();
        assert!(matches!(err, ConvertError::Invalid(_)), "{err}");
    }

    #[test]
    fn convert_malformed_endpoint_port_errors() {
        let json = format!(
            r#"{{"client_priv_key":"{PRIV}","server_pub_key":"{SERVER_PUB}","endpoint":"192.0.2.1:99999"}}"#
        );
        let err = convert_amnezia_json(&json).unwrap_err();
        assert!(matches!(err, ConvertError::Invalid(_)), "{err}");
    }

    #[test]
    fn convert_json_depth_counts_empty_and_populated_containers() {
        for (open, close) in [("[", "]"), (r#"{"a":"#, "}")] {
            for leaf in ["[]", "[0]", "{}", r#"{"a":0}"#] {
                let at_limit = format!(
                    "{}{leaf}{}",
                    open.repeat(MAX_JSON_DEPTH - 1),
                    close.repeat(MAX_JSON_DEPTH - 1)
                );
                json::parse(&at_limit).unwrap();
                let over_limit = format!("{open}{at_limit}{close}");
                let error = json::parse(&over_limit).unwrap_err();
                assert_eq!(error.message, "maximum JSON nesting depth exceeded");
                assert_eq!(error.offset, open.len() * MAX_JSON_DEPTH);
            }
        }
    }

    #[test]
    fn convert_json_rejects_excessive_nesting() {
        let deep = format!(
            "{}{}",
            "[".repeat(MAX_JSON_DEPTH + 20),
            "]".repeat(MAX_JSON_DEPTH + 20)
        );
        assert!(
            json::parse(&deep).is_err(),
            "deep nesting must error, not overflow"
        );
    }

    #[test]
    fn convert_amnezia_json_rejects_oversized_input() {
        let huge = " ".repeat(MAX_JSON_BYTES + 1);
        let err = convert_amnezia_json(&huge).unwrap_err();
        assert!(matches!(err, ConvertError::Invalid(_)), "{err}");
    }

    #[test]
    fn convert_malformed_json_errors() {
        let err = convert_amnezia_json("{not json").unwrap_err();
        assert!(matches!(err, ConvertError::Json(_)), "{err}");
    }

    #[test]
    fn convert_bad_private_key_errors_without_echoing_it() {
        let json = format!(
            r#"{{"client_priv_key":"not-hex","server_pub_key":"{SERVER_PUB}","endpoint":"192.0.2.1:51820"}}"#
        );
        let err = convert_amnezia_json(&json).unwrap_err();
        assert!(matches!(err, ConvertError::Invalid(_)), "{err}");
        assert_eq!(
            err.to_string(),
            "the private key is not a 32-byte key in base64 or hex"
        );
    }

    #[test]
    fn convert_roundtrip_is_accepted_by_the_config_loader_and_reads_back() {
        // What `--config` does with the file: the `mtu=` line comes off, the
        // rest goes to `ipc_set`.
        let text = convert_amnezia_json(&fixture(CLIENT_FIXTURE)).unwrap();
        let config = ConfigFile::parse(&text).unwrap();
        assert_eq!(config.mtu, Some(1280));
        let mut device = fake_device();
        config.apply(&mut device).unwrap();
        let got = device.ipc_get().unwrap();
        let priv_line = format!("private_key={PRIV}");
        for needle in [
            priv_line.as_str(),
            "jc=5",
            "jmin=500",
            "jmax=1000",
            "s1=15",
            "s4=25",
            "h1=123456-123500",
            "h4=32345-32350",
            "i1=<b 0xf6ab3267fa>",
            "i2=<r 10>",
            "header_protection_key=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            "content_padding_addition=10-20",
            "rekey_after_time=100-200",
            "rekey_timeout=5-10",
            "reject_after_time=180-200",
            "keepalive_timeout=10-15",
            "max_handshake_attempts=18",
            "random_trailers=1",
            "disable_cookies=1",
            "public_key=b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9",
            "preshared_key=2222222222222222222222222222222222222222222222222222222222222222",
            "endpoint=192.0.2.1:51820",
            "persistent_keepalive_interval=25",
            "allowed_ip=0.0.0.0/0",
            "allowed_ip=::/0",
        ] {
            assert!(got.contains(needle), "missing {needle:?} in:\n{got}");
        }
    }

    #[test]
    fn convert_reports_the_export_its_mtu_and_its_address() {
        let conversion = convert(&fixture(CLIENT_FIXTURE), true).unwrap();
        assert_eq!(conversion.input, InputKind::AmneziaJson);
        assert_eq!(conversion.input.describe(), "Amnezia JSON export");
        assert_eq!(conversion.config, golden());
        assert_eq!(conversion.mtu, Some(1280));
        assert_eq!(conversion.addresses, ["10.8.1.2/32"]);
    }

    #[test]
    fn convert_leaves_the_mtu_out_on_request() {
        let conversion = convert(&fixture(CLIENT_FIXTURE), false).unwrap();
        let expected = golden();
        assert_eq!(
            conversion.config,
            expected.strip_prefix("mtu=1280\n").unwrap()
        );
        assert_eq!(conversion.mtu, Some(1280));
    }

    #[test]
    fn tunnel_addresses_get_a_prefix_and_keep_their_order() {
        for (client_ip, expected) in [
            ("10.8.1.2", vec!["10.8.1.2/32"]),
            ("10.8.1.2/24", vec!["10.8.1.2/24"]),
            ("10.8.1.2/32, fd00::2", vec!["10.8.1.2/32", "fd00::2/128"]),
            ("fd00::2/64 10.8.1.2", vec!["fd00::2/64", "10.8.1.2/32"]),
        ] {
            let json = client_json(&format!(r#","client_ip":"{client_ip}""#));
            assert_eq!(
                convert(&json, true).unwrap().addresses,
                expected,
                "{client_ip}"
            );
        }
    }

    #[test]
    fn a_bad_tunnel_address_is_refused_by_value() {
        for client_ip in [
            "10.8.1.300",
            "10.8.1.2/33",
            "fd00::2/129",
            "vpn.example.com",
        ] {
            let json = client_json(&format!(r#","client_ip":"{client_ip}""#));
            let err = convert(&json, true).unwrap_err();
            assert!(err.to_string().contains(client_ip), "{client_ip}: {err}");
        }
    }

    #[test]
    fn convert_without_an_address_gives_none() {
        assert!(convert(&client_json(""), true)
            .unwrap()
            .addresses
            .is_empty());
    }

    // --- line breaks in a value cannot add profile lines ---

    /// Another test-only key, for the peer an injected value would add.
    const OTHER_PUB: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    #[test]
    fn a_value_with_a_line_break_cannot_add_a_device_line() {
        // `Jc` reaches the profile as `jc=<value>`; a newline in it would make
        // the rest a device line of its own, which the parser would accept.
        let json = client_json(r#","Jc":"5\nlisten_port=12345""#);
        let err = convert(&json, true).unwrap_err();
        let message = err.to_string();
        assert!(message.contains("jc"), "{message}");
        assert!(message.contains("line break"), "{message}");
        assert!(
            !message.contains("listen_port"),
            "the value is echoed: {message}"
        );
    }

    #[test]
    fn a_value_with_a_line_break_cannot_add_a_second_peer() {
        // The worst shape: a keepalive whose newline adds a peer of its own,
        // with an allowed IP the container would turn into a route.
        let json = client_json(&format!(
            r#","persistent_keep_alive":"25\npublic_key={OTHER_PUB}\nallowed_ip=0.0.0.0/0""#
        ));
        let err = convert(&json, true).unwrap_err();
        let message = err.to_string();
        assert!(
            message.contains("persistent_keepalive_interval"),
            "{message}"
        );
        assert!(message.contains("line break"), "{message}");
        assert!(
            !message.contains(OTHER_PUB),
            "the value is echoed: {message}"
        );
    }

    #[test]
    fn a_value_with_a_carriage_return_is_refused_too() {
        for (extra, field) in [
            (
                r#","persistent_keep_alive":"25\rlisten_port=12345""#.to_string(),
                "persistent_keepalive_interval",
            ),
            (
                r#","allowed_ips":["0.0.0.0/0\rendpoint=198.51.100.9:1234"]"#.to_string(),
                "allowed_ip",
            ),
        ] {
            let err = convert(&client_json(&extra), true).unwrap_err();
            let message = err.to_string();
            assert!(message.contains(field), "{extra}: {message}");
            assert!(message.contains("line break"), "{extra}: {message}");
        }
    }

    #[test]
    fn an_allowed_ip_with_a_line_break_cannot_add_a_line() {
        let json = client_json(r#","allowed_ips":["0.0.0.0/0\nendpoint=198.51.100.9:1234"]"#);
        let err = convert(&json, true).unwrap_err();
        let message = err.to_string();
        assert!(message.contains("allowed_ip"), "{message}");
        assert!(message.contains("line break"), "{message}");
    }

    #[test]
    fn values_without_a_line_break_still_convert_unchanged() {
        // The check refuses line breaks only: a normal profile is untouched,
        // as the golden tests above also assert.
        let json =
            client_json(r#","persistent_keep_alive":"25","Jc":"5","allowed_ips":["0.0.0.0/0"]"#);
        let conversion = convert(&json, true).unwrap();
        let config = &conversion.config;
        for needle in [
            "jc=5\n",
            "persistent_keepalive_interval=25\n",
            "allowed_ip=0.0.0.0/0\n",
        ] {
            assert!(config.contains(needle), "missing {needle:?} in:\n{config}");
        }
        assert_eq!(
            convert(&fixture(CLIENT_FIXTURE), true).unwrap().config,
            golden()
        );
        assert_eq!(
            convert(&import_fixture("profile.conf"), true)
                .unwrap()
                .config,
            expected_profile()
        );
    }

    #[test]
    fn convert_takes_a_byte_order_mark_and_surrounding_space() {
        let text = format!("\u{feff}\n  {}\n\n", fixture(CLIENT_FIXTURE));
        assert_eq!(convert(&text, true).unwrap().config, golden());
    }

    #[test]
    fn convert_rejects_oversized_input() {
        let err = convert(&" ".repeat(MAX_INPUT_BYTES + 1), true).unwrap_err();
        assert!(err.to_string().contains("limit"), "{err}");
    }

    // --- native .conf files (fixtures from tools/import-fixtures/gen.py) ---

    fn import_fixture(name: &str) -> String {
        fixture(&format!("import/{name}"))
    }

    fn expected_profile() -> String {
        import_fixture("expected.uapi")
    }

    #[test]
    fn conf_file_converts_like_the_app_reads_it() {
        let conversion = convert(&import_fixture("profile.conf"), true).unwrap();
        assert_eq!(conversion.input, InputKind::NativeConf);
        assert_eq!(conversion.config, expected_profile());
        assert_eq!(conversion.mtu, None);
        assert_eq!(conversion.addresses, ["10.8.1.2/32"]);
    }

    #[test]
    fn conf_file_takes_windows_line_ends_comments_and_any_key_case() {
        let conf = import_fixture("profile.conf");
        for text in [
            conf.replace('\n', "\r\n"),
            format!("# exported by AmneziaVPN\n; test\n\n{conf}"),
            conf.replace("PrivateKey", "privatekey")
                .replace("Endpoint", "ENDPOINT")
                .replace("PresharedKey", "PreSharedKey"),
            format!("\u{feff}{conf}"),
        ] {
            assert_eq!(
                convert(&text, true).unwrap().config,
                expected_profile(),
                "{text:?}"
            );
        }
    }

    #[test]
    fn conf_file_mtu_is_kept_or_left_out_on_request() {
        let conf =
            import_fixture("profile.conf").replace("[Interface]\n", "[Interface]\nMTU = 1376\n");
        let kept = convert(&conf, true).unwrap();
        assert_eq!(kept.config, format!("mtu=1376\n{}", expected_profile()));
        let left_out = convert(&conf, false).unwrap();
        assert_eq!(
            (left_out.config.as_str(), left_out.mtu),
            (expected_profile().as_str(), Some(1376))
        );
    }

    #[test]
    fn conf_file_with_two_peers_emits_both_peers() {
        let conf = import_fixture("profile.conf");
        let second_pub = "d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef";
        let peer2 = format!("\n[Peer]\nPublicKey = {second_pub}\nAllowedIPs = 10.9.0.0/24\n");
        let conversion = convert(&format!("{conf}\n{peer2}"), true).unwrap();
        assert!(conversion
            .config
            .contains(&format!("public_key={second_pub}\n")));
        assert!(conversion.config.contains("allowed_ip=10.9.0.0/24\n"));
    }

    #[test]
    fn conf_file_names_a_missing_required_key() {
        let conf = import_fixture("profile.conf");
        for key in ["PrivateKey", "PublicKey"] {
            let text: String = conf
                .lines()
                .filter(|line| !line.starts_with(key))
                .map(|line| format!("{line}\n"))
                .collect();
            let err = convert(&text, true).unwrap_err();
            assert!(
                matches!(err, ConvertError::MissingField(name) if name == key),
                "{key}: {err}"
            );
        }
    }

    #[test]
    fn conf_file_without_address_or_endpoint_still_converts() {
        let priv_b64 = seq_b64(0x00);
        let pub_b64 = seq_b64(0x20);
        let conf = format!(
            "[Interface]\n\
             PrivateKey = {priv_b64}\n\
             ListenPort = 51820\n\
             [Peer]\n\
             PublicKey = {pub_b64}\n\
             AllowedIPs = 10.8.0.2\n"
        );
        let conversion = convert(&conf, true).unwrap();
        assert!(conversion.addresses.is_empty());
        assert!(conversion.config.contains("allowed_ip=10.8.0.2/32\n"));
        assert!(!conversion.config.contains("endpoint="));
    }

    #[test]
    fn conf_file_endpoint_without_a_port_gets_51820() {
        let conf = import_fixture("profile.conf");
        for (endpoint, expected) in [
            ("192.0.2.1", "192.0.2.1:51820"),
            ("2001:db8::1", "[2001:db8::1]:51820"),
            ("[2001:db8::1]", "[2001:db8::1]:51820"),
            ("[2001:db8::1]:443", "[2001:db8::1]:443"),
        ] {
            let text = conf.replace(
                "Endpoint = 192.0.2.1:51820",
                &format!("Endpoint = {endpoint}"),
            );
            let conversion = convert(&text, true).unwrap();
            let config = &conversion.config;
            assert!(
                config.contains(&format!("\nendpoint={expected}\n")),
                "{endpoint}: {config}"
            );
        }
    }

    #[test]
    fn conf_file_addresses_add_up_and_get_a_prefix() {
        let conf = import_fixture("profile.conf").replace(
            "Address = 10.8.1.2/32",
            "Address = 10.8.1.2, fd00::2\nAddress = 10.9.0.1/24",
        );
        assert_eq!(
            convert(&conf, true).unwrap().addresses,
            ["10.8.1.2/32", "fd00::2/128", "10.9.0.1/24"]
        );
    }

    #[test]
    fn convert_rejects_signed_and_leading_zero_cidr_prefix_lengths() {
        for bad_allowed in [
            "::/+0",
            "2001:db8::/+64",
            "0.0.0.0/+0",
            "::/00",
            "10.0.0.0/08",
        ] {
            let conf = import_fixture("profile.conf").replace(
                "AllowedIPs = 0.0.0.0/0, ::/0",
                &format!("AllowedIPs = 0.0.0.0/0, {bad_allowed}"),
            );
            assert!(
                convert(&conf, true).is_err(),
                "expected convert to reject AllowedIPs {bad_allowed:?}"
            );
        }
        for bad_addr in ["10.8.1.2/+32", "10.8.1.2/08", "fd00::2/+128", "fd00::2/064"] {
            let conf = import_fixture("profile.conf")
                .replace("Address = 10.8.1.2/32", &format!("Address = {bad_addr}"));
            assert!(
                convert(&conf, true).is_err(),
                "expected convert to reject Address {bad_addr:?}"
            );
        }
    }

    #[test]
    fn conf_file_ignores_keys_the_daemon_has_no_use_for() {
        let conf = import_fixture("profile.conf").replace(
            "[Interface]\n",
            "[Interface]\nTable = off\nPostUp = echo up\n",
        );
        assert_eq!(convert(&conf, true).unwrap().config, expected_profile());
    }

    #[test]
    fn conf_file_key_of_the_wrong_length_is_refused_without_echoing_it() {
        let priv_b64 = seq_b64(0x00);
        let conf = import_fixture("profile.conf")
            .replace(&format!("PrivateKey = {priv_b64}"), "PrivateKey = c2hvcnQ=");
        let message = convert(&conf, true).unwrap_err().to_string();
        assert_eq!(
            message,
            "the private key is not a 32-byte key in base64 or hex"
        );
    }

    #[test]
    fn unrecognised_input_is_named() {
        let err = convert("hello", true).unwrap_err();
        assert_eq!(
            err.to_string(),
            "unrecognised input: expected a vpn:// key, an Amnezia JSON export or a .conf file"
        );
    }

    // --- vpn:// keys (fixtures from tools/import-fixtures/gen.py) ---

    #[test]
    fn vpn_keys_convert_like_the_app_reads_them() {
        for name in ["vpn-key.txt", "vpn-key-plain.txt", "vpn-key-conf.txt"] {
            let conversion =
                convert(&import_fixture(name), true).unwrap_or_else(|err| panic!("{name}: {err}"));
            assert_eq!(conversion.input, InputKind::VpnKey, "{name}");
            assert_eq!(conversion.config, expected_profile(), "{name}");
            assert_eq!(conversion.addresses, ["10.8.1.2/32"], "{name}");
        }
    }

    #[test]
    fn the_export_inside_a_key_converts_as_a_plain_export_too() {
        let conversion = convert(&import_fixture("export.json"), true).unwrap();
        assert_eq!(conversion.input, InputKind::AmneziaJson);
        assert_eq!(conversion.config, expected_profile());
    }

    #[test]
    fn vpn_keys_take_line_breaks_and_padding() {
        let key = import_fixture("vpn-key.txt");
        let key = key.trim();
        let body = &key[vpn_key::PREFIX.len()..];
        let wrapped: String = body
            .as_bytes()
            .chunks(60)
            .map(|chunk| format!("{}\n", std::str::from_utf8(chunk).unwrap()))
            .collect();
        let padded = format!("{key}{}", "=".repeat((4 - body.len() % 4) % 4));
        for text in [format!("vpn://{wrapped}"), padded] {
            assert_eq!(
                convert(&text, true).unwrap().config,
                expected_profile(),
                "{text}"
            );
        }
    }

    #[test]
    fn subscription_keys_are_refused_with_the_reason() {
        let err = convert(&import_fixture("subscription-key.txt"), true).unwrap_err();
        assert_eq!(
            err.to_string(),
            "Amnezia subscription keys carry no tunnel settings and are not supported"
        );
    }

    #[test]
    fn a_key_that_is_not_base64_is_refused() {
        let err = convert("vpn://not*base64", true).unwrap_err();
        assert_eq!(err.to_string(), "the vpn:// key is not valid base64");
    }

    #[test]
    fn a_key_that_unpacks_beyond_the_limit_is_refused() {
        let stream = miniz_oxide::deflate::compress_to_vec_zlib(
            &vec![b' '; 2 * vpn_key::MAX_UNPACKED_BYTES],
            6,
        );
        let mut packed = (vpn_key::MAX_UNPACKED_BYTES as u32).to_be_bytes().to_vec();
        packed.extend_from_slice(&stream);
        let mut encoded = vec![0u8; (packed.len() * 8).div_ceil(6)];
        crate::util::base64_raw_encode(&mut encoded, &packed);
        let key = format!("vpn://{}", String::from_utf8(encoded).unwrap());
        let err = convert(&key, true).unwrap_err();
        assert!(err.to_string().contains("unpacks to more than"), "{err}");
    }

    // --- server .conf & Audit Group D fixes ---

    #[test]
    fn convert_server_conf_multi_peer_without_endpoints() {
        let priv_b64 = seq_b64(0x00);
        let peer1_pub = seq_b64(0x20);
        let peer1_psk = seq_b64(0x40);
        let peer2_pub = "d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef";
        let peer2_psk = "3333333333333333333333333333333333333333333333333333333333333333";
        let conf = format!(
            "[Interface]\n\
             PrivateKey = {priv_b64}\n\
             Address = 10.8.0.1/24\n\
             ListenPort = 51820\n\
             Jc = 4\n\
             Jmin = 10\n\
             Jmax = 50\n\
             S1 = 56\n\
             S2 = 85\n\
             S3 = 61\n\
             S4 = 12\n\
             H1 = 1\n\
             H2 = 2\n\
             H3 = 3\n\
             H4 = 4\n\
             \n\
             [Peer]\n\
             PublicKey = {peer1_pub}\n\
             PresharedKey = {peer1_psk}\n\
             AllowedIPs = 10.8.0.2/32\n\
             \n\
             [Peer]\n\
             PublicKey = {peer2_pub}\n\
             PresharedKey = {peer2_psk}\n\
             AllowedIPs = 10.8.0.3/32, fd00::3/128\n"
        );
        let conversion = convert(&conf, true).unwrap();
        assert_eq!(conversion.input, InputKind::NativeConf);
        assert_eq!(conversion.addresses, ["10.8.0.1/24"]);
        assert!(
            conversion.config.contains("listen_port=51820\n"),
            "{}",
            conversion.config
        );
        assert!(
            !conversion.config.contains("endpoint="),
            "{}",
            conversion.config
        );
        for needle in [
            "public_key=202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f\n",
            "preshared_key=404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f\n",
            "allowed_ip=10.8.0.2/32\n",
            &format!("public_key={peer2_pub}\n"),
            &format!("preshared_key={peer2_psk}\n"),
            "allowed_ip=10.8.0.3/32\n",
            "allowed_ip=fd00::3/128\n",
        ] {
            assert!(
                conversion.config.contains(needle),
                "missing {needle:?} in:\n{}",
                conversion.config
            );
        }
        let cfg = ConfigFile::parse(&conversion.config).unwrap();
        let mut dev = fake_device();
        cfg.apply(&mut dev).unwrap();
    }

    #[test]
    fn convert_server_conf_zero_peers() {
        let priv_b64 = seq_b64(0x00);
        let conf = format!(
            "[Interface]\n\
             PrivateKey = {priv_b64}\n\
             Address = 10.8.0.1/24\n\
             ListenPort = 51820\n"
        );
        let conversion = convert(&conf, true).unwrap();
        assert_eq!(conversion.input, InputKind::NativeConf);
        assert_eq!(conversion.addresses, ["10.8.0.1/24"]);
        assert!(conversion.config.contains("listen_port=51820\n"));
        assert!(!conversion.config.contains("public_key="));
    }

    #[test]
    fn convert_client_conf_still_works_and_resolves_endpoint() {
        let conf = import_fixture("profile.conf")
            .replace("Endpoint = 192.0.2.1:51820", "Endpoint = localhost:51820");
        let conversion = convert(&conf, true).unwrap();
        assert_eq!(conversion.input, InputKind::NativeConf);
        let endpoint = conversion
            .config
            .lines()
            .find_map(|line| line.strip_prefix("endpoint="))
            .expect("endpoint line");
        let addr: SocketAddr = endpoint.parse().expect("numeric SocketAddr");
        assert_eq!(addr.port(), 51820);

        // Case-insensitive [interface] and [peer] headers.
        let lower = import_fixture("profile.conf")
            .replace("[Interface]", "[interface]")
            .replace("[Peer]", "[peer]");
        assert_eq!(convert(&lower, true).unwrap().config, expected_profile());

        // Subscription JSON rejected by convert_amnezia_json as well as convert.
        let sub_json = r#"{"auth_data":{"token":"test"}}"#;
        let err = convert_amnezia_json(sub_json).unwrap_err();
        assert!(err.to_string().contains("subscription"), "{err}");
    }

    #[test]
    fn convert_server_conf_invalid_listen_port_rejected() {
        let priv_b64 = seq_b64(0x00);
        for bad_port in ["99999", "notaport", "-1"] {
            let conf = format!(
                "[Interface]\n\
                 PrivateKey = {priv_b64}\n\
                 Address = 10.8.0.1/24\n\
                 ListenPort = {bad_port}\n"
            );
            let err = convert(&conf, true).unwrap_err();
            assert!(
                matches!(err, ConvertError::Invalid(_) | ConvertError::Validation(_))
                    && err.to_string().contains("listen_port"),
                "{bad_port}: {err}"
            );
        }
    }

    // --- Issue #46 security & validation hardening regression tests ---

    #[test]
    fn toggle_fields_parse_strict_allowlist_and_fail_closed() {
        let base_conf = import_fixture("profile.conf");
        for (raw, expected) in [
            ("on", "true"),
            ("ON", "true"),
            ("true", "true"),
            ("TRUE", "true"),
            ("1", "true"),
            ("t", "true"),
            ("T", "true"),
            ("off", "false"),
            ("OFF", "false"),
            ("false", "false"),
            ("FALSE", "false"),
            ("0", "false"),
            ("f", "false"),
            ("F", "false"),
        ] {
            let conf = base_conf
                .replace("DisableCookies = on", &format!("DisableCookies = {raw}"))
                .replace("RandomTrailers = on", &format!("RandomTrailers = {raw}"));
            let out = convert(&conf, true).unwrap_or_else(|err| panic!("{raw:?}: {err}"));
            assert!(
                out.config
                    .contains(&format!("disable_cookies={expected}\n")),
                "{raw:?}: {}",
                out.config
            );
            assert!(
                out.config
                    .contains(&format!("random_trailers={expected}\n")),
                "{raw:?}: {}",
                out.config
            );

            let json = client_json(&format!(
                r#","DisableCookies":"{raw}","RandomTrailers":"{raw}""#
            ));
            let out = convert(&json, true).unwrap_or_else(|err| panic!("json {raw:?}: {err}"));
            assert!(
                out.config
                    .contains(&format!("disable_cookies={expected}\n")),
                "json {raw:?}: {}",
                out.config
            );
            assert!(
                out.config
                    .contains(&format!("random_trailers={expected}\n")),
                "json {raw:?}: {}",
                out.config
            );
        }

        // JSON native bools and 0/1 numbers remain accepted.
        for (json_val, expected) in [
            ("true", "true"),
            ("false", "false"),
            ("1", "true"),
            ("0", "false"),
        ] {
            let json = client_json(&format!(r#","DisableCookies":{json_val}"#));
            let out = convert(&json, true).unwrap();
            assert!(
                out.config
                    .contains(&format!("disable_cookies={expected}\n")),
                "{json_val}: {}",
                out.config
            );
        }

        // Invalid values, typos, newlines, and control chars must fail closed without echoing input.
        const SENTINEL: &str = "SYNTHETIC_TOGGLE_SECRET_9911";
        for bad in [
            "flase",
            "no",
            "yes",
            "disabled",
            "not_a_bool",
            "2",
            "off\\npublic_key=deadbeef",
            "on\\n",
            "off\\r",
            "on\\u0000",
            "on\\u0007",
            "off\\t",
            SENTINEL,
        ] {
            for field in ["DisableCookies", "RandomTrailers"] {
                let json = client_json(&format!(r#","{field}":"{bad}""#));
                let err = convert(&json, true).unwrap_err();
                assert!(
                    matches!(err, ConvertError::Invalid(_)),
                    "{field}={bad:?}: {err}"
                );
                assert!(
                    !err.to_string().contains(SENTINEL),
                    "toggle error echoed value: {err}"
                );
            }
        }
        for bad in [
            "flase",
            "no",
            "disabled",
            "not_a_bool",
            "2",
            "on\0",
            SENTINEL,
        ] {
            let conf = base_conf.replace("DisableCookies = on", &format!("DisableCookies = {bad}"));
            let err = convert(&conf, true).unwrap_err();
            assert!(
                matches!(err, ConvertError::Invalid(_)),
                "conf DisableCookies={bad:?}: {err}"
            );
            assert!(
                !err.to_string().contains(SENTINEL),
                "conf toggle error echoed value: {err}"
            );
        }
    }

    #[test]
    fn json_blank_and_null_client_values_fall_back_to_server() {
        let last_config = format!(
            r#"{{"client_priv_key":"{PRIV}","server_pub_key":"{SERVER_PUB}","hostName":"192.0.2.1","port":null,"client_ip":null,"mtu":"","Jc":"","Jmin":"   ","S1":null,"S2":"","HeaderProtectionKey":"","DisableCookies":"  ","RandomTrailers":null,"allowed_ips":null}}"#
        );
        let escaped_last = last_config.replace('\\', "\\\\").replace('"', "\\\"");
        let export = format!(
            r#"{{
              "containers": [{{
                "container": "amnezia-awg",
                "AmneziaWG": {{
                  "port": "51820",
                  "client_ip": "10.8.1.2/32",
                  "mtu": "1380",
                  "Jc": "4",
                  "Jmin": "10",
                  "Jmax": "50",
                  "S1": "16",
                  "S2": "18",
                  "S3": "20",
                  "S4": "25",
                  "HeaderProtectionKey": "{HPK}",
                  "DisableCookies": "on",
                  "RandomTrailers": "off",
                  "allowed_ips": ["0.0.0.0/0", "::/0"],
                  "last_config": "{escaped_last}"
                }}
              }}]
            }}"#
        );
        let conv = convert(&export, true).unwrap();
        assert_eq!(conv.mtu, Some(1380));
        assert_eq!(conv.addresses, ["10.8.1.2/32"]);
        for expected in [
            "mtu=1380\n",
            "jc=4\n",
            "jmin=10\n",
            "jmax=50\n",
            "s1=16\n",
            "s2=18\n",
            "s3=20\n",
            "s4=25\n",
            &format!("header_protection_key={HPK}\n"),
            "disable_cookies=true\n",
            "random_trailers=false\n",
            "endpoint=192.0.2.1:51820\n",
            "allowed_ip=0.0.0.0/0\n",
            "allowed_ip=::/0\n",
        ] {
            assert!(
                conv.config.contains(expected),
                "missing {expected:?} in:\n{}",
                conv.config
            );
        }

        // Also test whitespace-only string `allowed_ips` falling back to server,
        // and explicit non-empty client values (`0`, `false`) overriding server.
        let last_config2 = format!(
            r#"{{"client_priv_key":"{PRIV}","server_pub_key":"{SERVER_PUB}","hostName":"192.0.2.1","port":51821,"Jc":0,"DisableCookies":false,"allowed_ips":"   "}}"#
        );
        let escaped_last2 = last_config2.replace('\\', "\\\\").replace('"', "\\\"");
        let export2 = format!(
            r#"{{
              "AmneziaWG": {{
                "port": "51820",
                "Jc": "4",
                "DisableCookies": "on",
                "allowed_ips": ["10.0.0.0/8"],
                "last_config": "{escaped_last2}"
              }}
            }}"#
        );
        let conv2 = convert(&export2, true).unwrap();
        assert!(conv2.config.contains("jc=0\n"), "{}", conv2.config);
        assert!(
            conv2.config.contains("disable_cookies=false\n"),
            "{}",
            conv2.config
        );
        assert!(
            conv2.config.contains("endpoint=192.0.2.1:51821\n"),
            "{}",
            conv2.config
        );
        assert!(
            conv2.config.contains("allowed_ip=10.0.0.0/8\n"),
            "{}",
            conv2.config
        );
    }

    #[test]
    fn conf_supports_fwmark_and_fails_closed_on_unknown_keys_sections_and_missing_eq() {
        let priv_b64 = seq_b64(0x00);
        let pub_b64 = seq_b64(0x20);

        // FwMark decimal, hex, and `off` plus all documented wg-quick-only keys.
        for (raw_mark, expected_mark) in [
            ("51820", "51820"),
            ("0xca6c", "51820"),
            ("0XCA6C", "51820"),
            ("0", "0"),
            ("off", "0"),
            ("OFF", "0"),
        ] {
            let conf = format!(
                "[Interface]\n\
                 PrivateKey = {priv_b64}\n\
                 ListenPort = 0\n\
                 FwMark = {raw_mark}\n\
                 DNS = 1.1.1.1\n\
                 Table = off\n\
                 PreUp = echo preup\n\
                 PostUp = echo postup\n\
                 PreDown = echo predown\n\
                 PostDown = echo postdown\n\
                 SaveConfig = false\n\
                 [Peer]\n\
                 PublicKey = {pub_b64}\n\
                 AllowedIPs = 10.8.0.2/32\n"
            );
            let conv = convert(&conf, true).unwrap_or_else(|e| panic!("FwMark={raw_mark}: {e}"));
            assert!(
                conv.config.contains(&format!("fwmark={expected_mark}\n")),
                "FwMark={raw_mark}:\n{}",
                conv.config
            );
            if expected_mark != "0" {
                let cfg = ConfigFile::parse(&conv.config).unwrap();
                let mut dev = fake_device();
                cfg.apply(&mut dev).unwrap();
                let got = dev.ipc_get().unwrap();
                assert!(
                    got.contains(&format!("fwmark={expected_mark}\n")),
                    "ipc_get missing fwmark={expected_mark}:\n{got}"
                );
            }
        }

        // Invalid FwMark values fail closed.
        for bad_mark in ["+51820", "-1", "bogus", "4294967296", "0x", "0x100000000"] {
            let conf = format!("[Interface]\nPrivateKey = {priv_b64}\nFwMark = {bad_mark}\n");
            let err = convert(&conf, true).unwrap_err();
            assert!(
                matches!(err, ConvertError::Invalid(_)),
                "FwMark={bad_mark}: {err}"
            );
        }

        // Unknown sections, malformed headers, unknown keys (including empty-value
        // and wg-quick keys misplaced in [Peer]), and lines without '=' fail closed
        // without leaking secret lines.
        const SECRET: &str = "SYNTHETIC_CONF_SECRET_LEAK_CHECK";
        let bare_b64_key = seq_b64(0x55);
        for (label, conf) in [
            (
                "typo section [Peers]",
                format!("[Interface]\nPrivateKey = {priv_b64}\n[Peers]\nPublicKey = {pub_b64}\n"),
            ),
            (
                "unknown section [Extra]",
                format!("[Interface]\nPrivateKey = {priv_b64}\n[Extra]\nFoo = bar\n"),
            ),
            (
                "unclosed section header",
                format!("[Interface]\nPrivateKey = {priv_b64}\n[Peer\nPublicKey = {pub_b64}\n"),
            ),
            (
                "misspelled interface key",
                format!("[Interface]\nPrivateKey = {priv_b64}\nHeaderProectionKey = {SECRET}\n"),
            ),
            (
                "empty unknown interface key",
                format!("[Interface]\nPrivateKey = {priv_b64}\nUnknownKey =\n"),
            ),
            (
                "bare base64 key line ending with =",
                format!("[Interface]\nPrivateKey = {priv_b64}\n{bare_b64_key}\n"),
            ),
            (
                "misspelled peer key",
                format!(
                    "[Interface]\nPrivateKey = {priv_b64}\n[Peer]\nPublicKey = {pub_b64}\nPreshardKey = {SECRET}\n"
                ),
            ),
            (
                "wg-quick key misplaced in [Peer]",
                format!(
                    "[Interface]\nPrivateKey = {priv_b64}\n[Peer]\nPublicKey = {pub_b64}\nDNS = 1.1.1.1\n"
                ),
            ),
            (
                "line missing =",
                format!("[Interface]\nPrivateKey = {priv_b64}\nPrivateKey {SECRET}\n"),
            ),
        ] {
            let err = convert(&conf, true).unwrap_err();
            assert!(matches!(err, ConvertError::Invalid(_)), "{label}: {err}");
            let msg = err.to_string();
            assert!(!msg.contains(SECRET), "{label} leaked secret: {msg}");
            assert!(
                !msg.contains(&bare_b64_key[..20]),
                "{label} leaked base64 key: {msg}"
            );
        }
    }

    #[test]
    fn convert_rejects_negative_allowed_ips_nul_bytes_port_zero_signed_port_and_scoped_ipv6() {
        let base_conf = import_fixture("profile.conf");

        // Negative AllowedIPs rejected in .conf and JSON (array and string).
        for bad_conf in [
            base_conf.replace(
                "AllowedIPs = 0.0.0.0/0, ::/0",
                "AllowedIPs = 0.0.0.0/0, -0.0.0.0/0",
            ),
            base_conf.replace("AllowedIPs = 0.0.0.0/0, ::/0", "AllowedIPs = -::/0"),
        ] {
            let err = convert(&bad_conf, true).unwrap_err();
            assert!(matches!(err, ConvertError::Invalid(_)), "{err}");
        }
        for bad_json in [
            client_json(r#","allowed_ips":["0.0.0.0/0","-0.0.0.0/0"]"#),
            client_json(r#","allowed_ips":[" -10.8.0.0/24 "]"#),
            client_json(r#","allowed_ips":"0.0.0.0/0, -0.0.0.0/0""#),
        ] {
            let err = convert(&bad_json, true).unwrap_err();
            assert!(matches!(err, ConvertError::Invalid(_)), "{bad_json}: {err}");
        }

        // NUL bytes rejected in .conf and JSON (I1..I5 and allowed_ips) without echoing value.
        const NUL_SECRET: &str = "SYNTHETIC_NUL_PAYLOAD";
        let conf_nul = base_conf.replace(
            "I1 = <b 0xf6ab3267fa>",
            &format!("I1 = <r 4>\0{NUL_SECRET}"),
        );
        let err = convert(&conf_nul, true).unwrap_err();
        assert!(matches!(err, ConvertError::Invalid(_)), "{err}");
        assert!(err.to_string().contains("NUL"), "{err}");
        assert!(!err.to_string().contains(NUL_SECRET), "{err}");

        for bad_json in [
            client_json(&format!(r#","I1":"<r 4>\u0000{NUL_SECRET}""#)),
            client_json(r#","allowed_ips":["0.0.0.0/0\u0000"]"#),
        ] {
            let err = convert(&bad_json, true).unwrap_err();
            assert!(matches!(err, ConvertError::Invalid(_)), "{bad_json}: {err}");
            assert!(err.to_string().contains("NUL"), "{err}");
            assert!(!err.to_string().contains(NUL_SECRET), "{err}");
        }

        // Port 0, signed `+` port, fractional float port, and IPv6 %scope rejected in JSON and .conf.
        for bad_json in [
            format!(
                r#"{{"client_priv_key":"{PRIV}","server_pub_key":"{SERVER_PUB}","hostName":"192.0.2.1","port":"+51820"}}"#
            ),
            format!(
                r#"{{"client_priv_key":"{PRIV}","server_pub_key":"{SERVER_PUB}","hostName":"192.0.2.1","port":0}}"#
            ),
            format!(
                r#"{{"client_priv_key":"{PRIV}","server_pub_key":"{SERVER_PUB}","hostName":"192.0.2.1","port":"0"}}"#
            ),
            format!(
                r#"{{"client_priv_key":"{PRIV}","server_pub_key":"{SERVER_PUB}","hostName":"192.0.2.1","port":51820.0}}"#
            ),
            format!(
                r#"{{"client_priv_key":"{PRIV}","server_pub_key":"{SERVER_PUB}","hostName":"fe80::1%2","port":51820}}"#
            ),
            format!(
                r#"{{"client_priv_key":"{PRIV}","server_pub_key":"{SERVER_PUB}","endpoint":"192.0.2.1:0"}}"#
            ),
            format!(
                r#"{{"client_priv_key":"{PRIV}","server_pub_key":"{SERVER_PUB}","endpoint":"[2001:db8::1]:0"}}"#
            ),
            format!(
                r#"{{"client_priv_key":"{PRIV}","server_pub_key":"{SERVER_PUB}","endpoint":"localhost:0"}}"#
            ),
            format!(
                r#"{{"client_priv_key":"{PRIV}","server_pub_key":"{SERVER_PUB}","endpoint":"localhost:+51820"}}"#
            ),
            format!(
                r#"{{"client_priv_key":"{PRIV}","server_pub_key":"{SERVER_PUB}","endpoint":"[fe80::1%2]:51820"}}"#
            ),
        ] {
            let err = convert(&bad_json, true).unwrap_err();
            assert!(
                matches!(err, ConvertError::Invalid(_)),
                "should reject {bad_json}: {err}"
            );
        }

        for bad_ep in [
            "192.0.2.1:0",
            "[2001:db8::1]:0",
            "localhost:0",
            "192.0.2.1:+51820",
            "localhost:+51820",
            "[fe80::1%2]:51820",
            "fe80::1%2",
        ] {
            let conf = base_conf.replace(
                "Endpoint = 192.0.2.1:51820",
                &format!("Endpoint = {bad_ep}"),
            );
            let err = convert(&conf, true).unwrap_err();
            assert!(
                matches!(err, ConvertError::Invalid(_)),
                "conf Endpoint={bad_ep}: {err}"
            );
        }
    }

    #[test]
    fn json_allowed_ips_trims_and_normalizes_bare_ips_like_conf() {
        let json_array =
            client_json(r#","allowed_ips":[" 10.8.0.2 ", " fd00::2 ", " 10.9.0.0/24 ", "   "]"#);
        let conv = convert(&json_array, true).unwrap();
        for expected in [
            "allowed_ip=10.8.0.2/32\n",
            "allowed_ip=fd00::2/128\n",
            "allowed_ip=10.9.0.0/24\n",
        ] {
            assert!(conv.config.contains(expected), "array:\n{}", conv.config);
        }

        let json_str = client_json(r#","allowed_ips":"10.8.0.2, fd00::2 10.9.0.0/24""#);
        let conv = convert(&json_str, true).unwrap();
        for expected in [
            "allowed_ip=10.8.0.2/32\n",
            "allowed_ip=fd00::2/128\n",
            "allowed_ip=10.9.0.0/24\n",
        ] {
            assert!(conv.config.contains(expected), "string:\n{}", conv.config);
        }
    }

    #[test]
    fn vpn_key_strips_inner_utf8_bom_for_json_and_conf_payloads() {
        fn pack_vpn_key(payload: &[u8], compress: bool) -> String {
            let raw = if compress {
                let mut buf = (payload.len() as u32).to_be_bytes().to_vec();
                buf.extend_from_slice(&miniz_oxide::deflate::compress_to_vec_zlib(payload, 6));
                buf
            } else {
                payload.to_vec()
            };
            let mut b64 = vec![0u8; (raw.len() * 8).div_ceil(6)];
            crate::util::base64_raw_encode(&mut b64, &raw);
            let url_b64: String = String::from_utf8(b64)
                .unwrap()
                .replace('+', "-")
                .replace('/', "_");
            format!("vpn://{url_b64}")
        }

        let json_with_bom = format!("\u{feff}{}", import_fixture("export.json"));
        let conf_with_bom = format!("\u{feff}{}", import_fixture("profile.conf"));
        for (label, key) in [
            (
                "compressed json + BOM",
                pack_vpn_key(json_with_bom.as_bytes(), true),
            ),
            (
                "plain json + BOM",
                pack_vpn_key(json_with_bom.as_bytes(), false),
            ),
            (
                "compressed conf + BOM",
                pack_vpn_key(conf_with_bom.as_bytes(), true),
            ),
            (
                "plain conf + BOM",
                pack_vpn_key(conf_with_bom.as_bytes(), false),
            ),
        ] {
            let conv = convert(&key, true).unwrap_or_else(|e| panic!("{label}: {e}"));
            assert_eq!(conv.input, InputKind::VpnKey, "{label}");
            assert_eq!(conv.config, expected_profile(), "{label}");
        }
    }

    #[test]
    fn convert_json_enforces_rfc_8259_number_grammar() {
        for valid in [
            "0", "-0", "1", "-3", "51820", "0.0", "0.5", "2.5", "1e3", "1E+3", "1.5e-2",
        ] {
            assert!(json::parse(valid).is_ok(), "should accept {valid:?}");
        }
        for bad in [
            "01280",
            "00",
            "-01",
            "-01280",
            "1.",
            "0.",
            "-1.",
            "1.e5",
            ".5",
            "-.5",
            "+1",
            "-",
            "1e",
            "1E",
            "1e+",
            "1e-",
            "1.2.3",
            "1e9999",
            "-1e9999",
            "1e309",
            "inf",
            "-inf",
            "Infinity",
            "NaN",
            r#"{"mtu":01280}"#,
            r#"{"port":1.}"#,
            r#"{"Jc":1e9999}"#,
        ] {
            assert!(json::parse(bad).is_err(), "should reject {bad:?}");
        }

        // Fractional floats (valid JSON, non-integer) are rejected cleanly on integer fields.
        for extra in [
            r#","mtu":1400.0"#,
            r#","Jc":5.0"#,
            r#","persistent_keep_alive":25.0"#,
        ] {
            let err = convert(&client_json(extra), true).unwrap_err();
            assert!(
                matches!(err, ConvertError::Invalid(_) | ConvertError::Validation(_)),
                "{extra}: {err}"
            );
        }
    }

    #[test]
    fn convert_rejects_noncanonical_base64_keys_and_vpn_keys() {
        let priv_b64 = seq_b64(0x00);
        let non_zero_pad = format!("{}/", &priv_b64[..42]);
        let mixed_alpha = "+/v7-_v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/s=";

        for bad_key in [non_zero_pad.as_str(), mixed_alpha] {
            let conf = format!("[Interface]\nPrivateKey = {bad_key}\n");
            let err = convert(&conf, true).unwrap_err();
            assert_eq!(
                err.to_string(),
                "the private key is not a 32-byte key in base64 or hex"
            );

            let json = format!(
                r#"{{"client_priv_key":"{bad_key}","server_pub_key":"{SERVER_PUB}","endpoint":"192.0.2.1:51820"}}"#
            );
            let err = convert(&json, true).unwrap_err();
            assert_eq!(
                err.to_string(),
                "the private key is not a 32-byte key in base64 or hex"
            );
        }

        // `vpn://` key with non-zero trailing padding bits or mixed alphabet is refused.
        for bad_vpn in ["vpn://Zh==", "vpn://+-=="] {
            let err = convert(bad_vpn, true).unwrap_err();
            assert_eq!(err.to_string(), "the vpn:// key is not valid base64");
        }
    }

    #[test]
    fn relay_profile_fields_stay_with_their_peer_and_out_of_diagnostics() {
        let relay = seq_b64(0x70);
        let path = "fe01ab0000";
        let text = format!(
            "[Interface]\nPrivateKey = {PRIV}\n\
             [Peer]\nPublicKey = {SERVER_PUB}\nRelayKey = {relay}\nRelayPath = {path}\n\
             [Peer]\nPublicKey = {}\nAllowedIPs = 192.0.2.0/24\n",
            seq_b64(0x40)
        );
        let parsed = native_conf::read(&text).unwrap();
        let result = convert(&text, false).unwrap();
        let key = key_to_hex(&relay, "test key").unwrap();
        let mut blocks = result.config.split("public_key=").skip(1);
        assert!(blocks
            .next()
            .unwrap()
            .contains(&format!("relay_key={}\nrelay_path={path}\n", key.as_str())));
        assert!(!blocks.next().unwrap().contains("relay_"));
        let debug = format!("{parsed:?} {result:?}");
        for value in [relay.as_str(), key.as_str(), path] {
            assert!(!debug.contains(value));
        }
        for bad in ["invalid-relay-field", "001"] {
            let err = convert(&text.replace(path, bad), false).unwrap_err();
            assert!(!err.to_string().contains(bad));
        }
        let reset = text.replace(path, &format!("{path}\nRelayPath ="));
        assert!(convert(&reset, false)
            .unwrap()
            .config
            .contains("relay_path=\n"));
        for bad in ["", "invalid-relay-key"] {
            assert!(convert(&text.replace(&relay, bad), false).is_err());
        }
    }

    #[test]
    fn conversion_and_native_conf_debug_redact_secret_keys() {
        let priv_b64 = seq_b64(0x10);
        let pub_b64 = seq_b64(0x20);
        let psk_b64 = seq_b64(0x30);
        let hp_b64 = seq_b64(0x40);
        let conf_text = format!(
            "[Interface]\n\
             PrivateKey = {priv_b64}\n\
             HeaderProtectionKey = {hp_b64}\n\
             S1 = 16\n\
             S2 = 24\n\
             S3 = 32\n\
             S4 = 20\n\
             [Peer]\n\
             PublicKey = {pub_b64}\n\
             PresharedKey = {psk_b64}\n\
             Endpoint = 192.0.2.1:51820\n\
             AllowedIPs = 10.0.0.0/24\n"
        );

        let parsed = native_conf::read(&conf_text).unwrap();
        let parsed_dbg = format!("{parsed:?}");
        assert!(
            !parsed_dbg.contains(&priv_b64),
            "leaked PrivateKey: {parsed_dbg}"
        );
        assert!(
            !parsed_dbg.contains(&psk_b64),
            "leaked PresharedKey: {parsed_dbg}"
        );
        assert!(
            !parsed_dbg.contains(&hp_b64),
            "leaked HeaderProtectionKey: {parsed_dbg}"
        );
        assert!(parsed_dbg.contains("<redacted>"));

        let conv = convert(&conf_text, true).unwrap();
        let conv_dbg = format!("{conv:?}");
        let priv_hex = key_to_hex(&priv_b64, "private key").unwrap();
        let psk_hex = key_to_hex(&psk_b64, "preshared key").unwrap();
        let hp_hex = key_to_hex(&hp_b64, "header protection key").unwrap();
        assert!(
            !conv_dbg.contains(priv_hex.as_str()),
            "leaked private_key: {conv_dbg}"
        );
        assert!(
            !conv_dbg.contains(psk_hex.as_str()),
            "leaked preshared_key: {conv_dbg}"
        );
        assert!(
            !conv_dbg.contains(hp_hex.as_str()),
            "leaked header_protection_key: {conv_dbg}"
        );
        assert!(conv_dbg.contains("<redacted>"));
    }

    #[test]
    fn json_empty_allowed_ips_variants_fall_back_to_server_and_invalid_fail_closed() {
        let wrap = |client_allowed_ips: &str| {
            let last_config = format!(
                r#"{{"client_priv_key":"{PRIV}","server_pub_key":"{SERVER_PUB}","endpoint":"192.0.2.1:51820","allowed_ips":{client_allowed_ips}}}"#
            );
            let escaped = last_config.replace('\\', "\\\\").replace('"', "\\\"");
            format!(
                r#"{{"AmneziaWG":{{"allowed_ips":["10.0.0.0/8","::/0"],"last_config":"{escaped}"}}}}"#
            )
        };

        // Empty array, whitespace-only elements, and comma-only string fall back to server.
        for empty_client in ["[]", r#"["   ","\t"]"#, r#"",""#, r#"",,  ,""#] {
            let conv = convert(&wrap(empty_client), true)
                .unwrap_or_else(|err| panic!("client allowed_ips={empty_client}: {err}"));
            assert!(
                conv.config.contains("allowed_ip=10.0.0.0/8\n"),
                "empty client {empty_client} did not fall back:\n{}",
                conv.config
            );
            assert!(
                conv.config.contains("allowed_ip=::/0\n"),
                "empty client {empty_client} missing v6 route:\n{}",
                conv.config
            );
        }

        // Invalid types, non-string array entries, and control chars in client fail closed
        // instead of silently falling back to server.
        for bad_client in ["[123]", r#"["\n"]"#, r#""\n""#, r#""\r\n""#, "{}", "42"] {
            let err = convert(&wrap(bad_client), true).unwrap_err();
            assert!(
                matches!(err, ConvertError::Invalid(_)),
                "bad client allowed_ips={bad_client} should fail closed: {err}"
            );
        }
    }

    #[test]
    fn json_non_scalar_values_on_scalar_fields_fail_closed() {
        for extra in [
            r#","Jc":[]"#,
            r#","Jc":{}"#,
            r#","mtu":[]"#,
            r#","mtu":{"value":1280}"#,
            r#","client_ip":[]"#,
            r#","psk_key":{}"#,
            r#","DisableCookies":[]"#,
            r#","persistent_keep_alive":{}"#,
        ] {
            let err = convert(&client_json(extra), true).unwrap_err();
            assert!(
                matches!(err, ConvertError::Invalid(_)),
                "non-scalar {extra} must fail closed, got: {err}"
            );
        }

        // Even when server has a valid fallback, a non-scalar in client must fail closed.
        let last_config = format!(
            r#"{{"client_priv_key":"{PRIV}","server_pub_key":"{SERVER_PUB}","endpoint":"192.0.2.1:51820","Jc":[]}}"#
        );
        let escaped = last_config.replace('\\', "\\\\").replace('"', "\\\"");
        let export = format!(r#"{{"AmneziaWG":{{"Jc":"5","last_config":"{escaped}"}}}}"#);
        let err = convert(&export, true).unwrap_err();
        assert!(matches!(err, ConvertError::Invalid(_)), "{err}");

        // Required scalar keys with Array/Object also return Invalid (not MissingField).
        let bad_priv = format!(
            r#"{{"client_priv_key":[],"server_pub_key":"{SERVER_PUB}","endpoint":"192.0.2.1:51820"}}"#
        );
        assert!(matches!(
            convert(&bad_priv, true).unwrap_err(),
            ConvertError::Invalid(_)
        ));
        let bad_ep = format!(
            r#"{{"client_priv_key":"{PRIV}","server_pub_key":"{SERVER_PUB}","endpoint":{{}}}}"#
        );
        assert!(matches!(
            convert(&bad_ep, true).unwrap_err(),
            ConvertError::Invalid(_)
        ));
    }

    #[test]
    fn json_client_secondary_aliases_beat_server_primary_aliases_and_endpoint_precedence() {
        let client_priv_b64 = seq_b64(0x10);
        let client_priv_hex = key_to_hex(&client_priv_b64, "private key").unwrap();
        let client_pub_b64 = seq_b64(0x20);
        let client_pub_hex = key_to_hex(&client_pub_b64, "public key").unwrap();
        let client_psk_b64 = seq_b64(0x30);
        let client_psk_hex = key_to_hex(&client_psk_b64, "preshared key").unwrap();

        // Client uses secondary aliases (`private_key`, `server_public_key`,
        // `preshared_key`, `persistent_keepalive_interval`, `host_name` + `port`),
        // while server sets primary aliases (`client_priv_key`, `server_pub_key`,
        // `psk_key`, `persistent_keep_alive`, `endpoint`, `hostName`).
        // Every client value must win — and client's `host_name` + `port` must
        // win over server's `endpoint` and `hostName`.
        let last_config = format!(
            r#"{{"private_key":"{client_priv_b64}","server_public_key":"{client_pub_b64}","preshared_key":"{client_psk_b64}","persistent_keepalive_interval":"30","host_name":"198.51.100.42","port":51900}}"#
        );
        let escaped = last_config.replace('\\', "\\\\").replace('"', "\\\"");
        let export = format!(
            r#"{{
              "AmneziaWG": {{
                "client_priv_key": "{PRIV}",
                "server_pub_key": "{SERVER_PUB}",
                "psk_key": "{PSK}",
                "persistent_keep_alive": "15",
                "endpoint": "192.0.2.1:51820",
                "hostName": "192.0.2.1",
                "port": 51820,
                "last_config": "{escaped}"
              }}
            }}"#
        );
        let conv = convert(&export, true).unwrap();
        for expected in [
            format!("private_key={}\n", client_priv_hex.as_str()),
            format!("public_key={}\n", client_pub_hex.as_str()),
            format!("preshared_key={}\n", client_psk_hex.as_str()),
            "persistent_keepalive_interval=30\n".to_string(),
            "endpoint=198.51.100.42:51900\n".to_string(),
        ] {
            assert!(
                conv.config.contains(&expected),
                "missing {expected:?} in:\n{}",
                conv.config
            );
        }

        // When client sets neither `endpoint` nor any `hostName` alias, fall back to
        // server's `endpoint`.
        let last_no_host =
            format!(r#"{{"client_priv_key":"{PRIV}","server_pub_key":"{SERVER_PUB}"}}"#);
        let escaped_no_host = last_no_host.replace('\\', "\\\\").replace('"', "\\\"");
        let export_server_ep = format!(
            r#"{{"AmneziaWG":{{"endpoint":"192.0.2.55:51820","last_config":"{escaped_no_host}"}}}}"#
        );
        let conv_ep = convert(&export_server_ep, true).unwrap();
        assert!(
            conv_ep.config.contains("endpoint=192.0.2.55:51820\n"),
            "{}",
            conv_ep.config
        );
    }

    #[test]
    fn json_control_chars_in_client_fields_fail_closed_instead_of_falling_back() {
        for (field, value, server_has_endpoint) in [
            ("Jc", r#"\n"#, true),
            ("Jc", r#"\r\n"#, true),
            ("mtu", r#"\n"#, true),
            ("mtu", r#"\r\n"#, true),
            ("client_ip", r#"\n"#, true),
            ("DisableCookies", r#"\n"#, true),
            ("hostName", r#"\n"#, true),
            ("port", r#"\r\n"#, false),
            ("endpoint", r#"\n"#, true),
        ] {
            let last_config = if matches!(field, "hostName" | "port" | "endpoint") {
                format!(
                    r#"{{"client_priv_key":"{PRIV}","server_pub_key":"{SERVER_PUB}","{field}":"{value}"}}"#
                )
            } else {
                format!(
                    r#"{{"client_priv_key":"{PRIV}","server_pub_key":"{SERVER_PUB}","endpoint":"192.0.2.1:51820","{field}":"{value}"}}"#
                )
            };
            let escaped = last_config.replace('\\', "\\\\").replace('"', "\\\"");
            let server_ep = if server_has_endpoint {
                r#""endpoint": "192.0.2.1:51820","#
            } else {
                ""
            };
            let export = format!(
                r#"{{
                  "AmneziaWG": {{
                    "Jc": "4",
                    "mtu": "1280",
                    "client_ip": "10.8.0.2/32",
                    "DisableCookies": "on",
                    "hostName": "192.0.2.1",
                    "port": 51820,
                    {server_ep}
                    "last_config": "{escaped}"
                  }}
                }}"#
            );
            let err = convert(&export, true).unwrap_err();
            assert!(
                matches!(err, ConvertError::Invalid(_)),
                "client {field}={value:?} must fail closed instead of falling back to server: {err}"
            );
        }
    }

    #[test]
    fn conf_with_wg_quick_keys_warns_and_omits_them_from_output() {
        let conf = import_fixture("profile.conf").replace(
            "[Interface]\n",
            "[Interface]\nDNS = 1.1.1.1, 8.8.8.8\nTable = off\nPostUp = echo up\nPreDown = echo down\nSaveConfig = true\n",
        );
        let conv = convert(&conf, true).unwrap();
        assert_eq!(conv.config, expected_profile());
        assert_eq!(
            conv.warnings,
            vec![
                "ignored wg-quick key DNS in [Interface] (not executed by amnezia-rs)",
                "ignored wg-quick key Table in [Interface] (not executed by amnezia-rs)",
                "ignored wg-quick key PostUp in [Interface] (not executed by amnezia-rs)",
                "ignored wg-quick key PreDown in [Interface] (not executed by amnezia-rs)",
                "ignored wg-quick key SaveConfig in [Interface] (not executed by amnezia-rs)",
            ]
        );
        for forbidden in ["DNS", "Table", "PostUp", "PreDown", "SaveConfig", "echo up"] {
            assert!(!conv.config.contains(forbidden), "unexpected {forbidden:?}");
        }
    }

    #[test]
    fn conf_missing_interface_section_reports_specific_error() {
        let priv_b64 = seq_b64(0x00);
        let pub_b64 = seq_b64(0x20);
        for text in [
            format!("[Peer]\nPublicKey = {pub_b64}\nAllowedIPs = 0.0.0.0/0\n"),
            format!("PrivateKey = {priv_b64}\nAddress = 10.8.0.2/32\n"),
        ] {
            let err = convert(&text, true).unwrap_err();
            assert_eq!(
                err.to_string(),
                "malformed .conf file: missing [Interface] section"
            );
        }
    }

    #[test]
    fn resolve_endpoint_and_convert_with_options_handle_no_dns_and_notes() {
        // Numeric private and loopback IPs pass with --no-dns and emit no DNS note.
        for addr in ["10.0.0.1:51820", "127.0.0.1:51820", "[::1]:51820"] {
            let mut notes = Vec::new();
            let out = resolve_endpoint(addr, false, &mut notes).unwrap();
            assert_eq!(out, addr);
            assert!(notes.is_empty(), "{addr}: {notes:?}");
        }

        // Hostname succeeds when allow_dns=true and records a resolution note.
        let conf_host = import_fixture("profile.conf")
            .replace("Endpoint = 192.0.2.1:51820", "Endpoint = localhost:51820");
        let conv = convert_with_options(
            &conf_host,
            ConvertOptions {
                keep_mtu: true,
                allow_dns: true,
            },
        )
        .unwrap();
        assert_eq!(conv.notes.len(), 1, "{:?}", conv.notes);
        assert!(
            conv.notes[0].starts_with("endpoint localhost:51820 -> "),
            "{:?}",
            conv.notes
        );

        // Hostname fails when allow_dns=false.
        let err = convert_with_options(
            &conf_host,
            ConvertOptions {
                keep_mtu: true,
                allow_dns: false,
            },
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("--no-dns"),
            "unexpected error: {err}"
        );
    }
}
