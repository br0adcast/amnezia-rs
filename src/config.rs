//! Startup configuration file handling (T1.14).
//!
//! `apply_uapi_file` reads a WireGuard `setconf`-style file and applies it to a
//! [`Device`] **through the existing UAPI parser** ([`Device::ipc_set`]): the
//! file body is exactly the `set=1` block *without* the `set=1` header — one
//! `key=value` line per setting, terminated by a blank line or EOF. There is no
//! second parser here; validation, atomicity and error codes are whatever
//! `ipc.rs` implements.
//!
//! The one exception is an optional first line `mtu=N`, the TUN MTU, which
//! UAPI has no key for: [`ConfigFile`] takes it off before the rest reaches the
//! parser, and the daemon reads it before it creates the TUN. `amnezia-rs
//! convert` writes it when the Amnezia export names an MTU.
//!
//! This is a Rust-only startup convenience (the Go daemon is IPC-only); it lets
//! a container/systemd unit configure the interface without racing a separate
//! `awg setconf`.

use std::fmt;
use std::io::{self, Read};
use std::path::Path;

use crate::device::device::{Device, Logger};
use crate::ipc::{IpcError, MAX_UAPI_REQUEST};

/// Failure applying a configuration file.
#[derive(Debug)]
pub enum ConfigError {
    /// The file could not be read (missing, permission, non-UTF-8, ...).
    Io(io::Error),
    /// The file contents were rejected by the UAPI parser.
    Ipc(IpcError),
    /// The `mtu=` line was malformed, or not the first line.
    Mtu(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::Io(err) => write!(f, "failed to read config: {err}"),
            ConfigError::Ipc(err) => write!(f, "failed to apply config: {err}"),
            ConfigError::Mtu(reason) => write!(f, "invalid mtu= line in config: {reason}"),
        }
    }
}

impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ConfigError::Io(err) => Some(err),
            ConfigError::Ipc(err) => Some(err),
            ConfigError::Mtu(_) => None,
        }
    }
}

impl From<io::Error> for ConfigError {
    fn from(err: io::Error) -> Self {
        ConfigError::Io(err)
    }
}

impl From<IpcError> for ConfigError {
    fn from(err: IpcError) -> Self {
        ConfigError::Ipc(err)
    }
}

/// Smallest TUN MTU accepted: the least Linux allows a TUN device (`MIN_MTU`
/// in `drivers/net/tun.c`), which is also the IPv4 minimum.
pub const MIN_MTU: u32 = 68;
/// Largest TUN MTU accepted: the most Linux allows a TUN device (`MAX_MTU` in
/// `drivers/net/tun.c`).
pub const MAX_MTU: u32 = 65535;

/// The Rust-only first line of a config file that carries the TUN MTU.
pub(crate) const MTU_PREFIX: &str = "mtu=";

/// Parses a TUN MTU written as decimal digits, from [`MIN_MTU`] to
/// [`MAX_MTU`], so that a value no TUN device takes is refused here rather
/// than by the `SIOCSIFMTU` that would set it. The one rule for `WG_MTU`, a
/// config's `mtu=` line and an export's `mtu`; the error says what was
/// expected, and the caller where the value came from.
pub fn parse_mtu(value: &str) -> Result<u32, String> {
    let digits = !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit());
    match value.parse::<u32>() {
        Ok(mtu) if digits && (MIN_MTU..=MAX_MTU).contains(&mtu) => Ok(mtu),
        _ => Err(format!("expected an integer from {MIN_MTU} to {MAX_MTU}")),
    }
}

/// A `--config` file: the TUN MTU of its `mtu=` first line, if any, and the
/// UAPI `set` body that follows.
///
/// Redacts `uapi` in [`fmt::Debug`] and volatile-zeros its backing bytes on
/// [`Drop`] so startup private keys and preshared keys do not linger in memory
/// or diagnostic output.
#[derive(PartialEq, Eq)]
pub struct ConfigFile {
    /// The MTU of a first line `mtu=N`.
    pub mtu: Option<u32>,
    /// The rest of the file, for [`Device::ipc_set`].
    pub uapi: String,
}

impl fmt::Debug for ConfigFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfigFile")
            .field("mtu", &self.mtu)
            .field("uapi", &"<redacted>")
            .finish()
    }
}

impl Drop for ConfigFile {
    fn drop(&mut self) {
        crate::util::volatile_zero_string(&mut self.uapi);
    }
}

impl ConfigFile {
    /// Reads and splits `path` (see [`ConfigFile::parse`]), capping size at
    /// [`MAX_UAPI_REQUEST`].
    pub fn read(path: &Path) -> Result<ConfigFile, ConfigError> {
        let file = std::fs::File::open(path)?;
        ConfigFile::read_file(file)
    }

    /// Reads and splits an already-open `file` (such as a regular file, pipe,
    /// or `memfd`), capping size at [`MAX_UAPI_REQUEST`].
    pub fn read_file(file: std::fs::File) -> Result<ConfigFile, ConfigError> {
        if let Ok(meta) = file.metadata() {
            if meta.is_file() && meta.len() > MAX_UAPI_REQUEST as u64 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("config file exceeds {MAX_UAPI_REQUEST} bytes"),
                )
                .into());
            }
        }
        let mut bytes = crate::util::ZeroizeGuard::new(Vec::new());
        file.take((MAX_UAPI_REQUEST as u64) + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_UAPI_REQUEST {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("config file exceeds {MAX_UAPI_REQUEST} bytes"),
            )
            .into());
        }
        let raw = std::mem::take(&mut *bytes);
        let text = match String::from_utf8(raw) {
            Ok(s) => crate::util::ZeroizeGuard::new(s),
            Err(err) => {
                let mut invalid = err.into_bytes();
                crate::util::volatile_zero(&mut invalid);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "config file is not valid UTF-8",
                )
                .into());
            }
        };
        ConfigFile::parse(&text)
    }

    /// Pre-validates the UAPI body without opening sockets or modifying live
    /// state, so invalid `--config` files fail before daemonizing.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let mut device = Device::new(None, None, Logger::new());
        self.apply(&mut device)
    }

    /// Splits `text`: a first line `mtu=N` is taken off and parsed with
    /// [`parse_mtu`], and the rest is the UAPI body, untouched. An `mtu=` line
    /// anywhere else is refused with a pointer to where it belongs, rather
    /// than left to the UAPI parser to call an unknown key.
    ///
    /// Any non-empty line appearing after a blank line is also refused: UAPI
    /// `set` stops at the first blank line, so trailing content after a blank
    /// line would otherwise be silently ignored.
    pub fn parse(text: &str) -> Result<ConfigFile, ConfigError> {
        let (mtu, body) = match text.strip_prefix(MTU_PREFIX) {
            Some(rest) => {
                let (value, body) = match rest.split_once('\n') {
                    Some((raw, body)) => (raw.strip_suffix('\r').unwrap_or(raw), body),
                    None => (rest, ""),
                };
                (Some(parse_mtu(value).map_err(ConfigError::Mtu)?), body)
            }
            None => (None, text),
        };
        if body.lines().any(|line| line.starts_with(MTU_PREFIX)) {
            return Err(ConfigError::Mtu(
                "it must be the first line of the file".to_string(),
            ));
        }
        let body_line_offset = usize::from(mtu.is_some());
        let mut seen_blank = false;
        for (idx, line) in body.lines().enumerate() {
            if line.is_empty() {
                seen_blank = true;
            } else if seen_blank {
                let line_no = body_line_offset + idx + 1;
                return Err(ConfigError::Ipc(IpcError::protocol(format!(
                    "unexpected non-empty line {line_no} after blank line"
                ))));
            }
        }
        Ok(ConfigFile {
            mtu,
            uapi: body.to_string(),
        })
    }

    /// Serializes this config back into `--config` text (`mtu=N\n` if present,
    /// followed by the UAPI body).
    pub fn to_text(&self) -> String {
        match self.mtu {
            Some(mtu) => format!("{MTU_PREFIX}{mtu}\n{}", self.uapi),
            None => self.uapi.clone(),
        }
    }

    /// Writes this config directly into `writer` (`mtu=N\n` if present,
    /// followed by the UAPI body) without allocating an extra copy of key
    /// material on the heap.
    pub fn write_to<W: io::Write>(&self, writer: &mut W) -> io::Result<()> {
        if let Some(mtu) = self.mtu {
            writeln!(writer, "{MTU_PREFIX}{mtu}")?;
        }
        writer.write_all(self.uapi.as_bytes())
    }

    /// Applies the UAPI body to `device`. On any error the device is left
    /// unchanged (the UAPI `set` commit is atomic; see `ipc.rs`).
    pub fn apply(&self, device: &mut Device) -> Result<(), ConfigError> {
        device.ipc_set(&self.uapi)?;
        Ok(())
    }
}

/// Reads `path` as a UAPI `set` body, less a leading `mtu=` line, and applies
/// it atomically to `device`.
///
/// On any error the device is left unchanged (the UAPI `set` commit is atomic;
/// see `ipc.rs`).
pub fn apply_uapi_file(device: &mut Device, path: &Path) -> Result<(), ConfigError> {
    ConfigFile::read(path)?.apply(device)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conn::UdpBind;
    use crate::crypto::PrivateKey;
    use crate::device::device::Logger;
    use std::path::PathBuf;

    const PRIVATE_HEX: &str = "a0b1c2d3e4f5061728394a5c6d7e8f9000112233445566778899aabbccddee5f";

    fn fake_device() -> Device {
        let (bind, _port) = UdpBind::open(0).unwrap();
        Device::new(None, Some(bind), Logger::new())
    }

    fn tempdir() -> PathBuf {
        let mut dir = std::env::temp_dir();
        dir.push(format!(
            "awg-config-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn applies_valid_config_body() {
        let dir = tempdir();
        let path = dir.join("valid.conf");
        std::fs::write(&path, format!("private_key={PRIVATE_HEX}\n")).unwrap();

        let mut device = fake_device();
        let expected = PrivateKey::from_maybe_zero_hex(PRIVATE_HEX)
            .unwrap()
            .public_key();
        apply_uapi_file(&mut device, &path).unwrap();
        assert_eq!(device.device_public_key(), expected);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn applies_config_without_trailing_blank_line() {
        let dir = tempdir();
        let path = dir.join("no-blank.conf");
        std::fs::write(&path, format!("private_key={PRIVATE_HEX}")).unwrap();

        let mut device = fake_device();
        apply_uapi_file(&mut device, &path).unwrap();
        assert_ne!(device.device_public_key(), PrivateKey::zero().public_key());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn invalid_config_errors_and_leaves_state_unchanged() {
        let dir = tempdir();
        let path = dir.join("invalid.conf");
        std::fs::write(&path, "private_key=not-hex\n").unwrap();

        let mut device = fake_device();
        let before = device.device_public_key();
        let err = apply_uapi_file(&mut device, &path).unwrap_err();
        assert!(matches!(err, ConfigError::Ipc(_)));
        assert_eq!(device.device_public_key(), before);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_file_reports_io_error() {
        let mut device = fake_device();
        let missing = std::env::temp_dir().join("awg-config-does-not-exist.conf");
        let err = apply_uapi_file(&mut device, &missing).unwrap_err();
        assert!(matches!(err, ConfigError::Io(_)));
    }

    #[test]
    fn mtu_first_line_is_taken_off_before_the_uapi_parser() {
        let dir = tempdir();
        let path = dir.join("mtu.conf");
        std::fs::write(&path, format!("mtu=1400\nprivate_key={PRIVATE_HEX}\n")).unwrap();

        let mut device = fake_device();
        apply_uapi_file(&mut device, &path).unwrap();
        assert_ne!(device.device_public_key(), PrivateKey::zero().public_key());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn invalid_mtu_line_is_rejected_and_leaves_state_unchanged() {
        let dir = tempdir();
        let path = dir.join("bad-mtu.conf");
        for value in [
            "abc", "0", "67", "65536", "-1", "+1400", " 1400", "1400.0", "",
        ] {
            std::fs::write(&path, format!("mtu={value}\nprivate_key={PRIVATE_HEX}\n")).unwrap();
            let mut device = fake_device();
            let before = device.device_public_key();
            let err = apply_uapi_file(&mut device, &path).unwrap_err();
            let message = err.to_string();
            assert!(
                message.contains("mtu=")
                    && message.contains("expected an integer from 68 to 65535"),
                "{value:?}: {message}"
            );
            assert_eq!(device.device_public_key(), before, "{value:?}");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mtu_line_after_the_first_is_rejected() {
        let dir = tempdir();
        let path = dir.join("late-mtu.conf");
        std::fs::write(&path, format!("private_key={PRIVATE_HEX}\nmtu=1400\n")).unwrap();

        let mut device = fake_device();
        let err = apply_uapi_file(&mut device, &path).unwrap_err();
        assert!(err.to_string().contains("first line"), "{err}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_file_parse_splits_off_the_mtu_line() {
        let body = format!("private_key={PRIVATE_HEX}\n");
        let config = ConfigFile::parse(&format!("mtu=1400\n{body}")).unwrap();
        assert_eq!(config.mtu, Some(1400));
        assert_eq!(config.uapi, body);

        // No `mtu=` line: the body is the whole text, byte for byte.
        let config = ConfigFile::parse(&body).unwrap();
        assert_eq!(config.mtu, None);
        assert_eq!(config.uapi, body);

        // A file of nothing but the line, with or without its newline.
        for text in ["mtu=1280\n", "mtu=1280"] {
            let config = ConfigFile::parse(text).unwrap();
            assert_eq!(
                (config.mtu, config.uapi.as_str()),
                (Some(1280), ""),
                "{text:?}"
            );
        }
    }

    #[test]
    fn config_file_parse_rejects_a_bad_or_late_mtu_line() {
        for text in ["mtu=abc\n", "mtu=\n", "mtu=0\nprivate_key=x\n"] {
            let result = ConfigFile::parse(text);
            assert!(
                matches!(result, Err(ConfigError::Mtu(_))),
                "{text:?}: {result:?}"
            );
        }
        let late = format!("private_key={PRIVATE_HEX}\nmtu=1400\n");
        let result = ConfigFile::parse(&late);
        assert!(matches!(result, Err(ConfigError::Mtu(_))), "{result:?}");
    }

    #[test]
    fn config_file_read_gives_the_mtu_before_the_device_exists() {
        let dir = tempdir();
        let path = dir.join("read.conf");
        std::fs::write(&path, format!("mtu=1400\nprivate_key={PRIVATE_HEX}\n")).unwrap();

        let config = ConfigFile::read(&path).unwrap();
        assert_eq!(config.mtu, Some(1400));
        let mut device = fake_device();
        config.apply(&mut device).unwrap();
        assert_ne!(device.device_public_key(), PrivateKey::zero().public_key());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_mtu_takes_decimal_digits_in_the_tun_range() {
        assert_eq!(parse_mtu("68"), Ok(MIN_MTU));
        assert_eq!(parse_mtu("1280"), Ok(1280));
        assert_eq!(parse_mtu("01280"), Ok(1280));
        assert_eq!(parse_mtu("65535"), Ok(MAX_MTU));
        for bad in [
            "",
            "0",
            "67",
            "65536",
            "4294967296",
            "-1",
            "+1280",
            " 1280",
            "1280\r",
            "1e3",
            "abc",
        ] {
            let err = parse_mtu(bad).unwrap_err();
            assert!(
                err.contains("expected an integer from 68 to 65535"),
                "{bad:?}: {err}"
            );
        }
    }

    #[test]
    fn config_file_read_rejects_oversized_file() {
        let dir = tempdir();
        let path = dir.join("huge.conf");
        let file = std::fs::File::create(&path).unwrap();
        file.set_len((crate::ipc::MAX_UAPI_REQUEST as u64) + 1)
            .unwrap();
        drop(file);

        let err = match ConfigFile::read(&path) {
            Err(err) => err,
            Ok(cfg) => panic!(
                "expected oversized config error, got {} bytes",
                cfg.uapi.len()
            ),
        };
        assert!(
            matches!(err, ConfigError::Io(_)),
            "expected Io error, got {err:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_file_validate_rejects_invalid_uapi_syntax() {
        let cfg = ConfigFile::parse("private_key=not-hex\n").unwrap();
        assert!(matches!(cfg.validate(), Err(ConfigError::Ipc(_))));
        let valid = ConfigFile::parse(&format!("mtu=1400\nprivate_key={PRIVATE_HEX}\n")).unwrap();
        valid.validate().unwrap();
    }

    #[test]
    fn config_file_parse_rejects_non_empty_lines_after_blank_line() {
        const SENTINEL: &str = "SYNTHETIC_SECRET_AFTER_BLANK_77A9";
        let cases = [
            (format!("\nprivate_key={SENTINEL}\n"), "line 2"),
            (format!("mtu=1400\n\nprivate_key={SENTINEL}\n"), "line 3"),
            (
                format!("private_key={PRIVATE_HEX}\n\npublic_key={SENTINEL}\n"),
                "line 3",
            ),
            (
                format!("mtu=1400\nprivate_key={PRIVATE_HEX}\n\npublic_key={SENTINEL}\n"),
                "line 4",
            ),
        ];
        for (text, expected_line) in cases {
            let err = ConfigFile::parse(&text).unwrap_err();
            assert!(
                matches!(err, ConfigError::Ipc(ref ipc) if ipc.code() == IpcError::PROTOCOL),
                "unexpected error for {text:?}: {err:?}"
            );
            let msg = err.to_string();
            assert!(
                msg.contains(expected_line),
                "expected {expected_line} in error, got: {msg}"
            );
            assert!(
                !msg.contains(SENTINEL),
                "trailing-line error leaked secret: {msg}"
            );
        }

        // Trailing blank-line terminators at EOF remain valid.
        for ok in [
            format!("private_key={PRIVATE_HEX}\n\n"),
            format!("mtu=1280\nprivate_key={PRIVATE_HEX}\n\n"),
            "mtu=1280\n\n".to_string(),
            "\n".to_string(),
            String::new(),
        ] {
            assert!(
                ConfigFile::parse(&ok).is_ok(),
                "expected trailing blank line to be accepted: {ok:?}"
            );
        }
    }

    #[test]
    fn parse_mtu_error_does_not_leak_secret_material() {
        const SENTINEL: &str = "SYNTHETIC_MTU_SECRET_44B2";
        let err = ConfigFile::parse(&format!("mtu=1280private_key={SENTINEL}\n")).unwrap_err();
        let msg = err.to_string();
        assert!(!msg.contains(SENTINEL), "mtu error leaked secret: {msg}");
    }

    #[test]
    fn config_file_to_text_round_trips() {
        let with_mtu =
            ConfigFile::parse(&format!("mtu=1400\nprivate_key={PRIVATE_HEX}\n")).unwrap();
        assert_eq!(ConfigFile::parse(&with_mtu.to_text()).unwrap(), with_mtu);

        let without_mtu = ConfigFile::parse(&format!("private_key={PRIVATE_HEX}\n")).unwrap();
        assert_eq!(
            ConfigFile::parse(&without_mtu.to_text()).unwrap(),
            without_mtu
        );
    }

    #[test]
    fn config_file_debug_redacts_uapi_and_write_to_matches_to_text() {
        const SENTINEL: &str = "SYNTHETIC_DEBUG_SECRET_99E1";
        let cfg = ConfigFile::parse(&format!("mtu=1360\nprivate_key={SENTINEL}\n")).unwrap();
        let dbg = format!("{cfg:?}");
        assert!(
            !dbg.contains(SENTINEL),
            "ConfigFile Debug leaked raw uapi: {dbg}"
        );
        assert!(dbg.contains("<redacted>"), "expected <redacted> in {dbg}");
        assert!(dbg.contains("1360"), "expected mtu in {dbg}");

        let mut buf = Vec::new();
        cfg.write_to(&mut buf).unwrap();
        assert_eq!(String::from_utf8(buf).unwrap(), cfg.to_text());
    }

    #[test]
    fn config_file_accepts_crlf_and_rejects_bare_midline_cr_and_post_blank_crlf_lines() {
        let crlf_text = format!("mtu=1400\r\nprivate_key={PRIVATE_HEX}\r\ns1=16\r\n\r\n");
        let cfg = ConfigFile::parse(&crlf_text).unwrap();
        assert_eq!(cfg.mtu, Some(1400));
        let mut device = fake_device();
        cfg.apply(&mut device).unwrap();
        assert_eq!(
            device.device_public_key(),
            PrivateKey::from_maybe_zero_hex(PRIVATE_HEX)
                .unwrap()
                .public_key()
        );
        assert_eq!(device.params().s1, 16);

        // A bare CR is invalid even at EOF.
        assert!(matches!(
            ConfigFile::parse(&format!("mtu=14\r00\nprivate_key={PRIVATE_HEX}\n")),
            Err(ConfigError::Mtu(_))
        ));
        assert!(matches!(
            ConfigFile::parse(&format!("mtu=1400\r\r\nprivate_key={PRIVATE_HEX}\n")),
            Err(ConfigError::Mtu(_))
        ));
        assert!(matches!(
            ConfigFile::parse("mtu=1400\r"),
            Err(ConfigError::Mtu(_))
        ));
        for bad_line in ["s2=1\r2\n", "i1=<r 4>\rtext\n", "i1=<r 4>\r", "s2=12\r"] {
            let bad_body = ConfigFile::parse(&format!("s1=24\n{bad_line}")).unwrap();
            assert!(matches!(bad_body.validate(), Err(ConfigError::Ipc(_))));
            assert!(matches!(
                bad_body.apply(&mut device),
                Err(ConfigError::Ipc(_))
            ));
            assert_eq!(device.params().s1, 16);
        }

        // Non-empty line after a CRLF blank line (`\r\n\r\nfoo=bar\r\n`) is rejected.
        let trailing = format!("mtu=1400\r\nprivate_key={PRIVATE_HEX}\r\n\r\nfoo=bar\r\n");
        let err = ConfigFile::parse(&trailing).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Ipc(ref ipc) if ipc.code() == IpcError::PROTOCOL
        ));

        // Late mtu= with CRLF is still rejected.
        let late = format!("private_key={PRIVATE_HEX}\r\nmtu=1400\r\n");
        assert!(matches!(ConfigFile::parse(&late), Err(ConfigError::Mtu(_))));
    }
}
