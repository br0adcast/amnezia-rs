//! Keys as the AmneziaVPN app writes them (standard base64, 44 characters)
//! or as UAPI takes them (64 hex digits). The converter hands every key on as
//! hex.

use super::ConvertError;
use crate::util::hex_encode;

/// Length of every WireGuard and AmneziaWG key.
const KEY_BYTES: usize = 32;

/// `value` as 64 lower-case hex digits. It may be hex, or base64 in the
/// standard or the URL alphabet with or without `=` padding, and must hold
/// 32 bytes. The error names the key (`what`, e.g. "the private key") and
/// never its value.
pub(crate) fn key_to_hex(value: &str, what: &str) -> Result<String, ConvertError> {
    let value = value.trim();
    if value.len() == 2 * KEY_BYTES && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Ok(value.to_ascii_lowercase());
    }
    match decode_base64(value) {
        Some(bytes) if bytes.len() == KEY_BYTES => Ok(hex_encode(&bytes)),
        _ => Err(ConvertError::Invalid(format!(
            "{what} is not a 32-byte key in base64 or hex"
        ))),
    }
}

/// Decodes base64 in the standard or the URL alphabet, with or without `=`
/// padding. `None` for any other character, for padding that does not end a
/// whole group of four characters, and for a length no encoder produces.
pub(crate) fn decode_base64(text: &str) -> Option<Vec<u8>> {
    let body = text.trim_end_matches('=');
    let padding = text.len() - body.len();
    if padding > 2 || (padding > 0 && !text.len().is_multiple_of(4)) || body.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(body.len() / 4 * 3 + 2);
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for byte in body.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        buffer = (buffer << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    #[test]
    fn hex_keys_pass_in_lower_case() {
        assert_eq!(key_to_hex(HEX, "k").unwrap(), HEX);
        assert_eq!(key_to_hex(&HEX.to_ascii_uppercase(), "k").unwrap(), HEX);
        assert_eq!(key_to_hex(&format!("  {HEX}\n"), "k").unwrap(), HEX);
    }

    #[test]
    fn base64_keys_become_hex_with_or_without_padding() {
        for text in [
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
        ] {
            assert_eq!(key_to_hex(text, "k").unwrap(), HEX, "{text}");
        }
    }

    #[test]
    fn base64_keys_take_either_alphabet() {
        let hex = "fb".repeat(32);
        for text in [
            "+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/s=",
            "-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_s=",
        ] {
            assert_eq!(key_to_hex(text, "k").unwrap(), hex, "{text}");
        }
    }

    #[test]
    fn a_key_of_the_wrong_length_or_alphabet_is_refused_by_name_only() {
        let long_hex = "ab".repeat(33);
        for text in [
            "AAAAAAAAAAAAAAAAAAAAAA==",
            "not-hex",
            "",
            long_hex.as_str(),
            "AAECAwQF!gcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
        ] {
            let message = key_to_hex(text, "the private key").unwrap_err().to_string();
            assert_eq!(
                message,
                "the private key is not a 32-byte key in base64 or hex"
            );
        }
    }

    #[test]
    fn base64_decodes_like_rfc_4648() {
        for (text, plain) in [
            ("", ""),
            ("Zg==", "f"),
            ("Zg", "f"),
            ("Zm8=", "fo"),
            ("Zm9v", "foo"),
            ("Zm9vYg==", "foob"),
            ("Zm9vYmFy", "foobar"),
        ] {
            assert_eq!(
                decode_base64(text).as_deref(),
                Some(plain.as_bytes()),
                "{text}"
            );
        }
        for bad in ["Z", "Zg===", "Z=g=", "Zm9v!", "Zg=", "Zm9vY"] {
            assert_eq!(decode_base64(bad), None, "{bad}");
        }
    }
}
