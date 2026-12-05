//! Keys as the AmneziaVPN app writes them (standard base64, 44 characters)
//! or as UAPI takes them (64 hex digits). The converter hands every key on as
//! hex.

use super::ConvertError;
use crate::util::{hex_encode, ZeroizeGuard};

/// Length of every WireGuard and AmneziaWG key.
const KEY_BYTES: usize = 32;

/// `value` as 64 lower-case hex digits, wrapped in [`ZeroizeGuard`] so the
/// caller cannot forget to wipe it on drop. It may be hex, or base64 in the
/// standard or the URL alphabet with or without `=` padding, and must hold
/// 32 bytes. The error names the key (`what`, e.g. "the private key") and
/// never its value.
pub(crate) fn key_to_hex(value: &str, what: &str) -> Result<ZeroizeGuard<String>, ConvertError> {
    let value = value.trim();
    if value.len() == 2 * KEY_BYTES && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Ok(ZeroizeGuard::new(value.to_ascii_lowercase()));
    }
    match decode_base64(value) {
        Some(bytes) => {
            let bytes = ZeroizeGuard::new(bytes);
            if bytes.len() == KEY_BYTES {
                Ok(ZeroizeGuard::new(hex_encode(&bytes)))
            } else {
                Err(ConvertError::Invalid(format!(
                    "{what} is not a 32-byte key in base64 or hex"
                )))
            }
        }
        None => Err(ConvertError::Invalid(format!(
            "{what} is not a 32-byte key in base64 or hex"
        ))),
    }
}

/// Decodes base64 in either the standard (`+`, `/`) or the URL-safe (`-`, `_`)
/// alphabet, with or without `=` padding. `None` for any other character, for
/// mixing standard and URL-safe characters within one string, for padding that
/// does not end a whole group of four characters, for a length no encoder
/// produces, and for non-zero trailing padding bits (RFC 4648 §3.5).
pub(crate) fn decode_base64(text: &str) -> Option<Vec<u8>> {
    let body = text.trim_end_matches('=');
    let padding = text.len() - body.len();
    if padding > 2 || (padding > 0 && !text.len().is_multiple_of(4)) || body.len() % 4 == 1 {
        return None;
    }
    let mut out = ZeroizeGuard::new(Vec::with_capacity(body.len() / 4 * 3 + 2));
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    let mut saw_std = false;
    let mut saw_url = false;
    for byte in body.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => {
                saw_std = true;
                62
            }
            b'/' => {
                saw_std = true;
                63
            }
            b'-' => {
                saw_url = true;
                62
            }
            b'_' => {
                saw_url = true;
                63
            }
            _ => return None,
        };
        if saw_std && saw_url {
            return None;
        }
        buffer = (buffer << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    if buffer != 0 {
        return None;
    }
    Some(out.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    #[test]
    fn hex_keys_pass_in_lower_case() {
        assert_eq!(key_to_hex(HEX, "k").unwrap().as_str(), HEX);
        assert_eq!(
            key_to_hex(&HEX.to_ascii_uppercase(), "k").unwrap().as_str(),
            HEX
        );
        assert_eq!(
            key_to_hex(&format!("  {HEX}\n"), "k").unwrap().as_str(),
            HEX
        );
    }

    #[test]
    fn base64_keys_become_hex_with_or_without_padding() {
        for text in [
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
        ] {
            assert_eq!(key_to_hex(text, "k").unwrap().as_str(), HEX, "{text}");
        }
    }

    #[test]
    fn base64_keys_take_either_alphabet() {
        let hex = "fb".repeat(32);
        for text in [
            "+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/s=",
            "-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_s=",
        ] {
            assert_eq!(key_to_hex(text, "k").unwrap().as_str(), hex, "{text}");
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
            let message = key_to_hex(text, "the private key")
                .err()
                .unwrap()
                .to_string();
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

    #[test]
    fn base64_rejects_nonzero_trailing_padding_bits() {
        // Canonical "f" is "Zg==" (low 4 bits of 'g' = 0x20 are 0000);
        // 'h'..'v' set non-zero trailing bits.
        // Canonical "fo" is "Zm8=" (low 2 bits of '8' = 0x3c are 00);
        // '9', '+', '/' set non-zero trailing bits.
        // Canonical 32-byte key ends with '8' (0x3c, low 2 bits 00);
        // '9', '+', '/', '-', '_' set non-zero trailing bits.
        for bad in [
            "Zh==",
            "Zh",
            "Zv==",
            "Zm9=",
            "Zm9",
            "Zm+=",
            "Zm/=",
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh9=",
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh9",
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh+=",
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh/=",
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh/",
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh_=",
        ] {
            assert_eq!(decode_base64(bad), None, "should reject {bad:?}");
        }
        let err = key_to_hex(
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh/",
            "the private key",
        )
        .err()
        .unwrap()
        .to_string();
        assert_eq!(err, "the private key is not a 32-byte key in base64 or hex");
    }

    #[test]
    fn base64_rejects_mixed_standard_and_url_alphabets() {
        for bad in [
            "+-==",
            "+_==",
            "/-==",
            "/_==",
            "-+==",
            "_/==",
            "+/v7-_v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/s=",
            "-/v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_s=",
            "+_v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/s=",
        ] {
            assert_eq!(decode_base64(bad), None, "should reject mixed {bad:?}");
        }
        let err = key_to_hex(
            "+/v7-_v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/s=",
            "the private key",
        )
        .err()
        .unwrap()
        .to_string();
        assert_eq!(err, "the private key is not a 32-byte key in base64 or hex");
    }
}
