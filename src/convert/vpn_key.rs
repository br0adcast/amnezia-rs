//! `vpn://` keys as the AmneziaVPN app writes them
//! (`ExportController::generateVpnUrl`, `exportController.cpp:370-373`) and
//! reads them (`ImportController::extractConfigFromData`,
//! `importController.cpp:164-175`), amnezia-client `dev` at `eab14fd`:
//! base64url of Qt's `qCompress` (a 4-byte big-endian length, then a zlib
//! stream) of a JSON export.

use miniz_oxide::inflate::{decompress_to_vec_zlib_with_limit, TINFLStatus};

use super::keys::decode_base64;
use super::ConvertError;

/// What every key starts with.
pub(super) const PREFIX: &str = "vpn://";
/// The most a key may unpack to: 1 MiB, far more than any export holds.
pub(super) const MAX_UNPACKED_BYTES: usize = 1 << 20;

/// The text inside `key`, which starts with [`PREFIX`]: unpacked as
/// `qUncompress` does, or the decoded bytes as they are when they do not
/// inflate, as the app falls back. Whitespace inside the key is dropped, so a
/// key a messenger wrapped across lines still reads.
pub(super) fn unpack(key: &str) -> Result<String, ConvertError> {
    let body: String = key[PREFIX.len()..]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let bytes = decode_base64(&body)
        .ok_or_else(|| ConvertError::Invalid("the vpn:// key is not valid base64".to_string()))?;
    let text = match inflate(&bytes)? {
        Some(unpacked) => unpacked,
        None => bytes,
    };
    String::from_utf8(text)
        .map_err(|_| ConvertError::Invalid("the vpn:// key holds no text".to_string()))
}

/// Qt's `qUncompress`: `Ok(None)` when `bytes` are not a length and a zlib
/// stream, an error when the stream unpacks to more than
/// [`MAX_UNPACKED_BYTES`]. The length is only a size hint, as in Qt:
/// subscription keys put `00 00 00 ff` there. A hint above the limit means no
/// `qCompress` block; Qt refuses such a length too.
fn inflate(bytes: &[u8]) -> Result<Option<Vec<u8>>, ConvertError> {
    let Some((length, stream)) = bytes.split_first_chunk::<4>() else {
        return Ok(None);
    };
    if u32::from_be_bytes(*length) as usize > MAX_UNPACKED_BYTES {
        return Ok(None);
    }
    match decompress_to_vec_zlib_with_limit(stream, MAX_UNPACKED_BYTES) {
        Ok(unpacked) => Ok(Some(unpacked)),
        Err(err) if matches!(err.status, TINFLStatus::HasMoreOutput) => Err(ConvertError::Invalid(
            format!("the vpn:// key unpacks to more than {MAX_UNPACKED_BYTES} bytes"),
        )),
        Err(_) => Ok(None),
    }
}
