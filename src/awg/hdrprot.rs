//! AmneziaWG header protection (T2.4): raw ChaCha20 header obfuscation.
//!
//! The reference wires this through `device.HeaderProtectionCipher(salt)`
//! (`noise-protocol.go:647-655`):
//!
//! ```go
//! if device.headerProtection.key.IsZero() {
//!     return nil, nil
//! }
//! return chacha20.NewUnauthenticatedCipher(device.headerProtection.key[:], salt)
//! ```
//!
//! `chacha20.NewUnauthenticatedCipher` is **raw** ChaCha20 (not the AEAD) with
//! a 12-byte nonce and the stream counter starting at 0. The key material is
//! `device.headerProtection.key` and the nonce is the **first 12 bytes of the
//! S-pad** (`crypt[:HeaderCipherNonceSize]`).
//!
//! The slice the keystream is XORed over depends on the message kind:
//!
//! * **Initiation / response / cookie** — the **whole packed message** is
//!   XORed after `AddMacs` (`send.go:170,227,275`). The S-pad and the random
//!   trailer are not touched.
//! * **Transport** — only the **16-byte transport header**
//!   (Type/Receiver/Counter) is XORed:
//!
//!   ```go
//!   header := elem.buffer[elem.padding : elem.padding+MessageTransportHeaderSize]
//!   cip.XORKeyStream(header, header)                       // send.go:594,640
//!   ```
//!
//!   The AEAD-sealed content+tag is left alone.
//!
//! On receive the same keystream is rebuilt from `packet[:12]`. For non-transport
//! messages the whole message is XORed back; for transport, the 4-byte type is
//! un-XORed via `applyHash(packet[:4], packet[:4], typeHash)` and
//! receiver/counter via `cip.XORKeyStream(packet[4:16], packet[4:16])`
//! (`receive.go:165,180`), both *before* the MAC check.
//!
//! This layer only performs the byte transform over a caller-supplied slice;
//! `apply` is its own inverse. Choosing the correct slice per message kind and
//! wiring it into the send/receive data path is T2.5.

use crate::crypto::{
    chacha20_block0, chacha20_block0_x4, chacha20_xor, chacha20_xor_16_x4, HeaderCipherKey,
};

/// `HeaderCipherNonceSize` (`noise-types.go:23`): the ChaCha20 nonce length,
/// also the minimum `S1`-`S4` enforced when a header-protection key is set.
pub const HEADER_CIPHER_NONCE_SIZE: usize =
    crate::device::device::HEADER_CIPHER_NONCE_SIZE as usize;

/// A raw ChaCha20 header-protection cipher, keyed by `HeaderProtectionKey` and
/// nonced by the leading 12 bytes of the S-pad.
///
/// Constructed via [`HeaderProtectionCipher::new`], which returns `None` for
/// the all-zero key — mirroring Go's `nil, nil`, where a `nil` cipher means
/// "header protection disabled".
pub struct HeaderProtectionCipher {
    key: HeaderCipherKey,
    nonce: [u8; HEADER_CIPHER_NONCE_SIZE],
}

impl Drop for HeaderProtectionCipher {
    fn drop(&mut self) {
        self.key.clear();
        crate::util::volatile_zero(&mut self.nonce);
    }
}

impl HeaderProtectionCipher {
    /// `device.HeaderProtectionCipher(salt)`: `None` iff `key` is zero.
    pub fn new(key: &HeaderCipherKey, salt: &[u8; HEADER_CIPHER_NONCE_SIZE]) -> Option<Self> {
        if key.is_zero() {
            return None;
        }
        Some(HeaderProtectionCipher {
            key: *key,
            nonce: *salt,
        })
    }

    /// Builds the cipher from the leading S-pad bytes: the nonce is
    /// `pad[..12]`.
    ///
    /// Returns `None` when the key is zero (protection disabled). A pad shorter
    /// than 12 bytes is rejected as `None` as well; the UAPI validation
    /// ([`crate::device::device::AwgParams::validate`]) already enforces
    /// `S >= 12` whenever a key is set, so a short pad here is a programming
    /// error in the caller rather than a wire condition.
    pub fn from_pad(key: &HeaderCipherKey, pad: &[u8]) -> Option<Self> {
        let salt: &[u8; HEADER_CIPHER_NONCE_SIZE] =
            pad.get(..HEADER_CIPHER_NONCE_SIZE)?.try_into().unwrap();
        Self::new(key, salt)
    }

    /// `cip.XORKeyStream(packet, packet)`: XORs the full message in place with a
    /// fresh ChaCha20 keystream (counter 0).
    pub fn apply(&self, packet: &mut [u8]) {
        chacha20_xor(self.key.as_bytes(), &self.nonce, packet);
    }

    /// The first 64 bytes of the keystream. The type mask and a transport
    /// header both start the keystream afresh and fit in it, so one block
    /// serves a whole transport message.
    pub fn keystream_block(&self) -> [u8; 64] {
        chacha20_block0(self.key.as_bytes(), &self.nonce)
    }
}

/// `protect`: XOR the whole message in place. No-op when the key is zero.
pub fn protect(key: &HeaderCipherKey, salt: &[u8; HEADER_CIPHER_NONCE_SIZE], packet: &mut [u8]) {
    if let Some(cip) = HeaderProtectionCipher::new(key, salt) {
        cip.apply(packet);
    }
}

/// Applies header protection directly from a pre-validated key and S-pad
/// without re-checking `key.is_zero()` or copying key material into a wrapper
/// struct. No-op when `pad` is shorter than [`HEADER_CIPHER_NONCE_SIZE`].
#[inline]
pub(crate) fn apply_with_pad(key: &HeaderCipherKey, pad: &[u8], target: &mut [u8]) {
    if let Some(salt) = pad.get(..HEADER_CIPHER_NONCE_SIZE) {
        let salt: &[u8; HEADER_CIPHER_NONCE_SIZE] = salt.try_into().unwrap();
        chacha20_xor(key.as_bytes(), salt, target);
    }
}

/// Fills `out` with the first 64 bytes of header-protection keystream derived
/// from a pre-validated `key` and the leading bytes of `pad`. Overwrites `out`
/// unconditionally so callers need not pass a pre-zeroed buffer. Returns
/// `false` if `pad` is shorter than [`HEADER_CIPHER_NONCE_SIZE`].
#[inline]
pub(crate) fn fill_keystream_from_pad(
    key: &HeaderCipherKey,
    pad: &[u8],
    out: &mut [u8; 64],
) -> bool {
    let Some(salt) = pad.get(..HEADER_CIPHER_NONCE_SIZE) else {
        return false;
    };
    let salt: &[u8; HEADER_CIPHER_NONCE_SIZE] = salt.try_into().unwrap();
    *out = chacha20_block0(key.as_bytes(), salt);
    true
}

/// Applies 16-byte header protection to 4 transport headers sharing a
/// pre-validated `key` across 4 distinct salts.
#[inline]
pub(crate) fn apply_16_x4(
    key: &HeaderCipherKey,
    salts: [&[u8; HEADER_CIPHER_NONCE_SIZE]; 4],
    targets: [&mut [u8; 16]; 4],
) {
    chacha20_xor_16_x4(key.as_bytes(), salts, targets);
}

/// Fills 4 64-byte keystream blocks sharing a pre-validated `key` across 4
/// distinct salts.
#[inline]
pub(crate) fn fill_keystream_x4(
    key: &HeaderCipherKey,
    salts: [&[u8; HEADER_CIPHER_NONCE_SIZE]; 4],
    out: &mut [[u8; 64]; 4],
) {
    chacha20_block0_x4(key.as_bytes(), salts, out);
}

/// Applies 16-byte header protection to 4 transport headers in place. No-op
/// when `key` is zero.
#[inline]
pub fn apply_batch_16(
    key: &HeaderCipherKey,
    salts: [&[u8; HEADER_CIPHER_NONCE_SIZE]; 4],
    targets: [&mut [u8; 16]; 4],
) {
    if !key.is_zero() {
        apply_16_x4(key, salts, targets);
    }
}

/// Derives 4 64-byte header-protection keystream blocks in one batched pass.
/// Returns `None` when `key` is zero.
#[inline]
pub fn keystream_blocks_x4(
    key: &HeaderCipherKey,
    salts: [&[u8; HEADER_CIPHER_NONCE_SIZE]; 4],
) -> Option<[[u8; 64]; 4]> {
    if key.is_zero() {
        return None;
    }
    let mut out = [[0u8; 64]; 4];
    fill_keystream_x4(key, salts, &mut out);
    Some(out)
}

/// `unprotect`: the inverse of [`protect`]. Identical, since XOR is involutive.
pub fn unprotect(key: &HeaderCipherKey, salt: &[u8; HEADER_CIPHER_NONCE_SIZE], packet: &mut [u8]) {
    protect(key, salt, packet);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::noise::{
        MESSAGE_COOKIE_REPLY_SIZE, MESSAGE_INITIATION_SIZE, MESSAGE_RESPONSE_SIZE,
        MESSAGE_TRANSPORT_HEADER_SIZE,
    };

    const SALT: [u8; HEADER_CIPHER_NONCE_SIZE] = [0x11; HEADER_CIPHER_NONCE_SIZE];

    fn key() -> HeaderCipherKey {
        let mut bytes = [0u8; 32];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(1);
        }
        HeaderCipherKey::from_bytes(bytes)
    }

    fn zero_key() -> HeaderCipherKey {
        HeaderCipherKey::from_bytes([0u8; 32])
    }

    /// The handshake kinds whose **whole message** is protected.
    const WHOLE_MESSAGE_LENS: [usize; 3] = [
        MESSAGE_INITIATION_SIZE,
        MESSAGE_RESPONSE_SIZE,
        MESSAGE_COOKIE_REPLY_SIZE,
    ];

    fn pattern(seed: u8, n: usize) -> Vec<u8> {
        (0..n)
            .map(|i| (seed as usize * 31 + i * 7 + 1) as u8)
            .collect()
    }

    #[test]
    fn zero_key_is_disabled() {
        assert!(HeaderProtectionCipher::new(&zero_key(), &SALT).is_none());
        assert!(HeaderProtectionCipher::from_pad(&zero_key(), &[0u8; 32]).is_none());

        let mut packet = pattern(1, 64);
        let before = packet.clone();
        protect(&zero_key(), &SALT, &mut packet);
        assert_eq!(packet, before, "zero key must be a no-op");
    }

    #[test]
    fn from_pad_rejects_short_pad() {
        assert!(HeaderProtectionCipher::from_pad(&key(), &[0u8; 11]).is_none());
        assert!(HeaderProtectionCipher::from_pad(&key(), &[0u8; 12]).is_some());
    }

    #[test]
    fn from_pad_uses_first_twelve_bytes() {
        let mut pad = pattern(9, 32);
        let packet = pattern(3, 200);
        let mut via_pad = packet.clone();
        HeaderProtectionCipher::from_pad(&key(), &pad)
            .unwrap()
            .apply(&mut via_pad);

        let salt: [u8; 12] = pad[..12].try_into().unwrap();
        let mut via_salt = packet.clone();
        HeaderProtectionCipher::new(&key(), &salt)
            .unwrap()
            .apply(&mut via_salt);
        assert_eq!(via_pad, via_salt);

        // Mutating the bytes after the first 12 must not change the keystream.
        pad[12] ^= 0xff;
        let mut via_pad2 = packet.clone();
        HeaderProtectionCipher::from_pad(&key(), &pad)
            .unwrap()
            .apply(&mut via_pad2);
        assert_eq!(via_pad, via_pad2);
    }

    #[test]
    fn protect_roundtrips_per_whole_message_type() {
        let cip = HeaderProtectionCipher::new(&key(), &SALT).unwrap();
        for (kind, &len) in WHOLE_MESSAGE_LENS.iter().enumerate() {
            let pad = pattern(kind as u8, 32);
            let message = pattern(kind as u8 + 0x20, len);
            let trailer = pattern(kind as u8 + 0x80, 8);

            let mut buf = Vec::with_capacity(pad.len() + len + trailer.len());
            buf.extend_from_slice(&pad);
            buf.extend_from_slice(&message);
            buf.extend_from_slice(&trailer);

            let (m_off, t_off) = (pad.len(), pad.len() + len);
            cip.apply(&mut buf[m_off..t_off]);

            assert_eq!(&buf[..m_off], &pad[..], "kind {kind}: pad touched");
            assert_eq!(&buf[t_off..], &trailer[..], "kind {kind}: trailer touched");
            assert_ne!(
                &buf[m_off..t_off],
                &message[..],
                "kind {kind}: not protected"
            );

            cip.apply(&mut buf[m_off..t_off]);
            assert_eq!(&buf[m_off..t_off], &message[..], "kind {kind}: roundtrip");
        }
    }

    /// Protecting a sub-slice must leave every byte outside it untouched.
    #[test]
    fn protected_sub_slice_leaves_rest_untouched() {
        let cip = HeaderProtectionCipher::new(&key(), &SALT).unwrap();
        let prefix = pattern(0x10, 40);
        let target = pattern(0x20, 16);
        let suffix = pattern(0x30, 100);

        let mut buf = Vec::new();
        buf.extend_from_slice(&prefix);
        buf.extend_from_slice(&target);
        buf.extend_from_slice(&suffix);
        let (t_off, s_off) = (prefix.len(), prefix.len() + target.len());

        cip.apply(&mut buf[t_off..s_off]);

        assert_eq!(&buf[..t_off], &prefix[..], "prefix touched");
        assert_eq!(&buf[s_off..], &suffix[..], "suffix touched");
        assert_ne!(&buf[t_off..s_off], &target[..], "target not protected");

        cip.apply(&mut buf[t_off..s_off]);
        assert_eq!(&buf[t_off..s_off], &target[..], "sub-slice roundtrip");
    }

    /// Transport HP covers only the 16-byte Type/Receiver/Counter header
    /// (`send.go:594,640`); the pad and the sealed content+tag are untouched.
    #[test]
    fn transport_header_roundtrip() {
        let cip = HeaderProtectionCipher::new(&key(), &SALT).unwrap();
        let pad = pattern(0x40, 32);
        let header = pattern(0x50, MESSAGE_TRANSPORT_HEADER_SIZE);
        let sealed_body = pattern(0x60, 16 + 128); // AEAD tag + payload

        let mut buf = Vec::new();
        buf.extend_from_slice(&pad);
        buf.extend_from_slice(&header);
        buf.extend_from_slice(&sealed_body);
        let (h_off, b_off) = (pad.len(), pad.len() + header.len());
        assert_eq!(h_off, 32);
        assert_eq!(b_off, 32 + MESSAGE_TRANSPORT_HEADER_SIZE);

        cip.apply(&mut buf[h_off..b_off]);

        assert_eq!(&buf[..h_off], &pad[..], "pad touched");
        assert_eq!(&buf[b_off..], &sealed_body[..], "sealed body touched");
        assert_ne!(&buf[h_off..b_off], &header[..], "header not protected");
        assert_eq!(
            buf[h_off..b_off].len(),
            MESSAGE_TRANSPORT_HEADER_SIZE,
            "must protect exactly the 16-byte header"
        );

        cip.apply(&mut buf[h_off..b_off]);
        assert_eq!(
            &buf[h_off..b_off],
            &header[..],
            "transport header roundtrip"
        );
    }

    #[test]
    fn keystream_block_is_the_start_of_the_keystream() {
        let cip = HeaderProtectionCipher::new(&key(), &SALT).unwrap();
        let message = pattern(4, 100);
        let mut whole = message.clone();
        cip.apply(&mut whole);
        let block = cip.keystream_block();
        let first: Vec<u8> = message[..64]
            .iter()
            .zip(&block)
            .map(|(m, k)| m ^ k)
            .collect();
        assert_eq!(&whole[..64], &first[..]);
    }

    #[test]
    fn apply_twice_is_identity() {
        let cip = HeaderProtectionCipher::new(&key(), &SALT).unwrap();
        let original = pattern(5, 256);
        let mut buf = original.clone();
        cip.apply(&mut buf);
        assert_ne!(buf, original);
        cip.apply(&mut buf);
        assert_eq!(buf, original);
    }

    #[test]
    fn different_key_or_salt_changes_keystream() {
        let message = pattern(5, 128);
        let base = HeaderProtectionCipher::new(&key(), &SALT).unwrap();

        let mut other_key = *key().as_bytes();
        other_key[0] ^= 0x01;
        let keyed =
            HeaderProtectionCipher::new(&HeaderCipherKey::from_bytes(other_key), &SALT).unwrap();

        let mut other_salt = SALT;
        other_salt[0] ^= 0x01;
        let salted = HeaderProtectionCipher::new(&key(), &other_salt).unwrap();

        let mut a = message.clone();
        let mut b = message.clone();
        let mut c = message.clone();
        base.apply(&mut a);
        keyed.apply(&mut b);
        salted.apply(&mut c);

        assert_ne!(a, b, "different key must change keystream");
        assert_ne!(a, c, "different salt must change keystream");
    }

    #[test]
    fn protect_and_unprotect_are_inverse() {
        let message = pattern(7, 333);
        let mut buf = message.clone();
        protect(&key(), &SALT, &mut buf);
        unprotect(&key(), &SALT, &mut buf);
        assert_eq!(buf, message);
    }

    #[test]
    fn fill_keystream_from_pad_overwrites_nonzero_output_buffer() {
        let k = key();
        let pad = pattern(11, 24);
        let expected = HeaderProtectionCipher::from_pad(&k, &pad)
            .unwrap()
            .keystream_block();

        let mut dirty = [0xFFu8; 64];
        assert!(fill_keystream_from_pad(&k, &pad, &mut dirty));
        assert_eq!(
            dirty, expected,
            "fill_keystream_from_pad must zero out dirty buffers before applying keystream"
        );
        assert!(!fill_keystream_from_pad(&k, &pad[..11], &mut dirty));
    }

    #[test]
    fn batched_x4_helpers_match_single_block_and_respect_zero_key() {
        let k = key();
        let salts: [[u8; HEADER_CIPHER_NONCE_SIZE]; 4] = [
            [0x10; HEADER_CIPHER_NONCE_SIZE],
            [0x21; HEADER_CIPHER_NONCE_SIZE],
            [0x32; HEADER_CIPHER_NONCE_SIZE],
            [0x43; HEADER_CIPHER_NONCE_SIZE],
        ];
        let salt_refs = [&salts[0], &salts[1], &salts[2], &salts[3]];

        let blocks = keystream_blocks_x4(&k, salt_refs).unwrap();
        for (i, salt) in salts.iter().enumerate() {
            let expected = HeaderProtectionCipher::new(&k, salt)
                .unwrap()
                .keystream_block();
            assert_eq!(blocks[i], expected, "keystream_blocks_x4[{i}]");
        }
        assert!(keystream_blocks_x4(&zero_key(), salt_refs).is_none());

        let initial: [[u8; 16]; 4] = [[0xaa; 16], [0xbb; 16], [0xcc; 16], [0xdd; 16]];
        let mut batched = initial;
        let [t0, t1, t2, t3] = &mut batched;
        apply_batch_16(&k, salt_refs, [t0, t1, t2, t3]);
        for (i, salt) in salts.iter().enumerate() {
            let mut single = initial[i];
            protect(&k, salt, &mut single);
            assert_eq!(batched[i], single, "apply_batch_16[{i}]");
        }

        let mut untouched = initial;
        let [u0, u1, u2, u3] = &mut untouched;
        apply_batch_16(&zero_key(), salt_refs, [u0, u1, u2, u3]);
        assert_eq!(untouched, initial);
    }
}
