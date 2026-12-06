mod poly1305;
mod stitched;

use std::fmt;

use blake2::digest::{consts::U16, Mac};
use blake2::{Blake2s256, Blake2sMac, Digest};
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use chacha20poly1305::aead::inout::InOutBuf;
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{Tag, XChaCha20Poly1305};
use subtle::ConstantTimeEq;
use x25519_dalek::{x25519, X25519_BASEPOINT_BYTES};

// `self::`: in test builds the `poly1305` crate is a dependency too.
use self::poly1305::Poly1305;
use self::stitched::Stitched;

pub const KEY_SIZE: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyError {
    InvalidHex,
    InvalidLength,
    InvalidPublicKey,
    Random,
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyError::InvalidHex => f.write_str("invalid hex"),
            KeyError::InvalidLength => f.write_str("hex string does not fit the key"),
            KeyError::InvalidPublicKey => f.write_str("invalid public key"),
            KeyError::Random => f.write_str("failed to gather randomness"),
        }
    }
}

impl std::error::Error for KeyError {}

fn clamp_scalar(key: &mut [u8; KEY_SIZE]) {
    key[0] &= 248;
    key[31] = (key[31] & 127) | 64;
}

/// Constant-time comparison of two equal-size secrets (keys, tags).
#[inline]
fn constant_time_eq<const N: usize>(a: &[u8; N], b: &[u8; N]) -> bool {
    bool::from(a.ct_eq(b))
}

/// Constant-time check that all 32 bytes are zero.
///
/// Mirrors Go's `isZero` (`noise-helpers.go:65-71`).
#[inline]
pub(crate) fn is_zero_bytes(bytes: &[u8; KEY_SIZE]) -> bool {
    bool::from(bytes.ct_eq(&[0u8; KEY_SIZE]))
}

fn hex_decode_exact(src: &str) -> Result<[u8; KEY_SIZE], KeyError> {
    let mut out = [0u8; KEY_SIZE];
    crate::util::hex_decode_into(&mut out, src).map_err(|err| match err {
        crate::util::HexError::InvalidHex => KeyError::InvalidHex,
        crate::util::HexError::InvalidLength => KeyError::InvalidLength,
    })?;
    Ok(out)
}

fn hex_encode(bytes: &[u8; KEY_SIZE]) -> String {
    crate::util::hex_encode(bytes)
}

macro_rules! key_type {
    ($name:ident, secret = $secret:literal, clamp = $clamp:literal) => {
        #[derive(Clone, Copy)]
        pub struct $name([u8; KEY_SIZE]);

        impl $name {
            pub fn from_bytes(mut bytes: [u8; KEY_SIZE]) -> Self {
                if $clamp {
                    clamp_scalar(&mut bytes);
                }
                Self(bytes)
            }

            pub fn from_hex(src: &str) -> Result<Self, KeyError> {
                let mut bytes = hex_decode_exact(src)?;
                if $clamp {
                    clamp_scalar(&mut bytes);
                }
                Ok(Self(bytes))
            }

            pub fn as_bytes(&self) -> &[u8; KEY_SIZE] {
                &self.0
            }

            pub fn to_hex(&self) -> String {
                hex_encode(&self.0)
            }

            pub fn is_zero(&self) -> bool {
                is_zero_bytes(&self.0)
            }
        }

        impl PartialEq for $name {
            #[inline]
            fn eq(&self, other: &Self) -> bool {
                if $secret {
                    constant_time_eq(&self.0, &other.0)
                } else {
                    self.0 == other.0
                }
            }
        }

        impl Eq for $name {}

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                if $secret {
                    f.write_str(concat!(stringify!($name), "(<redacted>)"))
                } else {
                    write!(f, "{}({})", stringify!($name), self.to_hex())
                }
            }
        }
    };
}

key_type!(PrivateKey, secret = true, clamp = true);
key_type!(PublicKey, secret = false, clamp = false);
key_type!(PresharedKey, secret = true, clamp = false);

/// Key used for AmneziaWG header protection, caching `!is_zero` at construction
/// so the per-packet data path never scans 32 bytes in constant time.
#[derive(Clone, Copy)]
pub struct HeaderCipherKey {
    bytes: [u8; KEY_SIZE],
    non_zero: bool,
}

impl HeaderCipherKey {
    pub fn from_bytes(bytes: [u8; KEY_SIZE]) -> Self {
        let non_zero = !is_zero_bytes(&bytes);
        Self { bytes, non_zero }
    }

    pub fn from_hex(src: &str) -> Result<Self, KeyError> {
        let bytes = hex_decode_exact(src)?;
        let non_zero = !is_zero_bytes(&bytes);
        Ok(Self { bytes, non_zero })
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8; KEY_SIZE] {
        &self.bytes
    }

    pub fn to_hex(&self) -> String {
        hex_encode(&self.bytes)
    }

    #[inline]
    pub fn is_zero(&self) -> bool {
        !self.non_zero
    }

    /// Overwrites the header-protection key material with zeros using volatile writes.
    pub(crate) fn clear(&mut self) {
        crate::util::volatile_zero(&mut self.bytes);
        self.non_zero = false;
    }
}

impl PartialEq for HeaderCipherKey {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(&self.bytes, &other.bytes)
    }
}

impl Eq for HeaderCipherKey {}

impl fmt::Debug for HeaderCipherKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HeaderCipherKey(<redacted>)")
    }
}

impl PresharedKey {
    /// Overwrites the preshared key material with zeros using volatile writes.
    pub(crate) fn clear(&mut self) {
        crate::util::volatile_zero(&mut self.0);
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

// `PublicKey` is a map key for the device peer table and the endpoint source
// cache. `Eq` compares the raw bytes (`secret = false`), and hashing the raw
// bytes is consistent with it (equal keys always have identical bytes).
impl std::hash::Hash for PublicKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

#[cfg(test)]
std::thread_local! {
    static X25519_OPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn reset_x25519_op_count() {
    X25519_OPS.with(|c| c.set(0));
}

#[cfg(test)]
pub(crate) fn x25519_op_count() -> u64 {
    X25519_OPS.with(std::cell::Cell::get)
}

impl PrivateKey {
    pub fn new() -> Result<Self, KeyError> {
        let mut bytes = [0u8; KEY_SIZE];
        getrandom::fill(&mut bytes).map_err(|_| KeyError::Random)?;
        clamp_scalar(&mut bytes);
        Ok(Self(bytes))
    }

    pub fn from_maybe_zero_hex(src: &str) -> Result<Self, KeyError> {
        let bytes = hex_decode_exact(src)?;
        if is_zero_bytes(&bytes) {
            return Ok(Self(bytes));
        }
        let mut key = Self(bytes);
        key.clamp();
        Ok(key)
    }

    pub fn clamp(&mut self) {
        clamp_scalar(&mut self.0);
    }

    /// The all-zero private key, used as an "unset" placeholder.
    ///
    /// Unlike [`PrivateKey::from_bytes`], this does **not** clamp.
    pub const fn zero() -> Self {
        Self([0u8; KEY_SIZE])
    }

    /// Overwrites the key material with zeros (forward-secrecy wipe).
    pub fn clear(&mut self) {
        crate::util::volatile_zero(&mut self.0);
    }

    pub fn public_key(&self) -> PublicKey {
        #[cfg(test)]
        X25519_OPS.with(|c| c.set(c.get() + 1));
        PublicKey::from_bytes(x25519(self.0, X25519_BASEPOINT_BYTES))
    }

    pub fn shared_secret(&self, peer: &PublicKey) -> Result<[u8; KEY_SIZE], KeyError> {
        #[cfg(test)]
        X25519_OPS.with(|c| c.set(c.get() + 1));
        let shared = x25519(self.0, *peer.as_bytes());
        if is_zero_bytes(&shared) {
            return Err(KeyError::InvalidPublicKey);
        }
        Ok(shared)
    }
}

/// Size of the Poly1305 authentication tag, in bytes.
pub const TAG_SIZE: usize = 16;

/// The longest message one nonce can cover in portable ChaCha20-Poly1305:
/// block 0 derives the Poly1305 one-time key, and `chacha20 0.10`'s 32-bit
/// counter permits `u32::MAX - 1` remaining blocks from counter 1 without
/// overflowing (`(2^32 - 2) * 64` bytes).
const MAX_MESSAGE_LEN: u64 = (u32::MAX as u64 - 1) * 64;

/// Failure modes for the symmetric primitives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    /// The authentication tag did not verify (or the ciphertext was altered).
    AuthenticationFailed,
    /// A caller-provided buffer had the wrong length.
    BufferSize,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CryptoError::AuthenticationFailed => f.write_str("authentication failed"),
            CryptoError::BufferSize => f.write_str("buffer size mismatch"),
        }
    }
}

impl std::error::Error for CryptoError {}

/// Standard ChaCha20-Poly1305 AEAD (96-bit nonce, 128-bit tag).
///
/// Where the CPU allows (x86-64 with SSE4.1, AArch64), one pass of BoringSSL's
/// assembly (module `stitched`) encrypts and authenticates together.
/// Elsewhere the AEAD is assembled as RFC 8439 section 2.8 describes: the
/// keystream from the `chacha20` crate, the tag from our own [`Poly1305`],
/// whose 64-bit arithmetic is fast on every build (the `poly1305` crate's AVX2
/// path calls its helpers out of line unless the whole program is built for
/// AVX2).
pub struct ChaCha20Poly1305Cipher {
    key: [u8; KEY_SIZE],
    /// The one-pass assembly for this CPU, if it has one.
    stitched: Option<Stitched>,
}

impl Drop for ChaCha20Poly1305Cipher {
    fn drop(&mut self) {
        crate::util::volatile_zero(&mut self.key);
    }
}

impl ChaCha20Poly1305Cipher {
    /// Builds the cipher from a 32-byte key.
    pub fn new(key: &[u8; KEY_SIZE]) -> Self {
        Self::with_variant(key, Stitched::detect())
    }

    /// The cipher with the given assembly variant, or with the portable code
    /// alone.
    fn with_variant(key: &[u8; KEY_SIZE], stitched: Option<Stitched>) -> Self {
        Self {
            key: *key,
            stitched,
        }
    }

    /// The cipher that never uses the assembly: the reference in tests and
    /// microbenchmarks.
    pub fn portable(key: &[u8; KEY_SIZE]) -> Self {
        Self::with_variant(key, None)
    }

    /// Raw 32-byte key held by this cipher.
    pub(crate) fn key(&self) -> &[u8; KEY_SIZE] {
        &self.key
    }

    /// The keystream for `nonce` moved on to block 1, and the tag computation
    /// keyed with the first half of block 0 (RFC 8439 section 2.6).
    fn start(&self, nonce: &[u8; 12]) -> (ChaCha20, Poly1305) {
        let mut key = chacha20::Key::from(self.key);
        let mut stream = ChaCha20::new(&key, &chacha20::Nonce::from(*nonce));
        crate::util::volatile_zero(key.as_mut_slice());
        let mut block0 = crate::util::ZeroizeGuard::new([0u8; 64]);
        stream.apply_keystream(&mut *block0);
        let one_time_key: &[u8; 32] = block0[..32].try_into().expect("a block holds a key");
        (stream, Poly1305::new(one_time_key))
    }

    /// The tag over `aad` and `ciphertext`: each zero-padded to whole blocks,
    /// then both lengths as little-endian 64-bit numbers.
    fn tag(mut mac: Poly1305, aad: &[u8], ciphertext: &[u8]) -> [u8; TAG_SIZE] {
        mac.update_padded(aad);
        mac.update_padded(ciphertext);
        let mut lengths = [0u8; 16];
        lengths[..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
        lengths[8..].copy_from_slice(&(ciphertext.len() as u64).to_le_bytes());
        mac.update_padded(&lengths);
        mac.finalize()
    }

    /// Encrypts `plaintext` into `dst`, appending the 16-byte tag.
    ///
    /// `dst` must be exactly `plaintext.len() + TAG_SIZE` bytes long.
    pub fn seal(
        &self,
        dst: &mut [u8],
        nonce: &[u8; 12],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<(), CryptoError> {
        let msg_len = plaintext.len();
        if dst.len().checked_sub(TAG_SIZE) != Some(msg_len) {
            return Err(CryptoError::BufferSize);
        }
        dst[..msg_len].copy_from_slice(plaintext);
        self.seal_in_place(dst, nonce, aad, msg_len)
    }

    /// Encrypts `message` in place and returns the 16-byte authentication tag.
    pub fn seal_in_place_detached(
        &self,
        message: &mut [u8],
        nonce: &[u8; 12],
        aad: &[u8],
    ) -> Result<[u8; TAG_SIZE], CryptoError> {
        if message.len() as u64 > MAX_MESSAGE_LEN {
            return Err(CryptoError::BufferSize);
        }
        match self.stitched {
            Some(stitched) => Ok(stitched.seal(&self.key, nonce, aad, message)),
            None => {
                let (mut stream, mac) = self.start(nonce);
                stream
                    .try_apply_keystream(message)
                    .map_err(|_| CryptoError::BufferSize)?;
                Ok(Self::tag(mac, aad, message))
            }
        }
    }

    /// Encrypts `buf[..msg_len]` where it already sits and writes the tag into
    /// the `TAG_SIZE` bytes that follow.
    ///
    /// This is [`ChaCha20Poly1305Cipher::seal`] without its copy: the caller
    /// has already laid the plaintext out in the output buffer, which is what
    /// the transport send path does.
    pub fn seal_in_place(
        &self,
        buf: &mut [u8],
        nonce: &[u8; 12],
        aad: &[u8],
        msg_len: usize,
    ) -> Result<(), CryptoError> {
        if buf.len().checked_sub(TAG_SIZE) != Some(msg_len) {
            return Err(CryptoError::BufferSize);
        }
        let (message, tag_slot) = buf.split_at_mut(msg_len);
        let tag = self.seal_in_place_detached(message, nonce, aad)?;
        tag_slot.copy_from_slice(&tag);
        Ok(())
    }

    /// Authenticates and decrypts `ciphertext` (ciphertext followed by the
    /// 16-byte tag) into `dst`, overwriting any prior contents without
    /// zero-initializing spare capacity upfront.
    ///
    /// Always clears `dst` first. On authentication failure, `dst` remains
    /// empty and any unauthenticated bytes written to spare capacity are wiped
    /// with volatile writes before returning [`CryptoError::AuthenticationFailed`].
    pub fn open_into_vec(
        &self,
        dst: &mut Vec<u8>,
        nonce: &[u8; 12],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<(), CryptoError> {
        dst.clear();
        if ciphertext.len() < TAG_SIZE {
            return Err(CryptoError::BufferSize);
        }
        let msg_len = ciphertext.len() - TAG_SIZE;
        if msg_len as u64 > MAX_MESSAGE_LEN {
            return Err(CryptoError::BufferSize);
        }
        let (ct, tag) = ciphertext.split_at(msg_len);
        let tag: &[u8; TAG_SIZE] = tag
            .try_into()
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        dst.reserve(msg_len);
        match self.stitched {
            Some(stitched) => {
                // One pass decrypts while it authenticates, so a forgery is
                // already written into spare capacity when its tag turns out
                // wrong: wipe those bytes and keep `dst.len() == 0`.
                let computed = stitched.open_uninit(
                    &self.key,
                    nonce,
                    aad,
                    ct,
                    &mut dst.spare_capacity_mut()[..msg_len],
                );
                if !constant_time_eq(&computed, tag) {
                    crate::util::volatile_zero_uninit(&mut dst.spare_capacity_mut()[..msg_len]);
                    return Err(CryptoError::AuthenticationFailed);
                }
                // SAFETY: `dst.reserve(msg_len)` ensured spare capacity >= `msg_len`
                // while `dst.len() == 0`, and `stitched.open_uninit` initialized
                // every byte `0..msg_len` of `dst.spare_capacity_mut()[..msg_len]`.
                unsafe {
                    dst.set_len(msg_len);
                }
            }
            None => {
                let (mut stream, mac) = self.start(nonce);
                // Authenticated before anything is decrypted: a forgery
                // leaves `dst` empty and spare capacity untouched.
                if !constant_time_eq(&Self::tag(mac, aad, ct), tag) {
                    return Err(CryptoError::AuthenticationFailed);
                }
                dst.extend_from_slice(ct);
                if stream.try_apply_keystream(dst).is_err() {
                    crate::util::volatile_zero(dst);
                    dst.clear();
                    return Err(CryptoError::BufferSize);
                }
            }
        }
        Ok(())
    }

    /// Authenticates and decrypts `ciphertext` (ciphertext followed by the
    /// 16-byte tag) into `dst`.
    ///
    /// `dst` must be exactly `ciphertext.len() - TAG_SIZE` bytes long. On
    /// authentication failure no plaintext of the message is left in `dst`
    /// and [`CryptoError::AuthenticationFailed`] is returned.
    pub fn open(
        &self,
        dst: &mut [u8],
        nonce: &[u8; 12],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<(), CryptoError> {
        if ciphertext.len() < TAG_SIZE {
            return Err(CryptoError::BufferSize);
        }
        let msg_len = ciphertext.len() - TAG_SIZE;
        if dst.len() != msg_len || msg_len as u64 > MAX_MESSAGE_LEN {
            return Err(CryptoError::BufferSize);
        }
        let (ct, tag) = ciphertext.split_at(msg_len);
        let tag: &[u8; TAG_SIZE] = tag
            .try_into()
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        match self.stitched {
            Some(stitched) => {
                // One pass decrypts while it authenticates, so a forgery is
                // already written out when its tag turns out wrong: wipe it.
                let computed = stitched.open(&self.key, nonce, aad, ct, dst);
                if !constant_time_eq(&computed, tag) {
                    crate::util::volatile_zero(dst);
                    return Err(CryptoError::AuthenticationFailed);
                }
            }
            None => {
                let (mut stream, mac) = self.start(nonce);
                // Authenticated before anything is decrypted: a forgery
                // leaves `dst` untouched.
                if !constant_time_eq(&Self::tag(mac, aad, ct), tag) {
                    return Err(CryptoError::AuthenticationFailed);
                }
                stream
                    .try_apply_keystream_b2b(ct, dst)
                    .map_err(|_| CryptoError::BufferSize)?;
            }
        }
        Ok(())
    }
}

/// XChaCha20-Poly1305 AEAD (192-bit nonce, 128-bit tag).
///
/// Used by WireGuard for cookie replies (`cookie.go`).
pub struct XChaCha20Poly1305Cipher {
    inner: XChaCha20Poly1305,
}

impl XChaCha20Poly1305Cipher {
    /// Builds the cipher from a 32-byte key.
    pub fn new(key: &[u8; KEY_SIZE]) -> Self {
        Self {
            inner: XChaCha20Poly1305::new(&chacha20poly1305::Key::from(*key)),
        }
    }

    /// Encrypts `plaintext` into `dst`, appending the 16-byte tag.
    ///
    /// `dst` must be exactly `plaintext.len() + TAG_SIZE` bytes long.
    pub fn seal(
        &self,
        dst: &mut [u8],
        nonce: &[u8; 24],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<(), CryptoError> {
        let msg_len = plaintext.len();
        if dst.len().checked_sub(TAG_SIZE) != Some(msg_len) {
            return Err(CryptoError::BufferSize);
        }
        dst[..msg_len].copy_from_slice(plaintext);
        let nonce = chacha20poly1305::XNonce::from(*nonce);
        let tag = self
            .inner
            .encrypt_inout_detached(&nonce, aad, InOutBuf::from(&mut dst[..msg_len]))
            .map_err(|_| CryptoError::BufferSize)?;
        dst[msg_len..].copy_from_slice(&tag);
        Ok(())
    }

    /// Authenticates and decrypts `ciphertext` (ciphertext followed by the
    /// 16-byte tag) into `dst`.
    ///
    /// `dst` must be exactly `ciphertext.len() - TAG_SIZE` bytes long. On
    /// authentication failure `dst` is left untouched and
    /// [`CryptoError::AuthenticationFailed`] is returned.
    pub fn open(
        &self,
        dst: &mut [u8],
        nonce: &[u8; 24],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<(), CryptoError> {
        if ciphertext.len() < TAG_SIZE {
            return Err(CryptoError::BufferSize);
        }
        let msg_len = ciphertext.len() - TAG_SIZE;
        if dst.len() != msg_len {
            return Err(CryptoError::BufferSize);
        }
        let (ct, tag) = ciphertext.split_at(msg_len);
        let tag = Tag::try_from(tag).map_err(|_| CryptoError::AuthenticationFailed)?;
        let nonce = chacha20poly1305::XNonce::from(*nonce);
        let buf = InOutBuf::new(ct, &mut dst[..msg_len]).map_err(|_| CryptoError::BufferSize)?;
        self.inner
            .decrypt_inout_detached(&nonce, aad, buf, &tag)
            .map_err(|_| CryptoError::AuthenticationFailed)
    }
}

/// WireGuard MAC = keyed BLAKE2s with a 16-byte digest.
///
/// This is mac1/mac2 in `cookie.go`, not an empty-payload AEAD.
pub fn mac16(key: &[u8; KEY_SIZE], input: &[u8]) -> [u8; 16] {
    blake2s128(key, input)
}

/// Unkeyed BLAKE2s-256.
pub fn blake2s256(input: &[u8]) -> [u8; 32] {
    let out = Blake2s256::digest(input);
    let mut result = [0u8; 32];
    result.copy_from_slice(&out);
    result
}

/// BLAKE2s-256 over the concatenation `a || b` (Noise `mixHash`).
///
/// Equivalent to `blake2s256(&[a, b].concat())` without the allocation.
pub fn blake2s256_concat(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut hasher = Blake2s256::new();
    hasher.update(a);
    hasher.update(b);
    let out = hasher.finalize();
    let mut result = [0u8; 32];
    result.copy_from_slice(&out);
    result
}

/// Block size of BLAKE2s (RFC 7693); required by the HMAC construction.
pub const BLAKE2S_BLOCK_SIZE: usize = 64;

/// RFC 2104 HMAC using BLAKE2s-256 as the underlying hash.
///
/// This is WireGuard's `HMAC1`/`HMAC2` (`noise-helpers.go:24-41`): the standard
/// ipad/opad construction, **not** BLAKE2s's native keyed mode. Keys longer
/// than the 64-byte block size are hashed first, per RFC 2104.
pub fn hmac_blake2s256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut block = crate::util::ZeroizeGuard::new([0u8; BLAKE2S_BLOCK_SIZE]);
    if key.len() > BLAKE2S_BLOCK_SIZE {
        block[..32].copy_from_slice(&blake2s256(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = crate::util::ZeroizeGuard::new([0x36u8; BLAKE2S_BLOCK_SIZE]);
    let mut opad = crate::util::ZeroizeGuard::new([0x5cu8; BLAKE2S_BLOCK_SIZE]);
    for ((inner_pad, outer_pad), &key_byte) in
        ipad.iter_mut().zip(opad.iter_mut()).zip(block.iter())
    {
        *inner_pad ^= key_byte;
        *outer_pad ^= key_byte;
    }

    let mut inner = Blake2s256::new();
    inner.update(*ipad);
    inner.update(data);
    let mut inner_digest = inner.finalize();

    let mut outer = Blake2s256::new();
    outer.update(*opad);
    outer.update(inner_digest);
    let out = outer.finalize();
    crate::util::volatile_zero(inner_digest.as_mut_slice());

    let mut result = [0u8; 32];
    result.copy_from_slice(&out);
    result
}

/// Keyed BLAKE2s with a 16-byte digest.
///
/// The key length is part of the BLAKE2s parameter block, so callers must pass
/// the exact key the protocol uses (WireGuard mac1 uses 32 bytes, the mac2
/// cookie key uses 16). `key` must be 1..=32 bytes; empty or longer keys panic.
pub fn blake2s128(key: &[u8], input: &[u8]) -> [u8; 16] {
    assert!(!key.is_empty(), "BLAKE2s key must be 1..=32 bytes");
    let mut mac = <Blake2sMac<U16> as KeyInit>::new_from_slice(key)
        .expect("BLAKE2s key must be 1..=32 bytes");
    mac.update(input);
    let out = mac.finalize().into_bytes();
    let mut result = [0u8; 16];
    result.copy_from_slice(&out);
    result
}

/// ChaCha20 RFC 8439 block 0 (`counter = 0`) keystream generator.
#[inline]
fn quarter_round_rows(r0: &mut [u32; 4], r1: &mut [u32; 4], r2: &mut [u32; 4], r3: &mut [u32; 4]) {
    for i in 0..4 {
        r0[i] = r0[i].wrapping_add(r1[i]);
        r3[i] = (r3[i] ^ r0[i]).rotate_left(16);
        r2[i] = r2[i].wrapping_add(r3[i]);
        r1[i] = (r1[i] ^ r2[i]).rotate_left(12);
        r0[i] = r0[i].wrapping_add(r1[i]);
        r3[i] = (r3[i] ^ r0[i]).rotate_left(8);
        r2[i] = r2[i].wrapping_add(r3[i]);
        r1[i] = (r1[i] ^ r2[i]).rotate_left(7);
    }
}

#[cfg_attr(target_arch = "x86_64", allow(dead_code))]
fn chacha20_block0_portable(key: &[u8; KEY_SIZE], nonce: &[u8; 12]) -> [u8; 64] {
    const CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

    #[repr(C)]
    struct WorkState {
        init1: [u32; 4],
        init2: [u32; 4],
        r0: [u32; 4],
        r1: [u32; 4],
        r2: [u32; 4],
        r3: [u32; 4],
    }

    let init1 = [
        u32::from_le_bytes(key[0..4].try_into().unwrap()),
        u32::from_le_bytes(key[4..8].try_into().unwrap()),
        u32::from_le_bytes(key[8..12].try_into().unwrap()),
        u32::from_le_bytes(key[12..16].try_into().unwrap()),
    ];
    let init2 = [
        u32::from_le_bytes(key[16..20].try_into().unwrap()),
        u32::from_le_bytes(key[20..24].try_into().unwrap()),
        u32::from_le_bytes(key[24..28].try_into().unwrap()),
        u32::from_le_bytes(key[28..32].try_into().unwrap()),
    ];
    let init3 = [
        0u32,
        u32::from_le_bytes(nonce[0..4].try_into().unwrap()),
        u32::from_le_bytes(nonce[4..8].try_into().unwrap()),
        u32::from_le_bytes(nonce[8..12].try_into().unwrap()),
    ];

    let mut work = WorkState {
        init1,
        init2,
        r0: CONSTANTS,
        r1: init1,
        r2: init2,
        r3: init3,
    };

    for _ in 0..10 {
        quarter_round_rows(&mut work.r0, &mut work.r1, &mut work.r2, &mut work.r3);
        work.r1 = [work.r1[1], work.r1[2], work.r1[3], work.r1[0]];
        work.r2 = [work.r2[2], work.r2[3], work.r2[0], work.r2[1]];
        work.r3 = [work.r3[3], work.r3[0], work.r3[1], work.r3[2]];
        quarter_round_rows(&mut work.r0, &mut work.r1, &mut work.r2, &mut work.r3);
        work.r1 = [work.r1[3], work.r1[0], work.r1[1], work.r1[2]];
        work.r2 = [work.r2[2], work.r2[3], work.r2[0], work.r2[1]];
        work.r3 = [work.r3[1], work.r3[2], work.r3[3], work.r3[0]];
    }

    for i in 0..4 {
        work.r0[i] = work.r0[i].wrapping_add(CONSTANTS[i]);
        work.r1[i] = work.r1[i].wrapping_add(work.init1[i]);
        work.r2[i] = work.r2[i].wrapping_add(work.init2[i]);
        work.r3[i] = work.r3[i].wrapping_add(init3[i]);
    }

    let mut out = [0u8; 64];
    for (row_idx, row) in [work.r0, work.r1, work.r2, work.r3].iter().enumerate() {
        for (col_idx, &word) in row.iter().enumerate() {
            let off = (row_idx * 4 + col_idx) * 4;
            out[off..off + 4].copy_from_slice(&word.to_le_bytes());
        }
    }

    crate::util::volatile_zero_bytes_of(&mut work);
    out
}

#[cfg(target_arch = "x86_64")]
static SSSE3_CACHE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

#[cfg(target_arch = "x86_64")]
#[inline]
fn has_ssse3() -> bool {
    use std::sync::atomic::Ordering;
    match SSSE3_CACHE.load(Ordering::Relaxed) {
        2 => true,
        1 => false,
        _ => {
            let detected = std::arch::is_x86_feature_detected!("ssse3");
            SSSE3_CACHE.store(if detected { 2 } else { 1 }, Ordering::Relaxed);
            detected
        }
    }
}

#[cfg(target_arch = "x86_64")]
macro_rules! chacha20_block0_sse_rounds {
    ($key:expr, $nonce:expr, $rot16:expr, $rot8:expr) => {{
        use core::arch::x86_64::*;

        let init0 = _mm_set_epi32(
            0x6b20_6574_u32 as i32,
            0x7962_2d32_u32 as i32,
            0x3320_646e_u32 as i32,
            0x6170_7865_u32 as i32,
        );
        // SAFETY: `key` is 32 bytes, so both 16-byte halves are valid for
        // unaligned loads directly into XMM registers without spilling key
        // material to the stack.
        let init1 = _mm_loadu_si128($key.as_ptr().cast::<__m128i>());
        let init2 = _mm_loadu_si128($key[16..].as_ptr().cast::<__m128i>());
        let n_lo = u64::from_le_bytes($nonce[0..8].try_into().unwrap());
        let n_hi = u32::from_le_bytes($nonce[8..12].try_into().unwrap());
        let init3 = _mm_set_epi32(n_hi as i32, (n_lo >> 32) as i32, n_lo as i32, 0);

        let mut r0 = init0;
        let mut r1 = init1;
        let mut r2 = init2;
        let mut r3 = init3;

        macro_rules! qround {
            () => {
                r0 = _mm_add_epi32(r0, r1);
                r3 = $rot16(_mm_xor_si128(r3, r0));
                r2 = _mm_add_epi32(r2, r3);
                let t = _mm_xor_si128(r1, r2);
                r1 = _mm_or_si128(_mm_slli_epi32(t, 12), _mm_srli_epi32(t, 20));

                r0 = _mm_add_epi32(r0, r1);
                r3 = $rot8(_mm_xor_si128(r3, r0));
                r2 = _mm_add_epi32(r2, r3);
                let t = _mm_xor_si128(r1, r2);
                r1 = _mm_or_si128(_mm_slli_epi32(t, 7), _mm_srli_epi32(t, 25));
            };
        }

        for _ in 0..10 {
            qround!();
            r1 = _mm_shuffle_epi32(r1, 0x39);
            r2 = _mm_shuffle_epi32(r2, 0x4e);
            r3 = _mm_shuffle_epi32(r3, 0x93);
            qround!();
            r1 = _mm_shuffle_epi32(r1, 0x93);
            r2 = _mm_shuffle_epi32(r2, 0x4e);
            r3 = _mm_shuffle_epi32(r3, 0x39);
        }

        ([init0, init1, init2, init3], [r0, r1, r2, r3])
    }};
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "ssse3")]
unsafe fn chacha20_block0_ssse3(key: &[u8; KEY_SIZE], nonce: &[u8; 12]) -> [u8; 64] {
    use core::arch::x86_64::*;

    let rot16_mask = _mm_set_epi8(13, 12, 15, 14, 9, 8, 11, 10, 5, 4, 7, 6, 1, 0, 3, 2);
    let rot8_mask = _mm_set_epi8(14, 13, 12, 15, 10, 9, 8, 11, 6, 5, 4, 7, 2, 1, 0, 3);
    // SAFETY: `ssse3` target feature is enabled and `key`/`nonce` have fixed sizes.
    let (init, r) = unsafe {
        chacha20_block0_sse_rounds!(key, nonce, |x| _mm_shuffle_epi8(x, rot16_mask), |x| {
            _mm_shuffle_epi8(x, rot8_mask)
        })
    };
    let mut out = [0u8; 64];
    let ptr = out.as_mut_ptr().cast::<__m128i>();
    // SAFETY: `out` is 64 bytes (`4 * 16`), valid for unaligned 16-byte stores.
    unsafe {
        _mm_storeu_si128(ptr, _mm_add_epi32(r[0], init[0]));
        _mm_storeu_si128(ptr.add(1), _mm_add_epi32(r[1], init[1]));
        _mm_storeu_si128(ptr.add(2), _mm_add_epi32(r[2], init[2]));
        _mm_storeu_si128(ptr.add(3), _mm_add_epi32(r[3], init[3]));
    }
    out
}

#[cfg(target_arch = "x86_64")]
unsafe fn chacha20_block0_sse2(key: &[u8; KEY_SIZE], nonce: &[u8; 12]) -> [u8; 64] {
    use core::arch::x86_64::*;

    // SAFETY: SSE2 is baseline on x86_64 and `key`/`nonce` have fixed sizes.
    let (init, r) = unsafe {
        chacha20_block0_sse_rounds!(
            key,
            nonce,
            |x| _mm_or_si128(_mm_slli_epi32(x, 16), _mm_srli_epi32(x, 16)),
            |x| _mm_or_si128(_mm_slli_epi32(x, 8), _mm_srli_epi32(x, 24))
        )
    };
    let mut out = [0u8; 64];
    let ptr = out.as_mut_ptr().cast::<__m128i>();
    // SAFETY: `out` is 64 bytes (`4 * 16`), valid for unaligned 16-byte stores.
    unsafe {
        _mm_storeu_si128(ptr, _mm_add_epi32(r[0], init[0]));
        _mm_storeu_si128(ptr.add(1), _mm_add_epi32(r[1], init[1]));
        _mm_storeu_si128(ptr.add(2), _mm_add_epi32(r[2], init[2]));
        _mm_storeu_si128(ptr.add(3), _mm_add_epi32(r[3], init[3]));
    }
    out
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "ssse3")]
unsafe fn chacha20_xor_16_ssse3(key: &[u8; KEY_SIZE], nonce: &[u8; 12], buf: &mut [u8; 16]) {
    use core::arch::x86_64::*;

    let rot16_mask = _mm_set_epi8(13, 12, 15, 14, 9, 8, 11, 10, 5, 4, 7, 6, 1, 0, 3, 2);
    let rot8_mask = _mm_set_epi8(14, 13, 12, 15, 10, 9, 8, 11, 6, 5, 4, 7, 2, 1, 0, 3);
    // SAFETY: `ssse3` target feature is enabled and `buf` is `[u8; 16]`.
    unsafe {
        let (init, r) =
            chacha20_block0_sse_rounds!(key, nonce, |x| _mm_shuffle_epi8(x, rot16_mask), |x| {
                _mm_shuffle_epi8(x, rot8_mask)
            });
        let keystream0 = _mm_add_epi32(r[0], init[0]);
        let ptr = buf.as_mut_ptr().cast::<__m128i>();
        let v = _mm_loadu_si128(ptr);
        _mm_storeu_si128(ptr, _mm_xor_si128(v, keystream0));
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn chacha20_xor_16_sse2(key: &[u8; KEY_SIZE], nonce: &[u8; 12], buf: &mut [u8; 16]) {
    use core::arch::x86_64::*;

    // SAFETY: SSE2 is baseline on x86_64 and `buf` is `[u8; 16]`.
    unsafe {
        let (init, r) = chacha20_block0_sse_rounds!(
            key,
            nonce,
            |x| _mm_or_si128(_mm_slli_epi32(x, 16), _mm_srli_epi32(x, 16)),
            |x| _mm_or_si128(_mm_slli_epi32(x, 8), _mm_srli_epi32(x, 24))
        );
        let keystream0 = _mm_add_epi32(r[0], init[0]);
        let ptr = buf.as_mut_ptr().cast::<__m128i>();
        let v = _mm_loadu_si128(ptr);
        _mm_storeu_si128(ptr, _mm_xor_si128(v, keystream0));
    }
}

#[cfg(target_arch = "x86_64")]
static AVX2_CACHE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

#[cfg(target_arch = "x86_64")]
#[inline]
fn has_avx2() -> bool {
    use std::sync::atomic::Ordering;
    match AVX2_CACHE.load(Ordering::Relaxed) {
        2 => true,
        1 => false,
        _ => {
            let detected = std::arch::is_x86_feature_detected!("avx2");
            AVX2_CACHE.store(if detected { 2 } else { 1 }, Ordering::Relaxed);
            detected
        }
    }
}

#[cfg(target_arch = "x86_64")]
macro_rules! chacha20_block0_x4_avx2_rounds {
    ($key:expr, $nonces:expr) => {{
        use core::arch::x86_64::*;

        #[inline(always)]
        fn nonce_lane(nonce: &[u8; 12]) -> __m128i {
            let n_lo = u64::from_le_bytes(nonce[0..8].try_into().unwrap());
            let n_hi = u32::from_le_bytes(nonce[8..12].try_into().unwrap());
            // SAFETY: `_mm_set_epi32` only operates on registers.
            unsafe { _mm_set_epi32(n_hi as i32, (n_lo >> 32) as i32, n_lo as i32, 0) }
        }

        let init0_128 = _mm_set_epi32(
            0x6b20_6574_u32 as i32,
            0x7962_2d32_u32 as i32,
            0x3320_646e_u32 as i32,
            0x6170_7865_u32 as i32,
        );
        let init0 = _mm256_broadcastsi128_si256(init0_128);
        // SAFETY: `key` is 32 bytes; each 16-byte half is loaded directly into
        // XMM and broadcast to both 128-bit lanes of YMM with zero stack key copies.
        let init1 = _mm256_broadcastsi128_si256(_mm_loadu_si128($key.as_ptr().cast::<__m128i>()));
        let init2 =
            _mm256_broadcastsi128_si256(_mm_loadu_si128($key[16..].as_ptr().cast::<__m128i>()));
        let init3_a = _mm256_set_m128i(nonce_lane($nonces[1]), nonce_lane($nonces[0]));
        let init3_b = _mm256_set_m128i(nonce_lane($nonces[3]), nonce_lane($nonces[2]));

        let rot16_mask = _mm256_broadcastsi128_si256(_mm_set_epi8(
            13, 12, 15, 14, 9, 8, 11, 10, 5, 4, 7, 6, 1, 0, 3, 2,
        ));
        let rot8_mask = _mm256_broadcastsi128_si256(_mm_set_epi8(
            14, 13, 12, 15, 10, 9, 8, 11, 6, 5, 4, 7, 2, 1, 0, 3,
        ));

        let (mut a0, mut a1, mut a2, mut a3) = (init0, init1, init2, init3_a);
        let (mut b0, mut b1, mut b2, mut b3) = (init0, init1, init2, init3_b);

        macro_rules! qround_x2 {
            () => {
                a0 = _mm256_add_epi32(a0, a1);
                b0 = _mm256_add_epi32(b0, b1);
                a3 = _mm256_shuffle_epi8(_mm256_xor_si256(a3, a0), rot16_mask);
                b3 = _mm256_shuffle_epi8(_mm256_xor_si256(b3, b0), rot16_mask);
                a2 = _mm256_add_epi32(a2, a3);
                b2 = _mm256_add_epi32(b2, b3);
                let ta = _mm256_xor_si256(a1, a2);
                let tb = _mm256_xor_si256(b1, b2);
                a1 = _mm256_or_si256(_mm256_slli_epi32(ta, 12), _mm256_srli_epi32(ta, 20));
                b1 = _mm256_or_si256(_mm256_slli_epi32(tb, 12), _mm256_srli_epi32(tb, 20));

                a0 = _mm256_add_epi32(a0, a1);
                b0 = _mm256_add_epi32(b0, b1);
                a3 = _mm256_shuffle_epi8(_mm256_xor_si256(a3, a0), rot8_mask);
                b3 = _mm256_shuffle_epi8(_mm256_xor_si256(b3, b0), rot8_mask);
                a2 = _mm256_add_epi32(a2, a3);
                b2 = _mm256_add_epi32(b2, b3);
                let ta = _mm256_xor_si256(a1, a2);
                let tb = _mm256_xor_si256(b1, b2);
                a1 = _mm256_or_si256(_mm256_slli_epi32(ta, 7), _mm256_srli_epi32(ta, 25));
                b1 = _mm256_or_si256(_mm256_slli_epi32(tb, 7), _mm256_srli_epi32(tb, 25));
            };
        }

        for _ in 0..10 {
            qround_x2!();
            a1 = _mm256_shuffle_epi32(a1, 0x39);
            b1 = _mm256_shuffle_epi32(b1, 0x39);
            a2 = _mm256_shuffle_epi32(a2, 0x4e);
            b2 = _mm256_shuffle_epi32(b2, 0x4e);
            a3 = _mm256_shuffle_epi32(a3, 0x93);
            b3 = _mm256_shuffle_epi32(b3, 0x93);
            qround_x2!();
            a1 = _mm256_shuffle_epi32(a1, 0x93);
            b1 = _mm256_shuffle_epi32(b1, 0x93);
            a2 = _mm256_shuffle_epi32(a2, 0x4e);
            b2 = _mm256_shuffle_epi32(b2, 0x4e);
            a3 = _mm256_shuffle_epi32(a3, 0x39);
            b3 = _mm256_shuffle_epi32(b3, 0x39);
        }

        (
            [init0, init1, init2, init3_a, init3_b],
            [a0, a1, a2, a3],
            [b0, b1, b2, b3],
        )
    }};
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn chacha20_block0_x4_avx2(
    key: &[u8; KEY_SIZE],
    nonces: [&[u8; 12]; 4],
    out: &mut [[u8; 64]; 4],
) {
    use core::arch::x86_64::*;

    // SAFETY: `avx2` is enabled; `key` is 32B, `nonces` are 12B, `out` has 4×64B blocks.
    unsafe {
        let ([init0, init1, init2, init3_a, init3_b], a, b) =
            chacha20_block0_x4_avx2_rounds!(key, nonces);

        let rows_a = [
            _mm256_add_epi32(a[0], init0),
            _mm256_add_epi32(a[1], init1),
            _mm256_add_epi32(a[2], init2),
            _mm256_add_epi32(a[3], init3_a),
        ];
        let rows_b = [
            _mm256_add_epi32(b[0], init0),
            _mm256_add_epi32(b[1], init1),
            _mm256_add_epi32(b[2], init2),
            _mm256_add_epi32(b[3], init3_b),
        ];

        let p0 = out[0].as_mut_ptr().cast::<__m128i>();
        let p1 = out[1].as_mut_ptr().cast::<__m128i>();
        let p2 = out[2].as_mut_ptr().cast::<__m128i>();
        let p3 = out[3].as_mut_ptr().cast::<__m128i>();
        for i in 0..4 {
            _mm_storeu_si128(p0.add(i), _mm256_castsi256_si128(rows_a[i]));
            _mm_storeu_si128(p1.add(i), _mm256_extracti128_si256(rows_a[i], 1));
            _mm_storeu_si128(p2.add(i), _mm256_castsi256_si128(rows_b[i]));
            _mm_storeu_si128(p3.add(i), _mm256_extracti128_si256(rows_b[i], 1));
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn chacha20_xor_16_x4_avx2(
    key: &[u8; KEY_SIZE],
    nonces: [&[u8; 12]; 4],
    bufs: [&mut [u8; 16]; 4],
) {
    use core::arch::x86_64::*;

    // SAFETY: `avx2` is enabled; `key` is 32B, `nonces` are 12B, `bufs` are 4×16B.
    unsafe {
        let ([init0, ..], a, b) = chacha20_block0_x4_avx2_rounds!(key, nonces);
        let ks_a = _mm256_add_epi32(a[0], init0);
        let ks_b = _mm256_add_epi32(b[0], init0);

        let k0 = _mm256_castsi256_si128(ks_a);
        let k1 = _mm256_extracti128_si256(ks_a, 1);
        let k2 = _mm256_castsi256_si128(ks_b);
        let k3 = _mm256_extracti128_si256(ks_b, 1);

        for (buf, ks) in bufs.into_iter().zip([k0, k1, k2, k3]) {
            let ptr = buf.as_mut_ptr().cast::<__m128i>();
            let v = _mm_loadu_si128(ptr);
            _mm_storeu_si128(ptr, _mm_xor_si128(v, ks));
        }
    }
}

/// Computes block 0 (`counter = 0`) of the raw RFC 8439 ChaCha20 keystream.
pub(crate) fn chacha20_block0(key: &[u8; KEY_SIZE], nonce: &[u8; 12]) -> [u8; 64] {
    #[cfg(target_arch = "x86_64")]
    {
        if has_ssse3() {
            // SAFETY: `has_ssse3()` verified SSSE3 support on this CPU.
            return unsafe { chacha20_block0_ssse3(key, nonce) };
        }
        // SAFETY: SSE2 is part of the x86_64 baseline.
        unsafe { chacha20_block0_sse2(key, nonce) }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        chacha20_block0_portable(key, nonce)
    }
}

/// Computes 4 independent ChaCha20 block-0 keystream blocks sharing `key`
/// across 4 distinct nonces.
pub(crate) fn chacha20_block0_x4(
    key: &[u8; KEY_SIZE],
    nonces: [&[u8; 12]; 4],
    out: &mut [[u8; 64]; 4],
) {
    #[cfg(target_arch = "x86_64")]
    if has_avx2() {
        // SAFETY: `has_avx2()` verified AVX2 support on this CPU.
        unsafe { chacha20_block0_x4_avx2(key, nonces, out) };
        return;
    }
    for (slot, nonce) in out.iter_mut().zip(nonces) {
        *slot = chacha20_block0(key, nonce);
    }
}

/// XORs 4 independent 16-byte buffers in place using ChaCha20 block 0 sharing
/// `key` across 4 distinct nonces.
pub(crate) fn chacha20_xor_16_x4(
    key: &[u8; KEY_SIZE],
    nonces: [&[u8; 12]; 4],
    bufs: [&mut [u8; 16]; 4],
) {
    #[cfg(target_arch = "x86_64")]
    if has_avx2() {
        // SAFETY: `has_avx2()` verified AVX2 support on this CPU.
        unsafe { chacha20_xor_16_x4_avx2(key, nonces, bufs) };
        return;
    }
    for (buf, nonce) in bufs.into_iter().zip(nonces) {
        chacha20_xor(key, nonce, buf);
    }
}

/// XORs `buf` in place with the raw ChaCha20 keystream (counter starts at 0).
///
/// Used for WireGuard header protection.
pub fn chacha20_xor(key: &[u8; KEY_SIZE], nonce: &[u8; 12], buf: &mut [u8]) {
    if buf.is_empty() {
        return;
    }
    #[cfg(target_arch = "x86_64")]
    if let Ok(buf16) = <&mut [u8; 16]>::try_from(&mut *buf) {
        if has_ssse3() {
            // SAFETY: `has_ssse3()` verified SSSE3 support.
            unsafe { chacha20_xor_16_ssse3(key, nonce, buf16) };
        } else {
            // SAFETY: SSE2 is baseline on x86_64.
            unsafe { chacha20_xor_16_sse2(key, nonce, buf16) };
        }
        return;
    }
    if buf.len() <= 64 {
        let mut block = chacha20_block0(key, nonce);
        for (b, &k) in buf.iter_mut().zip(&block) {
            *b ^= k;
        }
        crate::util::volatile_zero(&mut block);
        return;
    }
    let mut key = chacha20::Key::from(*key);
    let nonce = chacha20::Nonce::from(*nonce);
    let mut cipher = ChaCha20::new(&key, &nonce);
    crate::util::volatile_zero(key.as_mut_slice());
    cipher.apply_keystream(buf);
}

#[cfg(test)]
mod symmetric_tests {
    use super::*;

    const KEY: [u8; 32] = [
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e,
        0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d,
        0x9e, 0x9f,
    ];
    const AAD: [u8; 12] = [
        0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
    ];
    const PLAINTEXT: &[u8] = b"Ladies and Gentlemen of the class of '99: \
        If I could offer you only one tip for the future, sunscreen would be it.";

    // RFC 8439 section 2.8.2 (also the `chacha20poly1305` 0.11 crate test vector).
    const NONCE: [u8; 12] = [
        0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
    ];
    const CIPHERTEXT: [u8; 114] = [
        0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef, 0x7e,
        0xc2, 0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe, 0xa9, 0xe2, 0xb5, 0xa7, 0x36, 0xee,
        0x62, 0xd6, 0x3d, 0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12, 0x82, 0xfa, 0xfb, 0x69, 0xda,
        0x92, 0x72, 0x8b, 0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29, 0x05, 0xd6, 0xa5, 0xb6,
        0x7e, 0xcd, 0x3b, 0x36, 0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77, 0x8b, 0x8c, 0x98, 0x03, 0xae,
        0xe3, 0x28, 0x09, 0x1b, 0x58, 0xfa, 0xb3, 0x24, 0xe4, 0xfa, 0xd6, 0x75, 0x94, 0x55, 0x85,
        0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc, 0x3f, 0xf4, 0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d, 0xe5,
        0x76, 0xd2, 0x65, 0x86, 0xce, 0xc6, 0x4b, 0x61, 0x16,
    ];
    const TAG: [u8; 16] = [
        0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06,
        0x91,
    ];

    // draft-irtf-cfrg-xchacha appendix A.1 (also the `chacha20poly1305` 0.11 crate test vector).
    const XNONCE: [u8; 24] = [
        0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e,
        0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
    ];
    const XCIPHERTEXT: [u8; 114] = [
        0xbd, 0x6d, 0x17, 0x9d, 0x3e, 0x83, 0xd4, 0x3b, 0x95, 0x76, 0x57, 0x94, 0x93, 0xc0, 0xe9,
        0x39, 0x57, 0x2a, 0x17, 0x00, 0x25, 0x2b, 0xfa, 0xcc, 0xbe, 0xd2, 0x90, 0x2c, 0x21, 0x39,
        0x6c, 0xbb, 0x73, 0x1c, 0x7f, 0x1b, 0x0b, 0x4a, 0xa6, 0x44, 0x0b, 0xf3, 0xa8, 0x2f, 0x4e,
        0xda, 0x7e, 0x39, 0xae, 0x64, 0xc6, 0x70, 0x8c, 0x54, 0xc2, 0x16, 0xcb, 0x96, 0xb7, 0x2e,
        0x12, 0x13, 0xb4, 0x52, 0x2f, 0x8c, 0x9b, 0xa4, 0x0d, 0xb5, 0xd9, 0x45, 0xb1, 0x1b, 0x69,
        0xb9, 0x82, 0xc1, 0xbb, 0x9e, 0x3f, 0x3f, 0xac, 0x2b, 0xc3, 0x69, 0x48, 0x8f, 0x76, 0xb2,
        0x38, 0x35, 0x65, 0xd3, 0xff, 0xf9, 0x21, 0xf9, 0x66, 0x4c, 0x97, 0x63, 0x7d, 0xa9, 0x76,
        0x88, 0x12, 0xf6, 0x15, 0xc6, 0x8b, 0x13, 0xb5, 0x2e,
    ];
    const XTAG: [u8; 16] = [
        0xc0, 0x87, 0x59, 0x24, 0xc1, 0xc7, 0x98, 0x79, 0x47, 0xde, 0xaf, 0xd8, 0x78, 0x0a, 0xcf,
        0x49,
    ];

    // RFC 8439 appendix A.1, test vector #1: ChaCha20 keystream block with an
    // all-zero key and all-zero nonce (counter = 0).
    const A1_KEYSTREAM: [u8; 64] = [
        0x76, 0xb8, 0xe0, 0xad, 0xa0, 0xf1, 0x3d, 0x90, 0x40, 0x5d, 0x6a, 0xe5, 0x53, 0x86, 0xbd,
        0x28, 0xbd, 0xd2, 0x19, 0xb8, 0xa0, 0x8d, 0xed, 0x1a, 0xa8, 0x36, 0xef, 0xcc, 0x8b, 0x77,
        0x0d, 0xc7, 0xda, 0x41, 0x59, 0x7c, 0x51, 0x57, 0x48, 0x8d, 0x77, 0x24, 0xe0, 0x3f, 0xb8,
        0xd8, 0x4a, 0x37, 0x6a, 0x43, 0xb8, 0xf4, 0x15, 0x18, 0xa1, 0x1c, 0xc3, 0x87, 0xb6, 0x69,
        0xb2, 0xee, 0x65, 0x86,
    ];

    // RFC 8439 section 2.3.2 key/nonce, but with the counter at 0 (our raw
    // stream starts at block 0). Expected bytes independently produced with:
    //   python3 -c "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms; \
    //   enc=Cipher(algorithms.ChaCha20(bytes(range(32)), bytes(4)+bytes([0,0,0,0,0,0,0,0x4a,0,0,0,0])), mode=None).encryptor(); \
    //   print(enc.update(b\"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.\").hex())"
    // (the counter=1 variant of the same RFC test vector was used to validate
    // the generator output.)
    const RFC_KEY: [u8; 32] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f,
    ];
    const RFC_NONCE: [u8; 12] = [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
    ];
    const RFC_PLAINTEXT: &[u8] = b"Ladies and Gentlemen of the class of '99: \
        If I could offer you only one tip for the future, sunscreen would be it.";
    const RFC_COUNTER0: [u8; 114] = [
        0xe3, 0x64, 0x7a, 0x29, 0xde, 0xd3, 0x15, 0x28, 0xef, 0x56, 0xba, 0xc7, 0x0f, 0x7a, 0x7a,
        0xc3, 0xb7, 0x35, 0xc7, 0x44, 0x4d, 0xa4, 0x2d, 0x99, 0x82, 0x3e, 0xf9, 0x93, 0x8c, 0x8e,
        0xbf, 0xdc, 0xf0, 0x5b, 0xb7, 0x1a, 0x82, 0x2c, 0x62, 0x98, 0x1a, 0xa1, 0xea, 0x60, 0x8f,
        0x47, 0x93, 0x3f, 0x2e, 0xd7, 0x55, 0xb6, 0x2d, 0x93, 0x12, 0xae, 0x72, 0x03, 0x76, 0x74,
        0xf3, 0xe9, 0x3e, 0x24, 0x4c, 0x23, 0x28, 0xd3, 0x2f, 0x75, 0xbc, 0xc1, 0x5b, 0xb7, 0x57,
        0x4f, 0xde, 0x0c, 0x6f, 0xcd, 0xf8, 0x7b, 0x7a, 0xa2, 0x5b, 0x59, 0x72, 0x97, 0x0c, 0x2a,
        0xe6, 0xcc, 0xed, 0x86, 0xa1, 0x0b, 0xe9, 0x49, 0x6f, 0xc6, 0x1c, 0x40, 0x7d, 0xfd, 0xc0,
        0x15, 0x10, 0xed, 0x8f, 0x4e, 0xb3, 0x5d, 0x0d, 0x62,
    ];

    fn ciphertext_with_tag(ct: &[u8], tag: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(ct.len() + tag.len());
        out.extend_from_slice(ct);
        out.extend_from_slice(tag);
        out
    }

    #[test]
    fn chacha20poly1305_rfc8439_seal_matches_vector() {
        let cipher = ChaCha20Poly1305Cipher::new(&KEY);
        let mut out = vec![0u8; PLAINTEXT.len() + TAG_SIZE];
        cipher
            .seal(&mut out, &NONCE, &AAD, PLAINTEXT)
            .expect("seal");
        assert_eq!(out, ciphertext_with_tag(&CIPHERTEXT, &TAG));
    }

    #[test]
    fn chacha20poly1305_rfc8439_open_matches_vector() {
        let cipher = ChaCha20Poly1305Cipher::new(&KEY);
        let ct = ciphertext_with_tag(&CIPHERTEXT, &TAG);
        let mut out = vec![0u8; PLAINTEXT.len()];
        cipher.open(&mut out, &NONCE, &AAD, &ct).expect("open");
        assert_eq!(out, PLAINTEXT);
    }

    #[test]
    fn chacha20poly1305_open_rejects_tampered_ciphertext() {
        let cipher = ChaCha20Poly1305Cipher::new(&KEY);
        let mut ct = ciphertext_with_tag(&CIPHERTEXT, &TAG);
        ct[0] ^= 0xaa;
        let mut out = vec![0u8; PLAINTEXT.len()];
        assert_eq!(
            cipher.open(&mut out, &NONCE, &AAD, &ct),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    #[test]
    fn chacha20poly1305_open_rejects_tampered_tag() {
        let cipher = ChaCha20Poly1305Cipher::new(&KEY);
        let mut ct = ciphertext_with_tag(&CIPHERTEXT, &TAG);
        let last = ct.len() - 1;
        ct[last] ^= 0x01;
        let mut out = vec![0u8; PLAINTEXT.len()];
        assert_eq!(
            cipher.open(&mut out, &NONCE, &AAD, &ct),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    #[test]
    fn chacha20poly1305_open_rejects_wrong_aad() {
        let cipher = ChaCha20Poly1305Cipher::new(&KEY);
        let ct = ciphertext_with_tag(&CIPHERTEXT, &TAG);
        let mut out = vec![0u8; PLAINTEXT.len()];
        assert_eq!(
            cipher.open(&mut out, &NONCE, b"different aad", &ct),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    #[test]
    fn chacha20poly1305_rejects_short_destination() {
        let cipher = ChaCha20Poly1305Cipher::new(&KEY);
        let mut out = vec![0u8; PLAINTEXT.len()];
        assert_eq!(
            cipher.seal(&mut out, &NONCE, &AAD, PLAINTEXT),
            Err(CryptoError::BufferSize)
        );
    }

    /// Both our paths, the portable one and the assembly this CPU runs, agree
    /// with the `chacha20poly1305` crate on random keys, nonces and associated
    /// data, for every length up to past a packet.
    #[test]
    fn chacha20poly1305_matches_the_crate() {
        use chacha20poly1305::ChaCha20Poly1305;

        let mut state = 0x6165_6164_u64;
        let mut fill = |out: &mut [u8]| {
            for chunk in out.chunks_mut(8) {
                let word = crate::util::splitmix64(&mut state).to_le_bytes();
                chunk.copy_from_slice(&word[..chunk.len()]);
            }
        };
        for len in (0..=300).chain([1419, 1420, 1421, 4096]) {
            let mut key = [0u8; 32];
            let mut nonce = [0u8; 12];
            let mut aad = vec![0u8; len % 37];
            let mut plaintext = vec![0u8; len];
            fill(&mut key);
            fill(&mut nonce);
            fill(&mut aad);
            fill(&mut plaintext);

            let mut theirs = plaintext.clone();
            let tag = ChaCha20Poly1305::new(&chacha20poly1305::Key::from(key))
                .encrypt_inout_detached(
                    &chacha20poly1305::Nonce::from(nonce),
                    &aad,
                    InOutBuf::from(&mut theirs[..]),
                )
                .unwrap();
            theirs.extend_from_slice(&tag);

            for (name, cipher) in [
                ("portable", ChaCha20Poly1305Cipher::portable(&key)),
                ("detected", ChaCha20Poly1305Cipher::new(&key)),
            ] {
                let mut ours = vec![0u8; len + TAG_SIZE];
                cipher.seal(&mut ours, &nonce, &aad, &plaintext).unwrap();
                assert_eq!(ours, theirs, "{name}, length {len}");

                let mut opened = vec![0u8; len];
                cipher.open(&mut opened, &nonce, &aad, &ours).unwrap();
                assert_eq!(opened, plaintext, "{name}, length {len}");
            }
        }
    }

    /// A forgery leaves no plaintext in the destination on either path: the
    /// portable code does not decrypt it at all, the assembly wipes what it
    /// decrypted before the tag was known.
    #[test]
    fn a_forgery_leaves_no_plaintext_behind() {
        let mut ct = ciphertext_with_tag(&CIPHERTEXT, &TAG);
        let last = ct.len() - 1;
        ct[last] ^= 0x01;
        let mut variants: Vec<(&str, Option<Stitched>)> = Stitched::supported()
            .into_iter()
            .map(|(name, variant)| (name, Some(variant)))
            .collect();
        variants.push(("portable", None));
        for (name, stitched) in variants {
            let cipher = ChaCha20Poly1305Cipher::with_variant(&KEY, stitched);
            let mut out = vec![0xa5u8; PLAINTEXT.len()];
            assert_eq!(
                cipher.open(&mut out, &NONCE, &AAD, &ct),
                Err(CryptoError::AuthenticationFailed),
                "{name}"
            );
            let left = if stitched.is_some() { 0 } else { 0xa5 };
            assert!(out.iter().all(|&byte| byte == left), "{name}: {out:02x?}");
        }
    }

    #[test]
    fn open_into_vec_matches_open_for_stitched_and_portable() {
        let mut state = 0x4f70_656e_5665_6321_u64;
        let mut fill = |out: &mut [u8]| {
            for chunk in out.chunks_mut(8) {
                let word = crate::util::splitmix64(&mut state).to_le_bytes();
                chunk.copy_from_slice(&word[..chunk.len()]);
            }
        };

        let mut variants: Vec<(&str, Option<Stitched>)> = Stitched::supported()
            .into_iter()
            .map(|(name, variant)| (name, Some(variant)))
            .collect();
        variants.push(("portable", None));

        for len in [0usize, 1, 15, 16, 64, 1420, 4096] {
            let mut key = [0u8; 32];
            let mut nonce = [0u8; 12];
            let mut aad = vec![0u8; len % 29];
            let mut plaintext = vec![0u8; len];
            fill(&mut key);
            fill(&mut nonce);
            fill(&mut aad);
            fill(&mut plaintext);

            let mut sealed = vec![0u8; len + TAG_SIZE];
            ChaCha20Poly1305Cipher::portable(&key)
                .seal(&mut sealed, &nonce, &aad, &plaintext)
                .unwrap();

            for &(name, stitched) in &variants {
                let cipher = ChaCha20Poly1305Cipher::with_variant(&key, stitched);
                let mut expected = vec![0u8; len];
                cipher.open(&mut expected, &nonce, &aad, &sealed).unwrap();

                // Reuse a non-empty Vec with pre-existing capacity and dirty spare bytes.
                let mut dst = vec![0xdeu8; len + 64];
                dst.truncate(13.min(dst.len()));
                cipher
                    .open_into_vec(&mut dst, &nonce, &aad, &sealed)
                    .unwrap();
                assert_eq!(dst, expected, "{name}, len={len}");
                assert_eq!(dst, plaintext, "{name}, len={len}");
            }
        }
    }

    #[test]
    fn open_into_vec_wipes_on_auth_failure_and_rejects_short_ciphertext() {
        let mut variants: Vec<(&str, Option<Stitched>)> = Stitched::supported()
            .into_iter()
            .map(|(name, variant)| (name, Some(variant)))
            .collect();
        variants.push(("portable", None));

        let valid = ciphertext_with_tag(&CIPHERTEXT, &TAG);
        let msg_len = PLAINTEXT.len();

        let mut bad_ct = valid.clone();
        bad_ct[0] ^= 0x01;
        let mut bad_tag = valid.clone();
        let last = bad_tag.len() - 1;
        bad_tag[last] ^= 0x01;

        for (name, stitched) in variants {
            let cipher = ChaCha20Poly1305Cipher::with_variant(&KEY, stitched);

            for (case, tampered) in [("ciphertext", &bad_ct), ("tag", &bad_tag)] {
                let mut dst = vec![0xa5u8; msg_len + 32];
                dst.truncate(7);
                assert_eq!(
                    cipher.open_into_vec(&mut dst, &NONCE, &AAD, tampered),
                    Err(CryptoError::AuthenticationFailed),
                    "{name} {case}"
                );
                assert_eq!(dst.len(), 0, "{name} {case}: dst must be empty on error");

                let expected_spare = if stitched.is_some() { 0u8 } else { 0xa5u8 };
                // SAFETY: `dst` was allocated with `msg_len + 32` initialized bytes
                // and every byte in `0..msg_len` was either overwritten by
                // `volatile_zero_uninit` (stitched) or left untouched (portable).
                let spare_bytes: Vec<u8> = unsafe {
                    dst.spare_capacity_mut()[..msg_len]
                        .iter()
                        .map(|b| b.assume_init())
                        .collect()
                };
                assert!(
                    spare_bytes.iter().all(|&b| b == expected_spare),
                    "{name} {case}: unexpected spare bytes"
                );
            }

            let mut short_dst = vec![0x55u8; 16];
            assert_eq!(
                cipher.open_into_vec(&mut short_dst, &NONCE, &AAD, &[0u8; TAG_SIZE - 1]),
                Err(CryptoError::BufferSize),
                "{name} short"
            );
            assert!(short_dst.is_empty(), "{name} short: dst must be cleared");
        }
    }

    #[test]
    fn seal_in_place_detached_matches_seal_and_seal_in_place() {
        let mut variants: Vec<(&str, Option<Stitched>)> = Stitched::supported()
            .into_iter()
            .map(|(name, variant)| (name, Some(variant)))
            .collect();
        variants.push(("portable", None));

        for (name, stitched) in variants {
            let cipher = ChaCha20Poly1305Cipher::with_variant(&KEY, stitched);
            for len in [0usize, 1, 15, 16, 17, 1420] {
                let plaintext: Vec<u8> = (0..len).map(|i| (i * 31 + 7) as u8).collect();

                let mut via_seal = vec![0u8; len + TAG_SIZE];
                cipher
                    .seal(&mut via_seal, &NONCE, &AAD, &plaintext)
                    .unwrap();

                let mut via_in_place = vec![0u8; len + TAG_SIZE];
                via_in_place[..len].copy_from_slice(&plaintext);
                cipher
                    .seal_in_place(&mut via_in_place, &NONCE, &AAD, len)
                    .unwrap();

                let mut detached = plaintext.clone();
                let tag = cipher
                    .seal_in_place_detached(&mut detached, &NONCE, &AAD)
                    .unwrap();

                assert_eq!(&via_seal[..len], &detached[..], "{name} ct len={len}");
                assert_eq!(&via_seal[len..], &tag[..], "{name} tag len={len}");
                assert_eq!(via_seal, via_in_place, "{name} in_place len={len}");
            }
        }
    }

    #[test]
    fn xchacha20poly1305_draft_vector_seal_and_open() {
        let cipher = XChaCha20Poly1305Cipher::new(&KEY);
        let mut sealed = vec![0u8; PLAINTEXT.len() + TAG_SIZE];
        cipher
            .seal(&mut sealed, &XNONCE, &AAD, PLAINTEXT)
            .expect("xseal");
        assert_eq!(sealed, ciphertext_with_tag(&XCIPHERTEXT, &XTAG));

        let mut opened = vec![0u8; PLAINTEXT.len()];
        cipher
            .open(&mut opened, &XNONCE, &AAD, &sealed)
            .expect("xopen");
        assert_eq!(opened, PLAINTEXT);
    }

    #[test]
    fn xchacha20poly1305_roundtrip_with_aad() {
        let cipher = XChaCha20Poly1305Cipher::new(&KEY);
        let nonce = [0x11u8; 24];
        let aad = b"cookie reply aad";
        let msg = b"cookie value";
        let mut sealed = vec![0u8; msg.len() + TAG_SIZE];
        cipher.seal(&mut sealed, &nonce, aad, msg).expect("seal");
        let mut opened = vec![0u8; msg.len()];
        cipher
            .open(&mut opened, &nonce, aad, &sealed)
            .expect("open");
        assert_eq!(opened, msg);
    }

    #[test]
    fn mac16_keyed_blake2s128_known_answer() {
        // Generated with:
        //   python3 -c "import hashlib; \
        //   print(hashlib.blake2s(b'WireGuard mac1 test', digest_size=16, key=bytes(range(0x80,0xa0))).hexdigest())"
        let key = KEY;
        let expected = "e45ee75adfdda9eb59523e32ef759aa2";
        assert_eq!(hex16(&mac16(&key, b"WireGuard mac1 test")), expected);
    }

    #[test]
    fn blake2s128_keyed_known_answer() {
        // 16-byte key case (mac2 cookie derivation in cookie.go).
        // Generated with:
        //   python3 -c "import hashlib; \
        //   print(hashlib.blake2s(b'1.2.3.4:51820', digest_size=16, key=bytes(range(16))).hexdigest())"
        let key: Vec<u8> = (0u8..16).collect();
        let expected = "d64c78ce4fe335877752fec34f11143d";
        assert_eq!(hex16(&blake2s128(&key, b"1.2.3.4:51820")), expected);
    }

    #[test]
    fn blake2s256_known_answer() {
        // Generated with:
        //   python3 -c "import hashlib; print(hashlib.blake2s(b'WireGuard', digest_size=32).hexdigest())"
        let expected = "f9067938291d8d5e287d31164129f773b95418b33730eb7f2e2b4495280b51bd";
        assert_eq!(hex32(&blake2s256(b"WireGuard")), expected);
    }

    #[test]
    fn chacha20_xor_matches_rfc8439_a1_keystream() {
        let mut buf = [0u8; 64];
        chacha20_xor(&[0u8; 32], &[0u8; 12], &mut buf);
        assert_eq!(buf, A1_KEYSTREAM);
    }

    #[test]
    fn chacha20_xor_matches_rfc8439_2_3_2_counter0() {
        let mut buf = RFC_PLAINTEXT.to_vec();
        chacha20_xor(&RFC_KEY, &RFC_NONCE, &mut buf);
        assert_eq!(buf, RFC_COUNTER0);
    }

    #[test]
    fn chacha20_xor_matches_crate_across_short_and_multi_block_lengths() {
        for len in (0..=128).chain([148, 200]) {
            let mut ours: Vec<u8> = (0..len).map(|i| (i * 31 + 7) as u8).collect();
            let mut expected = ours.clone();
            let mut ref_cipher = ChaCha20::new(
                &chacha20::Key::from(RFC_KEY),
                &chacha20::Nonce::from(RFC_NONCE),
            );
            ref_cipher.apply_keystream(&mut expected);
            chacha20_xor(&RFC_KEY, &RFC_NONCE, &mut ours);
            assert_eq!(ours, expected, "mismatch at len={len}");
        }
    }

    #[test]
    fn chacha20_block0_backends_match_rfc8439_and_crate() {
        let mut rfc_block0 = [0u8; 64];
        ChaCha20::new(
            &chacha20::Key::from(RFC_KEY),
            &chacha20::Nonce::from(RFC_NONCE),
        )
        .apply_keystream(&mut rfc_block0);

        let vectors = [
            ([0u8; 32], [0u8; 12], A1_KEYSTREAM),
            (RFC_KEY, RFC_NONCE, rfc_block0),
            (KEY, NONCE, {
                let mut b = [0u8; 64];
                ChaCha20::new(&chacha20::Key::from(KEY), &chacha20::Nonce::from(NONCE))
                    .apply_keystream(&mut b);
                b
            }),
        ];

        for (key, nonce, expected) in vectors {
            assert_eq!(chacha20_block0_portable(&key, &nonce), expected);
            assert_eq!(chacha20_block0(&key, &nonce), expected);

            #[cfg(target_arch = "x86_64")]
            {
                // SAFETY: SSE2 is baseline on x86_64.
                let sse2_block = unsafe { chacha20_block0_sse2(&key, &nonce) };
                assert_eq!(sse2_block, expected, "sse2 block0");

                let input16 = [0xa5u8; 16];
                let mut expected16 = input16;
                for (b, &k) in expected16.iter_mut().zip(&expected[..16]) {
                    *b ^= k;
                }
                let mut sse2_16 = input16;
                // SAFETY: SSE2 is baseline on x86_64 and `sse2_16.len() == 16`.
                unsafe { chacha20_xor_16_sse2(&key, &nonce, &mut sse2_16) };
                assert_eq!(sse2_16, expected16, "sse2 xor 16");

                if has_ssse3() {
                    // SAFETY: `has_ssse3()` verified SSSE3 support.
                    let ssse3_block = unsafe { chacha20_block0_ssse3(&key, &nonce) };
                    assert_eq!(ssse3_block, expected, "ssse3 block0");

                    let mut ssse3_16 = input16;
                    // SAFETY: `has_ssse3()` verified SSSE3 and `ssse3_16.len() == 16`.
                    unsafe { chacha20_xor_16_ssse3(&key, &nonce, &mut ssse3_16) };
                    assert_eq!(ssse3_16, expected16, "ssse3 xor 16");
                }
            }
        }
    }

    #[test]
    fn chacha20_xor_unaligned_and_boundary_lengths_match_crate() {
        for len in [0usize, 1, 4, 15, 16, 17, 32, 63, 64, 65, 92, 148, 200] {
            for offset in [0usize, 1, 3] {
                let mut buf = vec![0u8; offset + len];
                for (i, b) in buf[offset..].iter_mut().enumerate() {
                    *b = (i as u8).wrapping_mul(19).wrapping_add(5);
                }
                let mut expected = buf[offset..].to_vec();
                ChaCha20::new(&chacha20::Key::from(KEY), &chacha20::Nonce::from(NONCE))
                    .apply_keystream(&mut expected);

                chacha20_xor(&KEY, &NONCE, &mut buf[offset..]);
                assert_eq!(&buf[offset..], &expected[..], "len={len}, offset={offset}");
            }
        }
    }

    #[test]
    fn chacha20_x4_backends_match_crate() {
        let nonces = [
            [
                0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
            ],
            [
                0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            ],
            RFC_NONCE,
            NONCE,
        ];
        let nonce_refs = [&nonces[0], &nonces[1], &nonces[2], &nonces[3]];

        let mut expected_blocks = [[0u8; 64]; 4];
        for (slot, nonce) in expected_blocks.iter_mut().zip(&nonces) {
            ChaCha20::new(&chacha20::Key::from(KEY), &chacha20::Nonce::from(*nonce))
                .apply_keystream(slot);
        }

        let mut out = [[0xffu8; 64]; 4];
        chacha20_block0_x4(&KEY, nonce_refs, &mut out);
        assert_eq!(out, expected_blocks);

        let initial16: [[u8; 16]; 4] = [[0x11u8; 16], [0x22u8; 16], [0x33u8; 16], [0x44u8; 16]];
        let mut expected16 = initial16;
        for (buf, nonce) in expected16.iter_mut().zip(&nonces) {
            ChaCha20::new(&chacha20::Key::from(KEY), &chacha20::Nonce::from(*nonce))
                .apply_keystream(buf);
        }

        let mut actual16 = initial16;
        let [b0, b1, b2, b3] = &mut actual16;
        chacha20_xor_16_x4(&KEY, nonce_refs, [b0, b1, b2, b3]);
        assert_eq!(actual16, expected16);

        #[cfg(target_arch = "x86_64")]
        if has_avx2() {
            let mut avx_out = [[0xaau8; 64]; 4];
            // SAFETY: `has_avx2()` verified AVX2 support.
            unsafe { chacha20_block0_x4_avx2(&KEY, nonce_refs, &mut avx_out) };
            assert_eq!(avx_out, expected_blocks);

            let mut avx16 = initial16;
            let [b0, b1, b2, b3] = &mut avx16;
            // SAFETY: `has_avx2()` verified AVX2 support.
            unsafe { chacha20_xor_16_x4_avx2(&KEY, nonce_refs, [b0, b1, b2, b3]) };
            assert_eq!(avx16, expected16);
        }
    }

    fn hex16(bytes: &[u8; 16]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn hex32(bytes: &[u8; 32]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}

#[cfg(test)]
mod tests {
    /// `seal_in_place` must produce exactly what `seal` produces; the only
    /// difference is who copies the plaintext into the output buffer.
    #[test]
    fn seal_in_place_matches_seal() {
        let key = [0x2bu8; KEY_SIZE];
        let nonce = [0x07u8; 12];
        let aad = b"aad";
        for len in [0usize, 1, 15, 16, 17, 1420] {
            let plaintext: Vec<u8> = (0..len).map(|i| (i * 31 + 7) as u8).collect();

            let mut via_seal = vec![0u8; len + TAG_SIZE];
            ChaCha20Poly1305Cipher::new(&key)
                .seal(&mut via_seal, &nonce, aad, &plaintext)
                .unwrap();

            let mut via_in_place = vec![0u8; len + TAG_SIZE];
            via_in_place[..len].copy_from_slice(&plaintext);
            ChaCha20Poly1305Cipher::new(&key)
                .seal_in_place(&mut via_in_place, &nonce, aad, len)
                .unwrap();

            assert_eq!(via_seal, via_in_place, "length {len}");

            let mut back = vec![0u8; len];
            ChaCha20Poly1305Cipher::new(&key)
                .open(&mut back, &nonce, aad, &via_in_place)
                .unwrap();
            assert_eq!(back, plaintext, "length {len} does not decrypt");
        }
    }

    #[test]
    fn seal_in_place_rejects_a_buffer_without_room_for_the_tag() {
        let mut buf = vec![0u8; 20];
        let err = ChaCha20Poly1305Cipher::new(&[1u8; KEY_SIZE])
            .seal_in_place(&mut buf, &[0u8; 12], &[], 20)
            .unwrap_err();
        assert_eq!(err, CryptoError::BufferSize);
    }

    #[test]
    fn seal_in_place_rejects_msg_len_overflow_without_panicking() {
        let mut buf = vec![0u8; 32];
        let err = ChaCha20Poly1305Cipher::new(&[1u8; KEY_SIZE])
            .seal_in_place(&mut buf, &[0u8; 12], &[], usize::MAX - 5)
            .unwrap_err();
        assert_eq!(err, CryptoError::BufferSize);
    }

    #[test]
    #[should_panic(expected = "BLAKE2s key must be 1..=32 bytes")]
    fn blake2s128_rejects_empty_key_with_accurate_message() {
        let _ = blake2s128(&[], b"data");
    }

    #[test]
    #[should_panic(expected = "BLAKE2s key must be 1..=32 bytes")]
    fn blake2s128_rejects_overlong_key_with_accurate_message() {
        let _ = blake2s128(&[0u8; 33], b"data");
    }

    #[test]
    fn private_key_clear_zeroes_bytes() {
        let mut key = PrivateKey::from_bytes([0x5au8; KEY_SIZE]);
        assert!(!key.is_zero());
        key.clear();
        assert!(key.is_zero());
        assert_eq!(key.as_bytes(), &[0u8; KEY_SIZE]);
    }

    use super::*;

    const RFC_PRIVATE_ALICE: &str =
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
    const RFC_PUBLIC_ALICE: &str =
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
    const RFC_PUBLIC_BOB: &str = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
    const RFC_SHARED: &str = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";

    const BRIEF_PRIVATE: &str = "77076d0a7318a57d3c16c17251b26645df5c253fe458f979fe798a82322a142e";
    const BRIEF_CLAMPED: &str = "70076d0a7318a57d3c16c17251b26645df5c253fe458f979fe798a82322a146e";
    const BRIEF_PUBLIC: &str = "076693fdadad5cf009b00ef044a7509c9bd3fe17b7b1005f89494fc81b59a207";

    fn public(hex: &str) -> PublicKey {
        PublicKey::from_hex(hex).expect("valid public hex")
    }

    #[test]
    fn clamp_matches_wireguard_spec() {
        let key = PrivateKey::from_hex(BRIEF_PRIVATE).unwrap();
        assert_eq!(key.to_hex(), BRIEF_CLAMPED);
        let mut key = key;
        key.clamp();
        assert_eq!(key.to_hex(), BRIEF_CLAMPED);
    }

    #[test]
    fn clamp_clears_low_bits_and_sets_high_bit() {
        let key = PrivateKey::from_bytes([0xff; 32]);
        let bytes = key.as_bytes();
        assert_eq!(bytes[0], 0xf8);
        assert_eq!(bytes[31], 0x7f);
    }

    #[test]
    fn derives_public_key_from_brief_private() {
        let key = PrivateKey::from_hex(BRIEF_PRIVATE).unwrap();
        assert_eq!(key.public_key(), public(BRIEF_PUBLIC));
    }

    #[test]
    fn rfc7748_section_5_2_vector_1() {
        let scalar = "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4";
        let u = "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c";
        let expected = "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552";
        let key = PrivateKey::from_hex(scalar).unwrap();
        assert_eq!(
            key.shared_secret(&public(u)).unwrap(),
            *public(expected).as_bytes()
        );
    }

    #[test]
    fn rfc7748_section_5_2_vector_2() {
        let scalar = "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d";
        let u = "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493";
        let expected = "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957";
        let key = PrivateKey::from_hex(scalar).unwrap();
        assert_eq!(
            key.shared_secret(&public(u)).unwrap(),
            *public(expected).as_bytes()
        );
    }

    #[test]
    fn rfc7748_alice_public_key() {
        let key = PrivateKey::from_hex(RFC_PRIVATE_ALICE).unwrap();
        assert_eq!(key.public_key(), public(RFC_PUBLIC_ALICE));
    }

    #[test]
    fn rfc7748_shared_secret() {
        let alice = PrivateKey::from_hex(RFC_PRIVATE_ALICE).unwrap();
        assert_eq!(
            alice.shared_secret(&public(RFC_PUBLIC_BOB)).unwrap(),
            *public(RFC_SHARED).as_bytes()
        );
    }

    #[test]
    fn shared_secret_rejects_low_order_point() {
        let key = PrivateKey::new().unwrap();
        let zero = PublicKey::from_bytes([0u8; 32]);
        assert_eq!(key.shared_secret(&zero), Err(KeyError::InvalidPublicKey));
    }

    #[test]
    fn from_hex_rejects_wrong_length() {
        assert!(PublicKey::from_hex("").is_err());
        assert!(PublicKey::from_hex(&"00".repeat(31)).is_err());
        assert!(PublicKey::from_hex(&"00".repeat(33)).is_err());
        assert!(PrivateKey::from_hex(&"00".repeat(31)).is_err());
        assert!(PresharedKey::from_hex(&"00".repeat(33)).is_err());
        assert!(HeaderCipherKey::from_hex("00").is_err());
    }

    #[test]
    fn from_hex_rejects_over_long_and_odd_length() {
        assert!(PublicKey::from_hex(&"00".repeat(64)).is_err());
        assert!(PrivateKey::from_hex(&"00".repeat(64)).is_err());
        assert!(PresharedKey::from_hex(&"00".repeat(65)).is_err());
        assert!(HeaderCipherKey::from_hex(&"0".repeat(63)).is_err());
        assert!(PublicKey::from_hex(&"0".repeat(63)).is_err());
    }

    #[test]
    fn from_hex_rejects_non_hex() {
        let bad = format!("{}zz", "00".repeat(31));
        assert!(PublicKey::from_hex(&bad).is_err());
    }

    #[test]
    fn from_hex_accepts_uppercase() {
        let lower = "ab".repeat(32);
        let upper = "AB".repeat(32);
        assert_eq!(
            PublicKey::from_hex(&lower).unwrap().as_bytes(),
            PublicKey::from_hex(&upper).unwrap().as_bytes()
        );
    }

    #[test]
    fn is_zero_detects_all_zero_keys() {
        assert!(PublicKey::from_bytes([0; 32]).is_zero());
        assert!(!PublicKey::from_bytes([1; 32]).is_zero());
        assert!(PresharedKey::from_bytes([0; 32]).is_zero());
        assert!(!PresharedKey::from_bytes([1; 32]).is_zero());
        assert!(HeaderCipherKey::from_bytes([0; 32]).is_zero());
        assert!(!HeaderCipherKey::from_bytes([1; 32]).is_zero());
    }

    #[test]
    fn equality_is_bytewise() {
        let a = public(BRIEF_PUBLIC);
        let b = public(BRIEF_PUBLIC);
        let c = public(RFC_PUBLIC_ALICE);
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn secret_debug_is_redacted() {
        let private = PrivateKey::from_bytes([0xab; 32]);
        assert_eq!(format!("{:?}", private), "PrivateKey(<redacted>)");
        assert!(!format!("{:?}", private).contains(&private.to_hex()));

        let psk = PresharedKey::from_bytes([0xab; 32]);
        assert_eq!(format!("{:?}", psk), "PresharedKey(<redacted>)");
        assert!(!format!("{:?}", psk).contains(&psk.to_hex()));

        let header = HeaderCipherKey::from_bytes([0xab; 32]);
        assert_eq!(format!("{:?}", header), "HeaderCipherKey(<redacted>)");
        assert!(!format!("{:?}", header).contains(&header.to_hex()));
    }

    #[test]
    fn public_debug_shows_hex() {
        let expected = "ab".repeat(32);
        let key = PublicKey::from_hex(&expected).unwrap();
        assert_eq!(format!("{:?}", key), format!("PublicKey({})", expected));
    }

    #[test]
    fn hex_roundtrip_and_public_display() {
        let hex = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        let key = public(hex);
        assert_eq!(key.to_hex(), hex);
        assert_eq!(key.to_string(), hex);
        assert_eq!(PresharedKey::from_hex(hex).unwrap().to_hex(), hex);
        assert_eq!(HeaderCipherKey::from_hex(hex).unwrap().to_hex(), hex);
        assert_eq!(PrivateKey::from_hex(hex).unwrap().to_hex().len(), 64);
    }

    #[test]
    fn from_maybe_zero_hex_preserves_zero_and_clamps_nonzero() {
        let zero = "00".repeat(32);
        assert!(PrivateKey::from_maybe_zero_hex(&zero).unwrap().is_zero());

        let key = PrivateKey::from_maybe_zero_hex(BRIEF_PRIVATE).unwrap();
        assert_eq!(key.to_hex(), BRIEF_CLAMPED);
    }

    #[test]
    fn new_private_key_is_clamped() {
        let key = PrivateKey::new().unwrap();
        let bytes = key.as_bytes();
        assert_eq!(bytes[0] & 0x07, 0);
        assert_eq!(bytes[31] & 0x80, 0);
        assert_eq!(bytes[31] & 0x40, 0x40);
    }

    #[test]
    fn portable_chacha20_max_message_len_matches_stream_cipher_limit() {
        assert_eq!(MAX_MESSAGE_LEN, (u32::MAX as u64 - 1) * 64);
        #[cfg(target_pointer_width = "64")]
        {
            let cipher = ChaCha20Poly1305Cipher::portable(&[0x42u8; KEY_SIZE]);
            let (stream, _mac) = cipher.start(&[0u8; 12]);
            assert!(
                stream.check_remaining(MAX_MESSAGE_LEN as usize).is_ok(),
                "MAX_MESSAGE_LEN must fit inside remaining ChaCha20 blocks"
            );
            assert!(
                stream
                    .check_remaining(MAX_MESSAGE_LEN as usize + 1)
                    .is_err(),
                "one byte past MAX_MESSAGE_LEN must fail check_remaining"
            );
        }
    }
}
