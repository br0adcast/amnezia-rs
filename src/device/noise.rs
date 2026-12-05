//! WireGuard/AmneziaWG handshake and transport message layouts.
//!
//! Ported from `third_party/amneziawg-go/device/noise-protocol.go:50-119`.
//! This module only models the *binary layout* — no cryptography is applied
//! here. Every integer field is little-endian, matching the Go reference's
//! `binary.Write(w, binary.LittleEndian, msg)`.
//!
//! Layouts (offsets in bytes):
//!
//! | Message            | 0..4 | 4..8     | 8..12     | 12..16 | ...                        |
//! |--------------------|------|----------|-----------|--------|----------------------------|
//! | Initiation (148)   | Type | Sender   | Ephemeral |        | 40 Static(48) 88 Timestamp(28) 116 MAC1 132 MAC2 |
//! | Response (92)      | Type | Sender   | Receiver  | Ephem  | 44 Empty(16) 60 MAC1 76 MAC2 |
//! | CookieReply (64)   | Type | Receiver | Nonce(24) |        | 32 Cookie(32)              |
//! | Transport (>=32)   | Type | Receiver | Counter(8)|        | 16.. Content (incl. tag)   |

use std::fmt;

use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

use crate::crypto::{
    blake2s256_concat, hmac_blake2s256, is_zero_bytes, ChaCha20Poly1305Cipher, PresharedKey,
    PrivateKey, PublicKey, KEY_SIZE, TAG_SIZE,
};
use crate::util::{tai64n, volatile_zero, ZeroizeGuard};

/// `NoiseConstruction` from the Go reference.
pub const NOISE_CONSTRUCTION: &str = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
/// `WGIdentifier` from the Go reference.
pub const WG_IDENTIFIER: &str = "WireGuard v1 zx2c4 Jason@zx2c4.com";
/// `WGLabelMAC1` from the Go reference.
pub const WG_LABEL_MAC1: &str = "mac1----";
/// `WGLabelCookie` from the Go reference.
pub const WG_LABEL_COOKIE: &str = "cookie--";

/// Unknown message type (`MessageUnknownType`).
pub const MESSAGE_UNKNOWN_TYPE: u32 = 0;
/// Handshake initiation (`MessageInitiationType`).
pub const MESSAGE_INITIATION_TYPE: u32 = 1;
/// Handshake response (`MessageResponseType`).
pub const MESSAGE_RESPONSE_TYPE: u32 = 2;
/// Cookie reply (`MessageCookieReplyType`).
pub const MESSAGE_COOKIE_REPLY_TYPE: u32 = 3;
/// Transport data (`MessageTransportType`).
pub const MESSAGE_TRANSPORT_TYPE: u32 = 4;

/// Size of a handshake initiation message.
pub const MESSAGE_INITIATION_SIZE: usize = 148;
/// Size of a handshake response message.
pub const MESSAGE_RESPONSE_SIZE: usize = 92;
/// Size of a cookie reply message.
pub const MESSAGE_COOKIE_REPLY_SIZE: usize = 64;
/// Size of the transport header preceding content.
pub const MESSAGE_TRANSPORT_HEADER_SIZE: usize = 16;
/// Size of an empty transport message (header + Poly1305 tag).
pub const MESSAGE_TRANSPORT_SIZE: usize = MESSAGE_TRANSPORT_HEADER_SIZE + TAG_SIZE;
/// Size of a keepalive message.
pub const MESSAGE_KEEPALIVE_SIZE: usize = MESSAGE_TRANSPORT_SIZE;
/// Size of the largest handshake-related message.
pub const MESSAGE_HANDSHAKE_SIZE: usize = MESSAGE_INITIATION_SIZE;

/// Offset of the receiver field within a transport message.
pub const MESSAGE_TRANSPORT_OFFSET_RECEIVER: usize = 4;
/// Offset of the counter field within a transport message.
pub const MESSAGE_TRANSPORT_OFFSET_COUNTER: usize = 8;
/// Offset of the content within a transport message.
pub const MESSAGE_TRANSPORT_OFFSET_CONTENT: usize = 16;

/// Size of an ephemeral public key (`NoisePublicKeySize`).
pub const EPHEMERAL_SIZE: usize = KEY_SIZE;
/// Size of the encrypted static key (`NoisePublicKeySize + TagSize`).
pub const STATIC_SIZE: usize = KEY_SIZE + TAG_SIZE;
/// Size of the encrypted timestamp (`tai64n.TimestampSize + TagSize`).
pub const TIMESTAMP_SIZE: usize = 12 + TAG_SIZE;
/// Size of a MAC (`blake2s.Size128`).
pub const MAC_SIZE: usize = 16;
/// Size of a cookie nonce (`chacha20poly1305.NonceSizeX`).
pub const COOKIE_NONCE_SIZE: usize = 24;
/// Size of a cookie (`blake2s.Size128 + TagSize`).
pub const COOKIE_SIZE: usize = 16 + TAG_SIZE;

/// Errors produced while parsing a noise message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoiseError {
    /// The buffer length did not match the expected length (`expected`, `got`).
    InvalidLength(usize, usize),
    /// Reserved for AmneziaWG header de-obfuscation (T2.1): a wire `Type` that
    /// does not fall into any configured `h{1..4}` range. T1.4 parsing never
    /// rejects a type, so no T1.5 path constructs this yet.
    UnknownType(u32),
}

impl fmt::Display for NoiseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NoiseError::InvalidLength(expected, got) => {
                write!(f, "invalid message length: expected {expected}, got {got}")
            }
            NoiseError::UnknownType(ty) => write!(f, "unknown message type {ty}"),
        }
    }
}

impl std::error::Error for NoiseError {}

/// Handshake initiation message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageInitiation {
    /// Message type at offset 0 (AmneziaWG randomizes this; standard value `1`).
    pub type_: u32,
    /// `Sender` index.
    pub sender: u32,
    /// Sender ephemeral public key.
    pub ephemeral: PublicKey,
    /// Encrypted static public key (`KEY_SIZE + TAG_SIZE`).
    pub static_: [u8; STATIC_SIZE],
    /// Encrypted TAI64N timestamp (`12 + TAG_SIZE`).
    pub timestamp: [u8; TIMESTAMP_SIZE],
    /// MAC1.
    pub mac1: [u8; MAC_SIZE],
    /// MAC2.
    pub mac2: [u8; MAC_SIZE],
}

/// Handshake response message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageResponse {
    /// Message type at offset 0 (AmneziaWG randomizes this; standard value `2`).
    pub type_: u32,
    /// `Sender` index.
    pub sender: u32,
    /// Receiver index.
    pub receiver: u32,
    /// Sender ephemeral public key.
    pub ephemeral: PublicKey,
    /// Encrypted empty payload (`TAG_SIZE`).
    pub empty: [u8; TAG_SIZE],
    /// MAC1.
    pub mac1: [u8; MAC_SIZE],
    /// MAC2.
    pub mac2: [u8; MAC_SIZE],
}

/// Cookie reply message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageCookieReply {
    /// Message type at offset 0 (standard value `3`; preserved for uniformity).
    pub type_: u32,
    /// Receiver index.
    pub receiver: u32,
    /// XChaCha20-Poly1305 nonce.
    pub nonce: [u8; COOKIE_NONCE_SIZE],
    /// Encrypted cookie (`16 + TAG_SIZE`).
    pub cookie: [u8; COOKIE_SIZE],
}

/// Transport data message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageTransport {
    /// Message type at offset 0 (AmneziaWG randomizes this; standard value `4`).
    pub type_: u32,
    /// Receiver index.
    pub receiver: u32,
    /// Nonce counter.
    pub counter: u64,
    /// Ciphertext followed by the Poly1305 tag (offset 16 onwards).
    pub content: Vec<u8>,
}

impl MessageInitiation {
    /// Parse an exact 148-byte initiation message.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, NoiseError> {
        expect_len(bytes, MESSAGE_INITIATION_SIZE)?;
        let mut ephemeral = [0u8; EPHEMERAL_SIZE];
        ephemeral.copy_from_slice(&bytes[8..40]);
        let mut static_ = [0u8; STATIC_SIZE];
        static_.copy_from_slice(&bytes[40..88]);
        let mut timestamp = [0u8; TIMESTAMP_SIZE];
        timestamp.copy_from_slice(&bytes[88..116]);
        let mut mac1 = [0u8; MAC_SIZE];
        mac1.copy_from_slice(&bytes[116..132]);
        let mut mac2 = [0u8; MAC_SIZE];
        mac2.copy_from_slice(&bytes[132..148]);
        Ok(Self {
            type_: read_u32(bytes, 0),
            sender: read_u32(bytes, 4),
            ephemeral: PublicKey::from_bytes(ephemeral),
            static_,
            timestamp,
            mac1,
            mac2,
        })
    }

    /// Serialize to the exact 148-byte wire representation.
    pub fn to_bytes(&self) -> [u8; MESSAGE_INITIATION_SIZE] {
        let mut out = [0u8; MESSAGE_INITIATION_SIZE];
        write_u32(&mut out, 0, self.type_);
        write_u32(&mut out, 4, self.sender);
        out[8..40].copy_from_slice(self.ephemeral.as_bytes());
        out[40..88].copy_from_slice(&self.static_);
        out[88..116].copy_from_slice(&self.timestamp);
        out[116..132].copy_from_slice(&self.mac1);
        out[132..148].copy_from_slice(&self.mac2);
        out
    }
}

impl MessageResponse {
    /// Parse an exact 92-byte response message.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, NoiseError> {
        expect_len(bytes, MESSAGE_RESPONSE_SIZE)?;
        let mut ephemeral = [0u8; EPHEMERAL_SIZE];
        ephemeral.copy_from_slice(&bytes[12..44]);
        let mut empty = [0u8; TAG_SIZE];
        empty.copy_from_slice(&bytes[44..60]);
        let mut mac1 = [0u8; MAC_SIZE];
        mac1.copy_from_slice(&bytes[60..76]);
        let mut mac2 = [0u8; MAC_SIZE];
        mac2.copy_from_slice(&bytes[76..92]);
        Ok(Self {
            type_: read_u32(bytes, 0),
            sender: read_u32(bytes, 4),
            receiver: read_u32(bytes, 8),
            ephemeral: PublicKey::from_bytes(ephemeral),
            empty,
            mac1,
            mac2,
        })
    }

    /// Serialize to the exact 92-byte wire representation.
    pub fn to_bytes(&self) -> [u8; MESSAGE_RESPONSE_SIZE] {
        let mut out = [0u8; MESSAGE_RESPONSE_SIZE];
        write_u32(&mut out, 0, self.type_);
        write_u32(&mut out, 4, self.sender);
        write_u32(&mut out, 8, self.receiver);
        out[12..44].copy_from_slice(self.ephemeral.as_bytes());
        out[44..60].copy_from_slice(&self.empty);
        out[60..76].copy_from_slice(&self.mac1);
        out[76..92].copy_from_slice(&self.mac2);
        out
    }
}

impl MessageCookieReply {
    /// Parse an exact 64-byte cookie reply message.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, NoiseError> {
        expect_len(bytes, MESSAGE_COOKIE_REPLY_SIZE)?;
        let mut nonce = [0u8; COOKIE_NONCE_SIZE];
        nonce.copy_from_slice(&bytes[8..32]);
        let mut cookie = [0u8; COOKIE_SIZE];
        cookie.copy_from_slice(&bytes[32..64]);
        Ok(Self {
            type_: read_u32(bytes, 0),
            receiver: read_u32(bytes, 4),
            nonce,
            cookie,
        })
    }

    /// Serialize to the exact 64-byte wire representation.
    pub fn to_bytes(&self) -> [u8; MESSAGE_COOKIE_REPLY_SIZE] {
        let mut out = [0u8; MESSAGE_COOKIE_REPLY_SIZE];
        write_u32(&mut out, 0, self.type_);
        write_u32(&mut out, 4, self.receiver);
        out[8..32].copy_from_slice(&self.nonce);
        out[32..64].copy_from_slice(&self.cookie);
        out
    }
}

impl MessageTransport {
    /// Build a transport message from its parts.
    pub fn new(receiver: u32, counter: u64, content: Vec<u8>) -> Self {
        Self {
            type_: MESSAGE_TRANSPORT_TYPE,
            receiver,
            counter,
            content,
        }
    }

    /// Build an empty keepalive transport message (exactly 32 bytes on the wire).
    pub fn new_keepalive(receiver: u32, counter: u64) -> Self {
        Self::new(receiver, counter, vec![0u8; TAG_SIZE])
    }

    /// Parse a transport message; requires at least [`MESSAGE_TRANSPORT_SIZE`] bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, NoiseError> {
        if bytes.len() < MESSAGE_TRANSPORT_SIZE {
            return Err(NoiseError::InvalidLength(
                MESSAGE_TRANSPORT_SIZE,
                bytes.len(),
            ));
        }
        Ok(Self {
            type_: read_u32(bytes, 0),
            receiver: read_u32(bytes, MESSAGE_TRANSPORT_OFFSET_RECEIVER),
            counter: read_u64(bytes, MESSAGE_TRANSPORT_OFFSET_COUNTER),
            content: bytes[MESSAGE_TRANSPORT_OFFSET_CONTENT..].to_vec(),
        })
    }

    /// Serialize to the wire representation (`16 + content.len()` bytes).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![0u8; MESSAGE_TRANSPORT_HEADER_SIZE + self.content.len()];
        write_u32(&mut out, 0, self.type_);
        write_u32(&mut out, MESSAGE_TRANSPORT_OFFSET_RECEIVER, self.receiver);
        write_u64(&mut out, MESSAGE_TRANSPORT_OFFSET_COUNTER, self.counter);
        out[MESSAGE_TRANSPORT_OFFSET_CONTENT..].copy_from_slice(&self.content);
        out
    }

    /// The ciphertext + tag carried by this message.
    pub fn content(&self) -> &[u8] {
        &self.content
    }
}

/// Minimum spacing between accepted handshake initiations
/// (`HandshakeInitationRate` = `time.Second / 50` in `constants.go`).
pub const HANDSHAKE_INITIATION_RATE: Duration = Duration::from_millis(20);

/// The all-zero nonce used by every handshake AEAD operation (`ZeroNonce`).
pub const ZERO_NONCE: [u8; 12] = [0u8; 12];

/// Lifecycle of a [`Handshake`], mirroring Go's `handshakeState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeState {
    /// `handshakeZeroed`.
    Zeroed,
    /// `handshakeInitiationCreated`.
    InitiationCreated,
    /// `handshakeInitiationConsumed`.
    InitiationConsumed,
    /// `handshakeResponseCreated`.
    ResponseCreated,
    /// `handshakeResponseConsumed`.
    ResponseConsumed,
}

impl fmt::Display for HandshakeState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            HandshakeState::Zeroed => "handshakeZeroed",
            HandshakeState::InitiationCreated => "handshakeInitiationCreated",
            HandshakeState::InitiationConsumed => "handshakeInitiationConsumed",
            HandshakeState::ResponseCreated => "handshakeResponseCreated",
            HandshakeState::ResponseConsumed => "handshakeResponseConsumed",
        };
        f.write_str(name)
    }
}

/// Errors returned by the handshake state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeError {
    /// The handshake was not in the state required by the call.
    InvalidState,
    /// A Diffie-Hellman result was the all-zero (low order) point.
    InvalidPublicKey,
    /// An AEAD tag failed to verify (tampered ciphertext or wrong key).
    AuthenticationFailed,
    /// `precomputed_static_static` was zero when it was required.
    ZeroPrecomputedStatic,
    /// The initiation timestamp was not strictly newer than the last accepted;
    /// it is kept for the line Go logs about it (`noise-protocol.go:323`).
    Replay(tai64n::Timestamp),
    /// Another initiation arrived within [`HANDSHAKE_INITIATION_RATE`].
    Flood,
    /// Reading OS randomness for an ephemeral key failed.
    Randomness,
}

impl fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HandshakeError::InvalidState => f.write_str("invalid handshake state"),
            HandshakeError::InvalidPublicKey => f.write_str("invalid public key"),
            HandshakeError::AuthenticationFailed => f.write_str("authentication failed"),
            HandshakeError::ZeroPrecomputedStatic => {
                f.write_str("precomputed static-static secret is zero")
            }
            HandshakeError::Replay(_) => f.write_str("handshake replay"),
            HandshakeError::Flood => f.write_str("handshake flood"),
            HandshakeError::Randomness => f.write_str("failed to gather randomness"),
        }
    }
}

impl std::error::Error for HandshakeError {}

/// A Noise chain key or transcript hash (`blake2s.Size`).
pub type ChainKey = [u8; KEY_SIZE];

/// Noise `mixHash`: `BLAKE2s256(hash || data)`.
pub fn mix_hash(hash: &ChainKey, data: &[u8]) -> ChainKey {
    blake2s256_concat(hash, data)
}

/// `KDF1`/`mixKey` (`noise-helpers.go:43-46`).
pub fn kdf1(key: &[u8], input: &[u8]) -> ChainKey {
    let prk = ZeroizeGuard::new(hmac_blake2s256(key, input));
    hmac_blake2s256(&*prk, &[0x01])
}

/// `KDF2` (`noise-helpers.go:48-54`), returning `(t0, t1)`.
pub fn kdf2(key: &[u8], input: &[u8]) -> (ChainKey, ChainKey) {
    let prk = ZeroizeGuard::new(hmac_blake2s256(key, input));
    let t0 = hmac_blake2s256(&*prk, &[0x01]);
    let tail = hmac_tail(&t0, 0x02);
    let t1 = hmac_blake2s256(&*prk, &*tail);
    (t0, t1)
}

/// `KDF3` (`noise-helpers.go:56-63`), returning `(t0, t1, t2)`.
pub fn kdf3(key: &[u8], input: &[u8]) -> (ChainKey, ChainKey, ChainKey) {
    let prk = ZeroizeGuard::new(hmac_blake2s256(key, input));
    let t0 = hmac_blake2s256(&*prk, &[0x01]);
    let tail2 = hmac_tail(&t0, 0x02);
    let t1 = hmac_blake2s256(&*prk, &*tail2);
    let tail3 = hmac_tail(&t1, 0x03);
    let t2 = hmac_blake2s256(&*prk, &*tail3);
    (t0, t1, t2)
}

/// `prev || byte`, matching Go's `HMAC2(prk, t_i, {i})` argument order.
fn hmac_tail(prev: &ChainKey, byte: u8) -> ZeroizeGuard<[u8; KEY_SIZE + 1]> {
    let mut buf = ZeroizeGuard::new([0u8; KEY_SIZE + 1]);
    buf[..KEY_SIZE].copy_from_slice(prev);
    buf[KEY_SIZE] = byte;
    buf
}

/// `InitialChainKey = BLAKE2s256(NoiseConstruction)` (`noise-protocol.go:176`).
pub fn initial_chain_key() -> ChainKey {
    crate::crypto::blake2s256(NOISE_CONSTRUCTION.as_bytes())
}

/// `InitialHash = mixHash(InitialChainKey, WGIdentifier)` (`noise-protocol.go:177`).
pub fn initial_hash() -> ChainKey {
    mix_hash(&initial_chain_key(), WG_IDENTIFIER.as_bytes())
}

/// The peer material recovered by [`Handshake::consume_initiation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsumedInitiation {
    /// The initiator's long-term static public key (decrypted from `Static`).
    pub peer_static: PublicKey,
    /// The initiator's TAI64N timestamp (decrypted from `Timestamp`).
    pub timestamp: tai64n::Timestamp,
    /// The initiator's local index (`Sender`), to become our `remote_index`.
    pub sender: u32,
}

/// Transport keys produced by [`Handshake::derive_keypair`].
#[derive(Clone)]
pub struct DerivedKeypair {
    /// Key for encrypting outbound transport data.
    pub send_key: [u8; KEY_SIZE],
    /// Key for decrypting inbound transport data.
    pub recv_key: [u8; KEY_SIZE],
    /// Whether we were the handshake initiator.
    pub is_initiator: bool,
}

impl PartialEq for DerivedKeypair {
    fn eq(&self, other: &Self) -> bool {
        let keys_eq = self.send_key.ct_eq(&other.send_key) & self.recv_key.ct_eq(&other.recv_key);
        bool::from(keys_eq) && self.is_initiator == other.is_initiator
    }
}

impl Eq for DerivedKeypair {}

impl Drop for DerivedKeypair {
    fn drop(&mut self) {
        volatile_zero(&mut self.send_key);
        volatile_zero(&mut self.recv_key);
    }
}

impl fmt::Debug for DerivedKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DerivedKeypair(is_initiator: {})", self.is_initiator)
    }
}

/// The per-peer Noise IKpsk2 handshake state (`noise-protocol.go:121-136`).
///
/// Deliberately decoupled from `Device`/`Peer`: the caller supplies its static
/// private key, the peer's static public key, the precomputed static-static
/// secret, message types, indices and timestamps. Index-table management and
/// peer lookup are the caller's job (T1.10).
pub struct Handshake {
    /// Current handshake state.
    pub(crate) state: HandshakeState,
    /// Running transcript hash.
    pub(crate) hash: ChainKey,
    /// Running chaining key.
    pub(crate) chain_key: ChainKey,
    /// Pre-shared key.
    pub(crate) preshared_key: PresharedKey,
    /// Ephemeral private key we generated (initiation or response).
    pub(crate) local_ephemeral: PrivateKey,
    /// Local index assigned for this handshake (caller-provided).
    pub(crate) local_index: u32,
    /// Peer index for sending (`Sender` from the last consumed message).
    pub(crate) remote_index: u32,
    /// Peer's long-term static public key.
    pub(crate) remote_static: PublicKey,
    /// Peer's ephemeral public key from the last consumed message.
    pub(crate) remote_ephemeral: PublicKey,
    /// `static_private · remote_static`, supplied by the caller.
    pub(crate) precomputed_static_static: [u8; KEY_SIZE],
    /// Whether `precomputed_static_static` has been computed for the current
    /// device static key (false for lazily constructed/invalidated peers).
    pub(crate) static_static_ready: bool,
    /// Highest TAI64N timestamp accepted from this peer.
    pub(crate) last_timestamp: tai64n::Timestamp,
    /// When the last initiation was consumed (flood protection).
    pub(crate) last_initiation_consumption: Option<Instant>,
}

impl Drop for Handshake {
    fn drop(&mut self) {
        self.clear();
        self.preshared_key.clear();
        volatile_zero(&mut self.precomputed_static_static);
    }
}

impl fmt::Debug for Handshake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Handshake")
            .field("state", &self.state)
            .field("local_index", &self.local_index)
            .field("remote_index", &self.remote_index)
            .field("remote_static", &self.remote_static)
            .field("remote_ephemeral", &self.remote_ephemeral)
            .finish_non_exhaustive()
    }
}

/// Intermediate state produced by the first half of `ConsumeMessageInitiation`
/// ([`prepare_initiation`]): the decrypted initiator static public key and the
/// running Noise transcript `(hash, chain_key)` ready to finish via
/// [`Handshake::consume_initiation_prepared`] without repeating X25519 DH or
/// static-key AEAD decryption.
///
/// Zeroizes its intermediate transcript secrets on drop.
pub struct PreparedInitiation {
    peer_static: PublicKey,
    hash: ChainKey,
    chain_key: ChainKey,
}

impl Drop for PreparedInitiation {
    fn drop(&mut self) {
        volatile_zero(&mut self.hash);
        volatile_zero(&mut self.chain_key);
    }
}

impl fmt::Debug for PreparedInitiation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedInitiation")
            .field("peer_static", &self.peer_static)
            .finish_non_exhaustive()
    }
}

impl PreparedInitiation {
    /// The authenticated initiator static public key.
    pub fn peer_static(&self) -> PublicKey {
        self.peer_static
    }
}

/// Runs the first half of `ConsumeMessageInitiation` using the caller's cached
/// `local_public`, executing a single X25519 scalar multiplication
/// (`local_static · msg.ephemeral`).
///
/// Look up the peer using [`PreparedInitiation::peer_static`], then pass the
/// result into [`Handshake::consume_initiation_prepared`] to authenticate the
/// timestamp and update per-peer state with zero additional X25519 operations.
pub fn prepare_initiation(
    local_static: &PrivateKey,
    local_public: &PublicKey,
    msg: &MessageInitiation,
) -> Result<PreparedInitiation, HandshakeError> {
    let mut hash = ZeroizeGuard::new(mix_hash(&initial_hash(), local_public.as_bytes()));
    *hash = mix_hash(&hash, msg.ephemeral.as_bytes());
    let mut chain_key = ZeroizeGuard::new(kdf1(&initial_chain_key(), msg.ephemeral.as_bytes()));

    let ss = ZeroizeGuard::new(
        local_static
            .shared_secret(&msg.ephemeral)
            .map_err(|_| HandshakeError::InvalidPublicKey)?,
    );
    let (chain, key) = kdf2(&*chain_key, &*ss);
    let key = ZeroizeGuard::new(key);
    drop(ss);
    *chain_key = chain;

    let mut peer_static_bytes = ZeroizeGuard::new([0u8; KEY_SIZE]);
    ChaCha20Poly1305Cipher::new(&key)
        .open(&mut *peer_static_bytes, &ZERO_NONCE, &*hash, &msg.static_)
        .map_err(|_| HandshakeError::AuthenticationFailed)?;
    drop(key);
    let peer_static = PublicKey::from_bytes(*peer_static_bytes);
    *hash = mix_hash(&hash, &msg.static_);

    Ok(PreparedInitiation {
        peer_static,
        hash: *hash,
        chain_key: *chain_key,
    })
}

/// Decrypts only the initiator's static public key from a handshake initiation
/// (`ConsumeMessageInitiation`'s first half).
///
/// Prefer [`prepare_initiation`] + [`Handshake::consume_initiation_prepared`]
/// when the caller holds a cached local public key and will continue into the
/// per-peer consumption step, avoiding duplicate X25519 scalar multiplications.
pub fn peer_static_from_initiation(
    local_static: &PrivateKey,
    msg: &MessageInitiation,
) -> Result<PublicKey, HandshakeError> {
    let local_public = local_static.public_key();
    Ok(prepare_initiation(local_static, &local_public, msg)?.peer_static())
}

impl Handshake {
    /// Creates a fresh handshake for a peer.
    pub fn new(
        preshared_key: PresharedKey,
        remote_static: PublicKey,
        precomputed_static_static: [u8; KEY_SIZE],
    ) -> Self {
        Self::new_with_static_static(
            preshared_key,
            remote_static,
            precomputed_static_static,
            true,
        )
    }

    /// Creates a fresh handshake with `precomputed_static_static` deferred
    /// until the first handshake for this peer.
    pub(crate) fn new_lazy(remote_static: PublicKey) -> Self {
        Self::new_with_static_static(
            PresharedKey::from_bytes([0u8; KEY_SIZE]),
            remote_static,
            [0u8; KEY_SIZE],
            false,
        )
    }

    fn new_with_static_static(
        preshared_key: PresharedKey,
        remote_static: PublicKey,
        precomputed_static_static: [u8; KEY_SIZE],
        static_static_ready: bool,
    ) -> Self {
        Self {
            state: HandshakeState::Zeroed,
            hash: initial_hash(),
            chain_key: initial_chain_key(),
            preshared_key,
            local_ephemeral: PrivateKey::zero(),
            local_index: 0,
            remote_index: 0,
            remote_static,
            remote_ephemeral: PublicKey::from_bytes([0u8; KEY_SIZE]),
            precomputed_static_static,
            static_static_ready,
            last_timestamp: tai64n::Timestamp([0u8; tai64n::TIMESTAMP_SIZE]),
            last_initiation_consumption: None,
        }
    }

    /// Wipes secrets and resets to the zeroed state (`Handshake.Clear`).
    pub fn clear(&mut self) {
        self.local_ephemeral.clear();
        self.remote_ephemeral = PublicKey::from_bytes([0u8; KEY_SIZE]);
        volatile_zero(&mut self.chain_key);
        volatile_zero(&mut self.hash);
        self.local_index = 0;
        self.state = HandshakeState::Zeroed;
    }

    fn mix_hash(&mut self, data: &[u8]) {
        self.hash = mix_hash(&self.hash, data);
    }

    fn mix_key(&mut self, data: &[u8]) {
        self.chain_key = kdf1(&self.chain_key, data);
    }

    /// Builds an initiation (`CreateMessageInitiation`) stamped with the
    /// current wall clock.
    pub fn create_initiation(
        &mut self,
        local_static: &PrivateKey,
        msg_type: u32,
        sender: u32,
    ) -> Result<MessageInitiation, HandshakeError> {
        self.create_initiation_at(local_static, msg_type, sender, tai64n::now())
    }

    /// [`Handshake::create_initiation`] with an explicit TAI64N timestamp.
    pub fn create_initiation_at(
        &mut self,
        local_static: &PrivateKey,
        msg_type: u32,
        sender: u32,
        timestamp: tai64n::Timestamp,
    ) -> Result<MessageInitiation, HandshakeError> {
        let res = self.create_initiation_inner(local_static, msg_type, sender, timestamp);
        if res.is_err() {
            self.clear();
        }
        res
    }

    fn create_initiation_inner(
        &mut self,
        local_static: &PrivateKey,
        msg_type: u32,
        sender: u32,
        timestamp: tai64n::Timestamp,
    ) -> Result<MessageInitiation, HandshakeError> {
        self.hash = initial_hash();
        self.chain_key = initial_chain_key();
        self.local_ephemeral = PrivateKey::new().map_err(|_| HandshakeError::Randomness)?;

        let remote_static = self.remote_static;
        self.mix_hash(remote_static.as_bytes());

        let ephemeral = self.local_ephemeral.public_key();

        self.mix_key(ephemeral.as_bytes());
        self.mix_hash(ephemeral.as_bytes());

        // Encrypt static key: KDF2(chainKey, key, chainKey, ee).
        let ss = ZeroizeGuard::new(
            self.local_ephemeral
                .shared_secret(&self.remote_static)
                .map_err(|_| HandshakeError::InvalidPublicKey)?,
        );
        let (chain_key, key) = kdf2(&self.chain_key, &*ss);
        let key = ZeroizeGuard::new(key);
        self.chain_key = chain_key;

        let mut static_ = [0u8; STATIC_SIZE];
        ChaCha20Poly1305Cipher::new(&key)
            .seal(
                &mut static_,
                &ZERO_NONCE,
                &self.hash,
                local_static.public_key().as_bytes(),
            )
            .expect("seal into a correctly sized buffer cannot fail");
        drop(key);
        drop(ss);
        self.mix_hash(&static_);

        // Encrypt timestamp: KDF2(chainKey, key, chainKey, precomputed ss).
        if !self.static_static_ready {
            self.precomputed_static_static = local_static
                .shared_secret(&self.remote_static)
                .unwrap_or([0u8; KEY_SIZE]);
            self.static_static_ready = true;
        }
        if is_zero_bytes(&self.precomputed_static_static) {
            return Err(HandshakeError::ZeroPrecomputedStatic);
        }
        let (chain_key, key) = kdf2(&self.chain_key, &self.precomputed_static_static);
        let key = ZeroizeGuard::new(key);
        self.chain_key = chain_key;

        let mut timestamp_ = [0u8; TIMESTAMP_SIZE];
        ChaCha20Poly1305Cipher::new(&key)
            .seal(
                &mut timestamp_,
                &ZERO_NONCE,
                &self.hash,
                timestamp.to_bytes(),
            )
            .expect("seal into a correctly sized buffer cannot fail");

        self.local_index = sender;
        self.mix_hash(&timestamp_);
        self.state = HandshakeState::InitiationCreated;

        Ok(MessageInitiation {
            type_: msg_type,
            sender,
            ephemeral,
            static_,
            timestamp: timestamp_,
            mac1: [0u8; MAC_SIZE],
            mac2: [0u8; MAC_SIZE],
        })
    }

    /// Consumes an initiation (`ConsumeMessageInitiation`).
    ///
    /// `now` is injected so flood protection is deterministic in tests.
    pub fn consume_initiation(
        &mut self,
        local_static: &PrivateKey,
        msg: &MessageInitiation,
        now: Instant,
    ) -> Result<ConsumedInitiation, HandshakeError> {
        let local_public = local_static.public_key();
        let prepared = prepare_initiation(local_static, &local_public, msg)?;
        if !self.static_static_ready {
            self.precomputed_static_static = local_static
                .shared_secret(&self.remote_static)
                .unwrap_or([0u8; KEY_SIZE]);
            self.static_static_ready = true;
        }
        self.consume_initiation_prepared(&prepared, msg, now)
    }

    /// Finishes `ConsumeMessageInitiation` from a [`PreparedInitiation`]
    /// produced by [`prepare_initiation`], without repeating any X25519
    /// operation or static-key decryption.
    pub fn consume_initiation_prepared(
        &mut self,
        prepared: &PreparedInitiation,
        msg: &MessageInitiation,
        now: Instant,
    ) -> Result<ConsumedInitiation, HandshakeError> {
        // Defense-in-depth: never accept an initiation whose decrypted static
        // key does not match this peer's configured remote static key.
        if prepared.peer_static != self.remote_static {
            return Err(HandshakeError::AuthenticationFailed);
        }

        let mut hash = ZeroizeGuard::new(prepared.hash);
        let mut chain_key = ZeroizeGuard::new(prepared.chain_key);

        // Decrypt timestamp; requires the peer's precomputed static-static.
        if is_zero_bytes(&self.precomputed_static_static) {
            return Err(HandshakeError::ZeroPrecomputedStatic);
        }
        let (chain, key) = kdf2(&*chain_key, &self.precomputed_static_static);
        let key = ZeroizeGuard::new(key);
        *chain_key = chain;

        let mut timestamp_bytes = [0u8; tai64n::TIMESTAMP_SIZE];
        ChaCha20Poly1305Cipher::new(&key)
            .open(&mut timestamp_bytes, &ZERO_NONCE, &*hash, &msg.timestamp)
            .map_err(|_| HandshakeError::AuthenticationFailed)?;
        drop(key);
        let timestamp = tai64n::Timestamp(timestamp_bytes);
        *hash = mix_hash(&hash, &msg.timestamp);

        // Replay and flood protection.
        if !timestamp.after(&self.last_timestamp) {
            return Err(HandshakeError::Replay(timestamp));
        }
        if let Some(last) = self.last_initiation_consumption {
            if now.duration_since(last) <= HANDSHAKE_INITIATION_RATE {
                return Err(HandshakeError::Flood);
            }
        }

        self.hash = *hash;
        self.chain_key = *chain_key;
        self.remote_index = msg.sender;
        self.remote_ephemeral = msg.ephemeral;
        self.last_timestamp = timestamp;
        let newer = match self.last_initiation_consumption {
            Some(last) => now > last,
            None => true,
        };
        if newer {
            self.last_initiation_consumption = Some(now);
        }
        self.state = HandshakeState::InitiationConsumed;

        Ok(ConsumedInitiation {
            peer_static: prepared.peer_static,
            timestamp,
            sender: msg.sender,
        })
    }

    /// Builds a response (`CreateMessageResponse`).
    pub fn create_response(
        &mut self,
        msg_type: u32,
        sender: u32,
    ) -> Result<MessageResponse, HandshakeError> {
        if self.state != HandshakeState::InitiationConsumed {
            return Err(HandshakeError::InvalidState);
        }

        let res = self.create_response_inner(msg_type, sender);
        if res.is_err() {
            self.clear();
        }
        res
    }

    fn create_response_inner(
        &mut self,
        msg_type: u32,
        sender: u32,
    ) -> Result<MessageResponse, HandshakeError> {
        self.local_index = sender;
        self.local_ephemeral = PrivateKey::new().map_err(|_| HandshakeError::Randomness)?;
        let ephemeral = self.local_ephemeral.public_key();
        self.mix_hash(ephemeral.as_bytes());
        self.mix_key(ephemeral.as_bytes());

        // 3-way DH finish.
        {
            let ss = ZeroizeGuard::new(
                self.local_ephemeral
                    .shared_secret(&self.remote_ephemeral)
                    .map_err(|_| HandshakeError::InvalidPublicKey)?,
            );
            self.mix_key(&*ss);
        }

        {
            let ss = ZeroizeGuard::new(
                self.local_ephemeral
                    .shared_secret(&self.remote_static)
                    .map_err(|_| HandshakeError::InvalidPublicKey)?,
            );
            self.mix_key(&*ss);
        }

        // Add preshared key.
        let (chain_key, tau, key) = kdf3(&self.chain_key, self.preshared_key.as_bytes());
        let tau = ZeroizeGuard::new(tau);
        let key = ZeroizeGuard::new(key);
        self.chain_key = chain_key;
        self.mix_hash(&*tau);

        let mut empty = [0u8; TAG_SIZE];
        ChaCha20Poly1305Cipher::new(&key)
            .seal(&mut empty, &ZERO_NONCE, &self.hash, &[])
            .expect("seal into a correctly sized buffer cannot fail");
        self.mix_hash(&empty);
        self.state = HandshakeState::ResponseCreated;

        Ok(MessageResponse {
            type_: msg_type,
            sender,
            receiver: self.remote_index,
            ephemeral,
            empty,
            mac1: [0u8; MAC_SIZE],
            mac2: [0u8; MAC_SIZE],
        })
    }

    /// Consumes a response (`ConsumeMessageResponse`).
    pub fn consume_response(
        &mut self,
        local_static: &PrivateKey,
        msg: &MessageResponse,
    ) -> Result<(), HandshakeError> {
        if self.state != HandshakeState::InitiationCreated {
            return Err(HandshakeError::InvalidState);
        }
        // Defense-in-depth: ensure the response targets this handshake's local
        // index even if called directly outside `Device::handle_response`.
        if msg.receiver != self.local_index {
            return Err(HandshakeError::AuthenticationFailed);
        }

        let mut hash = ZeroizeGuard::new(mix_hash(&self.hash, msg.ephemeral.as_bytes()));
        let mut chain_key = ZeroizeGuard::new(kdf1(&self.chain_key, msg.ephemeral.as_bytes()));

        {
            let ss = ZeroizeGuard::new(
                self.local_ephemeral
                    .shared_secret(&msg.ephemeral)
                    .map_err(|_| HandshakeError::InvalidPublicKey)?,
            );
            *chain_key = kdf1(&*chain_key, &*ss);
        }

        {
            let ss = ZeroizeGuard::new(
                local_static
                    .shared_secret(&msg.ephemeral)
                    .map_err(|_| HandshakeError::InvalidPublicKey)?,
            );
            *chain_key = kdf1(&*chain_key, &*ss);
        }

        // Add preshared key.
        let (chain, tau, key) = kdf3(&*chain_key, self.preshared_key.as_bytes());
        let tau = ZeroizeGuard::new(tau);
        let key = ZeroizeGuard::new(key);
        *chain_key = chain;
        *hash = mix_hash(&hash, &*tau);

        // Authenticate transcript.
        let mut empty: [u8; 0] = [];
        ChaCha20Poly1305Cipher::new(&key)
            .open(&mut empty, &ZERO_NONCE, &*hash, &msg.empty)
            .map_err(|_| HandshakeError::AuthenticationFailed)?;
        *hash = mix_hash(&hash, &msg.empty);

        self.hash = *hash;
        self.chain_key = *chain_key;
        self.remote_index = msg.sender;
        self.state = HandshakeState::ResponseConsumed;
        Ok(())
    }

    /// Derives the transport keys and zeroes the handshake
    /// (`BeginSymmetricSession`). Returns `(send_key, recv_key, is_initiator)`.
    pub fn derive_keypair(&mut self) -> Result<DerivedKeypair, HandshakeError> {
        let (send_key, recv_key, is_initiator) = match self.state {
            HandshakeState::ResponseConsumed => {
                let (send, recv) = kdf2(&self.chain_key, &[]);
                (send, recv, true)
            }
            HandshakeState::ResponseCreated => {
                let (recv, send) = kdf2(&self.chain_key, &[]);
                (send, recv, false)
            }
            _ => return Err(HandshakeError::InvalidState),
        };

        // Zero the handshake state (forward secrecy).
        volatile_zero(&mut self.chain_key);
        volatile_zero(&mut self.hash);
        self.local_ephemeral.clear();
        self.state = HandshakeState::Zeroed;

        Ok(DerivedKeypair {
            send_key,
            recv_key,
            is_initiator,
        })
    }
}

fn expect_len(bytes: &[u8], expected: usize) -> Result<(), NoiseError> {
    if bytes.len() != expected {
        return Err(NoiseError::InvalidLength(expected, bytes.len()));
    }
    Ok(())
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

fn read_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

fn write_u32(out: &mut [u8], offset: usize, value: u32) {
    out[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn write_u64(out: &mut [u8], offset: usize, value: u64) {
    out[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn public(byte: u8) -> PublicKey {
        PublicKey::from_bytes([byte; KEY_SIZE])
    }

    #[test]
    fn initiation_round_trip() {
        let msg = MessageInitiation {
            type_: MESSAGE_INITIATION_TYPE,
            sender: 0x1122_3344,
            ephemeral: public(0xAA),
            static_: [0xBB; STATIC_SIZE],
            timestamp: [0xCC; TIMESTAMP_SIZE],
            mac1: [0xDD; MAC_SIZE],
            mac2: [0xEE; MAC_SIZE],
        };
        let bytes = msg.to_bytes();
        assert_eq!(bytes.len(), MESSAGE_INITIATION_SIZE);
        assert_eq!(MessageInitiation::from_bytes(&bytes).unwrap(), msg);
    }

    #[test]
    fn response_round_trip() {
        let msg = MessageResponse {
            type_: MESSAGE_RESPONSE_TYPE,
            sender: 0x0102_0304,
            receiver: 0x0506_0708,
            ephemeral: public(0x11),
            empty: [0x22; TAG_SIZE],
            mac1: [0x33; MAC_SIZE],
            mac2: [0x44; MAC_SIZE],
        };
        let bytes = msg.to_bytes();
        assert_eq!(bytes.len(), MESSAGE_RESPONSE_SIZE);
        assert_eq!(MessageResponse::from_bytes(&bytes).unwrap(), msg);
    }

    #[test]
    fn cookie_reply_round_trip() {
        let msg = MessageCookieReply {
            type_: MESSAGE_COOKIE_REPLY_TYPE,
            receiver: 0x0A0B_0C0D,
            nonce: [0x55; COOKIE_NONCE_SIZE],
            cookie: [0x66; COOKIE_SIZE],
        };
        let bytes = msg.to_bytes();
        assert_eq!(bytes.len(), MESSAGE_COOKIE_REPLY_SIZE);
        assert_eq!(MessageCookieReply::from_bytes(&bytes).unwrap(), msg);
    }

    #[test]
    fn transport_round_trip() {
        let msg = MessageTransport::new(0xDEAD_BEEF, 0x0102_0304_0506_0708, vec![0x99; 20]);
        let bytes = msg.to_bytes();
        assert_eq!(bytes.len(), MESSAGE_TRANSPORT_HEADER_SIZE + 20);
        assert_eq!(MessageTransport::from_bytes(&bytes).unwrap(), msg);
    }

    #[test]
    fn transport_exact_bytes() {
        let msg = MessageTransport::new(0x1122_3344, 0x0102_0304_0506_0708, vec![]);
        let bytes = msg.to_bytes();
        assert_eq!(
            bytes,
            vec![
                0x04, 0x00, 0x00, 0x00, // Type = 4
                0x44, 0x33, 0x22, 0x11, // Receiver = 0x11223344
                0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, // Counter LE
            ]
        );
    }

    #[test]
    fn initiation_field_offsets() {
        let msg = MessageInitiation {
            type_: MESSAGE_INITIATION_TYPE,
            sender: 0xAABB_CCDD,
            ephemeral: public(0x11),
            static_: [0x22; STATIC_SIZE],
            timestamp: [0x33; TIMESTAMP_SIZE],
            mac1: [0x44; MAC_SIZE],
            mac2: [0x55; MAC_SIZE],
        };
        let bytes = msg.to_bytes();
        assert_eq!(&bytes[0..4], &[0x01, 0x00, 0x00, 0x00]);
        assert_eq!(&bytes[4..8], &0xAABB_CCDDu32.to_le_bytes());
        assert_eq!(&bytes[8..40], &[0x11; 32]);
        assert_eq!(&bytes[40..88], &[0x22; 48]);
        assert_eq!(&bytes[88..116], &[0x33; 28]);
        assert_eq!(&bytes[116..132], &[0x44; 16]);
        assert_eq!(&bytes[132..148], &[0x55; 16]);
    }

    #[test]
    fn response_field_offsets() {
        let msg = MessageResponse {
            type_: MESSAGE_RESPONSE_TYPE,
            sender: 0x0102_0304,
            receiver: 0x0506_0708,
            ephemeral: public(0x77),
            empty: [0x88; TAG_SIZE],
            mac1: [0x99; MAC_SIZE],
            mac2: [0xAA; MAC_SIZE],
        };
        let bytes = msg.to_bytes();
        assert_eq!(&bytes[0..4], &[0x02, 0x00, 0x00, 0x00]);
        assert_eq!(&bytes[4..8], &0x0102_0304u32.to_le_bytes());
        assert_eq!(&bytes[8..12], &0x0506_0708u32.to_le_bytes());
        assert_eq!(&bytes[12..44], &[0x77; 32]);
        assert_eq!(&bytes[44..60], &[0x88; 16]);
        assert_eq!(&bytes[60..76], &[0x99; 16]);
        assert_eq!(&bytes[76..92], &[0xAA; 16]);
    }

    #[test]
    fn cookie_reply_field_offsets() {
        let msg = MessageCookieReply {
            type_: MESSAGE_COOKIE_REPLY_TYPE,
            receiver: 0x0A0B_0C0D,
            nonce: [0xBB; COOKIE_NONCE_SIZE],
            cookie: [0xCC; COOKIE_SIZE],
        };
        let bytes = msg.to_bytes();
        assert_eq!(&bytes[0..4], &[0x03, 0x00, 0x00, 0x00]);
        assert_eq!(&bytes[4..8], &0x0A0B_0C0Du32.to_le_bytes());
        assert_eq!(&bytes[8..32], &[0xBB; 24]);
        assert_eq!(&bytes[32..64], &[0xCC; 32]);
    }

    #[test]
    fn keepalive_is_exactly_32_bytes() {
        let msg = MessageTransport::new_keepalive(0x1122_3344, 7);
        let bytes = msg.to_bytes();
        assert_eq!(bytes.len(), MESSAGE_KEEPALIVE_SIZE);
        assert_eq!(bytes.len(), 32);
        assert_eq!(MessageTransport::from_bytes(&bytes).unwrap(), msg);
        assert_eq!(
            MessageTransport::from_bytes(&bytes)
                .unwrap()
                .content()
                .len(),
            TAG_SIZE
        );
    }

    #[test]
    fn rejects_bad_initiation_lengths() {
        assert_eq!(
            MessageInitiation::from_bytes(&[0u8; 147]),
            Err(NoiseError::InvalidLength(MESSAGE_INITIATION_SIZE, 147))
        );
        assert_eq!(
            MessageInitiation::from_bytes(&[0u8; 149]),
            Err(NoiseError::InvalidLength(MESSAGE_INITIATION_SIZE, 149))
        );
    }

    #[test]
    fn rejects_bad_response_and_cookie_lengths() {
        assert_eq!(
            MessageResponse::from_bytes(&[0u8; 91]),
            Err(NoiseError::InvalidLength(MESSAGE_RESPONSE_SIZE, 91))
        );
        assert_eq!(
            MessageCookieReply::from_bytes(&[0u8; 65]),
            Err(NoiseError::InvalidLength(MESSAGE_COOKIE_REPLY_SIZE, 65))
        );
    }

    #[test]
    fn rejects_short_transport() {
        assert_eq!(
            MessageTransport::from_bytes(&[0u8; 31]),
            Err(NoiseError::InvalidLength(MESSAGE_TRANSPORT_SIZE, 31))
        );
        assert_eq!(
            MessageTransport::from_bytes(&[0u8; 16]),
            Err(NoiseError::InvalidLength(MESSAGE_TRANSPORT_SIZE, 16))
        );
    }

    #[test]
    fn non_standard_types_round_trip() {
        // AmneziaWG replaces the message type with a value picked from an
        // `h{1..4}` range; parsing must preserve it verbatim (T2.1 maps it).
        let initiation = MessageInitiation {
            type_: 0x1122_3344,
            sender: 0,
            ephemeral: public(0),
            static_: [0; STATIC_SIZE],
            timestamp: [0; TIMESTAMP_SIZE],
            mac1: [0; MAC_SIZE],
            mac2: [0; MAC_SIZE],
        };
        let bytes = initiation.to_bytes();
        assert_eq!(&bytes[0..4], &0x1122_3344u32.to_le_bytes());
        assert_eq!(MessageInitiation::from_bytes(&bytes).unwrap(), initiation);

        let mut transport = MessageTransport::new(0xDEAD_BEEF, 0, vec![0u8; TAG_SIZE]);
        transport.type_ = 0xAABB_CCDD;
        let bytes = transport.to_bytes();
        assert_eq!(&bytes[0..4], &0xAABB_CCDDu32.to_le_bytes());
        assert_eq!(MessageTransport::from_bytes(&bytes).unwrap(), transport);

        let response = MessageResponse {
            type_: 0x5566_7788,
            sender: 1,
            receiver: 2,
            ephemeral: public(0x11),
            empty: [0; TAG_SIZE],
            mac1: [0; MAC_SIZE],
            mac2: [0; MAC_SIZE],
        };
        let bytes = response.to_bytes();
        assert_eq!(&bytes[0..4], &0x5566_7788u32.to_le_bytes());
        assert_eq!(MessageResponse::from_bytes(&bytes).unwrap(), response);

        let cookie = MessageCookieReply {
            type_: 0x99AA_BBCC,
            receiver: 3,
            nonce: [0; COOKIE_NONCE_SIZE],
            cookie: [0; COOKIE_SIZE],
        };
        let bytes = cookie.to_bytes();
        assert_eq!(&bytes[0..4], &0x99AA_BBCCu32.to_le_bytes());
        assert_eq!(MessageCookieReply::from_bytes(&bytes).unwrap(), cookie);
    }

    #[test]
    fn constants_match_reference() {
        assert_eq!(NOISE_CONSTRUCTION, "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s");
        assert_eq!(WG_IDENTIFIER, "WireGuard v1 zx2c4 Jason@zx2c4.com");
        assert_eq!(WG_LABEL_MAC1, "mac1----");
        assert_eq!(WG_LABEL_COOKIE, "cookie--");
        assert_eq!(MESSAGE_INITIATION_SIZE, 148);
        assert_eq!(MESSAGE_RESPONSE_SIZE, 92);
        assert_eq!(MESSAGE_COOKIE_REPLY_SIZE, 64);
        assert_eq!(MESSAGE_TRANSPORT_HEADER_SIZE, 16);
        assert_eq!(MESSAGE_TRANSPORT_SIZE, 32);
        assert_eq!(MESSAGE_KEEPALIVE_SIZE, 32);
        assert_eq!(MESSAGE_HANDSHAKE_SIZE, 148);
        assert_eq!(MESSAGE_TRANSPORT_OFFSET_RECEIVER, 4);
        assert_eq!(MESSAGE_TRANSPORT_OFFSET_COUNTER, 8);
        assert_eq!(MESSAGE_TRANSPORT_OFFSET_CONTENT, 16);
    }
}

#[cfg(test)]
mod handshake_tests {
    use super::*;
    use crate::crypto::{hmac_blake2s256, PresharedKey, PrivateKey};
    use crate::util::tai64n;
    use std::time::{Duration, Instant};

    const INIT_STATIC: &str = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
    const RESP_STATIC: &str = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb";
    const PSK_HEX: &str = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";

    fn hex32(bytes: &[u8; 32]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    struct Party {
        handshake: Handshake,
        private: PrivateKey,
    }

    fn make_parties() -> (Party, Party) {
        let init_priv = PrivateKey::from_hex(INIT_STATIC).unwrap();
        let resp_priv = PrivateKey::from_hex(RESP_STATIC).unwrap();
        let init_pub = init_priv.public_key();
        let resp_pub = resp_priv.public_key();
        let psk = PresharedKey::from_hex(PSK_HEX).unwrap();

        let init_ss = init_priv.shared_secret(&resp_pub).unwrap();
        let resp_ss = resp_priv.shared_secret(&init_pub).unwrap();
        assert_eq!(init_ss, resp_ss);

        (
            Party {
                handshake: Handshake::new(psk, resp_pub, init_ss),
                private: init_priv,
            },
            Party {
                handshake: Handshake::new(psk, init_pub, resp_ss),
                private: resp_priv,
            },
        )
    }

    fn consume_initiation(responder: &mut Party, initiation: &MessageInitiation) {
        responder
            .handshake
            .consume_initiation(&responder.private, initiation, Instant::now())
            .unwrap();
    }

    #[test]
    fn two_party_handshake_derives_matching_transport_keys() {
        let (mut initiator, mut responder) = make_parties();
        let init_pub = initiator.private.public_key();

        let initiation = initiator
            .handshake
            .create_initiation(&initiator.private, MESSAGE_INITIATION_TYPE, 0x1111_1111)
            .unwrap();
        assert_eq!(initiation.type_, MESSAGE_INITIATION_TYPE);
        assert_eq!(initiation.sender, 0x1111_1111);

        let consumed = responder
            .handshake
            .consume_initiation(&responder.private, &initiation, Instant::now())
            .unwrap();
        assert_eq!(consumed.peer_static, init_pub);
        assert_eq!(consumed.sender, 0x1111_1111);
        assert!(consumed.timestamp.after(&tai64n::Timestamp([0u8; 12])));
        assert_eq!(
            responder.handshake.state,
            HandshakeState::InitiationConsumed
        );

        let response = responder
            .handshake
            .create_response(MESSAGE_RESPONSE_TYPE, 0x2222_2222)
            .unwrap();
        assert_eq!(response.type_, MESSAGE_RESPONSE_TYPE);
        assert_eq!(response.sender, 0x2222_2222);
        assert_eq!(response.receiver, 0x1111_1111);

        initiator
            .handshake
            .consume_response(&initiator.private, &response)
            .unwrap();
        assert_eq!(initiator.handshake.state, HandshakeState::ResponseConsumed);

        let i = initiator.handshake.derive_keypair().unwrap();
        let r = responder.handshake.derive_keypair().unwrap();

        assert!(i.is_initiator);
        assert!(!r.is_initiator);
        assert_eq!(i.send_key, r.recv_key);
        assert_eq!(i.recv_key, r.send_key);
        assert_ne!(i.send_key, i.recv_key);

        assert_eq!(initiator.handshake.state, HandshakeState::Zeroed);
        assert_eq!(responder.handshake.state, HandshakeState::Zeroed);
        assert_eq!(initiator.handshake.chain_key, [0u8; 32]);
        assert_eq!(initiator.handshake.hash, [0u8; 32]);
    }

    #[test]
    fn tampered_static_is_rejected() {
        let (mut initiator, mut responder) = make_parties();
        let mut initiation = initiator
            .handshake
            .create_initiation(&initiator.private, MESSAGE_INITIATION_TYPE, 1)
            .unwrap();
        initiation.static_[0] ^= 0x80;
        assert_eq!(
            responder
                .handshake
                .consume_initiation(&responder.private, &initiation, Instant::now()),
            Err(HandshakeError::AuthenticationFailed)
        );
    }

    #[test]
    fn tampered_timestamp_is_rejected() {
        let (mut initiator, mut responder) = make_parties();
        let mut initiation = initiator
            .handshake
            .create_initiation(&initiator.private, MESSAGE_INITIATION_TYPE, 1)
            .unwrap();
        initiation.timestamp[3] ^= 0x01;
        assert_eq!(
            responder
                .handshake
                .consume_initiation(&responder.private, &initiation, Instant::now()),
            Err(HandshakeError::AuthenticationFailed)
        );
    }

    #[test]
    fn tampered_response_empty_is_rejected() {
        let (mut initiator, mut responder) = make_parties();
        let initiation = initiator
            .handshake
            .create_initiation(&initiator.private, MESSAGE_INITIATION_TYPE, 1)
            .unwrap();
        consume_initiation(&mut responder, &initiation);
        let mut response = responder
            .handshake
            .create_response(MESSAGE_RESPONSE_TYPE, 2)
            .unwrap();
        response.empty[0] ^= 0x01;
        assert_eq!(
            initiator
                .handshake
                .consume_response(&initiator.private, &response),
            Err(HandshakeError::AuthenticationFailed)
        );
    }

    #[test]
    fn replay_with_same_timestamp_is_rejected() {
        let (mut initiator, mut responder) = make_parties();
        let timestamp = tai64n::stamp(1_700_000_000, 0);
        let first = initiator
            .handshake
            .create_initiation_at(&initiator.private, MESSAGE_INITIATION_TYPE, 1, timestamp)
            .unwrap();
        let second = initiator
            .handshake
            .create_initiation_at(&initiator.private, MESSAGE_INITIATION_TYPE, 2, timestamp)
            .unwrap();
        let now = Instant::now();
        responder
            .handshake
            .consume_initiation(&responder.private, &first, now)
            .unwrap();
        assert_eq!(
            responder
                .handshake
                .consume_initiation(&responder.private, &second, now),
            Err(HandshakeError::Replay(timestamp))
        );
    }

    #[test]
    fn flood_within_rate_is_rejected() {
        let (mut initiator, mut responder) = make_parties();
        let first = initiator
            .handshake
            .create_initiation_at(
                &initiator.private,
                MESSAGE_INITIATION_TYPE,
                1,
                tai64n::stamp(1_700_000_000, 0),
            )
            .unwrap();
        let second = initiator
            .handshake
            .create_initiation_at(
                &initiator.private,
                MESSAGE_INITIATION_TYPE,
                2,
                tai64n::stamp(1_700_000_001, 0),
            )
            .unwrap();
        let now = Instant::now();
        responder
            .handshake
            .consume_initiation(&responder.private, &first, now)
            .unwrap();
        assert_eq!(
            responder
                .handshake
                .consume_initiation(&responder.private, &second, now),
            Err(HandshakeError::Flood)
        );

        let later = now + HANDSHAKE_INITIATION_RATE + Duration::from_millis(1);
        assert!(responder
            .handshake
            .consume_initiation(&responder.private, &second, later)
            .is_ok());
    }

    #[test]
    fn derive_keypair_rejects_invalid_state() {
        let (mut initiator, _) = make_parties();
        assert_eq!(
            initiator.handshake.derive_keypair(),
            Err(HandshakeError::InvalidState)
        );
    }

    #[test]
    fn create_response_requires_consumed_initiation() {
        let (mut initiator, _) = make_parties();
        assert_eq!(
            initiator
                .handshake
                .create_response(MESSAGE_RESPONSE_TYPE, 1),
            Err(HandshakeError::InvalidState)
        );
    }

    #[test]
    fn consume_response_requires_created_initiation() {
        let (mut initiator, _) = make_parties();
        let msg = MessageResponse {
            type_: MESSAGE_RESPONSE_TYPE,
            sender: 1,
            receiver: 2,
            ephemeral: initiator.private.public_key(),
            empty: [0u8; TAG_SIZE],
            mac1: [0u8; MAC_SIZE],
            mac2: [0u8; MAC_SIZE],
        };
        assert_eq!(
            initiator
                .handshake
                .consume_response(&initiator.private, &msg),
            Err(HandshakeError::InvalidState)
        );
    }

    #[test]
    fn create_initiation_rejects_zero_precomputed_static_static() {
        let init_priv = PrivateKey::from_hex(INIT_STATIC).unwrap();
        let resp_pub = PrivateKey::from_hex(RESP_STATIC).unwrap().public_key();
        let psk = PresharedKey::from_hex(PSK_HEX).unwrap();
        let mut handshake = Handshake::new(psk, resp_pub, [0u8; 32]);
        assert_eq!(
            handshake.create_initiation(&init_priv, MESSAGE_INITIATION_TYPE, 1),
            Err(HandshakeError::ZeroPrecomputedStatic)
        );
    }

    #[test]
    fn hmac_and_kdf_match_python_reference() {
        // Independent vectors from Python 3 (`hmac` + `hashlib.blake2s`):
        //   python3 - <<'PY'
        //   import hmac, hashlib
        //   H = lambda k, m: hmac.new(k, m, hashlib.blake2s).digest()
        //   k = bytes(range(32))
        //   print(H(k, b"WireGuard hmac test").hex())
        //   print(H(bytes(range(100)), b"long key hmac").hex())
        //   prk = H(k, b"Noise")
        //   t0 = H(prk, b"\x01")
        //   t1 = H(prk, t0 + b"\x02")
        //   t2 = H(prk, t1 + b"\x03")
        //   print(t0.hex(), t1.hex(), t2.hex(), sep="\n")
        //   PY
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        assert_eq!(
            hex32(&hmac_blake2s256(&key, b"WireGuard hmac test")),
            "fcba54d399b7f44fc1ce612c869e1139ee64ec6715f0b7eb76e1b0def587e8e3"
        );

        let long: [u8; 100] = core::array::from_fn(|i| i as u8);
        assert_eq!(
            hex32(&hmac_blake2s256(&long, b"long key hmac")),
            "5e6d7e9b63e4c1e7d268ff910d24442c2569f979aba7fe1e7a0f973ceec10246"
        );

        assert_eq!(
            hex32(&kdf1(&key, b"Noise")),
            "e38f8e09e04ef0d1780195b235eb9cee2fc5f7e85abe0794984303acc482e7f8"
        );
        let (t0, t1) = kdf2(&key, b"Noise");
        assert_eq!(
            hex32(&t0),
            "e38f8e09e04ef0d1780195b235eb9cee2fc5f7e85abe0794984303acc482e7f8"
        );
        assert_eq!(
            hex32(&t1),
            "01d302830828af9ddf7cbfab1866ed960f67e957f63ba33687f3c613653b9bf5"
        );
        let (t0, t1, t2) = kdf3(&key, b"Noise");
        assert_eq!(
            hex32(&t0),
            "e38f8e09e04ef0d1780195b235eb9cee2fc5f7e85abe0794984303acc482e7f8"
        );
        assert_eq!(
            hex32(&t1),
            "01d302830828af9ddf7cbfab1866ed960f67e957f63ba33687f3c613653b9bf5"
        );
        assert_eq!(
            hex32(&t2),
            "af50198b114f90cfd79eebbab22583d7b339fbe68fe3fc0dcdaff455a5414f1d"
        );
    }

    #[test]
    fn initial_constants_match_python_reference() {
        // python3 -c "import hashlib; \
        //   constr=b'Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s'; \
        //   ident=b'WireGuard v1 zx2c4 Jason@zx2c4.com'; \
        //   ck=hashlib.blake2s(constr).digest(); \
        //   print(ck.hex()); print(hashlib.blake2s(ck+ident).hexdigest())"
        assert_eq!(
            hex32(&initial_chain_key()),
            "60e26daef327efc02ec335e2a025d2d016eb4206f87277f52d38d1988b78cd36"
        );
        assert_eq!(
            hex32(&initial_hash()),
            "2211b361081ac566691243db458ad5322d9c6c662293e8b70ee19c65ba079ef3"
        );
    }

    #[test]
    fn prepare_and_consume_prepared_uses_single_x25519_and_matches_keys() {
        let (mut init_a, mut resp_a) = make_parties();
        let (mut init_b, mut resp_b) = make_parties();
        let resp_pub = resp_a.private.public_key();
        let ts = tai64n::stamp(1_700_000_010, 0);
        let now = Instant::now();

        let initiation = init_a
            .handshake
            .create_initiation_at(&init_a.private, MESSAGE_INITIATION_TYPE, 0x1111, ts)
            .unwrap();
        let _ = init_b
            .handshake
            .create_initiation_at(&init_b.private, MESSAGE_INITIATION_TYPE, 0x1111, ts)
            .unwrap();

        // Standard path for comparison.
        let std_consumed = resp_b
            .handshake
            .consume_initiation(&resp_b.private, &initiation, now)
            .unwrap();

        // Prepared path with cached `resp_pub`: exactly 1 X25519 op in
        // `prepare_initiation`, and 0 inside `consume_initiation_prepared`.
        crate::crypto::reset_x25519_op_count();
        let prepared = prepare_initiation(&resp_a.private, &resp_pub, &initiation).unwrap();
        assert_eq!(
            crate::crypto::x25519_op_count(),
            1,
            "prepare_initiation with cached public key must perform exactly 1 X25519 op"
        );
        let prep_consumed = resp_a
            .handshake
            .consume_initiation_prepared(&prepared, &initiation, now)
            .unwrap();
        assert_eq!(
            crate::crypto::x25519_op_count(),
            1,
            "consume_initiation_prepared must perform 0 additional X25519 ops"
        );

        assert_eq!(prep_consumed, std_consumed);
        assert_eq!(resp_a.handshake.hash, resp_b.handshake.hash);
        assert_eq!(resp_a.handshake.chain_key, resp_b.handshake.chain_key);
    }

    #[test]
    fn consume_initiation_rejects_mismatched_remote_static() {
        let (mut initiator, responder) = make_parties();
        let resp_pub = responder.private.public_key();
        let other_peer_pub = PrivateKey::from_bytes([0x99u8; 32]).public_key();
        let ss = responder.private.shared_secret(&other_peer_pub).unwrap();
        let mut wrong_hs = Handshake::new(PresharedKey::from_bytes([0u8; 32]), other_peer_pub, ss);

        let initiation = initiator
            .handshake
            .create_initiation(&initiator.private, MESSAGE_INITIATION_TYPE, 0x55)
            .unwrap();

        assert_eq!(
            wrong_hs.consume_initiation(&responder.private, &initiation, Instant::now()),
            Err(HandshakeError::AuthenticationFailed)
        );
        let prepared = prepare_initiation(&responder.private, &resp_pub, &initiation).unwrap();
        assert_eq!(
            wrong_hs.consume_initiation_prepared(&prepared, &initiation, Instant::now()),
            Err(HandshakeError::AuthenticationFailed)
        );
    }

    #[test]
    fn consume_response_rejects_mismatched_receiver_index() {
        let (mut initiator, mut responder) = make_parties();
        let initiation = initiator
            .handshake
            .create_initiation(&initiator.private, MESSAGE_INITIATION_TYPE, 0x1234)
            .unwrap();
        consume_initiation(&mut responder, &initiation);
        let mut response = responder
            .handshake
            .create_response(MESSAGE_RESPONSE_TYPE, 0x5678)
            .unwrap();
        assert_eq!(response.receiver, 0x1234);

        response.receiver = 0xDEAD_BEEF;
        assert_eq!(
            initiator
                .handshake
                .consume_response(&initiator.private, &response),
            Err(HandshakeError::AuthenticationFailed)
        );
        assert_eq!(initiator.handshake.state, HandshakeState::InitiationCreated);
    }
}
