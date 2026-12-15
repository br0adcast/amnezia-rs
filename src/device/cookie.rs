//! WireGuard cookie/MAC1/MAC2 machinery, ported from
//! `third_party/amneziawg-go/device/cookie.go`.
//!
//! [`CookieChecker`] runs on the device that *receives* handshake messages and
//! challenges a peer with a cookie; [`CookieGenerator`] runs on the sending
//! side and stamps outgoing handshake messages. Both derive their MAC1 key from
//! a public key:
//!
//! * the checker uses the **local** device's public key, and
//! * the generator uses the **remote peer's** public key (`peer.go:85`),
//!
//! so a message's MAC1 verifies against the recipient's public key. The two
//! halves are deliberately decoupled from `Device`/`Peer`: the public key and
//! the current time are injected by the caller.

use std::fmt;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use subtle::ConstantTimeEq;

use crate::crypto::{blake2s128, blake2s256_concat, PublicKey, XChaCha20Poly1305Cipher, KEY_SIZE};
use crate::device::noise::{
    MessageCookieReply, COOKIE_NONCE_SIZE, COOKIE_SIZE, MAC_SIZE, WG_LABEL_COOKIE, WG_LABEL_MAC1,
};

/// `CookieRefreshTime` (`constants.go:24`).
pub const COOKIE_REFRESH_TIME: Duration = Duration::from_secs(120);

/// Failures produced by the cookie layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CookieError {
    /// A message buffer was too short to hold its MACs.
    BufferSize,
    /// The operating system random source could not be read.
    Randomness,
}

impl fmt::Display for CookieError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CookieError::BufferSize => f.write_str("message buffer too short"),
            CookieError::Randomness => f.write_str("failed to gather randomness"),
        }
    }
}

impl std::error::Error for CookieError {}

/// `(smac1, smac2)`: the MAC1 and MAC2 offsets for a message of `len` bytes.
///
/// Both MACs are 16 bytes at the very end of the message, so this returns
/// `None` for anything shorter than 32 bytes.
fn mac_offsets(len: usize) -> Option<(usize, usize)> {
    let smac2 = len.checked_sub(MAC_SIZE)?;
    let smac1 = smac2.checked_sub(MAC_SIZE)?;
    Some((smac1, smac2))
}

/// Constant-time equality between a computed MAC and a wire MAC (`hmac.Equal`).
#[inline]
fn mac_eq(computed: &[u8; MAC_SIZE], wire: &[u8]) -> bool {
    bool::from(computed.as_slice().ct_eq(wire))
}

fn derive_mac1_key(public_key: &PublicKey) -> [u8; KEY_SIZE] {
    blake2s256_concat(WG_LABEL_MAC1.as_bytes(), public_key.as_bytes())
}

fn derive_encryption_key(public_key: &PublicKey) -> [u8; KEY_SIZE] {
    blake2s256_concat(WG_LABEL_COOKIE.as_bytes(), public_key.as_bytes())
}

/// Verifies WireGuard MAC1 (`CheckMAC1`) directly against a precomputed
/// `mac1_key` (`BLAKE2s("mac1----" || recipient_public_key)`).
///
/// Short inputs return `false` rather than panicking.
pub(crate) fn verify_mac1(mac1_key: &[u8; KEY_SIZE], msg: &[u8]) -> bool {
    let Some((smac1, _)) = mac_offsets(msg.len()) else {
        return false;
    };
    let computed = blake2s128(mac1_key, &msg[..smac1]);
    mac_eq(&computed, &msg[smac1..smac1 + MAC_SIZE])
}

/// The responding side (`CookieChecker` in `cookie.go:18-28`).
pub struct CookieChecker {
    mac1_key: [u8; KEY_SIZE],
    mac2_secret: [u8; KEY_SIZE],
    mac2_secret_set: Option<Instant>,
    mac2_encryption_key: [u8; KEY_SIZE],
}

impl Drop for CookieChecker {
    fn drop(&mut self) {
        self.clear();
    }
}

impl CookieChecker {
    /// Builds the checker from the local device's public key (`Init`).
    pub fn new(public_key: &PublicKey) -> Self {
        Self {
            mac1_key: derive_mac1_key(public_key),
            mac2_secret: [0u8; KEY_SIZE],
            mac2_secret_set: None,
            mac2_encryption_key: derive_encryption_key(public_key),
        }
    }

    /// Wipes stored cookie checker keys using volatile writes.
    pub(crate) fn clear(&mut self) {
        crate::util::volatile_zero(&mut self.mac1_key);
        crate::util::volatile_zero(&mut self.mac2_secret);
        crate::util::volatile_zero(&mut self.mac2_encryption_key);
        self.mac2_secret_set = None;
    }

    /// The precomputed MAC1 key (`BLAKE2s("mac1----" || local_public_key)`),
    /// derived solely from the device's public key so data threads can reject
    /// invalid-MAC1 floods before touching the control-plane handshake queue.
    pub(crate) fn mac1_key(&self) -> [u8; KEY_SIZE] {
        self.mac1_key
    }

    /// Verifies MAC1 (`CheckMAC1`): keyed BLAKE2s-128 over everything before the
    /// 16-byte MAC1 field. Short input returns `false` rather than panicking.
    pub fn check_mac1(&self, msg: &[u8]) -> bool {
        verify_mac1(&self.mac1_key, msg)
    }

    /// Verifies MAC2 (`CheckMAC2`): derives the cookie from the secret and
    /// `src`, then keyed BLAKE2s-128 over everything before the MAC2 field.
    ///
    /// Returns `false` when the secret is unset or older than
    /// [`COOKIE_REFRESH_TIME`].
    pub fn check_mac2(&self, msg: &[u8], src: &[u8], now: Instant) -> bool {
        let Some(secret_set) = self.mac2_secret_set else {
            return false;
        };
        if now.saturating_duration_since(secret_set) > COOKIE_REFRESH_TIME {
            return false;
        }
        let Some((_, smac2)) = mac_offsets(msg.len()) else {
            return false;
        };
        let cookie = crate::util::ZeroizeGuard::new(blake2s128(&self.mac2_secret, src));
        let computed = blake2s128(&*cookie, &msg[..smac2]);
        mac_eq(&computed, &msg[smac2..])
    }

    /// Builds a cookie reply (`CreateReply`). The cookie secret is refreshed
    /// first if it is unset or older than [`COOKIE_REFRESH_TIME`] as of `now`.
    ///
    /// The reply carries an XChaCha20-Poly1305 sealing of the 16-byte cookie
    /// with the message's MAC1 field as associated data.
    pub fn create_reply(
        &mut self,
        msg: &[u8],
        recv: u32,
        src: &[u8],
        msg_type: u32,
        now: Instant,
    ) -> Result<MessageCookieReply, CookieError> {
        let Some((smac1, smac2)) = mac_offsets(msg.len()) else {
            return Err(CookieError::BufferSize);
        };

        let stale = match self.mac2_secret_set {
            Some(set) => now.saturating_duration_since(set) > COOKIE_REFRESH_TIME,
            None => true,
        };
        if stale {
            let mut secret = crate::util::ZeroizeGuard::new([0u8; KEY_SIZE]);
            getrandom::fill(&mut *secret).map_err(|_| CookieError::Randomness)?;
            self.mac2_secret = *secret;
            self.mac2_secret_set = Some(now);
        }

        let cookie = crate::util::ZeroizeGuard::new(blake2s128(&self.mac2_secret, src));

        let mut nonce = [0u8; COOKIE_NONCE_SIZE];
        getrandom::fill(&mut nonce).map_err(|_| CookieError::Randomness)?;

        let mut reply = MessageCookieReply {
            type_: msg_type,
            receiver: recv,
            nonce,
            cookie: [0u8; COOKIE_SIZE],
        };
        XChaCha20Poly1305Cipher::new(&self.mac2_encryption_key)
            .seal(&mut reply.cookie, &nonce, &msg[smac1..smac2], &*cookie)
            .map_err(|_| CookieError::BufferSize)?;
        Ok(reply)
    }
}

/// The sender of an initiation or response (`CookieGenerator` in `cookie.go:30-42`).
pub struct CookieGenerator {
    mac1_key: [u8; KEY_SIZE],
    cookie: [u8; MAC_SIZE],
    cookie_set: Option<Instant>,
    has_last_mac1: bool,
    last_mac1: [u8; MAC_SIZE],
    // Only the most recently sent response can be challenged after the
    // handshake index has been transferred to a pending session.
    pending_response: Option<(u32, SocketAddr)>,
    mac2_encryption_key: [u8; KEY_SIZE],
}

impl Drop for CookieGenerator {
    fn drop(&mut self) {
        crate::util::volatile_zero(&mut self.mac1_key);
        crate::util::volatile_zero(&mut self.cookie);
        crate::util::volatile_zero(&mut self.last_mac1);
        crate::util::volatile_zero(&mut self.mac2_encryption_key);
    }
}

impl CookieGenerator {
    /// Builds the generator from the target peer's public key (`Init`).
    pub fn new(public_key: &PublicKey) -> Self {
        Self {
            mac1_key: derive_mac1_key(public_key),
            cookie: [0u8; MAC_SIZE],
            cookie_set: None,
            has_last_mac1: false,
            last_mac1: [0u8; MAC_SIZE],
            pending_response: None,
            mac2_encryption_key: derive_encryption_key(public_key),
        }
    }

    /// Whether a decrypted cookie has been stored from a cookie reply.
    pub fn has_cookie(&self) -> bool {
        self.cookie_set.is_some()
    }

    pub(super) fn record_sent_response(&mut self, index: u32, destination: SocketAddr) {
        self.pending_response = Some((index, destination));
    }

    pub(super) fn pending_response(&self) -> Option<(u32, SocketAddr)> {
        self.pending_response
    }

    /// Decrypts a cookie reply (`ConsumeReply`), storing the cookie for
    /// [`add_macs`](Self::add_macs). Returns `false` if no MAC1 has been
    /// recorded yet or the reply fails authentication.
    pub fn consume_reply(&mut self, msg: &MessageCookieReply, now: Instant) -> bool {
        if !self.has_last_mac1 {
            return false;
        }
        let mut cookie = crate::util::ZeroizeGuard::new([0u8; MAC_SIZE]);
        if XChaCha20Poly1305Cipher::new(&self.mac2_encryption_key)
            .open(&mut *cookie, &msg.nonce, &self.last_mac1, &msg.cookie)
            .is_err()
        {
            return false;
        }
        self.cookie = *cookie;
        self.cookie_set = Some(now);
        self.pending_response = None;
        true
    }

    /// Stamps MAC1 and (when the cookie is fresh) MAC2 in place (`AddMacs`).
    ///
    /// MAC1 is written before MAC2 is computed, so MAC2 covers the MAC1 field,
    /// exactly as in the Go reference. Returns [`CookieError::BufferSize`] for
    /// buffers shorter than 32 bytes.
    pub fn add_macs(&mut self, msg: &mut [u8], now: Instant) -> Result<(), CookieError> {
        let Some((smac1, smac2)) = mac_offsets(msg.len()) else {
            return Err(CookieError::BufferSize);
        };

        let mac1 = blake2s128(&self.mac1_key, &msg[..smac1]);
        msg[smac1..smac2].copy_from_slice(&mac1);
        self.last_mac1 = mac1;
        self.has_last_mac1 = true;
        self.pending_response = None;

        let fresh = match self.cookie_set {
            Some(set) => now.saturating_duration_since(set) <= COOKIE_REFRESH_TIME,
            None => false,
        };
        if !fresh {
            return Ok(());
        }

        let mac2 = blake2s128(&self.cookie, &msg[..smac2]);
        msg[smac2..].copy_from_slice(&mac2);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;
    use crate::crypto::PublicKey;
    use crate::device::noise::MESSAGE_COOKIE_REPLY_TYPE;

    const SRC: &[u8] = b"1.2.3.4:51820";
    const MSG_LEN: usize = 148;

    fn key() -> PublicKey {
        PublicKey::from_bytes([0x42; 32])
    }

    fn message(fill: u8) -> Vec<u8> {
        vec![fill; MSG_LEN]
    }

    #[test]
    fn add_macs_then_check_mac1_accepts() {
        let checker = CookieChecker::new(&key());
        let mut generator = CookieGenerator::new(&key());
        let t0 = Instant::now();
        let mut msg = message(0x11);
        generator.add_macs(&mut msg, t0).unwrap();
        assert!(checker.check_mac1(&msg));
    }

    #[test]
    fn tampered_covered_message_rejects_mac1() {
        let checker = CookieChecker::new(&key());
        let mut generator = CookieGenerator::new(&key());
        let t0 = Instant::now();
        let mut msg = message(0x11);
        generator.add_macs(&mut msg, t0).unwrap();
        assert!(checker.check_mac1(&msg));

        let mut body = msg.clone();
        body[10] ^= 0x01;
        assert!(!checker.check_mac1(&body));

        let mut mac = msg.clone();
        mac[116] ^= 0x01;
        assert!(!checker.check_mac1(&mac));
    }

    #[test]
    fn add_macs_without_cookie_sets_only_mac1() {
        let checker = CookieChecker::new(&key());
        let mut generator = CookieGenerator::new(&key());
        let t0 = Instant::now();
        let mut msg = message(0xAA);
        generator.add_macs(&mut msg, t0).unwrap();
        assert!(checker.check_mac1(&msg));
        assert_eq!(&msg[132..148], &[0xAA; 16]);
    }

    #[test]
    fn full_cookie_round_trip_accepts_mac2() {
        let mut checker = CookieChecker::new(&key());
        let mut generator = CookieGenerator::new(&key());
        let t0 = Instant::now();

        let mut req = message(0x22);
        generator.add_macs(&mut req, t0).unwrap();

        let reply = checker
            .create_reply(&req, 0xDEAD_BEEF, SRC, MESSAGE_COOKIE_REPLY_TYPE, t0)
            .unwrap();
        assert_eq!(reply.type_, MESSAGE_COOKIE_REPLY_TYPE);
        assert_eq!(reply.receiver, 0xDEAD_BEEF);
        assert!(generator.consume_reply(&reply, t0));

        generator.add_macs(&mut req, t0).unwrap();
        assert!(checker.check_mac1(&req));
        assert!(checker.check_mac2(&req, SRC, t0));

        assert!(!checker.check_mac2(&req, b"5.6.7.8:1234", t0));
    }

    #[test]
    fn check_mac2_rejected_without_reply() {
        let checker = CookieChecker::new(&key());
        let mut generator = CookieGenerator::new(&key());
        let t0 = Instant::now();
        let mut req = message(0x33);
        generator.add_macs(&mut req, t0).unwrap();
        assert!(!checker.check_mac2(&req, SRC, t0));
    }

    #[test]
    fn stale_secret_rejects_mac2() {
        let mut checker = CookieChecker::new(&key());
        let mut generator = CookieGenerator::new(&key());
        let t0 = Instant::now();

        let mut req = message(0x44);
        generator.add_macs(&mut req, t0).unwrap();
        let reply = checker
            .create_reply(&req, 1, SRC, MESSAGE_COOKIE_REPLY_TYPE, t0)
            .unwrap();
        assert!(generator.consume_reply(&reply, t0));
        generator.add_macs(&mut req, t0).unwrap();

        assert!(checker.check_mac2(&req, SRC, t0));
        assert!(checker.check_mac2(
            &req,
            SRC,
            t0 + COOKIE_REFRESH_TIME - Duration::from_millis(1)
        ));
        assert!(!checker.check_mac2(
            &req,
            SRC,
            t0 + COOKIE_REFRESH_TIME + Duration::from_millis(1)
        ));
    }

    #[test]
    fn refreshed_secret_invalidates_old_cookie() {
        let mut checker = CookieChecker::new(&key());
        let mut generator = CookieGenerator::new(&key());
        let t0 = Instant::now();

        let mut req = message(0x55);
        generator.add_macs(&mut req, t0).unwrap();
        let reply = checker
            .create_reply(&req, 1, SRC, MESSAGE_COOKIE_REPLY_TYPE, t0)
            .unwrap();
        assert!(generator.consume_reply(&reply, t0));
        generator.add_macs(&mut req, t0).unwrap();
        assert!(checker.check_mac2(&req, SRC, t0));

        let later = t0 + COOKIE_REFRESH_TIME + Duration::from_millis(1);
        let _ = checker
            .create_reply(&req, 1, SRC, MESSAGE_COOKIE_REPLY_TYPE, later)
            .unwrap();
        assert!(!checker.check_mac2(&req, SRC, later));
    }

    #[test]
    fn tampered_cookie_reply_fails_consume() {
        let mut checker = CookieChecker::new(&key());
        let mut generator = CookieGenerator::new(&key());
        let t0 = Instant::now();

        let mut req = message(0x66);
        generator.add_macs(&mut req, t0).unwrap();
        let mut reply = checker
            .create_reply(&req, 1, SRC, MESSAGE_COOKIE_REPLY_TYPE, t0)
            .unwrap();
        reply.cookie[0] ^= 0x01;
        assert!(!generator.consume_reply(&reply, t0));
    }

    #[test]
    fn consume_reply_without_last_mac1_fails() {
        let mut checker = CookieChecker::new(&key());
        let mut generator = CookieGenerator::new(&key());
        let t0 = Instant::now();

        let req = message(0x77);
        let reply = checker
            .create_reply(&req, 1, SRC, MESSAGE_COOKIE_REPLY_TYPE, t0)
            .unwrap();
        assert!(!generator.consume_reply(&reply, t0));
    }

    #[test]
    fn short_input_does_not_panic() {
        let mut checker = CookieChecker::new(&key());
        let mut generator = CookieGenerator::new(&key());
        let t0 = Instant::now();
        assert!(!checker.check_mac1(&[0u8; 31]));
        assert!(!checker.check_mac2(&[0u8; 31], SRC, t0));
        assert_eq!(
            generator.add_macs(&mut [0u8; 31], t0),
            Err(CookieError::BufferSize)
        );
        assert_eq!(
            checker.create_reply(&[0u8; 31], 1, SRC, MESSAGE_COOKIE_REPLY_TYPE, t0),
            Err(CookieError::BufferSize)
        );
    }

    #[test]
    fn minimum_length_message_is_accepted() {
        let checker = CookieChecker::new(&key());
        let mut generator = CookieGenerator::new(&key());
        let t0 = Instant::now();
        let mut msg = [0x88u8; 32];
        generator.add_macs(&mut msg, t0).unwrap();
        assert!(checker.check_mac1(&msg));
    }
}
