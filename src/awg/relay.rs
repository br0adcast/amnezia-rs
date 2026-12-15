//! Optional per-peer initiation metadata (amneziawg-go 1015ffbe, device/relay.go).

use crate::crypto::HeaderCipherKey;
use crate::util::{hex_decode_into, HexError, ZeroizeGuard};

const MAX_PATH_LEN: usize = 64;

/// A staged field is absent until supplied or inherited from the preceding
/// peer configuration. A zero key and an empty path explicitly clear fields.
#[derive(Default)]
pub(crate) struct Relay {
    key: Option<HeaderCipherKey>,
    path: Option<ZeroizeGuard<Vec<u8>>>,
}

impl Drop for Relay {
    fn drop(&mut self) {
        if let Some(key) = &mut self.key {
            key.clear();
        }
    }
}

impl Relay {
    pub(crate) fn set_key(&mut self, key: HeaderCipherKey) {
        if let Some(old) = &mut self.key {
            old.clear();
        }
        self.key = Some(key);
    }

    pub(crate) fn set_path(&mut self, hex: &str) -> Result<(), HexError> {
        if hex.len() > MAX_PATH_LEN * 2 {
            return Err(HexError::InvalidLength);
        }
        let mut path = ZeroizeGuard::new(vec![0; hex.len() / 2]);
        hex_decode_into(&mut path, hex)?;
        self.path = Some(path);
        Ok(())
    }

    pub(crate) fn inherit(&mut self, previous: &Self) {
        if self.key.is_none() {
            self.key = previous.key;
        }
        if self.path.is_none() {
            self.path = previous
                .path
                .as_ref()
                .map(|p| ZeroizeGuard::new(p.to_vec()));
        }
    }

    pub(crate) fn key(&self) -> Option<&HeaderCipherKey> {
        self.key.as_ref().filter(|key| !key.is_zero())
    }

    pub(crate) fn path(&self) -> &[u8] {
        self.path.as_ref().map_or(&[], |p| p.as_slice())
    }

    pub(crate) fn tail_len(&self) -> usize {
        if self.key().is_some() {
            self.path().len()
        } else {
            0
        }
    }

    /// The nonce is the start of the final datagram, even for S1 below 12.
    /// The relay data lies outside the authenticated handshake message.
    pub(crate) fn write_tail(&self, packet: &mut [u8]) {
        let Some(key) = self.key() else { return };
        let path = self.path();
        if path.is_empty() {
            return;
        }
        let (prefix, tail) = packet.split_at_mut(packet.len() - path.len());
        tail.copy_from_slice(path);
        super::hdrprot::apply_with_pad(key, prefix, tail);
    }
}
