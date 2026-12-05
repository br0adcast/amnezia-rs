//! Immutable view of the routing state for the data path.
//!
//! The control thread owns and mutates the peer table, the index table, the
//! allowed-IP trie and the obfuscation parameters. Data threads must not take
//! a lock per packet to read them, so the control thread hands out a snapshot
//! instead: four independently shared parts, each rebuilt only when its
//! source's generation moved. A handshake therefore republishes a copy of a
//! few index entries and nothing else, and re-parsing the obfuscation chain
//! only happens when UAPI actually changes the parameters.
//!
//! A snapshot never changes after it is built. A packet that picked one up
//! keeps a consistent view for its whole trip even if the control thread
//! publishes a newer one in the meantime.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use crate::crypto::{PublicKey, KEY_SIZE};

use super::allowedips::AllowedIPs;
use super::device::{AwgParams, IndexEntry};
use super::index_table::IndexTable;
use super::peer::Peer;

/// The source generations a snapshot was built from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Generations {
    pub(super) peers: u64,
    pub(super) index: u64,
    pub(super) allowed: u64,
    pub(super) params: u64,
    pub(super) keys: u64,
}

/// A consistent, read-only view of everything the per-packet path looks up.
pub struct Snapshot {
    pub(super) peers: Arc<HashMap<PublicKey, Arc<Peer>>>,
    pub(super) index_table: Arc<IndexTable<IndexEntry>>,
    pub(super) allowed_ips: Arc<AllowedIPs<PublicKey>>,
    pub(super) params: Arc<AwgParams>,
    /// Precomputed `BLAKE2s("mac1----" || local_public_key)` for RX-thread
    /// pre-MAC1 filtering and handshake-collision disambiguation. `None` only
    /// on [`Snapshot::empty`].
    ///
    /// Intentionally not volatile-zeroed on drop because it is derived solely
    /// from the device's public key, which is public wire metadata rather than
    /// secret key material.
    pub(super) mac1_key: Option<[u8; KEY_SIZE]>,
    pub(super) generations: Generations,
}

impl Snapshot {
    /// The peer registered under `key`, if any.
    pub fn peer(&self, key: &PublicKey) -> Option<&Arc<Peer>> {
        self.peers.get(key)
    }

    /// The session a receiver index belongs to.
    pub fn lookup_index(&self, index: u32) -> Option<IndexEntry> {
        self.index_table.lookup(index).copied()
    }

    /// The peer whose allowed IPs cover `ip` (most specific prefix wins).
    pub fn route(&self, ip: IpAddr) -> Option<PublicKey> {
        self.allowed_ips.lookup(ip).copied()
    }

    /// The obfuscation parameters in force.
    pub fn params(&self) -> &AwgParams {
        &self.params
    }

    /// The device's precomputed MAC1 verification key, if a device snapshot
    /// has been published.
    pub(crate) fn mac1_key(&self) -> Option<&[u8; KEY_SIZE]> {
        self.mac1_key.as_ref()
    }

    /// A view with nothing in it: no peers, no sessions, no routes, default
    /// parameters. What a data thread sees if it looks before the control
    /// thread has published anything.
    pub(super) fn empty() -> Snapshot {
        Snapshot {
            peers: Arc::new(HashMap::new()),
            index_table: Arc::new(IndexTable::new()),
            allowed_ips: Arc::new(AllowedIPs::new()),
            params: Arc::new(AwgParams::default()),
            mac1_key: None,
            generations: Generations {
                peers: 0,
                index: 0,
                allowed: 0,
                params: 0,
                keys: 0,
            },
        }
    }
}

/// Every data thread shares the published snapshot; this stops compiling if
/// any part of the view ever stops being shareable across threads.
const _: fn() = || {
    fn assert_shareable<T: Send + Sync>() {}
    assert_shareable::<Snapshot>();
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::allowedips::IpPrefix;
    use crate::device::device::{Device, IndexKind, Logger};

    fn device_with_peer(key: PublicKey) -> Device {
        let mut device = Device::new(None, None, Logger::new());
        device.new_peer(key).unwrap();
        device
    }

    fn key(byte: u8) -> PublicKey {
        PublicKey::from_bytes([byte; 32])
    }

    #[test]
    fn unchanged_state_hands_back_the_same_snapshot() {
        let mut device = device_with_peer(key(1));
        let first = device.snapshot();
        let second = device.snapshot();
        assert!(
            Arc::ptr_eq(&first, &second),
            "nothing moved, nothing rebuilt"
        );
    }

    /// The common case on a live tunnel: a rekey every couple of minutes must
    /// cost a copy of the index table and nothing else.
    #[test]
    fn a_new_session_republishes_only_the_index_table() {
        let pk = key(1);
        let mut device = device_with_peer(pk);
        device.add_allowed_ip(&pk, IpPrefix::from_addr("10.0.0.0".parse().unwrap(), 8));
        let before = device.snapshot();

        let index = device.new_handshake_index(pk).unwrap();
        let after = device.snapshot();

        assert!(!Arc::ptr_eq(&before, &after));
        assert!(!Arc::ptr_eq(&before.index_table, &after.index_table));
        assert!(Arc::ptr_eq(&before.peers, &after.peers), "peers reused");
        assert!(
            Arc::ptr_eq(&before.allowed_ips, &after.allowed_ips),
            "trie reused"
        );
        assert!(Arc::ptr_eq(&before.params, &after.params), "params reused");
        assert_eq!(after.lookup_index(index).map(|entry| entry.peer), Some(pk));
        assert_eq!(
            after.lookup_index(index).map(|entry| entry.kind),
            Some(IndexKind::Handshake)
        );
    }

    #[test]
    fn allowed_ip_changes_republish_only_the_trie() {
        let pk = key(2);
        let mut device = device_with_peer(pk);
        let before = device.snapshot();

        device.add_allowed_ip(&pk, IpPrefix::from_addr("192.0.2.0".parse().unwrap(), 24));
        let after = device.snapshot();

        assert!(!Arc::ptr_eq(&before.allowed_ips, &after.allowed_ips));
        assert!(Arc::ptr_eq(&before.index_table, &after.index_table));
        assert!(Arc::ptr_eq(&before.peers, &after.peers));
        assert!(Arc::ptr_eq(&before.params, &after.params));
        assert_eq!(after.route("192.0.2.77".parse().unwrap()), Some(pk));
        assert_eq!(
            before.route("192.0.2.77".parse().unwrap()),
            None,
            "old view unchanged"
        );
    }

    #[test]
    fn peer_set_changes_republish_only_the_peer_table() {
        let mut device = device_with_peer(key(3));
        let before = device.snapshot();

        device.new_peer(key(4)).unwrap();
        let after = device.snapshot();
        assert!(!Arc::ptr_eq(&before.peers, &after.peers));
        assert!(Arc::ptr_eq(&before.params, &after.params));
        assert!(after.peer(&key(4)).is_some());
        assert!(before.peer(&key(4)).is_none());

        assert!(device.remove_peer(&key(4)));
        let removed = device.snapshot();
        assert!(!Arc::ptr_eq(&after.peers, &removed.peers));
        assert!(removed.peer(&key(4)).is_none());
    }

    #[test]
    fn parameter_changes_republish_only_the_parameters() {
        let mut device = device_with_peer(key(5));
        let before = device.snapshot();

        device.params_mut().s4 = 24;
        let after = device.snapshot();

        assert!(!Arc::ptr_eq(&before.params, &after.params));
        assert!(Arc::ptr_eq(&before.peers, &after.peers));
        assert!(Arc::ptr_eq(&before.index_table, &after.index_table));
        assert_eq!(after.params().s4, 24);
        assert_ne!(before.params().s4, 24, "old view unchanged");
    }

    /// Isolation: a data thread still holding the previous snapshot keeps
    /// resolving the index it was built with, even after the control thread
    /// deleted it and published a new one.
    #[test]
    fn an_old_snapshot_keeps_the_view_it_was_built_with() {
        let pk = key(6);
        let mut device = device_with_peer(pk);
        let index = device.new_handshake_index(pk).unwrap();
        let held = device.snapshot();

        device.index_table.delete(index);
        let fresh = device.snapshot();

        assert!(held.lookup_index(index).is_some(), "held view is immutable");
        assert!(
            fresh.lookup_index(index).is_none(),
            "new view reflects the delete"
        );
    }

    /// The generations only move on a real change, so a no-op cannot force a
    /// rebuild of the shared parts.
    #[test]
    fn no_op_mutations_leave_the_generations_alone() {
        let pk = key(7);
        let mut device = device_with_peer(pk);
        device.add_allowed_ip(&pk, IpPrefix::from_addr("10.1.0.0".parse().unwrap(), 16));
        let before = device.snapshot();

        device.index_table.delete(0xdead_beef);
        device
            .allowed_ips
            .remove(IpPrefix::from_addr("10.9.0.0".parse().unwrap(), 16), &pk);
        device.allowed_ips.remove_by_peer(&key(99));
        let after = device.snapshot();

        assert!(Arc::ptr_eq(&before, &after), "nothing actually changed");
    }
}
