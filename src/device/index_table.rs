//! Index table, ported from `third_party/amneziawg-go/device/indextable.go`.
//!
//! Maps random 32-bit indices to per-session entries (handshakes and keypairs).
//! The entry value is generic so later tasks can store `Peer`/`Handshake`/
//! `Keypair` structs (or a composed entry) without changing this module.

use std::collections::HashMap;
use std::fmt;

/// Failure modes of [`IndexTable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexTableError {
    /// The operating system random source could not be read.
    Randomness,
    /// Too many consecutive draws collided with existing entries or `0`.
    TableFull,
}

impl fmt::Display for IndexTableError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IndexTableError::Randomness => f.write_str("failed to gather randomness"),
            IndexTableError::TableFull => f.write_str("index table exhausted"),
        }
    }
}

impl std::error::Error for IndexTableError {}

/// A random 32-bit index (`randUint32`). Endianness is arbitrary; the Go
/// reference reads little-endian.
fn rand_u32() -> Result<u32, IndexTableError> {
    let mut bytes = [0u8; 4];
    getrandom::fill(&mut bytes).map_err(|_| IndexTableError::Randomness)?;
    Ok(u32::from_le_bytes(bytes))
}

/// A map from random indices to session entries (`IndexTable`).
#[derive(Clone)]
pub struct IndexTable<T> {
    table: HashMap<u32, T>,
    /// Bumped by every mutation that changes the contents, so a snapshot built
    /// from an older value is known to be stale without comparing the data.
    generation: u64,
}

impl<T> IndexTable<T> {
    /// Creates an empty table (`Init`).
    pub fn new() -> Self {
        Self {
            table: HashMap::new(),
            generation: 0,
        }
    }

    /// See the `generation` field.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Maximum redraws when avoiding handshake type ranges (`H1`–`H3`).
    ///
    /// Bounded so that ranges covering nearly all of `u32` cannot stall a
    /// handshake; the sender-side padding in `seal_packets` protects transport
    /// datagrams in that case.
    pub const MAX_AVOID_DRAWS: usize = 64;

    /// Maximum total random draws before giving up on finding an unused index.
    pub const MAX_TOTAL_DRAWS: usize = 1024;

    /// Inserts `entry` under a freshly generated, unused random index and
    /// returns that index (`NewIndexForHandshake`).
    ///
    /// Retries on collision or `0` (index `0` is reserved as the unset
    /// sentinel).
    pub fn new_index_for_handshake(&mut self, entry: T) -> Result<u32, IndexTableError> {
        self.new_index_for_handshake_avoiding(entry, |_| false)
    }

    /// Like [`IndexTable::new_index_for_handshake`], but also skips indices for
    /// which `avoid(index)` returns `true` for up to [`Self::MAX_AVOID_DRAWS`]
    /// draws.
    ///
    /// Without `random_trailers`, a transport datagram whose length matches a
    /// handshake or cookie message's exact size is classified by the type
    /// window at `S1`/`S2`/`S3`; when `S2 = S4 + 4`, that window is the
    /// receiver index. Avoiding `H1`–`H3` prevents an entire session from
    /// colliding on that size.
    pub fn new_index_for_handshake_avoiding(
        &mut self,
        entry: T,
        avoid: impl Fn(u32) -> bool,
    ) -> Result<u32, IndexTableError> {
        self.new_index_for_handshake_with(entry, rand_u32, avoid)
    }

    fn new_index_for_handshake_with(
        &mut self,
        entry: T,
        mut next_rand: impl FnMut() -> Result<u32, IndexTableError>,
        avoid: impl Fn(u32) -> bool,
    ) -> Result<u32, IndexTableError> {
        for draws in 0..Self::MAX_TOTAL_DRAWS {
            let index = next_rand()?;
            if index == 0 {
                continue;
            }
            if draws < Self::MAX_AVOID_DRAWS && avoid(index) {
                continue;
            }
            if let std::collections::hash_map::Entry::Vacant(slot) = self.table.entry(index) {
                slot.insert(entry);
                self.generation = self.generation.wrapping_add(1);
                return Ok(index);
            }
        }
        Err(IndexTableError::TableFull)
    }

    /// Looks up the entry stored under `index`, if any (`Lookup`).
    pub fn lookup(&self, index: u32) -> Option<&T> {
        self.table.get(&index)
    }

    /// Removes and returns the entry stored under `index`, if any (`Delete`).
    pub fn delete(&mut self, index: u32) -> Option<T> {
        let removed = self.table.remove(&index);
        if removed.is_some() {
            self.generation = self.generation.wrapping_add(1);
        }
        removed
    }

    /// Replaces the entry at `index` with `new_entry`, returning the previous
    /// entry (`SwapIndexForKeypair`).
    ///
    /// A missing index is a no-op that returns `None` — unlike
    /// [`HashMap::insert`], it does **not** create the entry. The Go version
    /// additionally rebuilds the entry shape (clearing `handshake`, keeping
    /// `peer`); that is left to the caller since the entry type is generic.
    pub fn swap_index_for_keypair(&mut self, index: u32, new_entry: T) -> Option<T> {
        match self.table.get_mut(&index) {
            Some(slot) => {
                self.generation = self.generation.wrapping_add(1);
                Some(std::mem::replace(slot, new_entry))
            }
            None => None,
        }
    }
}

impl<T> Default for IndexTable<T> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn insert_returns_lookupable_index() {
        let mut table = IndexTable::new();
        let index = table.new_index_for_handshake(10u32).unwrap();
        assert_eq!(table.lookup(index), Some(&10));
    }

    #[test]
    fn distinct_indices_for_many_entries() {
        let mut table = IndexTable::new();
        let mut seen = HashSet::new();
        for value in 0..4096u32 {
            let index = table.new_index_for_handshake(value).unwrap();
            assert!(seen.insert(index), "duplicate index {index}");
            assert_eq!(table.lookup(index), Some(&value));
        }
        assert_eq!(seen.len(), 4096);
    }

    #[test]
    fn delete_removes_entry() {
        let mut table = IndexTable::new();
        let index = table.new_index_for_handshake("peer".to_string()).unwrap();
        assert_eq!(table.lookup(index), Some(&"peer".to_string()));
        assert_eq!(table.delete(index), Some("peer".to_string()));
        assert_eq!(table.lookup(index), None);
        assert_eq!(table.delete(index), None);
    }

    #[test]
    fn lookup_missing_is_none() {
        let table: IndexTable<u32> = IndexTable::new();
        assert_eq!(table.lookup(0), None);
        assert_eq!(table.lookup(u32::MAX), None);
    }

    #[test]
    fn swap_on_missing_index_is_noop() {
        let mut table: IndexTable<u32> = IndexTable::new();
        assert_eq!(table.swap_index_for_keypair(123, 9), None);
        assert_eq!(table.lookup(123), None);
    }

    #[test]
    fn swap_on_present_index_replaces_and_returns_old() {
        let mut table = IndexTable::new();
        let index = table.new_index_for_handshake(1u32).unwrap();
        assert_eq!(table.swap_index_for_keypair(index, 2), Some(1));
        assert_eq!(table.lookup(index), Some(&2));
    }

    #[test]
    fn non_copy_entry_values_work() {
        let mut table = IndexTable::new();
        let index = table.new_index_for_handshake(vec![1u8, 2, 3]).unwrap();
        assert_eq!(table.lookup(index), Some(&vec![1u8, 2, 3]));
        assert_eq!(table.delete(index), Some(vec![1u8, 2, 3]));
        assert!(table.lookup(index).is_none());
    }

    #[test]
    fn new_index_for_handshake_reserves_zero() {
        let mut table = IndexTable::new();
        let mut seq = [0u32, 0, 42].into_iter();
        let index = table
            .new_index_for_handshake_with(99u32, || Ok(seq.next().unwrap()), |_| false)
            .unwrap();
        assert_eq!(index, 42);
        assert_eq!(table.lookup(0), None);
        assert_eq!(table.lookup(42), Some(&99));
    }

    #[test]
    fn new_index_for_handshake_avoiding_skips_avoided_values() {
        let mut table = IndexTable::new();
        let avoid = |v: u32| v <= 3 * (1u32 << 30);
        for i in 0u32..1000 {
            let index = table.new_index_for_handshake_avoiding(i, avoid).unwrap();
            assert!(!avoid(index), "index {index} fell inside avoided range");
        }
    }

    #[test]
    fn new_index_for_handshake_avoiding_caps_draws_when_all_avoided() {
        let mut table = IndexTable::new();
        let mut calls = 0usize;
        let index = table
            .new_index_for_handshake_with(
                7u32,
                || {
                    calls += 1;
                    Ok(calls as u32)
                },
                |_| true,
            )
            .unwrap();
        assert_eq!(calls, IndexTable::<u32>::MAX_AVOID_DRAWS + 1);
        assert_eq!(index, (IndexTable::<u32>::MAX_AVOID_DRAWS + 1) as u32);
    }

    #[test]
    fn new_index_for_handshake_returns_table_full_on_bounded_collisions() {
        let mut table = IndexTable::new();
        let occupied = table
            .new_index_for_handshake_with(1u32, || Ok(42), |_| false)
            .unwrap();
        assert_eq!(occupied, 42);

        let mut collision_draws = 0usize;
        let err = table
            .new_index_for_handshake_with(
                2u32,
                || {
                    collision_draws += 1;
                    Ok(42)
                },
                |_| false,
            )
            .unwrap_err();
        assert_eq!(err, IndexTableError::TableFull);
        assert_eq!(err.to_string(), "index table exhausted");
        assert_eq!(collision_draws, IndexTable::<u32>::MAX_TOTAL_DRAWS);

        let mut zero_draws = 0usize;
        let err = table
            .new_index_for_handshake_with(
                3u32,
                || {
                    zero_draws += 1;
                    Ok(0)
                },
                |_| false,
            )
            .unwrap_err();
        assert_eq!(err, IndexTableError::TableFull);
        assert_eq!(zero_draws, IndexTable::<u32>::MAX_TOTAL_DRAWS);
    }
}
