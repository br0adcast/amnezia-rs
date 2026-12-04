//! RFC 6479 anti-replay filter, ported 1:1 from `third_party/amneziawg-go/replay/replay.go`.
//!
//! The filter keeps a sliding window of the last [`WINDOW_SIZE`] accepted
//! message counters, represented as a ring of 128 `u64` bitfields (64 counters
//! each). Counters `>= limit` (the WireGuard `RejectAfterMessages`) are always
//! rejected. The zero value is an empty, ready-to-use filter; instances are not
//! safe for concurrent use.

/// `blockBitLog`: log2 of the bits per ring block.
const BLOCK_BIT_LOG: u32 = 6;
/// `blockBits`: counters tracked per ring block.
const BLOCK_BITS: u64 = 1 << BLOCK_BIT_LOG;
/// `ringBlocks`: number of blocks in the ring.
pub const RING_BLOCKS: usize = 1 << 7;
/// `windowSize`: `(ringBlocks - 1) * blockBits` counters may be replayed out of
/// order before older ones fall out of the window.
pub const WINDOW_SIZE: u64 = (RING_BLOCKS as u64 - 1) * BLOCK_BITS;
/// `blockMask`: index mask into the ring.
const BLOCK_MASK: u64 = RING_BLOCKS as u64 - 1;
/// `bitMask`: bit mask within a block.
const BIT_MASK: u64 = BLOCK_BITS - 1;

/// A replay filter over a sliding window of message counters (`replay.Filter`).
#[derive(Clone)]
pub struct Filter {
    last: u64,
    ring: [u64; RING_BLOCKS],
}

impl Filter {
    /// Creates an empty filter. Equivalent to Go's zero-value `Filter`.
    pub const fn new() -> Self {
        Self {
            last: 0,
            ring: [0u64; RING_BLOCKS],
        }
    }

    /// Resets the filter to the empty state (`Filter.Reset`).
    pub fn reset(&mut self) {
        self.last = 0;
        self.ring[0] = 0;
    }

    /// Checks whether `counter` should be accepted (`Filter.ValidateCounter`).
    ///
    /// Counters `>= limit` are always rejected. When accepted, the counter's bit
    /// is set and `true` is returned only if it was newly set (so a duplicate
    /// within the window returns `false`). Rejection leaves the filter
    /// untouched.
    pub fn validate_counter(&mut self, counter: u64, limit: u64) -> bool {
        if counter >= limit {
            return false;
        }
        let mut index_block = counter >> BLOCK_BIT_LOG;
        if counter > self.last {
            // Move the window forward, clearing every block we skip over.
            let current = self.last >> BLOCK_BIT_LOG;
            let diff = (index_block - current).min(RING_BLOCKS as u64);
            for offset in 1..=diff {
                let i = current.wrapping_add(offset);
                self.ring[(i & BLOCK_MASK) as usize] = 0;
            }
            self.last = counter;
        } else if self.last - counter > WINDOW_SIZE {
            // Behind the current window.
            return false;
        }
        // Check and set the bit, returning whether it was newly set.
        index_block &= BLOCK_MASK;
        let index_bit = counter & BIT_MASK;
        let old = self.ring[index_block as usize];
        let new = old | (1u64 << index_bit);
        self.ring[index_block as usize] = new;
        old != new
    }
}

impl Default for Filter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REJECT_AFTER_MESSAGES: u64 = u64::MAX - 8192;

    #[test]
    fn go_reference_sequence() {
        let mut filter = Filter::new();
        let t_lim = WINDOW_SIZE + 1;
        let mut number = 0u32;
        let mut check = |filter: &mut Filter, n: u64, expected: bool| {
            number += 1;
            assert_eq!(
                filter.validate_counter(n, REJECT_AFTER_MESSAGES),
                expected,
                "counter {n} at test #{number}"
            );
        };

        filter.reset();

        check(&mut filter, 0, true);
        check(&mut filter, 1, true);
        check(&mut filter, 1, false);
        check(&mut filter, 9, true);
        check(&mut filter, 8, true);
        check(&mut filter, 7, true);
        check(&mut filter, 7, false);
        check(&mut filter, t_lim, true);
        check(&mut filter, t_lim - 1, true);
        check(&mut filter, t_lim - 1, false);
        check(&mut filter, t_lim - 2, true);
        check(&mut filter, 2, true);
        check(&mut filter, 2, false);
        check(&mut filter, t_lim + 16, true);
        check(&mut filter, 3, false);
        check(&mut filter, t_lim + 16, false);
        check(&mut filter, t_lim * 4, true);
        check(&mut filter, t_lim * 4 - (t_lim - 1), true);
        check(&mut filter, 10, false);
        check(&mut filter, t_lim * 4 - t_lim, false);
        check(&mut filter, t_lim * 4 - (t_lim + 1), false);
        check(&mut filter, t_lim * 4 - (t_lim - 2), true);
        check(&mut filter, t_lim * 4 + 1 - t_lim, false);
        check(&mut filter, 0, false);
        check(&mut filter, REJECT_AFTER_MESSAGES, false);
        check(&mut filter, REJECT_AFTER_MESSAGES - 1, true);
        check(&mut filter, REJECT_AFTER_MESSAGES, false);
        check(&mut filter, REJECT_AFTER_MESSAGES - 1, false);
        check(&mut filter, REJECT_AFTER_MESSAGES - 2, true);
        check(&mut filter, REJECT_AFTER_MESSAGES + 1, false);
        check(&mut filter, REJECT_AFTER_MESSAGES + 2, false);
        check(&mut filter, REJECT_AFTER_MESSAGES - 2, false);
        check(&mut filter, REJECT_AFTER_MESSAGES - 3, true);
        check(&mut filter, 0, false);
    }

    #[test]
    fn bulk_test_1_ascending_then_zero() {
        let mut filter = Filter::new();
        filter.reset();
        for i in 1..=WINDOW_SIZE {
            assert!(filter.validate_counter(i, REJECT_AFTER_MESSAGES), "{i}");
        }
        assert!(filter.validate_counter(0, REJECT_AFTER_MESSAGES));
        assert!(!filter.validate_counter(0, REJECT_AFTER_MESSAGES));
    }

    #[test]
    fn bulk_test_3_descending_window() {
        let mut filter = Filter::new();
        filter.reset();
        for i in (1..=WINDOW_SIZE + 1).rev() {
            assert!(filter.validate_counter(i, REJECT_AFTER_MESSAGES), "{i}");
        }
    }

    #[test]
    fn bulk_test_4_behind_window() {
        let mut filter = Filter::new();
        filter.reset();
        for i in (2..=WINDOW_SIZE + 2).rev() {
            assert!(filter.validate_counter(i, REJECT_AFTER_MESSAGES), "{i}");
        }
        assert!(!filter.validate_counter(0, REJECT_AFTER_MESSAGES));
    }

    #[test]
    fn bulk_test_6_wrap_edge() {
        let mut filter = Filter::new();
        filter.reset();
        for i in (1..=WINDOW_SIZE).rev() {
            assert!(filter.validate_counter(i, REJECT_AFTER_MESSAGES), "{i}");
        }
        assert!(filter.validate_counter(0, REJECT_AFTER_MESSAGES));
        assert!(filter.validate_counter(WINDOW_SIZE + 1, REJECT_AFTER_MESSAGES));
    }

    #[test]
    fn zero_value_is_ready_to_use() {
        let mut filter = Filter::new();
        assert!(filter.validate_counter(0, REJECT_AFTER_MESSAGES));
        assert!(!filter.validate_counter(0, REJECT_AFTER_MESSAGES));
        assert!(filter.validate_counter(5, REJECT_AFTER_MESSAGES));
        assert!(filter.validate_counter(4, REJECT_AFTER_MESSAGES));
        assert!(!filter.validate_counter(4, REJECT_AFTER_MESSAGES));
    }

    #[test]
    fn counter_exactly_at_window_edge() {
        let mut filter = Filter::new();
        let high = WINDOW_SIZE + 100;
        assert!(filter.validate_counter(high, REJECT_AFTER_MESSAGES));
        assert!(filter.validate_counter(high - WINDOW_SIZE, REJECT_AFTER_MESSAGES));
        assert!(!filter.validate_counter(high - WINDOW_SIZE - 1, REJECT_AFTER_MESSAGES));
    }

    #[test]
    fn reset_allows_zero_again() {
        let mut filter = Filter::new();
        assert!(filter.validate_counter(0, REJECT_AFTER_MESSAGES));
        assert!(!filter.validate_counter(0, REJECT_AFTER_MESSAGES));
        filter.reset();
        assert!(filter.validate_counter(0, REJECT_AFTER_MESSAGES));
    }

    #[test]
    fn rejection_is_linear_not_bit_set() {
        let mut filter = Filter::new();
        assert!(filter.validate_counter(10, REJECT_AFTER_MESSAGES));
        assert!(!filter.validate_counter(10, REJECT_AFTER_MESSAGES));
        assert!(!filter.validate_counter(10, REJECT_AFTER_MESSAGES));
        assert!(filter.validate_counter(11, REJECT_AFTER_MESSAGES));
    }

    #[test]
    fn limit_is_checked_first() {
        let mut filter = Filter::new();
        assert!(!filter.validate_counter(5, 5));
        assert!(!filter.validate_counter(6, 5));
        assert!(!filter.validate_counter(u64::MAX, u64::MAX));
    }
}
