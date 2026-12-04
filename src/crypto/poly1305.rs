//! Poly1305 (RFC 8439 section 2.5), after Go's generic implementation in
//! `golang.org/x/crypto/internal/poly1305/sum_generic.go` (Copyright 2018 The
//! Go Authors, BSD-style license): the accumulator in three saturated 64-bit
//! limbs, products 64 by 64 into 128 bits.
//!
//! The `poly1305` crate's AVX2 backend calls its helpers out of line unless the
//! whole program is built for AVX2, and it redoes its key set-up for every
//! packet. Plain 64-bit arithmetic needs no special build: it compiles to
//! `mul`/`adc` on x86-64 and `mul`/`umulh` on AArch64, which is also what Go
//! runs everywhere but on amd64. Nothing here branches on secret data.

/// Bytes per block, and per tag.
pub(super) const BLOCK: usize = 16;

/// The clamping of `r` (RFC 8439 section 2.5.1) as two little-endian words.
/// It clears the top four bits of each, which keeps every product below
/// inside the width it is given.
const R_MASK: [u64; 2] = [0x0FFF_FFFC_0FFF_FFFF, 0x0FFF_FFFC_0FFF_FFFC];

/// 2¹³⁰ − 5 in three little-endian limbs.
const P: [u64; 3] = [0xFFFF_FFFF_FFFF_FFFB, 0xFFFF_FFFF_FFFF_FFFF, 0x3];

/// One Poly1305 computation: a one-time key and the message fed so far.
pub(super) struct Poly1305 {
    /// The accumulator, `h[0] + h[1]·2⁶⁴ + h[2]·2¹²⁸`, only partially reduced:
    /// below 2·(2¹³⁰ − 5) between blocks.
    h: [u64; 3],
    r: [u64; 2],
    s: [u64; 2],
    /// The start of a block that an `update` left unfinished.
    partial: [u8; BLOCK],
    partial_len: usize,
}

impl Drop for Poly1305 {
    fn drop(&mut self) {
        crate::util::volatile_zero_bytes_of(&mut self.h);
        crate::util::volatile_zero_bytes_of(&mut self.r);
        crate::util::volatile_zero_bytes_of(&mut self.s);
        crate::util::volatile_zero(&mut self.partial);
        self.partial_len = 0;
    }
}

impl Poly1305 {
    /// Starts a computation under the 32-byte one-time key `r || s`.
    pub(super) fn new(key: &[u8; 32]) -> Poly1305 {
        Poly1305 {
            h: [0; 3],
            r: [word(&key[0..8]) & R_MASK[0], word(&key[8..16]) & R_MASK[1]],
            s: [word(&key[16..24]), word(&key[24..32])],
            partial: [0; BLOCK],
            partial_len: 0,
        }
    }

    /// Feeds the next part of the message. However a message is split into
    /// parts, the tag comes out the same. The AEAD construction feeds whole
    /// blocks only ([`Poly1305::update_padded`]); this serves the comparisons
    /// with reference tags over arbitrary messages.
    #[cfg(test)]
    pub(super) fn update(&mut self, mut data: &[u8]) {
        if self.partial_len > 0 {
            let take = data.len().min(BLOCK - self.partial_len);
            self.partial[self.partial_len..self.partial_len + take].copy_from_slice(&data[..take]);
            self.partial_len += take;
            data = &data[take..];
            if self.partial_len < BLOCK {
                return;
            }
            let block = self.partial;
            self.absorb(&block, 1);
            self.partial_len = 0;
        }
        let whole = data.len() - data.len() % BLOCK;
        self.absorb(&data[..whole], 1);
        let rest = &data[whole..];
        self.partial[..rest.len()].copy_from_slice(rest);
        self.partial_len = rest.len();
    }

    /// Feeds `data` and then zeros up to a whole block: how the AEAD
    /// construction feeds each of its parts (RFC 8439 section 2.8). Only
    /// between whole blocks, which is where that construction always is.
    pub(super) fn update_padded(&mut self, data: &[u8]) {
        debug_assert_eq!(self.partial_len, 0, "padding in the middle of a block");
        let whole = data.len() - data.len() % BLOCK;
        self.absorb(&data[..whole], 1);
        let rest = &data[whole..];
        if !rest.is_empty() {
            let mut block = crate::util::ZeroizeGuard::new([0u8; BLOCK]);
            block[..rest.len()].copy_from_slice(rest);
            self.absorb(&*block, 1);
        }
    }

    /// The tag (`Sum` and `finalize` in Go).
    pub(super) fn finalize(mut self) -> [u8; BLOCK] {
        if self.partial_len > 0 {
            // A short last block ends in a one byte instead of the 2¹²⁸ bit a
            // whole block gets, so trailing zeros of the message still count.
            let mut block = crate::util::ZeroizeGuard::new([0u8; BLOCK]);
            block[..self.partial_len].copy_from_slice(&self.partial[..self.partial_len]);
            block[self.partial_len] = 1;
            self.absorb(&*block, 0);
        }
        let [h0, h1, h2] = self.h;

        // h < 2·(2¹³⁰ − 5), so one subtraction of p, kept only where it does
        // not go below zero, finishes the reduction. The choice is a mask.
        let (g0, borrow) = sbb(h0, P[0], 0);
        let (g1, borrow) = sbb(h1, P[1], borrow);
        let (_, borrow) = sbb(h2, P[2], borrow);
        // All ones when the subtraction went below zero, that is when h < p.
        let keep = borrow.wrapping_neg();
        let h0 = (h0 & keep) | (g0 & !keep);
        let h1 = (h1 & keep) | (g1 & !keep);

        // tag = h + s mod 2¹²⁸.
        let (t0, carry) = adc(h0, self.s[0], 0);
        let (t1, _) = adc(h1, self.s[1], carry);
        let mut tag = [0u8; BLOCK];
        tag[..8].copy_from_slice(&t0.to_le_bytes());
        tag[8..].copy_from_slice(&t1.to_le_bytes());
        tag
    }

    /// Absorbs the 16-byte blocks of `data` (`updateGeneric`): for each block
    /// read as a little-endian number m, h = (h + m + top·2¹²⁸)·r, partially
    /// reduced modulo 2¹³⁰ − 5. `top` is 1 for a whole block of the message
    /// and 0 for the short last one, which carries its own end marker.
    #[inline(always)]
    fn absorb(&mut self, data: &[u8], top: u64) {
        let [mut h0, mut h1, mut h2] = self.h;
        let [r0, r1] = self.r;
        for block in data.as_chunks::<BLOCK>().0 {
            let (a0, carry) = adc(h0, word(&block[..8]), 0);
            let (a1, carry) = adc(h1, word(&block[8..]), carry);
            let a2 = h2 + carry + top;

            // Three limbs times two, summed column by column in 128 bits. The
            // cleared top bits of r keep each sum inside 128 bits, and a2 is at
            // most 7, which keeps a2·r inside 64: there is no fifth limb.
            let m0 = mul(a0, r0);
            let m1 = mul(a1, r0) + mul(a0, r1);
            let m2 = mul(a2, r0) + mul(a1, r1);
            let m3 = mul(a2, r1);
            let t0 = m0 as u64;
            let (t1, carry) = adc(m1 as u64, (m0 >> 64) as u64, 0);
            let (t2, carry) = adc(m2 as u64, (m1 >> 64) as u64, carry);
            let (t3, _) = adc(m3 as u64, (m2 >> 64) as u64, carry);

            // Everything from 2¹³⁰ up, c, folds back as 5·c, since 2¹³⁰ is 5
            // modulo 2¹³⁰ − 5. Cut at 2¹³⁰, it already stands as 4·c in
            // (t2 & !3, t3): add that, then the same shifted down by two.
            let (c0, c1) = (t2 & !3, t3);
            let (b0, carry) = adc(t0, c0, 0);
            let (b1, carry) = adc(t1, c1, carry);
            let b2 = (t2 & 3) + carry;
            let (c0, c1) = ((c0 >> 2) | (c1 << 62), c1 >> 2);
            let (d0, carry) = adc(b0, c0, 0);
            let (d1, carry) = adc(b1, c1, carry);
            // At most 3 + 1 + 1 = 5 here, so h stays below 6·2¹²⁸.
            (h0, h1, h2) = (d0, d1, b2 + carry);
        }
        self.h = [h0, h1, h2];
    }
}

/// A little-endian 64-bit word from eight bytes.
#[inline(always)]
fn word(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes.try_into().expect("eight bytes"))
}

/// `a + b + carry`: the low word and the carry out.
#[inline(always)]
fn adc(a: u64, b: u64, carry: u64) -> (u64, u64) {
    let sum = a as u128 + b as u128 + carry as u128;
    (sum as u64, (sum >> 64) as u64)
}

/// `a − b − borrow`: the low word and the borrow out.
#[inline(always)]
fn sbb(a: u64, b: u64, borrow: u64) -> (u64, u64) {
    let (difference, under) = a.overflowing_sub(b);
    let (difference, under_again) = difference.overflowing_sub(borrow);
    (difference, (under | under_again) as u64)
}

/// The full 128-bit product.
#[inline(always)]
fn mul(a: u64, b: u64) -> u128 {
    a as u128 * b as u128
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect()
    }

    fn tag_of(key: &[u8], message: &[u8]) -> Vec<u8> {
        let mut mac = Poly1305::new(key.try_into().unwrap());
        mac.update(message);
        mac.finalize().to_vec()
    }

    /// Fills `out` from a SplitMix64 stream.
    fn fill(state: &mut u64, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let word = crate::util::splitmix64(state).to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
    }

    /// RFC 8439 section 2.5.2.
    #[test]
    fn matches_the_rfc_example() {
        let key = hex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
        assert_eq!(
            tag_of(&key, b"Cryptographic Forum Research Group"),
            hex("a8061dc1305136c6c22b8baf0c0127a9")
        );
    }

    /// The edge cases around 2¹³⁰ − 5 from Go's `vectors_test.go`.
    #[test]
    fn reduces_like_go_at_the_edges() {
        // https://go-review.googlesource.com/#/c/30101/
        assert_eq!(
            tag_of(
                &hex("3b3a29e93b213a5c5c3b3b053a3a8c0d00000000000000000000000000000000"),
                &hex("81d8b2e46a25213b58fee4213a2a28e921c12a9632516d3b73272727becf2129"),
            ),
            hex("6dc18b8c344cd79927118bbe84b7f314")
        );

        // r = 1, s = 0; `times` blocks of `block`, then twice as many zero
        // blocks: the tag is times·block reduced modulo 2¹³⁰ − 5.
        let key = hex("0100000000000000000000000000000000000000000000000000000000000000");
        let cases = [
            (
                "ffffffffffffffffffffffffffffffff",
                1,
                "04000000000000000000000000000000",
            ),
            (
                "faffffffffffffffffffffffffffffff",
                1,
                "faffffffffffffffffffffffffffffff",
            ),
            (
                "fbffffffffffffffffffffffffffffff",
                1,
                "00000000000000000000000000000000",
            ),
            (
                "faffffffffffffffffffffffffffffff",
                2,
                "f9ffffffffffffffffffffffffffffff",
            ),
            (
                "fbffffffffffffffffffffffffffffff",
                2,
                "00000000000000000000000000000000",
            ),
            (
                "faffffffffffffffffffffffffffffff",
                3,
                "f8ffffffffffffffffffffffffffffff",
            ),
            (
                "fbffffffffffffffffffffffffffffff",
                3,
                "00000000000000000000000000000000",
            ),
            (
                "faffffffffffffffffffffffffffffff",
                4,
                "f7ffffffffffffffffffffffffffffff",
            ),
            (
                "fbffffffffffffffffffffffffffffff",
                4,
                "00000000000000000000000000000000",
            ),
            (
                "faffffffffffffffffffffffffffffff",
                8,
                "f3ffffffffffffffffffffffffffffff",
            ),
        ];
        for (block, times, tag) in cases {
            let mut message = hex(block).repeat(times);
            message.resize(message.len() + 2 * times * BLOCK, 0);
            assert_eq!(tag_of(&key, &message), hex(tag), "{times} x {block}");
        }
    }

    /// Agrees with the `poly1305` crate on random keys and messages of every
    /// length up to past a packet, fed whole and in uneven parts, and on the
    /// all-ones key and message that carry everywhere.
    #[test]
    fn matches_the_crate() {
        // The leading `::` names the crate, not this module.
        use ::poly1305::universal_hash::KeyInit;

        let mut state = 0x706f_6c79_u64;
        for len in (0..=300).chain([1419, 1420, 1421, 4096]) {
            for round in 0..4 {
                let mut key = [0u8; 32];
                let mut message = vec![0u8; len];
                if round == 3 {
                    key = [0xff; 32];
                    message.fill(0xff);
                } else {
                    fill(&mut state, &mut key);
                    fill(&mut state, &mut message);
                }
                let expected = ::poly1305::Poly1305::new(&::poly1305::Key::from(key))
                    .compute_unpadded(&message);

                assert_eq!(tag_of(&key, &message)[..], expected[..], "length {len}");

                let mut parts = Poly1305::new(&key);
                for part in message.chunks(1 + (len + round) % 23) {
                    parts.update(part);
                }
                assert_eq!(parts.finalize()[..], expected[..], "length {len} in parts");
            }
        }
    }

    /// Padding a part to a whole block equals feeding the zeros explicitly.
    #[test]
    fn padded_parts_equal_explicit_zeros() {
        let key = [7u8; 32];
        for len in 0..=48usize {
            let data: Vec<u8> = (0..len as u8).collect();
            let mut padded = Poly1305::new(&key);
            padded.update_padded(&data);
            padded.update_padded(b"tail");

            let mut explicit = Poly1305::new(&key);
            let mut zeros = data.clone();
            zeros.resize(len.div_ceil(BLOCK) * BLOCK, 0);
            explicit.update(&zeros);
            let mut tail = b"tail".to_vec();
            tail.resize(BLOCK, 0);
            explicit.update(&tail);

            assert_eq!(padded.finalize(), explicit.finalize(), "length {len}");
        }
    }
}
