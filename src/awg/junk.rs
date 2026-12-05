//! AmneziaWG junk packets (`device.JunkPackets`, `noise-protocol.go:632-645`).
//!
//! Junk packets are random-content UDP datagrams prepended to the send buffer
//! of a handshake/packet burst (`send.go:147`). Their purpose is to make the
//! obfuscated traffic look like noise to a DPI observer. Go generates
//! `device.junk.count` buffers, each of a uniformly random size in
//! `[jmin, jmax)`, with fully random content:
//!
//! ```text
//! for range count {
//!     buf := make([]byte, min+fastrandn(max-min))
//!     rand.Read(buf)
//! }
//! ```
//!
//! **RNG parity note (important):** Go draws the *size* from the non-seeded
//! `runtime.fastrandn` but the *content* from `crypto/rand`
//! (`noise-protocol.go:640`). Junk content is transmitted in cleartext, so it
//! must not expose the PRNG stream that also drives H1-H4/trailer obfuscation.
//! Consequently the production path [`junk_packets_random`] keeps the Go size
//! formula via the shared `fastrandn`, but fills content from an independent
//! cryptographic source (`getrandom`). The test-injectable [`junk_packets`]
//! variant uses the supplied [`Rng`] for both size and content to stay
//! deterministic; it is not for production use.
//!
//! **Junk is counted in `tx_bytes`:** Go's `SendBuffers` sums the length of
//! every buffer it sends, junk included (`device.SendBuffers`), so the data
//! path that calls [`junk_packets`] must account for these bytes. This module
//! only *generates* the buffers; T2.5 wires them into the send path and the
//! counter.
//!
//! **No receive-side handling is added.** Junk datagrams arrive at the peer as
//! an unknown message type or as a packet that fails MAC verification, and the
//! existing receive path drops them; there is deliberately no junk parser here.
//!
//! **Bounded, unlike Go (R1).** Upstream `08fe3d33` (#189) rejects
//! `jmin > jmax` at UAPI `set` time, while leaving `jc` and `jmax` as
//! unbounded `uint32`/`uint16`. A UAPI `set` here additionally rejects
//! `jc >` [`MAX_JUNK_COUNT`] and, while junk is on (`jc > 0`),
//! `jmax >` [`MAX_JUNK_SIZE`], with `-EINVAL`
//! ([`AwgParams::validate`](crate::device::device::AwgParams::validate)). Both
//! generators clamp to the same bounds as well, so no parameters can reach an
//! unbounded allocation.
//!
//! [`jmin`]: crate::device::device::AwgParams::jmin
//! [`jmax`]: crate::device::device::AwgParams::jmax

use crate::util::Rng;

/// The largest `jmax` while junk is on: no IPv4 UDP payload is larger
/// (`65535 - 20 - 8 = 65507`).
pub const MAX_JUNK_SIZE: u32 = 65507;

/// The largest `jc`. The AmneziaWG parameter reference allows `1 <= Jc <= 128`
/// (recommending 4-12), and the Amnezia app generates 4-6 (default 3); with
/// [`MAX_JUNK_SIZE`] this bounds the junk of one initiation to ~8 MiB.
pub const MAX_JUNK_COUNT: u32 = 128;

/// `(jc, jmin, jmax)` clamped to [`MAX_JUNK_COUNT`] and [`MAX_JUNK_SIZE`] with
/// `jmin <= jmax`, so `jmax - jmin` cannot wrap. Validation keeps the device's
/// values within these bounds whenever junk is on; this is the generators' own
/// guard. An inverted range gives packets of exactly `jmax` bytes.
fn clamp_params(jc: u32, jmin: u32, jmax: u32) -> (u32, u32, u32) {
    let jmax = jmax.min(MAX_JUNK_SIZE);
    (jc.min(MAX_JUNK_COUNT), jmin.min(jmax), jmax)
}

/// Generates `jc` junk packets using the supplied generator.
///
/// Mirror of Go's `device.JunkPackets` (`noise-protocol.go:632-645`): each
/// packet is a fresh buffer of `jmin + fastrandn(jmax - jmin)` random bytes.
/// When `jmin == jmax`, `fastrandn(0) == 0` and every packet is exactly `jmin`
/// bytes. Parameters outside the UAPI bounds are clamped first (see the module
/// docs) where Go's unchecked 32-bit `max-min` wraps.
///
/// No I/O is performed; T2.5 prepends the returned buffers to the send buffer
/// and counts them in `tx_bytes`.
pub fn junk_packets(jc: u32, jmin: u32, jmax: u32, rng: &mut Rng) -> Vec<Vec<u8>> {
    let (jc, jmin, jmax) = clamp_params(jc, jmin, jmax);
    let span = jmax - jmin;
    let mut bufs = Vec::new();
    for _ in 0..jc {
        let len = (jmin + rng.fastrandn(span)) as usize;
        let mut buf = vec![0u8; len];
        rng.fill_bytes(&mut buf);
        bufs.push(buf);
    }
    bufs
}

/// Production convenience for [`junk_packets`].
///
/// Sizes use the shared thread-local `fastrandn` (matching Go), but content is
/// filled from an independent cryptographic source ([`crate::util::fill_crypto_random`],
/// i.e. `getrandom`) so the cleartext junk bytes never reveal the PRNG stream
/// used for header/trailer obfuscation. See the module-level RNG parity note.
pub fn junk_packets_random(jc: u32, jmin: u32, jmax: u32) -> Vec<Vec<u8>> {
    let (jc, jmin, jmax) = clamp_params(jc, jmin, jmax);
    let span = jmax - jmin;
    let mut bufs = Vec::new();
    for _ in 0..jc {
        let len = (jmin + crate::util::fastrandn(span)) as usize;
        let mut buf = vec![0u8; len];
        crate::util::fill_crypto_random(&mut buf);
        bufs.push(buf);
    }
    bufs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jc_zero_is_empty() {
        let mut rng = Rng::from_seed(1);
        assert!(junk_packets(0, 10, 20, &mut rng).is_empty());
    }

    #[test]
    fn count_equals_jc() {
        let mut rng = Rng::from_seed(2);
        assert_eq!(junk_packets(5, 10, 20, &mut rng).len(), 5);
    }

    #[test]
    fn sizes_within_bounds_and_endpoints_reachable() {
        let (jmin, jmax) = (100u32, 110u32);
        let mut rng = Rng::from_seed(3);
        let bufs = junk_packets(20_000, jmin, jmax, &mut rng);
        let mut seen_min = false;
        let mut seen_max = false;
        for buf in &bufs {
            let len = buf.len() as u32;
            assert!(
                (jmin..jmax).contains(&len),
                "size {len} out of [{jmin}, {jmax})"
            );
            seen_min |= len == jmin;
            seen_max |= len == jmax - 1;
        }
        assert!(seen_min, "jmin endpoint never observed");
        assert!(seen_max, "jmax-1 endpoint never observed");
    }

    #[test]
    fn jmin_equals_jmax_is_exact_size() {
        let mut rng = Rng::from_seed(4);
        let bufs = junk_packets(8, 42, 42, &mut rng);
        assert_eq!(bufs.len(), 8);
        for buf in &bufs {
            assert_eq!(buf.len(), 42);
        }
    }

    #[test]
    fn content_is_random() {
        let mut rng = Rng::from_seed(5);
        let bufs = junk_packets(4, 64, 65, &mut rng);
        assert!(bufs[0].iter().any(|&b| b != 0), "packet was all zero");
        assert_ne!(bufs[0], bufs[1], "two junk packets were identical");
    }

    #[test]
    fn deterministic_under_fixed_seed() {
        let mut a = Rng::from_seed(7);
        let mut b = Rng::from_seed(7);
        assert_eq!(
            junk_packets(6, 32, 48, &mut a),
            junk_packets(6, 32, 48, &mut b)
        );
    }

    #[test]
    fn different_seeds_differ() {
        let mut a = Rng::from_seed(1);
        let mut b = Rng::from_seed(2);
        assert_ne!(
            junk_packets(6, 32, 48, &mut a),
            junk_packets(6, 32, 48, &mut b)
        );
    }

    #[test]
    fn inverted_or_oversized_bounds_are_clamped() {
        // UAPI validation keeps these out of the device (R1); the generator
        // still must not turn them into a wrapped, multi-gigabyte size.
        let mut rng = Rng::from_seed(9);
        let bufs = junk_packets(3, 200, 50, &mut rng);
        assert_eq!(bufs.len(), 3);
        assert!(bufs.iter().all(|buf| buf.len() == 50), "inverted range");

        let bufs = junk_packets(u32::MAX, 0, u32::MAX, &mut rng);
        assert_eq!(bufs.len(), 128);
        assert!(bufs.iter().all(|buf| buf.len() <= MAX_JUNK_SIZE as usize));
    }

    #[test]
    fn production_generator_clamps_too() {
        let bufs = junk_packets_random(u32::MAX, 300, 20);
        assert_eq!(bufs.len(), 128);
        assert!(bufs.iter().all(|buf| buf.len() == 20), "inverted range");

        let bufs = junk_packets_random(1, 0, u32::MAX);
        assert!(bufs[0].len() <= MAX_JUNK_SIZE as usize);
    }

    #[test]
    fn production_convenience_within_bounds() {
        let bufs = junk_packets_random(10, 16, 64);
        assert_eq!(bufs.len(), 10);
        for buf in &bufs {
            assert!((16..64).contains(&(buf.len() as u32)), "len {}", buf.len());
        }
        assert!(
            bufs.iter().any(|buf| buf.iter().any(|&b| b != 0)),
            "crypto content was all zero"
        );
    }
}
