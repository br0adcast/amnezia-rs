//! AmneziaWG header layer: H1-H4 message-type randomization + S1-S4 padding.
//!
//! Ported from the Go reference `device/send.go` and `device/receive.go`:
//!
//! * send initiation — `send.go:149-176`
//! * send response — `send.go:200-231`
//! * send cookie reply — `send.go:258-280`
//! * send transport — `send.go:604-620`
//! * `randomTrailer` — `send.go:548-575`
//! * padding recovery on receive — `receive.go:600-660`
//!
//! The wire layout of every AWG message is `[S pad][message][random trailer]`.
//! `S1`-`S4` are **fixed configured byte counts** (`device.paddings.*`), not
//! random ranges; the message `Type` field is randomized from the `h{1..4}`
//! [`UintRange`]. No I/O or crypto lives here.

use crate::device::device::AwgParams;
use crate::util::{Rng, UintRange};

/// `DefaultUdpWindow` (`constants.go:27`): the trailer window used by the
/// device-level `randomTrailer` (cookie replies), and the initial per-peer
/// `udpWindow`. Re-exported from the peer layer so there is a single source of
/// truth.
pub use crate::device::peer::DEFAULT_UDP_WINDOW;

/// The four WireGuard/AWG message kinds, in the UAPI `h1`-`h4` / `s1`-`s4`
/// order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageKind {
    /// Handshake initiation (`h1`/`s1`, 148-byte message).
    Initiation,
    /// Handshake response (`h2`/`s2`, 92-byte message).
    Response,
    /// Cookie reply (`h3`/`s3`, 64-byte message).
    Cookie,
    /// Transport data / keepalive (`h4`/`s4`).
    Transport,
}

impl MessageKind {
    /// The standard WireGuard `Message*Type` value for this kind. With the
    /// default `h1=1 h2=2 h3=3 h4=4` ranges, [`HeaderConfig::pick_type`]
    /// reproduces exactly these.
    pub const fn standard_type(self) -> u32 {
        match self {
            MessageKind::Initiation => 1,
            MessageKind::Response => 2,
            MessageKind::Cookie => 3,
            MessageKind::Transport => 4,
        }
    }
}

/// Byte windows of a single on-wire AWG packet `[S pad][message][trailer]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireLayout {
    /// `S{kind}`: random pad prepended to the message.
    pub pad_len: usize,
    /// Length of the packed message (fixed size, or header+content+tag for
    /// transport).
    pub message_len: usize,
    /// Random trailing bytes (`randomTrailer`), zero when disabled.
    pub trailer_len: usize,
}

impl WireLayout {
    /// Total wire length: `S + message + trailer`.
    pub const fn total_len(&self) -> usize {
        self.pad_len
            .saturating_add(self.message_len)
            .saturating_add(self.trailer_len)
    }

    /// Offset at which the packed message begins (`S`).
    pub const fn message_offset(&self) -> usize {
        self.pad_len
    }

    /// Offset at which the random trailer begins (`S + message`).
    pub const fn trailer_offset(&self) -> usize {
        self.pad_len.saturating_add(self.message_len)
    }
}

/// Header/padding/trailer configuration over the persistent [`AwgParams`].
///
/// The only non-persistent input is `udp_window`, the current per-peer
/// `peer.udpWindow` (`peer.go:83`, grown on receive, `receive.go:518-520`); it
/// defaults to [`DEFAULT_UDP_WINDOW`] and is only consulted for the initiation,
/// response and transport trailer computations. Cookie replies always use
/// [`DEFAULT_UDP_WINDOW`], exactly like Go's device-level `randomTrailer`.
pub struct HeaderConfig<'a> {
    params: &'a AwgParams,
    udp_window: u32,
}

impl<'a> HeaderConfig<'a> {
    /// A config for a fresh peer (`udp_window = DefaultUdpWindow`).
    pub fn new(params: &'a AwgParams) -> Self {
        HeaderConfig {
            params,
            udp_window: DEFAULT_UDP_WINDOW,
        }
    }

    /// A config for a peer whose `udpWindow` has been observed/grown.
    pub fn with_udp_window(params: &'a AwgParams, udp_window: u32) -> Self {
        HeaderConfig { params, udp_window }
    }

    /// The underlying persistent parameters.
    pub fn params(&self) -> &AwgParams {
        self.params
    }

    /// The current per-peer UDP window.
    pub fn udp_window(&self) -> u32 {
        self.udp_window
    }

    /// Updates the per-peer UDP window (`peer.grow_udp_window` seam).
    pub fn set_udp_window(&mut self, udp_window: u32) {
        self.udp_window = udp_window;
    }

    /// The `H1`-`H4` range for `kind`.
    pub fn header_range(&self, kind: MessageKind) -> UintRange {
        match kind {
            MessageKind::Initiation => self.params.h1,
            MessageKind::Response => self.params.h2,
            MessageKind::Cookie => self.params.h3,
            MessageKind::Transport => self.params.h4,
        }
    }

    /// `device.headers.{kind}.PickOne(rng)`: the randomized message `Type`.
    pub fn pick_type(&self, kind: MessageKind, rng: &mut Rng) -> u32 {
        self.header_range(kind).pick_one(rng)
    }

    /// Production convenience: grab the thread-local OS-seeded generator.
    pub fn pick_type_random(&self, kind: MessageKind) -> u32 {
        self.header_range(kind).pick_one_random()
    }

    /// `S{kind}`: the fixed number of pad bytes prepended to a message.
    pub fn padding_len(&self, kind: MessageKind) -> usize {
        match kind {
            MessageKind::Initiation => self.params.s1 as usize,
            MessageKind::Response => self.params.s2 as usize,
            MessageKind::Cookie => self.params.s3 as usize,
            MessageKind::Transport => self.params.s4 as usize,
        }
    }

    /// Raw `randomTrailer(packetSize)` (`send.go:548-575`).
    ///
    /// `message_len` is the message size used at the call site: the fixed
    /// 148/92/64 bytes for initiation/response/cookie, or
    /// `MESSAGE_TRANSPORT_SIZE + content_len` for transport. The Go
    /// `packetSize` is `S{kind} + message_len`. Returns `-1` when
    /// `random_trailers` is disabled (Go's sentinel, so the transport path can
    /// fall back to `calculatePaddingSize`), `0` when `window < packetSize`,
    /// otherwise a uniform count in `0..window - packetSize`.
    pub fn random_trailer(&self, kind: MessageKind, message_len: usize, rng: &mut Rng) -> i64 {
        match self.trailer_bound(kind, message_len) {
            None => -1,
            Some(bound) => rng.fastrandn(bound) as i64,
        }
    }

    /// Production variant of [`Self::random_trailer`] using the thread-local
    /// OS-seeded generator.
    pub fn random_trailer_random(&self, kind: MessageKind, message_len: usize) -> i64 {
        match self.trailer_bound(kind, message_len) {
            None => -1,
            Some(bound) => crate::util::fastrandn(bound) as i64,
        }
    }

    /// `max(randomTrailer(...), 0)`: the actual trailer length placed on the
    /// wire for handshake and cookie messages (`send.go:150,200,259`).
    pub fn trailer_len(&self, kind: MessageKind, message_len: usize, rng: &mut Rng) -> usize {
        self.random_trailer(kind, message_len, rng).max(0) as usize
    }

    /// Production variant of [`Self::trailer_len`].
    pub fn trailer_len_random(&self, kind: MessageKind, message_len: usize) -> usize {
        self.random_trailer_random(kind, message_len).max(0) as usize
    }

    /// Bounded variant of [`Self::trailer_len`] that caps the trailer so
    /// `S{kind} + message_len + trailer <= max_wire_len` (when `S + message`
    /// already meets or exceeds `max_wire_len`, the trailer is `0`), sampling
    /// uniformly within the capped range rather than clamping post-draw.
    ///
    /// Used for unauthenticated cookie replies so random trailers never
    /// amplify reflection traffic beyond the triggering packet's length while
    /// preserving a uniform length distribution.
    pub fn bounded_trailer_len(
        &self,
        kind: MessageKind,
        message_len: usize,
        max_wire_len: usize,
        rng: &mut Rng,
    ) -> usize {
        match self.bounded_trailer_bound(kind, message_len, max_wire_len) {
            None => 0,
            Some(eff) => rng.fastrandn(eff) as usize,
        }
    }

    /// Production variant of [`Self::bounded_trailer_len`].
    pub fn bounded_trailer_len_random(
        &self,
        kind: MessageKind,
        message_len: usize,
        max_wire_len: usize,
    ) -> usize {
        match self.bounded_trailer_bound(kind, message_len, max_wire_len) {
            None => 0,
            Some(eff) => crate::util::fastrandn(eff) as usize,
        }
    }

    /// Exclusive upper bound for a bounded random trailer, capping the draw
    /// range before sampling so values stay uniformly distributed over
    /// `0..=budget` (or `0..bound` when `bound <= budget + 1`).
    fn bounded_trailer_bound(
        &self,
        kind: MessageKind,
        message_len: usize,
        max_wire_len: usize,
    ) -> Option<u32> {
        let bound = self.trailer_bound(kind, message_len)?;
        let base_len = self.padding_len(kind).saturating_add(message_len);
        let budget = max_wire_len.saturating_sub(base_len);
        let eff = bound.min(u32::try_from(budget.saturating_add(1)).unwrap_or(u32::MAX));
        Some(eff)
    }

    /// The exclusive upper bound for a random trailer, or `None` when
    /// `random_trailers` is disabled. `Some(0)` means "window exhausted".
    fn trailer_bound(&self, kind: MessageKind, message_len: usize) -> Option<u32> {
        if !self.params.random_trailers {
            return None;
        }
        let packet_size = (self.padding_len(kind) as u64).saturating_add(message_len as u64);
        let window = self.window_for(kind) as u64;
        if window < packet_size {
            Some(0)
        } else {
            Some((window - packet_size) as u32)
        }
    }

    /// The trailer window for `kind`: cookie replies use the device-level
    /// `DefaultUdpWindow` (`send.go:548-556`); initiation, response and
    /// transport use the peer's `udpWindow` (`send.go:559-570`).
    fn window_for(&self, kind: MessageKind) -> u32 {
        match kind {
            MessageKind::Cookie => DEFAULT_UDP_WINDOW,
            _ => self.udp_window,
        }
    }

    /// The full byte layout for a message.
    pub fn layout(&self, kind: MessageKind, message_len: usize, trailer_len: usize) -> WireLayout {
        WireLayout {
            pad_len: self.padding_len(kind),
            message_len,
            trailer_len,
        }
    }

    /// `S + message + trailer`.
    pub fn wire_len(&self, kind: MessageKind, message_len: usize, trailer_len: usize) -> usize {
        self.layout(kind, message_len, trailer_len).total_len()
    }

    /// `(message_offset, trailer_offset)`: message starts at `S`, trailer at
    /// `S + message`.
    pub fn file_offsets(&self, kind: MessageKind, message_len: usize) -> (usize, usize) {
        let pad = self.padding_len(kind);
        (pad, pad.saturating_add(message_len))
    }
}

/// Validates the persistent header configuration.
///
/// Thin re-export of the T1.13 [`AwgParams::validate`] rules enforced at set
/// time by `ipcSetDevice.mergeWithDevice` (`uapi.go:824-859`): `H1`-`H4` must
/// not overlap, and every `S1`-`S4` must be at least
/// `HEADER_CIPHER_NONCE_SIZE` when a header-protection key is configured.
pub fn validate_header_config(params: &AwgParams) -> Result<(), String> {
    params.validate()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::HeaderCipherKey;
    use crate::device::device::HEADER_CIPHER_NONCE_SIZE;
    use crate::device::noise::{
        MESSAGE_COOKIE_REPLY_SIZE, MESSAGE_INITIATION_SIZE, MESSAGE_INITIATION_TYPE,
        MESSAGE_RESPONSE_SIZE, MESSAGE_RESPONSE_TYPE, MESSAGE_TRANSPORT_SIZE,
        MESSAGE_TRANSPORT_TYPE,
    };

    const KINDS: [MessageKind; 4] = [
        MessageKind::Initiation,
        MessageKind::Response,
        MessageKind::Cookie,
        MessageKind::Transport,
    ];

    fn awg_params() -> AwgParams {
        let mut p = AwgParams::default();
        p.h1 = UintRange::from_u32(100, 200);
        p.h2 = UintRange::from_u32(300, 400);
        p.h3 = UintRange::from_u32(500, 600);
        p.h4 = UintRange::from_u32(700, 800);
        p.s1 = 32;
        p.s2 = 48;
        p.s3 = 16;
        p.s4 = 64;
        p.random_trailers = true;
        p
    }

    fn fixed_message_len(kind: MessageKind) -> usize {
        match kind {
            MessageKind::Initiation => MESSAGE_INITIATION_SIZE,
            MessageKind::Response => MESSAGE_RESPONSE_SIZE,
            MessageKind::Cookie => MESSAGE_COOKIE_REPLY_SIZE,
            MessageKind::Transport => MESSAGE_TRANSPORT_SIZE,
        }
    }

    fn expected_window(kind: MessageKind, cfg: &HeaderConfig<'_>) -> u32 {
        match kind {
            MessageKind::Cookie => DEFAULT_UDP_WINDOW,
            _ => cfg.udp_window(),
        }
    }

    /// The Go `randomTrailer` body, re-derived independently from the config
    /// under test.
    fn go_random_trailer(window: u32, packet_size: usize, rng: &mut Rng) -> i64 {
        if (window as usize) < packet_size {
            0
        } else {
            rng.fastrandn(window - packet_size as u32) as i64
        }
    }

    #[test]
    fn padding_len_per_kind() {
        let p = awg_params();
        let cfg = HeaderConfig::new(&p);
        assert_eq!(cfg.padding_len(MessageKind::Initiation), 32);
        assert_eq!(cfg.padding_len(MessageKind::Response), 48);
        assert_eq!(cfg.padding_len(MessageKind::Cookie), 16);
        assert_eq!(cfg.padding_len(MessageKind::Transport), 64);
    }

    #[test]
    fn pick_type_single_value_is_constant() {
        let p = AwgParams::default();
        let cfg = HeaderConfig::new(&p);
        let mut rng = Rng::from_seed(1);
        assert_eq!(cfg.pick_type(MessageKind::Initiation, &mut rng), 1);
        assert_eq!(cfg.pick_type(MessageKind::Response, &mut rng), 2);
        assert_eq!(cfg.pick_type(MessageKind::Cookie, &mut rng), 3);
        assert_eq!(cfg.pick_type(MessageKind::Transport, &mut rng), 4);
    }

    #[test]
    fn pick_type_within_range_and_matches_uintrange() {
        let p = awg_params();
        let cfg = HeaderConfig::new(&p);
        let mut got_rng = Rng::from_seed(42);
        let mut want_rng = Rng::from_seed(42);
        for kind in KINDS {
            for _ in 0..64 {
                let got = cfg.pick_type(kind, &mut got_rng);
                let want = cfg.header_range(kind).pick_one(&mut want_rng);
                assert_eq!(got, want);
                assert!(cfg.header_range(kind).contains(got));
            }
        }
    }

    #[test]
    fn wire_len_and_file_offsets() {
        let p = awg_params();
        let cfg = HeaderConfig::new(&p);
        let msg = MESSAGE_INITIATION_SIZE;
        assert_eq!(
            cfg.file_offsets(MessageKind::Initiation, msg),
            (32, 32 + msg)
        );
        assert_eq!(
            cfg.wire_len(MessageKind::Initiation, msg, 10),
            32 + msg + 10
        );

        let layout = cfg.layout(MessageKind::Cookie, MESSAGE_COOKIE_REPLY_SIZE, 7);
        assert_eq!(layout.message_offset(), 16);
        assert_eq!(layout.trailer_offset(), 16 + MESSAGE_COOKIE_REPLY_SIZE);
        assert_eq!(layout.total_len(), 16 + MESSAGE_COOKIE_REPLY_SIZE + 7);
    }

    #[test]
    fn trailer_len_disabled_is_zero_and_raw_is_negative_one() {
        let p = AwgParams::default();
        assert!(!p.random_trailers);
        let cfg = HeaderConfig::new(&p);
        let mut rng = Rng::from_seed(7);
        for kind in KINDS {
            let len = fixed_message_len(kind);
            assert_eq!(cfg.random_trailer(kind, len, &mut rng), -1);
            assert_eq!(cfg.trailer_len(kind, len, &mut rng), 0);
        }
    }

    #[test]
    fn trailer_len_matches_go_formula_when_enabled() {
        let p = awg_params();
        let cfg = HeaderConfig::new(&p);
        let mut got_rng = Rng::from_seed(99);
        let mut want_rng = Rng::from_seed(99);
        for kind in KINDS {
            let msg = fixed_message_len(kind);
            let packet_size = cfg.padding_len(kind) + msg;
            let window = expected_window(kind, &cfg);
            let got = cfg.random_trailer(kind, msg, &mut got_rng);
            let want = go_random_trailer(window, packet_size, &mut want_rng);
            assert_eq!(got, want, "kind {kind:?}");
            assert!(got >= 0, "kind {kind:?}");
            assert!(got < (window as i64 - packet_size as i64), "kind {kind:?}");
        }
    }

    #[test]
    fn trailer_len_zero_when_packet_exceeds_window() {
        // Peer window pinned below `S4 + transport size`, but cookie replies
        // still use `DefaultUdpWindow`.
        let p = awg_params();
        let cfg = HeaderConfig::with_udp_window(&p, 10);
        let mut rng = Rng::from_seed(5);
        assert_eq!(
            cfg.random_trailer(MessageKind::Transport, MESSAGE_TRANSPORT_SIZE, &mut rng),
            0
        );

        let mut got_rng = Rng::from_seed(5);
        let mut want_rng = Rng::from_seed(5);
        let cookie_packet = cfg.padding_len(MessageKind::Cookie) + MESSAGE_COOKIE_REPLY_SIZE;
        assert_eq!(
            cfg.random_trailer(MessageKind::Cookie, MESSAGE_COOKIE_REPLY_SIZE, &mut got_rng),
            go_random_trailer(DEFAULT_UDP_WINDOW, cookie_packet, &mut want_rng)
        );
    }

    #[test]
    fn set_udp_window_changes_peer_kinds_only() {
        let p = awg_params();
        let mut cfg = HeaderConfig::new(&p);
        assert_eq!(cfg.udp_window(), DEFAULT_UDP_WINDOW);
        cfg.set_udp_window(1000);
        assert_eq!(cfg.udp_window(), 1000);
        assert_eq!(
            expected_window(MessageKind::Cookie, &cfg),
            DEFAULT_UDP_WINDOW
        );
        assert_eq!(expected_window(MessageKind::Transport, &cfg), 1000);
    }

    #[test]
    fn full_wire_layout_places_message_at_s() {
        let mut p = AwgParams::default();
        p.s1 = 16;
        let cfg = HeaderConfig::new(&p);

        let pad = [0xEEu8; 16];
        let message = [0xABu8; MESSAGE_INITIATION_SIZE];
        let trailer = [0xCDu8; 4];
        let mut buf =
            vec![0u8; cfg.wire_len(MessageKind::Initiation, message.len(), trailer.len())];
        let (m_off, t_off) = cfg.file_offsets(MessageKind::Initiation, message.len());
        buf[..m_off].copy_from_slice(&pad);
        buf[m_off..m_off + message.len()].copy_from_slice(&message);
        buf[t_off..].copy_from_slice(&trailer);

        assert_eq!(m_off, 16);
        assert_eq!(t_off, 16 + MESSAGE_INITIATION_SIZE);
        assert_eq!(&buf[..m_off], &pad[..]);
        assert_eq!(&buf[m_off..t_off], &message[..]);
        assert_eq!(&buf[t_off..], &trailer[..]);
    }

    #[test]
    fn standard_config_is_plain_wireguard_layout() {
        let p = AwgParams::default();
        let cfg = HeaderConfig::new(&p);
        let mut rng = Rng::from_seed(3);
        let kinds_types = [
            (MessageKind::Initiation, MESSAGE_INITIATION_TYPE),
            (MessageKind::Response, MESSAGE_RESPONSE_TYPE),
            (MessageKind::Cookie, 3),
            (MessageKind::Transport, MESSAGE_TRANSPORT_TYPE),
        ];
        for (kind, expected_type) in kinds_types {
            assert_eq!(cfg.padding_len(kind), 0);
            assert_eq!(cfg.pick_type(kind, &mut rng), expected_type);
            assert_eq!(cfg.trailer_len(kind, fixed_message_len(kind), &mut rng), 0);
            assert_eq!(
                cfg.wire_len(kind, fixed_message_len(kind), 0),
                fixed_message_len(kind)
            );
            assert_eq!(
                cfg.file_offsets(kind, fixed_message_len(kind)),
                (0, fixed_message_len(kind))
            );
        }
    }

    #[test]
    fn validate_header_config_rules() {
        assert!(validate_header_config(&AwgParams::default()).is_ok());

        let mut overlap = AwgParams::default();
        overlap.h2 = UintRange::from_u32(1, 1);
        assert!(validate_header_config(&overlap).is_err());

        let mut hp = AwgParams::default();
        hp.s1 = HEADER_CIPHER_NONCE_SIZE;
        assert!(
            validate_header_config(&hp).is_ok(),
            "S1=12 with no HP key is fine"
        );
        hp.header_protection_key = HeaderCipherKey::from_bytes([1u8; 32]);
        hp.s1 = HEADER_CIPHER_NONCE_SIZE - 1;
        assert!(validate_header_config(&hp).is_err());
        hp.s1 = HEADER_CIPHER_NONCE_SIZE;
        hp.s2 = HEADER_CIPHER_NONCE_SIZE;
        hp.s3 = HEADER_CIPHER_NONCE_SIZE;
        hp.s4 = HEADER_CIPHER_NONCE_SIZE;
        assert!(validate_header_config(&hp).is_ok());
    }

    #[test]
    fn bounded_trailer_len_caps_cookie_replies_to_triggering_length() {
        let mut p = awg_params();
        p.s3 = 16;
        p.random_trailers = true;
        let cfg = HeaderConfig::new(&p);
        let mut rng = Rng::from_seed(123);

        // Triggering packet is a 108-byte padded response (`S2=16 + 92`);
        // cookie base is `16 + 64 = 80`, so budget is `28` (`0..=28` uniform).
        const SAMPLES: usize = 1000;
        let mut sum = 0usize;
        let mut max_seen = 0usize;
        let mut at_cap = 0usize;
        for _ in 0..SAMPLES {
            let trailer = cfg.bounded_trailer_len(
                MessageKind::Cookie,
                MESSAGE_COOKIE_REPLY_SIZE,
                108,
                &mut rng,
            );
            assert!(
                16 + MESSAGE_COOKIE_REPLY_SIZE + trailer <= 108,
                "cookie reply wire length exceeded triggering packet length"
            );
            sum += trailer;
            max_seen = max_seen.max(trailer);
            if trailer == 28 {
                at_cap += 1;
            }
        }
        let mean = sum as f64 / SAMPLES as f64;
        assert!(
            (11.0..=17.0).contains(&mean),
            "bounded trailer mean {mean:.2} should be near 14.0 (uniform over 0..=28)"
        );
        assert!(max_seen <= 28);
        assert!(
            at_cap < SAMPLES / 5,
            "too many samples ({at_cap}/{SAMPLES}) piled at cap 28 — clamping post-draw?"
        );

        // Production thread-local variant must also sample uniformly in 0..=28.
        let mut sum_rand = 0usize;
        let mut at_cap_rand = 0usize;
        for _ in 0..SAMPLES {
            let trailer =
                cfg.bounded_trailer_len_random(MessageKind::Cookie, MESSAGE_COOKIE_REPLY_SIZE, 108);
            assert!(trailer <= 28);
            sum_rand += trailer;
            if trailer == 28 {
                at_cap_rand += 1;
            }
        }
        let mean_rand = sum_rand as f64 / SAMPLES as f64;
        assert!(
            (10.0..=18.0).contains(&mean_rand),
            "bounded_trailer_len_random mean {mean_rand:.2} should be near 14.0"
        );
        assert!(
            at_cap_rand < SAMPLES / 5,
            "bounded_trailer_len_random piled {at_cap_rand}/{SAMPLES} samples at cap 28"
        );

        // When S3 + 64 already equals or exceeds triggering_len, trailer must be 0.
        assert_eq!(
            cfg.bounded_trailer_len(MessageKind::Cookie, MESSAGE_COOKIE_REPLY_SIZE, 80, &mut rng),
            0
        );
        assert_eq!(
            cfg.bounded_trailer_len(MessageKind::Cookie, MESSAGE_COOKIE_REPLY_SIZE, 64, &mut rng),
            0
        );

        // When random_trailers is disabled, bounded trailer is always 0.
        let mut disabled = awg_params();
        disabled.s3 = 16;
        disabled.random_trailers = false;
        assert_eq!(
            HeaderConfig::new(&disabled).bounded_trailer_len(
                MessageKind::Cookie,
                MESSAGE_COOKIE_REPLY_SIZE,
                108,
                &mut rng,
            ),
            0
        );
    }

    #[test]
    fn independent_pinned_test_vectors() {
        let p = awg_params();
        let cfg = HeaderConfig::new(&p);

        // Pinned `pick_type` sequence for `Rng::from_seed(42)`.
        let mut rng_types = Rng::from_seed(42);
        let expected_types = [
            (MessageKind::Initiation, 127u32),
            (MessageKind::Response, 334u32),
            (MessageKind::Cookie, 504u32),
            (MessageKind::Transport, 705u32),
        ];
        for (kind, expected) in expected_types {
            assert_eq!(cfg.pick_type(kind, &mut rng_types), expected, "{kind:?}");
        }

        // Pinned `random_trailer`, `trailer_len`, `file_offsets`, `wire_len`,
        // and `WireLayout` offsets for `Rng::from_seed(99)`.
        let mut rng_99 = Rng::from_seed(99);
        let pinned_99 = [
            (
                MessageKind::Initiation,
                148usize,
                32usize,
                180usize,
                211usize,
                391usize,
            ),
            (
                MessageKind::Response,
                92usize,
                48usize,
                140usize,
                239usize,
                379usize,
            ),
            (
                MessageKind::Cookie,
                64usize,
                16usize,
                80usize,
                62usize,
                142usize,
            ),
            (
                MessageKind::Transport,
                32usize,
                64usize,
                96usize,
                199usize,
                295usize,
            ),
        ];
        for (kind, msg_len, exp_msg_off, exp_tr_off, exp_trailer, exp_wire) in pinned_99 {
            let got_raw = cfg.random_trailer(kind, msg_len, &mut rng_99);
            assert_eq!(got_raw, exp_trailer as i64, "raw trailer {kind:?}");
            let trailer = got_raw as usize;
            assert_eq!(
                cfg.file_offsets(kind, msg_len),
                (exp_msg_off, exp_tr_off),
                "file_offsets {kind:?}"
            );
            assert_eq!(
                cfg.wire_len(kind, msg_len, trailer),
                exp_wire,
                "wire_len {kind:?}"
            );
            let layout = cfg.layout(kind, msg_len, trailer);
            assert_eq!(layout.pad_len, exp_msg_off);
            assert_eq!(layout.message_len, msg_len);
            assert_eq!(layout.trailer_len, exp_trailer);
            assert_eq!(layout.message_offset(), exp_msg_off);
            assert_eq!(layout.trailer_offset(), exp_tr_off);
            assert_eq!(layout.total_len(), exp_wire);
        }

        // Pinned `trailer_len` sequence for `Rng::from_seed(42)`.
        let mut rng_42 = Rng::from_seed(42);
        let pinned_42 = [
            (MessageKind::Initiation, MESSAGE_INITIATION_SIZE, 85usize),
            (MessageKind::Response, MESSAGE_RESPONSE_SIZE, 122usize),
            (MessageKind::Cookie, MESSAGE_COOKIE_REPLY_SIZE, 19usize),
            (MessageKind::Transport, MESSAGE_TRANSPORT_SIZE, 20usize),
        ];
        for (kind, msg_len, exp_trailer) in pinned_42 {
            assert_eq!(
                cfg.trailer_len(kind, msg_len, &mut rng_42),
                exp_trailer,
                "seed 42 trailer_len {kind:?}"
            );
        }

        // Pinned `bounded_trailer_len` for Cookie with max_wire_len=108 under seed 42.
        let mut rng_bounded = Rng::from_seed(42);
        assert_eq!(
            cfg.bounded_trailer_len(
                MessageKind::Cookie,
                MESSAGE_COOKIE_REPLY_SIZE,
                108,
                &mut rng_bounded,
            ),
            7
        );
    }
}
