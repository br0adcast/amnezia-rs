//! AmneziaWG obfuscation chain (`<tag args>...`), ported from the Go reference
//! `device/obf.go` plus the eight per-tag implementations:
//!
//! * `obf.go` — `obfBuilders`, `newObfChain` grammar/parse, `Obfuscate`,
//!   `Deobfuscate`, `ObfuscatedLen`, `DeobfuscatedLen`.
//! * `obf_bytes.go` (`b`), `obf_timestamp.go` (`t`), `obf_rand.go` (`r`),
//!   `obf_randchars.go` (`rc`), `obf_randdigits.go` (`rd`), `obf_data.go`
//!   (`d`), `obf_datasize.go` (`dz`), `obf_datastring.go` (`ds`).
//!
//! A spec is a sequence of `<tag args>` groups; text outside them is ignored. A
//! spec with no groups yields `None` (Go's `nil` chain, i.e. no obfuscation).
//! The chain wraps an I1-I5 packet: each obf writes
//! [`Obf::obfuscated_len`]`(len(src))` bytes sequentially into `dst`, and every
//! obf is applied to the *same original* `src` (Go passes the full buffer to
//! every `Obfuscate` call).
//!
//! **RNG parity:** Go's `r`/`rc`/`rd` read `crypto/rand`, so exact bytes are
//! intentionally not reproducible. [`ObfChain::parse_seeded`] injects a seeded
//! [`Rng`] for deterministic tests; [`ObfChain::parse`] uses the OS CSPRNG for
//! production. `t` reads `time.Now()` in production and takes an injected
//! timestamp in [`ObfChain::parse_seeded`].
//!
//! **Safety deviation:** Go slices `src`/`dst` directly and panics on a short
//! buffer. [`ObfChain::deobfuscate`] instead returns `false` on any
//! out-of-range offset, so a malformed inbound packet cannot crash the process.
//! Length arithmetic and byte layouts are otherwise exact.
//!
//! **Bounded lengths (R2), unlike Go:** `<r>`/`<rc>`/`<rd>`/`<dz>` take a
//! length in `0..=`[`MAX_OBF_LEN`], and a chain may add at most
//! [`MAX_OBF_LEN`] bytes of its own (`obfuscated_len(0)`). Go accepts a
//! negative or huge length, then crashes on it or allocates that much at every
//! initiation.

use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::util::base64_raw_encode;
use crate::util::{fill_crypto_random, hex_decode, Rng};

/// `chars52` (`obf_randchars.go:9`): the alphabet for `rc`.
const CHARS52: &[u8; 52] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
/// `digits10` (`obf_randdigits.go:9`): the alphabet for `rd`.
const DIGITS10: &[u8; 10] = b"0123456789";

/// Parsing/building error for an obfuscation spec.
///
/// Mirrors Go's `errors.Join` of the per-tag errors: a single error prints as
/// itself, several are joined with newlines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObfChainError {
    messages: Vec<String>,
}

impl ObfChainError {
    /// The individual messages, in spec order.
    pub fn messages(&self) -> &[String] {
        &self.messages
    }
}

impl fmt::Display for ObfChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.messages.join("\n"))
    }
}

impl std::error::Error for ObfChainError {}

/// Randomness source backing `r`/`rc`/`rd`.
///
/// A seeded variant is shared by every random obf in a chain so that
/// [`ObfChain::parse_seeded`] consumes one deterministic stream in spec order.
#[derive(Clone)]
enum RandomSource {
    /// `crypto/rand` (Go's `rand.Read`): production.
    Crypto,
    /// An injected, seeded generator (tests).
    ///
    /// Shared behind a mutex rather than a `RefCell` so a chain can cross
    /// thread boundaries; the seeded variant only ever runs in tests, so the
    /// lock costs nothing on the data path.
    Seeded(Arc<Mutex<Rng>>),
}

impl RandomSource {
    #[inline]
    fn fill(&self, buf: &mut [u8]) {
        match self {
            RandomSource::Crypto => fill_crypto_random(buf),
            RandomSource::Seeded(rng) => rng
                .lock()
                .expect("the seeded RNG mutex is never poisoned: `fill_bytes` cannot panic")
                .fill_bytes(buf),
        }
    }
}

struct ObfChainInner {
    spec: String,
    obfs: Box<[Box<dyn Obf>]>,
    /// Number of dynamic payload tags (`<d>`, `<ds>`) in `obfs`.
    dynamic_tags: usize,
}

/// A parsed obfuscation chain, reference-counted so [`Clone`] is `O(1)`.
#[derive(Clone)]
pub struct ObfChain {
    inner: Arc<ObfChainInner>,
}

impl fmt::Debug for ObfChain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObfChain")
            .field("spec", &self.inner.spec)
            .field("obfs", &self.inner.obfs.len())
            .finish()
    }
}

impl ObfChain {
    /// Parses `spec` with production randomness (`crypto/rand`, wall clock).
    pub fn parse(spec: &str) -> Result<Option<ObfChain>, ObfChainError> {
        parse_inner(spec, &RandomSource::Crypto, None)
    }

    /// Parses `spec` with an injected RNG seed and timestamp (tests).
    ///
    /// Every random obf shares one [`Rng`] seeded from `seed`, and `t` embeds
    /// `now` (Unix seconds) instead of the wall clock.
    pub fn parse_seeded(
        spec: &str,
        seed: u64,
        now: u32,
    ) -> Result<Option<ObfChain>, ObfChainError> {
        let rng = Arc::new(Mutex::new(Rng::from_seed(seed)));
        parse_inner(spec, &RandomSource::Seeded(rng), Some(now))
    }

    /// The original spec string (Go's `obfChain.Spec`).
    pub fn spec(&self) -> &str {
        &self.inner.spec
    }

    /// Applies every obf to the same `src`, writing sequentially into `dst`.
    ///
    /// `dst` must be at least [`Self::obfuscated_len`]`(src.len())` bytes, as in
    /// Go; a too-small buffer or length overflow panics (the caller allocates it).
    pub fn obfuscate(&self, dst: &mut [u8], src: &[u8]) {
        let mut written = 0usize;
        for o in &self.inner.obfs {
            let obf_len = o.obfuscated_len(src.len());
            let end = written
                .checked_add(obf_len)
                .expect("ObfChain::obfuscate output length overflow");
            assert!(
                end <= dst.len(),
                "ObfChain::obfuscate dst buffer too small: need at least {end}, got {}",
                dst.len()
            );
            o.obfuscate(&mut dst[written..end], src);
            written = end;
        }
    }

    /// Reverses [`Self::obfuscate`]; returns `false` on a fixed-bytes mismatch,
    /// invalid base64 (`<ds>`), a short/oversized buffer, or a chain with more
    /// than one dynamic payload tag (`<d>`/`<ds>`, whose split point cannot be
    /// recovered unambiguously).
    pub fn deobfuscate(&self, dst: &mut [u8], src: &[u8]) -> bool {
        if self.inner.dynamic_tags > 1 {
            return false;
        }
        let Some(dynamic_len) = src.len().checked_sub(self.obfuscated_len(0)) else {
            return false;
        };

        let mut written = 0usize;
        let mut read = 0usize;
        for o in &self.inner.obfs {
            let deobf_len = o.deobfuscated_len(dynamic_len);
            let obf_len = o.obfuscated_len(deobf_len);
            let (Some(dst_end), Some(src_end)) =
                (written.checked_add(deobf_len), read.checked_add(obf_len))
            else {
                return false;
            };
            if dst_end > dst.len() || src_end > src.len() {
                return false;
            }
            if !o.deobfuscate(&mut dst[written..dst_end], &src[read..src_end]) {
                return false;
            }
            written = dst_end;
            read = src_end;
        }
        read == src.len()
    }

    /// Sum of [`Obf::obfuscated_len`] over the chain.
    pub fn obfuscated_len(&self, n: usize) -> usize {
        self.inner
            .obfs
            .iter()
            .fold(0usize, |acc, o| acc.saturating_add(o.obfuscated_len(n)))
    }

    /// Sum of [`Obf::deobfuscated_len`] over the chain, or `0` for chains with
    /// more than one dynamic payload tag (`<d>`/`<ds>`), which cannot be
    /// deobfuscated unambiguously.
    pub fn deobfuscated_len(&self, n: usize) -> usize {
        if self.inner.dynamic_tags > 1 {
            return 0;
        }
        let dynamic_len = n.saturating_sub(self.obfuscated_len(0));
        self.inner.obfs.iter().fold(0usize, |acc, o| {
            acc.saturating_add(o.deobfuscated_len(dynamic_len))
        })
    }
}

/// One obfuscation transform (`device.obf`).
///
/// `Sync` as well as `Send`: the parameters that hold the chains travel
/// inside the snapshot every data thread shares.
pub trait Obf: Send + Sync {
    /// Writes this obf's bytes into `dst` (length is `obfuscated_len(src.len())`).
    fn obfuscate(&self, dst: &mut [u8], src: &[u8]);
    /// Reverses [`Obf::obfuscate`]; `false` on a fixed-bytes mismatch.
    fn deobfuscate(&self, dst: &mut [u8], src: &[u8]) -> bool;
    /// Byte count this obf contributes to the wire for a `src_len`-byte input.
    fn obfuscated_len(&self, src_len: usize) -> usize;
    /// Byte count this obf consumes from the wire to produce `src_len` bytes.
    fn deobfuscated_len(&self, src_len: usize) -> usize;
}

/// Maximum raw spec string length accepted by [`ObfChain::parse`] (128 KiB).
pub const MAX_SPEC_LEN: usize = 131_072;
/// Maximum number of `<tag ...>` elements accepted in one [`ObfChain`] spec.
pub const MAX_TAGS: usize = 256;

// ---------------------------------------------------------------------------
// Per-tag builders and implementations (`obf_*.go`)
// ---------------------------------------------------------------------------

/// Parses a spec into a chain, collecting per-tag errors like Go's
/// `newObfChain` (`obf.go:34-96`). A missing `>`, oversized spec, or tag count
/// overflow aborts immediately, while empty/unknown/builder errors accumulate.
fn parse_inner(
    spec: &str,
    source: &RandomSource,
    now: Option<u32>,
) -> Result<Option<ObfChain>, ObfChainError> {
    if spec.len() > MAX_SPEC_LEN {
        return Err(ObfChainError {
            messages: vec![format!("spec length must not exceed {MAX_SPEC_LEN}")],
        });
    }
    let mut obfs: Vec<Box<dyn Obf>> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    let mut tag_count = 0usize;
    let mut dynamic_tags = 0usize;

    let mut remaining = spec;
    while let Some(start) = remaining.find('<') {
        let after = &remaining[start + 1..];
        let Some(end) = after.find('>') else {
            return Err(ObfChainError {
                messages: vec!["missing enclosing >".to_string()],
            });
        };

        tag_count += 1;
        if tag_count > MAX_TAGS {
            return Err(ObfChainError {
                messages: vec![format!("tag count must not exceed {MAX_TAGS}")],
            });
        }

        let tag = &after[..end];
        let mut fields = tag.split_whitespace();
        match fields.next() {
            None => errors.push("empty tag".to_string()),
            Some(key) => {
                let value = fields.next().unwrap_or("");
                match build_obf(key, value, source, now) {
                    Ok(obf) => {
                        if matches!(key, "d" | "ds") {
                            dynamic_tags += 1;
                        }
                        obfs.push(obf);
                    }
                    Err(message) => errors.push(message),
                }
            }
        }

        remaining = &after[end + 1..];
    }

    if !errors.is_empty() {
        return Err(ObfChainError { messages: errors });
    }
    // The chain as a whole is bounded too (R2): an I-packet is one datagram of
    // `obfuscated_len(0)` bytes, summed here without overflow however many
    // tags there are.
    let total = obfs.iter().try_fold(0usize, |total, obf| {
        total.checked_add(obf.obfuscated_len(0))
    });
    if total.is_none_or(|total| total > MAX_OBF_LEN) {
        return Err(ObfChainError {
            messages: vec![format!("chain length must not exceed {MAX_OBF_LEN}")],
        });
    }
    if obfs.is_empty() {
        return Ok(None);
    }
    Ok(Some(ObfChain {
        inner: Arc::new(ObfChainInner {
            spec: spec.to_string(),
            obfs: obfs.into_boxed_slice(),
            dynamic_tags,
        }),
    }))
}

/// One `obfBuilder` lookup plus construction (`obf.go:61-79`).
fn build_obf(
    key: &str,
    value: &str,
    source: &RandomSource,
    now: Option<u32>,
) -> Result<Box<dyn Obf>, String> {
    match key {
        "b" => build_bytes(value),
        "t" => Ok(Box::new(TimestampObf { now })),
        "r" => {
            let length = parse_length(value).map_err(|e| format!("failed to build <r>: {e}"))?;
            Ok(Box::new(RandObf {
                length,
                source: source.clone(),
            }))
        }
        "rc" => {
            let length = parse_length(value).map_err(|e| format!("failed to build <rc>: {e}"))?;
            Ok(Box::new(RandCharObf {
                length,
                source: source.clone(),
            }))
        }
        "rd" => {
            let length = parse_length(value).map_err(|e| format!("failed to build <rd>: {e}"))?;
            Ok(Box::new(RandDigitsObf {
                length,
                source: source.clone(),
            }))
        }
        "d" => Ok(Box::new(DataObf)),
        "ds" => Ok(Box::new(DataStringObf)),
        "dz" => {
            let length = parse_length(value).map_err(|e| format!("failed to build <dz>: {e}"))?;
            Ok(Box::new(DataSizeObf { length }))
        }
        _ => Err(format!("unknown tag <{key}>")),
    }
}

/// `newBytesObf` (`obf_bytes.go:10-27`): strip one `0x`, then non-empty even hex.
fn build_bytes(value: &str) -> Result<Box<dyn Obf>, String> {
    let value = value.strip_prefix("0x").unwrap_or(value);
    if value.is_empty() {
        return Err("failed to build <b>: empty argument".to_string());
    }
    if !value.len().is_multiple_of(2) {
        return Err("failed to build <b>: odd amount of symbols".to_string());
    }
    // Check decoded length against `MAX_OBF_LEN` before allocating inside `hex_decode`.
    let decoded_len = value.len() / 2;
    if decoded_len > MAX_OBF_LEN {
        return Err(format!(
            "failed to build <b>: length must not exceed {MAX_OBF_LEN}, got {decoded_len}"
        ));
    }
    let data = hex_decode(value)
        .map_err(|_| "failed to build <b>: encoding/hex: invalid byte".to_string())?;
    Ok(Box::new(BytesObf { data }))
}

/// The largest length a `<r>`/`<rc>`/`<rd>`/`<dz>` tag, or a whole chain, may
/// produce: an I-packet is one datagram, and no IPv4 UDP payload is larger
/// (`65535 - 20 - 8 = 65507`).
pub const MAX_OBF_LEN: usize = 65507;

/// A tag's length argument: Go's `strconv.Atoi` grammar, then bounded to
/// `0..=MAX_OBF_LEN` (R2, a deliberate deviation). Go stops at `Atoi`, so a
/// negative length is accepted and crashes the first initiation
/// (`makeslice: len out of range`), and a huge one allocates and fills that
/// many bytes per initiation (upstream #189; the open PR #193 rejects
/// negatives only).
fn parse_length(value: &str) -> Result<usize, String> {
    let length = atoi(value)?;
    if length < 0 {
        return Err(format!("length must not be negative, got {length}"));
    }
    if length > MAX_OBF_LEN as i64 {
        return Err(format!(
            "length must not exceed {MAX_OBF_LEN}, got {length}"
        ));
    }
    Ok(length as usize)
}

/// Go `strconv.Atoi` (`base 10`, signed, machine `int`).
fn atoi(value: &str) -> Result<i64, String> {
    use std::num::IntErrorKind;
    match value.parse::<i64>() {
        Ok(number) => Ok(number),
        Err(err) => {
            let reason = match err.kind() {
                IntErrorKind::PosOverflow | IntErrorKind::NegOverflow => "value out of range",
                _ => "invalid syntax",
            };
            Err(format!("strconv.Atoi: parsing {value:?}: {reason}"))
        }
    }
}

/// `unicode.IsLetter(rune(b))` restricted to a single byte `0..=255`.
fn is_unicode_letter(byte: u8) -> bool {
    matches!(
        byte,
        b'A'..=b'Z'
            | b'a'..=b'z'
            | 0xAA
            | 0xB5
            | 0xBA
            | 0xC0..=0xD6
            | 0xD8..=0xF6
            | 0xF8..=0xFF
    )
}

/// `bytesObf` (`obf_bytes.go:29-47`).
struct BytesObf {
    data: Vec<u8>,
}

impl Obf for BytesObf {
    fn obfuscate(&self, dst: &mut [u8], _src: &[u8]) {
        let n = self.data.len().min(dst.len());
        dst[..n].copy_from_slice(&self.data[..n]);
    }

    fn deobfuscate(&self, _dst: &mut [u8], src: &[u8]) -> bool {
        src.len() >= self.data.len() && src[..self.data.len()] == self.data[..]
    }

    fn obfuscated_len(&self, _src_len: usize) -> usize {
        self.data.len()
    }

    fn deobfuscated_len(&self, _src_len: usize) -> usize {
        0
    }
}

/// `timestampObf` (`obf_timestamp.go:12-31`): 4-byte big-endian Unix seconds.
struct TimestampObf {
    now: Option<u32>,
}

impl Obf for TimestampObf {
    fn obfuscate(&self, dst: &mut [u8], _src: &[u8]) {
        let secs = self.now.unwrap_or_else(current_unix_secs);
        let bytes = secs.to_be_bytes();
        let n = 4usize.min(dst.len());
        dst[..n].copy_from_slice(&bytes[..n]);
    }

    fn deobfuscate(&self, _dst: &mut [u8], _src: &[u8]) -> bool {
        // Replay-attack check deliberately absent (matches Go).
        true
    }

    fn obfuscated_len(&self, _src_len: usize) -> usize {
        4
    }

    fn deobfuscated_len(&self, _src_len: usize) -> usize {
        0
    }
}

/// `uint32(time.Now().Unix())`, including pre-epoch values.
fn current_unix_secs() -> u32 {
    let secs = match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(err) => -(err.duration().as_secs() as i64),
    };
    secs as u32
}

/// `randObf` (`obf_rand.go:19-39`).
struct RandObf {
    length: usize,
    source: RandomSource,
}

impl Obf for RandObf {
    fn obfuscate(&self, dst: &mut [u8], _src: &[u8]) {
        let n = self.length;
        self.source.fill(&mut dst[..n]);
    }

    fn deobfuscate(&self, _dst: &mut [u8], _src: &[u8]) -> bool {
        true
    }

    fn obfuscated_len(&self, _src_len: usize) -> usize {
        self.length
    }

    fn deobfuscated_len(&self, _src_len: usize) -> usize {
        0
    }
}

/// `randCharObf` (`obf_randchars.go:22-48`): random bytes mapped into `chars52`.
struct RandCharObf {
    length: usize,
    source: RandomSource,
}

impl Obf for RandCharObf {
    fn obfuscate(&self, dst: &mut [u8], _src: &[u8]) {
        let n = self.length;
        self.source.fill(&mut dst[..n]);
        for byte in &mut dst[..n] {
            *byte = CHARS52[(*byte as usize) % CHARS52.len()];
        }
    }

    fn deobfuscate(&self, _dst: &mut [u8], src: &[u8]) -> bool {
        match src.get(..self.length) {
            Some(bytes) => bytes.iter().all(|&b| is_unicode_letter(b)),
            None => false,
        }
    }

    fn obfuscated_len(&self, _src_len: usize) -> usize {
        self.length
    }

    fn deobfuscated_len(&self, _src_len: usize) -> usize {
        0
    }
}

/// `randDigitObf` (`obf_randdigits.go:22-48`): random bytes mapped into `digits10`.
struct RandDigitsObf {
    length: usize,
    source: RandomSource,
}

impl Obf for RandDigitsObf {
    fn obfuscate(&self, dst: &mut [u8], _src: &[u8]) {
        let n = self.length;
        self.source.fill(&mut dst[..n]);
        for byte in &mut dst[..n] {
            *byte = DIGITS10[(*byte as usize) % DIGITS10.len()];
        }
    }

    fn deobfuscate(&self, _dst: &mut [u8], src: &[u8]) -> bool {
        match src.get(..self.length) {
            Some(bytes) => bytes.iter().all(|&b| b.is_ascii_digit()),
            None => false,
        }
    }

    fn obfuscated_len(&self, _src_len: usize) -> usize {
        self.length
    }

    fn deobfuscated_len(&self, _src_len: usize) -> usize {
        0
    }
}

/// `dataObf` (`obf_data.go:7-25`): copies the payload verbatim.
struct DataObf;

impl Obf for DataObf {
    fn obfuscate(&self, dst: &mut [u8], src: &[u8]) {
        let n = src.len().min(dst.len());
        dst[..n].copy_from_slice(&src[..n]);
    }

    fn deobfuscate(&self, dst: &mut [u8], src: &[u8]) -> bool {
        let n = src.len().min(dst.len());
        dst[..n].copy_from_slice(&src[..n]);
        true
    }

    fn obfuscated_len(&self, src_len: usize) -> usize {
        src_len
    }

    fn deobfuscated_len(&self, src_len: usize) -> usize {
        src_len
    }
}

/// `dataStringObf` (`obf_datastring.go:11-29`): base64 `RawStdEncoding`.
struct DataStringObf;

impl Obf for DataStringObf {
    fn obfuscate(&self, dst: &mut [u8], src: &[u8]) {
        base64_raw_encode(dst, src);
    }

    fn deobfuscate(&self, dst: &mut [u8], src: &[u8]) -> bool {
        base64_raw_decode(dst, src)
    }

    fn obfuscated_len(&self, src_len: usize) -> usize {
        // `RawStdEncoding.EncodedLen` (NoPadding): `(n / 3) * 4 + [0, 2, 3][n % 3]`.
        (src_len / 3)
            .checked_mul(4)
            .and_then(|v| v.checked_add([0, 2, 3][src_len % 3]))
            .unwrap_or(usize::MAX)
    }

    fn deobfuscated_len(&self, src_len: usize) -> usize {
        // `RawStdEncoding.DecodedLen` (NoPadding): `(n / 4) * 3 + [0, 0, 1, 2][n % 4]`.
        (src_len / 4)
            .checked_mul(3)
            .and_then(|v| v.checked_add([0, 0, 1, 2][src_len % 4]))
            .unwrap_or(usize::MAX)
    }
}

/// `dataSizeObf` (`obf_datasize.go:16-38`): `src` length in `length` big-endian
/// bytes (the low `length` bytes of the length).
struct DataSizeObf {
    length: usize,
}

impl Obf for DataSizeObf {
    fn obfuscate(&self, dst: &mut [u8], src: &[u8]) {
        let mut src_len = src.len() as u64;
        for i in (0..self.length).rev() {
            dst[i] = (src_len & 0xFF) as u8;
            src_len >>= 8;
        }
    }

    fn deobfuscate(&self, _dst: &mut [u8], _src: &[u8]) -> bool {
        true
    }

    fn obfuscated_len(&self, _src_len: usize) -> usize {
        self.length
    }

    fn deobfuscated_len(&self, _src_len: usize) -> usize {
        0
    }
}

// ---------------------------------------------------------------------------
// base64 RawStdEncoding (no padding), matching Go's `encoding/base64`
// ---------------------------------------------------------------------------

/// Decodes `src` (unpadded standard base64) strictly into `dst`.
///
/// Returns `false` on invalid length (`len % 4 == 1`), non-alphabet bytes,
/// non-zero trailing padding bits (RFC 4648 section 3.5), or output length
/// mismatch.
fn base64_raw_decode(dst: &mut [u8], src: &[u8]) -> bool {
    if src.len() % 4 == 1 {
        return false;
    }
    let mut out = 0usize;
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in src {
        let Some(value) = base64_value(byte) else {
            return false;
        };
        acc = (acc << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            if out >= dst.len() {
                return false;
            }
            dst[out] = ((acc >> bits) & 0xFF) as u8;
            out += 1;
        }
    }
    if bits > 0 && (acc & ((1u32 << bits) - 1)) != 0 {
        return false;
    }
    out == dst.len()
}

fn base64_value(byte: u8) -> Option<u32> {
    match byte {
        b'A'..=b'Z' => Some((byte - b'A') as u32),
        b'a'..=b'z' => Some((byte - b'a') as u32 + 26),
        b'0'..=b'9' => Some((byte - b'0') as u32 + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chain(spec: &str) -> ObfChain {
        ObfChain::parse_seeded(spec, 42, 1_000_000)
            .unwrap_or_else(|e| panic!("spec {spec:?}: {e}"))
            .unwrap_or_else(|| panic!("spec {spec:?} produced no chain"))
    }

    #[test]
    fn no_tag_spec_is_none() {
        assert!(ObfChain::parse("").unwrap().is_none());
        assert!(ObfChain::parse("plain text").unwrap().is_none());
    }

    #[test]
    fn bytes_obf_roundtrip_and_tamper() {
        let c = chain("<b 0x0102>");
        assert_eq!(c.obfuscated_len(0), 2);
        assert_eq!(c.deobfuscated_len(2), 0);
        let mut dst = vec![0u8; c.obfuscated_len(5)];
        c.obfuscate(&mut dst, b"hello");
        assert_eq!(dst, [1, 2]);
        assert!(c.deobfuscate(&mut [], &dst));
        let mut bad = dst.clone();
        bad[0] = 9;
        assert!(!c.deobfuscate(&mut [], &bad));
        assert!(!c.deobfuscate(&mut [], &dst[..1]));
    }

    #[test]
    fn data_obf_copies() {
        let c = chain("<d>");
        let src = b"hello world";
        assert_eq!(c.obfuscated_len(src.len()), src.len());
        assert_eq!(c.deobfuscated_len(src.len()), src.len());
        let mut dst = vec![0u8; c.obfuscated_len(src.len())];
        c.obfuscate(&mut dst, src);
        assert_eq!(dst, src);
        let mut out = vec![0u8; c.deobfuscated_len(dst.len())];
        assert!(c.deobfuscate(&mut out, &dst));
        assert_eq!(out, src);
    }

    #[test]
    fn data_size_two_bytes() {
        let c = chain("<dz 2>");
        assert_eq!(c.obfuscated_len(0), 2);
        assert_eq!(c.deobfuscated_len(2), 0);
        let src = vec![0u8; 0x0102];
        let mut dst = vec![0u8; 2];
        c.obfuscate(&mut dst, &src);
        assert_eq!(dst, [1, 2]);
        assert!(c.deobfuscate(&mut [], &dst));
    }

    #[test]
    fn data_size_low_bytes_big_endian() {
        let c = chain("<dz 4>");
        let src = vec![0u8; 0x0102];
        let mut dst = vec![0u8; 4];
        c.obfuscate(&mut dst, &src);
        assert_eq!(dst, [0, 0, 1, 2]);
    }

    #[test]
    fn data_string_roundtrip_various_lengths() {
        for src in [b"".as_slice(), b"a", b"ab", b"abc", b"abcd", b"hello world"] {
            let c = chain("<ds>");
            let olen = c.obfuscated_len(src.len());
            assert_eq!(olen, (src.len() * 8).div_ceil(6), "src {:?}", src);
            let mut dst = vec![0u8; olen];
            c.obfuscate(&mut dst, src);
            let dlen = c.deobfuscated_len(dst.len());
            assert_eq!(dlen, src.len(), "src {:?}", src);
            let mut out = vec![0u8; dlen];
            assert!(c.deobfuscate(&mut out, &dst));
            assert_eq!(out, src, "src {:?}", src);
        }
    }

    #[test]
    fn timestamp_uses_injected_value() {
        let c = ObfChain::parse_seeded("<t>", 1, 0x0102_0304)
            .unwrap()
            .unwrap();
        assert_eq!(c.obfuscated_len(0), 4);
        assert_eq!(c.deobfuscated_len(4), 0);
        let mut dst = vec![0u8; 4];
        c.obfuscate(&mut dst, b"ignored");
        assert_eq!(dst, [1, 2, 3, 4]);
        assert!(c.deobfuscate(&mut [], &dst));
    }

    #[test]
    fn rand_lengths_and_deobf() {
        let c = chain("<r 10>");
        assert_eq!(c.obfuscated_len(0), 10);
        assert_eq!(c.deobfuscated_len(10), 0);
        let mut dst = vec![0u8; 10];
        c.obfuscate(&mut dst, b"whatever");
        assert!(c.deobfuscate(&mut [], &dst));
    }

    #[test]
    fn randchar_charset_and_tamper() {
        let c = chain("<rc 32>");
        let mut dst = vec![0u8; 32];
        c.obfuscate(&mut dst, b"");
        assert!(dst.iter().all(|b| b.is_ascii_alphabetic()));
        assert!(c.deobfuscate(&mut [], &dst));
        let mut bad = dst.clone();
        bad[0] = b'0';
        assert!(!c.deobfuscate(&mut [], &bad));
    }

    #[test]
    fn randdigits_charset_and_tamper() {
        let c = chain("<rd 32>");
        let mut dst = vec![0u8; 32];
        c.obfuscate(&mut dst, b"");
        assert!(dst.iter().all(|b| b.is_ascii_digit()));
        assert!(c.deobfuscate(&mut [], &dst));
        let mut bad = dst.clone();
        bad[0] = b'a';
        assert!(!c.deobfuscate(&mut [], &bad));
    }

    #[test]
    fn seeded_random_is_deterministic() {
        let a = ObfChain::parse_seeded("<r 8><rc 8><rd 8>", 7, 0)
            .unwrap()
            .unwrap();
        let b = ObfChain::parse_seeded("<r 8><rc 8><rd 8>", 7, 0)
            .unwrap()
            .unwrap();
        let c = ObfChain::parse_seeded("<r 8><rc 8><rd 8>", 8, 0)
            .unwrap()
            .unwrap();
        let (mut da, mut db, mut dc) = (vec![0u8; 24], vec![0u8; 24], vec![0u8; 24]);
        a.obfuscate(&mut da, b"");
        b.obfuscate(&mut db, b"");
        c.obfuscate(&mut dc, b"");
        assert_eq!(da, db);
        assert_ne!(da, dc);
    }

    #[test]
    fn multi_tag_chain_roundtrip() {
        let src = b"hello";
        let c = chain("<b 0x0102><d><dz 2>");
        let olen = c.obfuscated_len(src.len());
        assert_eq!(olen, 2 + src.len() + 2);
        let mut dst = vec![0u8; olen];
        c.obfuscate(&mut dst, src);
        assert_eq!(&dst[..2], &[1, 2]);
        assert_eq!(&dst[2..2 + src.len()], src);
        assert_eq!(&dst[2 + src.len()..], &[0, 5]);
        let dlen = c.deobfuscated_len(dst.len());
        assert_eq!(dlen, src.len());
        let mut out = vec![0u8; dlen];
        assert!(c.deobfuscate(&mut out, &dst));
        assert_eq!(out, src);
    }

    #[test]
    fn chain_same_src_to_all_obfs() {
        let src = b"abc";
        let c = chain("<d><d>");
        let mut dst = vec![0u8; c.obfuscated_len(src.len())];
        assert_eq!(dst.len(), 6);
        c.obfuscate(&mut dst, src);
        assert_eq!(&dst[..3], src);
        assert_eq!(&dst[3..], src);
    }

    #[test]
    fn parse_errors() {
        assert!(ObfChain::parse("<missing")
            .unwrap_err()
            .to_string()
            .contains("missing enclosing >"));
        assert!(ObfChain::parse("<x 1>")
            .unwrap_err()
            .to_string()
            .contains("unknown tag <x>"));
        assert!(ObfChain::parse("<>")
            .unwrap_err()
            .to_string()
            .contains("empty tag"));
        assert!(ObfChain::parse("<b zz>")
            .unwrap_err()
            .to_string()
            .contains("failed to build <b>"));
        assert!(ObfChain::parse("<r abc>")
            .unwrap_err()
            .to_string()
            .contains("failed to build <r>"));
        assert!(ObfChain::parse("<b>")
            .unwrap_err()
            .to_string()
            .contains("failed to build <b>"));
        assert!(ObfChain::parse("<b abc>")
            .unwrap_err()
            .to_string()
            .contains("failed to build <b>"));
    }

    #[test]
    fn length_arguments_are_bounded() {
        // A negative N used to be accepted and crash the first initiation; a
        // huge one allocated and filled that many bytes per initiation (R2).
        for spec in [
            "<r -5>",
            "<rc -1>",
            "<rd -1>",
            "<dz -1>",
            "<r -5><r 10>",
            "<r 65508>",
            "<rc 1000000000>",
            "<rd 9223372036854775807>",
            "<dz -9223372036854775808>",
        ] {
            let err = ObfChain::parse(spec).unwrap_err().to_string();
            assert!(err.contains("failed to build <"), "{spec}: {err}");
        }

        // The chain as a whole is bounded too.
        for spec in ["<r 65507><t>", "<r 40000><rd 40000>", "<b 0x00><dz 65507>"] {
            assert!(ObfChain::parse(spec).is_err(), "{spec} should be rejected");
        }

        // Go's `Atoi` grammar still holds for the lengths that are accepted.
        for (spec, len) in [
            ("<r 0>", 0),
            ("<r +5>", 5),
            ("<dz 4>", 4),
            ("<r 65507>", 65507),
            ("<r 65503><t>", 65507),
            ("<b 0x0102><rc 65505>", 65507),
        ] {
            assert_eq!(chain(spec).obfuscated_len(0), len, "{spec}");
        }
    }

    #[test]
    fn parse_joins_multiple_errors() {
        let err = ObfChain::parse("<x><b zz>").unwrap_err();
        assert_eq!(err.messages().len(), 2);
        let s = err.to_string();
        assert!(s.contains("unknown tag <x>"));
        assert!(s.contains("failed to build <b>"));
        assert!(s.contains('\n'));
    }

    #[test]
    fn extra_fields_are_ignored() {
        let c = chain("<b 0102 aabb>");
        assert_eq!(c.obfuscated_len(0), 2);
        let mut dst = vec![0u8; 2];
        c.obfuscate(&mut dst, b"");
        assert_eq!(dst, [1, 2]);
    }

    #[test]
    fn chain_length_functions_consistency() {
        let c = chain("<b 0x0102><ds>");
        for n in [0usize, 1, 2, 3, 4, 5, 10, 63, 64] {
            let o = c.obfuscated_len(n);
            assert_eq!(c.deobfuscated_len(o), n, "n={n}");
        }
    }

    #[test]
    fn spec_roundtrips() {
        assert_eq!(chain("<b 0x0102><d>").spec(), "<b 0x0102><d>");
    }

    #[test]
    fn unicode_letter_classes_match_go() {
        for byte in [
            b'A', b'z', 0xAA, 0xB5, 0xBA, 0xC0, 0xD6, 0xD8, 0xF6, 0xF8, 0xFF,
        ] {
            assert!(is_unicode_letter(byte), "{byte:#04x} should be a letter");
        }
        for byte in [0x00u8, 0x30, 0x7F, 0xA9, 0xB2, 0xD7, 0xF7] {
            assert!(
                !is_unicode_letter(byte),
                "{byte:#04x} should not be a letter"
            );
        }
    }

    #[test]
    fn obfchain_rejects_negative_lengths_in_r_rc_rd_dz() {
        for (spec, tag) in [
            ("<r -1>", "<r>"),
            ("<rc -5>", "<rc>"),
            ("<rd -1>", "<rd>"),
            ("<dz -4>", "<dz>"),
        ] {
            let err = ObfChain::parse(spec).unwrap_err().to_string();
            assert!(
                err.contains(tag),
                "spec {spec:?}: missing tag {tag} in {err:?}"
            );
            assert!(
                err.contains("negative"),
                "spec {spec:?}: missing 'negative' in {err:?}"
            );
        }

        // Zero remains valid for all four length-taking tags.
        for spec in [
            "<r 0>",
            "<rc 0>",
            "<rd 0>",
            "<dz 0>",
            "<r 0><rc 0><rd 0><dz 0>",
        ] {
            let c = ObfChain::parse(spec)
                .unwrap_or_else(|e| panic!("spec {spec:?} should succeed: {e}"))
                .unwrap_or_else(|| panic!("spec {spec:?} should yield a chain"));
            assert_eq!(c.obfuscated_len(0), 0, "spec {spec:?}");
            let mut dst = Vec::new();
            c.obfuscate(&mut dst, b"");
            assert!(c.deobfuscate(&mut [], &dst), "spec {spec:?}");
        }
    }

    #[test]
    fn datastring_obfuscated_len_exact_for_large_inputs() {
        let ds = DataStringObf;
        let big = (usize::MAX / 4) * 3;
        let expected = (big / 3) * 4;
        assert_eq!(ds.obfuscated_len(big), expected);
        assert_eq!(ds.deobfuscated_len(expected), big);
        assert_eq!(ds.obfuscated_len(usize::MAX), usize::MAX);
    }

    #[test]
    fn parse_caps_raw_spec_len_and_zero_length_tag_count() {
        // Spec exceeding MAX_SPEC_LEN is rejected immediately.
        let huge_spec = "x".repeat(MAX_SPEC_LEN + 1);
        let err = ObfChain::parse(&huge_spec).unwrap_err().to_string();
        assert!(err.contains("spec length"), "unexpected error: {err}");

        // Zero-length tags cannot bypass the tag count cap.
        for tag in ["<d>", "<ds>", "<r 0>", "<rc 0>", "<rd 0>", "<dz 0>"] {
            let over = tag.repeat(MAX_TAGS + 1);
            let err = ObfChain::parse(&over).unwrap_err().to_string();
            assert!(
                err.contains("tag count"),
                "{tag} x {}: expected tag count error, got: {err}",
                MAX_TAGS + 1
            );
        }

        // Exactly MAX_TAGS zero-length tags remain accepted.
        let exact = "<d>".repeat(MAX_TAGS);
        let parsed = ObfChain::parse(&exact).unwrap().unwrap();
        assert_eq!(parsed.inner.obfs.len(), MAX_TAGS);
    }

    #[test]
    fn build_bytes_checks_length_before_hex_decode() {
        // Invalid hex characters past MAX_OBF_LEN must fail on the length check
        // before attempting hex decoding or allocating the output vector.
        let oversized_invalid = "zz".repeat(MAX_OBF_LEN + 1);
        let err = build_bytes(&oversized_invalid).err().unwrap();
        assert!(
            err.contains("length must not exceed"),
            "expected length-bound error before hex_decode, got: {err}"
        );
    }

    #[test]
    fn clone_shares_compiled_chain_in_o1() {
        let a = ObfChain::parse_seeded("<b 0x0102><r 8><t>", 99, 1_700_000_000)
            .unwrap()
            .unwrap();
        let b = a.clone();
        assert!(
            Arc::ptr_eq(&a.inner, &b.inner),
            "ObfChain::clone must share compiled nodes via Arc without re-parsing"
        );
        assert_eq!(a.spec(), b.spec());
    }

    #[test]
    fn deobfuscate_rejects_multiple_dynamic_tags_and_invalid_base64() {
        // Multiple dynamic tags cannot be deobfuscated unambiguously.
        for spec in ["<d><d>", "<d><ds>", "<ds><ds>", "<b 0x01><d><ds>"] {
            let c = chain(spec);
            let src = b"abc";
            let mut obf = vec![0u8; c.obfuscated_len(src.len())];
            c.obfuscate(&mut obf, src);
            assert_eq!(c.deobfuscated_len(obf.len()), 0, "{spec}");
            let mut out = vec![0u8; src.len() * 2];
            assert!(!c.deobfuscate(&mut out, &obf), "{spec}");
        }

        // DataStringObf must reject invalid base64 characters, invalid lengths,
        // embedded newlines, and non-zero trailing padding bits.
        let ds = chain("<ds>");
        for bad in [
            b"Y!".as_slice(),
            b"====".as_slice(),
            b"YW\nJj".as_slice(),
            b"A".as_slice(),
            b"YR".as_slice(), // non-zero trailing bits for 1-byte decode
        ] {
            let mut out = vec![0u8; ds.deobfuscated_len(bad.len())];
            assert!(
                !ds.deobfuscate(&mut out, bad),
                "invalid base64 {:?} must be rejected",
                bad
            );
        }

        // Trailing garbage after a fixed-only chain must be rejected.
        let fixed = chain("<b 0x0102>");
        assert!(!fixed.deobfuscate(&mut [], &[1, 2, 3]));
    }
}

#[cfg(test)]
mod send_bound {
    use super::ObfChain;

    /// The chain has to cross thread boundaries and be shared between them
    /// for the data path to be split across workers; this fails to compile if
    /// that stops being true.
    const _: fn() = || {
        fn assert_shareable<T: Send + Sync>() {}
        assert_shareable::<ObfChain>();
    };
}
