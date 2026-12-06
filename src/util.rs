//! General-purpose helpers shared across the crate.
//!
//! Ports three pieces of the Go reference:
//!
//! * [`UintRange`] / [`AtomicUintRange`] — `device/noise-types.go:100-186`.
//! * [`tai64n`] — `tai64n/tai64n.go` (WireGuard's 12-byte timestamp).
//! * [`fastrandn`] + [`Rng`] — a local replacement for Go's unseedable
//!   `runtime.fastrandn` (`device/timers.go:17`).
//!
//! It also exposes the general hex helpers used by [`crate::crypto`], and the
//! base64 encoder shared by the obfuscation chains and the log.

use std::cell::RefCell;
use std::fmt;
use std::ops::{Deref, DerefMut};
use std::str::FromStr;
use std::sync::atomic::{compiler_fence, AtomicU64, Ordering};

use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20;

/// Overwrites `len` bytes starting at `ptr` with `0` using aligned `u64`
/// volatile stores where possible so the compiler cannot dead-store-eliminate
/// secret wiping while keeping per-call overhead low.
///
/// # Safety
/// Caller must ensure `ptr..ptr + len` is valid for writes and exclusively
/// borrowed for the duration of the call.
#[inline]
unsafe fn volatile_zero_raw(mut ptr: *mut u8, mut len: usize) {
    let prefix = ptr.align_offset(core::mem::align_of::<u64>()).min(len);
    for _ in 0..prefix {
        // SAFETY: `prefix <= len`; caller guarantees `ptr..ptr + len` is valid.
        unsafe {
            core::ptr::write_volatile(ptr, 0);
            ptr = ptr.add(1);
        }
    }
    len -= prefix;
    let words = len / 8;
    let word_ptr = ptr.cast::<u64>();
    for i in 0..words {
        // SAFETY: `ptr` is `u64`-aligned when `words > 0` (`prefix == align_offset(8)`)
        // and `words * 8 <= len`, within `buf`.
        unsafe {
            core::ptr::write_volatile(word_ptr.add(i), 0);
        }
    }
    let rem = len % 8;
    // SAFETY: `words * 8 <= len`; caller guarantees `ptr..ptr + len` is valid.
    let tail_ptr = unsafe { ptr.add(words * 8) };
    for i in 0..rem {
        // SAFETY: `i < rem` and `words * 8 + rem == len`.
        unsafe {
            core::ptr::write_volatile(tail_ptr.add(i), 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Overwrites every byte of `buf` with `0` using volatile writes so the
/// compiler cannot dead-store-eliminate secret wiping.
#[inline(never)]
pub(crate) fn volatile_zero(buf: &mut [u8]) {
    let ptr = buf.as_mut_ptr();
    let len = buf.len();
    // SAFETY: `ptr..ptr + len` is valid and exclusively borrowed via `&mut [u8]`.
    unsafe { volatile_zero_raw(ptr, len) };
}

/// Overwrites every byte of `buf` with `0` using volatile writes so the
/// compiler cannot dead-store-eliminate secret wiping of uninitialized/partial
/// output buffers.
#[inline(never)]
pub(crate) fn volatile_zero_uninit(buf: &mut [core::mem::MaybeUninit<u8>]) {
    let ptr = buf.as_mut_ptr().cast::<u8>();
    let len = buf.len();
    // SAFETY: `ptr..ptr + len` is valid for writes and exclusively borrowed via
    // `&mut [MaybeUninit<u8>]`; `volatile_zero_raw` only writes zeros and never
    // reads from the buffer.
    unsafe { volatile_zero_raw(ptr, len) };
}

/// Overwrites every initialized byte of `s` with `0` using volatile writes and
/// clears its length.
#[inline(never)]
pub(crate) fn volatile_zero_string(s: &mut String) {
    // SAFETY: writing all-zero bytes preserves UTF-8 validity (ASCII NULs),
    // and the string is immediately cleared.
    unsafe {
        volatile_zero(s.as_bytes_mut());
    }
    s.clear();
}

/// Overwrites the underlying bytes of a plain-data value `val` with `0` using
/// volatile writes.
///
/// Only call on types where all-zero bit patterns are valid (e.g. integer
/// arrays and `#[repr(C)]` key/union structs).
#[inline(never)]
pub(crate) fn volatile_zero_bytes_of<T>(val: &mut T) {
    let len = core::mem::size_of::<T>();
    if len == 0 {
        return;
    }
    let ptr = (val as *mut T).cast::<u8>();
    // SAFETY: `val` is a valid, exclusively borrowed `T` and all-zero bit
    // patterns are valid per the function contract.
    unsafe { volatile_zero_raw(ptr, len) };
}

/// Types whose backing secret bytes can be volatile-zeroed in place.
pub trait Zeroize {
    fn zeroize(&mut self);
}

impl<const N: usize> Zeroize for [u8; N] {
    fn zeroize(&mut self) {
        volatile_zero(self);
    }
}

impl<const M: usize, const N: usize> Zeroize for [[u8; N]; M] {
    fn zeroize(&mut self) {
        for block in self {
            volatile_zero(block);
        }
    }
}

/// Pads and aligns `T` to a 64-byte cache line so hot fields mutated by
/// different threads do not false-share the same cache line.
#[repr(align(64))]
#[derive(Debug, Default)]
pub(crate) struct CachePadded<T>(T);

impl<T> CachePadded<T> {
    pub(crate) const fn new(val: T) -> Self {
        Self(val)
    }
}

impl<T> Deref for CachePadded<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T> DerefMut for CachePadded<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Zeroize for [u8] {
    fn zeroize(&mut self) {
        volatile_zero(self);
    }
}

impl Zeroize for &mut [u8] {
    fn zeroize(&mut self) {
        volatile_zero(self);
    }
}

impl Zeroize for Vec<u8> {
    fn zeroize(&mut self) {
        volatile_zero(self);
        self.clear();
    }
}

impl Zeroize for String {
    fn zeroize(&mut self) {
        volatile_zero_string(self);
    }
}

/// RAII guard that volatile-zeros the wrapped secret on drop (including early
/// `?` returns and stack unwinds).
pub struct ZeroizeGuard<T: Zeroize>(pub(crate) T);

impl<T: Zeroize> ZeroizeGuard<T> {
    pub fn new(val: T) -> Self {
        Self(val)
    }

    /// Consumes the guard and returns the inner secret without running [`Drop`].
    pub fn into_inner(self) -> T {
        let guard = core::mem::ManuallyDrop::new(self);
        // SAFETY: `ManuallyDrop` prevents `ZeroizeGuard::drop` from running, so
        // `guard.0` is moved out once without zeroization or double-drop.
        unsafe { core::ptr::read(&guard.0) }
    }
}

impl<T: Zeroize> Deref for ZeroizeGuard<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T: Zeroize> DerefMut for ZeroizeGuard<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<T: Zeroize> fmt::Debug for ZeroizeGuard<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl<T: Zeroize> Drop for ZeroizeGuard<T> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Error returned when parsing a [`UintRange`] from text fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeParseError {
    /// The text was not `lo` or `lo-hi` (e.g. `1-2-3`).
    WrongFormat,
    /// A part was not a decimal `u32` (empty, non-numeric, or too large).
    InvalidNumber,
    /// `hi` was smaller than `lo`.
    InvertedRange,
}

impl fmt::Display for RangeParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RangeParseError::WrongFormat => f.write_str("wrong format"),
            RangeParseError::InvalidNumber => f.write_str("invalid number"),
            RangeParseError::InvertedRange => f.write_str("wrong range specified"),
        }
    }
}

impl std::error::Error for RangeParseError {}

/// Error returned by the hex helpers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HexError {
    /// The input had an odd number of characters or a non-hex character.
    InvalidHex,
    /// The decoded length did not match the requested destination length.
    InvalidLength,
}

impl fmt::Display for HexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HexError::InvalidHex => f.write_str("invalid hex"),
            HexError::InvalidLength => f.write_str("hex string does not fit the slice"),
        }
    }
}

impl std::error::Error for HexError {}

/// Error returned when the OS random source cannot be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RandomError;

impl fmt::Display for RandomError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("failed to gather randomness")
    }
}

impl std::error::Error for RandomError {}

#[inline]
fn nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Lower-case hex encoding of an arbitrary byte slice.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Decodes a hex string into a freshly allocated vector.
///
/// An odd character count or any non-hex character yields
/// [`HexError::InvalidHex`].
pub fn hex_decode(src: &str) -> Result<Vec<u8>, HexError> {
    let bytes = src.as_bytes();
    if bytes.len() & 1 == 1 {
        return Err(HexError::InvalidHex);
    }
    let mut out = vec![0u8; bytes.len() / 2];
    hex_decode_into(&mut out, src)?;
    Ok(out)
}

/// Decodes a hex string into a fixed-size destination.
///
/// The decoded length must be exactly `dst.len()`. An odd character count or a
/// non-hex character yields [`HexError::InvalidHex`]; a wrong length yields
/// [`HexError::InvalidLength`].
pub fn hex_decode_into(dst: &mut [u8], src: &str) -> Result<(), HexError> {
    let bytes = src.as_bytes();
    if bytes.len() & 1 == 1 {
        return Err(HexError::InvalidHex);
    }
    if bytes.len() / 2 != dst.len() {
        return Err(HexError::InvalidLength);
    }
    for (slot, pair) in dst.iter_mut().zip(bytes.as_chunks::<2>().0) {
        let hi = nibble(pair[0]).ok_or(HexError::InvalidHex)?;
        let lo = nibble(pair[1]).ok_or(HexError::InvalidHex)?;
        *slot = (hi << 4) | lo;
    }
    Ok(())
}

/// Decodes a hex string into a `[u8; N]`, validating the length.
pub fn hex_decode_exact<const N: usize>(src: &str) -> Result<[u8; N], HexError> {
    let mut out = [0u8; N];
    hex_decode_into(&mut out, src)?;
    Ok(out)
}

/// A small, fast, seedable PRNG (xoshiro256++), seeded from OS entropy by
/// default.
///
/// Go's `runtime.fastrandn` is not seedable and not reproducible, so this is a
/// deliberate local replacement. The crate does not rely on Go-matching random
/// values anywhere.
pub struct Rng {
    state: [u64; 4],
}

#[inline]
pub(crate) fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

impl Rng {
    /// Builds a generator from a deterministic seed. Useful for tests.
    pub fn from_seed(seed: u64) -> Self {
        let mut sm = seed;
        let state = [
            splitmix64(&mut sm),
            splitmix64(&mut sm),
            splitmix64(&mut sm),
            splitmix64(&mut sm),
        ];
        Rng { state }
    }

    /// Builds a generator seeded from the operating system's entropy source.
    pub fn from_entropy() -> Result<Self, RandomError> {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|_| RandomError)?;
        let mut state = [0u64; 4];
        for (i, chunk) in seed.as_chunks::<8>().0.iter().enumerate() {
            state[i] = u64::from_le_bytes(*chunk);
        }
        if state == [0u64; 4] {
            state = [
                0x9e37_79b9_7f4a_7c15,
                0xbf58_476d_1ce4_e5b9,
                0x94d0_49bb_1331_11eb,
                0x2545_f491_4f6c_dd1d,
            ];
        }
        Ok(Rng { state })
    }

    /// Returns the next 64-bit output (xoshiro256++).
    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        let result = self.state[0]
            .wrapping_add(self.state[3])
            .rotate_left(23)
            .wrapping_add(self.state[0]);
        let t = self.state[1] << 17;
        self.state[2] ^= self.state[0];
        self.state[3] ^= self.state[1];
        self.state[1] ^= self.state[2];
        self.state[0] ^= self.state[3];
        self.state[2] ^= t;
        self.state[3] = self.state[3].rotate_left(45);
        result
    }

    /// Returns the next 32-bit output.
    #[inline]
    pub fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }

    /// Fills `buf` with random bytes (little-endian chunks of [`next_u64`]).
    ///
    /// [`next_u64`]: Rng::next_u64
    #[inline]
    pub fn fill_bytes(&mut self, buf: &mut [u8]) {
        let (chunks, remainder) = buf.as_chunks_mut::<8>();
        for chunk in chunks {
            chunk.copy_from_slice(&self.next_u64().to_le_bytes());
        }
        if !remainder.is_empty() {
            let bytes = self.next_u64().to_le_bytes();
            remainder.copy_from_slice(&bytes[..remainder.len()]);
        }
    }

    /// Returns a value uniformly distributed over `0..n`, with no modulo bias.
    ///
    /// Uses Lemire's multiply-shift reduction with the rejection step, so the
    /// result is exactly uniform (each of the `n` values has probability
    /// `1/n`) assuming [`next_u32`](Rng::next_u32) is uniform. `n <= 1` yields
    /// `0`.
    pub fn fastrandn(&mut self, n: u32) -> u32 {
        if n <= 1 {
            return 0;
        }
        let mut x = self.next_u32();
        let mut m = (x as u64).wrapping_mul(n as u64);
        let mut low = m as u32;
        if low < n {
            let threshold = n.wrapping_neg() % n;
            while low < threshold {
                x = self.next_u32();
                m = (x as u64).wrapping_mul(n as u64);
                low = m as u32;
            }
        }
        (m >> 32) as u32
    }
}

thread_local! {
    // Seeded once per thread from OS entropy; falls back to a time/address
    // derived seed if the OS source is unavailable.
    static THREAD_RNG: RefCell<Rng> = RefCell::new(
        Rng::from_entropy().unwrap_or_else(|_| Rng::from_seed(fallback_seed())),
    );
}

fn fallback_seed() -> u64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let addr = &now as *const u64 as u64;
    now ^ addr.rotate_left(17) ^ 0x9e37_79b9_7f4a_7c15
}

/// Returns a value uniformly distributed over `0..n`, using a thread-local
/// OS-seeded generator.
///
/// This is the production convenience wrapper around [`Rng::fastrandn`]; see
/// there for the exact distribution guarantee. Go's `runtime.fastrandn` is not
/// reproducible, so exact outputs are intentionally not matched.
pub fn fastrandn(n: u32) -> u32 {
    THREAD_RNG.with(|rng| rng.borrow_mut().fastrandn(n))
}

/// Fills `buf` with random bytes from the thread-local OS-seeded generator.
///
/// Production convenience mirror of [`Rng::fill_bytes`]; see there for the
/// byte layout. This shares the thread-local PRNG stream, so do **not** use it
/// for transmitted bytes whose unpredictability is security-relevant; use
/// [`fill_crypto_random`] for those instead.
pub fn fill_random(buf: &mut [u8]) {
    THREAD_RNG.with(|rng| rng.borrow_mut().fill_bytes(buf))
}

/// Fills `buf` with cryptographically secure random bytes from the OS.
///
/// Unlike [`fill_random`], this never draws from the shared thread-local PRNG,
/// so it is safe for transmitted bytes whose unpredictability is
/// security-relevant (e.g. junk packet content that is sent in cleartext).
/// Panics only if the OS entropy source fails, which is treated as fatal.
///
/// Small requests (a transport pad on every packet) are served from a
/// per-thread reserve of OS random bytes drawn in bulk, each byte handed out
/// once: a copy instead of a system call per packet.
pub fn fill_crypto_random(buf: &mut [u8]) {
    if buf.len() > CRYPTO_RESERVE_SIZE / 4 {
        getrandom::fill(buf).expect("OS random source unavailable");
        return;
    }
    CRYPTO_RESERVE.with(|reserve| reserve.borrow_mut().take(buf));
}

/// Bytes a thread generates per CSPRNG refill for [`fill_crypto_random`].
const CRYPTO_RESERVE_SIZE: usize = 4096;
/// Periodic OS entropy re-seed interval in refills (4096 * 4 KiB = 16 MiB).
const CRYPTO_RESEED_REFILLS: u32 = 4096;

/// Userspace ChaCha20 fast-key-erasure CSPRNG reserve seeded from OS
/// `getrandom`, eliminating per-4 KiB kernel `getrandom` syscalls while
/// preserving forward secrecy and Drop zeroization.
struct CryptoReserve {
    bytes: [u8; CRYPTO_RESERVE_SIZE],
    /// Bytes already handed out, from the start; the rest are fresh.
    used: usize,
    /// Current 256-bit ChaCha20 CSPRNG key (rotated every refill).
    key: [u8; 32],
    seeded: bool,
    refills_since_reseed: u32,
}

impl CryptoReserve {
    const fn new() -> Self {
        Self {
            bytes: [0; CRYPTO_RESERVE_SIZE],
            used: CRYPTO_RESERVE_SIZE,
            key: [0; 32],
            seeded: false,
            refills_since_reseed: 0,
        }
    }

    /// Generates a fresh 4 KiB block using ChaCha20 fast-key-erasure, rotating
    /// `self.key` from block 0 so prior outputs cannot be recovered even if
    /// thread-local state is read later.
    #[cold]
    fn refill(&mut self) {
        if !self.seeded || self.refills_since_reseed >= CRYPTO_RESEED_REFILLS {
            getrandom::fill(&mut self.key).expect("OS random source unavailable");
            self.seeded = true;
            self.refills_since_reseed = 0;
        } else {
            self.refills_since_reseed += 1;
        }
        let mut key = chacha20::Key::from(self.key);
        let nonce = chacha20::Nonce::from([0u8; 12]);
        let mut cipher = ChaCha20::new(&key, &nonce);
        volatile_zero(key.as_mut_slice());
        let mut next_key = [0u8; 32];
        cipher.write_keystream(&mut next_key);
        cipher.write_keystream(&mut self.bytes);
        self.key = next_key;
        volatile_zero(&mut next_key);
        // SAFETY: `&mut cipher` is valid, aligned, and exclusively borrowed;
        // overwriting it with a valid zero-key `ChaCha20` avoids violating
        // internal `ReadBuffer` invariants while wiping prior key/state.
        unsafe {
            core::ptr::write_volatile(
                &mut cipher,
                ChaCha20::new(&chacha20::Key::default(), &chacha20::Nonce::default()),
            );
        }
        compiler_fence(Ordering::SeqCst);
        self.used = 0;
    }

    /// Fills `out` with fresh bytes, refilling via ChaCha20 CSPRNG whenever the
    /// current reserve runs out.
    fn take(&mut self, out: &mut [u8]) {
        let mut filled = 0;
        while filled < out.len() {
            if self.used == CRYPTO_RESERVE_SIZE {
                self.refill();
            }
            let take = (out.len() - filled).min(CRYPTO_RESERVE_SIZE - self.used);
            let consumed = &mut self.bytes[self.used..self.used + take];
            out[filled..filled + take].copy_from_slice(consumed);
            // Wipe handed-out random bytes so old pads do not linger in TLS.
            volatile_zero(consumed);
            self.used += take;
            filled += take;
        }
    }
}

impl Drop for CryptoReserve {
    fn drop(&mut self) {
        volatile_zero(&mut self.bytes);
        volatile_zero(&mut self.key);
        self.seeded = false;
        self.used = CRYPTO_RESERVE_SIZE;
    }
}

thread_local! {
    static CRYPTO_RESERVE: RefCell<CryptoReserve> = const {
        RefCell::new(CryptoReserve::new())
    };
}

/// A closed `[lo, hi]` range of `u32`, packed into a single `u64` exactly like
/// the Go reference: low 32 bits are `lo`, high 32 bits are `hi`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UintRange(u64);

impl UintRange {
    /// Packs `lo` and `hi` into a range. No ordering is enforced (matches Go).
    pub const fn from_u32(lo: u32, hi: u32) -> Self {
        UintRange(((hi as u64) << 32) | lo as u64)
    }

    /// The inclusive lower bound.
    pub const fn lo(self) -> u32 {
        self.0 as u32
    }

    /// The inclusive upper bound.
    pub const fn hi(self) -> u32 {
        (self.0 >> 32) as u32
    }

    /// Whether `num` is within `[lo, hi]` (inclusive).
    pub const fn contains(self, num: u32) -> bool {
        self.lo() <= num && num <= self.hi()
    }

    /// Whether this range is the packed zero value `0`.
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    /// Picks a value uniformly from `[lo, hi]` using the supplied generator.
    ///
    /// Deterministic for a given seeded [`Rng`]. Handles the full `[0, u32::MAX]`
    /// range without 32-bit span wraparound.
    #[inline]
    pub fn pick_one(self, rng: &mut Rng) -> u32 {
        let lo = self.lo();
        let hi = self.hi();
        if lo == hi {
            return lo;
        }
        if lo == 0 && hi == u32::MAX {
            return rng.next_u32();
        }
        lo.wrapping_add(rng.fastrandn(hi.wrapping_sub(lo).wrapping_add(1)))
    }

    /// Picks a value uniformly from `[lo, hi]` using the thread-local
    /// OS-seeded generator.
    #[inline]
    pub fn pick_one_random(self) -> u32 {
        let lo = self.lo();
        let hi = self.hi();
        if lo == hi {
            return lo;
        }
        THREAD_RNG.with(|rng| self.pick_one(&mut rng.borrow_mut()))
    }

    /// Whether the two closed intervals intersect (touching endpoints count).
    pub const fn overlap(self, right: UintRange) -> bool {
        self.lo() <= right.hi() && right.lo() <= self.hi()
    }
}

fn parse_decimal_u32(s: &str) -> Result<u32, RangeParseError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RangeParseError::InvalidNumber);
    }
    s.parse::<u32>().map_err(|_| RangeParseError::InvalidNumber)
}

impl FromStr for UintRange {
    type Err = RangeParseError;

    /// Parses `"lo"` or `"lo-hi"` (unsigned ASCII decimal `u32`, rejecting
    /// signs such as `+`). Mirrors Go's `FromString`.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut parts = s.split('-');
        let lo_str = parts.next().ok_or(RangeParseError::WrongFormat)?;
        let hi_str = parts.next();
        if parts.next().is_some() {
            return Err(RangeParseError::WrongFormat);
        }

        let lo = parse_decimal_u32(lo_str)?;
        let hi = match hi_str {
            Some(text) => parse_decimal_u32(text)?,
            None => lo,
        };

        if hi < lo {
            return Err(RangeParseError::InvertedRange);
        }
        Ok(UintRange::from_u32(lo, hi))
    }
}

impl fmt::Display for UintRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.lo() == self.hi() {
            write!(f, "{}", self.lo())
        } else {
            write!(f, "{}-{}", self.lo(), self.hi())
        }
    }
}

/// Atomically updatable [`UintRange`] (sequentially consistent, like Go's
/// `atomic.Uint64`).
pub struct AtomicUintRange {
    v: AtomicU64,
}

impl AtomicUintRange {
    /// Creates a new atomic range with the given initial value.
    pub const fn new(r: UintRange) -> Self {
        AtomicUintRange {
            v: AtomicU64::new(r.0),
        }
    }

    /// Loads the current value.
    pub fn load(&self) -> UintRange {
        UintRange(self.v.load(Ordering::SeqCst))
    }

    /// Stores a new value.
    pub fn store(&self, r: UintRange) {
        self.v.store(r.0, Ordering::SeqCst);
    }

    /// Stores a new value and returns the previous one.
    pub fn swap(&self, r: UintRange) -> UintRange {
        UintRange(self.v.swap(r.0, Ordering::SeqCst))
    }
}

/// WireGuard's 12-byte TAI64N timestamp, ported 1:1 from
/// `tai64n/tai64n.go`.
pub mod tai64n {
    use super::fmt;

    /// Size of a TAI64N timestamp in bytes.
    pub const TIMESTAMP_SIZE: usize = 12;
    /// TAI64 label offset (`2^62 + 10`), per the Go reference.
    pub const BASE: u64 = 0x4000_0000_0000_000a;
    /// Nanoseconds are whitened by clearing these low bits.
    const WHITENER_MASK: u32 = 0x00ff_ffff;

    /// A 12-byte timestamp: `[0..8]` big-endian `BASE + unix_secs`, `[8..12]`
    /// big-endian `nanos & !WHITENER_MASK`.
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub struct Timestamp(pub [u8; TIMESTAMP_SIZE]);

    impl Timestamp {
        /// Builds a timestamp from a signed Unix seconds value and nanoseconds.
        ///
        /// `secs` is added to [`BASE`] with wrapping arithmetic (matching Go's
        /// `base + uint64(t.Unix())` type conversion), and `nanos` is masked to
        /// clear the whitener bits.
        pub fn stamp(unix_secs: i64, nanos: u32) -> Self {
            let secs = BASE.wrapping_add(unix_secs as u64);
            let nano = nanos & !WHITENER_MASK;
            let mut out = [0u8; TIMESTAMP_SIZE];
            out[..8].copy_from_slice(&secs.to_be_bytes());
            out[8..].copy_from_slice(&nano.to_be_bytes());
            Timestamp(out)
        }

        /// Decodes the Unix seconds back out (may be negative).
        pub fn unix_secs(self) -> i64 {
            let raw = u64::from_be_bytes(self.0[..8].try_into().expect("8 bytes"));
            raw.wrapping_sub(BASE) as i64
        }

        /// Decodes the whitened nanoseconds back out.
        pub fn nanos(self) -> u32 {
            u32::from_be_bytes(self.0[8..12].try_into().expect("4 bytes"))
        }

        /// The raw 12 bytes.
        pub const fn to_bytes(&self) -> &[u8; TIMESTAMP_SIZE] {
            &self.0
        }

        /// Bytewise (unsigned, big-endian) ordering: whether `self` is newer.
        pub fn after(&self, other: &Timestamp) -> bool {
            self.0 > other.0
        }
    }

    /// Builds a timestamp from a signed Unix seconds value and nanoseconds
    /// (package-level convenience, mirroring Go's `tai64n.stamp`).
    pub fn stamp(unix_secs: i64, nanos: u32) -> Timestamp {
        Timestamp::stamp(unix_secs, nanos)
    }

    /// The current wall-clock time as a whitened TAI64N timestamp.
    pub fn now() -> Timestamp {
        let d = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        stamp(d.as_secs() as i64, d.subsec_nanos())
    }

    /// Converts days-since-1970 to a proleptic Gregorian `(year, month, day)`.
    ///
    /// Howard Hinnant's `civil_from_days` algorithm.
    fn civil_from_days(days: i64) -> (i64, u32, u32) {
        let z = days + 719_468;
        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let doe = z - era * 146_097; // [0, 146096]
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
        let y = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
        let mp = (5 * doy + 2) / 153; // [0, 11]
        let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
        let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
        (if m <= 2 { y + 1 } else { y }, m as u32, d as u32)
    }

    fn format_utc(unix_secs: i64, nanos: u32) -> String {
        let days = unix_secs.div_euclid(86_400);
        let rem = unix_secs.rem_euclid(86_400);
        let (year, month, day) = civil_from_days(days);
        let (hh, mm, ss) = (rem / 3600, (rem % 3600) / 60, rem % 60);
        if nanos == 0 {
            format!("{year:04}-{month:02}-{day:02} {hh:02}:{mm:02}:{ss:02} +0000 UTC")
        } else {
            let mut frac = format!("{nanos:09}");
            while frac.ends_with('0') {
                frac.pop();
            }
            format!("{year:04}-{month:02}-{day:02} {hh:02}:{mm:02}:{ss:02}.{frac} +0000 UTC")
        }
    }

    impl fmt::Display for Timestamp {
        /// Renders the decoded time in Go `time.Time.String()` form, e.g.
        /// `2020-09-13 12:26:40.117440512 +0000 UTC`.
        ///
        /// Deviation: Go's `String()` renders in the process-local timezone
        /// (its `time.Unix` returns local time); std has no timezone database,
        /// so this always renders UTC. The output is byte-for-byte identical to
        /// Go under `TZ=UTC`, and the protocol never formats timestamps (it
        /// compares raw bytes via [`Timestamp::after`]).
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(&format_utc(self.unix_secs(), self.nanos()))
        }
    }

    impl fmt::Debug for Timestamp {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "Timestamp({})", super::hex_encode(&self.0))
        }
    }
}

// ---------------------------------------------------------------------------
// base64 RawStdEncoding (no padding), matching Go's `encoding/base64`
// ---------------------------------------------------------------------------

/// Standard base64 alphabet used by `RawStdEncoding` (`obf_datastring.go`).
const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encodes `src` into `dst`, which must be `(src.len()*8 + 5)/6` bytes.
pub(crate) fn base64_raw_encode(dst: &mut [u8], src: &[u8]) {
    let mut di = 0usize;
    let (chunks, remainder) = src.as_chunks::<3>();
    for chunk in chunks {
        let n = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | chunk[2] as u32;
        dst[di] = B64_ALPHABET[((n >> 18) & 0x3f) as usize];
        dst[di + 1] = B64_ALPHABET[((n >> 12) & 0x3f) as usize];
        dst[di + 2] = B64_ALPHABET[((n >> 6) & 0x3f) as usize];
        dst[di + 3] = B64_ALPHABET[(n & 0x3f) as usize];
        di += 4;
    }
    match remainder {
        [a] => {
            let n = (*a as u32) << 16;
            dst[di] = B64_ALPHABET[((n >> 18) & 0x3f) as usize];
            dst[di + 1] = B64_ALPHABET[((n >> 12) & 0x3f) as usize];
        }
        [a, b] => {
            let n = ((*a as u32) << 16) | ((*b as u32) << 8);
            dst[di] = B64_ALPHABET[((n >> 18) & 0x3f) as usize];
            dst[di + 1] = B64_ALPHABET[((n >> 12) & 0x3f) as usize];
            dst[di + 2] = B64_ALPHABET[((n >> 6) & 0x3f) as usize];
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::tai64n::{BASE, TIMESTAMP_SIZE};
    use super::*;

    fn range(s: &str) -> UintRange {
        UintRange::from_str(s).expect("valid range")
    }

    fn be12(secs: i64, nanos: u32) -> [u8; 12] {
        let secs = BASE.wrapping_add(secs as u64);
        let nano = nanos & !0x00ff_ffff;
        let mut out = [0u8; 12];
        out[..8].copy_from_slice(&secs.to_be_bytes());
        out[8..].copy_from_slice(&nano.to_be_bytes());
        out
    }

    #[test]
    fn uint_range_parse_zero() {
        let r = range("0");
        assert_eq!(r.lo(), 0);
        assert_eq!(r.hi(), 0);
        assert_eq!(r.to_string(), "0");
        assert!(r.is_zero());
        assert_eq!(range("0-0").to_string(), "0");
    }

    #[test]
    fn uint_range_parse_max() {
        let r = range("4294967295");
        assert_eq!(r.lo(), u32::MAX);
        assert_eq!(r.hi(), u32::MAX);
        assert_eq!(r.to_string(), "4294967295");
        assert!(!r.is_zero());
    }

    #[test]
    fn uint_range_parse_and_format_pair() {
        let r = range("1000-2000");
        assert_eq!(r.lo(), 1000);
        assert_eq!(r.hi(), 2000);
        assert_eq!(r.to_string(), "1000-2000");
    }

    #[test]
    fn uint_range_from_str_roundtrip() {
        for s in ["0", "1", "1-1", "7-4294967295", "4000000000-4294967295"] {
            let r = range(s);
            let r2 = UintRange::from_str(&r.to_string()).unwrap();
            assert_eq!(r, r2, "roundtrip {s}");
        }
        assert_eq!(range("1-1").to_string(), "1");
    }

    #[test]
    fn uint_range_rejects_three_parts() {
        assert_eq!(
            UintRange::from_str("1-2-3"),
            Err(RangeParseError::WrongFormat)
        );
    }

    #[test]
    fn uint_range_rejects_inverted() {
        assert_eq!(
            UintRange::from_str("5-1"),
            Err(RangeParseError::InvertedRange)
        );
    }

    #[test]
    fn uint_range_rejects_empty() {
        assert!(UintRange::from_str("").is_err());
        assert!(UintRange::from_str("-").is_err());
    }

    #[test]
    fn uint_range_rejects_non_numeric() {
        assert_eq!(
            UintRange::from_str("hi-lo"),
            Err(RangeParseError::InvalidNumber)
        );
        assert_eq!(
            UintRange::from_str("1-x"),
            Err(RangeParseError::InvalidNumber)
        );
    }

    #[test]
    fn uint_range_rejects_over_u32() {
        assert_eq!(
            UintRange::from_str("4294967296"),
            Err(RangeParseError::InvalidNumber)
        );
        assert_eq!(
            UintRange::from_str("0-4294967296"),
            Err(RangeParseError::InvalidNumber)
        );
    }

    #[test]
    fn uint_range_from_u32_packing() {
        let r = UintRange::from_u32(0xdead_beef, 0xcafe_babe);
        assert_eq!(r.lo(), 0xdead_beef);
        assert_eq!(r.hi(), 0xcafe_babe);
        assert_eq!(r.to_string(), "3735928559-3405691582");
    }

    #[test]
    fn uint_range_overlap_matrix() {
        assert!(!range("1-2").overlap(range("3-4")));
        assert!(range("1-2").overlap(range("2-3")));
        assert!(range("2-3").overlap(range("1-2")));
        assert!(range("1-10").overlap(range("3-4")));
        assert!(range("3-4").overlap(range("1-10")));
        assert!(range("1-10").overlap(range("1-10")));
        assert!(range("1-10").overlap(range("10-20")));
        assert!(!range("1-9").overlap(range("10-20")));
    }

    #[test]
    fn uint_range_contains_boundaries() {
        let r = range("10-20");
        assert!(r.contains(10));
        assert!(r.contains(20));
        assert!(r.contains(15));
        assert!(!r.contains(9));
        assert!(!r.contains(21));
    }

    #[test]
    fn pick_one_is_seeded_and_in_range() {
        let r = range("100-200");
        let mut a = Rng::from_seed(42);
        let mut b = Rng::from_seed(42);
        for _ in 0..10_000 {
            let x = r.pick_one(&mut a);
            assert!((100..=200).contains(&x));
            assert_eq!(x, r.pick_one(&mut b));
        }
    }

    #[test]
    fn pick_one_hits_both_ends() {
        let r = range("0-1");
        let mut rng = Rng::from_seed(7);
        let mut saw0 = false;
        let mut saw1 = false;
        for _ in 0..1000 {
            match r.pick_one(&mut rng) {
                0 => saw0 = true,
                1 => saw1 = true,
                other => panic!("out of range: {other}"),
            }
        }
        assert!(saw0 && saw1);
    }

    #[test]
    fn pick_one_single_value_is_constant() {
        let r = range("5");
        let mut rng = Rng::from_seed(1);
        for _ in 0..100 {
            assert_eq!(r.pick_one(&mut rng), 5);
        }
    }

    #[test]
    fn pick_one_random_in_range() {
        let r = range("1000-1003");
        let mut seen = [false; 4];
        for _ in 0..10_000 {
            let x = r.pick_one_random();
            assert!((1000..=1003).contains(&x));
            seen[(x - 1000) as usize] = true;
        }
        assert!(seen.iter().all(|&s| s));
    }

    #[test]
    fn rng_seed_is_deterministic() {
        let mut a = Rng::from_seed(0xdead_beef);
        let mut b = Rng::from_seed(0xdead_beef);
        let mut c = Rng::from_seed(0xdead_beee);
        let seq_a: Vec<(u64, u32)> = (0..16).map(|_| (a.next_u64(), a.next_u32())).collect();
        let seq_b: Vec<(u64, u32)> = (0..16).map(|_| (b.next_u64(), b.next_u32())).collect();
        let seq_c: Vec<(u64, u32)> = (0..16).map(|_| (c.next_u64(), c.next_u32())).collect();
        assert_eq!(seq_a, seq_b);
        assert_ne!(seq_a, seq_c);
    }

    #[test]
    fn rng_from_entropy_succeeds() {
        let mut rng = Rng::from_entropy().expect("os entropy");
        // Draw enough values that an all-zero/degenerate stream would be
        // detectable.
        let mut acc = 0u64;
        for _ in 0..8 {
            acc |= rng.next_u64();
        }
        assert_ne!(acc, 0);
    }

    #[test]
    fn fill_bytes_layout_matches_next_u64_little_endian() {
        let mut rng = Rng::from_seed(0x1234_5678);
        let mut reference = Rng::from_seed(0x1234_5678);
        let w0 = reference.next_u64().to_le_bytes();
        let w1 = reference.next_u64().to_le_bytes();

        let mut exact = [0u8; 16];
        rng.fill_bytes(&mut exact);
        assert_eq!(&exact[..8], &w0);
        assert_eq!(&exact[8..], &w1);

        // Remainder branch: `len % 8 != 0` consumes one more word and copies
        // its leading bytes.
        let mut short = [0u8; 13];
        rng.fill_bytes(&mut short);
        let w2 = reference.next_u64().to_le_bytes();
        let w3 = reference.next_u64().to_le_bytes();
        assert_eq!(&short[..8], &w2);
        assert_eq!(&short[8..], &w3[..5]);

        // Empty input consumes no randomness.
        rng.fill_bytes(&mut []);
    }

    #[test]
    fn fill_crypto_random_fills_and_varies() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        fill_crypto_random(&mut a);
        fill_crypto_random(&mut b);
        assert_ne!(a, [0u8; 32], "crypto fill produced all zeros");
        assert_ne!(a, b, "two crypto fills were identical");

        // A request too big for the reserve goes to the OS directly.
        let mut big = vec![0u8; CRYPTO_RESERVE_SIZE];
        fill_crypto_random(&mut big);
        assert!(big.iter().any(|&byte| byte != 0));
    }

    /// The reserve never hands out the same bytes twice, across refills and in
    /// uneven steps: no 16-byte stretch of what it gave repeats.
    #[test]
    fn the_crypto_reserve_hands_each_byte_out_once() {
        let mut reserve = CryptoReserve::new();
        let mut given = Vec::new();
        for step in (1..=97).cycle().take(300) {
            let mut out = vec![0u8; step];
            reserve.take(&mut out);
            given.extend_from_slice(&out);
        }
        assert!(
            given.len() > 3 * CRYPTO_RESERVE_SIZE,
            "several refills were crossed"
        );
        let windows: std::collections::HashSet<&[u8]> = given.windows(16).collect();
        assert_eq!(windows.len(), given.len() - 15);
    }

    #[test]
    fn atomic_uint_range_load_store_swap() {
        let a = AtomicUintRange::new(range("1-2"));
        assert_eq!(a.load(), range("1-2"));
        let old = a.swap(range("3-4"));
        assert_eq!(old, range("1-2"));
        assert_eq!(a.load(), range("3-4"));
        a.store(range("9"));
        assert_eq!(a.load(), range("9"));
    }

    #[test]
    fn fastrandn_small_n_is_zero() {
        assert_eq!(fastrandn(0), 0);
        assert_eq!(fastrandn(1), 0);
    }

    #[test]
    fn fastrandn_below_n() {
        for n in [2u32, 3, 7, 1000, u32::MAX] {
            for _ in 0..10_000 {
                assert!(fastrandn(n) < n, "n={n}");
            }
        }
    }

    #[test]
    fn fastrandn_uniformity_sanity() {
        // Exact values are NOT compared to Go: Go's runtime.fastrandn is
        // unseedable and non-reproducible. Only the distribution shape is
        // checked here, on an explicitly seeded generator.
        let mut rng = Rng::from_seed(0x00c0_ffee);
        let n = 4u32;
        let draws = 40_000u32;
        let mut buckets = [0u32; 4];
        for _ in 0..draws {
            buckets[rng.fastrandn(n) as usize] += 1;
        }
        let expected = draws / n;
        for (i, &count) in buckets.iter().enumerate() {
            let diff = (count as i64 - expected as i64).abs();
            assert!(
                diff < (expected / 5) as i64,
                "bucket {i}: {count} vs {expected}"
            );
        }
    }

    #[test]
    fn hex_roundtrip() {
        let bytes: Vec<u8> = (0u8..=255).collect();
        let encoded = hex_encode(&bytes);
        assert_eq!(encoded.len(), 512);
        assert_eq!(hex_decode(&encoded).unwrap(), bytes);
    }

    #[test]
    fn hex_encode_known() {
        assert_eq!(hex_encode(&[0x00, 0x0f, 0xa0, 0xff]), "000fa0ff");
    }

    #[test]
    fn hex_decode_rejects_odd_and_nonhex() {
        assert_eq!(hex_decode("abc"), Err(HexError::InvalidHex));
        assert_eq!(hex_decode("zz"), Err(HexError::InvalidHex));
        assert_eq!(hex_decode("0g"), Err(HexError::InvalidHex));
    }

    #[test]
    fn hex_decode_accepts_uppercase() {
        assert_eq!(hex_decode("ABCD").unwrap(), vec![0xab, 0xcd]);
    }

    #[test]
    fn hex_decode_exact_checks_length() {
        assert_eq!(hex_decode_exact::<2>("abcd").unwrap(), [0xab, 0xcd]);
        assert_eq!(hex_decode_exact::<2>("ab"), Err(HexError::InvalidLength));
        assert_eq!(
            hex_decode_exact::<2>("abcdef"),
            Err(HexError::InvalidLength)
        );
        assert_eq!(
            hex_decode_exact::<2>("zzzz").unwrap_err(),
            HexError::InvalidHex
        );
        assert_eq!(
            hex_decode_exact::<2>("zz").unwrap_err(),
            HexError::InvalidLength
        );
    }

    #[test]
    fn hex_decode_into_checks_length() {
        let mut out = [0u8; 4];
        assert!(hex_decode_into(&mut out, "00112233").is_ok());
        assert_eq!(out, [0x00, 0x11, 0x22, 0x33]);
        assert_eq!(
            hex_decode_into(&mut out, "0011"),
            Err(HexError::InvalidLength)
        );
        assert_eq!(hex_decode_into(&mut out, "0"), Err(HexError::InvalidHex));
    }

    #[test]
    fn tai64n_size_is_12() {
        assert_eq!(TIMESTAMP_SIZE, 12);
        assert_eq!(std::mem::size_of::<tai64n::Timestamp>(), 12);
    }

    #[test]
    fn tai64n_stamp_matches_hardcoded_vector() {
        // Independently computed: secs = 1_600_000_000 (2020-09-13 12:26:40
        // UTC), nanos = 123_456_789 -> whitened 117_440_512 (0x0700_0000).
        //   secs + base = 0x400000000000000a + 0x5f5e1000 = 0x400000005f5e100a
        let expected: [u8; 12] = [
            0x40, 0x00, 0x00, 0x00, 0x5f, 0x5e, 0x10, 0x0a, 0x07, 0x00, 0x00, 0x00,
        ];
        let ts = tai64n::stamp(1_600_000_000, 123_456_789);
        assert_eq!(ts.to_bytes(), &expected);
        assert_eq!(ts.unix_secs(), 1_600_000_000);
        assert_eq!(ts.nanos(), 117_440_512);
    }

    #[test]
    fn tai64n_stamp_matches_formula() {
        for (secs, nanos) in [(0i64, 0u32), (1, 1), (1_234_567_890, 999_999_999), (-1, 0)] {
            let ts = tai64n::stamp(secs, nanos);
            assert_eq!(
                ts.to_bytes(),
                &be12(secs, nanos),
                "secs={secs} nanos={nanos}"
            );
        }
    }

    #[test]
    fn tai64n_nanos_whitening() {
        assert_eq!(tai64n::stamp(0, 0x00ff_ffff).nanos(), 0);
        assert_eq!(tai64n::stamp(0, 0x01ff_ffff).nanos(), 0x0100_0000);
        assert_eq!(tai64n::stamp(0, 0x0100_0000).nanos(), 0x0100_0000);
        assert_eq!(tai64n::stamp(0, 0xffff_ffff).nanos(), 0xff00_0000);
    }

    #[test]
    fn tai64n_after_orders_lexicographically() {
        let a = tai64n::stamp(100, 0);
        let b = tai64n::stamp(101, 0);
        let c = tai64n::stamp(100, 0x0100_0000);
        assert!(b.after(&a));
        assert!(c.after(&a));
        assert!(!a.after(&a));
        assert!(!a.after(&b));
    }

    #[test]
    fn tai64n_display_and_decode_roundtrip() {
        let ts = tai64n::stamp(1_600_000_000, 123_456_789);
        assert_eq!(ts.unix_secs(), 1_600_000_000);
        assert_eq!(ts.nanos(), 117_440_512);
        assert_eq!(ts.to_string(), "2020-09-13 12:26:40.117440512 +0000 UTC");

        let epoch = tai64n::stamp(0, 0);
        assert_eq!(epoch.to_string(), "1970-01-01 00:00:00 +0000 UTC");
    }

    #[test]
    fn tai64n_now_is_recent() {
        let now = tai64n::now();
        assert!(now.after(&tai64n::stamp(1_672_531_200, 0)));
        assert!(!now.after(&tai64n::stamp(4_102_444_800, 0)));
    }

    #[test]
    fn crypto_reserve_wipes_consumed_bytes() {
        let mut reserve = CryptoReserve {
            bytes: [0xaau8; CRYPTO_RESERVE_SIZE],
            used: 0,
            key: [0; 32],
            seeded: false,
            refills_since_reseed: 0,
        };
        let mut out = [0u8; 32];
        reserve.take(&mut out);
        assert_eq!(out, [0xaa; 32]);
        assert_eq!(reserve.used, 32);
        assert_eq!(&reserve.bytes[..32], &[0u8; 32]);
        assert!(reserve.bytes[32..].iter().all(|&b| b == 0xaa));
    }

    #[test]
    fn volatile_zero_and_guard_wipe_on_drop_and_early_return() {
        let mut buf = [0x5au8; 37];
        volatile_zero(&mut buf);
        assert_eq!(buf, [0u8; 37]);

        // Unaligned sub-slices (every alignment offset mod 8 and short slices).
        for start in 0..9 {
            for len in [0, 1, 3, 7, 8, 9, 15, 19] {
                let mut unaligned = [0xa5u8; 32];
                volatile_zero(&mut unaligned[start..start + len]);
                assert!(unaligned[..start].iter().all(|&b| b == 0xa5));
                assert!(unaligned[start..start + len].iter().all(|&b| b == 0));
                assert!(unaligned[start + len..].iter().all(|&b| b == 0xa5));
            }
        }

        let mut secret = [0x7bu8; 32];
        let res: Result<(), ()> = (|| {
            let mut guard = ZeroizeGuard::new(&mut secret[..]);
            guard[0] = 0x99;
            Err(())?;
            Ok(())
        })();
        assert!(res.is_err());
        assert_eq!(secret, [0u8; 32]);
    }

    #[test]
    fn pick_one_full_u32_range_does_not_collapse_to_zero() {
        let full = range("0-4294967295");
        let mut rng = Rng::from_seed(0x1234_5678_9abc_def0);
        let mut saw_nonzero = false;
        let mut saw_high = false;
        let mut saw_low = false;
        for _ in 0..64 {
            let v = full.pick_one(&mut rng);
            saw_nonzero |= v != 0;
            saw_high |= v >= (1u32 << 31);
            saw_low |= v < (1u32 << 31);
        }
        assert!(saw_nonzero && saw_high && saw_low);

        // Thread-local random path must also avoid collapsing to 0.
        let mut any_nonzero = false;
        for _ in 0..32 {
            any_nonzero |= full.pick_one_random() != 0;
        }
        assert!(any_nonzero);
    }

    #[test]
    fn uint_range_rejects_leading_plus_sign() {
        for bad in ["+0", "+1", "+10-20", "10-+200", "+0-0", "0-+4294967295"] {
            assert_eq!(
                UintRange::from_str(bad),
                Err(RangeParseError::InvalidNumber),
                "{bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn cache_padded_aligns_and_sizes_to_64_bytes() {
        assert_eq!(core::mem::align_of::<CachePadded<AtomicU64>>(), 64);
        assert_eq!(core::mem::size_of::<CachePadded<AtomicU64>>(), 64);

        let mut padded = CachePadded::new(AtomicU64::new(7));
        assert_eq!(padded.load(Ordering::Relaxed), 7);
        *padded.get_mut() = 11;
        assert_eq!(padded.load(Ordering::Relaxed), 11);

        let mut blocks = [[0x5au8; 64]; 4];
        blocks.zeroize();
        assert_eq!(blocks, [[0u8; 64]; 4]);

        let owned_blocks = [[0x3cu8; 64]; 4];
        let mut owned_guard = ZeroizeGuard::new(owned_blocks);
        owned_guard[3][63] = 0x7f;
        drop(owned_guard);
    }
}
