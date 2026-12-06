//! ChaCha20-Poly1305 (RFC 8439) that encrypts and authenticates in one pass,
//! from BoringSSL's assembly: SSE4.1 and AVX2 variants on x86-64, NEON on
//! AArch64. The assembly, its licence (Apache License 2.0) and the script that
//! takes it from ring's pregenerated sources are in `stitched/`. rustc
//! assembles it through `global_asm!`, so no C compiler is involved.
//!
//! As in ring's default build, the entry points carry no CET (`endbr64`) or
//! BTI/PAC landing pads: fine for this crate's builds, which enable neither
//! `-Zcf-protection` nor `-Zbranch-protection`; those would need them back.
//!
//! The data layout and the choice of variant follow ring 0.17.14
//! (`src/aead/chacha20_poly1305/integrated.rs`), which carries this notice:
//!
//! > Copyright 2015-2025 Brian Smith.
//! >
//! > Permission to use, copy, modify, and/or distribute this software for any
//! > purpose with or without fee is hereby granted, provided that the above
//! > copyright notice and this permission notice appear in all copies.
//! >
//! > THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
//! > WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
//! > MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY
//! > SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
//! > WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION
//! > OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN
//! > CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

#[cfg(all(
    target_arch = "x86_64",
    target_pointer_width = "64",
    target_os = "linux"
))]
core::arch::global_asm!(
    include_str!("stitched/chacha20_poly1305_x86_64.s"),
    options(att_syntax, raw)
);

#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_pointer_width = "64",
    target_os = "linux"
))]
core::arch::global_asm!(
    include_str!("stitched/chacha20_poly1305_aarch64.s"),
    options(raw)
);

/// The input half of BoringSSL's `chacha20_poly1305_seal_data`.
#[cfg(any(
    all(
        target_arch = "x86_64",
        target_pointer_width = "64",
        target_os = "linux"
    ),
    all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64",
        target_os = "linux"
    )
))]
#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct SealInput {
    key: [u8; 32],
    counter: u32,
    nonce: [u8; 12],
    /// Ciphertext to authenticate after the message's own (always none here).
    extra_ciphertext: *const u8,
    extra_ciphertext_len: usize,
}

/// The input half of BoringSSL's `chacha20_poly1305_open_data`.
#[cfg(any(
    all(
        target_arch = "x86_64",
        target_pointer_width = "64",
        target_os = "linux"
    ),
    all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64",
        target_os = "linux"
    )
))]
#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct OpenInput {
    key: [u8; 32],
    counter: u32,
    nonce: [u8; 12],
}

/// The output half of both: the tag.
#[cfg(any(
    all(
        target_arch = "x86_64",
        target_pointer_width = "64",
        target_os = "linux"
    ),
    all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64",
        target_os = "linux"
    )
))]
#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct Output {
    tag: [u8; 16],
}

/// Keep in sync with BoringSSL's `chacha20_poly1305_seal_data` and
/// `chacha20_poly1305_open_data`: a routine reads the input and leaves the
/// output in the same memory.
#[cfg(any(
    all(
        target_arch = "x86_64",
        target_pointer_width = "64",
        target_os = "linux"
    ),
    all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64",
        target_os = "linux"
    )
))]
#[repr(C)]
union Data<T: Copy> {
    input: T,
    output: Output,
}

#[cfg(any(
    all(
        target_arch = "x86_64",
        target_pointer_width = "64",
        target_os = "linux"
    ),
    all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64",
        target_os = "linux"
    )
))]
const _: () = {
    assert!(core::mem::size_of::<SealInput>() == 64);
    assert!(core::mem::align_of::<SealInput>() == 16);
    assert!(core::mem::offset_of!(SealInput, counter) == 32);
    assert!(core::mem::offset_of!(SealInput, nonce) == 36);
    assert!(core::mem::offset_of!(SealInput, extra_ciphertext) == 48);
    assert!(core::mem::offset_of!(SealInput, extra_ciphertext_len) == 56);
    assert!(core::mem::size_of::<OpenInput>() == 48);
    assert!(core::mem::align_of::<OpenInput>() == 16);
    assert!(core::mem::offset_of!(OpenInput, counter) == 32);
    assert!(core::mem::offset_of!(OpenInput, nonce) == 36);
    assert!(core::mem::size_of::<Output>() == 16);
    assert!(core::mem::size_of::<Data<SealInput>>() == 64);
    assert!(core::mem::size_of::<Data<OpenInput>>() == 48);
};

#[cfg(any(
    all(
        target_arch = "x86_64",
        target_pointer_width = "64",
        target_os = "linux"
    ),
    all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64",
        target_os = "linux"
    )
))]
struct DataGuard<T: Copy>(Data<T>);

#[cfg(any(
    all(
        target_arch = "x86_64",
        target_pointer_width = "64",
        target_os = "linux"
    ),
    all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64",
        target_os = "linux"
    )
))]
impl<T: Copy> Drop for DataGuard<T> {
    fn drop(&mut self) {
        crate::util::volatile_zero_bytes_of(&mut self.0);
    }
}

// SAFETY: external symbols live in the pregenerated BoringSSL assembly linked
// via `global_asm!` above; callers validate ABI layouts and slice bounds.
#[cfg(all(
    target_arch = "x86_64",
    target_pointer_width = "64",
    target_os = "linux"
))]
unsafe extern "C" {
    fn awg_chacha20_poly1305_seal_sse41(
        out: *mut u8,
        input: *const u8,
        len: usize,
        ad: *const u8,
        ad_len: usize,
        data: *mut Data<SealInput>,
    );
    fn awg_chacha20_poly1305_open_sse41(
        out: *mut u8,
        input: *const u8,
        len: usize,
        ad: *const u8,
        ad_len: usize,
        data: *mut Data<OpenInput>,
    );
    fn awg_chacha20_poly1305_seal_avx2(
        out: *mut u8,
        input: *const u8,
        len: usize,
        ad: *const u8,
        ad_len: usize,
        data: *mut Data<SealInput>,
    );
    fn awg_chacha20_poly1305_open_avx2(
        out: *mut u8,
        input: *const u8,
        len: usize,
        ad: *const u8,
        ad_len: usize,
        data: *mut Data<OpenInput>,
    );
}

// SAFETY: external symbols live in the pregenerated BoringSSL assembly linked
// via `global_asm!` above; callers validate ABI layouts and slice bounds.
#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_pointer_width = "64",
    target_os = "linux"
))]
unsafe extern "C" {
    fn awg_chacha20_poly1305_seal(
        out: *mut u8,
        input: *const u8,
        len: usize,
        ad: *const u8,
        ad_len: usize,
        data: *mut Data<SealInput>,
    );
    fn awg_chacha20_poly1305_open(
        out: *mut u8,
        input: *const u8,
        len: usize,
        ad: *const u8,
        ad_len: usize,
        data: *mut Data<OpenInput>,
    );
}

/// One assembly variant.
#[derive(Clone, Copy)]
pub(super) enum Stitched {
    #[cfg(all(
        target_arch = "x86_64",
        target_pointer_width = "64",
        target_os = "linux"
    ))]
    Sse41,
    #[cfg(all(
        target_arch = "x86_64",
        target_pointer_width = "64",
        target_os = "linux"
    ))]
    Avx2,
    #[cfg(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64",
        target_os = "linux"
    ))]
    Neon,
}

impl Stitched {
    /// The fastest variant this CPU runs, or `None` where only the portable
    /// code can run (an x86-64 without SSE4.1, another architecture).
    pub(super) fn detect() -> Option<Self> {
        #[cfg(all(
            target_arch = "x86_64",
            target_pointer_width = "64",
            target_os = "linux"
        ))]
        {
            use std::arch::is_x86_feature_detected as has;
            // Both variants use SSSE3 and SSE4.1, the AVX2 one also AVX2 and
            // BMI2: the conditions under which ring picks each of them.
            if !(has!("ssse3") && has!("sse4.1")) {
                return None;
            }
            if has!("avx2") && has!("bmi2") {
                return Some(Self::Avx2);
            }
            Some(Self::Sse41)
        }
        #[cfg(all(
            target_arch = "aarch64",
            target_endian = "little",
            target_pointer_width = "64",
            target_os = "linux"
        ))]
        {
            // NEON is part of the AArch64 baseline.
            Some(Self::Neon)
        }
        #[cfg(not(any(
            all(
                target_arch = "x86_64",
                target_pointer_width = "64",
                target_os = "linux"
            ),
            all(
                target_arch = "aarch64",
                target_endian = "little",
                target_pointer_width = "64",
                target_os = "linux"
            )
        )))]
        {
            None
        }
    }

    /// Every variant this CPU runs, by name: the tests check each one.
    #[cfg(test)]
    pub(super) fn supported() -> Vec<(&'static str, Self)> {
        #[allow(unused_mut)]
        let mut all = Vec::new();
        #[cfg(all(
            target_arch = "x86_64",
            target_pointer_width = "64",
            target_os = "linux"
        ))]
        {
            use std::arch::is_x86_feature_detected as has;
            if has!("ssse3") && has!("sse4.1") {
                all.push(("sse41", Self::Sse41));
                if has!("avx2") && has!("bmi2") {
                    all.push(("avx2", Self::Avx2));
                }
            }
        }
        #[cfg(all(
            target_arch = "aarch64",
            target_endian = "little",
            target_pointer_width = "64",
            target_os = "linux"
        ))]
        all.push(("neon", Self::Neon));
        all
    }

    /// Encrypts `message` where it sits and returns the tag over `aad` and the
    /// ciphertext.
    pub(super) fn seal(
        self,
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        message: &mut [u8],
    ) -> [u8; 16] {
        #[cfg(not(any(
            all(
                target_arch = "x86_64",
                target_pointer_width = "64",
                target_os = "linux"
            ),
            all(
                target_arch = "aarch64",
                target_endian = "little",
                target_pointer_width = "64",
                target_os = "linux"
            )
        )))]
        {
            let _ = (key, nonce, aad, message);
            match self {}
        }
        #[cfg(any(
            all(
                target_arch = "x86_64",
                target_pointer_width = "64",
                target_os = "linux"
            ),
            all(
                target_arch = "aarch64",
                target_endian = "little",
                target_pointer_width = "64",
                target_os = "linux"
            )
        ))]
        {
            let mut data = DataGuard(Data {
                input: SealInput {
                    key: *key,
                    counter: 0,
                    nonce: *nonce,
                    extra_ciphertext: core::ptr::null(),
                    extra_ciphertext_len: 0,
                },
            });
            let text = message.as_mut_ptr();
            // SAFETY: the routine reads and rewrites the `message.len()` bytes at
            // `text` (input and output may coincide), reads `aad.len()` bytes of
            // `aad`, and reads `data.0.input` before it leaves the tag in
            // `data.0.output`; `data.0` has the alignment and layout the routine expects.
            unsafe {
                match self {
                    #[cfg(all(
                        target_arch = "x86_64",
                        target_pointer_width = "64",
                        target_os = "linux"
                    ))]
                    Self::Sse41 => awg_chacha20_poly1305_seal_sse41(
                        text,
                        text,
                        message.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut data.0,
                    ),
                    #[cfg(all(
                        target_arch = "x86_64",
                        target_pointer_width = "64",
                        target_os = "linux"
                    ))]
                    Self::Avx2 => awg_chacha20_poly1305_seal_avx2(
                        text,
                        text,
                        message.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut data.0,
                    ),
                    #[cfg(all(
                        target_arch = "aarch64",
                        target_endian = "little",
                        target_pointer_width = "64",
                        target_os = "linux"
                    ))]
                    Self::Neon => awg_chacha20_poly1305_seal(
                        text,
                        text,
                        message.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut data.0,
                    ),
                }
                data.0.output.tag
            }
        }
    }

    /// Decrypts `ciphertext` into `plaintext`, which must be as long, and
    /// returns the tag over `aad` and `ciphertext`. The caller compares it
    /// with the tag received: until then `plaintext` is unauthenticated.
    pub(super) fn open(
        self,
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        ciphertext: &[u8],
        plaintext: &mut [u8],
    ) -> [u8; 16] {
        // SAFETY: `MaybeUninit<u8>` has identical layout to `u8`, and
        // `open_uninit` writes initialized bytes to every slot `0..ciphertext.len()`.
        let uninit = unsafe {
            core::slice::from_raw_parts_mut(
                plaintext.as_mut_ptr().cast::<core::mem::MaybeUninit<u8>>(),
                plaintext.len(),
            )
        };
        self.open_uninit(key, nonce, aad, ciphertext, uninit)
    }

    /// Decrypts `ciphertext` into an uninitialized `plaintext` buffer of the
    /// same length and returns the computed tag over `aad` and `ciphertext`.
    ///
    /// Every byte `0..ciphertext.len()` of `plaintext` is initialized upon
    /// return; the caller must still verify the returned tag before exposing
    /// `plaintext` (or wipe it with `volatile_zero_uninit` on mismatch).
    pub(super) fn open_uninit(
        self,
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        ciphertext: &[u8],
        plaintext: &mut [core::mem::MaybeUninit<u8>],
    ) -> [u8; 16] {
        #[cfg(not(any(
            all(
                target_arch = "x86_64",
                target_pointer_width = "64",
                target_os = "linux"
            ),
            all(
                target_arch = "aarch64",
                target_endian = "little",
                target_pointer_width = "64",
                target_os = "linux"
            )
        )))]
        {
            let _ = (key, nonce, aad, ciphertext, plaintext);
            match self {}
        }
        #[cfg(any(
            all(
                target_arch = "x86_64",
                target_pointer_width = "64",
                target_os = "linux"
            ),
            all(
                target_arch = "aarch64",
                target_endian = "little",
                target_pointer_width = "64",
                target_os = "linux"
            )
        ))]
        {
            assert_eq!(
                ciphertext.len(),
                plaintext.len(),
                "ciphertext and plaintext lengths"
            );
            let mut data = DataGuard(Data {
                input: OpenInput {
                    key: *key,
                    counter: 0,
                    nonce: *nonce,
                },
            });
            let out = plaintext.as_mut_ptr().cast::<u8>();
            // SAFETY: BoringSSL's `chacha20_poly1305_open_*` assembly is
            // write-only on `out` (it never reads uninitialized bytes from
            // `out`) and initializes every byte `0..ciphertext.len()` in that
            // separate, exclusive buffer. It reads `ciphertext.len()` bytes of
            // `ciphertext`, `aad.len()` bytes of `aad`, and `data.0.input`
            // before writing the tag to `data.0.output`; `data.0` matches the
            // expected ABI layout and alignment.
            unsafe {
                match self {
                    #[cfg(all(
                        target_arch = "x86_64",
                        target_pointer_width = "64",
                        target_os = "linux"
                    ))]
                    Self::Sse41 => awg_chacha20_poly1305_open_sse41(
                        out,
                        ciphertext.as_ptr(),
                        ciphertext.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut data.0,
                    ),
                    #[cfg(all(
                        target_arch = "x86_64",
                        target_pointer_width = "64",
                        target_os = "linux"
                    ))]
                    Self::Avx2 => awg_chacha20_poly1305_open_avx2(
                        out,
                        ciphertext.as_ptr(),
                        ciphertext.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut data.0,
                    ),
                    #[cfg(all(
                        target_arch = "aarch64",
                        target_endian = "little",
                        target_pointer_width = "64",
                        target_os = "linux"
                    ))]
                    Self::Neon => awg_chacha20_poly1305_open(
                        out,
                        ciphertext.as_ptr(),
                        ciphertext.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut data.0,
                    ),
                }
                data.0.output.tag
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Stitched;
    use crate::crypto::{ChaCha20Poly1305Cipher, TAG_SIZE};

    /// Every variant this CPU runs seals and opens exactly like the portable
    /// code: every length up to past the largest group of blocks a variant
    /// handles at once, lengths around bigger powers of two, a packet, a whole
    /// GSO run; associated data of many lengths; buffers at unaligned
    /// addresses.
    #[test]
    fn every_variant_matches_the_portable_code() {
        let variants = Stitched::supported();
        if cfg!(any(
            all(
                target_arch = "x86_64",
                target_pointer_width = "64",
                target_os = "linux"
            ),
            all(
                target_arch = "aarch64",
                target_endian = "little",
                target_pointer_width = "64",
                target_os = "linux"
            )
        )) {
            assert!(!variants.is_empty(), "no assembly variant runs on this CPU");
        }
        let mut state = 0x7374_6974_6368_6564_u64;
        let mut fill = |out: &mut [u8]| {
            for chunk in out.chunks_mut(8) {
                let word = crate::util::splitmix64(&mut state).to_le_bytes();
                chunk.copy_from_slice(&word[..chunk.len()]);
            }
        };
        let lengths =
            (0..=640).chain([1023, 1024, 1025, 1419, 1420, 1421, 4095, 4096, 4097, 65535]);
        for len in lengths {
            let mut key = [0u8; 32];
            let mut nonce = [0u8; 12];
            let mut aad = vec![0u8; len % 67];
            let mut plaintext = vec![0u8; len];
            fill(&mut key);
            fill(&mut nonce);
            fill(&mut aad);
            fill(&mut plaintext);

            let mut expected = vec![0u8; len + TAG_SIZE];
            ChaCha20Poly1305Cipher::portable(&key)
                .seal(&mut expected, &nonce, &aad, &plaintext)
                .unwrap();
            let (ciphertext, tag) = expected.split_at(len);

            let offset = len % 4;
            for (name, variant) in &variants {
                let mut sealed = vec![0u8; offset + len];
                sealed[offset..].copy_from_slice(&plaintext);
                let sealed_tag = variant.seal(&key, &nonce, &aad, &mut sealed[offset..]);
                assert_eq!(&sealed[offset..], ciphertext, "{name} seal, length {len}");
                assert_eq!(&sealed_tag[..], tag, "{name} seal tag, length {len}");

                let mut opened = vec![0u8; offset + len];
                let opened_tag =
                    variant.open(&key, &nonce, &aad, ciphertext, &mut opened[offset..]);
                assert_eq!(
                    &opened[offset..],
                    &plaintext[..],
                    "{name} open, length {len}"
                );
                assert_eq!(&opened_tag[..], tag, "{name} open tag, length {len}");
            }
        }
    }
}
