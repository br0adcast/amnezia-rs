//! AmneziaWG 3.x obfuscation layer (Phase 2).
//!
//! Files mirror the AWG features layered over WireGuard: `header` (H1-H4 type
//! randomization + S1-S4 padding, T2.1), `junk` (T2.2), `obfchain` (T2.3) and
//! `hdrprot` (T2.4). All of them consume the validated [`crate::device::device::AwgParams`]
//! populated by the T1.13 UAPI/IPC layer.

pub mod hdrprot;
pub mod header;
pub mod junk;
pub mod obfchain;
pub(crate) mod relay;

pub use hdrprot::{protect, unprotect, HeaderProtectionCipher};
pub use header::{
    validate_header_config, HeaderConfig, MessageKind, WireLayout, DEFAULT_UDP_WINDOW,
};
pub use junk::{junk_packets, junk_packets_random};
pub use obfchain::{Obf, ObfChain, ObfChainError};
