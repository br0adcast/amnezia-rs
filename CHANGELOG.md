# Changelog

All notable changes to `amnezia-rs` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1] - 2026-12-04

### Fixed
- **Transport/handshake exact-size collision without `RandomTrailers` (#1):** Avoid allocating handshake/keypair local indices inside `H1`–`H3` (bounded to 64 redraws), and pad outbound transport datagrams by 16 bytes of standard WireGuard zero content padding whenever `random_trailers` is disabled and the wire length would otherwise match `S1 + 148`, `S2 + 92`, or `S3 + 64`. Prevents silent drops (including 100% loss of 52-byte TCP ACKs when `S2 = S4 + 4` and the receiver index falls in `H2`) while preserving full wire compatibility with unpatched `amneziawg-go` peers and kernel modules.

## [0.1.0] - 2026-12-04

### Added
- **Pure-Rust AmneziaWG 3+ & WireGuard daemon (`amnezia-rs`):** Full protocol and UAPI parity with `amneziawg-go` (`08fe3d33`), including `H1`–`H4`, `S1`–`S4`, `Jc`/`Jmin`/`Jmax`, `I1`–`I5` obfuscation chains, raw ChaCha20 header protection, content padding addition, random trailers, randomized timers, `disable_cookies`, and Linux sticky sockets (`IP_PKTINFO`/`IPV6_PKTINFO`).
- **Multi-threaded Linux dataplane:** Separate `awg-tun`, `awg-udp`, `awg-tun-write`, and `awg-crypto-N` (`WG_WORKERS`) threads, `sendmmsg`/`recvmmsg` batching, TUN `IFF_VNET_HDR` + UDP GSO/GRO offloads (`WG_UDP_OFFLOAD`), userspace TCP `Coalescer`, `SessionEntry` batch deduplication, and `OpenBatch::Inline` fast path.
- **Cryptography & CSPRNG:** Pregenerated BoringSSL stitched ChaCha20-Poly1305 assembly (`x86_64` SSE4.1/AVX2, `aarch64` NEON via `core::arch::global_asm!`), portable `chacha20` + 64-bit Poly1305 (`src/crypto/poly1305.rs`) fallback (with `chacha20poly1305` for XChaCha20-Poly1305 cookies), `CryptoReserve` TLS ChaCha20 fast-key-erasure CSPRNG, and `dlmalloc` global allocator.
- **Under-load handshake rate limiter:** Per-source IP token bucket (`20 pkt/s`, burst `5`, `1s` idle GC) matching `amneziawg-go`.
- **Profile converter (`amnezia-rs convert`):** Auto-detects and validates client & server `.conf` files (`ListenPort`, `0..N` `[Peer]` blocks with optional `Endpoint`), Amnezia JSON exports, and `vpn://` keys into `--config` UAPI bodies + address files (`0600` mode).
- **Universal container (`Dockerfile`, `docker/entrypoint.sh`):** Alpine 3.24 multi-arch image (`amd64`, `arm64`, `armv7`) for Linux Docker/Podman and MikroTik RouterOS 7 supporting `AWG_MODE=client` and `AWG_MODE=server`, automatic MTU overhead calculation, NAT, bidirectional TCP MSS clamping, and raw UAPI detection.
- **Benchmarks, E2E & release tooling:** Zero-dependency `benches/dataplane.rs`, `tests/container/*.sh`, isolated netns Gate 1/Gate 2/`server_mode_e2e.sh`, `tests/e2e/soak.sh`, `tests/perf/bench.sh`, static musl binary/tarball builders, `check-archive.py`, `THIRD-PARTY-NOTICES` generator, and GitHub Actions CI/Release workflows.
