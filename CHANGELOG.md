# Changelog

All notable changes to `amnezia-rs` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Built-in Rust container runtime (`amnezia-rs container [IFACE]`):** Replaced the ~2,400-line shell/AWK entrypoint with a compiled Rust container runtime (`src/container/`) behind a 16-line [`docker/entrypoint.sh`](docker/entrypoint.sh) compatibility wrapper (`#73`, `#96`–`#99` / PRs `#100`–`#103`): single-parse `EffectiveConfig` analysis via `ConfigFile::parse` + staging `Device`, overflow-safe `u128` CIDR cover coalescing, handshake-collision-aware MTU engine, zero-disk `memfd` (`WG_CONFIG_FD=3`) config handoff with `0600`/`O_NOFOLLOW` temp fallback in `AWG_RUNTIME_DIR`, `/var/run/amneziawg/<iface>.sock` UAPI readiness probe, `ready:` milestone log, async-signal-safe `SIGTERM`/`SIGINT` forwarding, ownership-tracked `AppliedState` teardown, and tagged server egress `MASQUERADE` (`amnezia-rs:server-nat:<iface>`) pruning with `xt_comment` fallback.
- **Release supply-chain hardening (`#86` / PR `#104`):** Added SLSA build provenance attestations (`actions/attest-build-provenance@v4.2.2`) for release binaries, tarballs, `SHA256SUMS`, and GHCR multi-arch manifests; multi-arch RouterOS archive smoke testing (`tools/release/smoke-archive.sh`); raw multi-arch manifest list validation (`tools/release/check-manifest.py`); Rust toolchain parity checking (`tools/release/check-toolchain.py`); `Dockerfile` `.cargo/config.toml` copy in `builder`; and an atomic 5-job release workflow (promoting floating `:X.Y`/`:latest` tags by verified digest only after draft GitHub Release finalization, verified by `tools/release/check-release-flow.py`).

### Security
- **Availability under load & dataplane hardening (`#81`–`#85` / PRs `#90`, `#92`–`#95`):** Added transient RX error recovery, bounded shutdown and route-sweep waits, lazy peer DH computation, dataplane backpressure and bounded recycled buffer pools, `RecvBatch` overflow fix, `65,507`-byte IPv4 UDP payload caps on `S1`–`S4` and handshake wire-size collision rejection (`S1+148`/`S2+92`/`S3+64`), non-zero lower bounds (`lo >= 1`) on enabled timing/keepalive/attempt ranges, bounded cookie reply amplification, `0755` UAPI parent directory ownership/mode validation with `0700` socket permissions, `amnezia-rs convert --no-dns`, stderr warnings on ignored `wg-quick` `.conf` keys, and ARM64 NEON QEMU CI tests alongside stricter archive, pure-Rust, and supply-chain checks.

### Fixed
- **UAPI framing alignment (`#82` / PR `#94`):** Aligned UAPI EOF and CRLF framing across the daemon and container analyzer (supporting CRLF line endings while rejecting bare mid-line CR).
- **Test-suite and harness reliability (`#87` / PR `#91`):** Hardened route-blocked assertions, added IPv6 dataplane tests, and fixed E2E and performance test harnesses.

### Changed
- **Documentation and static-PIE CI verification (`#88`):** Updated `README.md`, `CHANGELOG.md`, `SECURITY.md`, and `docs/` with current AWG parameter constraints, `.conf` key handling, runtime/parser bounds, environment variable tables, container/release flows, and benchmark provenance, and enforced `amd64` static-PIE (`ET_DYN`) verification in CI and release workflows.

## [0.1.2] - 2026-12-05

### Security
- **Handshake DoS, rate limiter, and key zeroization (#47, #61):** Keyed `RateLimiter` by IPv6 `/64` prefix with an `8,192`-entry fail-closed cap, eliminated duplicate X25519 work on invalid initiations, added bounded/throttled cookie replies with uniform random-trailer sampling, bounded `peer.udp_window`, enabled crate `zeroize` features and immediate `Snapshot` clearing on `Device::close()` / `params_mut()`, capped `ObfChain` length and tag counts, and hardened pre-`MAC1` RX filtering with atomic `snapshot_gen`.
- **UAPI, CLI, and socket lifecycle hardening (#45, #61, #66, #71, #79):** Redacted secret values on malformed UAPI and `--config` errors, enforced atomic `Device::ipc_set` capacity validation with live-bind rollback on `listen_port`/`fwmark` failure, staged `--config` across `daemonize()` via `memfd` with `setsid()` + `FD_CLOEXEC`, validated inherited `WG_UAPI_FD` descriptors (`S_IFSOCK`, `AF_UNIX`, `SOCK_STREAM`, `SO_ACCEPTCONN`, `getsockname` path matching) while preserving bind-time `(st_dev, st_ino)` ownership across `daemonize()` (`WG_UAPI_FILE_ID`) and avoiding speculative `unlink` in standalone `UapiListener::from_fd`, and enforced UAPI UTF-8, idle-timeout, buffer, `EMFILE`, and `MSG_NOSIGNAL` bounds.
- **Fail-closed container routing and secret cleanup (#30, #49, #62, #65, #72):** Overhauled `docker/entrypoint.sh` to block unrouted address families by default (`AWG_BLOCK_UNROUTED_FAMILY=on`, opt-out `off`), pin peer endpoints and flush underlay defaults *before* daemon launch, fail closed on early daemon exit, TUN wait timeout, and pre-daemon validation errors (without disrupting an already-running `$IFACE` tunnel), handle split defaults, endpoint overlaps, P2P/`onlink`/multi-peer/mapped-IPv4/scoped-IPv6 endpoints, `WG_MTU < 1280` / `disable_ipv6=1`, and clean converted secrets immediately after `$IFACE` appears.
- **Supply chain, notices, and archive validation (#11, #14, #50, #62, #67):** Pinned all GitHub Actions to 40-char commit SHAs, split `release.yml` into least-privilege jobs validating `CHANGELOG.md` before publishing, enforced pure-Rust dependencies in `deny.toml` and `check-pure-rust.py`, updated `THIRD-PARTY-NOTICES` with BoringSSL/CloudFlare/ring Apache-2.0 attribution and `NOTICE*` files, and hardened `check-archive.py` with two-pass OCI whiteout semantics and FIFO/traversal/binary-parity checks.

### Fixed
- **Dataplane correctness and concurrency (#8, #9, #48, #61):** Fixed inverted TCP GSO `CWR` flag (now set on segment `0` only) and IPv4 `ihl`/`DF=0` checks, synchronized `Device::up()` with `Down`-configured `listen_port`/`fwmark`, prevented control-thread TX stalls via non-blocking UDP sends + `tx_wake_fd`, unmapped IPv4-mapped IPv6 endpoints, serialized `Peer::clear_src_on_tx`, coalesced `HandshakeNeeded`, disambiguated exact-size/trailed handshakes under `random_trailers`, reset `udp_window` on partial-batch and handshake `EMSGSIZE`, and aligned `S1`–`S4` / `UintRange` / CIDR prefix-length validation.
- **Profile converter (`amnezia-rs convert`) reliability (#7, #31, #38, #46, #61):** Made output staging atomic with safe backup/rollback and `0600` permissions, added `.conf` `FwMark` support, enforced fail-closed unknown key/section and strict RFC 4648 base64 / RFC 8259 JSON / toggle validation, fixed JSON `lookup()` fallback on empty/`null` values, alias precedence, and `allowed_ips: []`, and bounded input size before UTF-8 decoding.
- **Container & test-suite reliability (#10, #51, #77):** Added real-kernel `unshare` netns tests (including Alpine 3.24 BusyBox in CI), fixed exact zero-loss assertions and namespace isolation in interop/soak harnesses, and fixed test-harness races in `CloseGuard::drop` and `entrypoint_profile.sh`.

### Changed
- **Documentation and release notes (#12, #13, #15, #52):** Aligned `README.md`, `docs/docker.md`, `docs/mikrotik-routeros.md`, `docs/architecture.md`, and `docs/testing-and-benchmarking.md` with current container, MTU, NAT, bare-metal, and security behavior, and wired `CHANGELOG.md` extraction into GitHub Release notes.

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
