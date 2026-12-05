# Security policy

## Supported versions

| Version | Supported |
|---|---|
| `0.1.x` | Yes |

## Reporting a vulnerability

Please **do not** open public GitHub issues for suspected security vulnerabilities.

Report security vulnerabilities privately through **GitHub Private Vulnerability Reporting**:

- Open a draft security advisory at [https://github.com/br0adcast/amnezia-rs/security/advisories/new](https://github.com/br0adcast/amnezia-rs/security/advisories/new) (Security tab -> **Advisories** -> **Report a vulnerability**).

Include as much of the following as you can:
- Affected version or commit SHA
- Component (`crypto`, `awg`, `device`, `ipc`, `convert`, `container` / `src/container/`, `docker/entrypoint.sh`)
- Clear reproduction steps or proof-of-concept packet/config input
- Potential impact (authentication bypass, memory/CPU DoS, key leakage, privilege escalation)

## Security design notes

- **Authentication & anti-replay:** Implements Noise-IK handshakes, BLAKE2s MAC1/MAC2 cookies, and RFC 6479 8,128-packet sliding anti-replay windows (`128 × 64-bit` ring with 64-bit counters) per session keypair.
- **Under-load handshake rate limiting:** Enforces a per-source token bucket normalized to IPv4 `/32` or IPv6 `/64` prefixes (`20 pkt/s`, burst `5`, `1s` idle eviction, capped at `8,192` buckets with fail-closed rejection when full) under handshake load after MAC2 verification unless `disable_cookies=true` is explicitly configured. Cookie replies are also rate-limited and capped to the triggering datagram length to avoid reflection amplification.
- **Secret handling:** Secret key types (`PrivateKey`, `PresharedKey`, `HeaderCipherKey`) use constant-time comparison, redacted `Debug`, and explicit volatile zeroization (`volatile_zero`). The RustCrypto crates (`chacha20`, `chacha20poly1305`, `poly1305`, `blake2`) are compiled with their `zeroize` features enabled, and owning/staging containers (`ConfigFile`, `Stage`, `StagedPeer`, `UapiConn`, `UapiRequest`, `Conversion`, `NativeInterface`, `NativePeer`, `AwgParams`, `Handshake`, `CookieChecker`, `CookieGenerator`, `ChaCha20Poly1305Cipher`, and `ZeroizeGuard`-wrapped secret strings/buffers) zeroize stored key material on `Drop` or `Device::close()`. `Keypair` wipes its session keys via Rust drop glue on its cached `ChaCha20Poly1305Cipher` fields (`send_cipher` and `recv_cipher`), and `Device::close()` and `Device::params_mut()` immediately clear cached snapshots and publish `Snapshot::empty()`. Startup `ConfigFile` contents are wiped and dropped before `device.run()` begins, and `ZeroizeGuard` plus anonymous `memfd` (`WG_CONFIG_FD`) handoff minimize secret lifetime in both `daemonize()` and `amnezia-rs container`. The userspace `CryptoReserve` CSPRNG seeds from OS `getrandom`, rotates its 256-bit ChaCha20 key on every 4 KiB refill, re-seeds from OS `getrandom` every `16 MiB`, wipes consumed slices immediately, and zeroizes on `Drop`. *Limitations:* `PrivateKey`, `PresharedKey`, and `HeaderCipherKey` are `Copy` value types (so transient stack copies outside `ZeroizeGuard` or owning structs are not automatically zeroed on drop), and the vendored `x86_64` BoringSSL stitched ChaCha20-Poly1305 assembly (`src/crypto/stitched/chacha20_poly1305_x86_64.s`) does not zero its 320-byte stack spill frame in its function epilogue.
- **Audit notice:** As noted in [`README.md`](README.md#provenance-and-disclaimer), `amnezia-rs` was written predominantly by large language models under author direction and review. Treat any deployment critically and audit the source for your threat model.
