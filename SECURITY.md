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
- Component (`crypto`, `awg`, `device`, `ipc`, `convert`, `docker/entrypoint.sh`)
- Clear reproduction steps or proof-of-concept packet/config input
- Potential impact (authentication bypass, memory/CPU DoS, key leakage, privilege escalation)

## Security design notes

- **Authentication & anti-replay:** Implements Noise-IK handshakes, BLAKE2s MAC1/MAC2 cookies, and RFC 6479 64-bit sliding anti-replay windows per session keypair.
- **Under-load handshake rate limiting:** Enforces a per-source IP token bucket (`20 pkt/s`, burst `5`, `1s` idle eviction) under handshake load after MAC2 verification unless `disable_cookies=true` is explicitly configured.
- **Secret handling:** Secret key types (`PrivateKey`, `PresharedKey`, `HeaderCipherKey`) use constant-time comparison and volatile zeroization (`volatile_zero`). The userspace `CryptoReserve` CSPRNG seeds from OS `getrandom`, rotates its 256-bit ChaCha20 key on every 4 KiB refill, re-seeds from OS `getrandom` every `16 MiB`, wipes consumed slices immediately, and zeroizes on `Drop`.
- **Audit notice:** As noted in [`README.md`](README.md#provenance-and-disclaimer), `amnezia-rs` was written predominantly by large language models under author direction and review. Treat any deployment critically and audit the source for your threat model.
