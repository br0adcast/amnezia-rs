# amnezia-rs

[![CI](https://github.com/br0adcast/amnezia-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/br0adcast/amnezia-rs/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)
![Platforms: Linux | RouterOS 7](https://img.shields.io/badge/platforms-Linux%20%7C%20RouterOS%207-informational.svg)
![Pure Rust](https://img.shields.io/badge/dependencies-pure%20Rust-orange.svg)

A userspace [AmneziaWG](https://github.com/amnezia-vpn/amneziawg-go) (`3+` / WireGuard) client and server daemon, profile converter, and universal multi-architecture container (`amd64`, `arm64`, `armv7`) written in Rust for Linux and MikroTik RouterOS 7.

## Provenance and disclaimer

`amnezia-rs` was written predominantly by large language models, directed and reviewed by its author.

It is published as open source under the [MIT License](LICENSE) with no warranty of any kind. Before trusting it with production networks or traffic that matters, audit the source code and validate it in your own environment.

## Features

- **WireGuard & AmneziaWG 3+ protocol parity:** Implements standard WireGuard alongside the full AmneziaWG 3+ obfuscation suite (`H1`–`H4` header type randomization, `S1`–`S4` prefix padding, `Jc`/`Jmin`/`Jmax` junk packets, `I1`–`I5` signature/obfuscation chains, raw ChaCha20 header protection, content padding addition, random trailers, randomized handshake timers, and `disable_cookies`), verified against `amneziawg-go` golden vectors and live interop tests.
- **Client and multi-peer server modes:** Runs both as a client and as a multi-peer responder (`ListenPort`, `0..N` peers, dynamic endpoint learning). The universal Alpine container handles `AWG_MODE=client` and `AWG_MODE=server`, NAT, bidirectional TCP MSS clamping, and routing automatically.
- **Built-in profile converter (`amnezia-rs convert`):** Converts AmneziaWG client or server `.conf` files, Amnezia JSON exports, and `vpn://` keys into validated daemon `--config` files and tunnel address lists.
- **Multi-threaded Linux dataplane:** Separates TUN reads (`awg-tun`), UDP socket reads (`awg-udp`), TUN writes (`awg-tun-write`), and crypto workers (`awg-crypto-N`), with `sendmmsg`/`recvmmsg` batching, `IFF_VNET_HDR` + UDP GSO/GRO + userspace TCP coalescing, and Linux sticky sockets (`IP_PKTINFO`/`IPV6_PKTINFO`).
- **Under-load handshake rate limiter:** Enforces a per-source token bucket (IPv4 `/32` or IPv6 `/64` prefix, `20 pkt/s`, burst `5`, `1s` idle eviction, bounded at `8,192` entries) under handshake load after MAC2 verification (`disable_cookies` bypasses it when configured).
- **Pure-Rust crate policy & stitched assembly:** [`deny.toml`](deny.toml) bans native C/C++ build helpers (`cc`, `cmake`, `pkg-config`, `bindgen`, `cxx`, etc.), and CI runs [`tools/release/check-pure-rust.py`](tools/release/check-pure-rust.py) across all three Linux musl targets to reject any `*-sys` crate, native `links` attribute, or unaudited `build.rs`. ChaCha20-Poly1305 uses pregenerated BoringSSL stitched assembly (`x86_64` SSE4.1/AVX2 and `aarch64` NEON via `core::arch::global_asm!`) with a pure-Rust portable fallback.
- **Small static footprint:** Compiles to a stripped static-PIE musl binary on `x86_64` (`ET_DYN`, no `PT_INTERP`, enforced in CI; ~`1.6 MiB`) and static musl binaries on `arm64` and `armv7` (`ET_EXEC`, no `PT_INTERP`), packaged into RouterOS-compatible OCI image tarballs for `amd64`, `arm64`, and `armv7`.

## Performance

Measured on `v0.1.0` (`9b55885`, Rust `1.100.1`, static-PIE `x86_64` musl) on a virtualized Linux host across isolated `unshare` network namespaces (`veth` MTU `1700`, tunnel MTU `1420`, median of 3 `iperf3` runs via [`tests/perf/bench.sh`](tests/perf/bench.sh)) against pinned upstream `amneziawg-go` (`08fe3d33`):

| Setup (`client <-> server`) | Profile | Throughput (A->B / B->A) | Combined Daemon CPU%/Gbit | UDP 1 Gbit/s Loss & CPU |
|---|---|---:|---:|---:|
| `amnezia-rs <-> amnezia-rs` | Full AWG (TCP 4-stream) | **13,484 / 13,326 Mbit/s** | **34.0 / 34.6** | `0.000%` loss, **89.2% / 88.2%** CPU |
| `amneziawg-go <-> amneziawg-go` | Full AWG (TCP 4-stream) | 9,827 / 9,762 Mbit/s | 51.7 / 52.1 | `0.142% / 0.143%` loss, 202.8% / 203.0% CPU |
| `amnezia-rs <-> amnezia-rs` | Full AWG (TCP 1-stream) | **13,155 / 13,626 Mbit/s** | **34.1 / 34.2** | `0.000%` loss, **91.2% / 88.4%** CPU |
| `amneziawg-go <-> amneziawg-go` | Full AWG (TCP 1-stream) | 9,229 / 9,373 Mbit/s | 46.3 / 45.7 | `0.075% / 0.099%` loss, 205.6% / 205.4% CPU |
| `amnezia-rs <-> amnezia-rs` | Pure WG (TCP 1-stream) | **12,858 / 13,566 Mbit/s** | **32.1 / 31.4** | `0.000% / 0.006%` loss, **84.0% / 81.6%** CPU |
| `amneziawg-go <-> amneziawg-go` | Pure WG (TCP 1-stream) | 10,334 / 10,361 Mbit/s | 38.6 / 39.3 | `0.103% / 0.029%` loss, 197.1% / 197.5% CPU |

- **~37% higher TCP 4-stream throughput** at **~34% lower CPU per Gbit/s**, and **~2.3x lower CPU on 1 Gbit/s UDP** with `0.000%` loss compared to `amneziawg-go` in the same full-AWG test harness.
- Mixed pairs (`amnezia-rs <-> amneziawg-go`) reach `11.0–12.5 Gbit/s` TCP across both initiator and responder roles.
- **`Combined Daemon CPU%/Gbit` formula:** `combined_cpu_pct / (throughput_mbit / 1000)`, where `combined_cpu_pct` is `server_cpu% + client_cpu%` summed across all threads of both daemons (`100%` = 1 CPU core).
- **Reproduce:** `WG_MTU=1420 AWG_PERF_TCP_STREAMS=4 AWG_PERF_DURATION=5 AWG_PERF_RUNS=3 AWG_PERF_UDP_BW=1G bash tests/perf/bench.sh` (set `AWG_PERF_TCP_STREAMS=1` for the 1-stream rows).
- Stripped musl release binary sizes (measured on `main` with Rust `1.100.1`, including the built-in `amnezia-rs container` runtime; all under the 5 MiB CI cap): `x86_64` static-PIE (`ET_DYN`, no `PT_INTERP`): **~`1.6 MiB`** (`1,677,112` bytes); `arm64` static (`ET_EXEC`, no `PT_INTERP`): **~`1.3 MiB`** (`1,400,400` bytes); `armv7` static (`ET_EXEC`, no `PT_INTERP`): **~`1.4 MiB`** (`1,430,276` bytes).

See [`docs/testing-and-benchmarking.md`](docs/testing-and-benchmarking.md) for microbenchmark (`cargo bench --bench dataplane`) and `tests/perf/bench.sh` instructions.

## Quick start

### 1. Linux bare-metal

Build from source (requires Rust `1.100.1` per [`rust-toolchain.toml`](rust-toolchain.toml) and the static `musl` target):

```sh
rustup target add x86_64-unknown-linux-musl
cargo build --release --locked --target x86_64-unknown-linux-musl
sudo install -m 0755 target/x86_64-unknown-linux-musl/release/amnezia-rs /usr/local/bin/amnezia-rs
```

Prepare a root-only config directory (`0700`), convert a client or server `.conf`, Amnezia JSON export, or `vpn://` key, then start the daemon:

```sh
sudo install -d -m 0700 /etc/amneziawg
sudo amnezia-rs convert profile.conf --out /etc/amneziawg/awg0.conf --address-out /etc/amneziawg/awg0.addr
sudo amnezia-rs -f awg0 --config /etc/amneziawg/awg0.conf
```

In another terminal, bring the interface up and configure addresses/routes (or use `awg` against `/var/run/amneziawg/awg0.sock`):

```sh
sudo ip link set awg0 up
for cidr in $(sudo cat /etc/amneziawg/awg0.addr); do sudo ip addr add "$cidr" dev awg0; done
sudo ip route replace 10.8.0.0/24 dev awg0
```

### 2. Linux Docker (client & server)

**Client / VPN gateway:**

```sh
mkdir -p ./config
cp client.conf ./config/client.conf
chmod 600 ./config/client.conf

docker run -d --name amnezia-rs \
  --cap-add=NET_ADMIN \
  --device=/dev/net/tun \
  --sysctl net.ipv4.ip_forward=1 \
  -v "$PWD/config:/config:ro" \
  ghcr.io/br0adcast/amnezia-rs:latest
```

**AmneziaWG server:**

```sh
mkdir -p ./server-config
cp server.conf ./server-config/server.conf
chmod 600 ./server-config/server.conf

docker run -d --name amnezia-server \
  --cap-add=NET_ADMIN \
  --device=/dev/net/tun \
  --sysctl net.ipv4.ip_forward=1 \
  -e AWG_MODE=server \
  -p 51820:51820/udp \
  -v "$PWD/server-config:/config:ro" \
  ghcr.io/br0adcast/amnezia-rs:latest
```

See [`docs/docker.md`](docs/docker.md) for container sidecar networking (`--network=container:...`), all environment variables, building local images, and direct CLI usage.

### 3. MikroTik RouterOS 7

Multi-architecture container tarballs (`amd64`, `arm64`, `armv7`) and registry tags on `ghcr.io/br0adcast/amnezia-rs` support both **RouterOS VPN client** and **RouterOS VPN server** deployments. Follow the step-by-step guide in [`docs/mikrotik-routeros.md`](docs/mikrotik-routeros.md).

## CLI, configuration & UAPI reference

```text
amnezia-rs [-f/--foreground] INTERFACE-NAME [--config FILE]
amnezia-rs convert <INPUT|-> [--out FILE] [--address-out FILE] [--no-mtu] [--no-dns]
amnezia-rs container [IFACE]
amnezia-rs --version
amnezia-rs --help
```

### Environment variables (daemon)

| Variable | Default | Description |
|---|---|---|
| `WG_MTU` | `1280` | Initial TUN MTU (`68..=65535`). Overrides `--config` first-line `mtu=N` and `1280`. |
| `LOG_LEVEL` | `error` | `error`, `verbose`/`debug`, or `silent`. Daemonized background runs retain stdio only when `LOG_LEVEL` is non-empty and not `silent`. |
| `WG_WORKERS` | `min(cpus, 2)` | Crypto pool threads (`1..=64`). `1` runs the dataplane inline on the control thread. |
| `WG_UDP_OFFLOAD` | `1` | `1` enables kernel UDP GSO/GRO offloads when supported; `0` disables them. |

#### Internal / supervisor daemon variables

| Variable | Description |
|---|---|
| `WG_TUN_FD` | Pre-opened TUN file descriptor inherited across daemonization or supervisor exec. |
| `WG_UAPI_FD` | Pre-bound listening UNIX socket descriptor inherited across daemonization. |
| `WG_UAPI_FILE_ID` | `(st_dev, st_ino)` identity paired with `WG_UAPI_FD` so the daemonized child verifies ownership before unlinking on exit. |
| `WG_CONFIG_FD` | File descriptor (e.g. anonymous `memfd` fd `3` from `amnezia-rs container` or fd `5` across `daemonize()`) carrying the startup `--config` body without disk writes. |
| `WG_PROCESS_FOREGROUND` | Set to `1` by `daemonize()` to mark the re-exec'd child process as already detached. |

Container-specific variables (`AWG_MODE`, `AWG_KEY`, `AWG_NAT`, `AWG_BLOCK_UNROUTED_FAMILY`, `AWG_IFACE`, `AWG_ADDR`, and internal/test overrides) are documented in [`docs/docker.md`](docs/docker.md).

### `convert` inputs & `--config` format

- **Accepted inputs:** AmneziaWG client or server `.conf` files (`[Interface]` with optional `ListenPort`, `Address`, `MTU`, `FwMark`, AWG keys, plus `0..N` `[Peer]` blocks with optional `Endpoint`), Amnezia JSON exports, and `vpn://` keys (`qCompress` + base64url). Auto-detected without flags; `-` reads `stdin`.
- **Unsupported inputs:** Amnezia subscription keys (Amnezia Premium / Free) contain account tokens rather than tunnel settings and are rejected cleanly.
- **Output format:** Optional first line `mtu=N` (omitted by `--no-mtu`) followed by a validated WireGuard/AmneziaWG UAPI `set` body (no `set=1` header). Hostnames in `Endpoint` are resolved to numeric `ip:port` at convert time because the UAPI parser accepts numeric socket addresses only; `--no-dns` refuses hostname endpoints that require DNS resolution. Output files are written with mode `0600`.
- **`.conf` key handling:**
  - Recognized `[Interface]` keys: `PrivateKey`, `Address`, `ListenPort`, `FwMark`, `MTU`, plus AWG keys `Jc`, `Jmin`, `Jmax`, `S1`–`S4`, `H1`–`H4`, `I1`–`I5`, `HeaderProtectionKey`, `ContentPaddingAddition`, `RandomTrailers`, `RekeyAfterTime`, `RekeyTimeout`, `RejectAfterTime`, `KeepaliveTimeout`, `MaxHandshakeAttempts`, `DisableCookies`.
  - Recognized `[Peer]` keys: `PublicKey`, `PresharedKey`, `AllowedIPs`, `Endpoint`, `PersistentKeepalive`.
  - Documented `wg-quick`-only `[Interface]` keys (`DNS`, `Table`, `PreUp`, `PostUp`, `PreDown`, `PostDown`, `SaveConfig`) emit a warning on stderr and are ignored (never executed).
  - Unknown keys, unknown sections, and duplicate `[Interface]` sections fail closed without echoing secret values.
- **Runtime UAPI control:** The daemon serves the standard UAPI UNIX socket at `/var/run/amneziawg/<iface>.sock` (socket mode `0700`; parent directory `/var/run/amneziawg` validated/created at mode `0755`, owned by the process UID and non-group/world-writable) for live inspection and reconfiguration via `awg`/`wg` (`get=1`, `set=1`). Deleting the socket file triggers graceful shutdown.

### Enforced AWG parameter constraints & runtime limits

The following AWG parameter constraints are enforced on UAPI `set`, `--config`, `convert`, and `amnezia-rs container` (intentional stricter-than-`amneziawg-go` security/safety bounds are marked):

- `H1`–`H4` ranges must not overlap.
- When `header_protection_key` is non-zero, every `S1`–`S4` must be `>= 12` (`HEADER_CIPHER_NONCE_SIZE`).
- `jmin <= jmax` always; `jc <= 128` (`MAX_JUNK_COUNT`); when `jc > 0`, `jmax <= 65,507` (`MAX_JUNK_SIZE`) *(stricter than `amneziawg-go`)*.
- `S1`–`S4` are bounded so every packet fits the `65,507`-byte IPv4 UDP payload limit (`s1 <= 65359`, `s2 <= 65415`, `s3 <= 65443`, `s4 <= 65475`) *(stricter than `amneziawg-go`)*.
- Exact wire-size collisions across `S1 + 148`, `S2 + 92`, and `S3 + 64` are rejected so initiation, response, and cookie-reply classification is always unambiguous *(stricter than `amneziawg-go`)*.
- Enabled timing/attempt ranges (`rekey_after_time`, `rekey_timeout`, `reject_after_time`, `keepalive_timeout`, `max_handshake_attempts`) require `lo >= 1` (`0`/`0-0` disables the override; `0-N` with `N > 0` is rejected) *(stricter than `amneziawg-go`)*.
- `I1`–`I5` `ObfChain` limits: spec length `<= 131,072` bytes, `<= 256` tags, expanded payload `<= 65,507` bytes.

**Runtime & parser limits:**
- `convert` input, JSON exports, and unpacked `vpn://` payloads are capped at `1 MiB` (`1,048,576` bytes), with JSON nesting depth capped at `64`.
- UAPI listener (`/var/run/amneziawg/<iface>.sock`): `4,096` max concurrent clients, `64 MiB` max request size, `128 MiB` total queued bytes across clients, `30s` idle timeout; CRLF line endings are accepted while bare mid-line CR is rejected.
- Device caps: `65,536` max peers, `8,192` rate-limiter buckets, `1..=64` crypto workers, `68..=65535` TUN MTU, and bounded dataplane buffer pools.

## Documentation

- [`docs/docker.md`](docs/docker.md) — Building, Linux Docker/Podman client & server usage, sidecars, environment variables, and direct CLI invocation.
- [`docs/mikrotik-routeros.md`](docs/mikrotik-routeros.md) — Step-by-step RouterOS 7 client and server setup, MTU/MSS tuning, routing/BGP, NAT/firewall rules, updates, and troubleshooting.
- [`docs/architecture.md`](docs/architecture.md) — Multi-threaded dataplane, GSO/GRO & TCP coalescing, stitched crypto & CSPRNG, rate limiter, radix trie, and module map.
- [`docs/testing-and-benchmarking.md`](docs/testing-and-benchmarking.md) — Running unit/golden/privileged TUN tests, container checks, E2E interop, soak tests, microbenchmarks, and `perf` profiling.
- [`docs/private-data-check.md`](docs/private-data-check.md) — Offline Betterleaks & manual pre-push privacy review procedure.
- [`ROADMAP.md`](ROADMAP.md) — Known gaps and planned enhancements.
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — Development setup, dependency policy, and review checklist.
- [`SECURITY.md`](SECURITY.md) — Vulnerability reporting policy.
- [`CHANGELOG.md`](CHANGELOG.md) — Release history.

## Contributing and contact

Contributions, bug reports, and architecture discussions are welcome via [GitHub Issues](https://github.com/br0adcast/amnezia-rs/issues) and [Pull Requests](https://github.com/br0adcast/amnezia-rs/pulls). Please read [`CONTRIBUTING.md`](CONTRIBUTING.md) before submitting changes.

To report a security issue privately, use GitHub Private Vulnerability Reporting as described in [`SECURITY.md`](SECURITY.md).

## License

`amnezia-rs` is licensed under the [MIT License](LICENSE) (`Copyright (c) 2026 br0adcast`; includes upstream WireGuard copyright notices).

Third-party Rust crate licenses and container package notices are compiled in [`THIRD-PARTY-NOTICES`](THIRD-PARTY-NOTICES).

## Supporting the project

If you find this project useful and would like to support continued work on it, donations are welcome at any of the addresses below:

| Network | Address | Assets |
|---|---|---|
| Bitcoin | `18X7UsTVEGonjHPGVyevJU96jARrBagK37` | BTC |
| EVM (Ethereum, Polygon, BNB Chain, Arbitrum, Optimism, Base) | `0x56733ab43bB3BB1e6F95A7c1b39169ED7B51f59A` | USDT, USDC, ETH and the network's own coin |
| TRON (TRC20) | `TUcbET5oq94czC8NuhR3FAev877PxnmRGP` | USDT, TRX |
| TON | `UQAAY_8tn4pEUGTFFEnT6M46OJCLD9783saMDxSiI6rBB9rm` | TON, USDT |
| Solana | `7Ci6wb1HyHexdXYqhNZEEfNqmCvkgpJYJGTUKtuFjFk2` | USDC, SOL |
