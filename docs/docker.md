# Docker & Podman guide

`amnezia-rs` ships a single multi-architecture Alpine 3.24 container image (`amd64`, `arm64`, `armv7`) designed to run on Linux hosts (Docker / Podman) and MikroTik RouterOS 7.

## Image layout & design

- **Base:** `alpine:3.24` with `iptables` and `iptables-legacy` (auto-selected at runtime).
- **Binary:** Static musl binary installed at `/usr/local/bin/amnezia-rs` with a `/amnezia-rs` symlink.
- **Entrypoint contract:** Uses `CMD ["/entrypoint.sh"]` with **no** `ENTRYPOINT`. [`docker/entrypoint.sh`](../docker/entrypoint.sh) is a 16-line POSIX wrapper that `exec`s the built-in Rust container runtime `amnezia-rs container "$@"` (`src/container/`). RouterOS `/container` launches `CMD` directly without choking on entrypoint wrappers, while Linux users can override `CMD` to run `amnezia-rs` CLI commands directly.
- **Documentation & notices inside the image:** `/config/README.txt` and `/usr/share/doc/amnezia-rs/{LICENSE,THIRD-PARTY-NOTICES}`.

## Building the image

### From source (`Dockerfile`)

```sh
docker build -t amnezia-rs:local .
```

The default `release` stage compiles the static musl binary inside `rust:1.100.1-alpine` and copies only the static executable, `/entrypoint.sh`, `/config/README.txt`, and license notices into the minimal runtime image.

### Prebuilt musl binary + RouterOS `.tar` (`docker/build-image.sh`)

To cross-compile locally with `cargo` (faster and supports `amd64`, `arm64`, `armv7` via `rust-lld`) and export a RouterOS-compatible `docker save` archive:

```sh
AWG_ARCH=amd64 bash docker/build-image.sh    # amd64 (default), arm64, or armv7
```

Outputs (gitignored):
- `docker/amnezia-rs-image.tar` — flat single-manifest OCI archive for RouterOS `/container add file=...`
- `docker/amnezia-rs-image.meta` — tag, architecture, target triple, byte size, and SHA-256 checksum

> **Why `build-image.sh` passes `--provenance=false --sbom=false`:** BuildKit attaches provenance/SBOM attestation manifests by default, wrapping `index.json` in a nested index that MikroTik RouterOS 7 rejects. Disabling attestations produces a flat single-manifest tarball validated by [`tools/release/check-archive.py`](../tools/release/check-archive.py).

To bake a static UAPI config into a private local image (never push baked private images to a public registry):

```sh
AWG_CONF=/path/to/awg0.uapi AWG_ADDR_FILE=/path/to/awg0.addr bash docker/build-image.sh
```

`docker/build-image.sh` always bakes `AWG_CONF` and `AWG_ADDR_FILE` into `/etc/amneziawg/awg0.conf` and `/etc/amneziawg/awg0.addr` (fixed filename `awg0`). If you override `AWG_IFACE` to another interface name on a baked image, mount `/config` or set `AWG_CONF=/etc/amneziawg/awg0.conf` (and `AWG_ADDR` if needed).

## Profile discovery & auto-detection

At container startup, [`docker/entrypoint.sh`](../docker/entrypoint.sh) delegates via `exec` to `amnezia-rs container` (`src/container/`), which resolves the tunnel profile in this order:

1. **`AWG_KEY` environment variable** — an inline `vpn://...` key, JSON export, or `.conf` profile passed via `-e AWG_KEY=...` (any files in `/config` are ignored with a log notice). `amnezia-rs container` converts and validates it in memory (`ZeroizeGuard` wipes secret buffers on drop) and removes `AWG_KEY` from the child daemon's environment so it does not appear in `/proc/<pid>/environ`, though the variable remains visible in `docker inspect` and RouterOS `/export`.
2. **A single regular file in `/config`** (ignoring dotfiles and `/config/README.txt`) — if multiple files are present, startup aborts with `FATAL`.
   - **Raw UAPI file:** detected automatically if the file contains a line starting with `private_key=` and no `[Interface]` header; passed directly to the daemon without running `convert`. Raw UAPI files accept Unix LF and CRLF line endings (bare mid-line CR and non-empty lines after a blank line are rejected), and do **not** inherit any baked `/etc/amneziawg/<iface>.addr` file (pass tunnel CIDRs via `AWG_ADDR` when needed).
   - **`.conf` / JSON / `vpn://` file:** converted and validated in memory (equivalent to `amnezia-rs convert --no-mtu`) without touching disk. See [`README.md`](../README.md#convert-inputs----config-format) for `.conf` key rules (`wg-quick` keys warned & ignored; unknown keys rejected) and enforced AWG parameter constraints.
3. **Baked profile** — `/etc/amneziawg/<iface>.conf` (and `.addr`, or `AWG_CONF`), if built into the image.

**Secret handoff to the daemon:** `amnezia-rs container` passes the validated UAPI configuration over an anonymous `memfd` (`WG_CONFIG_FD=3`) with zero disk writes on standard Linux kernels. Only when `memfd_create` is unavailable (or when `AWG_BIN` points to an external daemon binary for non-raw profiles) does it fall back to an `O_NOFOLLOW` mode-`0600` temporary file inside `AWG_RUNTIME_DIR` (`/dev/shm/amnezia-rs`, mode `0700`), deleting it immediately once the UAPI socket is ready (and on error/exit) and warning if `AWG_RUNTIME_DIR` (`/dev/shm/amnezia-rs`) is not backed by `tmpfs`.

Amnezia subscription keys (Amnezia Premium / Amnezia Free) carry no WireGuard/AWG tunnel parameters and are rejected.

## Running as an AmneziaWG client / VPN gateway

Put one `.conf`, Amnezia JSON export, `vpn://` text file, or raw UAPI file into `./config/` and start the container:

```sh
docker run -d --name amnezia-rs \
  --restart unless-stopped \
  --cap-add=NET_ADMIN \
  --device=/dev/net/tun \
  --sysctl net.ipv4.ip_forward=1 \
  -v "$PWD/config:/config:ro" \
  ghcr.io/br0adcast/amnezia-rs:latest
```

If the tunnel carries IPv6 addresses, also add `--sysctl net.ipv6.conf.all.forwarding=1`.

### What `AWG_MODE=client` configures

1. **Validate inputs, single-parse profile, & compute `WG_MTU`:** Validates `AWG_IFACE` (`1..15` chars matching `[A-Za-z0-9_][A-Za-z0-9_.-]*`, rejecting `/`, `..`, leading `-`/`.`, whitespace, and globs), `AWG_MODE`, `AWG_NAT`, and `AWG_BLOCK_UNROUTED_FAMILY`, parses the profile once via `ConfigFile::parse` + a staging `Device` (producing `EffectiveConfig` while enforcing all AWG parameter constraints), verifies `$IFACE` does not pre-exist before touching routes, and selects `WG_MTU` by precedence: `WG_MTU` env var -> raw UAPI first-line `mtu=N` (stripped during conversion for `.conf`/JSON/`vpn://` profiles) -> automatic `derive_mtu`. The automatic formula calculates `fit = fit_wire - 32 - s4 - max_content_padding_addition`, where `32` B is the fixed WireGuard transport header (`16` B) + Poly1305 tag (`16` B) and `fit_wire` starts at `underlay_mtu - outer` (`28` B if all active endpoints are IPv4, `48` B if any is IPv6/non-numeric or no active endpoint is configured, using the tightest applicable underlay interface MTU across endpoints) and tightens below `S1+148`, `S2+92`, or `S3+64` if handshake-collision-avoidance padding would push a boundary packet past `underlay_mtu - outer`. When `fit >= 1280`, it selects `1280`; when `fit < 1280`, it lowers to `fit` (floored at `576`) on IPv4-only tunnels or keeps `1280` with a fragmentation warning when the tunnel carries IPv6.
2. **Phase 1 routing (BEFORE launching the daemon):** Evaluates active peers (skipping removed/no-op/self-key dummy peers), detects full-tunnel coverage (literal `0.0.0.0/0` / `::/0` or `u128` CIDR-coalesced split-default covers such as `0.0.0.0/1` + `128.0.0.0/1` or `::/1` + `8000::/1`), and detects any split-tunnel `allowed_ip` overlapping an active peer endpoint (rejecting exact `/32` or `/128` endpoint conflicts):
   - Pins every required or overlapped peer endpoint (`/32` or `/128`) via its underlay route, preserving `via`, `dev`, P2P/on-link routes, and `onlink` flags, and reusing existing underlay host pins across restarts in a surviving sidecar network namespace.
   - In full-tunnel mode, removes **all** existing underlay default routes (including higher-metric routes) in each requested full-tunnel family **and**—unless `AWG_BLOCK_UNROUTED_FAMILY=off`—in the complementary unrequested address family as well (skipping IPv6 cleanly when `/proc/sys/net/ipv6` is absent or `disable_ipv6=1`).
3. **Launch daemon, probe UAPI readiness, & assign addresses:** Spawns `amnezia-rs -f <iface>` with `WG_CONFIG_FD=3` (`memfd`, or mode-`0600` temp fallback), monitors daemon liveness (failing closed if the daemon exits early), probes `/var/run/amneziawg/<iface>.sock` (`get=1\n\n` -> `errno=0\n\n`), removes any temporary fallback file immediately, brings `$IFACE` up, and assigns tunnel CIDRs (failing closed on non-`EEXIST` errors).
4. **Configure NAT & bidirectional TCP MSS clamping:**
   - Unless `AWG_NAT=off`, adds source NAT on egress out `awg0` (IPv4 `SNAT --to-source <tun_ip>` with `MASQUERADE` fallback; IPv6 `MASQUERADE` with `SNAT` fallback when an IPv6 tunnel address is present) and prunes stale client NAT rules from earlier starts. `AWG_NAT=auto` logs a warning if NAT cannot be configured; `AWG_NAT=on` fails closed (`exit 1`).
   - Independently probes the `mangle` table (so MSS clamping still runs even when `AWG_NAT=off` or `iptable_nat` is absent) and clamps TCP MSS in both directions on `awg0`, pruning stale `--set-mss` rules.
5. **Phase 2 routing, fail-closed guards, `ip_forward`, `ready:` milestone & teardown:**
   - Installs tunnel routes (`0.0.0.0/0`, `::/0`, split-default leaves paired with an underlying `unreachable` default guard so tunnel loss stays fail-closed, and specific `allowed_ip` prefixes).
   - Installs `unreachable` default routes for any requested full-tunnel family lacking a tunnel address and for any unrouted complementary family when `AWG_BLOCK_UNROUTED_FAMILY=on` (preventing cleartext underlay leaks on single-family tunnels).
   - Enables `net.ipv4.ip_forward=1` (and `net.ipv6.conf.all.forwarding=1` when the tunnel has a global IPv6 address and kernel IPv6 is enabled) **only after** endpoint pins, default flushes, NAT/MSS rules, and routes are in place.
   - Logs `[entrypoint] ready: <iface> up and policy installed (pid=...)` and `[entrypoint] setup complete; waiting on daemon pid=...`, forwards `SIGTERM`/`SIGINT` to the daemon, and tears down only container-owned state (`AppliedState`: sysctls, firewall rules, and non-guard routes) on shutdown.
   - Fails closed (`exit 1`, flushing and blocking underlay defaults in full-tunnel mode) if endpoint pinning, default removal, address assignment, UAPI readiness, or required NAT (`AWG_NAT=on`) fails, or if no requested full-tunnel family has a tunnel address.
   - *Note:* Kernel routes and NAT rules are computed from the startup profile only; live UAPI peer/endpoint edits via `awg set` modify daemon state without rewriting container routes.

## Container sidecar pattern (`--network=container:...`)

To route another container's traffic exclusively through the VPN tunnel, attach it to the `amnezia-rs` network namespace:

```sh
docker run -d --name app \
  --network=container:amnezia-rs \
  alpine:3.24 sleep infinity
```

With `--network=container:amnezia-rs`:
- The sidecar container shares `awg0` and all routes configured by `entrypoint.sh`.
- Publish any ports needed for `app` on the `amnezia-rs` container itself (not on `app`).
- If the `amnezia-rs` container restarts, recreate or restart attached `--network=container:...` containers so they rebind to the new network namespace.

## Running as an AmneziaWG server (`AWG_MODE=server`)

Put a server `.conf` (with `ListenPort`, `Address`, AWG obfuscation parameters, and `0..N` `[Peer]` sections without `Endpoint`) or a raw UAPI file into `./server-config/`:

```ini
[Interface]
PrivateKey = <server_base64_private_key>
ListenPort = 51820
Address = 10.8.0.1/24
Jc = 4
Jmin = 40
Jmax = 70
S1 = 15
S2 = 25
S3 = 18
S4 = 12
H1 = 100000-100099
H2 = 200000-200099
H3 = 300000-300099
H4 = 400000-400099

[Peer]
PublicKey = <client1_base64_public_key>
AllowedIPs = 10.8.0.2/32

[Peer]
PublicKey = <client2_base64_public_key>
AllowedIPs = 10.8.0.3/32
```

Run the container with `AWG_MODE=server` and expose the UDP `ListenPort`:

```sh
docker run -d --name amnezia-server \
  --restart unless-stopped \
  --cap-add=NET_ADMIN \
  --device=/dev/net/tun \
  --sysctl net.ipv4.ip_forward=1 \
  -e AWG_MODE=server \
  -p 51820:51820/udp \
  -v "$PWD/server-config:/config:ro" \
  ghcr.io/br0adcast/amnezia-rs:latest
```

### What `AWG_MODE=server` configures

1. **Single-parse analysis, `memfd` handoff, & UAPI readiness:** Parses the startup profile once, verifies `$IFACE` does not pre-exist, launches `amnezia-rs -f <iface>` via `WG_CONFIG_FD=3` (or mode-`0600` temp fallback), waits for `/var/run/amneziawg/<iface>.sock` UAPI readiness, brings `$IFACE` up, assigns `Address` (or `AWG_ADDR`) to `awg0` (failing closed on non-`EEXIST` errors), and pins any active peer endpoint overlapped by a non-default `allowed_ip`.
2. **Tagged egress `MASQUERADE`:** Unless `AWG_NAT=off`, installs outbound `MASQUERADE` on the container's default egress interface (`eth0`) for IPv4 (and IPv6 when the tunnel has a global IPv6 address), tagging rules with the comment `amnezia-rs:server-nat:<iface>` (with automatic fallback to untagged `MASQUERADE` when `xt_comment` is unavailable) so stale egress rules are pruned and torn down without removing unrelated operator NAT rules. `AWG_NAT=auto` warns if NAT cannot be configured, `AWG_NAT=on` fails closed (`exit 1`), and `AWG_NAT=off` skips NAT when forwarding un-NATted client subnets to a router/VPC that already routes the VPN CIDR back to the container.
3. **Independent TCP MSS clamping:** Independently probes the `mangle` table and clamps TCP MSS in both directions on `awg0` (remains enabled even when `AWG_NAT=off`).
4. **Startup-only peer routes, `ip_forward`, & ownership-tracked teardown:** Installs kernel routes for every non-default peer `allowed_ip` from the startup profile out `awg0`, ignoring any `0.0.0.0/0`, `::/0`, or default-covering split prefixes (such as `0.0.0.0/1` + `128.0.0.0/1`) with a `WARN` log so the server never hijacks its own underlay default route, enables IPv4/IPv6 forwarding, logs `ready:` and `setup complete;`, and removes container-owned routes, firewall rules, and sysctls on `SIGTERM`/`SIGINT` teardown. Live UAPI peer additions do not add container kernel routes automatically.

## Environment variables

| Variable | Default | Description |
|---|---|---|
| `AWG_MODE` | `client` | `client` (outbound gateway/sidecar) or `server` (multi-peer responder, egress NAT, ignores default and default-covering `allowed_ip` routes). |
| `AWG_KEY` | unset | Inline `vpn://...` key, JSON export, or `.conf` profile. Takes precedence over `/config` files; removed from the child daemon environment, though visible in `docker inspect` and RouterOS `/export`. |
| `AWG_NAT` | `auto` | `auto` installs client `awg0` SNAT/MASQUERADE or server underlay egress MASQUERADE (warns if unavailable); `on` requires NAT and fails closed (`exit 1`) if unavailable; `off` skips NAT while keeping forwarding and MSS clamping. |
| `AWG_BLOCK_UNROUTED_FAMILY` | `on` | Client full-tunnel mode only (`on` or `off`). When `on`, requesting full-tunnel routing in one IP family (`0.0.0.0/0`, `::/0`, or split-default equivalents) also pins endpoints, flushes underlay defaults, and installs `unreachable` for the unrouted complementary family (skipped automatically if kernel IPv6 is disabled). Set `off` to leave the unrouted family's underlay default route open. |
| `AWG_IFACE` | `awg0` | TUN interface name (`1..15` chars matching `[A-Za-z0-9_][A-Za-z0-9_.-]*`, no `/` or `..`; also sets UAPI socket `/var/run/amneziawg/<iface>.sock`). Because the image uses `CMD ["/entrypoint.sh"]` with no `ENTRYPOINT`, override via `-e AWG_IFACE=wg0` (or explicit `/entrypoint.sh wg0`), **not** `docker run <image> wg0`. |
| `AWG_ADDR` | from profile | Space- or comma-separated tunnel CIDRs (`10.8.0.2/32` or `10.8.0.1/24 fd00::1/64`). Overrides `.addr` from `convert`. Raw UAPI files in `/config` do **not** inherit baked `/etc/amneziawg/<iface>.addr`: set `AWG_ADDR` whenever `awg0` needs addresses (mandatory for client full-tunnel mode; optional in split-tunnel or server setups if managed externally, otherwise `awg0` stays unaddressed). |
| `WG_MTU` | auto (`1280`) | Explicit TUN MTU (`68..=65535`). Overrides raw UAPI first-line `mtu=N` and automatic overhead calculation (up to `1280`, lowered down to `576` on IPv4-only tunnels when needed). |
| `LOG_LEVEL` | `info` | Controls **daemon** log verbosity only (`verbose`/`debug`, `error`, `silent`; default `info` maps to daemon `error`). Entrypoint `[entrypoint]` messages are always logged regardless of `LOG_LEVEL`. |
| `WG_WORKERS` | `min(cpus, 2)` | Number of `awg-crypto-0..N-1` worker threads (`1..=64`). `1` keeps the dataplane single-threaded. |
| `WG_UDP_OFFLOAD` | `1` | `1` enables UDP GSO/GRO socket offloads where supported; `0` disables them. |

### Internal / test container variables

| Variable | Default | Description |
|---|---|---|
| `AWG_CONTAINER_BIN` | auto-detected | Override binary path executed by [`docker/entrypoint.sh`](../docker/entrypoint.sh) (`exec "$BIN" container "$@"`). |
| `AWG_BIN` | self executable | Override daemon binary path spawned by `amnezia-rs container` (uses `--config` temp fallback instead of `WG_CONFIG_FD=3` for non-raw profiles). |
| `AWG_CONFIG_DIR` | `/config` | Profile directory scanned when `AWG_KEY` is unset. |
| `AWG_CONF` | `/etc/amneziawg/<iface>.conf` | Baked profile fallback path. |
| `AWG_RUNTIME_DIR` | `/dev/shm/amnezia-rs` | Temporary runtime directory (mode `0700`) used only when `memfd_create` is unavailable or `AWG_BIN` is overridden. |
| `AWG_PROC_SYS_IPV6` | `/proc/sys/net/ipv6` | Sysctl root path for IPv6 availability and forwarding checks. |
| `AWG_SYS_CLASS_NET` | `/sys/class/net` | Sysfs network interface root used to probe underlay and TUN MTUs. |
| `AWG_TUN_WAIT_TICKS` | `100` | Number of `100 ms` poll ticks (`10s` default) waiting for daemon interface creation and UAPI socket readiness. |

## Direct CLI invocation

Because the image defines `CMD ["/entrypoint.sh"]` without `ENTRYPOINT`, passing any command overrides `/entrypoint.sh` cleanly:

```sh
# Print version
docker run --rm ghcr.io/br0adcast/amnezia-rs:latest amnezia-rs --version

# Convert a .conf, JSON, or vpn:// profile on stdin without installing Rust locally
docker run --rm -i ghcr.io/br0adcast/amnezia-rs:latest \
  amnezia-rs convert - < profile.conf > awg0.uapi

# Inspect live UAPI state from the host by bind-mounting /var/run/amneziawg
# (with -v /tmp/awg-run:/var/run/amneziawg on the container; directory is 0755 owned by daemon UID and socket is 0700 owner-only)
printf 'get=1\n\n' | sudo socat - UNIX-CONNECT:/tmp/awg-run/awg0.sock
```
