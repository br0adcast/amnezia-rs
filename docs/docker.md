# Docker & Podman guide

`amnezia-rs` ships a single multi-architecture Alpine 3.24 container image (`amd64`, `arm64`, `armv7`) designed to run on Linux hosts (Docker / Podman) and MikroTik RouterOS 7.

## Image layout & design

- **Base:** `alpine:3.24` with `iptables` and `iptables-legacy` (auto-selected at runtime).
- **Binary:** Static musl binary installed at `/usr/local/bin/amnezia-rs` with a `/amnezia-rs` symlink.
- **Entrypoint contract:** Uses `CMD ["/entrypoint.sh"]` with **no** `ENTRYPOINT`. RouterOS `/container` launches `CMD` directly without choking on entrypoint wrappers, while Linux users can override `CMD` to run `amnezia-rs` CLI commands directly.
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

## Profile discovery & auto-detection

At container startup, [`docker/entrypoint.sh`](../docker/entrypoint.sh) resolves the tunnel profile in this order:

1. **`AWG_KEY` environment variable** — a `vpn://...` export string passed via `-e AWG_KEY=...` (any files in `/config` are ignored with a log notice; note that environment variables are visible in `docker inspect` and RouterOS `/export`).
2. **A single regular file in `/config`** (ignoring `/config/README.txt`) — if multiple files are present, startup aborts with `FATAL`.
   - **Raw UAPI file:** detected automatically if the file contains a line starting with `private_key=` and no `[Interface]` header; passed directly to `amnezia-rs --config` without running `convert`.
   - **`.conf` / JSON / `vpn://` file:** converted at runtime via `amnezia-rs convert --no-mtu` into `/dev/shm/amnezia-rs` (`0700` tmpfs in RAM). If `/dev/shm` is not a `tmpfs` mount, the entrypoint logs a warning that temporary converted credentials touch the container rootfs.
3. **Baked profile** — `/etc/amneziawg/<iface>.conf` (and `.addr`), if built into the image.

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

1. Starts `amnezia-rs -f <iface> --config <conf>` with `WG_MTU` computed from the underlay interface MTU, outer IP/UDP overhead (`28` B IPv4, `48` B IPv6/hostname), `s4`, and max `content_padding_addition` (capped at `1280` unless a smaller underlay forces an IPv4-only floor down to `576`).
2. Brings up the TUN interface (`awg0`), applies tunnel CIDRs, and enables IPv4/IPv6 forwarding.
3. Unless `AWG_NAT=off`, adds source NAT (`SNAT --to-source <tun_ip>` or `MASQUERADE`) on egress out `awg0` (plus IPv6 `MASQUERADE` if an IPv6 tunnel address is present).
4. Unconditionally clamps TCP MSS in both directions on `awg0` (this remains enabled even when `AWG_NAT=off`).
5. For `0.0.0.0/0` or `::/0`, evaluates tunnel address availability and endpoint pinning independently by address family:
   - Pins any same-family peer endpoint (`/32` or `/128`) via the container's default gateway before replacing default routes.
   - Removes **all** existing underlay default routes in each requested full-tunnel family (including higher-metric routes) so traffic cannot fall back to the underlay while the tunnel is up or if `awg0` disappears in a surviving sidecar network namespace.
   - Installs the default route via `awg0` when the tunnel carries an address in that family, or installs `unreachable` for a requested full-tunnel family that lacks a tunnel address (preventing underlay leaks for single-family tunnels with dual-stack `AllowedIPs = 0.0.0.0/0, ::/0`).
   - Fails closed (`exit 1`) if a required same-family endpoint pin fails, underlay default removal fails, or no requested full-tunnel family has a tunnel address.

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

1. Assigns `Address` (or `AWG_ADDR`) to `awg0`.
2. Unless `AWG_NAT=off`, installs outbound `MASQUERADE` on the container's default egress interface (`eth0`) for IPv4 (and IPv6 when the tunnel has a global IPv6 address). Set `AWG_NAT=off` when forwarding un-NATted client subnets to a router/VPC that already routes the VPN CIDR back to the container.
3. Unconditionally clamps TCP MSS in both directions on `awg0` (this remains enabled even when `AWG_NAT=off`).
4. Installs kernel routes for every peer `allowed_ip` out `awg0`. Any `0.0.0.0/0` or `::/0` `allowed_ip` in server mode is ignored with a `WARN` log so the server never hijacks its own underlay default route.

## Environment variables

| Variable | Default | Description |
|---|---|---|
| `AWG_MODE` | `client` | `client` (outbound gateway/sidecar) or `server` (multi-peer responder, egress NAT, ignores default `allowed_ip`). |
| `AWG_KEY` | unset | Inline `vpn://...` key. Takes precedence over `/config` files; visible in container config inspection and `/export`. |
| `AWG_NAT` | `auto` | `auto` or `on` installs client `awg0` SNAT/MASQUERADE or server underlay egress MASQUERADE; `off` skips NAT while keeping forwarding and MSS clamping. |
| `AWG_IFACE` | `awg0` | TUN interface name (also selectable as positional `$1`, and sets UAPI socket `/var/run/amneziawg/<iface>.sock`). |
| `AWG_ADDR` | from profile | Space-separated tunnel CIDRs (`10.8.0.2/32` or `10.8.0.1/24 fd00::1/64`). Overrides `.addr` from `convert`; required for raw UAPI or `.conf` without `Address=`. |
| `WG_MTU` | auto (`1280`) | Explicit TUN MTU (`68..=65535`). Overrides profile `mtu=` and entrypoint overhead calculation. |
| `LOG_LEVEL` | `info` | Container/daemon log verbosity (`verbose`/`debug`, `error`, `silent`; `info` (default) logs entrypoint steps while mapping daemon logs to `error`). |
| `WG_WORKERS` | `min(cpus, 2)` | Number of `awg-crypto-N` worker threads (`1..=64`). `1` keeps the dataplane single-threaded. |
| `WG_UDP_OFFLOAD` | `1` | `1` enables UDP GSO/GRO socket offloads where supported; `0` disables them. |

## Direct CLI invocation

Because the image defines `CMD ["/entrypoint.sh"]` without `ENTRYPOINT`, passing any command overrides `/entrypoint.sh` cleanly:

```sh
# Print version
docker run --rm ghcr.io/br0adcast/amnezia-rs:latest amnezia-rs --version

# Convert a .conf, JSON, or vpn:// profile on stdin without installing Rust locally
docker run --rm -i ghcr.io/br0adcast/amnezia-rs:latest \
  amnezia-rs convert - < profile.conf > awg0.uapi

# Inspect live UAPI state from the host by bind-mounting /var/run/amneziawg
# (with -v /tmp/awg-run:/var/run/amneziawg on the container)
printf 'get=1\n\n' | socat - UNIX-CONNECT:/tmp/awg-run/awg0.sock
```
