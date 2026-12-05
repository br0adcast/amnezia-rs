# MikroTik RouterOS 7 guide (Client & Server)

`amnezia-rs` runs on RouterOS 7 devices that support the `container` package:

- **ARM64 (`arm64`):** e.g., CCR2004, CCR2116, hAP ax², hAP ax³
- **ARMv7 (`armv7`):** e.g., hAP ac², hAP ac³, RB4011, RB3011
- **x86_64 (`amd64`):** MikroTik Cloud Hosted Router (CHR) and x86 routers

*(MIPS devices such as hEX / hEX S lack RouterOS container support; ARMv5 support is tracked in [`ROADMAP.md`](../ROADMAP.md). Note that CHR with the free license caps forwarding at ~1 Mbit/s — useful for functional testing only, not throughput benchmarks.)*

> **RouterOS version note:** Commands in this guide are tested on **RouterOS 7.23+**. Parameters such as `mountlists=`, `envlists=`, `mode=ro`, and `restart-policy=` were introduced in RouterOS **7.18–7.20+**. On older 7.x releases, substitute `mounts=` for `mountlists=`, `envlist=` for `envlists=`, and omit `mode=ro` and `restart-policy=` / `restart-interval=`.

---

## 1. Enable containers once

Install MikroTik's `container` package matching your RouterOS version, enable container device-mode, and confirm when prompted (hardware button or power cycle):

```routeros
/system/device-mode/update container=yes
```

Configure a temporary extraction directory (use external USB/NVMe storage such as `usb1` on routers with small internal flash) and set the container registry if pulling directly from GitHub Container Registry:

```routeros
/container/config/set registry-url=https://ghcr.io tmpdir=usb1/tmp
```

---

## 2. Obtain or build the container image

You have three ways to get the image onto RouterOS:

1. **Pull from GitHub Container Registry (once a release is published):** use `remote-image=br0adcast/amnezia-rs:latest` in `/container/add` (with `registry-url=https://ghcr.io` from step 1).
2. **Upload a prebuilt release tarball:** download `amnezia-rs-<version>-<arch>.tar` (`arm64`, `armv7`, or `amd64`) from GitHub Releases, upload it to RouterOS Files, and pass `file=amnezia-rs-<version>-<arch>.tar` instead of `remote-image=...`.
3. **Build the RouterOS `.tar` image yourself** on any Linux x86_64 machine with Rust (`rustup`) and Docker:

```sh
# 1. Add the musl target for your router (cross-linking uses rust-lld, no cross-gcc needed)
rustup target add aarch64-unknown-linux-musl       # arm64 routers
# rustup target add armv7-unknown-linux-musleabihf # armv7 routers
# rustup target add x86_64-unknown-linux-musl      # x86 / CHR

# 2. One-time QEMU binfmt setup on an x86_64 host when building arm64 or armv7 images
#    (needed so Alpine's `apk add` can run inside the foreign-arch container layer)
docker run --privileged --rm tonistiigi/binfmt --install arm64,arm

# 3. Build the static musl binary, assemble the Alpine image, and write the RouterOS tarball
AWG_ARCH=arm64 bash docker/build-image.sh          # or armv7 / amd64

# 4. (Optional) Verify the archive matches RouterOS requirements (manifest.json, arch, CMD)
python3 tools/release/check-archive.py docker/amnezia-rs-image.tar arm64
```

`docker/build-image.sh` writes `docker/amnezia-rs-image.tar` (a `docker save` archive with BuildKit provenance/SBOM attestations disabled so RouterOS accepts it) and `docker/amnezia-rs-image.meta` (size and SHA-256). Official GitHub Release assets and GHCR multi-arch manifests also include SLSA build provenance attestations verifiable with `gh attestation verify`, while the RouterOS `.tar` archives themselves keep `--provenance=false --sbom=false` so RouterOS `/container add file=` accepts them. Upload `docker/amnezia-rs-image.tar` to RouterOS Files (WinBox, WebFig, or SFTP) and reference it with `file=amnezia-rs-image.tar`. See [`docs/docker.md`](docker.md#prebuilt-musl-binary--routeros-tar-dockerbuild-imagesh) for all build options.

---

## 3. Create the container bridge and `veth` interface

Create an isolated bridge for containers and attach a `veth` interface:

```routeros
/interface/bridge/add name=containers
/ip/address/add address=172.17.0.1/24 interface=containers
/interface/veth/add name=veth-awg address=172.17.0.2/24 gateway=172.17.0.1
/interface/bridge/port/add bridge=containers interface=veth-awg
```

In RouterOS's default firewall, `action=masquerade out-interface-list=WAN` and the default forward chain allow `172.17.0.0/24` outbound access. If your router uses custom firewall or NAT rules scoped only to your LAN subnet, add `172.17.0.0/24` to your outbound NAT and forward allow rules.

*(If you run both a client container and a server container on the same router, add a second `veth` on the same bridge, e.g. `172.17.0.3/24`, with `gateway=172.17.0.1`.)*

---

## 4. Part A — Client setup

### A1. Supply the client profile

You need an AmneziaWG tunnel configuration for a self-hosted server: a `.conf` file, an Amnezia JSON export, a `vpn://` key, or a raw UAPI file. *(Amnezia subscription keys — Amnezia Premium / Amnezia Free — carry no tunnel settings and are rejected.)*

`docker/entrypoint.sh` delegates directly to the built-in `amnezia-rs container` runtime (`src/container/`), which validates `.conf` files and hands the UAPI configuration to the daemon in memory via `memfd` (`WG_CONFIG_FD=3`, falling back to `/dev/shm/amnezia-rs` only if `memfd_create` is unavailable). Documented `wg-quick`-only `[Interface]` keys (`DNS`, `Table`, `PreUp`, `PostUp`, `PreDown`, `PostDown`, `SaveConfig`) emit a warning and are ignored, while unknown keys fail closed; see [`README.md`](../README.md#convert-inputs----config-format) for `.conf` key rules and enforced AWG parameter constraints.

**Recommended — read-only `/config` mount (keeps keys out of `/export`):**

```routeros
/file/add type=directory name=usb1/awg-config
/container/mounts/add list=awg-config src=/usb1/awg-config dst=/config mode=ro
```

Upload **one** profile file into `usb1/awg-config` (via WinBox, WebFig, or SFTP). Do not leave two or more profile files in the directory — the container aborts if multiple files are present.

*(Note: RouterOS only copies image files such as `/config/README.txt` into a mount source directory when that directory does not exist beforehand. Because `/file/add` creates `usb1/awg-config` first, `README.txt` will not appear there — that is normal.)*

**Alternative — `AWG_KEY` environment variable:**

```routeros
/container/envs/add list=amnezia-client-env key=AWG_KEY value="vpn://..."
```

`AWG_KEY` is convenient for quick tests (`amnezia-rs container` removes `AWG_KEY` from the daemon environment after in-memory conversion and uses `memfd` handoff with `/dev/shm/amnezia-rs` fallback only if `memfd` is unavailable), but RouterOS still stores container environment variables in plain text in `/export` and `/container/print`. Prefer the `/config` mount for persistent deployments.

### A2. Create and start the client container

From `ghcr.io`:

```routeros
/container/add name=amnezia-rs \
  remote-image=br0adcast/amnezia-rs:latest \
  interface=veth-awg \
  root-dir=usb1/amnezia-rs \
  mountlists=awg-config \
  logging=yes start-on-boot=yes \
  restart-policy=on-failure restart-interval=30s

/container/start amnezia-rs
```

*(If using a local or release tarball, replace `remote-image=...` with `file=amnezia-rs-image.tar` or `file=amnezia-rs-<version>-arm64.tar`. If using `AWG_KEY`, add `envlists=amnezia-client-env`.)*

Verify startup in the RouterOS log:

```routeros
/log/print where topics~"container"
```

Expect `[entrypoint] profile: from /config/...`, `[entrypoint] mtu: 1280 ...`, `[entrypoint] ready: awg0 up and policy installed (pid=...)`, and `[entrypoint] setup complete; waiting on daemon pid=...`. With the default `LOG_LEVEL=info`, `amnezia-rs` runs at daemon level `error` (errors only, no routine handshake messages); to see handshake confirmation logs (`DEBUG: ... Sending handshake ...` / `Received handshake ...`), set `LOG_LEVEL=verbose` (or `debug`) in a container `envlists=`.

*(Note on single-family full-tunnel profiles: when a client profile routes `0.0.0.0/0` without `::/0`—or vice versa—`amnezia-rs container` blocks the unrouted address family with an `unreachable` default route by default via `AWG_BLOCK_UNROUTED_FAMILY=on` so container traffic cannot leak over the underlay. Set `AWG_BLOCK_UNROUTED_FAMILY=off` only if you intentionally want the unrouted family to use the underlay; IPv6 blocking is skipped automatically if kernel IPv6 is disabled.)*

### A3. MTU, path-MTU arithmetic, and TCP MSS clamping

- **Automatic MTU (up to `1280`, lower when needed):** `amnezia-rs container` strips any profile `MTU` (just like `amnezia-rs convert --no-mtu`) so desktop exports carrying `MTU = 1376` do not override the automatic calculation unless you explicitly set `WG_MTU` (or provide a raw UAPI file starting with `mtu=`). The container runtime computes `fit = underlay - outer - 32 - s4 - max_content_padding_addition` (also tightening `fit` if `S1+148`, `S2+92`, or `S3+64` collision-avoidance padding would push a boundary packet past `underlay - outer`):
  - When `fit >= 1280`, it selects **`1280`** (the Amnezia mobile/macOS default).
  - When `fit < 1280` on an **IPv4-only** tunnel, it automatically lowers the MTU to `fit` (floored at `576`, with a warning if clamped to the floor).
  - When `fit < 1280` on a tunnel carrying **IPv6**, it keeps `1280` (the IPv6 minimum) and logs a warning that full-size datagrams may fragment.
- **Why `1280` matters on routers:** Every AmneziaWG packet adds `28` B (IPv4+UDP) or `48` B (IPv6+UDP) + `16` B transport header + `16` B Poly1305 tag + `s4` prefix + up to max `content_padding_addition` on top of the inner MTU. A `1376`-byte inner MTU with `s4=12` and `100`-byte padding reaches `1548` bytes on the wire and fragments over 1500/1476/1492 PPPoE/LTE paths, causing severe single-stream TCP stalls while QUIC continues working.
- **Verifying path MTU:** From the server toward the router's public IP, test `ping -M do -s 1472 <router-ip>` (1500 bytes total) and lower `-s` until replies succeed without fragmentation. Ensure `WG_MTU + 32 + s4 + max_padding + outer_ip_udp <= path_MTU`. Under tunnel load, `FragOKs` in the container's `/proc/net/snmp` should remain constant.
- **TCP MSS clamping:** At startup, `amnezia-rs container` clamps TCP MSS in both directions on `awg0` (outbound `--clamp-mss-to-pmtu` / fallback `--set-mss`, and inbound `--set-mss <mtu - 40>` for IPv4 / `<mtu - 60>` for IPv6). RouterOS does **not** need extra `/ip/firewall/mangle` `change-mss` rules for this tunnel. If you change `WG_MTU` in the container environment, stop and start the container so MSS clamping recalculates.

### A4. Route traffic into the tunnel (basic examples)

Any RouterOS route whose gateway is the container `veth` IP (`172.17.0.2`) sends matching traffic through the VPN tunnel; everything else continues using the router's normal gateway.

**Example 1 — Route a specific destination IP or subnet through the VPN:**

```routeros
/ip/route/add dst-address=203.0.113.0/24 gateway=172.17.0.2
```

**Example 2 — Route all internet traffic from one LAN device (`192.168.88.50`) through the VPN:**

Create a separate routing table pointing at the container, keep local LAN destinations in `main` (so the device can still reach the router and other LAN hosts), and match the device's source IP with `/routing/rule`:

```routeros
/routing/table/add name=via-awg fib
/ip/route/add dst-address=0.0.0.0/0 gateway=172.17.0.2 routing-table=via-awg

# Keep local LAN reachable before redirecting everything else to the tunnel
/routing/rule/add dst-address=192.168.88.0/24 action=lookup table=main
/routing/rule/add src-address=192.168.88.50/32 action=lookup-only-in-table table=via-awg
```

*(Replace `192.168.88.0/24` and `192.168.88.50/32` with your LAN subnet and device IP. `/routing/rule` works at L3 without firewall mangle rules and stays compatible with RouterOS FastTrack.)*

For BGP feeds, domain/address-list split tunneling, and fail-closed kill switches, see [Section 6 (Advanced setups)](#6-advanced-setups).

### A5. DNS behavior

The `amnezia-rs` container **does not run a DNS server and does not intercept DNS queries**. LAN clients continue using whatever DNS server DHCP/RouterOS hands out.

- **If your profile uses a domain name in `Endpoint`:** RouterOS (and the container) must be able to resolve that hostname via your normal DNS before the tunnel is up.
- **Preventing DNS leaks for tunneled traffic:**
  - **Option 1 — Route a dedicated upstream resolver through the tunnel:** point a `/32` route for a public resolver (e.g. `1.1.1.1/32` or `9.9.9.9/32`) at `172.17.0.2` and configure your router or tunneled LAN clients to query it (avoid doing this for the only resolver RouterOS uses if your VPN `Endpoint` is a hostname, or add a static `/ip/dns/static` entry for the VPN server).
  - **Option 2 — DNS over HTTPS (DoH) on RouterOS:** configure `/ip/dns/set use-doh-server=...` so RouterOS encrypts upstream DNS queries independently of the tunnel.

### A6. Update profiles or container images

- **Change profile:** Replace the single file in `usb1/awg-config` (or update `AWG_KEY`), then restart:
  ```routeros
  /container/stop amnezia-rs
  /container/start amnezia-rs
  ```
- **Update image from registry:** `/container/update amnezia-rs`
- **Update image from tarball:** upload the new `.tar` and run `/container/repull amnezia-rs file=amnezia-rs-<version>-<arch>.tar`. Your `/config` mount directory stays untouched.

---

## 5. Part B — Server setup (`AWG_MODE=server`)

RouterOS can also host an AmneziaWG server inside the `amnezia-rs` container using `AWG_MODE=server`.

### B1. Prepare the server `.conf`

Create a multi-peer server `.conf` containing `[Interface]` (`PrivateKey`, `ListenPort`, `Address`, and your AmneziaWG obfuscation settings) plus one `[Peer]` section per client (omitting `Endpoint`). As in client mode, documented `wg-quick`-only keys (`DNS`, `Table`, `PreUp`, `PostUp`, `PreDown`, `PostDown`, `SaveConfig`) are warned and ignored while unknown keys and invalid AWG parameters fail closed (see [`README.md`](../README.md#convert-inputs----config-format)):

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
PresharedKey = <optional_base64_psk>
AllowedIPs = 10.8.0.2/32

[Peer]
PublicKey = <client2_base64_public_key>
AllowedIPs = 10.8.0.3/32
```

Mount it read-only at `/config`:

```routeros
/file/add type=directory name=usb1/awg-server-config
/container/mounts/add list=awg-server-config src=/usb1/awg-server-config dst=/config mode=ro
```

Upload your single `server.conf` file into `usb1/awg-server-config`.

### B2. Configure environment variables (`AWG_MODE=server`)

```routeros
/container/envs/add list=awg-server-env key=AWG_MODE value=server
# Optional: disable container egress NAT to preserve client tunnel IPs on LAN/WAN (see B5)
# /container/envs/add list=awg-server-env key=AWG_NAT value=off
# Optional: override MTU or increase logging for diagnostics
# /container/envs/add list=awg-server-env key=WG_MTU value=1280
# /container/envs/add list=awg-server-env key=LOG_LEVEL value=verbose
```

### B3. Create and start the server container

```routeros
/container/add name=amnezia-server \
  remote-image=br0adcast/amnezia-rs:latest \
  interface=veth-awg \
  root-dir=usb1/amnezia-server \
  mountlists=awg-server-config \
  envlists=awg-server-env \
  logging=yes start-on-boot=yes \
  restart-policy=on-failure restart-interval=30s

/container/start amnezia-server
```

*(If running both client and server on one router, use a dedicated `veth-awg-srv` at `172.17.0.3/24` instead of `172.17.0.2`.)*

### B4. Port-forward UDP `ListenPort` and permit firewall traffic

Forward your external UDP `ListenPort` (`51820`) from WAN into the container's `veth` address:

```routeros
/ip/firewall/nat/add chain=dstnat action=dst-nat \
  in-interface-list=WAN protocol=udp dst-port=51820 \
  to-addresses=172.17.0.2 to-ports=51820 \
  comment="Forward AmneziaWG UDP to amnezia-server container"
```

Verify your `/ip/firewall/filter` `forward` chain permits DST-NATted traffic to the container:

- RouterOS's default firewall already includes `chain=forward action=accept connection-state=new connection-nat-state=dstnat in-interface-list=WAN` (above the final `drop all from WAN not DSTNATed` rule).
- If you run a custom strict firewall, add an explicit accept rule above your forward drop rules:
  ```routeros
  /ip/firewall/filter/add chain=forward action=accept \
    protocol=udp dst-address=172.17.0.2 dst-port=51820 \
    comment="Allow inbound AmneziaWG UDP to container"
  ```

### B5. Server LAN/WAN routing & `AWG_NAT` modes

- **`AWG_NAT=auto` (default, zero extra RouterOS routes):** The container enables outbound `MASQUERADE` on `eth0` (`172.17.0.2`), warning and continuing if NAT tables are unavailable. Traffic from VPN clients (`10.8.0.2`, `10.8.0.3`) appears to RouterOS and LAN hosts as coming from `172.17.0.2`, so replies naturally return to the container and enter the tunnel without additional static routes. When `xt_comment` is available, server `MASQUERADE` rules are tagged with `amnezia-rs:server-nat:<iface>` so stale rules are pruned and cleaned up on container shutdown without removing unrelated operator NAT rules (with automatic untagged fallback if `xt_comment` is absent). Set `AWG_NAT=on` to fail closed (abort startup) if NAT cannot be configured.
- **`AWG_NAT=off` (routed tunnel subnet, preserves real client tunnel IPs):** The container skips `MASQUERADE`, preserving `10.8.0.0/24` source addresses on LAN/WAN. Add a return route on RouterOS and ensure your firewall forwards `10.8.0.0/24`:
  ```routeros
  /ip/route/add dst-address=10.8.0.0/24 gateway=172.17.0.2
  ```
  (Note that RouterOS's WAN masquerade will still NAT `10.8.0.0/24` going out the internet.)

In all modes, `amnezia-rs container` installs each peer's non-default `allowed_ip` from the startup profile out `awg0` and ignores any `0.0.0.0/0`, `::/0`, or default-covering split prefixes (such as `0.0.0.0/1` + `128.0.0.0/1` or `::/1` + `8000::/1`) with a `WARN` log so the container never hijacks its own default gateway.

### B6. Client onboarding & server checks

1. Give each client a matching AmneziaWG `.conf` (same `Jc`/`Jmin`/`Jmax`, `S1`–`S4`, `H1`–`H4`, `I1`–`I5`, `HeaderProtectionKey` if set, server's `PublicKey`, `Endpoint = <router-public-ip>:51820`, unique tunnel `Address`, and `AllowedIPs = 0.0.0.0/0` or LAN subnets).
2. Add the client's `PublicKey` and `/32` `AllowedIPs` (plus optional `PresharedKey`) to `server.conf` and restart `amnezia-server` (or add the peer live via UAPI; note that container kernel routes are configured at startup only, so peers added live via UAPI do not automatically add container kernel routes).
3. Verify logs and NAT counters:
   ```routeros
   /log/print where topics~"container"
   /ip/firewall/nat/print stats where dst-port=51820
   ```

---

## 6. Advanced setups

### Dynamic BGP prefix feed

Point a dynamic BGP feed of prefixes to tunnel at the container gateway `172.17.0.2`:

```routeros
/routing/filter/rule/add chain=vpn-in rule="set gw 172.17.0.2; accept"
/routing/filter/rule/add chain=discard rule="reject;"
/routing/bgp/instance/add name=bgp-vpn as=65001
/routing/bgp/connection/add name=vpn-feed instance=bgp-vpn \
  remote.address=198.51.100.10 remote.as=65010 \
  local.role=ebgp multihop=yes \
  input.filter=vpn-in output.filter-chain=discard
```

*(Replace the RFC 5737 peer IP and private AS numbers with those provided by your routing feed. On older RouterOS 7.x versions before `/routing/bgp/instance`, omit the `instance` line and pass `as=65001` directly to `/routing/bgp/connection/add`.)*

### Address-list & domain-based split tunneling (with FastTrack bypass)

To route selected destinations or domains through `via-awg` using a RouterOS firewall address list (populated manually or dynamically via `/ip/dns/static` `type=FWD` / `address-list=` on RouterOS 7):

```routeros
/routing/table/add name=via-awg fib
/ip/route/add dst-address=0.0.0.0/0 gateway=172.17.0.2 routing-table=via-awg

# Example: populate `vpn-targets` automatically when clients resolve a domain
/ip/dns/static/add match-subdomain=yes name=example.org type=FWD address-list=vpn-targets forward-to=1.1.1.1

# 1. Mark matching LAN connections so FastTrack (`connection-mark=no-mark`) skips them
/ip/firewall/mangle/add chain=prerouting in-interface-list=LAN \
  dst-address-list=vpn-targets connection-mark=no-mark \
  action=mark-connection new-connection-mark=via-awg passthrough=yes

# 2. Route packets on marked connections through table `via-awg`
/ip/firewall/mangle/add chain=prerouting in-interface-list=LAN \
  connection-mark=via-awg action=mark-routing new-routing-mark=via-awg passthrough=no
```

> **Important (FastTrack):** RouterOS's default `action=fasttrack-connection` rule in `/ip/firewall/filter` bypasses mangle `mark-routing`. Scope your FastTrack rule with `connection-mark=no-mark` (for example, `/ip/firewall/filter/set [find action=fasttrack-connection] connection-mark=no-mark`) so connections marked `via-awg` above stay out of FastTrack and follow the `via-awg` routing table.

### Fail-closed kill switch

When the `amnezia-rs` container is stopped, `172.17.0.2` becomes unreachable and a regular `lookup` rule can fall back to `main` (leaking traffic out WAN). To fail closed instead:

1. In `/routing/rule`, use `action=lookup-only-in-table` (as in Example 2 above).
2. Add a high-distance `blackhole` fallback route in `via-awg` (or for any static tunneled prefix in `main`):
   ```routeros
   /ip/route/add dst-address=0.0.0.0/0 type=blackhole distance=250 routing-table=via-awg
   ```

If the container stops or `veth-awg` goes down, matching traffic is dropped cleanly instead of falling back to WAN.

### Running client + server together & CPU pinning

- Give each container its own `veth` IP on the `containers` bridge (e.g. `172.17.0.2/24` for client, `172.17.0.3/24` for server), its own `root-dir`, and its own `/config` mount list.
- On multi-core routers, RouterOS 7 allows pinning a container to specific cores with `cpu-list=` on `/container/add` (for example, keeping the container off the core handling heavy WAN Ethernet RX interrupts — see `/tool/profile cpu=all` and `/system/resource/irq`).

---

## 7. Troubleshooting (Client & Server)

| Symptom / Log message | Cause & Fix |
|---|---|
| `FATAL: no profile: put the file or key...` | `usb1/awg-config` is empty, `mountlists=...` is missing on `/container/add`, or `AWG_KEY` is unset. |
| `FATAL: /config holds N files (...)` | Keep only **one** profile file inside the mounted directory. |
| `... Amnezia subscription keys carry no tunnel settings ...` | Amnezia Premium/Free subscription URLs are not self-hosted tunnel configs; export an AmneziaWG `.conf`, JSON, or `vpn://` tunnel key instead. |
| `... failed to resolve endpoint ...` | Client `.conf` uses a DNS hostname and RouterOS/container DNS was not reachable at boot; check `/ip/dns` or wait for `restart-interval=30s`. |
| `mtu: N from the profile ignored; set WG_MTU to override` | Informational: `amnezia-rs container` strips profile `MTU` (equivalent to `--no-mtu`) and computes the MTU automatically (up to `1280`, or lower down to `576` on IPv4-only tunnels when overhead requires it) unless `WG_MTU` is explicitly set. |
| `WARN: AWG_KEY is visible in /export ...` | Move the `vpn://` key into a file in `/config` if you share RouterOS `/export` outputs. |
| Server receives no handshakes (NAT counter stays 0) | Confirm ISP provides a reachable public IP (not CGNAT), `dst-nat` matches `ListenPort` UDP, and firewall filter accepts forwarded UDP to `172.17.0.2`. |
| Handshake succeeds on server, no client internet/LAN access | Check client `AllowedIPs`, server peer `AllowedIPs`, `containers` bridge masquerade/forward rules, and `ip_forward` sysctl inside container logs. |
| Single TCP download stalls at ~1–5 Mbit/s while QUIC works | Tunnel datagrams exceed path MTU and fragment: verify `WG_MTU` (default `1280`, lower if heavy `S4`/padding) and restart container so TCP MSS re-clamps. |
| Tunneled LAN host (`routing/rule`) cannot reach the router or other LAN devices | Ensure `/routing/rule/add dst-address=<LAN-subnet> action=lookup table=main` is ordered **above** the `src-address=... table=via-awg` rule. |
