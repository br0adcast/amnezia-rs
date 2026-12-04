# Architecture

`amnezia-rs` is a pure-Rust userspace AmneziaWG (`3+` / WireGuard) daemon, profile converter, and container runtime. It maintains wire-level and UAPI compatibility with `amneziawg-go` while replacing Go's runtime, goroutines, and unsafe pointer patterns with explicit Rust thread ownership, batched kernel I/O, and safe data structures.

---

## 1. Threading & dataplane pipeline

Startup (`src/main.rs`) parses CLI arguments (`[-f|--foreground] IFACE [--config FILE]` or `convert`), resolves `WG_MTU` / `WG_WORKERS` / `WG_UDP_OFFLOAD`, opens the Linux TUN and UAPI socket (re-execing with inherited descriptors 3 and 4 when daemonizing), and enters `Device::run` (`src/device/run.rs`).

When `WG_WORKERS == 1`, `Device::run` polls the TUN, UDP IPv4/IPv6, netlink, UAPI, `eventfd`, and `signalfd` descriptors inline on the control thread. By default (`WG_WORKERS > 1`, defaulting to `min(available_cpus, 2)` and capped at `64`), `src/device/dataplane.rs` spawns the dedicated multi-threaded pipeline:

```text
                       ┌───────────────────────────────┐
                       │   Control Thread (Device::run)│
                       │  epoll: UAPI, timers, signals │
                       │  Noise-IK handshakes, cookies │
                       │  RateLimiter, Link/Route watch│
                       └───────▲───────────────┬───────┘
        handshake /            │               │ Arc<Snapshot> via DataShared
        folded timers          │               │ + eventfd Waker
        (WorkerSink)           │               ▼
   ┌───────────────────────────┴───────────────────────────────┐
   │                                                           │
   ▼                                                           ▼
┌──────────────────────┐    SealWork    ┌──────────────────────────────┐
│ awg-tun (TX reader)  │───────────────►│ awg-crypto-0 .. awg-crypto-N │
│ TUN batch read +     │                │ Shared Pool (AEAD seal/open) │
│ GSO split_into +     │◄───────────────┤ (sender/writer also help     │
│ AllowedIPs + Header  │    outbox      │  drain queued jobs inline)   │
└──────────┬───────────┘                └──────────────▲───────────────┘
           │ sendmmsg (GSO)                            │ OpenJob
           ▼                                           │
     [ UDP Sockets ] ── recvmmsg (GRO) ──► ┌───────────┴────────────┐
                                           │ awg-udp (RX reader)    │
                                           │ unmask (HP/H1-H4/S1-S4)│
                                           │ SessionEntry batch     │
                                           │ cache -> RxLine (cap 8)│
                                           └───────────┬────────────┘
                                                       │ RxLine
                                                       ▼
                                           ┌────────────────────────┐
                                           │ awg-tun-write          │
                                           │ Ordered finish_opened  │
                                           │ Batched replay_filter  │
                                           │ Coalescer -> TUN write │
                                           └────────────────────────┘
```

### Thread responsibilities

1. **Control thread (`Device::run` in `src/device/run.rs`, `src/device/device.rs`):**
   - Owns `Device` exclusively; executes UAPI `get`/`set` atomically (`src/ipc.rs`), Noise-IK handshake initiation/response (`src/device/noise.rs`), cookie MAC1/MAC2 verification (`src/device/cookie.rs`), under-load `RateLimiter` (`src/device/ratelimiter.rs`), timer heap (`src/device/timers.rs`), and netlink link-MTU / route watches (`src/device/link.rs`, `src/device/route.rs`).
   - Publishes immutable routing/peer views as `Arc<Snapshot>` via `DataShared` (`src/device/snapshot.rs`, `src/device/dataplane.rs`). Data threads only touch `DataShared` or send batched events (`WorkerSink` folding keepalive/data timers over `ACTIVITY_INTERVAL = 1 ms`) back through `EventSender` + `eventfd`.
2. **`awg-tun` (TX reader, `src/device/send.rs`):**
   - Drains up to `128` packets/super-packets per wake from `/dev/net/tun` (`TunDrain::stage_read`), splitting kernel `IFF_VNET_HDR` TCP GSO super-packets directly into `Pipeline` buffers via `gso::split_into` with zero intermediate packet-body copy.
   - Looks up peers in `AllowedIPs`, appends `S4` + content padding + random trailer + 16-byte header + header protection, and queues `SealWork` onto `Pool`.
   - `Pipeline` preserves strict per-peer nonce transmission ordering and drains sealed containers via `sendmmsg` grouped by `(Endpoint, Source, segment_size)` (`UdpBind::send_grouped`).
3. **`awg-udp` (RX reader, `src/device/receive.rs`):**
   - Drains up to `128` datagrams per wake via `recvmmsg` (`RECV_BATCH`), recording `IP_PKTINFO`/`IPV6_PKTINFO` sticky `Source` and `UDP_GRO` segment strides (`src/conn/cmsg.rs`).
   - Runs `unmask`: derives the raw ChaCha20 header-protection keystream from `packet[..12]`, classifies `H1`–`H4` types and strips `S1`–`S4` padding + random trailers.
   - Routes handshake/cookie messages to the control thread (`admit_handshake`, bounded by `QUEUE_HANDSHAKE_SIZE = 1024`).
   - Resolves transport sessions once per unique `receiver` index per batch (`SessionEntry` lookup table), and pushes jobs onto `RxLine` (capped at `RX_BATCHES = 8` in-flight batches). Batches up to `RX_JOB_ITEMS` (`16`) transport items use `OpenBatch::Inline`, avoiding per-job `Arc`/`Mutex` wrapping.
4. **`awg-tun-write` (RX writer, `src/device/receive.rs`):**
   - Pulls ordered batches from `RxLine`, awaits `OpenJob`s (using conditional Dekker `SeqCst` `.unpark()` to avoid unnecessary wakeups), locks `Keypair::replay_filter()` once per contiguous same-session run, validates RFC 6479 replay windows and `AllowedIPs` source prefixes, and passes decrypted TCP streams through `Coalescer` into `/dev/net/tun`.
5. **`awg-crypto-0..N-1` (`src/device/pool.rs`):**
   - Work-stealing / shared-queue crypto workers sealing outbound `SealWork` and opening inbound `OpenJob` batches. `awg-tun` and `awg-tun-write` also help execute queued jobs on their own threads if waiting on a head job.

---

## 2. GSO / GRO & userspace TCP coalescing

- **TUN `IFF_VNET_HDR` (`src/tun.rs`):** Enabled by default (`TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6`) with automatic fallback to plain `IFF_TUN | IFF_NO_PI` if a host kernel refuses `EINVAL`/`EOPNOTSUPP`.
- **UDP GSO / GRO (`src/conn.rs`, `src/conn/cmsg.rs`):** Controlled via `WG_UDP_OFFLOAD` (enabled by default). Outbound `sendmmsg` coalesces consecutive same-endpoint/same-source/same-size datagrams with `UDP_SEGMENT`; inbound `recvmmsg` splits `UDP_GRO` segments cleanly.
- **Userspace TCP coalescing (`src/device/gso.rs`):** `Coalescer` merges consecutive in-order segments of the same TCP flow up to `65,535` bytes with a `virtio_net_hdr` (`VIRTIO_NET_HDR_GSO_TCPV4` / `TCPV6` + `VIRTIO_NET_HDR_F_NEEDS_CSUM`) after verifying IPv4/TCP checksums (`ones_complement_checksum`). Standalone pure ACKs (`payload_len == 0`) and leading `TCP_PSH` segments take a zero-copy `Push::PassThrough` fast path when no run is open.

---

## 3. Cryptography, memory safety & CSPRNG

- **Pure-Rust crate graph (`Cargo.toml`, `deny.toml`):** Zero C/C++ crates and zero `cc` build scripts.
- **Stitched ChaCha20-Poly1305 (`src/crypto/stitched.rs`, `src/crypto/stitched/`):** Pregenerated BoringSSL assembly (`x86_64` SSE4.1/AVX2 and `aarch64` NEON) assembled directly by `rustc` via `core::arch::global_asm!`, with a portable fallback via `chacha20poly1305` and a 3-limb 64-bit Poly1305 implementation (`src/crypto/poly1305.rs`). `Keypair` caches pre-built `send_cipher` and `recv_cipher` instances at handshake completion.
- **Key types & comparisons (`src/crypto.rs`):** `PrivateKey`, `PresharedKey`, and `HeaderCipherKey` use `constant_time_eq` and `volatile_zero` wiping; `HeaderCipherKey` caches `!is_zero` at construction; `PublicKey` uses fast slice equality (eliminating constant-time overhead on peer-map lookups).
- **Fast-key-erasure CSPRNG (`src/util.rs`):** `CryptoReserve` maintains a thread-local 4 KiB ChaCha20 CSPRNG seeded from OS `getrandom`, rotating its 256-bit key on every 4 KiB refill (`write_keystream` + `write_volatile` state wipe), re-seeding from OS `getrandom` every 4096 refills (`16 MiB`), wiping handed-out slices immediately, and zeroing state on `Drop`.
- **Allocator (`src/lib.rs`):** Uses `dlmalloc::GlobalDlmalloc` to avoid musl `mallocng` `mmap`/`munmap` churn on transient packet buffers.

---

## 4. Rate limiter, sticky sockets & radix trie

- **Per-source handshake rate limiter (`src/device/ratelimiter.rs`):** Token bucket per source `IpAddr` allowing `20` packets/sec and bursts of `5` with `1s` idle eviction (`RateLimiter::gc`, scheduled via `next_gc_deadline` only when non-empty). Applied when `!disable_cookies && device.is_under_load(now)` (`handshake_backlog >= QUEUE_HANDSHAKE_SIZE / 8`, held for `1s`) after MAC2 verification.
- **Sticky sockets (`src/conn.rs`, `src/device/peer.rs`):** Captures `IP_PKTINFO`/`IPV6_PKTINFO` `Source { addr, ifindex }` per received datagram and passes it back via `cmsg` on reply; cleared automatically on route change (`route.rs`), handshake retry, new handshake, socket rebind/fwmark change, or kernel send refusal. `Peer::set_endpoint_ref` checks under a read lock first to avoid write-lock contention or `Endpoint` cloning when the peer address is unchanged.
- **`AllowedIPs` radix trie (`src/device/allowedips.rs`):** Dual IPv4/IPv6 arena-indexed binary radix tries (`Vec<Option<Node<T>>>` + free list) reproducing Go's longest-prefix lookup and path-compression removal without raw pointers.

---

## 5. Module map

```text
amnezia-rs/
  src/
    lib.rs             Global dlmalloc allocator + crate module exports
    main.rs            CLI (`[-f] IFACE [--config FILE]`, `convert`), env config, daemonization
    config.rs          `--config` file loader (optional `mtu=` first line + atomic UAPI `set`)
    ipc.rs             WireGuard/AmneziaWG UAPI UNIX-domain socket & staging parser
    convert/           Client & server `.conf`, Amnezia JSON, and `vpn://` converter
    crypto.rs          Keys, Noise primitives, ChaCha20, BLAKE2s, X25519
    crypto/            Stitched BoringSSL asm (`x86_64`, `aarch64`) + 64-bit Poly1305
    awg/               AmneziaWG 3+: header H1-H4/S1-S4, junk, I1-I5 ObfChain, hdrprot
    tun.rs             Linux `/dev/net/tun` (`IFF_VNET_HDR` + fallback) & `LinkWatch`
    conn.rs, conn/     Dual-stack UDP sockets, `sendmmsg`/`recvmmsg`, GSO/GRO, sticky `cmsg`
    netlink.rs         Minimal netlink socket/message parser for link & route watches
    util.rs            `CryptoReserve` CSPRNG, `volatile_zero`, `UintRange`, `tai64n`, hex/b64
    device/            Device state machine, Noise-IK, cookies, RateLimiter, AllowedIPs,
                       replay filter, timers, snapshot, WorkerSink, send/receive/gso/pool
  benches/             Pure-Rust dataplane microbenchmarks (`dataplane.rs`)
  tests/               Golden vector tests, CLI tests, container shell tests, netns interop, soak, perf
  docker/              `entrypoint.sh`, `build-image.sh`, `config-README.txt`
  tools/               Reference bootstrap (`bootstrap-refs.sh`), golden/fixture generators, release scripts
```
