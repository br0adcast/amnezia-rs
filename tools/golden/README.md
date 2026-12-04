# `tools/golden` — Go golden-vector generator

Generates byte-level WireGuard/AmneziaWG **golden vectors** from the Go
reference implementation (`third_party/amneziawg-go`). The vectors are consumed
by `tests/golden.rs` to verify the Rust port's MAC/AEAD/tag
cryptography against the reference, deterministically.

## Regenerate

```sh
cd tools/golden
go run -ldflags=-checklinkname=0 . -out ../../tests/golden/vectors
```

The `-out` flag defaults to `../../tests/golden/vectors`, so
`go run -ldflags=-checklinkname=0 .` from this directory does the same thing.
The `-checklinkname=0` flag is required by `gen_obf.go`, which reaches the
reference's unexported `obf*` builders via `//go:linkname` (the same symbols are
already reachable through `Device.IpcSet`).

The Rust test resolves the vectors relative to `CARGO_MANIFEST_DIR`
(`tests/golden/vectors`); set `GOLDEN_VECTORS=/some/dir` to point it
somewhere else (handy for a scratch regeneration).

## How the vectors are produced

`gen.go` creates two real `device.NewDevice` instances, A and B, with
purpose-built in-memory fakes:

* a fake `conn.Bind` that records every `Send(bufs, ep)` and only delivers a
  packet to the peer when the generator explicitly injects it, and
* a fake `tun.Device` with MTU 1420.

A and B are configured with fixed, committed **test-only** RFC 7748 keys and a
fixed PSK (see the constants at the top of `gen.go`), then:

1. A sends a handshake initiation (A's ephemeral private key is read out while
   it is still live);
2. B consumes it and responds;
3. A consumes the response and derives a session keypair;
4. a cookie reply is produced by the reference `CookieChecker.CreateReply`, and
   an initiation retry with MAC2 is produced by the reference
   `CookieGenerator.ConsumeReply` + `AddMacs`;
5. three transport messages (counters 0/1/2, payloads 0 B / 1 B / 1388 B) are
   sealed with A's reference keypair AEAD;
6. `gen_obf.go` emits `obf.json`: one entry per obf tag (`b`/`d`/`ds`/`dz`/`t`
   deterministic, `r`/`rc`/`rd` random) built through the reference builders;
7. `gen_hdrprot.go` emits `hdrprot.json`: raw ChaCha20 header protection, keyed
   by a fixed test key and nonced by `pad[:12]`. Initiation/response/cookie
   protect the whole message; transport protects only the 16-byte header.

Each vector is written as `<name>.bin` (the exact wire bytes) and `<name>.json`
(the recorded context). Every random field — ephemeral keys, indices, timestamp,
cookie nonce/plaintext, transport key — is recorded so the Rust side can
**recompute** the crypto instead of comparing random packet bytes.

`obf.json` records, for each tag, the fixed input `src`, the reference
`ObfuscatedLen`/`DeobfuscatedLen`, the produced `out` (deterministic tags), and,
for `t`, the sampled Unix-seconds `now`. The Rust golden test
(`tests/golden.rs`) reproduces deterministic entries byte-for-byte
and checks random entries for length + charset/digit post-processing only.

## Deterministic vs. random fields

Re-running the generator yields the same vector *inventory* and the same static
keys/PSK/algorithm choices, but the committed `.bin`/random `.json` fields differ
on every run: ephemeral keypairs, handshake indices, the TAI64N timestamp, the
cookie secret/nonce, MAC1/MAC2, the derived transport key and the transport
ciphertext are all fresh. This is expected and allowed: the Rust test
recomputes/validates the crypto from the recorded random inputs, so it passes
for any regeneration. The fixed static keys and PSK are the only values the
generator asserts are stable.

## Vector inventory

| Vector              | `.bin` | What the Rust test checks |
|---------------------|--------|---------------------------|
| `initiation`        | 148 B  | MAC1 recompute; responder-side full `Handshake::consume_initiation` (static + timestamp decrypt) |
| `response`          | 92 B   | MAC1 recompute; full initiator-side transcript replay (static, timestamp, empty AEAD, derived send key) |
| `cookie_reply`      | 64 B   | XChaCha20-Poly1305 decrypt with `blake2s256("cookie--" ‖ B_pub)` and MAC1 as AAD |
| `initiation_retry`  | 148 B  | MAC1 recompute and MAC2 recompute keyed by the recovered cookie |
| `transport_0/1/2`   | 32/33/1420 B | AEAD decrypt with the recorded counter/key; payload equality; tampered ciphertext/tag rejection |
| `hdrprot.json`      | —      | raw ChaCha20 header protection; nonce = `pad[:12]`; whole message for init/response/cookie, 16-byte header for transport; byte-for-byte + roundtrip |

`obf.json` is a single JSON file (no `.bin`); see above.

`hdrprot.json` records header-protection vectors (T2.4). The reference wires
this through `device.HeaderProtectionCipher` (`noise-protocol.go:647-655`), a
thin wrapper over `chacha20.NewUnauthenticatedCipher` (raw ChaCha20, counter 0,
12-byte nonce). That wrapper's key is unexported and only reachable after
`IpcSet`, so `gen_hdrprot.go` calls the same primitive directly via
`golang.org/x/crypto/chacha20`. Each entry has a kind, the `pad` S-buffer, the
`message`, the Go-produced `protected` bytes and the `trailer`; the nonce is
always `pad[:12]`. Initiation/response/cookie XOR the whole packed message
(`send.go:170,227,275`); transport XORs only the 16-byte Type/Receiver/Counter
header (`send.go:594,640`), with the AEAD-sealed body left untouched. The Rust
golden test reproduces `protected` byte-for-byte and round-trips, with the pad
and trailing bytes asserted invariant.

## `go.mod`

The module `replace`s `github.com/amnezia-vpn/amneziawg-go/v3` with
`../../third_party/amneziawg-go`. `third_party/` is gitignored, so building this
generator requires a checkout that has it populated (Gate 1 already does).

## Warning

The keys in this directory are **public test vectors**. They must never be used
for anything real.
