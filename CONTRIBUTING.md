# Contributing to `amnezia-rs`

Thank you for helping improve `amnezia-rs`. See [`AGENTS.md`](AGENTS.md) for repository language and authorship rules.

## 1. Development environment

- **Rust toolchain:** Pinned in [`rust-toolchain.toml`](rust-toolchain.toml) (`1.100.1`, components `rustfmt` and `clippy`).
- **Cross-compilation targets** (configured in [`.cargo/config.toml`](.cargo/config.toml) with `rust-lld`):
  ```sh
  rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl armv7-unknown-linux-musleabihf
  ```
- **Supply-chain & lint tools:** `cargo-deny` (`cargo deny check`) and `betterleaks` (`>= 1.10.1`, see [`docs/private-data-check.md`](docs/private-data-check.md)).
- **Reference binaries for E2E interop / perf harnesses:**
  ```sh
  bash tools/bootstrap-refs.sh
  ```
  *(Clones pinned `amneziawg-go` and `amneziawg-tools` into gitignored `third_party/`. Requires `go`, `iproute2`, `ping`, `socat`, `unshare`, `wireguard-tools` (`wg`, or built `third_party/amneziawg-tools/src/wg`), `xxd`, `base64`, `awk`, `python3`, `timeout`, and `iperf3`.)*

## 2. Project invariants

- **Pure-Rust crate policy:** `Cargo.toml` and `deny.toml` forbid C/C++ crate dependencies and `cc` build scripts. The only non-Rust code in the repository is pregenerated BoringSSL assembly in `src/crypto/stitched/`, assembled directly by `rustc` via `core::arch::global_asm!`.
- **Wire & UAPI compatibility:** Wire formatting and UAPI behavior (`get=1` / `set=1` over `/var/run/amneziawg/<iface>.sock`) follow upstream `amneziawg-go`. Fix root causes with explicit semantics rather than indirect workarounds.
- **Safety & isolation:** Never modify host network interfaces, host WireGuard configs, or personal keys. Keep interop, soak, and benchmark runs inside isolated `unshare` namespaces.
- **Keep local artifacts untracked:** Do not commit `.superpowers/`, `docs/performance/`, `third_party/`, `AGENTS_LOCAL.md`, `dist/`, or `docker/*.tar`.

## 3. Required checks before opening a PR

Run all static, unit, container, and notice checks:

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo deny check
python3 tools/release/check-pure-rust.py --self-test
python3 tools/release/check-pure-rust.py
for t in tests/container/*.sh; do AWG_REQUIRE_NETNS=1 sh "$t" || exit 1; done
bash tools/release/test-check-archive.sh
python3 tools/release/notices.py --self-test
python3 tools/release/release-notes.py --self-test
bash tools/release/notices.sh --check
```

*(Note: `tests/container/entrypoint_sidecar_netns.sh` runs inside an isolated `unshare` network namespace with a `sudo -n unshare` fallback; setting `AWG_REQUIRE_NETNS=1` fails closed instead of skipping if namespaces cannot be created.)*

If you changed dependencies in `Cargo.toml` / `Cargo.lock`, regenerate `THIRD-PARTY-NOTICES` with:

```sh
bash tools/release/notices.sh
```

If you modified protocol, UAPI, crypto, dataplane, or container code, also run the isolated netns suites documented in [`docs/testing-and-benchmarking.md`](docs/testing-and-benchmarking.md) (`host_e2e.sh`, `awg_e2e.sh`, `server_mode_e2e.sh`).

## 4. Privacy & secret check before pushing

Before every `git push`, run the offline Betterleaks and manual review checklist in [`docs/private-data-check.md`](docs/private-data-check.md). Never publish real keys, internal endpoints, personal paths, or raw performance/debug dumps.

## 5. Issues & pull requests

- Check existing open and closed issues before opening a new one.
- Keep each pull request focused on a single task and reference the issue (`Fixes #N`) when applicable.
- Use short, factual Markdown headings (**Problem / Expected behavior / Acceptance criteria** for issues; **Change / Validation** for PRs) and list only checks actually run after your final edit.
