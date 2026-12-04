# `tools/import-fixtures` — what the AmneziaVPN app issues, for tests

`gen.py` writes `tests/fixtures/import/`: one test profile in every
form the AmneziaVPN app issues it, built the way `amnezia-client` (branch
`dev` at `eab14fd`) builds it, and `expected.uapi`, the profile
`amnezia-rs convert` must make of each. The Rust tests in
`src/convert/mod.rs` read them.

    python3 tools/import-fixtures/gen.py

The generator is independent of the converter on purpose: it derives the
expected profile from the test values, not from our code. The keys are
test-only byte patterns and must never be used for anything real.
