# Test fixtures (`tests/fixtures/`)

All files in this directory are synthetic test inputs used by the converter and
CLI tests. None of the keys, endpoints, or addresses correspond to any real
server, deployment, or user account.

## `amnezia_awg_client.json`

Synthetic AmneziaWG 3.1 JSON export exercised by `tests/convert_cli.rs`
against the full `amnezia-rs convert` UAPI output:

- `server_pub_key` / `[Peer] PublicKey`:
  `b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9` —
  `sha256("hello world")`, a deterministic non-secret digest.
- `client_priv_key` / `[Interface] PrivateKey`:
  `a0b1c2d3e4f5061728394a5b6c7d8e9f00112233445566778899aabbccddee5f` —
  synthetic byte pattern for test conversion only.
- `client_pub_key`:
  `e0f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f` —
  synthetic filler ignored by `convert`.
- `psk_key` / `PresharedKey`: `2222...2222` — 32 bytes of `0x22`.
- `HeaderProtectionKey`:
  `00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff` —
  synthetic ascending byte sequence.
- Addresses and endpoints: `192.0.2.1:51820` (RFC 5737 TEST-NET-1),
  `198.51.100.7` (RFC 5737 TEST-NET-2), and `10.8.1.2/32` (RFC 1918).

## `import/`

Generated synthetic import fixtures in every AmneziaVPN export format plus
`expected.uapi`; see [tools/import-fixtures/README.md](../../tools/import-fixtures/README.md).
