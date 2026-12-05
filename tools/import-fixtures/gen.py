#!/usr/bin/env python3
"""Writes the import fixtures in tests/fixtures/import/.

Each fixture is what the AmneziaVPN app issues for one test profile, built
the way amnezia-client (branch dev at eab14fd) builds it; expected.uapi is
what `amnezia-rs convert` must make of every one of them. The keys are
test-only byte patterns: never use them for anything real.

    python3 tools/import-fixtures/gen.py
    python3 tools/import-fixtures/gen.py --check
"""
import argparse
import base64
import json
import pathlib
import sys
import zlib

OUT = pathlib.Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "import"

PRIVATE = bytes(range(0x00, 0x20))
SERVER_PUBLIC = bytes(range(0x20, 0x40))
PRESHARED = bytes(range(0x40, 0x60))
HEADER_PROTECTION = bytes(range(0x60, 0x80))

ADDRESS = "10.8.1.2/32"
HOST, PORT = "192.0.2.1", 51820
KEEPALIVE = "25-35"


def b64(key):
    return base64.b64encode(key).decode()


# The AWG fields of the test profile, in the order of
# client/server_scripts/awg/template.conf, with their UAPI names.
AWG = [
    ("Jc", "jc", "4"),
    ("Jmin", "jmin", "10"),
    ("Jmax", "jmax", "50"),
    ("S1", "s1", "56"),
    ("S2", "s2", "85"),
    ("S3", "s3", "61"),
    ("S4", "s4", "12"),
    ("H1", "h1", "1"),
    ("H2", "h2", "2"),
    ("H3", "h3", "3"),
    ("H4", "h4", "4"),
    ("I1", "i1", "<b 0xf6ab3267fa>"),
    ("HeaderProtectionKey", "header_protection_key", b64(HEADER_PROTECTION)),
    ("ContentPaddingAddition", "content_padding_addition", "10-100"),
    ("RekeyAfterTime", "rekey_after_time", "100-120"),
    ("RekeyTimeout", "rekey_timeout", "3-7"),
    ("RejectAfterTime", "reject_after_time", "150-180"),
    ("KeepaliveTimeout", "keepalive_timeout", "5-15"),
    ("MaxHandshakeAttempts", "max_handshake_attempts", "15-20"),
    ("RandomTrailers", "random_trailers", "on"),
    ("DisableCookies", "disable_cookies", "on"),
]


def native_conf():
    """template.conf filled in as the app fills it: I2-I5 are unset, so their
    lines stay with an empty value."""
    lines = ["[Interface]", f"Address = {ADDRESS}", "DNS = 1.1.1.1, 1.0.0.1", f"PrivateKey = {b64(PRIVATE)}"]
    lines += [f"{name} = {value}" for name, _, value in AWG[:12]]
    lines += [f"{name} = " for name in ("I2", "I3", "I4", "I5")]
    lines += [f"{name} = {value}" for name, _, value in AWG[12:]]
    lines += [
        "",
        "[Peer]",
        f"PublicKey = {b64(SERVER_PUBLIC)}",
        f"PresharedKey = {b64(PRESHARED)}",
        "AllowedIPs = 0.0.0.0/0, ::/0",
        f"Endpoint = {HOST}:{PORT}",
        f"PersistentKeepalive = {KEEPALIVE}",
    ]
    return "\n".join(lines) + "\n"


def expected_uapi():
    """The profile convert writes: keys as hex, toggles as true/false, device
    keys first, then the peer, in the order of AMNEZIA_AWG_KEYS."""
    lines = [f"private_key={PRIVATE.hex()}"]
    for name, uapi, value in AWG:
        if name == "HeaderProtectionKey":
            value = HEADER_PROTECTION.hex()
        elif name in ("RandomTrailers", "DisableCookies"):
            value = "true" if value == "on" else "false"
        lines.append(f"{uapi}={value}")
    lines += [
        f"public_key={SERVER_PUBLIC.hex()}",
        f"preshared_key={PRESHARED.hex()}",
        f"endpoint={HOST}:{PORT}",
        f"persistent_keepalive_interval={KEEPALIVE}",
        "allowed_ip=0.0.0.0/0",
        "allowed_ip=::/0",
    ]
    return "\n".join(lines) + "\n"


def export_json():
    """A self-hosted export as SelfHostedAdminServerConfig::toJson writes it:
    the server-level AWG fields on the protocol object, the client in the
    JSON-encoded last_config."""
    client = {
        "hostName": HOST,
        "port": PORT,
        "client_ip": ADDRESS.split("/")[0],
        "client_priv_key": b64(PRIVATE),
        "server_pub_key": b64(SERVER_PUBLIC),
        "psk_key": b64(PRESHARED),
        "allowed_ips": ["0.0.0.0/0", "::/0"],
        "persistent_keep_alive": KEEPALIVE,
        "config": native_conf(),
    }
    protocol = {"port": str(PORT), "transport_proto": "udp", "protocol_version": "3.1"}
    protocol.update({name: value for name, _, value in AWG})
    protocol["last_config"] = json.dumps(client, indent=4)
    export = {
        "containers": [{"container": "amnezia-awg", "AmneziaWG": protocol}],
        "defaultContainer": "amnezia-awg",
        "description": "Test server",
        "dns1": "1.1.1.1",
        "dns2": "1.0.0.1",
        "hostName": HOST,
    }
    return json.dumps(export, indent=4) + "\n"


def q_compress(data, level):
    """Qt's qCompress: the length as 4 big-endian bytes, then a zlib stream."""
    return len(data).to_bytes(4, "big") + zlib.compress(data, level)


def vpn_key(payload):
    """ExportController::generateVpnUrl: base64url without padding."""
    return "vpn://" + base64.urlsafe_b64encode(payload).decode().rstrip("=") + "\n"


def subscription_key():
    """apiUtils.cpp:227-249: the API JSON, qCompress level 6 less its length,
    behind 00 00 00 ff, base64url with padding. No tunnel settings inside."""
    text = json.dumps({
        "name": "Amnezia Premium",
        "description": "",
        "config_version": 2,
        "api_config": {"service_type": "amnezia-premium", "service_protocol": "awg", "user_country_code": "NL"},
        "auth_data": {"api_key": "test-only-token"},
    })
    signed = bytes.fromhex("000000ff") + q_compress(text.encode(), 6)[4:]
    return "vpn://" + base64.urlsafe_b64encode(signed).decode() + "\n"


def fixtures():
    export = export_json()
    return {
        "profile.conf": native_conf(),
        "expected.uapi": expected_uapi(),
        "export.json": export,
        # ExportController::generateConnectionConfig: qCompress level 8.
        "vpn-key.txt": vpn_key(q_compress(export.encode(), 8)),
        # The app takes an uncompressed key too (importController.cpp:167-171).
        "vpn-key-plain.txt": vpn_key(export.encode()),
        # A key may wrap a .conf text; the app then imports it as one.
        "vpn-key-conf.txt": vpn_key(q_compress(native_conf().encode(), 8)),
        "subscription-key.txt": subscription_key(),
    }


def main():
    parser = argparse.ArgumentParser(description="Generate or verify import fixtures.")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify committed fixtures match generated output without writing files.",
    )
    args = parser.parse_args()

    expected = fixtures()
    if args.check:
        errors = []
        for name, text in expected.items():
            path = OUT / name
            if not path.is_file():
                errors.append(f"missing fixture: {path}")
                continue
            if path.read_bytes() != text.encode("utf-8"):
                errors.append(f"mismatch: {path}")
        if errors:
            for err in errors:
                print(f"ERROR: {err}", file=sys.stderr)
            sys.exit(1)
        print("import-fixtures: ok")
        return

    OUT.mkdir(parents=True, exist_ok=True)
    for name, text in expected.items():
        (OUT / name).write_text(text)
        print(f"wrote {OUT / name}")


if __name__ == "__main__":
    main()
