#!/usr/bin/env python3
"""Verifies a multi-arch OCI/Docker manifest list and prints its SHA-256 digest.

Reads raw bytes verbatim from a manifest file (or `-` for stdin), verifies it
is a multi-arch manifest list / OCI image index covering exactly
`linux/amd64`, `linux/arm64` (accepting `variant: "v8"`), and `linux/arm/v7`
(ignoring attestation-only manifest entries), prints `sha256:<64-hex>` to
stdout, and prints a human-readable summary to stderr.

Usage:
    python3 tools/release/check-manifest.py <manifest.json>
    python3 tools/release/check-manifest.py -
    python3 tools/release/check-manifest.py --self-test
"""
import argparse
import hashlib
import json
import pathlib
import sys

REQUIRED_PLATFORMS = frozenset(
    {
        ("linux", "amd64", ""),
        ("linux", "arm64", ""),
        ("linux", "arm", "v7"),
    }
)


def _fmt_platform(platform: tuple[str, str, str]) -> str:
    os_name, arch, variant = platform
    if variant:
        return f"{os_name}/{arch}/{variant}"
    return f"{os_name}/{arch}"


def verify_manifest_bytes(raw: bytes) -> str:
    """Validate raw multi-arch manifest bytes and return `sha256:<hex>`."""
    digest = f"sha256:{hashlib.sha256(raw).hexdigest()}"
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"invalid JSON manifest: {exc}") from exc

    if not isinstance(doc, dict):
        raise ValueError("manifest root must be a JSON object")

    manifests = doc.get("manifests")
    if not isinstance(manifests, list) or not manifests:
        raise ValueError(
            "manifest must contain a non-empty 'manifests' list "
            "(single-arch image manifests are not allowed)"
        )

    found: set[tuple[str, str, str]] = set()
    for idx, entry in enumerate(manifests):
        if not isinstance(entry, dict):
            raise ValueError(f"manifests[{idx}] must be an object")

        annotations = entry.get("annotations")
        if (
            isinstance(annotations, dict)
            and annotations.get("vnd.docker.reference.type") == "attestation-manifest"
        ):
            continue

        platform = entry.get("platform")
        if not isinstance(platform, dict):
            raise ValueError(f"manifests[{idx}] is missing a 'platform' object")

        os_name = platform.get("os", "")
        arch = platform.get("architecture", "")
        variant = platform.get("variant", "")
        if not isinstance(os_name, str) or not isinstance(arch, str) or not isinstance(variant, str):
            raise ValueError(f"manifests[{idx}].platform fields must be strings")

        if os_name == "unknown" and arch == "unknown":
            continue

        if not os_name or not arch:
            raise ValueError(
                f"manifests[{idx}].platform requires non-empty 'os' and 'architecture'"
            )

        norm = (os_name, arch, variant)
        if norm == ("linux", "arm64", "v8"):
            norm = ("linux", "arm64", "")

        if norm in found:
            raise ValueError(
                f"duplicate platform entry in manifest list: {_fmt_platform(norm)}"
            )
        found.add(norm)

    missing = REQUIRED_PLATFORMS - found
    extra = found - REQUIRED_PLATFORMS
    if missing or extra:
        parts = []
        if missing:
            parts.append(
                "missing: " + ", ".join(sorted(_fmt_platform(p) for p in missing))
            )
        if extra:
            parts.append(
                "unexpected: " + ", ".join(sorted(_fmt_platform(p) for p in extra))
            )
        raise ValueError("manifest platform mismatch (" + "; ".join(parts) + ")")

    return digest


def _expect_fail(raw: bytes, desc: str) -> None:
    try:
        verify_manifest_bytes(raw)
    except ValueError:
        return
    raise AssertionError(f"expected failure for {desc}, but verification succeeded")


def run_self_test() -> None:
    valid = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {"platform": {"os": "linux", "architecture": "amd64"}},
                {"platform": {"os": "linux", "architecture": "arm64"}},
                {"platform": {"os": "linux", "architecture": "arm", "variant": "v7"}},
            ],
        }
    ).encode("utf-8")
    want_digest = f"sha256:{hashlib.sha256(valid).hexdigest()}"
    got_digest = verify_manifest_bytes(valid)
    assert got_digest == want_digest, f"digest mismatch: {got_digest} != {want_digest}"

    with_v8_and_attest = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.docker.distribution.manifest.list.v2+json",
            "manifests": [
                {"platform": {"os": "linux", "architecture": "amd64"}},
                {"platform": {"os": "linux", "architecture": "arm64", "variant": "v8"}},
                {"platform": {"os": "linux", "architecture": "arm", "variant": "v7"}},
                {"platform": {"os": "unknown", "architecture": "unknown"}},
                {
                    "platform": {"os": "linux", "architecture": "amd64"},
                    "annotations": {
                        "vnd.docker.reference.type": "attestation-manifest"
                    },
                },
            ],
        }
    ).encode("utf-8")
    want_v8_digest = f"sha256:{hashlib.sha256(with_v8_and_attest).hexdigest()}"
    assert verify_manifest_bytes(with_v8_and_attest) == want_v8_digest

    missing_armv7 = json.dumps(
        {
            "schemaVersion": 2,
            "manifests": [
                {"platform": {"os": "linux", "architecture": "amd64"}},
                {"platform": {"os": "linux", "architecture": "arm64"}},
            ],
        }
    ).encode("utf-8")
    _expect_fail(missing_armv7, "missing armv7")

    single_arch = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {"digest": "sha256:" + "0" * 64},
            "layers": [],
        }
    ).encode("utf-8")
    _expect_fail(single_arch, "single-arch manifest")

    extra_platform = json.dumps(
        {
            "schemaVersion": 2,
            "manifests": [
                {"platform": {"os": "linux", "architecture": "amd64"}},
                {"platform": {"os": "linux", "architecture": "arm64"}},
                {"platform": {"os": "linux", "architecture": "arm", "variant": "v7"}},
                {"platform": {"os": "linux", "architecture": "s390x"}},
            ],
        }
    ).encode("utf-8")
    _expect_fail(extra_platform, "unexpected extra platform")

    print("check-manifest.py: self-test ok")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("manifest", nargs="?", help="Manifest JSON path or '-' for stdin")
    args = parser.parse_args()

    if args.self_test:
        if args.manifest is not None:
            parser.error("--self-test does not take a manifest path")
        run_self_test()
        return

    if args.manifest is None:
        parser.error("manifest path (or '-') is required")

    if args.manifest == "-":
        raw = sys.stdin.buffer.read()
    else:
        raw = pathlib.Path(args.manifest).read_bytes()

    try:
        digest = verify_manifest_bytes(raw)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)

    print(digest)
    print(
        f"ok: manifest list {digest} covers linux/amd64, linux/arm64, linux/arm/v7",
        file=sys.stderr,
    )


if __name__ == "__main__":
    main()
