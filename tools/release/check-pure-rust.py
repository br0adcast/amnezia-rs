#!/usr/bin/env python3
"""Verifies the pure-Rust dependency invariant across all shipped Linux targets.

Checks `cargo metadata --locked --format-version 1 --filter-platform <target>`
for x86_64, aarch64, and armv7 Linux musl targets and rejects any crate that:
  - declares a native `links` attribute,
  - ends with `-sys`,
  - appears in the banned native-build helper list (`cc`, `gcc`, `cmake`,
    `pkg-config`, `bindgen`, `cbindgen`, `cxx`, `cxx-build`, `autocxx`,
    `autocxx-build`, `autotools`, `meson`, `nasm-rs`, `clang-sys`, `vcpkg`,
    `system-deps`, `link-cplusplus`, `libloading`), or
  - defines a `custom-build` (`build.rs`) target not on the audited pure-Rust
    allowlist.

Usage:
    python3 tools/release/check-pure-rust.py
    python3 tools/release/check-pure-rust.py --self-test
"""
import argparse
import json
import subprocess
import sys

TARGETS = (
    "x86_64-unknown-linux-musl",
    "aarch64-unknown-linux-musl",
    "armv7-unknown-linux-musleabihf",
)

BANNED_CRATES = frozenset(
    {
        "cc",
        "gcc",
        "cmake",
        "pkg-config",
        "bindgen",
        "cbindgen",
        "cxx",
        "cxx-build",
        "autocxx",
        "autocxx-build",
        "autotools",
        "meson",
        "nasm-rs",
        "clang-sys",
        "vcpkg",
        "system-deps",
        "link-cplusplus",
        "libloading",
    }
)

# Audited pure-Rust build scripts across our Linux musl dependency graph
# (rustc version and cfg probes, generated Rust modules, no native linking
# or C/C++ compilation).
# Any new crate with a `custom-build` target fails CI until audited.
ALLOWED_BUILD_SCRIPTS = frozenset(
    {
        ("curve25519-dalek", "5.1.0"),
        ("getrandom", "0.4.3"),
        ("libc", "0.2.189"),
        ("proc-macro2", "1.0.107"),
        ("quote", "1.0.47"),
        ("serde_core", "1.0.230"),
        ("serde_json", "1.0.157"),
        ("zmij", "1.0.23"),
    }
)


def check_metadata(meta: dict, label: str) -> list[str]:
    violations: list[str] = []
    for pkg in meta.get("packages", []):
        name = pkg.get("name", "")
        version = pkg.get("version", "")
        links = pkg.get("links")
        if name in BANNED_CRATES:
            violations.append(f"{label}: banned native-build crate {name} {version}")
        if name.endswith("-sys"):
            violations.append(f"{label}: native -sys crate {name} {version}")
        if links:
            violations.append(f"{label}: crate {name} {version} links native library {links!r}")
        has_build_script = any(
            "custom-build" in target.get("kind", [])
            for target in pkg.get("targets", [])
        )
        if has_build_script and (name, version) not in ALLOWED_BUILD_SCRIPTS:
            violations.append(
                f"{label}: unaudited build.rs (custom-build) in crate {name} {version}"
            )
    return violations


def run_self_test() -> None:
    clean = {
        "packages": [
            {
                "name": "libc",
                "version": "0.2.189",
                "links": None,
                "targets": [{"kind": ["lib"]}, {"kind": ["custom-build"]}],
            },
            {
                "name": "subtle",
                "version": "2.6.1",
                "links": None,
                "targets": [{"kind": ["lib"]}],
            },
        ]
    }
    assert check_metadata(clean, "clean") == [], "clean metadata must pass"

    for banned in (
        "cc",
        "gcc",
        "cbindgen",
        "autocxx",
        "autocxx-build",
        "system-deps",
        "link-cplusplus",
        "libloading",
    ):
        meta = {"packages": [{"name": banned, "version": "1.0.0", "links": None, "targets": []}]}
        assert check_metadata(meta, banned), f"{banned} must fail"

    with_sys = {"packages": [{"name": "openssl-sys", "version": "0.9.0", "links": None, "targets": []}]}
    assert check_metadata(with_sys, "sys"), "*-sys crate must fail"

    with_links = {"packages": [{"name": "foo", "version": "0.1.0", "links": "ssl", "targets": []}]}
    assert check_metadata(with_links, "links"), "native links attribute must fail"

    unaudited_build_rs = {
        "packages": [
            {
                "name": "mystery-crate",
                "version": "0.1.0",
                "links": None,
                "targets": [{"kind": ["lib"]}, {"kind": ["custom-build"]}],
            }
        ]
    }
    assert check_metadata(unaudited_build_rs, "build-rs"), "unaudited build.rs must fail"

    bumped_allowlisted = {
        "packages": [
            {
                "name": "libc",
                "version": "9.9.9",
                "links": None,
                "targets": [{"kind": ["lib"]}, {"kind": ["custom-build"]}],
            }
        ]
    }
    assert check_metadata(bumped_allowlisted, "bumped"), "version bump of allowlisted build.rs must fail"

    print("check-pure-rust.py: self-test ok")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return

    all_violations: list[str] = []
    for target in TARGETS:
        raw = subprocess.check_output(
            [
                "cargo",
                "metadata",
                "--locked",
                "--format-version",
                "1",
                "--filter-platform",
                target,
            ],
            text=True,
        )
        meta = json.loads(raw)
        all_violations.extend(check_metadata(meta, target))

    if all_violations:
        for v in all_violations:
            print(f"ERROR: {v}", file=sys.stderr)
        sys.exit(1)

    print(f"check-pure-rust.py: ok across {len(TARGETS)} Linux musl targets")


if __name__ == "__main__":
    main()
