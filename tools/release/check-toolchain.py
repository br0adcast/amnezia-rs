#!/usr/bin/env python3
"""Verifies Rust toolchain parity across rust-toolchain.toml, Dockerfile, and workflows.

Checks:
  1. `[toolchain].channel` in `rust-toolchain.toml` is an explicit `X.Y.Z` version.
  2. `Dockerfile` pins `ARG RUST_IMAGE=rust:<ver>-alpine@sha256:...` with `<ver> == channel`.
  3. Every `dtolnay/rust-toolchain` step in `.github/workflows/ci.yml` and
     `.github/workflows/release.yml` pins `toolchain` to `channel`.
  4. `Dockerfile` `builder` stage copies `.cargo/config.toml` and does not copy
     `rust-toolchain.toml`.

Usage:
    python3 tools/release/check-toolchain.py
    python3 tools/release/check-toolchain.py --repo PATH
    python3 tools/release/check-toolchain.py --self-test
"""
import argparse
import pathlib
import re
import shlex
import sys
import tempfile
import tomllib

SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")
RUST_IMAGE_ARG_RE = re.compile(r"^\s*ARG\s+RUST_IMAGE\s*=\s*(.+?)\s*$")
RUST_IMAGE_VAL_RE = re.compile(
    r"^rust:([^\s:@]+)-alpine@sha256:([0-9a-f]{64})$"
)
FROM_RE = re.compile(r"^\s*FROM\s+(.+?)\s*$", re.IGNORECASE)
STEP_START_RE = re.compile(r"^(\s*)-\s+(.*)$")
USES_TOOLCHAIN_RE = re.compile(
    r"""^(?:-\s+)?uses:\s*["']?dtolnay/rust-toolchain(?:@[^\s"']*)?["']?(?:\s*#.*)?$"""
)
WITH_RE = re.compile(r"^(\s*)with\s*:\s*(?:#.*)?$")
TOOLCHAIN_KEY_RE = re.compile(
    r"""^\s*toolchain\s*:\s*(?:"([^"]+)"|'([^']+)'|([^\s#]+))\s*(?:#.*)?$"""
)


def _strip_quotes(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
        return value[1:-1]
    return value


def _join_dockerfile_lines(text: str) -> list[str]:
    """Return logical Dockerfile lines with backslash continuations joined."""
    logical: list[str] = []
    buf = ""
    for raw_line in text.splitlines():
        stripped = raw_line.rstrip()
        if not buf and stripped.lstrip().startswith("#"):
            continue
        if stripped.endswith("\\"):
            buf += stripped[:-1] + " "
        else:
            buf += stripped
            if buf.strip():
                logical.append(buf)
            buf = ""
    if buf.strip():
        logical.append(buf)
    return logical


def _extract_builder_stage(lines: list[str]) -> list[str] | None:
    """Extract logical lines belonging to `FROM ... AS builder`."""
    in_builder = False
    stage_lines: list[str] = []
    for line in lines:
        if FROM_RE.match(line):
            if in_builder:
                break
            if re.search(r"\bAS\s+builder\b", line, re.IGNORECASE):
                in_builder = True
            continue
        if in_builder:
            stage_lines.append(line)
    return stage_lines if in_builder else None


def _parse_workflow_toolchains(text: str, rel_path: str) -> tuple[list[str], list[str]]:
    """Return (toolchains_found, errors) for `dtolnay/rust-toolchain` steps."""
    lines = text.splitlines()
    toolchains: list[str] = []
    errors: list[str] = []

    i = 0
    while i < len(lines):
        m = STEP_START_RE.match(lines[i])
        if not m:
            i += 1
            continue

        item_indent = len(m.group(1))
        step_lines = [lines[i]]
        j = i + 1
        while j < len(lines):
            raw = lines[j]
            stripped = raw.strip()
            if not stripped or stripped.startswith("#"):
                j += 1
                continue
            indent = len(raw) - len(raw.lstrip(" "))
            if indent <= item_indent:
                break
            step_lines.append(raw)
            j += 1

        uses_toolchain = any(
            USES_TOOLCHAIN_RE.match(s.strip()) for s in step_lines
        )
        if uses_toolchain:
            found_in_step: str | None = None
            k = 0
            while k < len(step_lines):
                wm = WITH_RE.match(step_lines[k])
                if wm:
                    with_indent = len(wm.group(1))
                    k += 1
                    while k < len(step_lines):
                        sline = step_lines[k]
                        s_indent = len(sline) - len(sline.lstrip(" "))
                        if s_indent <= with_indent:
                            break
                        tm = TOOLCHAIN_KEY_RE.match(sline)
                        if tm:
                            found_in_step = next(g for g in tm.groups() if g is not None)
                            break
                        k += 1
                    break
                k += 1
            if found_in_step is None:
                errors.append(
                    f"{rel_path}: dtolnay/rust-toolchain step is missing `with.toolchain`"
                )
            else:
                toolchains.append(found_in_step)

        i = j

    return toolchains, errors


def check_repo(repo_root: pathlib.Path) -> tuple[str | None, list[str]]:
    """Validate toolchain parity in `repo_root`. Returns (channel, errors)."""
    errors: list[str] = []

    toolchain_path = repo_root / "rust-toolchain.toml"
    if not toolchain_path.is_file():
        return None, [f"missing {toolchain_path}"]

    try:
        with toolchain_path.open("rb") as fh:
            toolchain_data = tomllib.load(fh)
    except tomllib.TOMLDecodeError as exc:
        return None, [f"invalid TOML in rust-toolchain.toml: {exc}"]

    channel = toolchain_data.get("toolchain", {}).get("channel")
    if not isinstance(channel, str) or not SEMVER_RE.match(channel):
        return None, [
            f"rust-toolchain.toml: [toolchain].channel must be X.Y.Z, got {channel!r}"
        ]

    dockerfile_path = repo_root / "Dockerfile"
    if not dockerfile_path.is_file():
        errors.append(f"missing {dockerfile_path}")
    else:
        dockerfile_text = dockerfile_path.read_text(encoding="utf-8")
        logical_lines = _join_dockerfile_lines(dockerfile_text)

        rust_image_val: str | None = None
        for line in logical_lines:
            am = RUST_IMAGE_ARG_RE.match(line)
            if am:
                rust_image_val = _strip_quotes(am.group(1).split("#", 1)[0])
                break

        if rust_image_val is None:
            errors.append("Dockerfile: missing `ARG RUST_IMAGE=...`")
        else:
            vm = RUST_IMAGE_VAL_RE.match(rust_image_val)
            if not vm:
                errors.append(
                    "Dockerfile: `ARG RUST_IMAGE` must match "
                    "`rust:<ver>-alpine@sha256:<64-hex>`, "
                    f"got {rust_image_val!r}"
                )
            else:
                docker_ver = vm.group(1)
                if docker_ver != channel:
                    errors.append(
                        f"Dockerfile: RUST_IMAGE version {docker_ver!r} "
                        f"does not match rust-toolchain.toml channel {channel!r}"
                    )

        builder_lines = _extract_builder_stage(logical_lines)
        if builder_lines is None:
            errors.append("Dockerfile: missing `FROM ... AS builder` stage")
        else:
            copied_cargo_config = False
            copied_rust_toolchain = False
            for line in builder_lines:
                try:
                    tokens = shlex.split(line)
                except ValueError:
                    tokens = line.split()
                if not tokens or tokens[0].upper() not in ("COPY", "ADD"):
                    continue
                args = [t for t in tokens[1:] if not t.startswith("--")]
                if len(args) < 2:
                    continue
                srcs = args[:-1]
                dst = args[-1]
                if any(
                    src.removeprefix("./") == "rust-toolchain.toml"
                    or src.endswith("/rust-toolchain.toml")
                    for src in srcs
                ):
                    copied_rust_toolchain = True
                if any(
                    src.removeprefix("./") == ".cargo/config.toml"
                    for src in srcs
                ) and dst.removeprefix("./") in (".cargo/config.toml", ".cargo/", ".cargo"):
                    copied_cargo_config = True

            if not copied_cargo_config:
                errors.append(
                    "Dockerfile: builder stage must copy `.cargo/config.toml` "
                    "to `.cargo/config.toml`"
                )
            if copied_rust_toolchain:
                errors.append(
                    "Dockerfile: builder stage must not copy `rust-toolchain.toml`"
                )

    for rel_wf in (".github/workflows/ci.yml", ".github/workflows/release.yml"):
        wf_path = repo_root / rel_wf
        if not wf_path.is_file():
            errors.append(f"missing {rel_wf}")
            continue
        wf_text = wf_path.read_text(encoding="utf-8")
        found, wf_errors = _parse_workflow_toolchains(wf_text, rel_wf)
        errors.extend(wf_errors)
        if not found:
            errors.append(
                f"{rel_wf}: expected at least one `dtolnay/rust-toolchain` step"
            )
        for ver in found:
            if ver != channel:
                errors.append(
                    f"{rel_wf}: dtolnay/rust-toolchain toolchain {ver!r} "
                    f"does not match rust-toolchain.toml channel {channel!r}"
                )

    return channel, errors


def _write_fixture(
    root: pathlib.Path,
    *,
    channel: str = "1.100.1",
    rust_image: str = (
        "rust:1.100.1-alpine@sha256:"
        "18f976945a72e7862f00f6aa3b3c96e4abb0db4316dbb098498b0eb1b936c915"
    ),
    copy_cargo_config: bool = True,
    copy_rust_toolchain: bool = False,
    ci_toolchain: str = "1.100.1",
    release_toolchain: str = "1.100.1",
) -> None:
    (root / ".github" / "workflows").mkdir(parents=True, exist_ok=True)
    (root / "rust-toolchain.toml").write_text(
        f'[toolchain]\nchannel = "{channel}"\n',
        encoding="utf-8",
    )

    builder_lines = [
        "ARG RUST_IMAGE=" + rust_image,
        "FROM ${RUST_IMAGE} AS builder",
        "WORKDIR /src",
        "COPY Cargo.toml Cargo.lock ./",
    ]
    if copy_cargo_config:
        builder_lines.append("COPY .cargo/config.toml .cargo/config.toml")
    if copy_rust_toolchain:
        builder_lines.append("COPY rust-toolchain.toml ./")
    builder_lines.extend(
        [
            "COPY src ./src",
            "FROM alpine:3.24 AS release",
            "COPY --from=builder /amnezia-rs /usr/local/bin/amnezia-rs",
        ]
    )
    (root / "Dockerfile").write_text("\n".join(builder_lines) + "\n", encoding="utf-8")

    ci_yml = (
        "jobs:\n"
        "  test:\n"
        "    steps:\n"
        "      - uses: dtolnay/rust-toolchain@df2a88e9fe4098bad09cb42c3dec7187f15861fc\n"
        "        with:\n"
        f'          toolchain: "{ci_toolchain}"\n'
    )
    release_yml = (
        "jobs:\n"
        "  build-and-validate:\n"
        "    steps:\n"
        "      - uses: dtolnay/rust-toolchain@df2a88e9fe4098bad09cb42c3dec7187f15861fc\n"
        "        with:\n"
        f"          toolchain: '{release_toolchain}'\n"
    )
    (root / ".github" / "workflows" / "ci.yml").write_text(ci_yml, encoding="utf-8")
    (root / ".github" / "workflows" / "release.yml").write_text(
        release_yml, encoding="utf-8"
    )


def run_self_test() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        base = pathlib.Path(tmp)

        ok_dir = base / "ok"
        _write_fixture(ok_dir)
        channel, errs = check_repo(ok_dir)
        assert channel == "1.100.1" and errs == [], f"expected pass, got {errs}"

        bad_ver = base / "bad_ver"
        _write_fixture(
            bad_ver,
            rust_image=(
                "rust:1.99.0-alpine@sha256:"
                "18f976945a72e7862f00f6aa3b3c96e4abb0db4316dbb098498b0eb1b936c915"
            ),
        )
        _, errs = check_repo(bad_ver)
        assert errs, "mismatched Dockerfile RUST_IMAGE must fail"

        unpinned = base / "unpinned"
        _write_fixture(unpinned, rust_image="rust:1.100.1-alpine")
        _, errs = check_repo(unpinned)
        assert errs, "unpinned Dockerfile RUST_IMAGE (missing @sha256:) must fail"

        bad_ci = base / "bad_ci"
        _write_fixture(bad_ci, ci_toolchain="1.99.0")
        _, errs = check_repo(bad_ci)
        assert errs, "mismatched ci.yml toolchain must fail"

        bad_release = base / "bad_release"
        _write_fixture(bad_release, release_toolchain="1.99.0")
        _, errs = check_repo(bad_release)
        assert errs, "mismatched release.yml toolchain must fail"

        no_cargo_cfg = base / "no_cargo_cfg"
        _write_fixture(no_cargo_cfg, copy_cargo_config=False)
        _, errs = check_repo(no_cargo_cfg)
        assert errs, "missing COPY .cargo/config.toml must fail"

        with_rt = base / "with_rt"
        _write_fixture(with_rt, copy_rust_toolchain=True)
        _, errs = check_repo(with_rt)
        assert errs, "forbidden COPY rust-toolchain.toml must fail"

    print("check-toolchain.py: self-test ok")


def main() -> None:
    default_repo = pathlib.Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--repo", type=pathlib.Path, default=default_repo)
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return

    channel, errors = check_repo(args.repo)
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        sys.exit(1)

    print(
        f"check-toolchain.py: ok (rust {channel} across "
        "rust-toolchain.toml, Dockerfile, ci.yml, release.yml)"
    )


if __name__ == "__main__":
    main()
