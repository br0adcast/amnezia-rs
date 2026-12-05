#!/usr/bin/env python3
"""Builds GitHub Release notes by extracting the matching Keep-a-Changelog
section (`## [X.Y.Z]`) from CHANGELOG.md and appending container image tags.

Usage:
    python3 tools/release/release-notes.py v0.1.1 --ghcr-repo ghcr.io/br0adcast/amnezia-rs
    python3 tools/release/release-notes.py --self-test
"""
import argparse
import re
import sys
from pathlib import Path


def extract_section(changelog_text: str, version: str) -> str:
    clean_version = version.removeprefix("v")
    heading_re = re.compile(rf"^## \[{re.escape(clean_version)}\](?:\s|$)")
    lines = changelog_text.splitlines()
    collecting = False
    collected: list[str] = []
    for line in lines:
        if collecting:
            if line.startswith("## "):
                break
            collected.append(line)
        elif heading_re.match(line):
            collecting = True

    if not collecting:
        raise ValueError(f"CHANGELOG.md has no section for version [{clean_version}]")

    body = "\n".join(collected).strip()
    if not body:
        raise ValueError(f"CHANGELOG.md section for version [{clean_version}] is empty")
    return body


def build_notes(
    changelog_text: str,
    version: str,
    ghcr_repo: str,
    dockerhub_repo: str = "",
) -> str:
    clean_version = version.removeprefix("v")
    is_prerelease = "-" in clean_version
    base_version = clean_version.split("-", 1)[0]
    parts = base_version.split(".")
    minor_tag = f"{parts[0]}.{parts[1]}" if len(parts) >= 2 else base_version

    section = extract_section(changelog_text, clean_version)
    if is_prerelease:
        ghcr_line = f"- GHCR: `{ghcr_repo}:{clean_version}` (prerelease tag only)"
    else:
        ghcr_line = f"- GHCR: `{ghcr_repo}:{clean_version}` (also `:{minor_tag}` and `:latest`)"
    footer_lines = [
        "### Container images",
        "",
        ghcr_line,
    ]
    if dockerhub_repo:
        footer_lines.append(
            f"- Docker Hub mirror: `docker.io/{dockerhub_repo}:{clean_version}`"
        )
    footer_lines.extend(
        [
            "",
            "See `README.md`, `docs/docker.md`, and `docs/mikrotik-routeros.md` for installation and RouterOS archive usage.",
        ]
    )
    return f"{section}\n\n" + "\n".join(footer_lines) + "\n"


def run_self_test() -> None:
    sample = (
        "# Changelog\n\n"
        "## [0.2.0-rc.1] - 2026-12-06\n\n"
        "### Added\n- Release candidate\n\n"
        "## [0.1.2] - 2026-12-05\n\n"
        "### Fixed\n- Fix A\n\n"
        "## [0.1.1] - 2026-12-04\n\n"
        "### Fixed\n- Fix B\n\n"
        "## [0.1.0] - 2026-12-04\n\n"
        "### Added\n- Initial release\n"
    )
    assert extract_section(sample, "v0.1.2") == "### Fixed\n- Fix A"
    assert extract_section(sample, "0.1.1") == "### Fixed\n- Fix B"
    assert extract_section(sample, "v0.1.0") == "### Added\n- Initial release"
    assert extract_section(sample, "v0.2.0-rc.1") == "### Added\n- Release candidate"

    notes = build_notes(sample, "v0.1.2", "ghcr.io/br0adcast/amnezia-rs", "example/amnezia-rs")
    assert "### Fixed\n- Fix A" in notes
    assert "`ghcr.io/br0adcast/amnezia-rs:0.1.2` (also `:0.1` and `:latest`)" in notes
    assert "`docker.io/example/amnezia-rs:0.1.2`" in notes

    pre_notes = build_notes(sample, "v0.2.0-rc.1", "ghcr.io/br0adcast/amnezia-rs", "example/amnezia-rs")
    assert "### Added\n- Release candidate" in pre_notes
    assert "`ghcr.io/br0adcast/amnezia-rs:0.2.0-rc.1` (prerelease tag only)" in pre_notes
    assert ":latest" not in pre_notes
    assert ":0.2`" not in pre_notes
    assert ":0.2.0-rc`" not in pre_notes

    for bad_ver, text in [
        ("0.9.9", sample),
        ("vv0.1.1", sample),
        ("0.2.0", "## [0.2.0] - 2026-12-06\n\n## [0.1.0]\n- x\n"),
    ]:
        try:
            extract_section(text, bad_ver)
        except ValueError:
            pass
        else:
            raise AssertionError(f"expected failure for {bad_ver}")

    # Verify the repository's real CHANGELOG.md parses cleanly for shipped releases.
    repo_changelog = Path(__file__).resolve().parents[2] / "CHANGELOG.md"
    real_text = repo_changelog.read_text(encoding="utf-8")
    assert "### Fixed" in extract_section(real_text, "v0.1.1")
    assert "### Added" in extract_section(real_text, "v0.1.0")
    print("release-notes.py: self-test ok")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("version", nargs="?")
    parser.add_argument("--changelog", default="CHANGELOG.md")
    parser.add_argument("--ghcr-repo", default="ghcr.io/br0adcast/amnezia-rs")
    parser.add_argument("--dockerhub-repo", default="")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return

    if not args.version:
        parser.error("version is required unless --self-test is given")

    changelog_text = Path(args.changelog).read_text(encoding="utf-8")
    try:
        notes = build_notes(changelog_text, args.version, args.ghcr_repo, args.dockerhub_repo)
    except ValueError as err:
        print(f"ERROR: {err}", file=sys.stderr)
        sys.exit(1)

    sys.stdout.write(notes)


if __name__ == "__main__":
    main()
