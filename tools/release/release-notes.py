#!/usr/bin/env python3
"""Builds GitHub Release notes by extracting the matching Keep-a-Changelog
section (`## [X.Y.Z]`) from CHANGELOG.md and appending container image tags.

Usage:
    python3 tools/release/release-notes.py v0.1.1 --ghcr-repo ghcr.io/br0adcast/amnezia-rs
    python3 tools/release/release-notes.py --self-test
"""
import argparse
import re
import runpy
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
    section = extract_section(changelog_text, clean_version)
    ghcr_line = f"- GHCR: `{ghcr_repo}:{clean_version}`"
    if is_prerelease:
        ghcr_line += " (prerelease tag only)"
    footer_lines = [
        "### Container images",
        "",
        ghcr_line,
    ]
    if dockerhub_repo:
        footer_lines.append(
            f"- Docker Hub mirror: `docker.io/{dockerhub_repo}:{clean_version}`"
        )
    if not is_prerelease:
        # Promotion runs after publication and rechecks eligibility on every retry.
        minor_tag = clean_version.rsplit(".", 1)[0]
        footer_lines.extend(
            [
                "",
                "Use the version tag above to pin this release. Floating tags may change. "
                f"Only the highest published stable patch in `{minor_tag}.x` "
                f"is eligible for `:{minor_tag}`. "
                "Only the highest published stable version overall is eligible for `:latest`.",
            ]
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
        "## [0.1.3] - 2026-12-08\n\n"
        "### Fixed\n- Backport\n\n"
        "## [0.2.0] - 2026-12-07\n\n"
        "### Added\n- Stable release\n\n"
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

    # Check the same published releases against the actual promotion policy.
    selector = runpy.run_path(str(Path(__file__).with_name("select-floating-tags.py")))
    decide = selector["decide_floating_tags"]
    prerelease = "v0.2.0-rc.1"
    releases = [
        {"tag_name": tag, "draft": False, "prerelease": tag == prerelease}
        for tag in ("v0.1.2", "v0.1.3", "v0.2.0", prerelease)
    ]
    ghcr = "ghcr.io/br0adcast/amnezia-rs"
    mirror = "example/amnezia-rs"
    for tag, promote_minor, promote_latest in [
        ("v0.1.3", True, False),  # Maintenance backport.
        ("v0.1.2", False, False),  # Retry of a superseded patch.
        ("v0.2.0", True, True),  # Highest stable version.
    ]:
        decision = decide(tag, releases)
        assert decision.promote_minor is promote_minor
        assert decision.promote_latest is promote_latest
        notes = build_notes(sample, tag, ghcr, mirror)
        assert notes.startswith(extract_section(sample, tag) + "\n\n### Container images\n")
        version = tag.removeprefix("v")
        minor = decision.minor_tag
        assert f"- GHCR: `{ghcr}:{version}`\n" in notes
        mirror_line = f"- Docker Hub mirror: `docker.io/{mirror}:{version}`\n"
        assert mirror_line in notes
        assert build_notes(sample, tag, ghcr) == notes.replace(mirror_line, "")
        assert notes.count(f":{minor}`") == notes.count(":latest") == 1
        assert (
            f"Only the highest published stable patch in `{minor}.x` is eligible for `:{minor}`."
            in notes
        )
        assert "Only the highest published stable version overall is eligible for `:latest`." in notes

    try:
        decide(prerelease, releases)
    except ValueError:
        pass
    else:
        raise AssertionError("prerelease must be ineligible for promotion")
    pre_notes = build_notes(sample, prerelease, ghcr, mirror)
    assert "### Added\n- Release candidate" in pre_notes
    assert "`ghcr.io/br0adcast/amnezia-rs:0.2.0-rc.1` (prerelease tag only)" in pre_notes
    assert "`docker.io/example/amnezia-rs:0.2.0-rc.1`" in pre_notes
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
