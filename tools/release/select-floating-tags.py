#!/usr/bin/env python3
"""Determines which floating container tags (:X.Y, :latest) a release may update.

Given a stable release tag (`vX.Y.Z`) and the GitHub Releases API JSON payload
(flat list or `gh api --paginate --slurp` list of pages), checks per-alias
SemVer eligibility against all published stable (non-draft, non-prerelease)
GitHub Releases:

  - `:X.Y` is eligible iff `vX.Y.Z` is the highest published stable patch
    within the `X.Y` minor line.
  - `:latest` is eligible iff `vX.Y.Z` is the highest published stable release
    overall.

Fails closed if `--version` is not a strict stable `vX.Y.Z` tag, if the JSON
payload is malformed, or if `--version` is not present as a published stable
release. Prints GitHub Actions output lines (`minor_tag`, `promote_minor`,
`promote_latest`) to stdout and a human-readable decision summary to stderr.

Usage:
    python3 tools/release/select-floating-tags.py --version v0.2.0 --releases-file releases.json
    python3 tools/release/select-floating-tags.py --self-test
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import pathlib
import re
import sys

STABLE_SEMVER_RE = re.compile(
    r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$"
)


@dataclass(frozen=True)
class FloatingTagDecision:
    version_tag: str
    minor_tag: str
    promote_minor: bool
    promote_latest: bool
    max_in_minor_tag: str
    max_overall_tag: str


def parse_stable_semver(tag: str) -> tuple[int, int, int] | None:
    """Parse strict stable SemVer `vX.Y.Z` into `(major, minor, patch)`."""
    m = STABLE_SEMVER_RE.match(tag)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def _fmt_semver(ver: tuple[int, int, int]) -> str:
    return f"v{ver[0]}.{ver[1]}.{ver[2]}"


def load_releases_payload(raw: str) -> list[dict]:
    """Parse GitHub Releases JSON (flat list or `--slurp` paginated list of lists)."""
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid releases JSON: {exc}") from exc

    if not isinstance(doc, list):
        raise ValueError("releases JSON root must be a list")

    if not doc:
        return []

    if all(isinstance(item, list) for item in doc):
        releases: list[dict] = []
        for page_idx, page in enumerate(doc):
            for rel_idx, rel in enumerate(page):
                if not isinstance(rel, dict):
                    raise ValueError(
                        f"releases page {page_idx}[{rel_idx}] must be an object"
                    )
                releases.append(rel)
        return releases

    if all(isinstance(item, dict) for item in doc):
        return doc

    raise ValueError(
        "releases JSON must be a list of release objects or a paginated list of page lists"
    )


def decide_floating_tags(
    version_tag: str, releases: list[dict]
) -> FloatingTagDecision:
    """Evaluate per-alias floating-tag eligibility for `version_tag`."""
    target = parse_stable_semver(version_tag)
    if target is None:
        raise ValueError(
            f"target version must be strict stable SemVer vX.Y.Z, got {version_tag!r}"
        )

    published_stable: set[tuple[int, int, int]] = set()
    target_non_stable_state: str | None = None

    for idx, rel in enumerate(releases):
        if not isinstance(rel, dict):
            raise ValueError(f"releases[{idx}] must be an object")
        draft = rel.get("draft")
        prerelease = rel.get("prerelease")
        tag_name = rel.get("tag_name")
        if not isinstance(draft, bool):
            raise ValueError(f"releases[{idx}].draft must be a boolean")
        if not isinstance(prerelease, bool):
            raise ValueError(f"releases[{idx}].prerelease must be a boolean")
        if not isinstance(tag_name, str):
            raise ValueError(f"releases[{idx}].tag_name must be a string")

        if tag_name == version_tag and (draft or prerelease):
            target_non_stable_state = (
                "draft" if draft else "prerelease"
            )
            continue

        if draft or prerelease:
            continue

        parsed = parse_stable_semver(tag_name)
        if parsed is not None:
            published_stable.add(parsed)

    if target not in published_stable:
        if target_non_stable_state is not None:
            raise ValueError(
                f"target release {version_tag} is marked {target_non_stable_state}, "
                "not a published stable release"
            )
        raise ValueError(
            f"target release {version_tag} was not found among published stable GitHub Releases"
        )

    same_minor = [
        ver for ver in published_stable if ver[0] == target[0] and ver[1] == target[1]
    ]
    max_in_minor = max(same_minor)
    max_overall = max(published_stable)

    return FloatingTagDecision(
        version_tag=version_tag,
        minor_tag=f"{target[0]}.{target[1]}",
        promote_minor=(target == max_in_minor),
        promote_latest=(target == max_overall),
        max_in_minor_tag=_fmt_semver(max_in_minor),
        max_overall_tag=_fmt_semver(max_overall),
    )


def format_github_outputs(decision: FloatingTagDecision) -> str:
    minor_val = "true" if decision.promote_minor else "false"
    latest_val = "true" if decision.promote_latest else "false"
    return (
        f"minor_tag={decision.minor_tag}\n"
        f"promote_minor={minor_val}\n"
        f"promote_latest={latest_val}\n"
    )


def format_summary(decision: FloatingTagDecision) -> str:
    minor_note = (
        f":{decision.minor_tag}=promote"
        if decision.promote_minor
        else f":{decision.minor_tag}=skip (newer published in {decision.minor_tag}.x: {decision.max_in_minor_tag})"
    )
    latest_note = (
        ":latest=promote"
        if decision.promote_latest
        else f":latest=skip (newer published overall: {decision.max_overall_tag})"
    )
    return f"select-floating-tags: {decision.version_tag} -> {minor_note}, {latest_note}"


def _rel(tag: str, *, draft: bool = False, prerelease: bool = False) -> dict:
    return {"tag_name": tag, "draft": draft, "prerelease": prerelease}


def _expect_fail(fn, desc: str) -> None:
    try:
        fn()
    except ValueError:
        return
    raise AssertionError(f"expected ValueError for: {desc}")


def run_self_test() -> None:
    # 1. Fresh newest release promotes both :X.Y and :latest.
    d = decide_floating_tags("v0.2.0", [_rel("v0.1.2"), _rel("v0.2.0")])
    assert d.minor_tag == "0.2"
    assert d.promote_minor is True
    assert d.promote_latest is True

    # 2. Retry of older patch v0.1.3 after v0.1.4 is published skips BOTH aliases.
    d = decide_floating_tags(
        "v0.1.3", [_rel("v0.1.2"), _rel("v0.1.3"), _rel("v0.1.4")]
    )
    assert d.minor_tag == "0.1"
    assert d.promote_minor is False
    assert d.promote_latest is False
    assert d.max_in_minor_tag == "v0.1.4"
    assert d.max_overall_tag == "v0.1.4"

    # 3. Maintenance backport v0.1.3 after v0.2.0 promotes ONLY :0.1, preserves :latest.
    d = decide_floating_tags(
        "v0.1.3", [_rel("v0.1.2"), _rel("v0.1.3"), _rel("v0.2.0")]
    )
    assert d.minor_tag == "0.1"
    assert d.promote_minor is True
    assert d.promote_latest is False
    assert d.max_in_minor_tag == "v0.1.3"
    assert d.max_overall_tag == "v0.2.0"

    # 4. Retry of v0.1.2 after backport v0.1.3 and v0.2.0 skips BOTH aliases.
    d = decide_floating_tags(
        "v0.1.2", [_rel("v0.1.2"), _rel("v0.1.3"), _rel("v0.2.0")]
    )
    assert d.promote_minor is False
    assert d.promote_latest is False

    # 5. Idempotent retry of current highest release promotes both.
    d = decide_floating_tags(
        "v0.2.0", [_rel("v0.1.2"), _rel("v0.1.3"), _rel("v0.2.0")]
    )
    assert d.promote_minor is True
    assert d.promote_latest is True

    # 6. Higher draft or prerelease releases do NOT block a stable release.
    d = decide_floating_tags(
        "v0.2.0",
        [
            _rel("v0.2.0"),
            _rel("v0.2.1", draft=True),
            _rel("v0.3.0", prerelease=True),
            _rel("v0.3.0-rc.1", prerelease=False),
            _rel("non-semver-tag"),
        ],
    )
    assert d.promote_minor is True
    assert d.promote_latest is True

    # 7. Numeric SemVer ordering (v0.10.0 > v0.2.0, v0.1.10 > v0.1.9).
    d = decide_floating_tags(
        "v0.2.0", [_rel("v0.2.0"), _rel("v0.10.0")]
    )
    assert d.promote_minor is True
    assert d.promote_latest is False
    assert d.max_overall_tag == "v0.10.0"

    d = decide_floating_tags(
        "v0.1.9", [_rel("v0.1.9"), _rel("v0.1.10")]
    )
    assert d.promote_minor is False
    assert d.promote_latest is False

    # 8. Paginated `gh api --paginate --slurp` payload (list of pages).
    slurped = json.dumps(
        [
            [_rel("v0.1.2"), _rel("v0.1.3")],
            [_rel("v0.2.0")],
        ]
    )
    loaded = load_releases_payload(slurped)
    d = decide_floating_tags("v0.1.3", loaded)
    assert d.promote_minor is True
    assert d.promote_latest is False

    # Flat payload also accepted.
    flat = json.dumps([_rel("v0.2.0")])
    assert decide_floating_tags("v0.2.0", load_releases_payload(flat)).promote_latest is True

    # Output formatting.
    assert format_github_outputs(d) == (
        "minor_tag=0.1\npromote_minor=true\npromote_latest=false\n"
    )

    # 9. Fail-closed checks.
    _expect_fail(
        lambda: decide_floating_tags("v0.2.0-rc.1", [_rel("v0.2.0-rc.1")]),
        "prerelease target tag",
    )
    _expect_fail(
        lambda: decide_floating_tags("v0.02.0", [_rel("v0.02.0")]),
        "leading-zero target tag",
    )
    _expect_fail(
        lambda: decide_floating_tags("v0.2.0", [_rel("v0.1.2")]),
        "target missing from published releases",
    )
    _expect_fail(
        lambda: decide_floating_tags("v0.2.0", [_rel("v0.2.0", draft=True)]),
        "target still draft",
    )
    _expect_fail(
        lambda: decide_floating_tags("v0.2.0", [_rel("v0.2.0", prerelease=True)]),
        "target marked prerelease",
    )
    _expect_fail(
        lambda: load_releases_payload('{"message": "API rate limit exceeded"}'),
        "error object instead of list",
    )
    _expect_fail(
        lambda: load_releases_payload("[[], {}]"),
        "mixed page list and object",
    )
    _expect_fail(
        lambda: decide_floating_tags("v0.2.0", [{"tag_name": "v0.2.0", "draft": "false", "prerelease": False}]),
        "non-boolean draft field",
    )

    print("select-floating-tags.py: self-test ok")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--version",
        help="Target stable release tag (vX.Y.Z)",
    )
    parser.add_argument(
        "--releases-file",
        type=pathlib.Path,
        help="Path to GitHub Releases JSON (or `-` for stdin)",
    )
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return

    if not args.version or not args.releases_file:
        parser.error("--version and --releases-file are required unless --self-test is set")

    try:
        if str(args.releases_file) == "-":
            raw = sys.stdin.read()
        else:
            raw = args.releases_file.read_text(encoding="utf-8")
        releases = load_releases_payload(raw)
        decision = decide_floating_tags(args.version, releases)
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)

    print(format_summary(decision), file=sys.stderr)
    sys.stdout.write(format_github_outputs(decision))


if __name__ == "__main__":
    main()
