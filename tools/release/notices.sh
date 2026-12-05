#!/usr/bin/env bash
# Writes THIRD-PARTY-NOTICES: every crate linked into the release build of
# amnezia-rs, with its licence text. `--check` compares instead and fails
# when the committed file is out of date (CI runs that).
#
#   bash tools/release/notices.sh [--check]
set -euo pipefail
mode="write"
if [ "$#" -eq 0 ]; then
    :
elif [ "$#" -eq 1 ] && [ "$1" = --check ]; then
    mode="check"
else
    echo "ERROR: unknown arguments: $*" >&2
    echo "usage: notices.sh [--check]" >&2
    exit 2
fi

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
out="$repo/THIRD-PARTY-NOTICES"
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT

(
    cd "$repo"
    cargo metadata --format-version 1 --locked \
        --filter-platform x86_64-unknown-linux-musl \
        --filter-platform aarch64-unknown-linux-musl \
        --filter-platform armv7-unknown-linux-musleabihf
) | python3 "$repo/tools/release/notices.py" > "$tmp"

if [ "$mode" = check ]; then
    diff -u "$out" "$tmp"
    echo "THIRD-PARTY-NOTICES is up to date"
else
    chmod 0644 "$tmp"
    mv "$tmp" "$out"
    trap - EXIT
    echo "wrote $out"
fi
