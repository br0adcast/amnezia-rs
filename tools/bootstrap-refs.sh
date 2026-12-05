#!/usr/bin/env bash
# Clone pinned reference repos into third_party/ (gitignored; reproducible via this script).
#
# Pinned commits:
#   amneziawg-go    08fe3d33bbb116be09a6183d02609311b8b0c9e8 (protocol reference, v3.1.20261116)
#   amneziawg-tools ee0f0a9aa34ff0a0da4b3433b9512781cfe02843 (wireguard-tools fork building awg(8);
#                   master HEAD as of 2026-09-11)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
THIRD_PARTY="$ROOT/third_party"
mkdir -p "$THIRD_PARTY"

clone() {
    local url="$1" ref="$2" dest="$3"
    if [ -e "$dest" ]; then
        echo "refusing to overwrite existing clone: $dest" >&2
        exit 1
    fi
    # NOTE: `git clone --branch <sha>` fails on GitHub (it only accepts ref names),
    # so clone with `--no-checkout` and then fetch and detach at the pinned SHA.
    git clone --no-checkout "$url" "$dest"
    git -C "$dest" fetch origin "$ref"
    git -C "$dest" checkout --detach "$ref"
    local head
    head="$(git -C "$dest" rev-parse HEAD)"
    if [ "$head" != "$ref" ]; then
        echo "clone HEAD mismatch in $dest: got $head, want $ref" >&2
        exit 1
    fi
}

clone https://github.com/amnezia-vpn/amneziawg-go 08fe3d33bbb116be09a6183d02609311b8b0c9e8 "$THIRD_PARTY/amneziawg-go"
clone https://github.com/amnezia-vpn/amneziawg-tools ee0f0a9aa34ff0a0da4b3433b9512781cfe02843 "$THIRD_PARTY/amneziawg-tools"

echo "references cloned into $THIRD_PARTY"
