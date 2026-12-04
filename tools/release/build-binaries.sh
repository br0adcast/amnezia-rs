#!/usr/bin/env bash
# The static amnezia-rs binaries of a release, one per architecture, with
# SHA-256 sums, in dist/.
#
#   bash tools/release/build-binaries.sh VERSION
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"
version="$(check_version "${1:?usage: build-binaries.sh VERSION}")"
dist="$repo/dist"
mkdir -p "$dist"

names=""
for pair in $release_targets; do
    arch="${pair%%:*}"
    target="${pair#*:}"
    echo "==> $arch ($target)"
    cargo build --release --locked --target "$target" --manifest-path "$repo/Cargo.toml"
    cp "$repo/target/$target/release/amnezia-rs" "$dist/amnezia-rs-$version-$arch"
    names="$names amnezia-rs-$version-$arch"
done
# shellcheck disable=SC2086 # the names hold no spaces
(cd "$dist" && sha256sum $names > "amnezia-rs-$version-binaries.sha256")
cat "$dist/amnezia-rs-$version-binaries.sha256"
