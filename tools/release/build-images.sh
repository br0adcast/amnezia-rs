#!/usr/bin/env bash
# The release images: a `docker save` archive per architecture in dist/
# (what `/container add file=` takes), checked and summed; with
# --push REPOSITORY, also the multi-architecture image REPOSITORY:X.Y.Z
# (and for stable releases without `-`, REPOSITORY:X.Y and REPOSITORY:latest;
# docker must be logged in).
#
#   bash tools/release/build-images.sh VERSION [--push REPOSITORY]
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"
if [ "$#" -lt 1 ]; then
    echo "usage: build-images.sh VERSION [--push REPOSITORY]" >&2
    exit 2
fi
version="$(check_version "$1")"
push=""
if [ "$#" -eq 1 ]; then
    :
elif [ "$#" -eq 3 ] && [ "$2" = --push ]; then
    if [ -z "$3" ]; then
        echo "ERROR: --push needs a repository, e.g. ghcr.io/br0adcast/amnezia-rs" >&2
        exit 2
    fi
    push="$3"
else
    echo "ERROR: unexpected arguments: ${*:2}" >&2
    echo "usage: build-images.sh VERSION [--push REPOSITORY]" >&2
    exit 2
fi
dist="$repo/dist"
mkdir -p "$dist"

if [ -n "${DOCKER:-}" ]; then
    read -r -a docker_cmd <<< "$DOCKER"
elif docker info >/dev/null 2>&1; then
    docker_cmd=(docker)
elif sudo -n docker info >/dev/null 2>&1; then
    docker_cmd=(sudo -n docker)
else
    docker_cmd=(docker)
fi

archs=""
names=""
for pair in $release_targets; do
    arch="${pair%%:*}"
    target="${pair#*:}"
    archs="$archs $arch"
    tar="$dist/amnezia-rs-$version-$arch.tar"
    AWG_ARCH="$arch" \
        AWG_IMAGE_TAG="amnezia-rs:$version-$arch" \
        AWG_IMAGE_TAR="$tar" \
        AWG_IMAGE_META="$dist/amnezia-rs-$version-$arch.meta" \
        AWG_IMAGE_SOURCE="${AWG_IMAGE_SOURCE:-https://github.com/br0adcast/amnezia-rs}" \
        AWG_CONF="" \
        AWG_ADDR_FILE="" \
        bash "$repo/docker/build-image.sh"
    binary_ref="$dist/amnezia-rs-$version-$arch"
    if [ ! -f "$binary_ref" ]; then
        binary_ref="$repo/target/$target/release/amnezia-rs"
    fi
    python3 "$repo/tools/release/check-archive.py" "$tar" "$arch" --binary "$binary_ref"
    names="$names amnezia-rs-$version-$arch.tar"
done
# The archives this run built, not whatever `*.tar` dist/ holds: an archive
# left by an earlier, partial run must not end up in the release's checksums.
# shellcheck disable=SC2086 # the names hold no spaces
(cd "$dist" && sha256sum $names > "amnezia-rs-$version-images.sha256")
cat "$dist/amnezia-rs-$version-images.sha256"

if [ -n "$push" ]; then
    refs=()
    for arch in $archs; do
        "${docker_cmd[@]}" tag "amnezia-rs:$version-$arch" "$push:$version-$arch"
        "${docker_cmd[@]}" push "$push:$version-$arch"
        refs+=("$push:$version-$arch")
    done
    tag_args=(-t "$push:$version")
    if [[ "$version" != *-* ]]; then
        IFS=. read -r major minor _rest <<< "$version"
        if [ -z "$major" ] || [ -z "$minor" ]; then
            echo "ERROR: cannot derive minor tag from version '$version'" >&2
            exit 1
        fi
        tag_args+=(-t "$push:${major}.${minor}" -t "$push:latest")
    fi
    "${docker_cmd[@]}" buildx imagetools create "${tag_args[@]}" "${refs[@]}"
fi
