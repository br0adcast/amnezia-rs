#!/usr/bin/env bash
# Build the amnezia-rs container image and RouterOS `docker save` archive.
#
# Idempotent: compiles the static musl binary, assembles the Alpine 3.24 image
# via the root Dockerfile (`--target prebuilt`), and writes a `docker save`
# archive (RouterOS `/container add file=` requires the manifest.json it carries).
#
# Outputs (gitignored artifacts):
#   docker/amnezia-rs-image.tar   — the `docker save` archive
#   docker/amnezia-rs-image.meta  — tag / arch / size / sha256 metadata
#
# Env overrides:
#   AWG_ARCH             amd64 (default), arm64, or armv7
#   AWG_IMAGE_TAG        image tag to build (default amnezia-rs:local)
#   AWG_IMAGE_TAR        output archive (default docker/amnezia-rs-image.tar)
#   AWG_CONF             optional ready UAPI profile to bake as /etc/amneziawg/awg0.conf
#   AWG_ADDR_FILE        with AWG_CONF: tunnel address file for /etc/amneziawg/awg0.addr
#   AWG_IMAGE_SOURCE     OCI source label (default https://github.com/br0adcast/amnezia-rs)
#   AWG_BASE_IMAGE       override pinned Alpine base image
#   AWG_DOCKERFILE_ONLY=1  print the root Dockerfile and exit (no cargo, no docker)
#   DOCKER               override docker command (e.g. DOCKER="sudo docker")
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/.." && pwd)"

arch="${AWG_ARCH:-amd64}"
case "$arch" in
    amd64) target="x86_64-unknown-linux-musl"; platform="linux/amd64" ;;
    arm64) target="aarch64-unknown-linux-musl"; platform="linux/arm64" ;;
    armv7) target="armv7-unknown-linux-musleabihf"; platform="linux/arm/v7" ;;
    *) echo "ERROR: AWG_ARCH must be amd64, arm64 or armv7 (got '$arch')" >&2; exit 2 ;;
esac
base_image="${AWG_BASE_IMAGE:-alpine:3.24@sha256:28bd5fe8b56d1bd048e5babf5b10710ebe0bae67db86916198a6eec434943f8b}"

bin="$repo/target/$target/release/amnezia-rs"
tag="${AWG_IMAGE_TAG:-amnezia-rs:local}"
tar="${AWG_IMAGE_TAR:-$here/amnezia-rs-image.tar}"
meta="${AWG_IMAGE_META:-$here/amnezia-rs-image.meta}"
ctx=""
conf="${AWG_CONF:-}"
addr_file="${AWG_ADDR_FILE:-}"
version="$(python3 -c 'import sys, tomllib; print(tomllib.load(open(sys.argv[1], "rb"))["package"]["version"])' "$repo/Cargo.toml")"
revision="$(git -C "$repo" rev-parse --short HEAD 2>/dev/null || echo unknown)"
image_source="${AWG_IMAGE_SOURCE:-https://github.com/br0adcast/amnezia-rs}"

case "$tag" in
    *$'\n'*|*$'\r'*) echo "ERROR: invalid AWG_IMAGE_TAG" >&2; exit 2 ;;
esac

if [ -n "$addr_file" ] && [ -z "$conf" ]; then
    echo "ERROR: AWG_ADDR_FILE needs AWG_CONF" >&2
    exit 2
fi

if [ "${AWG_DOCKERFILE_ONLY:-}" = 1 ]; then
    cat "$repo/Dockerfile"
    exit 0
fi

if [ -n "${DOCKER:-}" ]; then
    read -r -a docker_cmd <<< "$DOCKER"
elif docker info >/dev/null 2>&1; then
    docker_cmd=(docker)
elif sudo -n docker info >/dev/null 2>&1; then
    docker_cmd=(sudo -n docker)
else
    docker_cmd=(docker)
fi

cleanup() {
    if [ -n "$ctx" ]; then
        rm -rf "$ctx"
    fi
}
trap cleanup EXIT

echo "==> building static musl daemon ($target)"
cargo build --release --locked --target "$target" --manifest-path "$repo/Cargo.toml"
[ -x "$bin" ] || { echo "ERROR: missing built daemon: $bin" >&2; exit 1; }
for f in "$here/entrypoint.sh" "$here/config-README.txt" \
         "$repo/Dockerfile" "$repo/LICENSE" "$repo/THIRD-PARTY-NOTICES"; do
    [ -r "$f" ] || { echo "ERROR: missing $f" >&2; exit 1; }
done
if [ -n "$conf" ] && [ ! -r "$conf" ]; then
    echo "ERROR: AWG_CONF $conf is not readable" >&2
    exit 1
fi

if [ -n "$conf" ]; then
    # Protect baked private keys in the staging directory and resulting tarball.
    umask 077
fi

ctx="$(mktemp -d "${TMPDIR:-/tmp}/amnezia-rs-image-ctx.XXXXXX")"
chmod 700 "$ctx"

echo "==> staging minimal context in $ctx"
mkdir -p "$ctx/docker"
cp "$bin" "$ctx/amnezia-rs"
cp "$here/entrypoint.sh" "$ctx/docker/entrypoint.sh"
cp "$here/config-README.txt" "$ctx/docker/config-README.txt"
cp "$repo/LICENSE" "$repo/THIRD-PARTY-NOTICES" "$ctx/"

build_tag="$tag"
if [ -n "$conf" ]; then
    build_tag="${tag}-base"
fi

extra_build_flags=()
build_help="$("${docker_cmd[@]}" build --help 2>&1 || true)"
case "$build_help" in
    *--provenance*) extra_build_flags+=(--provenance=false) ;;
esac
case "$build_help" in
    *--sbom*) extra_build_flags+=(--sbom=false) ;;
esac

echo "==> docker build --platform $platform --target prebuilt -t $build_tag"
"${docker_cmd[@]}" build \
    "${extra_build_flags[@]}" \
    --platform "$platform" \
    --target prebuilt \
    --build-arg "BASE_IMAGE=$base_image" \
    --build-arg "PREBUILT_BIN=amnezia-rs" \
    --build-arg "VERSION=$version" \
    --build-arg "REVISION=$revision" \
    --build-arg "IMAGE_SOURCE=$image_source" \
    -f "$repo/Dockerfile" \
    -q -t "$build_tag" "$ctx"

if [ -n "$conf" ]; then
    echo "==> baking the profile $conf (private build)"
    mkdir -p "$ctx/bake"
    chmod 700 "$ctx/bake"
    cp "$conf" "$ctx/bake/awg0.conf"
    if [ -n "$addr_file" ]; then cp "$addr_file" "$ctx/bake/awg0.addr"; else : > "$ctx/bake/awg0.addr"; fi
    chmod 600 "$ctx/bake/awg0.conf" "$ctx/bake/awg0.addr"
    cat > "$ctx/bake/Dockerfile" <<EOF
FROM $build_tag
COPY --chmod=0600 awg0.conf awg0.addr /etc/amneziawg/
CMD ["/entrypoint.sh"]
EOF
    "${docker_cmd[@]}" build "${extra_build_flags[@]}" --platform "$platform" -q -t "$tag" "$ctx/bake"
    "${docker_cmd[@]}" rmi -f "$build_tag" >/dev/null 2>&1 || true
fi

mkdir -p "$(dirname "$tar")"
if [ -n "$conf" ]; then
    # Remove any pre-existing 0644 archive so redirection creates a fresh 0600 file.
    rm -f "$tar"
fi
echo "==> docker save -> $tar"
"${docker_cmd[@]}" save "$tag" > "$tar"
if [ -n "$conf" ]; then
    chmod 600 "$tar"
fi

size="$(stat -c%s "$tar")"
sha="$(sha256sum "$tar" | awk '{print $1}')"
kib="$(awk "BEGIN { printf \"%.1f\", $size / 1024 }")"
{
    printf 'image=%s\n' "$tag"
    printf 'arch=%s\n' "$arch"
    printf 'target=%s\n' "$target"
    printf 'tar=%s\n' "$tar"
    printf 'size=%s bytes (%s KiB)\n' "$size" "$kib"
    printf 'sha256=%s\n' "$sha"
} | tee "$meta"

echo "==> done: $tar"
