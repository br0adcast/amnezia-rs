#!/usr/bin/env bash
# Load a RouterOS/Docker `docker save` archive and run read-only smoke checks
# inside the target platform container.
#
# Usage:
#   bash tools/release/smoke-archive.sh ARCHIVE ARCH
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"

if [ "$#" -ne 2 ]; then
    echo "usage: smoke-archive.sh ARCHIVE ARCH" >&2
    exit 2
fi

archive="$1"
arch="$2"

case "$arch" in
    amd64)
        platform="linux/amd64"
        want_goarch="linux-amd64"
        ;;
    arm64)
        platform="linux/arm64"
        want_goarch="linux-arm64"
        ;;
    armv7)
        platform="linux/arm/v7"
        want_goarch="linux-arm"
        ;;
    *)
        echo "ERROR: unsupported ARCH '$arch' (expected amd64, arm64, or armv7)" >&2
        exit 2
        ;;
esac

if [ ! -f "$archive" ] || [ ! -r "$archive" ]; then
    echo "ERROR: archive is not a readable file: $archive" >&2
    exit 1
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

load_out="$("${docker_cmd[@]}" load -i "$archive")"
printf '%s\n' "$load_out"

loaded_ref=""
while IFS= read -r line; do
    line="${line%$'\r'}"
    case "$line" in
        "Loaded image: "*)
            loaded_ref="${line#Loaded image: }"
            ;;
        "Loaded image ID: "*)
            loaded_ref="${line#Loaded image ID: }"
            ;;
    esac
done <<< "$load_out"

if [ -z "$loaded_ref" ]; then
    echo "ERROR: could not parse loaded image reference or ID from \`docker load\` output" >&2
    exit 1
fi

version="$(package_version)"
expected="$(printf 'amnezia-rs %s\n\nUserspace AmneziaWG daemon for %s.' "$version" "$want_goarch")"
ver="$("${docker_cmd[@]}" run --rm --platform "$platform" "$loaded_ref" amnezia-rs --version)"
case "$ver" in
    "$expected"|"$expected"$'\n'*) ;;
    *)
        echo "ERROR: expected amnezia-rs $version for $want_goarch, got: $ver" >&2
        exit 1
        ;;
esac

help="$("${docker_cmd[@]}" run --rm --platform "$platform" "$loaded_ref" /entrypoint.sh --help)"
case "$help" in
    *"AWG_MODE"*) ;;
    *)
        echo "ERROR: /entrypoint.sh --help output missing 'AWG_MODE'" >&2
        exit 1
        ;;
esac
case "$help" in
    *"WG_MTU"*) ;;
    *)
        echo "ERROR: /entrypoint.sh --help output missing 'WG_MTU'" >&2
        exit 1
        ;;
esac

"${docker_cmd[@]}" run --rm --platform "$platform" "$loaded_ref" sh -eu -c \
    'test -x /entrypoint.sh && test -L /amnezia-rs && test -f /config/README.txt && test -f /usr/share/doc/amnezia-rs/LICENSE && test -f /usr/share/doc/amnezia-rs/THIRD-PARTY-NOTICES && command -v ip >/dev/null && (command -v iptables >/dev/null || command -v iptables-legacy >/dev/null)'

echo "ok: smoke-archive $archive ($platform, $want_goarch)"
