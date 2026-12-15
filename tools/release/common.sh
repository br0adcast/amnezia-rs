# Shared by the release scripts (sourced, not run).
# shellcheck shell=bash
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

# The three release architectures, as docker/build-image.sh names them, and the
# Rust target of each.
release_targets="amd64:x86_64-unknown-linux-musl arm64:aarch64-unknown-linux-musl armv7:armv7-unknown-linux-musleabihf"

# Pin Cargo's output directory so packaging and standalone image verification
# use the same path even when a Cargo config overrides build.target-dir.
release_target_dir="${CARGO_TARGET_DIR:-$repo/target}"

build_release_binary() {
    cargo build --release --locked --bin amnezia-rs --manifest-path "$repo/Cargo.toml" \
        --target "$1" --target-dir "$release_target_dir"
}

release_binary_path() {
    printf '%s/%s/release/amnezia-rs\n' "$release_target_dir" "$1"
}

package_version() {
    python3 -c 'import sys, tomllib; print(tomllib.load(open(sys.argv[1], "rb"))["package"]["version"])' "$repo/Cargo.toml"
}

# check_version VERSION: prints VERSION without a leading v; fails unless it
# is the version in Cargo.toml.
check_version() {
    local want="${1#v}" have
    have="$(package_version)"
    if [ "$want" != "$have" ]; then
        echo "ERROR: release version $want does not match Cargo.toml ($have)" >&2
        return 1
    fi
    echo "$want"
}
