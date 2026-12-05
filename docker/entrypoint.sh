#!/bin/sh
# Compatibility wrapper preserving CMD ["/entrypoint.sh"] for Linux Docker and
# MikroTik RouterOS. All profile discovery, UAPI validation, MTU derivation,
# routing, firewall, and daemon supervision live in `amnezia-rs container`.
set -eu

if [ -n "${AWG_CONTAINER_BIN:-}" ]; then
    BIN="$AWG_CONTAINER_BIN"
elif [ -x /usr/local/bin/amnezia-rs ]; then
    BIN=/usr/local/bin/amnezia-rs
elif [ -x /amnezia-rs ]; then
    BIN=/amnezia-rs
else
    BIN=amnezia-rs
fi

exec "$BIN" container "$@"
