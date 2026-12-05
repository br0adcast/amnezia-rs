#!/usr/bin/env bash
#
# Gate 1 host interop test: Rust `amnezia-rs` <-> Go `ref-amneziawg` (pure WireGuard).
#
# Peer A runs the Go reference daemon on TUN `awgsrv`; peer B runs the Rust
# `amnezia-rs` on TUN `awgcli`. They are placed in two isolated network
# namespaces joined by a veth pair; WireGuard traffic flows over the veth and is
# asserted via the UAPI (`last_handshake_time_sec`, `tx_bytes`, `rx_bytes`) plus
# bidirectional ping. A negative case reconfigures B with the wrong peer public
# key and asserts no handshake occurs within 30s.
#
# Isolation: the script re-execs itself inside a fresh user+mount+net+pid
# namespace (`unshare -Urmnp --fork --mount-proc --map-root-user`, falling back
# to passwordless sudo). A tmpfs is mounted over /run so the UAPI socket
# directory (/var/run/amneziawg -> /run/amneziawg) is writable and the named
# netns mounts vanish with the mount namespace. The PID namespace guarantees no
# daemon survives the script.
#
# Usage:  bash tests/interop/host_e2e.sh
# Env:    AWG_E2E_BIN / AWG_E2E_REF / AWG_E2E_WG  override artifact paths.
#
set -uo pipefail
export LC_ALL=C

SELF="$(readlink -f "${BASH_SOURCE[0]}")"
ROOT="$(cd "$(dirname "$SELF")/../.." && pwd)"

# ---------------------------------------------------------------------------
# Outer stage: locate/build artifacts as the invoking user, then re-exec inside
# the isolated namespaces.
# ---------------------------------------------------------------------------
if [ "${AWG_E2E_INNER:-0}" != "1" ]; then
    BIN="${AWG_E2E_BIN:-$ROOT/target/x86_64-unknown-linux-musl/release/amnezia-rs}"
    REF="${AWG_E2E_REF:-${TMPDIR:-/tmp}/amnezia-rs-refs/ref-amneziawg}"
    WG="${AWG_E2E_WG:-$ROOT/third_party/amneziawg-tools/src/wg}"

    for tool in ip ping socat unshare xxd base64 awk; do
        command -v "$tool" >/dev/null 2>&1 || { echo "error: missing required tool: $tool" >&2; exit 1; }
    done

    if [ ! -x "$BIN" ]; then
        echo "building amnezia-rs (static musl release)..." >&2
        ( cd "$ROOT" && cargo build --release --locked --target x86_64-unknown-linux-musl ) || {
            echo "error: failed to build $BIN" >&2; exit 1; }
    fi

    if [ ! -x "$REF" ] && [ -d "$ROOT/third_party/amneziawg-go" ]; then
        echo "building Go reference daemon..." >&2
        mkdir -p "$(dirname "$REF")"
        ( cd "$ROOT/third_party/amneziawg-go" && CGO_ENABLED=0 go build -o "$REF" . ) || {
            echo "error: failed to build $REF" >&2; exit 1; }
    fi
    if [ ! -x "$WG" ]; then WG="$(command -v wg 2>/dev/null || true)"; fi

    [ -x "$BIN" ] || { echo "error: amnezia-rs binary not found: $BIN" >&2; exit 1; }
    [ -x "$REF" ] || { echo "error: Go ref daemon not found: $REF (build third_party/amneziawg-go or set AWG_E2E_REF)" >&2; exit 1; }
    [ -x "$WG" ]  || { echo "error: wg/awg key tool not found: $WG" >&2; exit 1; }

    ENVV=(AWG_E2E_INNER=1 AWG_E2E_BIN="$BIN" AWG_E2E_REF="$REF" AWG_E2E_WG="$WG" AWG_E2E_ROOT="$ROOT")

    if unshare -Urmnp --fork --mount-proc --map-root-user true >/dev/null 2>&1; then
        exec unshare -Urmnp --fork --mount-proc --map-root-user env "${ENVV[@]}" bash "$SELF" "$@"
    elif sudo -n true >/dev/null 2>&1; then
        exec sudo -n unshare -m -n -p --fork --mount-proc env "${ENVV[@]}" bash "$SELF" "$@"
    else
        echo "error: cannot isolate: unprivileged user namespaces unavailable and no passwordless sudo" >&2
        exit 1
    fi
fi

# ---------------------------------------------------------------------------
# Inner stage: (mapped) root inside fresh user/mount/net/pid namespaces.
# ---------------------------------------------------------------------------
BIN="${AWG_E2E_BIN:?}"; REF="${AWG_E2E_REF:?}"; WG="${AWG_E2E_WG:?}"

NS_A="awge2e-a"          # Go reference namespace
NS_B="awge2e-b"          # Rust namespace
VETH_A="awge2e-va"
VETH_B="awge2e-vb"
TRANS_A="10.9.9.1"       # veth transport addresses
TRANS_B="10.9.9.2"
WG_A="10.0.0.1"          # tunnel addresses
WG_B="10.0.0.2"
PORT=51820

mount -t tmpfs tmpfs /run 2>/dev/null || { echo "error: cannot mount tmpfs on /run" >&2; exit 1; }
mkdir -p /run/amneziawg
RUNDIR="$(mktemp -d /run/awg-e2e.XXXXXX)"
SOCKDIR="/run/amneziawg"
LOG_A="$RUNDIR/go.log"
LOG_B="$RUNDIR/rust.log"
LOG_A2="$RUNDIR/go-neg.log"
LOG_B2="$RUNDIR/rust-neg.log"

PIDS=()
FAILED=0

ok()  { echo "  PASS: $*"; }
bad() { echo "  FAIL: $*" >&2; FAILED=1; }
info(){ echo "== $*"; }

dump_logs() {
    echo "---- daemon logs ----" >&2
    for f in "$LOG_A" "$LOG_B" "$LOG_A2" "$LOG_B2"; do
        [ -f "$f" ] && { echo "---- $f ----" >&2; tail -30 "$f" >&2; }
    done
}

CLEANED=0
cleanup() {
    [ "$CLEANED" = 1 ] && return 0
    CLEANED=1
    local p
    for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null; done
    for ns in "$NS_A" "$NS_B"; do
        ip netns pids "$ns" 2>/dev/null | xargs -r kill -9 2>/dev/null
        ip netns del "$ns" 2>/dev/null
    done
    ip link del "$VETH_A" 2>/dev/null
    [ "$FAILED" -ne 0 ] && dump_logs
    return 0
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# --- helpers ---------------------------------------------------------------

newkey() { "$WG" genkey; }
pub_of() { printf '%s\n' "$1" | "$WG" pubkey; }
hex32()  { printf '%s' "$1" | base64 -d | xxd -p -c 32; }

uapi_set() { # iface key...  -> prints "errno=N"
    local iface="$1"; shift
    local sock="$SOCKDIR/$iface.sock"
    { printf 'set=1\n'; local l; for l in "$@"; do printf '%s\n' "$l"; done; printf '\n'; } \
        | timeout 5 socat - UNIX-CONNECT:"$sock"
}
uapi_get() { # iface -> full get text + errno
    printf 'get=1\n\n' | timeout 5 socat - UNIX-CONNECT:"$SOCKDIR/$1.sock"
}
get_field() { # iface key
    uapi_get "$1" | awk -F= -v k="$2" '$1==k {print $2; exit}'
}
hs_sec() { get_field "$1" last_handshake_time_sec; }

wait_sock() {
    local iface="$1" i
    for i in $(seq 1 100); do [ -S "$SOCKDIR/$iface.sock" ] && return 0; sleep 0.1; done
    return 1
}
wait_link() {
    local ns="$1" dev="$2" i
    for i in $(seq 1 100); do ip netns exec "$ns" ip link show "$dev" >/dev/null 2>&1 && return 0; sleep 0.1; done
    return 1
}

start_daemon() { # ns iface binary log
    local ns="$1" iface="$2" bin="$3" log="$4"
    ip netns exec "$ns" "$bin" -f "$iface" >>"$log" 2>&1 &
    PIDS+=("$!")
}

configure_peer() { # iface priv_hex pub_hex endpoint keepalive
    local iface="$1" priv="$2" pub="$3" ep="$4" ka="$5" out
    out="$(uapi_set "$iface" \
        "private_key=$priv" \
        "listen_port=$PORT" \
        "replace_peers=true" \
        "public_key=$pub" \
        "endpoint=$ep" \
        "allowed_ip=10.0.0.0/24" \
        "persistent_keepalive_interval=$ka")"
    if ! printf '%s' "$out" | grep -q '^errno=0'; then
        echo "  set on $iface returned: $(printf '%s' "$out" | tr '\n' ' ')" >&2
        return 1
    fi
    return 0
}

stop_daemons() {
    local p i
    for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null; done
    PIDS=()
    for i in $(seq 1 50); do
        [ -z "$(ip netns pids "$NS_A" 2>/dev/null)" ] && [ -z "$(ip netns pids "$NS_B" 2>/dev/null)" ] && break
        sleep 0.1
    done
    ip netns pids "$NS_A" 2>/dev/null | xargs -r kill -9 2>/dev/null
    ip netns pids "$NS_B" 2>/dev/null | xargs -r kill -9 2>/dev/null
    for i in $(seq 1 50); do
        ip netns exec "$NS_A" ip link show awgsrv >/dev/null 2>&1 || break
        sleep 0.1
    done
}

ping_zero_loss() { # stdin -> returns 0 iff ping received >=1 packet and reported 0% loss
    grep -Eq '[1-9][0-9]* (packets )?received, 0(\.0+)?% packet loss'
}

ping_dir() { # ns dev dst -> prints output, returns 0 on 0% loss
    local ns="$1" dev="$2" dst="$3" out
    out="$(ip netns exec "$ns" ping -I "$dev" -c 5 -W 2 "$dst" 2>&1)"
    printf '%s\n' "$out"
    printf '%s' "$out" | ping_zero_loss
}

# --- transport + namespace setup -------------------------------------------

info "Gate 1 isolation: unshare -Urmnp (user+mount+net+pid), tmpfs on /run"
info "peer A = Go ref ($NS_A/$WG_A, daemon $REF)"
info "peer B = Rust   ($NS_B/$WG_B, daemon $BIN)"

ip netns del "$NS_A" 2>/dev/null
ip netns del "$NS_B" 2>/dev/null
ip link del "$VETH_A" 2>/dev/null

ip netns add "$NS_A" || { echo "error: ip netns add $NS_A" >&2; exit 1; }
ip netns add "$NS_B" || { echo "error: ip netns add $NS_B" >&2; exit 1; }
ip link add "$VETH_A" type veth peer name "$VETH_B" || { echo "error: veth add" >&2; exit 1; }
ip link set "$VETH_A" netns "$NS_A"
ip link set "$VETH_B" netns "$NS_B"
ip netns exec "$NS_A" ip addr add "$TRANS_A/24" dev "$VETH_A"
ip netns exec "$NS_B" ip addr add "$TRANS_B/24" dev "$VETH_B"
ip netns exec "$NS_A" ip link set "$VETH_A" up
ip netns exec "$NS_B" ip link set "$VETH_B" up
ip netns exec "$NS_A" ip link set lo up
ip netns exec "$NS_B" ip link set lo up
if ip netns exec "$NS_A" ping -c1 -W2 "$TRANS_B" >/dev/null 2>&1; then
    ok "veth transport $TRANS_A <-> $TRANS_B reachable"
else
    bad "veth transport not reachable"; exit 1
fi

# --- keys ------------------------------------------------------------------
A_PRIV="$(newkey)"; A_PUB="$(pub_of "$A_PRIV")"
B_PRIV="$(newkey)"; B_PUB="$(pub_of "$B_PRIV")"
A_PRIV_H="$(hex32 "$A_PRIV")"; A_PUB_H="$(hex32 "$A_PUB")"
B_PRIV_H="$(hex32 "$B_PRIV")"; B_PUB_H="$(hex32 "$B_PUB")"

# --- positive case ---------------------------------------------------------

info "positive: starting Go ref (awgsrv) and Rust amnezia-rs (awgcli)"
start_daemon "$NS_A" awgsrv "$REF" "$LOG_A"
start_daemon "$NS_B" awgcli "$BIN" "$LOG_B"
wait_sock awgsrv || { bad "Go ref UAPI socket did not appear"; exit 1; }
wait_sock awgcli || { bad "Rust UAPI socket did not appear"; exit 1; }
wait_link "$NS_A" awgsrv || { bad "Go ref TUN awgsrv did not appear"; exit 1; }
wait_link "$NS_B" awgcli || { bad "Rust TUN awgcli did not appear"; exit 1; }
ok "both daemons up and TUNs created"

ip netns exec "$NS_A" ip addr add "$WG_A/24" dev awgsrv
ip netns exec "$NS_A" ip link set awgsrv up
ip netns exec "$NS_B" ip addr add "$WG_B/24" dev awgcli
ip netns exec "$NS_B" ip link set awgcli up

if configure_peer awgsrv "$A_PRIV_H" "$B_PUB_H" "$TRANS_B:$PORT" 5; then
    ok "Go ref configured (private_key, listen_port=$PORT, peer=$B_PUB_H, endpoint=$TRANS_B:$PORT, allowed_ip=10.0.0.0/24)"
else
    bad "failed to configure Go ref via UAPI"; exit 1
fi
if configure_peer awgcli "$B_PRIV_H" "$A_PUB_H" "$TRANS_A:$PORT" 5; then
    ok "Rust configured (private_key, listen_port=$PORT, peer=$A_PUB_H, endpoint=$TRANS_A:$PORT, allowed_ip=10.0.0.0/24)"
else
    bad "failed to configure Rust via UAPI"; exit 1
fi

info "waiting up to 10s for handshake on both sides"
A_HS_OK=0; B_HS_OK=0
for i in $(seq 1 40); do
    a="$(hs_sec awgsrv)"; b="$(hs_sec awgcli)"
    { [ -n "$a" ] && [ "$a" -gt 0 ] 2>/dev/null; } && A_HS_OK=1
    { [ -n "$b" ] && [ "$b" -gt 0 ] 2>/dev/null; } && B_HS_OK=1
    [ "$A_HS_OK" = 1 ] && [ "$B_HS_OK" = 1 ] && break
    sleep 0.25
done
[ "$A_HS_OK" = 1 ] || bad "Go ref: no handshake within 10s"
[ "$B_HS_OK" = 1 ] || bad "Rust: no handshake within 10s"
A_HS="$(hs_sec awgsrv)"; B_HS="$(hs_sec awgcli)"
if [ "$A_HS_OK" = 1 ]; then ok "Go ref  last_handshake_time_sec=$A_HS (>0)"; fi
if [ "$B_HS_OK" = 1 ]; then ok "Rust    last_handshake_time_sec=$B_HS (>0)"; fi

info "ping A(Go) -> B(Rust)"
if ping_dir "$NS_A" awgsrv "$WG_B"; then ok "ping awgsrv -> $WG_B: 5/5, 0% loss"; else bad "ping A->B failed"; fi
info "ping B(Rust) -> A(Go)"
if ping_dir "$NS_B" awgcli "$WG_A"; then ok "ping awgcli -> $WG_A: 5/5, 0% loss"; else bad "ping B->A failed"; fi

for iface in awgsrv awgcli; do
    tx="$(get_field "$iface" tx_bytes)"; rx="$(get_field "$iface" rx_bytes)"
    if [ -n "$tx" ] && [ "$tx" -gt 0 ] 2>/dev/null; then ok "$iface tx_bytes=$tx (>0)"; else bad "$iface tx_bytes=$tx not >0"; fi
    if [ -n "$rx" ] && [ "$rx" -gt 0 ] 2>/dev/null; then ok "$iface rx_bytes=$rx (>0)"; else bad "$iface rx_bytes=$rx not >0"; fi
done

# --- negative case: wrong peer public key on B -----------------------------

info "negative: fresh sessions, Rust B configured with the WRONG peer key"
stop_daemons
sleep 0.5

A2_PRIV="$(newkey)"; A2_PUB="$(pub_of "$A2_PRIV")"
B2_PRIV="$(newkey)"; B2_PUB="$(pub_of "$B2_PRIV")"
W_PRIV="$(newkey)"; W_PUB="$(pub_of "$W_PRIV")"   # not possessed by either peer
A2_PRIV_H="$(hex32 "$A2_PRIV")"; A2_PUB_H="$(hex32 "$A2_PUB")"
B2_PRIV_H="$(hex32 "$B2_PRIV")"; B2_PUB_H="$(hex32 "$B2_PUB")"
W_PUB_H="$(hex32 "$W_PUB")"

start_daemon "$NS_A" awgsrv "$REF" "$LOG_A2"
start_daemon "$NS_B" awgcli "$BIN" "$LOG_B2"
wait_sock awgsrv || { bad "negative: Go ref socket missing"; exit 1; }
wait_sock awgcli || { bad "negative: Rust socket missing"; exit 1; }
wait_link "$NS_A" awgsrv || { bad "negative: Go ref TUN missing"; exit 1; }
wait_link "$NS_B" awgcli || { bad "negative: Rust TUN missing"; exit 1; }
ip netns exec "$NS_A" ip addr add "$WG_A/24" dev awgsrv
ip netns exec "$NS_A" ip link set awgsrv up
ip netns exec "$NS_B" ip addr add "$WG_B/24" dev awgcli
ip netns exec "$NS_B" ip link set awgcli up

configure_peer awgsrv "$A2_PRIV_H" "$B2_PUB_H" "$TRANS_B:$PORT" 5 \
    && ok "Go ref peer = correct B2 pubkey" || { bad "negative: Go ref set failed"; exit 1; }
configure_peer awgcli "$B2_PRIV_H" "$W_PUB_H" "$TRANS_A:$PORT" 5 \
    && ok "Rust peer = WRONG pubkey ($W_PUB_H)" || { bad "negative: Rust set failed"; exit 1; }

info "observing 30s for any handshake (must be none)"
NEG_DONE=0
for i in $(seq 1 60); do
    a="$(hs_sec awgsrv)"; b="$(hs_sec awgcli)"
    if { [ -n "$a" ] && [ "$a" -gt 0 ] 2>/dev/null; } || { [ -n "$b" ] && [ "$b" -gt 0 ] 2>/dev/null; }; then
        bad "negative: handshake occurred (Go=$a Rust=$b) despite wrong key"
        NEG_DONE=1
        break
    fi
    sleep 0.5
done
if [ "$NEG_DONE" = 0 ]; then
    A2_HS="$(hs_sec awgsrv)"; B2_HS="$(hs_sec awgcli)"; A2_TX="$(get_field awgsrv tx_bytes)"
    [ "${B2_HS:-x}" = "0" ] && ok "Rust wrong-key side: last_handshake_time_sec=0 after 30s" \
        || bad "Rust wrong-key side handshake=$B2_HS (expected 0)"
    [ "${A2_HS:-x}" = "0" ] && ok "Go initiator side: last_handshake_time_sec=0 after 30s" \
        || bad "Go initiator side handshake=$A2_HS (expected 0)"
    if [ -n "$A2_TX" ] && [ "$A2_TX" -gt 0 ] 2>/dev/null; then
        ok "Go initiator did attempt handshakes (tx_bytes=$A2_TX >0), Rust correctly ignored them"
    else
        bad "Go initiator tx_bytes=$A2_TX: no handshake attempt observed (test inconclusive)"
    fi
fi

info "cleanup"
cleanup

if [ "$FAILED" -eq 0 ]; then
    echo "GATE 1 PASSED: Rust amnezia-rs <-> Go ref-amneziawg interop (handshake, ping, counters, wrong-key negative)"
    exit 0
else
    echo "GATE 1 FAILED" >&2
    exit 1
fi
