#!/usr/bin/env bash
#
# Host-netns soak + behaviour harness for Rust `amnezia-rs` against Go
# `ref-amneziawg` (T4.2).
#
# For real client/server deployments, see `docs/docker.md` and
# `docs/mikrotik-routeros.md`. This harness exercises the same protocol paths
# end to end on the loopback host with `amnezia-rs` in either the initiator
# (default: Go server + Rust client) or responder (Rust server + Go client) role.
#
# Scenarios (default: all — fast ones first, then the 10-minute soak):
#
#   keepalive  persistent keepalive across a 2-minute idle; the session must not
#              need a re-handshake and the keepalive counters must advance, then
#              ping resumes loss-free.
#   rekey      `rekey_after_time=20-20` with continuous ping; the handshake
#              timestamp must advance (>=2 distinct handshakes) with zero loss.
#   rebind     the server is restarted on a NEW transport IP; the Rust client
#              must learn the new peer endpoint from an authenticated inbound
#              packet (roaming / `SetEndpointFromPacket`) and traffic must resume
#              within the rekey window, loss-free.
#   soak       ~10 minutes of continuous ping + periodic iperf3 (UDP) against the
#              default AWG rekey timing; asserts ZERO packet loss throughout and
#              observes rekeys under load.
#
# Isolation mirrors tests/interop/host_e2e.sh: re-exec inside a fresh
# user+mount+net+pid namespace, tmpfs on /run for the UAPI socket, trap teardown.
#
# Usage:
#   bash tests/e2e/soak.sh [keepalive|rekey|rebind|soak|all]
#
# Env:
#   AWG_E2E_BIN / AWG_E2E_REF / AWG_E2E_WG   override artifact paths
#   SOAK_ROLE          initiator (default: Go server + Rust client) or
#                      responder (Rust server + Go client)
#   SOAK_SECS          soak duration in seconds         (default 600)
#   REKEY_SECS         rekey observation window          (default 90)
#   IDLE_SECS          keepalive idle window             (default 120)
#   KEEPALIVE_SECS     persistent keepalive interval     (default 20)
#   REBIND_WINDOW      seconds to wait for roaming       (default 60)
#   IPERF_INTERVAL     seconds between iperf3 bursts     (default 60)
#   IPERF_TIME         iperf3 burst duration             (default 5)
#   IPERF_BW           iperf3 offered UDP rate           (default 50M)
#   IPERF_FLOOR_MBIT   minimum accepted Mbit/s           (default 1)
#   PING_INTERVAL      ping interval seconds             (default 0.5)
#   SOAK_EVIDENCE_DIR  raw evidence directory
#
set -uo pipefail
export LC_ALL=C

SELF="$(readlink -f "${BASH_SOURCE[0]}")"
ROOT="$(cd "$(dirname "$SELF")/../.." && pwd)"
FIXDIR="$ROOT/tests/interop"

SCENARIO="${1:-all}"
case "$SCENARIO" in
    keepalive|rekey|rebind|soak|all) ;;
    *) echo "usage: bash tests/e2e/soak.sh [keepalive|rekey|rebind|soak|all]" >&2; exit 2 ;;
esac

SOAK_ROLE="${SOAK_ROLE:-initiator}"
case "$SOAK_ROLE" in
    initiator|responder) ;;
    *) echo "error: invalid SOAK_ROLE=$SOAK_ROLE (expected initiator or responder)" >&2; exit 2 ;;
esac

# ---------------------------------------------------------------------------
# Outer stage: locate/build artifacts as the invoking user, then re-exec inside
# the isolated namespaces.
# ---------------------------------------------------------------------------
if [ "${AWG_SOAK_INNER:-0}" != "1" ]; then
    BIN="${AWG_E2E_BIN:-$ROOT/target/x86_64-unknown-linux-musl/release/amnezia-rs}"
    REF="${AWG_E2E_REF:-${TMPDIR:-/tmp}/amnezia-rs-refs/ref-amneziawg}"
    WG="${AWG_E2E_WG:-$ROOT/third_party/amneziawg-tools/src/wg}"

    for tool in ip ping socat unshare xxd base64 awk python3 timeout iperf3; do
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
    [ -x "$REF" ] || { echo "error: Go ref daemon not found: $REF (set AWG_E2E_REF)" >&2; exit 1; }
    [ -x "$WG" ]  || { echo "error: wg/awg key tool not found: $WG" >&2; exit 1; }

    ENVV=(
        AWG_SOAK_INNER=1 AWG_E2E_BIN="$BIN" AWG_E2E_REF="$REF" AWG_E2E_WG="$WG"
        AWG_E2E_ROOT="$ROOT" AWG_E2E_FIXDIR="$FIXDIR"
        SOAK_ROLE="$SOAK_ROLE"
        SOAK_SECS="${SOAK_SECS:-600}" REKEY_SECS="${REKEY_SECS:-90}"
        IDLE_SECS="${IDLE_SECS:-120}" KEEPALIVE_SECS="${KEEPALIVE_SECS:-20}"
        REBIND_WINDOW="${REBIND_WINDOW:-60}" IPERF_INTERVAL="${IPERF_INTERVAL:-60}"
        IPERF_TIME="${IPERF_TIME:-5}" IPERF_BW="${IPERF_BW:-50M}"
        IPERF_FLOOR_MBIT="${IPERF_FLOOR_MBIT:-1}" PING_INTERVAL="${PING_INTERVAL:-0.5}"
        SOAK_EVIDENCE_DIR="${SOAK_EVIDENCE_DIR:-${TMPDIR:-/tmp}/amnezia-rs-soak-$(date +%Y%m%d-%H%M%S)}"
    )

    if unshare -Urmnp --fork --mount-proc --map-root-user true >/dev/null 2>&1; then
        exec unshare -Urmnp --fork --mount-proc --map-root-user env "${ENVV[@]}" bash "$SELF" "$SCENARIO"
    elif sudo -n true >/dev/null 2>&1; then
        exec sudo -n unshare -m -n -p --fork --mount-proc env "${ENVV[@]}" bash "$SELF" "$SCENARIO"
    else
        echo "error: cannot isolate: unprivileged user namespaces unavailable and no passwordless sudo" >&2
        exit 1
    fi
fi

# ---------------------------------------------------------------------------
# Inner stage: (mapped) root inside fresh user/mount/net/pid namespaces.
# ---------------------------------------------------------------------------
BIN="${AWG_E2E_BIN:?}"; REF="${AWG_E2E_REF:?}"; WG="${AWG_E2E_WG:?}"
SOAK_ROLE="${SOAK_ROLE:-initiator}"
if [ "$SOAK_ROLE" = "responder" ]; then
    SRV_BIN="$BIN"; SRV_NAME="Rust server"
    CLI_BIN="$REF"; CLI_NAME="Go client"
else
    SRV_BIN="$REF"; SRV_NAME="Go server"
    CLI_BIN="$BIN"; CLI_NAME="Rust client"
fi
SOAK_SECS="${SOAK_SECS:-600}"; REKEY_SECS="${REKEY_SECS:-90}"
IDLE_SECS="${IDLE_SECS:-120}"; KEEPALIVE_SECS="${KEEPALIVE_SECS:-20}"
REBIND_WINDOW="${REBIND_WINDOW:-60}"; IPERF_INTERVAL="${IPERF_INTERVAL:-60}"
IPERF_TIME="${IPERF_TIME:-5}"; IPERF_BW="${IPERF_BW:-50M}"
IPERF_FLOOR_MBIT="${IPERF_FLOOR_MBIT:-1}"; PING_INTERVAL="${PING_INTERVAL:-0.5}"
EVIDENCE_DIR="${SOAK_EVIDENCE_DIR:-${TMPDIR:-/tmp}/amnezia-rs-soak-$$}"

NS_A="awgsk-a"          # server (Go ref-amneziawg)
NS_B="awgsk-b"          # client (Rust amnezia-rs)
VETH_A="awgsk-va"
VETH_B="awgsk-vb"
TRANS_A="10.77.0.1"     # server transport address (becomes .1 -> .3 on rebind)
TRANS_A2="10.77.0.3"    # server transport address after the rebind
TRANS_B="10.77.0.2"     # client transport address
WG_A="10.10.0.1"        # server tunnel address
WG_B="10.10.0.2"        # client tunnel address
PORT=51820
TPORT=5299
VETH_MTU=1700           # headroom for AWG outer overhead

# Full AmneziaWG obfuscation set (symmetric). TEST-ONLY, non-secret; mirrors the
# committed Gate-2 fixtures tests/interop/awg-config.{a,b}.
AWG_PARAMS=(
    's1=32' 's2=48' 's3=64' 's4=128'
    'h1=100000-100100' 'h2=200000-200100' 'h3=300000-300100' 'h4=400000-400100'
    'jc=3' 'jmin=24' 'jmax=64'
    'i1=<b 0xdeadbeef><r 128><t>' 'i2=<rc 48>' 'i3=<rd 16>' 'i4=<dz 64>' 'i5=<b 0x0a0b0c0d>'
    'header_protection_key=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'
    'content_padding_addition=0-200'
    'rekey_after_time=120-140' 'rekey_timeout=5-7'
    'reject_after_time=180-200' 'keepalive_timeout=10-15'
    'max_handshake_attempts=18-20'
    'random_trailers=true' 'disable_cookies=false'
)
WG_PREFIX="10.10.0.0/24"
SERVER_EXTRA=()         # per-scenario server overrides applied after AWG_PARAMS
CLIENT_EXTRA=()         # per-scenario client overrides applied after AWG_PARAMS

mkdir -p "$EVIDENCE_DIR"
EVIDENCE_DIR="$(cd "$EVIDENCE_DIR" && pwd)"
: >"$EVIDENCE_DIR/summary.txt"

mount -t tmpfs tmpfs /run 2>/dev/null || { echo "error: cannot mount tmpfs on /run" >&2; exit 1; }
mkdir -p /run/amneziawg || { echo "error: cannot create /run/amneziawg" >&2; exit 1; }
SOCKDIR="/run/amneziawg"
RUNDIR="$(mktemp -d "${TMPDIR:-/tmp}/amnezia-rs-soak-run.XXXXXX")"
LOG_A="$RUNDIR/server.log"
LOG_B="$RUNDIR/client.log"

PIDS=()
FAILED=0
PASSED=0

ok()  { echo "  PASS: $*"; PASSED=$((PASSED + 1)); echo "PASS: $*" >>"$EVIDENCE_DIR/summary.txt"; }
bad() { echo "  FAIL: $*" >&2; FAILED=$((FAILED + 1)); echo "FAIL: $*" >>"$EVIDENCE_DIR/summary.txt"; }
info(){ echo; echo "== $*"; }

dump_logs() {
    [ -f "$LOG_A" ] && { echo "---- server log (tail) ----" >&2; tail -20 "$LOG_A" >&2; }
    [ -f "$LOG_B" ] && { echo "---- client log (tail) ----" >&2; tail -20 "$LOG_B" >&2; }
}

# --- key / endpoint helpers ------------------------------------------------
newkey() { "$WG" genkey; }
pub_of() { printf '%s\n' "$1" | "$WG" pubkey; }
hex32()  { printf '%s' "$1" | base64 -d | xxd -p -c 32; }

uapi_get()  { printf 'get=1\n\n' | timeout 5 socat - UNIX-CONNECT:"$SOCKDIR/$1.sock"; }
get_field() { uapi_get "$1" | awk -F= -v k="$2" '$1==k {print $2; exit}'; }
hs_sec()    { get_field "$1" last_handshake_time_sec; }

is_pos_int() { [ -n "${1:-}" ] && [ "$1" -eq "$1" ] 2>/dev/null && [ "$1" -gt 0 ]; }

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

# --- cell setup/teardown ----------------------------------------------------
teardown_cell() {
    local p ns
    for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null; done
    PIDS=()
    for ns in "$NS_A" "$NS_B"; do
        ip netns pids "$ns" 2>/dev/null | xargs -r kill -9 2>/dev/null
        ip netns del "$ns" 2>/dev/null
    done
    ip link del "$VETH_A" 2>/dev/null
    rm -f "$SOCKDIR/awgsrv.sock" "$SOCKDIR/awgcli.sock" 2>/dev/null
    return 0
}

cleanup() {
    teardown_cell
    rm -rf "$RUNDIR" 2>/dev/null
    return 0
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

setup_cell() {
    local i
    ip netns del "$NS_A" 2>/dev/null
    ip netns del "$NS_B" 2>/dev/null
    ip link del "$VETH_A" 2>/dev/null
    ip netns add "$NS_A" || return 1
    ip netns add "$NS_B" || return 1
    ip link add "$VETH_A" type veth peer name "$VETH_B" || return 1
    ip link set "$VETH_A" netns "$NS_A" || return 1
    ip link set "$VETH_B" netns "$NS_B" || return 1
    ip netns exec "$NS_A" ip addr add "$TRANS_A/24" dev "$VETH_A" || return 1
    ip netns exec "$NS_B" ip addr add "$TRANS_B/24" dev "$VETH_B" || return 1
    ip netns exec "$NS_A" ip link set "$VETH_A" up mtu "$VETH_MTU" || return 1
    ip netns exec "$NS_B" ip link set "$VETH_B" up mtu "$VETH_MTU" || return 1
    ip netns exec "$NS_A" ip link set lo up || return 1
    ip netns exec "$NS_B" ip link set lo up || return 1
    for i in $(seq 1 50); do
        ip netns exec "$NS_A" ping -c1 -W1 "$TRANS_B" >/dev/null 2>&1 && return 0
        sleep 0.1
    done
    return 1
}

start_server() { # starts the server daemon in NS_A -> SERVER_PID
    ip netns exec "$NS_A" env LOG_LEVEL=verbose "$SRV_BIN" -f awgsrv >>"$LOG_A" 2>&1 &
    SERVER_PID=$!
    PIDS+=("$SERVER_PID")
    wait_sock awgsrv && wait_link "$NS_A" awgsrv
}

start_client() { # starts the client daemon in NS_B -> CLIENT_PID
    ip netns exec "$NS_B" env LOG_LEVEL=verbose "$CLI_BIN" -f awgcli >>"$LOG_B" 2>&1 &
    CLIENT_PID=$!
    PIDS+=("$CLIENT_PID")
    wait_sock awgcli && wait_link "$NS_B" awgcli
}

# Applies a `set=1` body to one UAPI socket and requires `errno=0`.
uapi_apply() { # iface bodyfile
    local out
    out="$(timeout 5 socat - UNIX-CONNECT:"$SOCKDIR/$1.sock" <"$2")"
    if ! printf '%s' "$out" | grep -q '^errno=0'; then
        echo "  set on $1 returned: $(printf '%s' "$out" | tr '\n' ' ')" >&2
        return 1
    fi
    return 0
}

# Server peer config (global SRV_PRIV/CLI_PUB + SERVER_EXTRA).
configure_server() { # keepalive
    local ka="${1:-0}" l body="$RUNDIR/set.awgsrv"
    {
        printf 'set=1\n'
        printf 'private_key=%s\n' "$SRV_PRIV"
        printf 'listen_port=%s\n' "$PORT"
        for l in "${AWG_PARAMS[@]}"; do printf '%s\n' "$l"; done
        for l in "${SERVER_EXTRA[@]}"; do printf '%s\n' "$l"; done
        printf 'replace_peers=true\n'
        printf 'public_key=%s\n' "$CLI_PUB"
        printf 'endpoint=%s\n' "$TRANS_B:$PORT"
        printf 'allowed_ip=%s\n' "$WG_PREFIX"
        printf 'persistent_keepalive_interval=%s\n' "$ka"
        printf '\n'
    } >"$body"
    uapi_apply awgsrv "$body"
}

# Client peer config (global CLI_PRIV/SRV_PUB + CLIENT_EXTRA).
configure_client() { # keepalive
    local ka="${1:-0}" l body="$RUNDIR/set.awgcli"
    {
        printf 'set=1\n'
        printf 'private_key=%s\n' "$CLI_PRIV"
        printf 'listen_port=%s\n' "$PORT"
        for l in "${AWG_PARAMS[@]}"; do printf '%s\n' "$l"; done
        for l in "${CLIENT_EXTRA[@]}"; do printf '%s\n' "$l"; done
        printf 'replace_peers=true\n'
        printf 'public_key=%s\n' "$SRV_PUB"
        printf 'endpoint=%s\n' "$TRANS_A:$PORT"
        printf 'allowed_ip=%s\n' "$WG_PREFIX"
        printf 'persistent_keepalive_interval=%s\n' "$ka"
        printf '\n'
    } >"$body"
    uapi_apply awgcli "$body"
}

up_tun() {
    ip netns exec "$NS_A" ip addr add "$WG_A/24" dev awgsrv 2>/dev/null
    ip netns exec "$NS_A" ip link set awgsrv up
    ip netns exec "$NS_B" ip addr add "$WG_B/24" dev awgcli 2>/dev/null
    ip netns exec "$NS_B" ip link set awgcli up
}

# Boots a full tunnel cell, returns 0 when handshakes completed on both sides.
bring_up() { # server_ka client_ka
    local server_ka="$1" client_ka="$2" i a b
    : >"$LOG_A"; : >"$LOG_B"
    start_server || { bad "$SRV_NAME did not start"; return 1; }
    start_client || { bad "$CLI_NAME did not start"; return 1; }
    up_tun
    local srv_priv_b64 cli_priv_b64 srv_pub_b64 cli_pub_b64
    srv_priv_b64="$(newkey)"; srv_pub_b64="$(pub_of "$srv_priv_b64")"
    cli_priv_b64="$(newkey)"; cli_pub_b64="$(pub_of "$cli_priv_b64")"
    SRV_PRIV="$(hex32 "$srv_priv_b64")"; SRV_PUB="$(hex32 "$srv_pub_b64")"
    CLI_PRIV="$(hex32 "$cli_priv_b64")"; CLI_PUB="$(hex32 "$cli_pub_b64")"

    configure_server "$server_ka" || { bad "server UAPI set failed"; return 1; }
    configure_client "$client_ka" || { bad "client UAPI set failed"; return 1; }

    # Trigger the handshake: with keepalive disabled nothing else would send.
    ip netns exec "$NS_B" ping -c 1 -W 1 -I awgcli "$WG_A" >/dev/null 2>&1

    for i in $(seq 1 80); do
        a="$(hs_sec awgsrv)"; b="$(hs_sec awgcli)"
        if is_pos_int "$a" && is_pos_int "$b"; then return 0; fi
        sleep 0.25
    done
    bad "no handshake within 20s (server=${a:-?} client=${b:-?})"
    return 1
}

ping_loss() { # logfile -> prints loss percent
    grep -oE '[0-9]+([.][0-9]+)?% packet loss' "$1" | tail -1 | grep -oE '^[0-9]+([.][0-9]+)?'
}

# The first packet after a fresh handshake is routinely dropped (the responder
# promotes the keypair only on the first authenticated packet); warm up before
# any asserted or long-running ping so the measurement is not penalised by that
# expected one-off, exactly as tests/interop/host_e2e.sh does.
warmup_ping() {
    ip netns exec "$NS_B" ping -c 2 -W 2 -I awgcli "$WG_A" >/dev/null 2>&1
    sleep 0.3
}

ping_zero_loss() { # stdin -> returns 0 iff ping transmitted >=1 and received == transmitted with 0% loss
    awk '/packets transmitted/ && /received/ && /0(\.0+)?% packet loss/ {
        tx = 0; rx = -1
        if (match($0, /[0-9]+ packets transmitted/)) {
            s = substr($0, RSTART, RLENGTH)
            sub(/ packets transmitted$/, "", s)
            tx = s + 0
        }
        if (match($0, /[0-9]+ (packets )?received/)) {
            s = substr($0, RSTART, RLENGTH)
            sub(/ (packets )?received$/, "", s)
            rx = s + 0
        }
        if (tx > 0 && rx == tx) ok = 1
    } END { exit !ok }'
}

ping_check() { # ns sid dst count -> prints output, rc 0 on 0% loss
    local ns="$1" sid="$2" dst="$3" count="$4" out
    ip netns exec "$ns" ping -c 2 -W 2 -I "$sid" "$dst" >/dev/null 2>&1
    sleep 0.3
    out="$(ip netns exec "$ns" ping -c "$count" -W 2 -q -I "$sid" "$dst" 2>&1)"
    printf '%s\n' "$out"
    printf '%s' "$out" | ping_zero_loss
}

iperf_parse() { # json -> "OK|ERR lost_packets packets mbps"
    python3 - "$1" <<'PY'
import json, math, sys
try:
    with open(sys.argv[1]) as fh:
        d = json.load(fh)
except Exception:
    print("ERR 0 0 0"); raise SystemExit
if not isinstance(d, dict) or "error" in d:
    print("ERR 0 0 0"); raise SystemExit
end = d.get("end")
if not isinstance(end, dict):
    print("ERR 0 0 0"); raise SystemExit
r = end.get("sum_received")
if not isinstance(r, dict) or not r:
    r = end.get("sum")
if not isinstance(r, dict):
    print("ERR 0 0 0"); raise SystemExit
lost = r.get("lost_packets")
packets = r.get("packets")
bps = r.get("bits_per_second")
if (isinstance(lost, bool) or not isinstance(lost, int)
        or isinstance(packets, bool) or not isinstance(packets, int)
        or isinstance(bps, bool) or not isinstance(bps, (int, float))
        or not math.isfinite(bps) or lost < 0 or packets < 0 or bps < 0):
    print("ERR 0 0 0"); raise SystemExit
print("OK %d %d %.2f" % (lost, packets, bps / 1e6))
PY
}

run_iperf() { # tag -> rc 0 on lost_packets == 0 (packets > 0) + >= floor
    local tag="$1"
    local srv_log="$EVIDENCE_DIR/iperf-$tag.srv.log"
    local json="$EVIDENCE_DIR/iperf-$tag.json"
    local iperf_timeout=$((IPERF_TIME + 30))
    local sp rc=0 parsed st lost packets mbps
    ip netns exec "$NS_A" timeout -k 5 "$((iperf_timeout + 5))" "$(command -v iperf3)" -s -1 -4 -p "$TPORT" >"$srv_log" 2>&1 &
    sp=$!; sleep 1
    ip netns exec "$NS_B" timeout -k 5 "$iperf_timeout" iperf3 -c "$WG_A" -4 -p "$TPORT" -u -b "$IPERF_BW" -t "$IPERF_TIME" -J >"$json" 2>&1 || rc=$?
    if [ "$rc" -ne 0 ]; then
        kill "$sp" 2>/dev/null || true
    fi
    wait "$sp" 2>/dev/null
    if [ "$rc" -ne 0 ]; then
        printf '%s\tstatus=ERR\tlost=ERR\tpackets=0\tmbps=0\n' "$tag" >>"$EVIDENCE_DIR/iperf-summary.tsv"
        bad "iperf3 $tag failed (rc=$rc; see $json)"
        return 1
    fi
    parsed="$(iperf_parse "$json")"
    read -r st lost packets mbps <<<"$parsed"
    if [ "$st" != "OK" ]; then
        printf '%s\tstatus=ERR\tlost=ERR\tpackets=0\tmbps=0\n' "$tag" >>"$EVIDENCE_DIR/iperf-summary.tsv"
        bad "iperf3 $tag failed (see $json)"
        return 1
    fi
    if [ "$packets" -gt 0 ] && [ "$lost" -eq 0 ]; then
        printf '%s\tstatus=OK\tlost=%s\tpackets=%s\tmbps=%s\n' "$tag" "$lost" "$packets" "$mbps" >>"$EVIDENCE_DIR/iperf-summary.tsv"
        ok "iperf3 $tag: 0/${packets} lost packets (${mbps} Mbit/s)"
    else
        printf '%s\tstatus=LOSS\tlost=%s\tpackets=%s\tmbps=%s\n' "$tag" "$lost" "$packets" "$mbps" >>"$EVIDENCE_DIR/iperf-summary.tsv"
        bad "iperf3 $tag: lost_packets=${lost} packets=${packets} (expected lost_packets == 0 and packets > 0)"
        return 1
    fi
    if awk "BEGIN{exit !($mbps >= $IPERF_FLOOR_MBIT)}"; then ok "iperf3 $tag: ${mbps} Mbit/s >= ${IPERF_FLOOR_MBIT} floor"
    else bad "iperf3 $tag: ${mbps} Mbit/s < ${IPERF_FLOOR_MBIT} floor"; return 1; fi
}

# ---------------------------------------------------------------------------
# scenarios
# ---------------------------------------------------------------------------

scenario_keepalive() {
    local ev="$EVIDENCE_DIR/keepalive"; mkdir -p "$ev"
    info "keepalive: bring up tunnel with persistent_keepalive=$KEEPALIVE_SECS"
    bring_up 0 "$KEEPALIVE_SECS" || { dump_logs; return 1; }
    ok "handshake: server=$(hs_sec awgsrv) client=$(hs_sec awgcli)"
    local pre
    pre="$(ping_check "$NS_B" awgcli "$WG_A" 3)"; printf '%s\n' "$pre" >"$ev/pre-idle-ping.log"
    if printf '%s' "$pre" | ping_zero_loss; then
        ok "pre-idle ping $WG_A: 0% loss"
    else
        bad "pre-idle ping failed"; return 1
    fi

    local hs0 tx0 rx0 hs1 tx1 rx1 slept=0
    hs0="$(hs_sec awgcli)"; tx0="$(get_field awgcli tx_bytes)"; rx0="$(get_field awgcli rx_bytes)"
    echo "idle start: hs=$hs0 tx=$tx0 rx=$rx0" | tee "$ev/idle.log"
    # Idle with NO tunnel traffic; keepalives must keep the session alive.
    while [ "$slept" -lt "$IDLE_SECS" ]; do
        sleep 5; slept=$((slept + 5))
        printf 't+%ss hs=%s tx=%s rx=%s\n' "$slept" "$(hs_sec awgcli)" "$(get_field awgcli tx_bytes)" "$(get_field awgcli rx_bytes)" >>"$ev/idle.log"
    done
    hs1="$(hs_sec awgcli)"; tx1="$(get_field awgcli tx_bytes)"; rx1="$(get_field awgcli rx_bytes)"
    echo "idle end:   hs=$hs1 tx=$tx1 rx=$rx1" | tee -a "$ev/idle.log"
    uapi_get awgcli >"$ev/uapi-client.txt"; uapi_get awgsrv >"$ev/uapi-server.txt"

    if [ "$tx1" -gt "$tx0" ] 2>/dev/null; then ok "keepalive counters advanced while idle (tx $tx0 -> $tx1)"
    else bad "no keepalive traffic while idle (tx $tx0 -> $tx1)"; fi
    if ! is_pos_int "$hs0" || ! is_pos_int "$hs1"; then
        bad "invalid or missing handshake timestamp across ${IDLE_SECS}s idle (hs0=${hs0:-empty} hs1=${hs1:-empty})"
    elif [ "$hs1" -eq "$hs0" ]; then
        ok "no re-handshake needed across ${IDLE_SECS}s idle (hs unchanged $hs0)"
    elif [ "$hs1" -gt "$hs0" ]; then
        ok "handshake timestamp advanced during idle ($hs0 -> $hs1; keepalive session rekeyed while staying up)"
    else
        bad "handshake timestamp regressed during idle ($hs0 -> $hs1)"
    fi
    local out
    out="$(ping_check "$NS_B" awgcli "$WG_A" 5)"; printf '%s\n' "$out" >>"$ev/idle.log"
    if printf '%s' "$out" | ping_zero_loss; then ok "post-idle ping $WG_A: 0% loss"
    else bad "post-idle ping failed"; fi
    return 0
}

scenario_rekey() {
    local ev="$EVIDENCE_DIR/rekey"; mkdir -p "$ev"
    info "rekey: bring up tunnel with client rekey_after_time=20-20"
    CLIENT_EXTRA=('rekey_after_time=20-20'); bring_up 0 0; local rc=$?; CLIENT_EXTRA=()
    [ "$rc" = 0 ] || { dump_logs; return 1; }
    ok "handshake: server=$(hs_sec awgsrv) client=$(hs_sec awgcli)"

    local hs_log="$ev/handshake-timeline.log"; : >"$hs_log"
    local ping_log="$ev/ping.log"
    warmup_ping
    ip netns exec "$NS_B" ping -D -q -i "$PING_INTERVAL" -w "$REKEY_SECS" -I awgcli "$WG_A" >"$ping_log" 2>&1 &
    local ppid=$! last="" hs n=0
    while kill -0 "$ppid" 2>/dev/null; do
        hs="$(hs_sec awgcli)"
        if [ -n "$hs" ] && [ "$hs" != "$last" ]; then
            printf '%s client_hs=%s\n' "$(date -u +%H:%M:%S)" "$hs" >>"$hs_log"
            last="$hs"; n=$((n + 1))
        fi
        sleep 0.5
    done
    wait "$ppid" 2>/dev/null
    uapi_get awgcli >"$ev/uapi-client-end.txt"; uapi_get awgsrv >"$ev/uapi-server-end.txt"
    cp "$LOG_A" "$ev/server.log"; cp "$LOG_B" "$ev/client.log"
    printf '%s\n' "$(tail -2 "$ping_log")" | tee -a "$hs_log"

    local server_hs_count
    server_hs_count="$(grep -c 'Received handshake initiation' "$LOG_A" 2>/dev/null || echo 0)"
    echo "distinct client handshake timestamps: $n; server 'Received handshake initiation': $server_hs_count" | tee -a "$hs_log"
    if [ "$n" -ge 2 ]; then ok "client rekeyed under load: $n distinct handshakes in ${REKEY_SECS}s"
    else bad "no rekey observed under load ($n distinct handshakes)"; fi
    if [ "$server_hs_count" -ge 2 ]; then ok "server log shows $server_hs_count rekey initiations"
    else bad "server log shows only $server_hs_count handshake initiations"; fi
    if ping_zero_loss <"$ping_log"; then ok "rekey ping ${REKEY_SECS}s: 0% packet loss"
    else bad "rekey ping lost packets"; fi
    return 0
}

scenario_rebind() {
    local ev="$EVIDENCE_DIR/rebind"; mkdir -p "$ev"
    info "rebind: bring up tunnel, then restart the server on $TRANS_A2 (new transport IP)"
    # Server persistent keepalive (5s) so a fresh server instance sends toward the
    # client promptly; client keepalive off.
    bring_up 5 0 || { dump_logs; return 1; }
    ok "handshake: server=$(hs_sec awgsrv) client=$(hs_sec awgcli)"
    if ping_check "$NS_B" awgcli "$WG_A" 3 | tail -2 | ping_zero_loss; then
        ok "pre-rebind ping $WG_A: 0% loss"
    else
        bad "pre-rebind ping failed"; return 1
    fi
    local rx0; rx0="$(get_field awgcli rx_bytes)"

    # Restart the server process on the new address.
    info "rebind: stopping server, moving $TRANS_A -> $TRANS_A2, restarting"
    kill "$SERVER_PID" 2>/dev/null
    for _ in $(seq 1 50); do kill -0 "$SERVER_PID" 2>/dev/null || break; sleep 0.1; done
    ip netns exec "$NS_A" ip addr del "$TRANS_A/24" dev "$VETH_A" 2>/dev/null
    ip netns exec "$NS_A" ip addr add "$TRANS_A2/24" dev "$VETH_A"
    ip netns exec "$NS_A" ip route replace "$TRANS_B/32" dev "$VETH_A" src "$TRANS_A2"
    rm -f "$SOCKDIR/awgsrv.sock"
    start_server || { bad "server restart failed"; return 1; }
    ip netns exec "$NS_A" ip addr add "$WG_A/24" dev awgsrv 2>/dev/null
    ip netns exec "$NS_A" ip link set awgsrv up
    configure_server 5 || { bad "server reconfig after restart failed"; return 1; }
    # Nudge the server to send toward the client (no keypair yet -> handshake
    # initiation, an authenticated inbound packet from the NEW source).
    ip netns exec "$NS_A" ping -c 1 -W 1 -I awgsrv "$WG_B" >/dev/null 2>&1

    local i t0=$SECONDS recovered=0 pout
    for i in $(seq 1 "$REBIND_WINDOW"); do
        pout="$(ip netns exec "$NS_B" ping -c 1 -W 1 -I awgcli "$WG_A" 2>&1)"
        if printf '%s' "$pout" | ping_zero_loss; then recovered=1; break; fi
        sleep 1
    done
    local elapsed=$((SECONDS - t0))
    local rx1; rx1="$(get_field awgcli rx_bytes)"
    uapi_get awgcli >"$ev/uapi-client.txt"; uapi_get awgsrv >"$ev/uapi-server.txt"
    cp "$LOG_B" "$ev/client.log"
    echo "recovered=$recovered after ${elapsed}s; client rx $rx0 -> $rx1; server log:" | tee "$ev/rebind.log"
    grep -E 'Received handshake|Sending handshake|Sending keepalive' "$LOG_A" | tail -10 >>"$ev/rebind.log" 2>/dev/null
    if [ "$recovered" = 1 ]; then
        ok "client roamed to new server endpoint and traffic resumed after ${elapsed}s (<= ${REBIND_WINDOW}s)"
    else
        bad "client did not follow the server to the new endpoint within ${REBIND_WINDOW}s"; return 1
    fi
    if [ "$rx1" -gt "$rx0" ] 2>/dev/null; then ok "client received server traffic from the new endpoint (rx $rx0 -> $rx1)"
    else bad "no inbound traffic from the roamed server (rx $rx0 -> $rx1)"; fi
    local post
    post="$(ping_check "$NS_B" awgcli "$WG_A" 5)"; printf '%s\n' "$post" >>"$ev/rebind.log"
    if printf '%s' "$post" | ping_zero_loss; then
        ok "post-rebind ping $WG_A: 5/5, 0% loss"
    else bad "post-rebind ping failed"; fi
    return 0
}

scenario_soak() {
    local ev="$EVIDENCE_DIR/soak"; mkdir -p "$ev"
    info "soak: ${SOAK_SECS}s continuous ping + iperf3 every ${IPERF_INTERVAL}s (default AWG rekey timing)"
    bring_up 0 0 || { dump_logs; return 1; }
    local hs_start; hs_start="$(hs_sec awgcli)"
    ok "handshake: server=$(hs_sec awgsrv) client=$hs_start"

    local ping_log="$ev/ping.log" hs_log="$ev/handshake-timeline.log"
    : >"$hs_log"; : >"$EVIDENCE_DIR/iperf-summary.tsv"
    printf 't=0 client_hs=%s\n' "$hs_start" >>"$hs_log"

    warmup_ping
    ip netns exec "$NS_B" ping -D -q -i "$PING_INTERVAL" -w "$SOAK_SECS" -I awgcli "$WG_A" >"$ping_log" 2>&1 &
    local ppid=$! last="$hs_start" hs next=$((SECONDS + IPERF_INTERVAL)) bursts=0
    while kill -0 "$ppid" 2>/dev/null; do
        hs="$(hs_sec awgcli)"
        if [ -n "$hs" ] && [ "$hs" != "$last" ]; then
            printf '%s client_hs=%s\n' "$(date -u +%H:%M:%S)" "$hs" >>"$hs_log"
            last="$hs"
        fi
        if [ "$SECONDS" -ge "$next" ]; then
            run_iperf "$(printf 'burst%02d' "$bursts")" || true
            bursts=$((bursts + 1)); next=$((SECONDS + IPERF_INTERVAL))
        fi
        sleep 1
    done
    wait "$ppid" 2>/dev/null
    uapi_get awgcli >"$ev/uapi-client-end.txt"; uapi_get awgsrv >"$ev/uapi-server-end.txt"
    cp "$LOG_A" "$ev/server.log"; cp "$LOG_B" "$ev/client.log"
    tail -2 "$ping_log" >"$ev/ping-summary.txt"

    local events rekeys server_hs_count loss iperf_bad iperf_count
    events="$(grep -c 'client_hs=' "$hs_log" 2>/dev/null || echo 0)"
    iperf_count="$(wc -l <"$EVIDENCE_DIR/iperf-summary.tsv" 2>/dev/null | tr -d ' ')"
    rekeys=$((events - 1))   # first line is the pre-soak handshake
    server_hs_count="$(grep -c 'Received handshake initiation' "$LOG_A" 2>/dev/null || echo 0)"
    loss="$(ping_loss "$ping_log")"
    iperf_bad="$(awk -F'\t' '{
        sub(/^packets=/, "", $4)
        if ($2 != "status=OK" || $3 != "lost=0" || $4+0 <= 0) n++
    } END{print n+0}' "$EVIDENCE_DIR/iperf-summary.tsv" 2>/dev/null)"
    echo "soak summary: rekey_events=$rekeys server_initiations=$server_hs_count ping_loss=${loss:-?}% iperf_bad=$iperf_bad" \
        | tee "$ev/soak-summary.txt"

    if ping_zero_loss <"$ping_log"; then ok "soak ping ${SOAK_SECS}s: 0% packet loss"
    else bad "soak ping lost ${loss:-?}% packets"; fi
    if [ "${iperf_count:-0}" -gt 0 ] && [ "${iperf_bad:-1}" = "0" ]; then
        ok "all $iperf_count iperf3 bursts: 0% packet loss"
    else
        bad "iperf3 aggregate: $iperf_bad bad of $iperf_count burst(s) (see iperf-summary.tsv)"
    fi
    local need_rekey=1
    [ "$SOAK_SECS" -ge 300 ] && need_rekey=2
    if [ "$rekeys" -ge "$need_rekey" ]; then
        ok "soak observed $rekeys rekey event(s) under load (client handshake advanced)"
    else
        bad "soak observed only $rekeys rekey event(s) under load (need >= $need_rekey)"
    fi
    return 0
}

# ---------------------------------------------------------------------------
# driver
# ---------------------------------------------------------------------------
run_scenario() { # name
    local name="$1" rc
    info "CELL: $name"
    : >"$LOG_A"; : >"$LOG_B"
    teardown_cell
    if ! setup_cell; then bad "$name: namespace/veth setup failed"; return 1; fi
    "scenario_$name"; rc=$?
    cp "$LOG_A" "$EVIDENCE_DIR/$name-server.log" 2>/dev/null
    cp "$LOG_B" "$EVIDENCE_DIR/$name-client.log" 2>/dev/null
    teardown_cell
    return "$rc"
}

info "T4.2 soak harness (role=$SOAK_ROLE)"
info "$SRV_NAME : $SRV_BIN"
info "$CLI_NAME : $CLI_BIN"
info "keytool     : $WG"
info "evidence    : $EVIDENCE_DIR"
info "isolation   : unshare -Urmnp (user+mount+net+pid), tmpfs on /run"

case "$SCENARIO" in
    keepalive) run_scenario keepalive ;;
    rekey)     run_scenario rekey ;;
    rebind)    run_scenario rebind ;;
    soak)      run_scenario soak ;;
    all)
        run_scenario keepalive
        run_scenario rekey
        run_scenario rebind
        run_scenario soak
        ;;
esac

echo
echo "EVIDENCE: $EVIDENCE_DIR"
if [ "$FAILED" -eq 0 ]; then
    echo "T4.2 SOAK/BEHAVIOURS PASSED: $PASSED assertions"
    exit 0
else
    echo "T4.2 SOAK/BEHAVIOURS FAILED: $FAILED assertion(s) failed ($PASSED passed)" >&2
    exit 1
fi
