#!/usr/bin/env bash
#
# Gate 2 host interop test: Rust `amnezia-rs` <-> Go `ref-amneziawg` with the
# FULL AmneziaWG obfuscation parameter set, across a matrix of implementations
# and cookie modes.
#
# Matrix (each cell: handshake <=10s + bidirectional ping + bidirectional
# throughput sanity):
#
#                     cookies on            cookies off
#   rust <-> go       A=go   B=rust         A=go   B=rust
#   go   <-> rust     A=rust B=go           A=rust B=go
#   go   <-> go       A=go   B=go           A=go   B=go
#   rust <-> rust     A=rust B=rust         A=rust B=rust
#
# Peer A is the responder ("server"); peer B is the initiator ("client"). The
# two cross-impl rows cover both role assignments: Rust initiating against the
# Go responder, and Go initiating against the Rust responder (exercising the
# Rust initiation-validation / response / inbound-transport paths). Both
# peers receive the SAME symmetric AWG parameter set from
# `tests/interop/awg-config.{a,b}` (cookies on) or
# `tests/interop/awg-config-nocookies.{a,b}` (cookies off): S1-S4 padding,
# disjoint H1-H4 type ranges, Jc/Jmin/Jmax junk, an I1-I5 chain, a 32-byte
# header-protection key, content padding addition, randomized timers and random
# trailers. Private/public keys and endpoints are generated per run and injected
# through the UAPI; nothing secret is committed.
#
# Each cell gets a fresh pair of network namespaces joined by a veth pair (MTU
# raised to 1700 so the AWG outer overhead -- S4 pad + 16-byte transport header
# + 16-byte tag -- fits under the underlay MTU). The two daemons (one per
# namespace, each auto-creating its TUN at its default MTU: 1280 for Rust, 1420
# for Go, unless WG_MTU is set) speak WireGuard/AWG over the veth. Assertions read the real UAPI `get` output (handshake timestamp,
# byte counters) and real `ping`/`iperf3` output; the running binary of each
# side is verified via /proc/<pid>/exe so a Rust<->Go cell genuinely uses one of
# each.
#
# Isolation: the script re-execs itself inside a fresh user+mount+net+pid
# namespace (`unshare -Urmnp --fork --mount-proc --map-root-user`, falling back
# to passwordless sudo). A tmpfs is mounted over /run so the UAPI socket
# directory (/var/run/amneziawg -> /run/amneziawg) is writable and the named
# netns mounts vanish with the mount namespace. The PID namespace guarantees no
# daemon survives the script.
#
# Usage:  bash tests/interop/awg_e2e.sh
# Env:    AWG_E2E_BIN / AWG_E2E_REF / AWG_E2E_WG       override artifact paths
#         AWG_E2E_IPERF3_TIME=30                      iperf3 duration (default 30)
#         AWG_E2E_TPUT_MBIT=50                        throughput floor (default 50)
#         AWG_E2E_FORCE_FALLBACK=1                    force the Python TCP fallback
#
set -uo pipefail
export LC_ALL=C

SELF="$(readlink -f "${BASH_SOURCE[0]}")"
ROOT="$(cd "$(dirname "$SELF")/../.." && pwd)"
FIXDIR="$(cd "$(dirname "$SELF")" && pwd)"

# ---------------------------------------------------------------------------
# Outer stage: locate/build artifacts as the invoking user, then re-exec inside
# the isolated namespaces.
# ---------------------------------------------------------------------------
if [ "${AWG_E2E_INNER:-0}" != "1" ]; then
    BIN="${AWG_E2E_BIN:-$ROOT/target/x86_64-unknown-linux-musl/release/amnezia-rs}"
    REF="${AWG_E2E_REF:-${TMPDIR:-/tmp}/amnezia-rs-refs/ref-amneziawg}"
    WG="${AWG_E2E_WG:-$ROOT/third_party/amneziawg-tools/src/wg}"

    for tool in ip ping socat unshare xxd base64 awk python3 timeout tr; do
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

    IPERF3="$(command -v iperf3 2>/dev/null || true)"
    if [ "${AWG_E2E_FORCE_FALLBACK:-0}" = "1" ]; then IPERF3=""; fi

    ENVV=(
        AWG_E2E_INNER=1 AWG_E2E_BIN="$BIN" AWG_E2E_REF="$REF" AWG_E2E_WG="$WG"
        AWG_E2E_ROOT="$ROOT" AWG_E2E_FIXDIR="$FIXDIR" AWG_E2E_IPERF3="$IPERF3"
        AWG_E2E_IPERF3_TIME="${AWG_E2E_IPERF3_TIME:-30}"
        AWG_E2E_IPERF3_BW="${AWG_E2E_IPERF3_BW:-100M}"
        AWG_E2E_TPUT_MBIT="${AWG_E2E_TPUT_MBIT:-50}"
    )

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
FIXDIR="${AWG_E2E_FIXDIR:?}"
IPERF3="${AWG_E2E_IPERF3:-}"
IPERF3_TIME="${AWG_E2E_IPERF3_TIME:-30}"
IPERF3_BW="${AWG_E2E_IPERF3_BW:-100M}"
TPUT_MBIT="${AWG_E2E_TPUT_MBIT:-50}"
TPUT_BYTES=$((64 * 1024 * 1024))     # fallback payload per direction
if [ -n "$IPERF3" ]; then
    TPUT_DESC="iperf3 UDP -b $IPERF3_BW, ${IPERF3_TIME}s"
else
    TPUT_DESC="Python TCP fallback, $TPUT_BYTES bytes"
fi

NS_A="awge2e-a"          # peer A (responder)
NS_B="awge2e-b"          # peer B (initiator)
VETH_A="awge2e-va"
VETH_B="awge2e-vb"
TRANS_A="10.9.9.1"       # veth transport addresses
TRANS_B="10.9.9.2"
WG_A="10.0.0.1"          # tunnel addresses
WG_B="10.0.0.2"
PORT=51820
TPORT=5201
VETH_MTU=1700            # headroom for AWG outer overhead over the underlay

CFG_ON_A="$FIXDIR/awg-config.a";           CFG_ON_B="$FIXDIR/awg-config.b"
CFG_OFF_A="$FIXDIR/awg-config-nocookies.a"; CFG_OFF_B="$FIXDIR/awg-config-nocookies.b"

mount -t tmpfs tmpfs /run 2>/dev/null || { echo "error: cannot mount tmpfs on /run" >&2; exit 1; }
mkdir -p /run/amneziawg
RUNDIR="$(mktemp -d /run/awg-e2e.XXXXXX)"
SOCKDIR="/run/amneziawg"

PIDS=()                  # daemons/servers of the current cell
FAILED=0
CELLS_RUN=0

ok()  { echo "  PASS: $*"; }
bad() { echo "  FAIL: $*" >&2; FAILED=$((FAILED + 1)); }
info(){ echo; echo "== $*"; }

dump_cell_logs() {
    local f
    for f in "$RUNDIR"/*.log; do
        [ -f "$f" ] && { echo "---- $f ----" >&2; tail -20 "$f" >&2; }
    done
}

# --- UAPI + key helpers ----------------------------------------------------

newkey()  { "$WG" genkey; }
pub_of()  { printf '%s\n' "$1" | "$WG" pubkey; }
hex32()   { printf '%s' "$1" | base64 -d | xxd -p -c 32; }

uapi_set() { # iface key... -> prints "errno=N"
    local iface="$1"; shift
    local sock="$SOCKDIR/$iface.sock"
    { printf 'set=1\n'; local l; for l in "$@"; do printf '%s\n' "$l"; done; printf '\n'; } \
        | timeout 5 socat - UNIX-CONNECT:"$sock"
}
uapi_get() { printf 'get=1\n\n' | timeout 5 socat - UNIX-CONNECT:"$SOCKDIR/$1.sock"; }
get_field() { uapi_get "$1" | awk -F= -v k="$2" '$1==k {print $2; exit}'; }
hs_sec() { get_field "$1" last_handshake_time_sec; }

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

impl_bin()  { case "$1" in go) printf '%s' "$REF";; rust) printf '%s' "$BIN";; *) echo "?bad-impl:$1" >&2; return 1;; esac; }
impl_name() { case "$1" in go) printf 'Go ref-amneziawg';; rust) printf 'Rust amnezia-rs';; esac; }

# Read `disable_cookies` from the fixture content (never inferred from the name).
cfg_disable_cookies() { # file -> 1|0
    local v
    v="$(awk -F= '$1=="disable_cookies"{v=$2} END{print v}' "$1")"
    case "$v" in true|1|yes|on) printf '1';; *) printf '0';; esac
}

now_ms() { date +%s%N | cut -b1-13; }

# Assert the full AWG set was accepted and is readable back over UAPI.
assert_awg_applied() { # iface disable_cookies(0|1)
    local iface="$1" dc="$2" out missing=0 kv
    out="$(uapi_get "$iface")"
    for kv in \
        "s1=32" "s2=48" "s3=64" "s4=128" \
        "h1=100000-100100" "h2=200000-200100" "h3=300000-300100" "h4=400000-400100" \
        "jc=3" "jmin=24" "jmax=64" \
        "i1=<b 0xdeadbeef><r 128><t>" "i2=<rc 48>" "i3=<rd 16>" "i4=<dz 64>" "i5=<b 0x0a0b0c0d>" \
        "header_protection_key=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" \
        "content_padding_addition=0-200" \
        "rekey_after_time=120-140" "rekey_timeout=5-7" \
        "reject_after_time=180-200" "keepalive_timeout=10-15" \
        "max_handshake_attempts=18-20" \
        "random_trailers=1" "disable_cookies=$dc"; do
        printf '%s\n' "$out" | grep -qxF "$kv" || { echo "    missing UAPI get line: $kv" >&2; missing=1; }
    done
    return "$missing"
}

# --- per-cell setup/teardown ----------------------------------------------

teardown_cell() {
    local p ns
    for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null; done
    PIDS=()
    for ns in "$NS_A" "$NS_B"; do
        ip netns pids "$ns" 2>/dev/null | xargs -r kill -9 2>/dev/null
        ip netns del "$ns" 2>/dev/null
    done
    ip link del "$VETH_A" 2>/dev/null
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

start_daemon() { # ns iface bin log -> sets DAEMON_PID
    local ns="$1" iface="$2" bin="$3" log="$4"
    ip netns exec "$ns" "$bin" -f "$iface" >>"$log" 2>&1 &
    DAEMON_PID=$!
    disown "$DAEMON_PID" 2>/dev/null
}

configure_peer() { # iface priv_hex pub_hex endpoint keepalive configfile
    local iface="$1" priv="$2" pub="$3" ep="$4" ka="$5" cfg="$6" out line
    local lines=()
    while IFS= read -r line || [ -n "$line" ]; do
        case "$line" in ''|'#'*) continue;; esac
        lines+=("$line")
    done < "$cfg"
    out="$(uapi_set "$iface" "${lines[@]}" \
        "private_key=$priv" \
        "listen_port=$PORT" \
        "replace_peers=true" \
        "public_key=$pub" \
        "endpoint=$ep" \
        "allowed_ip=10.0.0.0/24" \
        "persistent_keepalive_interval=$ka")"
    if ! printf '%s' "$out" | grep -q '^errno=0'; then
        echo "    set on $iface returned: $(printf '%s' "$out" | tr '\n' ' ')" >&2
        return 1
    fi
    return 0
}

ping_dir() { # ns dev dst
    local ns="$1" dev="$2" dst="$3" out rc=0
    # Warm up neighbour discovery / session so the asserted run is not penalized
    # by the first-packet ARP exchange that is normal on a freshly-up tunnel.
    ip netns exec "$ns" ping -I "$dev" -c 2 -W 2 "$dst" >/dev/null 2>&1
    sleep 0.3
    out="$(ip netns exec "$ns" ping -I "$dev" -c 5 -W 2 "$dst" 2>&1)" || rc=$?
    printf '    %s\n' "$(printf '%s' "$out" | tail -2 | tr '\n' ' ')"
    [ "$rc" -eq 0 ] && grep -Eq '5 packets transmitted, 5 (packets )?received, 0(\.0+)?% packet loss' <<<"$out"
}

# --- throughput ------------------------------------------------------------

# Fallback TCP server/client (used when iperf3 is unavailable). The server reads
# exactly TPUT_BYTES and ACKs; the client only returns after verifying the ACK,
# so a completed transfer means every byte arrived (application-level 0% loss).
write_fallback_helpers() {
    cat >"$RUNDIR/tcp_srv.py" <<'PY'
import socket, sys
port = int(sys.argv[1]); total = int(sys.argv[2])
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", port)); s.listen(1); s.settimeout(45)
try:
    c, _ = s.accept(); c.settimeout(45); got = 0
    while got < total:
        d = c.recv(262144)
        if not d: break
        got += len(d)
    if got == total:
        c.sendall(b"OK")
    c.close()
    print(got, flush=True)
except Exception as e:
    print("ERR", e, flush=True)
finally:
    s.close()
PY
    cat >"$RUNDIR/tcp_cli.py" <<'PY'
import socket, sys, time
host = sys.argv[1]; port = int(sys.argv[2]); total = int(sys.argv[3])
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.settimeout(45)
t0 = time.time(); s.connect((host, port))
chunk = b"x" * 262144; sent = 0
while sent < total:
    n = min(len(chunk), total - sent)
    s.sendall(chunk[:n]); sent += n
ack = b""
while len(ack) < 2:
    d = s.recv(2 - len(ack))
    if not d:
        break
    ack += d
dt = time.time() - t0
s.close()
if ack != b"OK":
    print("ERR bad_ack=%r" % (ack,), flush=True)
    sys.exit(1)
print(sent, "%.3f" % dt, flush=True)
PY
}

iperf_parse() { # json -> "OK|ERR lost_packets packets mbps"
    python3 - "$1" <<'PY'
import json, math, sys
try:
    with open(sys.argv[1]) as fh:
        d = json.load(fh)
except Exception:
    print("ERR 0 0 0"); sys.exit(0)
if not isinstance(d, dict) or "error" in d:
    print("ERR 0 0 0"); sys.exit(0)
e = d.get("end")
if not isinstance(e, dict):
    print("ERR 0 0 0"); sys.exit(0)
r = e.get("sum_received")
if not isinstance(r, dict) or not r:
    r = e.get("sum")
if not isinstance(r, dict):
    print("ERR 0 0 0"); sys.exit(0)
lost = r.get("lost_packets")
packets = r.get("packets")
bps = r.get("bits_per_second")
if (isinstance(lost, bool) or not isinstance(lost, int)
        or isinstance(packets, bool) or not isinstance(packets, int)
        or isinstance(bps, bool) or not isinstance(bps, (int, float))
        or not math.isfinite(bps) or lost < 0 or packets < 0 or bps < 0):
    print("ERR 0 0 0"); sys.exit(0)
print("OK %d %d %.2f" % (lost, packets, bps / 1e6))
PY
}

tput_iperf() { # label src_ns dst_ns dst_ip
    local label="$1" src_ns="$2" dst_ns="$3" dst_ip="$4"
    local srv_log="$RUNDIR/iperf-$label.srv.log" json="$RUNDIR/iperf-$label.json"
    local iperf_timeout=$((IPERF3_TIME + 30))
    local srv_pid rc=0 parsed st lost packets mbps

    # UDP at a bounded offered rate: the tunnel is lossless on this host, so a
    # genuine 0%-packet-loss assertion is possible, while the offered rate
    # (default 100 Mbit/s) is comfortably above the sanity floor.
    ip netns exec "$dst_ns" timeout -k 5 "$((iperf_timeout + 5))" "$IPERF3" -s -1 -4 -p "$TPORT" >"$srv_log" 2>&1 &
    srv_pid=$!; PIDS+=("$srv_pid")
    sleep 1

    ip netns exec "$src_ns" timeout -k 5 "$iperf_timeout" "$IPERF3" -c "$dst_ip" -4 -p "$TPORT" -u -b "$IPERF3_BW" -t "$IPERF3_TIME" -J >"$json" 2>&1 || rc=$?
    if [ "$rc" -ne 0 ]; then
        kill "$srv_pid" 2>/dev/null || true
    fi
    wait "$srv_pid" 2>/dev/null
    if [ "$rc" -ne 0 ]; then
        bad "$label throughput: iperf3 failed (rc=$rc; see $json)"
        return
    fi

    parsed="$(iperf_parse "$json")"
    read -r st lost packets mbps <<<"$parsed"
    if [ "$st" != "OK" ]; then
        bad "$label throughput: iperf3 failed (see $json)"
        return
    fi
    if [ "$packets" -gt 0 ] && [ "$lost" -eq 0 ]; then
        ok "$label throughput: ${mbps} Mbit/s UDP, 0/${packets} lost packets"
    else
        bad "$label throughput: lost_packets=${lost} packets=${packets} (expected lost_packets == 0 and packets > 0)"
    fi
    if awk "BEGIN{exit !(${mbps:-0} >= $TPUT_MBIT)}"; then
        ok "$label throughput: ${mbps} Mbit/s >= ${TPUT_MBIT} Mbit/s floor"
    else
        bad "$label throughput: ${mbps} Mbit/s < ${TPUT_MBIT} Mbit/s floor"
    fi
}

tput_fallback() { # label src_ns dst_ns dst_ip
    local label="$1" src_ns="$2" dst_ns="$3" dst_ip="$4"
    local srv_out="$RUNDIR/tcp-$label.srv.out" srv_pid rc=0 out sent dt got mbit
    ip netns exec "$dst_ns" timeout -k 5 60 python3 "$RUNDIR/tcp_srv.py" "$TPORT" "$TPUT_BYTES" >"$srv_out" 2>&1 &
    srv_pid=$!; PIDS+=("$srv_pid")
    sleep 0.5
    out="$(ip netns exec "$src_ns" timeout -k 5 60 python3 "$RUNDIR/tcp_cli.py" "$dst_ip" "$TPORT" "$TPUT_BYTES" 2>&1)" || rc=$?
    if [ "$rc" -ne 0 ]; then
        kill "$srv_pid" 2>/dev/null || true
    fi
    wait "$srv_pid" 2>/dev/null
    got="$(head -n1 "$srv_out" 2>/dev/null)"
    read -r sent dt <<<"$out"
    if [ "$rc" -ne 0 ] || [ "${sent:-}" != "$TPUT_BYTES" ] || [ "${got:-}" != "$TPUT_BYTES" ]; then
        bad "$label throughput: fallback incomplete (rc=$rc sent=${sent:-?} got=${got:-?} want=$TPUT_BYTES out=${out:-?})"
        return
    fi
    if ! awk "BEGIN{exit !(${dt:-0} > 0)}"; then
        bad "$label throughput: fallback bad elapsed time '${dt:-}'"
        return
    fi
    mbit="$(awk "BEGIN{printf \"%.2f\", ($TPUT_BYTES*8)/($dt*1000000)}")"
    ok "$label throughput: ${mbit} Mbit/s, 0 application-level loss ($TPUT_BYTES bytes)"
    if awk "BEGIN{exit !(${mbit} >= $TPUT_MBIT)}"; then
        ok "$label throughput: ${mbit} Mbit/s >= ${TPUT_MBIT} Mbit/s floor"
    else
        bad "$label throughput: ${mbit} Mbit/s < ${TPUT_MBIT} Mbit/s floor"
    fi
}

tput_dir() { # label src_ns dst_ns dst_ip
    if [ -n "$IPERF3" ]; then
        tput_iperf "$@"
    else
        tput_fallback "$@"
    fi
}

# --- one matrix cell -------------------------------------------------------

run_awg_cell() { # name impl_a impl_b cfg_a cfg_b
    local name="$1" impl_a="$2" impl_b="$3" cfg_a="$4" cfg_b="$5"
    local bin_a bin_b tag log_a log_b pid_a pid_b
    local A_PRIV A_PUB B_PRIV B_PUB A_PRIV_H A_PUB_H B_PRIV_H B_PUB_H
    local exe_a exe_b dc_a dc_b
    local a b a_hs=0 b_hs=0 i t0 t1 hs_elapsed

    info "CELL $((CELLS_RUN + 1)): $name"
    bin_a="$(impl_bin "$impl_a")"; bin_b="$(impl_bin "$impl_b")"
    tag="$(printf '%s' "$name" | tr -c 'A-Za-z0-9' '_')"
    log_a="$RUNDIR/$tag-a.log"; log_b="$RUNDIR/$tag-b.log"
    echo "  A (responder) = $(impl_name "$impl_a")  [$bin_a]"
    echo "  B (initiator) = $(impl_name "$impl_b")  [$bin_b]"
    echo "  fixtures: A=$(basename "$cfg_a") B=$(basename "$cfg_b")"

    teardown_cell
    if ! setup_cell; then bad "$name: namespace/veth setup failed"; dump_cell_logs; teardown_cell; return; fi
    [ -r "$cfg_a" ] || { bad "$name: missing fixture $cfg_a"; teardown_cell; return; }
    [ -r "$cfg_b" ] || { bad "$name: missing fixture $cfg_b"; teardown_cell; return; }
    dc_a="$(cfg_disable_cookies "$cfg_a")"
    dc_b="$(cfg_disable_cookies "$cfg_b")"
    echo "  cookies: disable_cookies A=$dc_a B=$dc_b (from fixture content)"

    start_daemon "$NS_A" awgsrv "$bin_a" "$log_a"; pid_a="$DAEMON_PID"; PIDS+=("$pid_a")
    start_daemon "$NS_B" awgcli "$bin_b" "$log_b"; pid_b="$DAEMON_PID"; PIDS+=("$pid_b")

    if ! wait_sock awgsrv || ! wait_sock awgcli; then
        bad "$name: UAPI sockets did not appear"; dump_cell_logs; teardown_cell; return
    fi
    if ! wait_link "$NS_A" awgsrv || ! wait_link "$NS_B" awgcli; then
        bad "$name: TUN devices did not appear"; dump_cell_logs; teardown_cell; return
    fi

    # Prove the intended binaries are the ones running.
    exe_a="$(readlink -f "/proc/$pid_a/exe" 2>/dev/null)"
    exe_b="$(readlink -f "/proc/$pid_b/exe" 2>/dev/null)"
    if [ "$exe_a" = "$(readlink -f "$bin_a")" ] && [ "$exe_b" = "$(readlink -f "$bin_b")" ]; then
        ok "$name: binaries verified (A=$exe_a, B=$exe_b)"
    else
        bad "$name: binary mismatch (A=$exe_a want=$bin_a, B=$exe_b want=$bin_b)"
        dump_cell_logs; teardown_cell; return
    fi

    ip netns exec "$NS_A" ip addr add "$WG_A/24" dev awgsrv
    ip netns exec "$NS_A" ip link set awgsrv up
    ip netns exec "$NS_B" ip addr add "$WG_B/24" dev awgcli
    ip netns exec "$NS_B" ip link set awgcli up

    A_PRIV="$(newkey)"; A_PUB="$(pub_of "$A_PRIV")"
    B_PRIV="$(newkey)"; B_PUB="$(pub_of "$B_PRIV")"
    A_PRIV_H="$(hex32 "$A_PRIV")"; A_PUB_H="$(hex32 "$A_PUB")"
    B_PRIV_H="$(hex32 "$B_PRIV")"; B_PUB_H="$(hex32 "$B_PUB")"

    if configure_peer awgsrv "$A_PRIV_H" "$B_PUB_H" "$TRANS_B:$PORT" 5 "$cfg_a"; then
        ok "$name: A configured via UAPI (full AWG set)"
    else
        bad "$name: failed to configure A via UAPI"; dump_cell_logs; teardown_cell; return
    fi
    if configure_peer awgcli "$B_PRIV_H" "$A_PUB_H" "$TRANS_A:$PORT" 5 "$cfg_b"; then
        ok "$name: B configured via UAPI (full AWG set)"
    else
        bad "$name: failed to configure B via UAPI"; dump_cell_logs; teardown_cell; return
    fi

    if assert_awg_applied awgsrv "$dc_a" && assert_awg_applied awgcli "$dc_b"; then
        ok "$name: UAPI get echoes the full AWG set on both sides"
    else
        bad "$name: UAPI get did not echo the full AWG set"; dump_cell_logs
    fi

    echo "  waiting up to 10s for handshake on both sides"
    t0="$(now_ms)"
    while :; do
        a="$(hs_sec awgsrv)"; b="$(hs_sec awgcli)"
        is_pos_int "$a" && a_hs=1
        is_pos_int "$b" && b_hs=1
        [ "$a_hs" = 1 ] && [ "$b_hs" = 1 ] && break
        t1="$(now_ms)"; [ $((t1 - t0)) -ge 10000 ] && break
        sleep 0.1
    done
    t1="$(now_ms)"; hs_elapsed=$((t1 - t0))
    if [ "$a_hs" = 1 ]; then ok "$name: A handshake last_handshake_time_sec=$(hs_sec awgsrv) (>0)"; else bad "$name: A no handshake within 10s"; fi
    if [ "$b_hs" = 1 ]; then ok "$name: B handshake last_handshake_time_sec=$(hs_sec awgcli) (>0)"; else bad "$name: B no handshake within 10s"; fi
    if [ "$a_hs" = 1 ] && [ "$b_hs" = 1 ]; then
        if [ "$hs_elapsed" -le 10000 ]; then
            ok "$name: both handshakes observed in ${hs_elapsed}ms (<= 10000ms)"
        else
            bad "$name: both handshakes took ${hs_elapsed}ms (> 10000ms)"
        fi
    fi

    if [ "$a_hs" = 1 ] && [ "$b_hs" = 1 ]; then
        echo "  ping A -> B"
        if ping_dir "$NS_A" awgsrv "$WG_B"; then ok "$name: ping A->B 5/5, 0% loss"; else bad "$name: ping A->B failed"; fi
        echo "  ping B -> A"
        if ping_dir "$NS_B" awgcli "$WG_A"; then ok "$name: ping B->A 5/5, 0% loss"; else bad "$name: ping B->A failed"; fi

        for iface in awgsrv awgcli; do
            local tx rx
            tx="$(get_field "$iface" tx_bytes)"; rx="$(get_field "$iface" rx_bytes)"
            is_pos_int "$tx" && ok "$name: $iface tx_bytes=$tx (>0)" || bad "$name: $iface tx_bytes=$tx not >0"
            is_pos_int "$rx" && ok "$name: $iface rx_bytes=$rx (>0)" || bad "$name: $iface rx_bytes=$rx not >0"
        done

        echo "  throughput A -> B ($TPUT_DESC)"
        tput_dir "A-to-B" "$NS_A" "$NS_B" "$WG_B"
        echo "  throughput B -> A ($TPUT_DESC)"
        tput_dir "B-to-A" "$NS_B" "$NS_A" "$WG_A"
    else
        bad "$name: skipping ping/throughput (handshake incomplete)"
    fi

    teardown_cell
    CELLS_RUN=$((CELLS_RUN + 1))
}

# --- matrix ----------------------------------------------------------------

info "Gate 2 isolation: unshare -Urmnp (user+mount+net+pid), tmpfs on /run"
info "Rust binary : $BIN"
info "Go  binary  : $REF"
info "awg keytool : $WG"
info "throughput  : $TPUT_DESC; floor ${TPUT_MBIT} Mbit/s"
info "underlay    : veth MTU $VETH_MTU; tunnel TUN MTU ${WG_MTU:-daemon default (Rust 1280, Go 1420)}"

write_fallback_helpers   # always available, so AWG_E2E_FORCE_FALLBACK can use it

# Cookie caveat: the cookies-on/off cells verify that `disable_cookies` config
# round-trips via UAPI and that both modes complete a handshake and exchange
# traffic. They do NOT saturate the handshake queue to force under-load cookie
# challenges in this interop harness (`handshake_backlog` drives `is_under_load`
# live once >= 128 handshakes are queued in a drain); deterministic under-load
# cookie reply + MAC2 retry verification is covered in
# `tests/golden.rs::cookie_reply_decrypts_and_retry_adds_valid_mac2` and
# `tests/golden.rs::non_default_awg_full_roundtrip_with_hp_trailers_and_multitag_i1`.
EXPECTED_CELLS=8
run_awg_cell "rust-client <-> go-server / cookies-on"  go   rust "$CFG_ON_A"  "$CFG_ON_B"
run_awg_cell "rust-client <-> go-server / cookies-off" go   rust "$CFG_OFF_A" "$CFG_OFF_B"
run_awg_cell "go-client <-> rust-server / cookies-on"  rust go   "$CFG_ON_A"  "$CFG_ON_B"
run_awg_cell "go-client <-> rust-server / cookies-off" rust go   "$CFG_OFF_A" "$CFG_OFF_B"
run_awg_cell "go <-> go / cookies-on"                  go   go   "$CFG_ON_A"  "$CFG_ON_B"
run_awg_cell "go <-> go / cookies-off"                 go   go   "$CFG_OFF_A" "$CFG_OFF_B"
run_awg_cell "rust <-> rust / cookies-on"              rust rust "$CFG_ON_A"  "$CFG_ON_B"
run_awg_cell "rust <-> rust / cookies-off"             rust rust "$CFG_OFF_A" "$CFG_OFF_B"

if [ "$CELLS_RUN" -ne "$EXPECTED_CELLS" ]; then
    bad "matrix ran $CELLS_RUN cells, expected $EXPECTED_CELLS"
fi

info "cleanup"
cleanup

if [ "$FAILED" -eq 0 ]; then
    echo "GATE 2 PASSED: $CELLS_RUN/$EXPECTED_CELLS matrix cells green (rust<->go and go<->rust both roles, go<->go, rust<->rust; cookies on/off; full AWG set; handshake, ping, throughput)"
    exit 0
else
    echo "GATE 2 FAILED: $FAILED assertion(s) across $CELLS_RUN cells" >&2
    exit 1
fi
