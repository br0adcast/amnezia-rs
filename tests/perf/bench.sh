#!/usr/bin/env bash
#
# Performance baseline: Rust `amnezia-rs` vs Go `ref-amneziawg`.
#
# Runs a configurable matrix of peer pairs (Rust/Go, pure WireGuard vs the full
# AmneziaWG obfuscation set) in isolated network namespaces with iperf3, both
# directions, TCP and UDP, N times each, and records throughput plus the CPU
# consumption of the two tunnel daemons (summed over all their threads).
#
# This is a reproducible *host* (KVM) baseline. It is NOT a CHR/RouterOS
# benchmark: the CHR free licence caps forwarding at ~1 Mbit/s (documented in
# docs/mikrotik-routeros.md) and must not be read as a performance number.
#
# Matrix (server is peer A / responder, client is peer B / initiator):
#   rust-go-pure   server=Go   client=Rust   no AWG params
#   rust-go-awg    server=Go   client=Rust   full AWG set (awg-config.{a,b})
#   go-rust-awg    server=Rust client=Go     full AWG set (awg-config.{a,b})
#   rust-rust-awg  server=Rust client=Rust   full AWG set (awg-config.{a,b})
#   go-go-pure     server=Go   client=Go     no AWG params   (reference)
#   go-go-awg      server=Go   client=Go     full AWG set
#
# Isolation matches the interop gates: the script re-execs itself inside a
# fresh user+mount+net+pid namespace (`unshare -Urmnp --fork --mount-proc
# --map-root-user`, sudo fallback), mounts tmpfs on /run for the UAPI sockets,
# and the PID namespace guarantees no daemon survives.
#
# Usage:  bash tests/perf/bench.sh
# Env overrides:
#   AWG_PERF_BIN / AWG_PERF_REF / AWG_PERF_WG   artifact paths
#   AWG_PERF_DURATION=10                        iperf3 seconds per run
#   AWG_PERF_RUNS=3                             runs per (config,proto,dir)
#   AWG_PERF_UDP_BW=1G                          UDP offered rate
#   AWG_PERF_TCP_STREAMS=1                      TCP parallel streams
#   WG_MTU=1420                                 TUN MTU for both peers (default 1420)
#   AWG_PERF_CONFIGS="rust-go-pure rust-go-awg go-rust-awg rust-rust-awg go-go-pure go-go-awg"
#                     also: rust-rust-pure, go-rust-pure (cell = client-server)
#   AWG_PERF_OUT=${TMPDIR:-/tmp}/amnezia-rs-perf-<ts>  raw logs + results.tsv
#
set -uo pipefail
export LC_ALL=C

SELF="$(readlink -f "${BASH_SOURCE[0]}")"
ROOT="$(cd "$(dirname "$SELF")/../.." && pwd)"
FIXDIR="$ROOT/tests/interop"

if [ "${AWG_PERF_INNER:-0}" != "1" ]; then
    BIN="${AWG_PERF_BIN:-$ROOT/target/x86_64-unknown-linux-musl/release/amnezia-rs}"
    REF="${AWG_PERF_REF:-${TMPDIR:-/tmp}/amnezia-rs-refs/ref-amneziawg}"
    WG="${AWG_PERF_WG:-$ROOT/third_party/amneziawg-tools/src/wg}"

    for tool in ip ping socat unshare xxd base64 awk python3 timeout date; do
        command -v "$tool" >/dev/null 2>&1 || { echo "error: missing required tool: $tool" >&2; exit 1; }
    done
    IPERF3="$(command -v iperf3 2>/dev/null || true)"
    [ -n "$IPERF3" ] || { echo "error: iperf3 is required for the perf baseline" >&2; exit 1; }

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
    [ -x "$REF" ] || { echo "error: Go ref daemon not found: $REF (build third_party/amneziawg-go or set AWG_PERF_REF)" >&2; exit 1; }
    [ -x "$WG" ]  || { echo "error: wg/awg key tool not found: $WG" >&2; exit 1; }

    OUTDIR="${AWG_PERF_OUT:-${TMPDIR:-/tmp}/amnezia-rs-perf-$(date +%Y%m%d-%H%M%S)}"
    mkdir -p "$OUTDIR"

    ENVV=(
        AWG_PERF_INNER=1 AWG_PERF_BIN="$BIN" AWG_PERF_REF="$REF" AWG_PERF_WG="$WG"
        AWG_PERF_ROOT="$ROOT" AWG_PERF_FIXDIR="$FIXDIR" AWG_PERF_OUT="$OUTDIR"
        AWG_PERF_IPERF3="$IPERF3"
        AWG_PERF_DURATION="${AWG_PERF_DURATION:-10}"
        AWG_PERF_RUNS="${AWG_PERF_RUNS:-3}"
        AWG_PERF_UDP_BW="${AWG_PERF_UDP_BW:-1G}"
        AWG_PERF_TCP_STREAMS="${AWG_PERF_TCP_STREAMS:-1}"
        AWG_PERF_CONFIGS="${AWG_PERF_CONFIGS:-rust-go-pure rust-go-awg go-rust-awg rust-rust-awg go-go-pure go-go-awg}"
        WG_MTU="${WG_MTU:-1420}"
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
BIN="${AWG_PERF_BIN:?}"; REF="${AWG_PERF_REF:?}"; WG="${AWG_PERF_WG:?}"
OUTDIR="${AWG_PERF_OUT:?}"; IPERF3="${AWG_PERF_IPERF3:?}"
DURATION="${AWG_PERF_DURATION:-10}"
RUNS="${AWG_PERF_RUNS:-3}"
UDP_BW="${AWG_PERF_UDP_BW:-1G}"
TCP_STREAMS="${AWG_PERF_TCP_STREAMS:-1}"
CONFIGS="${AWG_PERF_CONFIGS:-rust-go-pure rust-go-awg go-rust-awg rust-rust-awg go-go-pure go-go-awg}"
WG_MTU="${WG_MTU:-1420}"
export WG_MTU
HZ="$(getconf CLK_TCK 2>/dev/null || echo 100)"

NS_A="awgperf-a"          # peer A (responder / "server")
NS_B="awgperf-b"          # peer B (initiator / "client")
VETH_A="awgperf-va"
VETH_B="awgperf-vb"
TRANS_A="10.77.0.1"
TRANS_B="10.77.0.2"
WG_A="10.0.0.1"
WG_B="10.0.0.2"
PORT=51830
TPORT=5202
VETH_MTU=1700

CFG_ON_A="$FIXDIR/awg-config.a"
CFG_ON_B="$FIXDIR/awg-config.b"

RESULTS="$OUTDIR/results.tsv"
: > "$RESULTS"

mount -t tmpfs tmpfs /run 2>/dev/null || { echo "error: cannot mount tmpfs on /run" >&2; exit 1; }
mkdir -p /run/amneziawg
RUNDIR="$(mktemp -d /run/awg-perf.XXXXXX)"
SOCKDIR="/run/amneziawg"

PIDS=()
PID_A=""; PID_B=""
FAILED=0

ok()  { echo "  PASS: $*"; }
bad() { echo "  FAIL: $*" >&2; FAILED=$((FAILED + 1)); }
info(){ echo; echo "== $*"; }

# --- UAPI + key helpers ----------------------------------------------------

newkey() { "$WG" genkey; }
pub_of() { printf '%s\n' "$1" | "$WG" pubkey; }
hex32()  { printf '%s' "$1" | base64 -d | xxd -p -c 32; }

uapi_set() {
    local iface="$1"; shift
    { printf 'set=1\n'; local l; for l in "$@"; do printf '%s\n' "$l"; done; printf '\n'; } \
        | timeout 5 socat - UNIX-CONNECT:"$SOCKDIR/$iface.sock"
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

# --- CPU accounting ---------------------------------------------------------

# utime+stime in clock ticks, summed over every thread of the process.
cpu_ticks() {
    local pid="$1" f total=0 v
    [ -d "/proc/$pid/task" ] || { echo 0; return; }
    for f in /proc/"$pid"/task/*/stat; do
        [ -r "$f" ] || continue
        v="$(awk '{ s=$0; sub(/^.*\) /,"",s); split(s,a," "); print a[12]+a[13] }' "$f" 2>/dev/null)"
        total=$(( total + ${v:-0} ))
    done
    echo "$total"
}

cpu_pct() { # ticks elapsed_s -> percent (100% == one core)
    awk -v t="$1" -v hz="$HZ" -v e="$2" 'BEGIN{ if(e<=0){print "0.0"} else printf "%.1f",(t/hz)/e*100 }'
}

# --- cell lifecycle --------------------------------------------------------

cleanup() {
    local p ns
    for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null; done
    PIDS=()
    for ns in "$NS_A" "$NS_B"; do
        ip netns pids "$ns" 2>/dev/null | xargs -r kill -9 2>/dev/null
        ip netns del "$ns" 2>/dev/null
    done
    ip link del "$VETH_A" 2>/dev/null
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

teardown_cell() {
    local p ns
    for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null; done
    PIDS=()
    for ns in "$NS_A" "$NS_B"; do
        ip netns pids "$ns" 2>/dev/null | xargs -r kill -9 2>/dev/null
        ip netns del "$ns" 2>/dev/null
    done
    ip link del "$VETH_A" 2>/dev/null
    PID_A=""; PID_B=""
    return 0
}

start_daemon() { # ns iface bin log -> $DAEMON_PID
    local ns="$1" iface="$2" bin="$3" log="$4"
    ip netns exec "$ns" "$bin" -f "$iface" >>"$log" 2>&1 &
    DAEMON_PID=$!
    disown "$DAEMON_PID" 2>/dev/null
}

configure_peer() { # iface priv_hex pub_hex endpoint keepalive configfile
    local iface="$1" priv="$2" pub="$3" ep="$4" ka="$5" cfg="$6" out line
    local lines=()
    if [ -n "$cfg" ] && [ -r "$cfg" ]; then
        while IFS= read -r line || [ -n "$line" ]; do
            case "$line" in ''|'#'*) continue;; esac
            lines+=("$line")
        done < "$cfg"
    fi
    out="$(uapi_set "$iface" "${lines[@]}" \
        "private_key=$priv" \
        "listen_port=$PORT" \
        "replace_peers=true" \
        "public_key=$pub" \
        "endpoint=$ep" \
        "allowed_ip=10.0.0.0/24" \
        "persistent_keepalive_interval=$ka")"
    printf '%s' "$out" | grep -q '^errno=0' || {
        echo "    set on $iface returned: $(printf '%s' "$out" | tr '\n' ' ')" >&2
        return 1
    }
    return 0
}

wait_handshake() {
    local i a b ah=0 bh=0
    for i in $(seq 1 100); do
        a="$(hs_sec awgsrv)"; b="$(hs_sec awgcli)"
        is_pos_int "$a" && ah=1
        is_pos_int "$b" && bh=1
        [ "$ah" = 1 ] && [ "$bh" = 1 ] && return 0
        sleep 0.1
    done
    return 1
}

# --- iperf3 ----------------------------------------------------------------

parse_iperf() { # json_file proto
    python3 - "$1" "$2" <<'PY'
import json, math, sys
f, proto = sys.argv[1], sys.argv[2]
def is_num(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)
try:
    with open(f) as fh:
        d = json.load(fh)
except Exception:
    print("ERR 0 0 0"); sys.exit(0)
if not isinstance(d, dict) or "error" in d:
    print("ERR 0 0 0"); sys.exit(0)
end = d.get("end")
if not isinstance(end, dict):
    print("ERR 0 0 0"); sys.exit(0)
r = end.get("sum_received")
if not isinstance(r, dict) or not r:
    r = end.get("sum")
if not isinstance(r, dict):
    print("ERR 0 0 0"); sys.exit(0)
bps = r.get("bits_per_second")
if not is_num(bps) or bps <= 0:
    print("ERR 0 0 0"); sys.exit(0)
if proto == "tcp":
    print("OK %.2f 0 0" % (bps / 1e6))
else:
    # For UDP, sum_sent is the offered rate; sum_received is what actually
    # arrived at the far TUN, which is the comparable throughput number
    # (falling back to end["sum"] when sum_received is absent).
    packets = r.get("packets")
    if isinstance(packets, bool) or not isinstance(packets, int) or packets <= 0:
        print("ERR 0 0 0"); sys.exit(0)
    lost_pct = r.get("lost_percent", 100.0)
    jitter = r.get("jitter_ms", 0.0)
    if not is_num(lost_pct) or lost_pct < 0 or not is_num(jitter) or jitter < 0:
        print("ERR 0 0 0"); sys.exit(0)
    print("OK %.2f %.3f %.3f" % (bps / 1e6, lost_pct, jitter))
PY
}

run_one() { # slug proto dir src_ns dst_ns dst_ip run
    local slug="$1" proto="$2" dir="$3" src_ns="$4" dst_ns="$5" dst_ip="$6" run="$7"
    local tag="${slug}_${proto}_${dir//->/_}_r${run}"
    local srv_log="$OUTDIR/iperf-${tag}.srv.log"
    local cli_json="$OUTDIR/iperf-${tag}.json"
    local iperf_timeout=$((DURATION + 30))
    local srv_pid rc=0 parsed st mbps loss jit
    local t0 t1 c0a c1a c0b c1b dA dB ela ca cb ct
    local args

    ip netns exec "$dst_ns" timeout -k 5 "$((iperf_timeout + 5))" "$IPERF3" -s -1 -4 -p "$TPORT" >"$srv_log" 2>&1 &
    srv_pid=$!; PIDS+=("$srv_pid")
    sleep 1

    if [ "$proto" = tcp ]; then
        args=(-c "$dst_ip" -4 -p "$TPORT" -t "$DURATION" -P "$TCP_STREAMS" -J)
    else
        args=(-c "$dst_ip" -4 -p "$TPORT" -u -b "$UDP_BW" -t "$DURATION" -J)
    fi

    t0="$(date +%s%N)"; c0a="$(cpu_ticks "$PID_A")"; c0b="$(cpu_ticks "$PID_B")"
    ip netns exec "$src_ns" timeout -k 5 "$iperf_timeout" "$IPERF3" "${args[@]}" >"$cli_json" 2>&1 || rc=$?
    t1="$(date +%s%N)"; c1a="$(cpu_ticks "$PID_A")"; c1b="$(cpu_ticks "$PID_B")"
    if [ "$rc" -ne 0 ]; then
        kill "$srv_pid" 2>/dev/null || true
    fi
    wait "$srv_pid" 2>/dev/null
    if [ "$rc" -ne 0 ]; then
        bad "$slug $proto $dir r$run: iperf3 failed (rc=$rc; see $cli_json)"
        return 1
    fi

    ela="$(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.3f",(b-a)/1e9}')"
    dA=$((c1a - c0a)); dB=$((c1b - c0b))
    ca="$(cpu_pct "$dA" "$ela")"; cb="$(cpu_pct "$dB" "$ela")"
    ct="$(awk -v a="$ca" -v b="$cb" 'BEGIN{printf "%.1f",a+b}')"

    parsed="$(parse_iperf "$cli_json" "$proto")"
    read -r st mbps loss jit <<<"$parsed"
    if [ "$st" != "OK" ]; then
        bad "$slug $proto $dir r$run: iperf3 failed (see $cli_json)"
        return 1
    fi
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$slug" "$proto" "$dir" "$run" "$mbps" "$loss" "$jit" "$ca" "$cb" "$ct" >>"$RESULTS"
    printf '    %-14s %-3s %-13s r%d: %8s Mbit/s  loss %6s%%  jitter %7s ms  cpu srv %5s%% cli %5s%% tot %6s%%\n' \
        "$slug" "$proto" "$dir" "$run" "$mbps" "$loss" "$jit" "$ca" "$cb" "$ct"
}

# --- one configuration cell -------------------------------------------------

run_config() { # slug srv_impl cli_impl cfg_srv cfg_cli cfg_label
    local slug="$1" srv_impl="$2" cli_impl="$3" cfg_srv="$4" cfg_cli="$5" cfg_label="$6"
    local bin_a bin_b log_a log_b exe_a exe_b
    local A_PRIV A_PUB B_PRIV B_PUB A_PRIV_H A_PUB_H B_PRIV_H B_PUB_H
    local proto dir src_ns dst_ns dst_ip r

    info "CONFIG $slug: server=$(impl_name "$srv_impl") client=$(impl_name "$cli_impl") [$cfg_label]"
    bin_a="$(impl_bin "$srv_impl")"; bin_b="$(impl_bin "$cli_impl")"
    log_a="$RUNDIR/$slug-a.log"; log_b="$RUNDIR/$slug-b.log"

    teardown_cell
    if ! setup_cell; then bad "$slug: namespace/veth setup failed"; return 1; fi

    start_daemon "$NS_A" awgsrv "$bin_a" "$log_a"; PID_A="$DAEMON_PID"; PIDS+=("$PID_A")
    start_daemon "$NS_B" awgcli "$bin_b" "$log_b"; PID_B="$DAEMON_PID"; PIDS+=("$PID_B")

    if ! wait_sock awgsrv || ! wait_sock awgcli; then
        bad "$slug: UAPI sockets did not appear"; dump_logs; teardown_cell; return 1
    fi
    if ! wait_link "$NS_A" awgsrv || ! wait_link "$NS_B" awgcli; then
        bad "$slug: TUN devices did not appear"; dump_logs; teardown_cell; return 1
    fi

    exe_a="$(readlink -f "/proc/$PID_A/exe" 2>/dev/null)"
    exe_b="$(readlink -f "/proc/$PID_B/exe" 2>/dev/null)"
    if [ "$exe_a" = "$(readlink -f "$bin_a")" ] && [ "$exe_b" = "$(readlink -f "$bin_b")" ]; then
        ok "$slug: binaries verified (A=$(basename "$exe_a"), B=$(basename "$exe_b"))"
    else
        bad "$slug: binary mismatch (A=$exe_a want=$bin_a, B=$exe_b want=$bin_b)"
        dump_logs; teardown_cell; return 1
    fi

    ip netns exec "$NS_A" ip addr add "$WG_A/24" dev awgsrv
    ip netns exec "$NS_A" ip link set awgsrv mtu "$WG_MTU" up
    ip netns exec "$NS_B" ip addr add "$WG_B/24" dev awgcli
    ip netns exec "$NS_B" ip link set awgcli mtu "$WG_MTU" up

    A_PRIV="$(newkey)"; A_PUB="$(pub_of "$A_PRIV")"
    B_PRIV="$(newkey)"; B_PUB="$(pub_of "$B_PRIV")"
    A_PRIV_H="$(hex32 "$A_PRIV")"; A_PUB_H="$(hex32 "$A_PUB")"
    B_PRIV_H="$(hex32 "$B_PRIV")"; B_PUB_H="$(hex32 "$B_PUB")"

    configure_peer awgsrv "$A_PRIV_H" "$B_PUB_H" "$TRANS_B:$PORT" 5 "$cfg_srv" \
        || { bad "$slug: failed to configure server"; dump_logs; teardown_cell; return 1; }
    configure_peer awgcli "$B_PRIV_H" "$A_PUB_H" "$TRANS_A:$PORT" 5 "$cfg_cli" \
        || { bad "$slug: failed to configure client"; dump_logs; teardown_cell; return 1; }

    if ! wait_handshake; then
        bad "$slug: no handshake within 10s"; dump_logs; teardown_cell; return 1
    fi
    ok "$slug: handshake up (server hs=$(hs_sec awgsrv), client hs=$(hs_sec awgcli))"

    # Warm up the data path so iperf3 does not pay for first-packet ARP.
    ip netns exec "$NS_A" ping -I awgsrv -c 2 -W 2 "$WG_B" >/dev/null 2>&1
    ip netns exec "$NS_B" ping -I awgcli -c 2 -W 2 "$WG_A" >/dev/null 2>&1
    sleep 0.3

    for proto in tcp udp; do
        for dir in "A->B" "B->A"; do
            if [ "$dir" = "A->B" ]; then
                src_ns="$NS_A"; dst_ns="$NS_B"; dst_ip="$WG_B"
            else
                src_ns="$NS_B"; dst_ns="$NS_A"; dst_ip="$WG_A"
            fi
            echo "  -- $slug / $proto / $dir"
            for r in $(seq 1 "$RUNS"); do
                run_one "$slug" "$proto" "$dir" "$src_ns" "$dst_ns" "$dst_ip" "$r"
            done
        done
    done

    teardown_cell
    return 0
}

dump_logs() {
    local f
    for f in "$RUNDIR"/*.log; do
        [ -f "$f" ] && { echo "---- $f ----" >&2; tail -20 "$f" >&2; }
    done
}

# --- aggregate + report -----------------------------------------------------

aggregate() {
    python3 - "$RESULTS" <<'PY'
import csv, sys, statistics as st
rows = []
with open(sys.argv[1]) as f:
    for line in f:
        p = line.rstrip("\n").split("\t")
        if len(p) != 10:
            continue
        rows.append(p)

def med(vals):
    return st.median(vals) if vals else float("nan")

keys = []
for r in rows:
    k = (r[0], r[1], r[2])
    if k not in keys:
        keys.append(k)

print()
print("=== AGGREGATE (median over runs) ===")
print("| config | proto | direction | Mbit/s | loss % | jitter ms | srv CPU% | cli CPU% | total CPU% |")
print("|---|---|---|---|---|---|---|---|---|")
for k in keys:
    sel = [r for r in rows if (r[0], r[1], r[2]) == k]
    mb = med([float(r[4]) for r in sel])
    lo = med([float(r[5]) for r in sel])
    ji = med([float(r[6]) for r in sel])
    ca = med([float(r[7]) for r in sel])
    cb = med([float(r[8]) for r in sel])
    ct = med([float(r[9]) for r in sel])
    print("| %s | %s | %s | %.1f | %.2f | %.2f | %.1f | %.1f | %.1f |" %
          (k[0], k[1], k[2], mb, lo, ji, ca, cb, ct))
print()
PY
}

# --- main ------------------------------------------------------------------

info "T4.1 host-KVM performance baseline"
info "Rust     : $BIN"
info "Go ref   : $REF"
info "keytool  : $WG"
info "iperf3   : $($IPERF3 --version 2>&1 | head -1)"
info "duration : ${DURATION}s/proto/dir, runs=$RUNS, UDP offered $UDP_BW, TCP streams $TCP_STREAMS, TUN MTU $WG_MTU"
info "output   : $OUTDIR"

for slug in $CONFIGS; do
    case "$slug" in
        rust-go-pure)   run_config "$slug" go   rust ""         ""         "pure WG";;
        rust-go-awg)    run_config "$slug" go   rust "$CFG_ON_A" "$CFG_ON_B" "full AWG";;
        go-go-pure)     run_config "$slug" go   go   ""         ""         "pure WG";;
        go-go-awg)      run_config "$slug" go   go   "$CFG_ON_A" "$CFG_ON_B" "full AWG";;
        rust-rust-pure) run_config "$slug" rust rust ""         ""         "pure WG";;
        rust-rust-awg)  run_config "$slug" rust rust "$CFG_ON_A" "$CFG_ON_B" "full AWG";;
        go-rust-pure)   run_config "$slug" rust go   ""         ""         "pure WG";;
        go-rust-awg)    run_config "$slug" rust go   "$CFG_ON_A" "$CFG_ON_B" "full AWG";;
        *) echo "unknown config: $slug" >&2; FAILED=$((FAILED + 1));;
    esac
done

aggregate

echo
echo "raw results: $RESULTS"
if [ "$FAILED" -eq 0 ]; then
    echo "PERF BASELINE COMPLETE: configs [$CONFIGS]"
    exit 0
else
    echo "PERF BASELINE FAILED: $FAILED error(s)" >&2
    exit 1
fi
