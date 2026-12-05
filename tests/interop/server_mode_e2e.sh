#!/usr/bin/env bash
#
# Multi-peer server mode interop test: `amnezia-rs` running from a converted
# multi-peer server `.conf` (no peer Endpoints, ListenPort=51820, full AWG
# obfuscation) accepts two concurrent clients — one Rust `amnezia-rs` (from a
# converted client `.conf`) and one Go `ref-amneziawg` — and passes
# bidirectional traffic (client <-> server and client <-> client via server).
#
# Usage: bash tests/interop/server_mode_e2e.sh
set -euo pipefail
export LC_ALL=C

SELF="$(readlink -f "${BASH_SOURCE[0]}")"
ROOT="$(cd "$(dirname "$SELF")/../.." && pwd)"
FIXDIR="$(cd "$(dirname "$SELF")" && pwd)"

if [ "${AWG_SRV_E2E_INNER:-0}" != "1" ]; then
    BIN="${AWG_E2E_BIN:-$ROOT/target/x86_64-unknown-linux-musl/release/amnezia-rs}"
    REF="${AWG_E2E_REF:-${TMPDIR:-/tmp}/amnezia-rs-refs/ref-amneziawg}"
    WG="${AWG_E2E_WG:-$ROOT/third_party/amneziawg-tools/src/wg}"

    for tool in ip ping socat unshare xxd base64 awk python3 timeout; do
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
    [ -x "$REF" ] || { echo "error: Go ref daemon not found: $REF" >&2; exit 1; }
    [ -x "$WG" ]  || { echo "error: wg/awg key tool not found: $WG" >&2; exit 1; }

    ENVV=(
        AWG_SRV_E2E_INNER=1 AWG_E2E_BIN="$BIN" AWG_E2E_REF="$REF" AWG_E2E_WG="$WG"
        AWG_E2E_FIXDIR="$FIXDIR"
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

BIN="${AWG_E2E_BIN:?}"; REF="${AWG_E2E_REF:?}"; WG="${AWG_E2E_WG:?}"
FIXDIR="${AWG_E2E_FIXDIR:?}"
CFG_B="$FIXDIR/awg-config.b"

NS_SRV="awgsrv-s"
NS_C1="awgsrv-c1"
NS_C2="awgsrv-c2"
VETH_MTU=1700
PORT=51820

mount -t tmpfs tmpfs /run 2>/dev/null || { echo "error: cannot mount tmpfs on /run" >&2; exit 1; }
mkdir -p /run/amneziawg
RUNDIR="$(mktemp -d /run/awg-srv-e2e.XXXXXX)"
SOCKDIR="/run/amneziawg"

PIDS=()
FAILED=0
ok()  { echo "  PASS: $*"; }
bad() { echo "  FAIL: $*" >&2; FAILED=$((FAILED + 1)); }

CLEANED=0
cleanup() {
    local rc=$?
    [ "$CLEANED" = 1 ] && return 0
    CLEANED=1
    local p ns f
    if [ "$rc" -ne 0 ] || [ "$FAILED" -ne 0 ]; then
        for f in "$RUNDIR"/*.log; do
            [ -f "$f" ] && { echo "--- $f ---" >&2; tail -n 30 "$f" >&2; }
        done
    fi
    for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done
    for ns in "$NS_SRV" "$NS_C1" "$NS_C2"; do
        ip netns pids "$ns" 2>/dev/null | xargs -r kill -9 2>/dev/null || true
        ip netns del "$ns" 2>/dev/null || true
    done
    rm -rf "$RUNDIR" 2>/dev/null || true
    return 0
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

newkey() { "$WG" genkey; }
pub_of() { printf '%s\n' "$1" | "$WG" pubkey; }
genpsk() { "$WG" genpsk; }
hex32()  { printf '%s' "$1" | base64 -d | xxd -p -c 32; }

uapi_set() {
    local iface="$1"; shift
    local sock="$SOCKDIR/$iface.sock"
    { printf 'set=1\n'; local l; for l in "$@"; do printf '%s\n' "$l"; done; printf '\n'; } \
        | timeout 5 socat - UNIX-CONNECT:"$sock"
}
uapi_get() { printf 'get=1\n\n' | timeout 5 socat - UNIX-CONNECT:"$SOCKDIR/$1.sock"; }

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

echo "== setting up 3-namespace bridge topology (server + Rust client + Go client)"
ip netns add "$NS_SRV"
ip netns add "$NS_C1"
ip netns add "$NS_C2"

ip link add br-s1 type veth peer name veth-c1
ip link add br-s2 type veth peer name veth-c2
ip link set br-s1 netns "$NS_SRV"
ip link set br-s2 netns "$NS_SRV"
ip link set veth-c1 netns "$NS_C1"
ip link set veth-c2 netns "$NS_C2"

ip netns exec "$NS_SRV" ip link add br0 type bridge
ip netns exec "$NS_SRV" ip link set br0 type bridge stp_state 0 2>/dev/null || true
ip netns exec "$NS_SRV" ip link set br-s1 master br0
ip netns exec "$NS_SRV" ip link set br-s2 master br0
ip netns exec "$NS_SRV" ip link set br-s1 up mtu "$VETH_MTU"
ip netns exec "$NS_SRV" ip link set br-s2 up mtu "$VETH_MTU"
ip netns exec "$NS_SRV" ip addr add 10.9.9.1/24 dev br0
ip netns exec "$NS_SRV" ip link set br0 up mtu "$VETH_MTU"
ip netns exec "$NS_SRV" ip link set lo up

ip netns exec "$NS_C1" ip addr add 10.9.9.2/24 dev veth-c1
ip netns exec "$NS_C1" ip link set veth-c1 up mtu "$VETH_MTU"
ip netns exec "$NS_C1" ip link set lo up

ip netns exec "$NS_C2" ip addr add 10.9.9.3/24 dev veth-c2
ip netns exec "$NS_C2" ip link set veth-c2 up mtu "$VETH_MTU"
ip netns exec "$NS_C2" ip link set lo up

if ! ip netns exec "$NS_C1" ping -c1 -W2 10.9.9.1 >/dev/null 2>&1 \
    || ! ip netns exec "$NS_C2" ping -c1 -W2 10.9.9.1 >/dev/null 2>&1; then
    bad "underlay bridge connectivity check failed"
    exit 1
fi
ok "underlay bridge connectivity verified"

SRV_PRIV="$(newkey)"; SRV_PUB="$(pub_of "$SRV_PRIV")"
C1_PRIV="$(newkey)";  C1_PUB="$(pub_of "$C1_PRIV")";   C1_PSK="$(genpsk)"
C2_PRIV="$(newkey)";  C2_PUB="$(pub_of "$C2_PRIV")";   C2_PSK="$(genpsk)"

cat > "$RUNDIR/server.conf" <<EOF
[Interface]
PrivateKey = $SRV_PRIV
Address = 10.8.0.1/24
ListenPort = $PORT
Jc = 3
Jmin = 24
Jmax = 64
S1 = 32
S2 = 48
S3 = 64
S4 = 128
H1 = 100000-100100
H2 = 200000-200100
H3 = 300000-300100
H4 = 400000-400100
I1 = <b 0xdeadbeef><r 128><t>
I2 = <rc 48>
I3 = <rd 16>
I4 = <dz 64>
I5 = <b 0x0a0b0c0d>
HeaderProtectionKey = 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
ContentPaddingAddition = 0-200
RekeyAfterTime = 120-140
RekeyTimeout = 5-7
RejectAfterTime = 180-200
KeepaliveTimeout = 10-15
MaxHandshakeAttempts = 18-20
RandomTrailers = on
DisableCookies = off

[Peer]
PublicKey = $C1_PUB
PresharedKey = $C1_PSK
AllowedIPs = 10.8.0.2/32

[Peer]
PublicKey = $C2_PUB
PresharedKey = $C2_PSK
AllowedIPs = 10.8.0.3/32
EOF

cat > "$RUNDIR/client1.conf" <<EOF
[Interface]
PrivateKey = $C1_PRIV
Address = 10.8.0.2/24
Jc = 3
Jmin = 24
Jmax = 64
S1 = 32
S2 = 48
S3 = 64
S4 = 128
H1 = 100000-100100
H2 = 200000-200100
H3 = 300000-300100
H4 = 400000-400100
I1 = <b 0xdeadbeef><r 128><t>
I2 = <rc 48>
I3 = <rd 16>
I4 = <dz 64>
I5 = <b 0x0a0b0c0d>
HeaderProtectionKey = 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
ContentPaddingAddition = 0-200
RekeyAfterTime = 120-140
RekeyTimeout = 5-7
RejectAfterTime = 180-200
KeepaliveTimeout = 10-15
MaxHandshakeAttempts = 18-20
RandomTrailers = on
DisableCookies = off

[Peer]
PublicKey = $SRV_PUB
PresharedKey = $C1_PSK
Endpoint = 10.9.9.1:$PORT
AllowedIPs = 10.8.0.0/24
PersistentKeepalive = 1
EOF

echo "== converting server and Rust client .conf profiles"
"$BIN" convert "$RUNDIR/server.conf" --out "$RUNDIR/server.uapi" --address-out "$RUNDIR/server.addr" \
    || { bad "failed to convert server.conf"; exit 1; }
"$BIN" convert "$RUNDIR/client1.conf" --out "$RUNDIR/client1.uapi" --address-out "$RUNDIR/client1.addr" \
    || { bad "failed to convert client1.conf"; exit 1; }

if grep -q '^listen_port=51820$' "$RUNDIR/server.uapi" && ! grep -q '^endpoint=' "$RUNDIR/server.uapi"; then
    ok "server.conf converted cleanly with listen_port=51820 and no peer endpoints"
else
    bad "server.uapi missing listen_port or unexpectedly has endpoint"
fi
if [ "$(cat "$RUNDIR/server.addr")" = "10.8.0.1/24" ]; then
    ok "server.addr is 10.8.0.1/24"
else
    bad "server.addr unexpected: $(cat "$RUNDIR/server.addr")"
fi
if [ -s "$RUNDIR/client1.uapi" ] && [ "$(cat "$RUNDIR/client1.addr")" = "10.8.0.2/24" ]; then
    ok "client1.conf converted cleanly (client1.addr=10.8.0.2/24)"
else
    bad "client1 conversion unexpected (addr=$(cat "$RUNDIR/client1.addr" 2>/dev/null || true))"
fi

echo "== starting server (Rust amnezia-rs) and two clients (Rust + Go)"
ip netns exec "$NS_SRV" "$BIN" -f awgsrv --config "$RUNDIR/server.uapi" >"$RUNDIR/srv.log" 2>&1 &
PID_SRV=$!; PIDS+=("$PID_SRV")
ip netns exec "$NS_C1" "$BIN" -f awgc1 --config "$RUNDIR/client1.uapi" >"$RUNDIR/c1.log" 2>&1 &
PID_C1=$!; PIDS+=("$PID_C1")
ip netns exec "$NS_C2" "$REF" -f awgc2 >"$RUNDIR/c2.log" 2>&1 &
PID_C2=$!; PIDS+=("$PID_C2")

for sock in awgsrv awgc1 awgc2; do
    wait_sock "$sock" || { bad "UAPI socket $sock did not appear"; exit 1; }
done
wait_link "$NS_SRV" awgsrv || { bad "TUN awgsrv did not appear"; exit 1; }
wait_link "$NS_C1" awgc1 || { bad "TUN awgc1 did not appear"; exit 1; }
wait_link "$NS_C2" awgc2 || { bad "TUN awgc2 did not appear"; exit 1; }

if [ "$(readlink -f "/proc/$PID_SRV/exe" 2>/dev/null || true)" = "$(readlink -f "$BIN")" ] \
    && [ "$(readlink -f "/proc/$PID_C1/exe" 2>/dev/null || true)" = "$(readlink -f "$BIN")" ] \
    && [ "$(readlink -f "/proc/$PID_C2/exe" 2>/dev/null || true)" = "$(readlink -f "$REF")" ]; then
    ok "binaries verified (server=Rust, client1=Rust, client2=Go)"
else
    bad "binary verification failed"
fi

ip netns exec "$NS_SRV" ip link set awgsrv up
ip netns exec "$NS_SRV" ip addr add "$(cat "$RUNDIR/server.addr")" dev awgsrv
ip netns exec "$NS_SRV" ip route replace 10.8.0.2/32 dev awgsrv
ip netns exec "$NS_SRV" ip route replace 10.8.0.3/32 dev awgsrv
ip netns exec "$NS_SRV" sysctl -qw net.ipv4.ip_forward=1 2>/dev/null || \
    ip netns exec "$NS_SRV" sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'

ip netns exec "$NS_C1" ip link set awgc1 up
ip netns exec "$NS_C1" ip addr add "$(cat "$RUNDIR/client1.addr")" dev awgc1

ip netns exec "$NS_C2" ip link set awgc2 up
ip netns exec "$NS_C2" ip addr add 10.8.0.3/24 dev awgc2

# Configure Go client via UAPI
c2_lines=()
while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in ''|'#'*) continue ;; esac
    c2_lines+=("$line")
done < "$CFG_B"
c2_out="$(uapi_set awgc2 "${c2_lines[@]}" \
    "private_key=$(hex32 "$C2_PRIV")" \
    "replace_peers=true" \
    "public_key=$(hex32 "$SRV_PUB")" \
    "preshared_key=$(hex32 "$C2_PSK")" \
    "endpoint=10.9.9.1:$PORT" \
    "allowed_ip=10.8.0.0/24" \
    "persistent_keepalive_interval=1")"
if grep -q '^errno=0' <<<"$c2_out"; then
    ok "Go client configured via UAPI"
else
    bad "Go client UAPI set failed: $c2_out"
fi

echo "== waiting up to 10s for both handshakes"
hs_ok=0
c1_hs=""; c2_hs=""; srv_hs_cnt="0"
for _ in $(seq 1 100); do
    c1_hs="$(uapi_get awgc1 | awk -F= '!f && $1=="last_handshake_time_sec"{v=$2; f=1} END{print v}' || true)"
    c2_hs="$(uapi_get awgc2 | awk -F= '!f && $1=="last_handshake_time_sec"{v=$2; f=1} END{print v}' || true)"
    srv_hs_cnt="$(uapi_get awgsrv | awk -F= '$1=="last_handshake_time_sec" && $2>0{c++} END{print c+0}' || true)"
    if [ "${c1_hs:-0}" -gt 0 ] 2>/dev/null \
        && [ "${c2_hs:-0}" -gt 0 ] 2>/dev/null \
        && [ "${srv_hs_cnt:-0}" -eq 2 ] 2>/dev/null; then
        hs_ok=1
        break
    fi
    sleep 0.1
done
if [ "$hs_ok" = 1 ]; then
    ok "server completed AWG handshakes with both Rust client and Go client"
else
    bad "handshakes incomplete within 10s (c1=${c1_hs:-?} c2=${c2_hs:-?} srv_peers=${srv_hs_cnt:-?})"
fi

# Verify server dynamically learned both client endpoints
if srv_uapi="$(uapi_get awgsrv)"; then
    if grep -q '^endpoint=10\.9\.9\.2:' <<<"$srv_uapi"; then
        ok "server learned Rust client endpoint"
    else
        bad "server missing Rust client endpoint"
    fi
    if grep -q '^endpoint=10\.9\.9\.3:' <<<"$srv_uapi"; then
        ok "server learned Go client endpoint"
    else
        bad "server missing Go client endpoint"
    fi
else
    bad "failed to query server UAPI state"
fi

ping_check() { # ns iface dst
    local ns="$1" iface="$2" dst="$3" out rc=0
    out="$(ip netns exec "$ns" ping -I "$iface" -c 5 -W 2 "$dst" 2>&1)" || rc=$?
    [ "$rc" -eq 0 ] && grep -Eq '5 packets transmitted, 5 (packets )?received, 0(\.0+)?% packet loss' <<<"$out"
}

echo "== verifying bidirectional ping and concurrent data transfer"
if ping_check "$NS_C1" awgc1 10.8.0.1; then ok "Rust client -> server ping 5/5 (0% loss)"; else bad "Rust client -> server ping failed"; fi
if ping_check "$NS_C2" awgc2 10.8.0.1; then ok "Go client -> server ping 5/5 (0% loss)"; else bad "Go client -> server ping failed"; fi
if ping_check "$NS_SRV" awgsrv 10.8.0.2; then ok "server -> Rust client ping 5/5 (0% loss)"; else bad "server -> Rust client ping failed"; fi
if ping_check "$NS_SRV" awgsrv 10.8.0.3; then ok "server -> Go client ping 5/5 (0% loss)"; else bad "server -> Go client ping failed"; fi
if ping_check "$NS_C1" awgc1 10.8.0.3; then ok "Rust client <-> Go client via server ping 5/5 (0% loss)"; else bad "Rust <-> Go client ping failed"; fi

# Bidirectional TCP payload verification between Rust client (10.8.0.2) and Go client (10.8.0.3) via server
cat > "$RUNDIR/tcp_srv.py" <<'PY'
import hashlib, socket, sys
port = int(sys.argv[1])
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", port))
s.listen(1)
s.settimeout(15)
c, _ = s.accept()
c.settimeout(15)
h = hashlib.sha256()
total = 0
while True:
    data = c.recv(65536)
    if not data:
        break
    h.update(data)
    total += len(data)
c.sendall(f"{total}:{h.hexdigest()}".encode())
c.close()
s.close()
PY
cat > "$RUNDIR/tcp_cli.py" <<'PY'
import hashlib, os, socket, sys
host, port, total = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
payload = os.urandom(65536) * (total // 65536)
want = f"{len(payload)}:{hashlib.sha256(payload).hexdigest()}"
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(15)
s.connect((host, port))
s.sendall(payload)
s.shutdown(socket.SHUT_WR)
got = b""
while True:
    chunk = s.recv(1024)
    if not chunk:
        break
    got += chunk
s.close()
assert got.decode() == want, f"mismatch: got={got!r} want={want!r}"
print("OK", len(payload))
PY

ip netns exec "$NS_C2" timeout -k 5 30 python3 "$RUNDIR/tcp_srv.py" 5250 &
srv_tcp=$!; PIDS+=("$srv_tcp")
sleep 0.3
if ip netns exec "$NS_C1" timeout -k 5 30 python3 "$RUNDIR/tcp_cli.py" 10.8.0.3 5250 4194304 >/dev/null; then
    ok "Rust client -> Go client via server 4 MiB TCP transfer verified (SHA-256)"
else
    bad "Rust client -> Go client TCP transfer failed"
    kill "$srv_tcp" 2>/dev/null || true
fi
wait "$srv_tcp" 2>/dev/null || true

ip netns exec "$NS_C1" timeout -k 5 30 python3 "$RUNDIR/tcp_srv.py" 5251 &
srv_tcp2=$!; PIDS+=("$srv_tcp2")
sleep 0.3
if ip netns exec "$NS_C2" timeout -k 5 30 python3 "$RUNDIR/tcp_cli.py" 10.8.0.2 5251 4194304 >/dev/null; then
    ok "Go client -> Rust client via server 4 MiB TCP transfer verified (SHA-256)"
else
    bad "Go client -> Rust client TCP transfer failed"
    kill "$srv_tcp2" 2>/dev/null || true
fi
wait "$srv_tcp2" 2>/dev/null || true

if [ "$FAILED" -eq 0 ]; then
    echo "SERVER MODE E2E PASSED: converted multi-peer server .conf handled Rust + Go clients with full AWG obfuscation"
    exit 0
else
    echo "SERVER MODE E2E FAILED: $FAILED assertion(s)" >&2
    exit 1
fi
