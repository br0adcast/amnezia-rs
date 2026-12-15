#!/bin/sh
# Verifies fail-closed sidecar default routing of docker/entrypoint.sh in an
# isolated Linux network namespace (`unshare`): actual kernel route selection
# (`ip route get` / `ip -6 route get`) with higher-metric (`metric 100`)
# underlay default routes, missing tunnel address families, and tunnel loss
# while the shared namespace stays alive.
#
#   sh tests/container/entrypoint_sidecar_netns.sh
set -eu
export LC_ALL=C

here=$(cd "$(dirname "$0")" && pwd)
entry="$here/../../docker/entrypoint.sh"

resolve_container_bin() {
    if [ -n "${AWG_CONTAINER_BIN:-}" ]; then
        printf '%s\n' "$AWG_CONTAINER_BIN"
        return 0
    fi
    for _cand in \
        "$here/../../target/debug/amnezia-rs" \
        "$here/../../target/release/amnezia-rs" \
        /usr/local/bin/amnezia-rs \
        /amnezia-rs
    do
        if [ -x "$_cand" ]; then
            printf '%s\n' "$_cand"
            return 0
        fi
    done
    echo "FAIL: amnezia-rs binary not found" >&2
    return 1
}
AWG_CONTAINER_BIN=$(resolve_container_bin) || exit 1
export AWG_CONTAINER_BIN

if [ "${AWG_SIDECAR_NETNS_INNER:-0}" != 1 ]; then
    self="$here/$(basename "$0")"
    require_netns=0
    if [ "${CI:-}" = true ] || [ "${AWG_REQUIRE_NETNS:-0}" = 1 ]; then
        require_netns=1
    fi
    if ! command -v unshare >/dev/null 2>&1; then
        if [ "$require_netns" = 1 ]; then
            echo "FAIL: unshare not available (required by CI / AWG_REQUIRE_NETNS)" >&2
            exit 1
        fi
        echo "skip: unshare not available"
        exit 0
    fi
    if unshare -Urmnp --fork --mount-proc --map-root-user test -r "$self" 2>/dev/null; then
        exec env AWG_SIDECAR_NETNS_INNER=1 AWG_CONTAINER_BIN="$AWG_CONTAINER_BIN" \
            unshare -Urmnp --fork --mount-proc --map-root-user \
            sh "$self"
    elif [ "$(id -u)" = 0 ] && unshare -mnp --fork --mount-proc test -r "$self" 2>/dev/null; then
        exec env AWG_SIDECAR_NETNS_INNER=1 AWG_CONTAINER_BIN="$AWG_CONTAINER_BIN" \
            unshare -mnp --fork --mount-proc \
            sh "$self"
    elif command -v sudo >/dev/null 2>&1 && sudo -n unshare -mnp --fork --mount-proc test -r "$self" 2>/dev/null; then
        exec sudo -n unshare -mnp --fork --mount-proc \
            env AWG_SIDECAR_NETNS_INNER=1 AWG_CONTAINER_BIN="$AWG_CONTAINER_BIN" sh "$self"
    elif command -v sudo >/dev/null 2>&1 && sudo -n unshare -rmnp --fork --mount-proc test -r "$self" 2>/dev/null; then
        exec sudo -n unshare -rmnp --fork --mount-proc \
            env AWG_SIDECAR_NETNS_INNER=1 AWG_CONTAINER_BIN="$AWG_CONTAINER_BIN" sh "$self"
    fi
    if [ "$require_netns" = 1 ]; then
        echo "FAIL: cannot create isolated net namespace (unprivileged unshare and sudo -n unshare unavailable)" >&2
        exit 1
    fi
    echo "skip: unprivileged user+net namespaces unavailable"
    exit 0
fi

# Inside the isolated mount+net namespace: provide a writable /var/run/amneziawg
# and /dev/net/tun so real-daemon `amnezia-rs container` tests can create TUNs
# and UAPI sockets without touching host state.
mount -t tmpfs tmpfs /run
if [ ! -L /var/run ]; then
    mount -t tmpfs tmpfs /var/run
fi
mkdir -p /var/run/amneziawg
if [ ! -e /dev/net/tun ]; then
    mkdir -p /dev/net 2>/dev/null || true
    mknod /dev/net/tun c 10 200 2>/dev/null || true
fi

K_PRIV="000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
K_P1="202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
K_P2="d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef"
K_P3="e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"

failed=0
ok()   { echo "ok   $1"; }
fail() { echo "FAIL $1: $2"; failed=1; }

assert_route_dev() { # label, ip_args, dst, want_dev
    out=$(ip $2 route get "$3" 2>&1) || { fail "$1" "route lookup failed: $out"; return; }
    case "$out" in
        *"dev $4 "*) ok "$1" ;;
        *) fail "$1" "expected dev $4, got: $out" ;;
    esac
}

assert_route_blocked() { # label, ip_args, dst
    if out=$(ip $2 route get "$3" 2>&1); then
        case "$out" in
            *unreachable*|*blackhole*|*prohibit*) ok "$1" ;;
            *) fail "$1" "expected blocked/unreachable route, got: $out" ;;
        esac
    else
        case "$out" in
            *"Network is unreachable"*|*"Network unreachable"*|*"No route to host"*|*"Host is unreachable"*) ok "$1" ;;
            *) fail "$1" "route lookup errored unexpectedly: $out" ;;
        esac
    fi
}

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/empty_config"

# Fake daemon: creates a real dummy interface named after the iface arg (and
# applies WG_MTU so low-MTU kernel behavior is exercised faithfully), then waits
# until killed (deleting the link on exit to simulate tunnel disappearance).
cat > "$WORK/fake-daemon" <<'EOF'
#!/bin/sh
set -eu
# Args: -f <iface> --config <conf>
iface=$2
ip link add "$iface" type dummy
if [ -n "${WG_MTU:-}" ]; then
    ip link set "$iface" mtu "$WG_MTU"
fi
trap 'ip link del "$iface" 2>/dev/null || true; exit 0' TERM INT
while true; do sleep 0.1; done
EOF
chmod +x "$WORK/fake-daemon"

cat > "$WORK/fake-daemon-early-exit" <<'EOF'
#!/bin/sh
exit 42
EOF
chmod +x "$WORK/fake-daemon-early-exit"

cat > "$WORK/fake-daemon-no-tun" <<'EOF'
#!/bin/sh
trap 'exit 0' TERM INT
while true; do sleep 0.1; done
EOF
chmod +x "$WORK/fake-daemon-no-tun"

# Minimal iptables stand-ins so entrypoint.sh runs cleanly inside unshare
# without needing kernel netfilter modules.
mkdir -p "$WORK/bin"
cat > "$WORK/bin/iptables-legacy" <<'EOF'
#!/bin/sh
exit 0
EOF
cp "$WORK/bin/iptables-legacy" "$WORK/bin/ip6tables-legacy"
chmod +x "$WORK/bin/iptables-legacy" "$WORK/bin/ip6tables-legacy"
PATH="$WORK/bin:$PATH"

reset_netns() {
    { echo 0 > /proc/sys/net/ipv6/conf/default/disable_ipv6; } 2>/dev/null || true
    for _if in awgsc0 eth0 ppp0 onl0 awgreal0 awgmid0 awghold0 awgport0 awgsrv0 awgsplit0; do
        ip link del "$_if" 2>/dev/null || true
    done
    rm -f /var/run/amneziawg/*.sock 2>/dev/null || true
    # Flush any surviving default / unreachable default routes between cases.
    for _t in 1 2 3 4; do ip route del default 2>/dev/null || break; done
    for _t in 1 2 3 4; do ip -6 route del default 2>/dev/null || break; done
}

wait_entrypoint_ready() { # ep_pid, logf
    _we_i=0
    while [ "$_we_i" -lt 80 ]; do
        if grep -q "setup complete; waiting on daemon" "$2" 2>/dev/null; then
            return 0
        fi
        if ! kill -0 "$1" 2>/dev/null; then
            return 0
        fi
        _we_i=$((_we_i + 1))
        sleep 0.05
    done
}

wait_real_ready() { # ep_pid, logf, iface
    _wr_i=0
    while [ "$_wr_i" -lt 100 ]; do
        if grep -q "ready: $3 up and policy installed" "$2" 2>/dev/null; then
            return 0
        fi
        if ! kill -0 "$1" 2>/dev/null; then
            return 0
        fi
        _wr_i=$((_wr_i + 1))
        sleep 0.05
    done
}

run_case() { # name, conf_body, addrs, check_fn, [extra_env...]
    cname=$1 cbody=$2 caddrs=$3 cfn=$4
    shift 4
    reset_netns
    ip link add eth0 type dummy
    ip link set eth0 up
    ip addr add 192.0.2.2/24 dev eth0
    ip -6 addr add 2001:db8:1::2/64 dev eth0
    # Higher-metric underlay defaults (metric 100) to test that `ip route replace`
    # does not leave a fallback default behind.
    ip route add default via 192.0.2.1 dev eth0 metric 100
    ip -6 route add default via 2001:db8:1::1 dev eth0 metric 100

    conf="$WORK/$cname.conf"
    printf '%s' "$cbody" > "$conf"
    logf="$WORK/$cname.log"
    env "$@" \
        AWG_BIN="$WORK/fake-daemon" \
        AWG_IFACE=awgsc0 \
        AWG_CONF="$conf" \
        AWG_CONFIG_DIR="$WORK/empty_config" \
        AWG_ADDR="$caddrs" \
        AWG_NAT=off \
        sh "$entry" > "$logf" 2>&1 &
    ep_pid=$!

    wait_entrypoint_ready "$ep_pid" "$logf"

    "$cfn" "$cname" "$ep_pid" "$logf"

    kill -TERM "$ep_pid" 2>/dev/null || true
    wait "$ep_pid" 2>/dev/null || true
    ip link del awgsc0 2>/dev/null || true
}

check_dual_v4ep() { # name, ep_pid, logf
    if ! grep -q "setup complete; waiting on daemon" "$3"; then
        fail "$1: setup" "entrypoint did not complete: $(cat "$3")"
        return
    fi
    assert_route_dev "$1: IPv4 internet via awgsc0" "" 203.0.113.10 awgsc0
    assert_route_dev "$1: IPv6 internet via awgsc0" "-6" 2001:db8:2::10 awgsc0
    assert_route_dev "$1: IPv4 endpoint pinned via eth0" "" 198.51.100.7 eth0
    # Simulate tunnel loss while shared sidecar netns stays alive.
    ip link del awgsc0
    assert_route_blocked "$1: IPv4 fails closed after tunnel loss" "" 203.0.113.10
    assert_route_blocked "$1: IPv6 fails closed after tunnel loss" "-6" 2001:db8:2::10
}

check_v6only_dual_allowed() { # name, ep_pid, logf
    if ! grep -q "setup complete; waiting on daemon" "$3"; then
        fail "$1: setup" "entrypoint did not complete: $(cat "$3")"
        return
    fi
    assert_route_dev "$1: IPv6 internet via awgsc0" "-6" 2001:db8:2::10 awgsc0
    assert_route_dev "$1: IPv6 endpoint pinned via eth0" "-6" 2001:db8:9::1 eth0
    assert_route_blocked "$1: missing IPv4 family blocked (no underlay fallback)" "" 203.0.113.10
    ip link del awgsc0
    assert_route_blocked "$1: IPv4 stays blocked after tunnel loss" "" 203.0.113.10
    assert_route_blocked "$1: IPv6 fails closed after tunnel loss" "-6" 2001:db8:2::10
}

check_v4only_dual_allowed() { # name, ep_pid, logf
    if ! grep -q "setup complete; waiting on daemon" "$3"; then
        fail "$1: setup" "entrypoint did not complete: $(cat "$3")"
        return
    fi
    assert_route_dev "$1: IPv4 internet via awgsc0" "" 203.0.113.10 awgsc0
    assert_route_dev "$1: IPv4 endpoint pinned via eth0" "" 198.51.100.7 eth0
    assert_route_blocked "$1: missing IPv6 family blocked (no underlay fallback)" "-6" 2001:db8:2::10
    ip link del awgsc0
    assert_route_blocked "$1: IPv4 fails closed after tunnel loss" "" 203.0.113.10
    assert_route_blocked "$1: IPv6 stays blocked after tunnel loss" "-6" 2001:db8:2::10
}

check_rejects_invalid_cidr() { # name, ep_pid, logf
    if wait "$2"; then
        fail "$1: exit status" "expected non-zero exit for invalid CIDR, got 0"
    else
        ok "$1: entrypoint exited non-zero"
    fi
    if grep -q "FATAL:.*failed to set allowed ip on line 5" "$3"; then
        ok "$1: logged FATAL line number"
    else
        fail "$1: FATAL message" "unexpected log: $(cat "$3")"
    fi
    if grep -q "::/+0" "$3"; then
        fail "$1: value redaction" "raw invalid CIDR echoed in log: $(cat "$3")"
    else
        ok "$1: raw invalid CIDR not logged"
    fi
    if ip link show awgsc0 >/dev/null 2>&1; then
        fail "$1: daemon not started" "awgsc0 was created despite invalid CIDR"
    else
        ok "$1: daemon did not start"
    fi
}

# 0. Negative self-test: assert_route_blocked must fail on invalid destinations
#    rather than treating arbitrary `ip` errors as blocked routes.
if (
    failed=0
    assert_route_blocked "self_test_invalid_dst" "" "not-an-ip" > "$WORK/self_test_blocked.out" 2>&1
    [ "$failed" -eq 1 ]
) && grep -q "^FAIL self_test_invalid_dst: route lookup errored unexpectedly:" "$WORK/self_test_blocked.out"; then
    ok "assert_route_blocked: negative self-test rejects invalid destination"
else
    fail "assert_route_blocked: negative self-test" "unexpectedly accepted invalid destination (out: $(cat "$WORK/self_test_blocked.out" 2>/dev/null || true))"
fi

run_case dual_v4ep \
    "private_key=$K_PRIV
public_key=$K_P1
endpoint=198.51.100.7:51820
allowed_ip=0.0.0.0/0
allowed_ip=::/0
" \
    "10.8.1.2/32 fd00::2/128" \
    check_dual_v4ep

run_case v6only_dual_allowed \
    "private_key=$K_PRIV
public_key=$K_P1
endpoint=[2001:db8:9::1]:51820
allowed_ip=0.0.0.0/0
allowed_ip=::/0
" \
    "fd00::2/128" \
    check_v6only_dual_allowed

run_case v4only_dual_allowed \
    "private_key=$K_PRIV
public_key=$K_P1
endpoint=198.51.100.7:51820
allowed_ip=0.0.0.0/0
allowed_ip=::/0
" \
    "10.8.1.2/32" \
    check_v4only_dual_allowed

run_case dual_v4ep_expanded_v6def \
    "private_key=$K_PRIV
public_key=$K_P1
endpoint=198.51.100.7:51820
allowed_ip=0.0.0.0/0
allowed_ip=0:0:0:0:0:0:0:0/0
" \
    "10.8.1.2/32 fd00::2/128" \
    check_dual_v4ep

run_case v4only_expanded_v6def \
    "private_key=$K_PRIV
public_key=$K_P1
endpoint=198.51.100.7:51820
allowed_ip=0.0.0.0/0
allowed_ip=0:0:0:0:0:0:0:0/0
" \
    "10.8.1.2/32" \
    check_v4only_dual_allowed

run_case reject_signed_v6def \
    "private_key=$K_PRIV
public_key=$K_P1
endpoint=198.51.100.7:51820
allowed_ip=0.0.0.0/0
allowed_ip=::/+0
" \
    "10.8.1.2/32 fd00::2/128" \
    check_rejects_invalid_cidr

# --- Issue #49 real-kernel netns regression scenarios ---

# 1. P1 #6: Single-family 0.0.0.0/0 blocks unrouted IPv6 by default
#    (AWG_BLOCK_UNROUTED_FAMILY=on), and pins an IPv6 endpoint first.
check_single_v4_blocks_v6() {
    if ! grep -q "setup complete; waiting on daemon" "$3"; then
        fail "$1: setup" "entrypoint did not complete: $(cat "$3")"
        return
    fi
    assert_route_dev "$1: IPv4 internet via awgsc0" "" 203.0.113.10 awgsc0
    assert_route_dev "$1: IPv4 endpoint pinned via eth0" "" 198.51.100.7 eth0
    assert_route_blocked "$1: unrouted IPv6 blocked by default" "-6" 2001:db8:2::10
    ip link del awgsc0
    assert_route_blocked "$1: IPv4 fails closed after tunnel loss" "" 203.0.113.10
    assert_route_blocked "$1: IPv6 stays blocked after tunnel loss" "-6" 2001:db8:2::10
}
run_case single_v4_blocks_v6 \
    "private_key=$K_PRIV
public_key=$K_P1
endpoint=198.51.100.7:51820
allowed_ip=0.0.0.0/0
" \
    "10.8.1.2/32" \
    check_single_v4_blocks_v6

check_single_v4_v6ep_blocks_v6() {
    if ! grep -q "setup complete; waiting on daemon" "$3"; then
        fail "$1: setup" "entrypoint did not complete: $(cat "$3")"
        return
    fi
    assert_route_dev "$1: IPv4 internet via awgsc0" "" 203.0.113.10 awgsc0
    assert_route_dev "$1: IPv6 endpoint pinned via eth0 before block" "-6" 2001:db8:9::1 eth0
    assert_route_blocked "$1: other IPv6 internet blocked" "-6" 2001:db8:2::10
}
run_case single_v4_v6ep_blocks_v6 \
    "private_key=$K_PRIV
public_key=$K_P1
endpoint=[2001:db8:9::1]:51820
allowed_ip=0.0.0.0/0
" \
    "10.8.1.2/32" \
    check_single_v4_v6ep_blocks_v6

# 2. P1 #6 opt-out: AWG_BLOCK_UNROUTED_FAMILY=off leaves IPv6 on eth0.
check_single_v4_optout_v6() {
    if ! grep -q "setup complete; waiting on daemon" "$3"; then
        fail "$1: setup" "entrypoint did not complete: $(cat "$3")"
        return
    fi
    assert_route_dev "$1: IPv4 internet via awgsc0" "" 203.0.113.10 awgsc0
    assert_route_dev "$1: IPv4 endpoint pinned via eth0" "" 198.51.100.7 eth0
    assert_route_dev "$1: unrouted IPv6 stays on eth0 with opt-out" "-6" 2001:db8:2::10 eth0
}
run_case single_v4_optout_v6 \
    "private_key=$K_PRIV
public_key=$K_P1
endpoint=198.51.100.7:51820
allowed_ip=0.0.0.0/0
" \
    "10.8.1.2/32" \
    check_single_v4_optout_v6 \
    AWG_BLOCK_UNROUTED_FAMILY=off

# 3. P1 #7: Split-default 0.0.0.0/1 + 128.0.0.0/1 pins endpoint, flushes
#    underlay default, blocks unrouted IPv6, and fails closed on tunnel loss.
check_split_default_v4() {
    if ! grep -q "setup complete; waiting on daemon" "$3"; then
        fail "$1: setup" "entrypoint did not complete: $(cat "$3")"
        return
    fi
    assert_route_dev "$1: lower half 10.20.30.40 via awgsc0" "" 10.20.30.40 awgsc0
    assert_route_dev "$1: upper half 203.0.113.10 via awgsc0" "" 203.0.113.10 awgsc0
    assert_route_dev "$1: IPv4 endpoint pinned via eth0" "" 198.51.100.7 eth0
    assert_route_blocked "$1: unrouted IPv6 blocked" "-6" 2001:db8:2::10
    ip link del awgsc0
    assert_route_blocked "$1: lower half fails closed after tunnel loss" "" 10.20.30.40
    assert_route_blocked "$1: upper half fails closed after tunnel loss" "" 203.0.113.10
}
run_case split_default_v4 \
    "private_key=$K_PRIV
public_key=$K_P1
endpoint=198.51.100.7:51820
allowed_ip=0.0.0.0/1
allowed_ip=128.0.0.0/1
" \
    "10.8.1.2/32" \
    check_split_default_v4

# 4. P1 #7: Split-tunnel allowed_ip overlapping peer endpoint pins endpoint
#    without flushing underlay default.
check_overlap_split() {
    if ! grep -q "setup complete; waiting on daemon" "$3"; then
        fail "$1: setup" "entrypoint did not complete: $(cat "$3")"
        return
    fi
    assert_route_dev "$1: overlapping endpoint pinned via eth0" "" 198.51.100.7 eth0
    assert_route_dev "$1: sibling in /24 routed via awgsc0" "" 198.51.100.8 awgsc0
    assert_route_dev "$1: unrelated internet stays on eth0" "" 203.0.113.10 eth0
}
run_case overlap_split \
    "private_key=$K_PRIV
public_key=$K_P1
endpoint=198.51.100.7:51820
allowed_ip=198.51.100.0/24
" \
    "10.8.1.2/32" \
    check_overlap_split

# A tunnel address creates a connected route even with disjoint AllowedIPs.
check_connected_overlap() {
    if ! grep -q "setup complete; waiting on daemon" "$3"; then
        fail "$1: setup" "entrypoint did not complete: $(cat "$3")"
        return
    fi
    assert_route_dev "$1: IPv4 endpoint still uses eth0" "" 198.51.100.7 eth0
    assert_route_dev "$1: IPv4 sibling uses tunnel" "" 198.51.100.8 awgsc0
    assert_route_dev "$1: IPv6 endpoint still uses eth0" "-6" 2001:db8:2::7 eth0
    assert_route_dev "$1: IPv6 sibling uses tunnel" "-6" 2001:db8:2::8 awgsc0
}
run_case connected_overlap \
    "private_key=$K_PRIV
public_key=$K_P1
endpoint=198.51.100.7:51820
allowed_ip=10.1.0.0/16
public_key=$K_P2
endpoint=[2001:db8:2::7]:51820
allowed_ip=fd00::/64
" \
    "198.51.100.2/24 2001:db8:2::2/64" \
    check_connected_overlap
assert_route_dev "connected_overlap: IPv4 after teardown" "" 198.51.100.7 eth0
assert_route_dev "connected_overlap: IPv6 after teardown" "-6" 2001:db8:2::7 eth0
if ip route show | grep -q '198\.51\.100\.7' || ip -6 route show | grep -q '2001:db8:2::7'; then
    fail "connected_overlap: teardown" "left an owned pin behind"
else
    ok "connected_overlap: removed owned pins"
fi

# 5. P1 #8: Multi-peer client pins ALL active endpoints and skips removed peer.
check_multi_peer() {
    if ! grep -q "setup complete; waiting on daemon" "$3"; then
        fail "$1: setup" "entrypoint did not complete: $(cat "$3")"
        return
    fi
    assert_route_dev "$1: peer 1 endpoint pinned via eth0" "" 198.51.100.7 eth0
    assert_route_dev "$1: peer 2 endpoint pinned via eth0" "" 203.0.113.9 eth0
    assert_route_dev "$1: removed peer IP goes via awgsc0 (not pinned)" "" 198.18.9.9 awgsc0
    assert_route_dev "$1: internet goes via awgsc0" "" 203.0.113.50 awgsc0
}
run_case multi_peer \
    "private_key=$K_PRIV
public_key=$K_P1
endpoint=198.51.100.7:51820
allowed_ip=0.0.0.0/1
public_key=$K_P2
endpoint=203.0.113.9:51820
allowed_ip=128.0.0.0/1
public_key=$K_P3
endpoint=198.18.9.9:51820
public_key=$K_P3
remove=true
" \
    "10.8.1.2/32" \
    check_multi_peer

# 6. P1 #8: P2P default route (`default dev ppp0`, no `via`) pins cleanly.
reset_netns
ip link add ppp0 type dummy
ip link set ppp0 up
ip addr add 198.18.1.2/32 dev ppp0
ip route add default dev ppp0
printf '%s' "private_key=$K_PRIV
public_key=$K_P1
endpoint=198.51.100.7:51820
allowed_ip=0.0.0.0/0
" > "$WORK/p2p.conf"
AWG_BIN="$WORK/fake-daemon" AWG_IFACE=awgsc0 AWG_CONF="$WORK/p2p.conf" \
    AWG_CONFIG_DIR="$WORK/empty_config" AWG_ADDR="10.8.1.2/32" AWG_NAT=off \
    sh "$entry" > "$WORK/p2p.log" 2>&1 &
ep_pid=$!
wait_entrypoint_ready "$ep_pid" "$WORK/p2p.log"
if grep -q "setup complete; waiting on daemon" "$WORK/p2p.log"; then
    assert_route_dev "p2p_default: IPv4 internet via awgsc0" "" 203.0.113.10 awgsc0
    assert_route_dev "p2p_default: endpoint pinned via ppp0" "" 198.51.100.7 ppp0
    ip link del awgsc0
    assert_route_blocked "p2p_default: IPv4 fails closed after tunnel loss" "" 203.0.113.10
else
    fail "p2p_default: setup" "entrypoint did not complete: $(cat "$WORK/p2p.log")"
fi
kill -TERM "$ep_pid" 2>/dev/null || true
wait "$ep_pid" 2>/dev/null || true
ip link del awgsc0 2>/dev/null || true

# 7. P1 #8: `onlink` default route (IPv4 and IPv6 /32 and /128 VPS style) pins cleanly.
reset_netns
ip link add onl0 type dummy
ip link set onl0 up
ip addr add 198.18.0.2/32 dev onl0
ip -6 addr add 2001:db8:2::2/128 dev onl0
ip route replace default via 198.18.0.1 dev onl0 onlink
ip -6 route replace default via 2001:db8:99::1 dev onl0 onlink
printf '%s' "private_key=$K_PRIV
public_key=$K_P1
endpoint=198.51.100.7:51820
allowed_ip=0.0.0.0/0
public_key=$K_P2
endpoint=[2001:db8:9::1]:51820
allowed_ip=::/0
" > "$WORK/onlink.conf"
AWG_BIN="$WORK/fake-daemon" AWG_IFACE=awgsc0 AWG_CONF="$WORK/onlink.conf" \
    AWG_CONFIG_DIR="$WORK/empty_config" AWG_ADDR="10.8.1.2/32 fd00::2/128" AWG_NAT=off \
    sh "$entry" > "$WORK/onlink.log" 2>&1 &
ep_pid=$!
wait_entrypoint_ready "$ep_pid" "$WORK/onlink.log"
if grep -q "setup complete; waiting on daemon" "$WORK/onlink.log"; then
    assert_route_dev "onlink_default: IPv4 internet via awgsc0" "" 203.0.113.10 awgsc0
    assert_route_dev "onlink_default: IPv6 internet via awgsc0" "-6" 2001:db8:2::10 awgsc0
    assert_route_dev "onlink_default: IPv4 endpoint pinned via onl0" "" 198.51.100.7 onl0
    assert_route_dev "onlink_default: IPv6 endpoint pinned via onl0" "-6" 2001:db8:9::1 onl0
    ip link del awgsc0
    assert_route_blocked "onlink_default: IPv4 fails closed after tunnel loss" "" 203.0.113.10
    assert_route_blocked "onlink_default: IPv6 fails closed after tunnel loss" "-6" 2001:db8:2::10
else
    fail "onlink_default: setup" "entrypoint did not complete: $(cat "$WORK/onlink.log")"
fi
kill -TERM "$ep_pid" 2>/dev/null || true
wait "$ep_pid" 2>/dev/null || true
ip link del awgsc0 2>/dev/null || true

# 8. P1 #8: Surviving sidecar netns restart — after run 1 flushes underlay
#    defaults and stops (deleting awgsc0), run 2 reuses the surviving /32 pin
#    and succeeds cleanly without any underlay default route.
reset_netns
ip link add eth0 type dummy
ip link set eth0 up
ip addr add 192.0.2.2/24 dev eth0
ip -6 addr add 2001:db8:1::2/64 dev eth0
ip route add default via 192.0.2.1 dev eth0 metric 100
ip -6 route add default via 2001:db8:1::1 dev eth0 metric 100
printf '%s' "private_key=$K_PRIV
public_key=$K_P1
endpoint=198.51.100.7:51820
allowed_ip=0.0.0.0/0
" > "$WORK/restart.conf"
# Run 1
AWG_BIN="$WORK/fake-daemon" AWG_IFACE=awgsc0 AWG_CONF="$WORK/restart.conf" \
    AWG_CONFIG_DIR="$WORK/empty_config" AWG_ADDR="10.8.1.2/32" AWG_NAT=off \
    sh "$entry" > "$WORK/restart1.log" 2>&1 &
ep_pid=$!
wait_entrypoint_ready "$ep_pid" "$WORK/restart1.log"
kill -TERM "$ep_pid" 2>/dev/null || true
wait "$ep_pid" 2>/dev/null || true
ip link del awgsc0 2>/dev/null || true
# Confirm netns has NO underlay default route left, while endpoint pin survived.
assert_route_blocked "sidecar_restart: fail-closed between restarts" "" 203.0.113.10
assert_route_dev "sidecar_restart: endpoint pin survived between restarts" "" 198.51.100.7 eth0
# Run 2 in the SAME surviving netns
AWG_BIN="$WORK/fake-daemon" AWG_IFACE=awgsc0 AWG_CONF="$WORK/restart.conf" \
    AWG_CONFIG_DIR="$WORK/empty_config" AWG_ADDR="10.8.1.2/32" AWG_NAT=off \
    sh "$entry" > "$WORK/restart2.log" 2>&1 &
ep_pid=$!
wait_entrypoint_ready "$ep_pid" "$WORK/restart2.log"
if grep -q "setup complete; waiting on daemon" "$WORK/restart2.log"; then
    assert_route_dev "sidecar_restart run 2: IPv4 internet via awgsc0" "" 203.0.113.10 awgsc0
    assert_route_dev "sidecar_restart run 2: endpoint still pinned via eth0" "" 198.51.100.7 eth0
    assert_route_blocked "sidecar_restart run 2: IPv6 stays blocked" "-6" 2001:db8:2::10
    ip link del awgsc0
    assert_route_blocked "sidecar_restart run 2: fails closed after tunnel loss" "" 203.0.113.10
else
    fail "sidecar_restart run 2: setup" "entrypoint did not complete: $(cat "$WORK/restart2.log")"
fi
kill -TERM "$ep_pid" 2>/dev/null || true
wait "$ep_pid" 2>/dev/null || true
ip link del awgsc0 2>/dev/null || true

# 9. P1 #9: Pre-existing $IFACE fails closed before daemon start.
reset_netns
ip link add awgsc0 type dummy
if AWG_BIN="$WORK/fake-daemon" AWG_IFACE=awgsc0 AWG_CONF="$WORK/restart.conf" \
        AWG_CONFIG_DIR="$WORK/empty_config" AWG_ADDR="10.8.1.2/32" AWG_NAT=off \
        sh "$entry" > "$WORK/preexist.log" 2>&1; then
    fail "preexist_iface" "expected non-zero exit when awgsc0 pre-exists"
elif grep -q "FATAL: awgsc0 already exists before daemon start" "$WORK/preexist.log"; then
    ok "preexist_iface: fails closed before starting daemon"
else
    fail "preexist_iface" "unexpected log: $(cat "$WORK/preexist.log")"
fi
ip link del awgsc0 2>/dev/null || true

# 10. P1 #10: Missing /proc/sys/net/ipv6 (ipv6.disable=1) with dual-stack profile.
check_ipv6_disabled_netns() {
    if ! grep -q "setup complete; waiting on daemon" "$3"; then
        fail "$1: setup" "entrypoint did not complete: $(cat "$3")"
        return
    fi
    assert_route_dev "$1: IPv4 internet via awgsc0" "" 203.0.113.10 awgsc0
    assert_route_dev "$1: IPv4 endpoint pinned via eth0" "" 198.51.100.7 eth0
}
run_case ipv6_disabled_netns \
    "private_key=$K_PRIV
public_key=$K_P1
endpoint=198.51.100.7:51820
allowed_ip=0.0.0.0/0
allowed_ip=::/0
" \
    "10.8.1.2/32 fd00::2/128" \
    check_ipv6_disabled_netns \
    AWG_PROC_SYS_IPV6="$WORK/no_such_ipv6"

# --- Issue #62 real-kernel netns regression scenarios ---

# 11. Bug #1: Dual-stack profile with WG_MTU=1200 (< 1280). Linux drops IPv6
#     from awgsc0 when MTU < 1280; entrypoint must skip IPv6 addr & non-default
#     IPv6 routes with WARN, keep IPv4 working, and still block IPv6 underlay.
check_dual_low_mtu() {
    if ! grep -q "setup complete; waiting on daemon" "$3"; then
        fail "$1: setup" "entrypoint did not complete: $(cat "$3")"
        return
    fi
    if grep -q "WARN: skipping IPv6 address fd00::2/128: awgsc0 MTU (1200)" "$3"; then
        ok "$1: warned skipping IPv6 address on low MTU"
    else
        fail "$1: IPv6 addr warn" "missing WARN in log: $(cat "$3")"
    fi
    if grep -q "WARN: skipping IPv6 route 2001:db8:42::/48: awgsc0 MTU (1200)" "$3"; then
        ok "$1: warned skipping non-default IPv6 route on low MTU"
    else
        fail "$1: IPv6 route warn" "missing WARN in log: $(cat "$3")"
    fi
    assert_route_dev "$1: IPv4 internet via awgsc0" "" 203.0.113.10 awgsc0
    assert_route_dev "$1: IPv4 endpoint pinned via eth0" "" 198.51.100.7 eth0
    assert_route_blocked "$1: IPv6 underlay blocked (unreachable ::/0)" "-6" 2001:db8:2::10
    assert_route_blocked "$1: skipped IPv6 prefix stays blocked" "-6" 2001:db8:42::1
    ip link del awgsc0
    assert_route_blocked "$1: IPv4 fails closed after tunnel loss" "" 203.0.113.10
    assert_route_blocked "$1: IPv6 stays blocked after tunnel loss" "-6" 2001:db8:2::10
}
run_case dual_low_mtu \
    "private_key=$K_PRIV
public_key=$K_P1
endpoint=198.51.100.7:51820
allowed_ip=0.0.0.0/0
allowed_ip=::/0
allowed_ip=2001:db8:42::/48
" \
    "10.8.1.2/32 fd00::2/128" \
    check_dual_low_mtu \
    WG_MTU=1200

# 12. Bug #1: Dual-stack profile with net.ipv6.conf.default.disable_ipv6=1
#     while conf.all.disable_ipv6=0 (eth0 keeps IPv6; newly created awgsc0
#     inherits disable_ipv6=1). Uses the real kernel sysctl when writable
#     (unshare) or an AWG_PROC_SYS_IPV6 fixture in read-only /proc/sys containers.
reset_netns
ip link add eth0 type dummy
ip link set eth0 up
ip addr add 192.0.2.2/24 dev eth0
ip -6 addr add 2001:db8:1::2/64 dev eth0
ip route add default via 192.0.2.1 dev eth0 metric 100
ip -6 route add default via 2001:db8:1::1 dev eth0 metric 100
printf '%s' "private_key=$K_PRIV
public_key=$K_P1
endpoint=198.51.100.7:51820
allowed_ip=0.0.0.0/0
allowed_ip=::/0
allowed_ip=2001:db8:42::/48
" > "$WORK/defdis.conf"
defdis_env=""
defdis_real=0
if { echo 1 > /proc/sys/net/ipv6/conf/default/disable_ipv6; } 2>/dev/null; then
    defdis_real=1
else
    mkdir -p "$WORK/proc_defdis/conf/all" "$WORK/proc_defdis/conf/default" "$WORK/proc_defdis/conf/awgsc0"
    echo 0 > "$WORK/proc_defdis/conf/all/disable_ipv6"
    echo 1 > "$WORK/proc_defdis/conf/default/disable_ipv6"
    echo 1 > "$WORK/proc_defdis/conf/awgsc0/disable_ipv6"
    defdis_env="AWG_PROC_SYS_IPV6=$WORK/proc_defdis"
fi
env ${defdis_env:+$defdis_env} \
    AWG_BIN="$WORK/fake-daemon" AWG_IFACE=awgsc0 AWG_CONF="$WORK/defdis.conf" \
    AWG_CONFIG_DIR="$WORK/empty_config" AWG_ADDR="10.8.1.2/32 fd00::2/128" AWG_NAT=off \
    sh "$entry" > "$WORK/defdis.log" 2>&1 &
ep_pid=$!
wait_entrypoint_ready "$ep_pid" "$WORK/defdis.log"
if grep -q "setup complete; waiting on daemon" "$WORK/defdis.log"; then
    if [ "$defdis_real" = 1 ]; then
        if [ "$(cat /proc/sys/net/ipv6/conf/awgsc0/disable_ipv6 2>/dev/null)" = 1 ] \
                && [ "$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null)" = 0 ]; then
            ok "dual_default_disable_ipv6: real kernel awgsc0/disable_ipv6=1 with all=0"
        else
            fail "dual_default_disable_ipv6: sysctl state" "unexpected disable_ipv6 sysctl values"
        fi
    fi
    if grep -q "WARN: skipping IPv6 address fd00::2/128: IPv6 is disabled on awgsc0" "$WORK/defdis.log"; then
        ok "dual_default_disable_ipv6: warned skipping IPv6 addr"
    else
        fail "dual_default_disable_ipv6: addr warn" "missing WARN: $(cat "$WORK/defdis.log")"
    fi
    if grep -q "WARN: skipping IPv6 route 2001:db8:42::/48: IPv6 is disabled on awgsc0" "$WORK/defdis.log"; then
        ok "dual_default_disable_ipv6: warned skipping non-default IPv6 route"
    else
        fail "dual_default_disable_ipv6: route warn" "missing WARN: $(cat "$WORK/defdis.log")"
    fi
    assert_route_dev "dual_default_disable_ipv6: IPv4 internet via awgsc0" "" 203.0.113.10 awgsc0
    assert_route_dev "dual_default_disable_ipv6: IPv4 endpoint pinned via eth0" "" 198.51.100.7 eth0
    assert_route_blocked "dual_default_disable_ipv6: IPv6 underlay blocked (unreachable ::/0)" "-6" 2001:db8:2::10
    assert_route_blocked "dual_default_disable_ipv6: skipped IPv6 prefix stays blocked" "-6" 2001:db8:42::1
    ip link del awgsc0
    assert_route_blocked "dual_default_disable_ipv6: IPv4 fails closed after tunnel loss" "" 203.0.113.10
    assert_route_blocked "dual_default_disable_ipv6: IPv6 stays blocked after tunnel loss" "-6" 2001:db8:2::10
else
    fail "dual_default_disable_ipv6: setup" "entrypoint did not complete: $(cat "$WORK/defdis.log")"
fi
kill -TERM "$ep_pid" 2>/dev/null || true
wait "$ep_pid" 2>/dev/null || true
ip link del awgsc0 2>/dev/null || true
if [ "$defdis_real" = 1 ]; then
    { echo 0 > /proc/sys/net/ipv6/conf/default/disable_ipv6; } 2>/dev/null || true
fi

# 13. Bug #2: IPv4-mapped IPv6 endpoint ([::ffff:198.51.100.7]:51820) + 0.0.0.0/0
#     pins 198.51.100.7 via eth0 (not looped into awgsc0) with outer headers 28.
check_mapped_v4_endpoint() {
    if ! grep -q "setup complete; waiting on daemon" "$3"; then
        fail "$1: setup" "entrypoint did not complete: $(cat "$3")"
        return
    fi
    if grep -q "outer headers 28" "$3"; then
        ok "$1: recognized IPv4 outer headers (28)"
    else
        fail "$1: outer headers" "expected outer headers 28 in: $(cat "$3")"
    fi
    assert_route_dev "$1: IPv4 internet via awgsc0" "" 203.0.113.10 awgsc0
    assert_route_dev "$1: mapped IPv4 endpoint pinned via eth0" "" 198.51.100.7 eth0
    assert_route_blocked "$1: unrouted IPv6 blocked" "-6" 2001:db8:2::10
}
run_case mapped_v4_endpoint \
    "private_key=$K_PRIV
public_key=$K_P1
endpoint=[::ffff:198.51.100.7]:51820
allowed_ip=0.0.0.0/0
" \
    "10.8.1.2/32" \
    check_mapped_v4_endpoint

# 14. Bug #10: Scoped IPv6 endpoint ([fe80::1%eth0]:51820 and numeric ifindex
#     [fe80::2%<idx>]:51820) + ::/0 pins via dev eth0; unknown zone fails closed.
check_scoped_v6_endpoint() {
    if ! grep -q "setup complete; waiting on daemon" "$3"; then
        fail "$1: setup" "entrypoint did not complete: $(cat "$3")"
        return
    fi
    assert_route_dev "$1: IPv6 internet via awgsc0" "-6" 2001:db8:2::10 awgsc0
    assert_route_dev "$1: scoped IPv6 endpoint pinned via eth0" "-6" fe80::1 eth0
    if ip -6 route show | grep -q "fe80::1 dev eth0"; then
        ok "$1: explicit fe80::1/128 dev eth0 route installed"
    else
        fail "$1: pinned route" "fe80::1 dev eth0 not found in: $(ip -6 route show)"
    fi
    assert_route_blocked "$1: unrouted IPv4 blocked" "" 203.0.113.10
}
run_case scoped_v6_name \
    "private_key=$K_PRIV
public_key=$K_P1
endpoint=[fe80::1%eth0]:51820
allowed_ip=::/0
" \
    "fd00::2/128" \
    check_scoped_v6_endpoint

reset_netns
ip link add eth0 type dummy
ip link set eth0 up
ip addr add 192.0.2.2/24 dev eth0
ip -6 addr add 2001:db8:1::2/64 dev eth0
ip route add default via 192.0.2.1 dev eth0 metric 100
ip -6 route add default via 2001:db8:1::1 dev eth0 metric 100
eth0_idx=$(ip -o link show eth0 | awk -F: '{ gsub(/ /, "", $1); print $1; exit }')
printf '%s' "private_key=$K_PRIV
public_key=$K_P1
endpoint=[fe80::2%${eth0_idx}]:51820
allowed_ip=::/0
" > "$WORK/scoped_num.conf"
AWG_BIN="$WORK/fake-daemon" AWG_IFACE=awgsc0 AWG_CONF="$WORK/scoped_num.conf" \
    AWG_CONFIG_DIR="$WORK/empty_config" AWG_ADDR="fd00::2/128" AWG_NAT=off \
    sh "$entry" > "$WORK/scoped_num.log" 2>&1 &
ep_pid=$!
wait_entrypoint_ready "$ep_pid" "$WORK/scoped_num.log"
if grep -q "setup complete; waiting on daemon" "$WORK/scoped_num.log"; then
    assert_route_dev "scoped_v6_ifindex: IPv6 internet via awgsc0" "-6" 2001:db8:2::10 awgsc0
    assert_route_dev "scoped_v6_ifindex: fe80::2 pinned via eth0 (ifindex $eth0_idx)" "-6" fe80::2 eth0
    assert_route_blocked "scoped_v6_ifindex: unrouted IPv4 blocked" "" 203.0.113.10
else
    fail "scoped_v6_ifindex: setup" "entrypoint did not complete: $(cat "$WORK/scoped_num.log")"
fi
kill -TERM "$ep_pid" 2>/dev/null || true
wait "$ep_pid" 2>/dev/null || true
ip link del awgsc0 2>/dev/null || true

# A matching scoped pin belongs to its original owner across shutdown and rollback.
reset_netns
ip link add eth0 type dummy
ip link set eth0 up
ip -6 addr add 2001:db8:1::2/64 dev eth0
ip -6 route add fe80::1/128 dev eth0 metric 123
original_pin=$(ip -6 route show | grep 'fe80::1 dev eth0')
for phase in shutdown rollback; do
    addr="fd00::2/128"
    borrowed_log="$WORK/borrowed-$phase.log"
    if [ "$phase" = rollback ]; then addr="ff00::1/128"; fi
    printf 'private_key=%s\npublic_key=%s\nendpoint=[fe80::1%%eth0]:51820\nallowed_ip=fe80::/96\n' \
        "$K_PRIV" "$K_P1" > "$WORK/borrowed.conf"
    AWG_BIN="$WORK/fake-daemon" AWG_IFACE=awgsc0 AWG_CONF="$WORK/borrowed.conf" \
        AWG_CONFIG_DIR="$WORK/empty_config" AWG_ADDR="$addr" AWG_NAT=off \
        sh "$entry" > "$borrowed_log" 2>&1 &
    ep_pid=$!
    wait_entrypoint_ready "$ep_pid" "$borrowed_log"
    if [ "$phase" = shutdown ]; then
        if grep -q 'setup complete' "$borrowed_log"; then
            assert_route_dev "borrowed pin: endpoint at readiness" "-6" fe80::1 eth0
        else
            fail "borrowed pin: setup" "did not reach readiness"
        fi
    elif ! grep -q 'FATAL: could not add addr' "$borrowed_log"; then
        fail "borrowed pin: rollback" "expected an address assignment error, got $(grep FATAL "$borrowed_log")"
    fi
    kill -TERM "$ep_pid" 2>/dev/null || true
    wait "$ep_pid" 2>/dev/null || true
    if [ "$(ip -6 route show | grep 'fe80::1 dev eth0')" = "$original_pin" ]; then
        ok "borrowed pin: original attributes preserved after $phase"
    else
        fail "borrowed pin: $phase" "operator route changed"
    fi
done

# 15. High-priority coverage gap: mid-setup fail_setup in client full-tunnel mode
#     flushes underlay defaults and leaves unreachable blocking routes (no underlay fallback).
#     A multicast address has valid CIDR syntax but cannot be assigned by Linux.
check_midsetup_fail_closed() {
    if wait "$2"; then
        fail "$1: exit status" "expected non-zero exit on mid-setup addr error, got 0"
    else
        ok "$1: entrypoint exited non-zero"
    fi
    if grep -q "FATAL: could not add addr ff00::1/128 on awgsc0" "$3"; then
        ok "$1: logged FATAL mid-setup error"
    else
        fail "$1: FATAL message" "unexpected log: $(cat "$3")"
    fi
    assert_route_blocked "$1: IPv4 blocked after mid-setup fail_setup (no eth0 fallback)" "" 203.0.113.10
    assert_route_blocked "$1: IPv6 blocked after mid-setup fail_setup (no eth0 fallback)" "-6" 2001:db8:2::10
    if ip link show awgsc0 >/dev/null 2>&1; then
        fail "$1: daemon cleanup" "awgsc0 still present after fail_setup"
    else
        ok "$1: daemon stopped and awgsc0 removed"
    fi
}
run_case midsetup_fail_closed \
    "private_key=$K_PRIV
public_key=$K_P1
endpoint=198.51.100.7:51820
allowed_ip=0.0.0.0/0
allowed_ip=::/0
" \
    "10.8.1.2/32 ff00::1/128" \
    check_midsetup_fail_closed

# 16. Issue #65: Early daemon exit before TUN creation in client full-tunnel mode
#     must leave a surviving sidecar namespace blocked (no underlay fallback).
reset_netns
ip link add eth0 type dummy
ip link set eth0 up
ip addr add 192.0.2.2/24 dev eth0
ip -6 addr add 2001:db8:1::2/64 dev eth0
ip route add default via 192.0.2.1 dev eth0 metric 100
ip -6 route add default via 2001:db8:1::1 dev eth0 metric 100
cat > "$WORK/early_exit.conf" <<EOF
private_key=$K_PRIV
public_key=$K_P1
endpoint=198.51.100.7:51820
allowed_ip=0.0.0.0/0
allowed_ip=::/0
EOF
early_rc=0
AWG_BIN="$WORK/fake-daemon-early-exit" AWG_IFACE=awgsc0 AWG_CONF="$WORK/early_exit.conf" \
    AWG_CONFIG_DIR="$WORK/empty_config" AWG_ADDR="10.8.1.2/32 fd00::2/128" AWG_NAT=off \
    sh "$entry" > "$WORK/early_exit.log" 2>&1 || early_rc=$?
if [ "$early_rc" -eq 42 ]; then
    ok "early_daemon_exit: preserves daemon exit status 42"
else
    fail "early_daemon_exit: exit status" "expected 42, got $early_rc (log: $(cat "$WORK/early_exit.log"))"
fi
assert_route_dev "early_daemon_exit: endpoint pinned via eth0" "" 198.51.100.7 eth0
assert_route_blocked "early_daemon_exit: IPv4 blocked (no underlay fallback)" "" 203.0.113.10
assert_route_blocked "early_daemon_exit: IPv6 blocked (no underlay fallback)" "-6" 2001:db8:2::10

# 17. Issue #65: TUN wait timeout in client full-tunnel mode must kill the
#     daemon and leave a surviving sidecar namespace blocked (no underlay fallback).
reset_netns
ip link add eth0 type dummy
ip link set eth0 up
ip addr add 192.0.2.2/24 dev eth0
ip -6 addr add 2001:db8:1::2/64 dev eth0
ip route add default via 192.0.2.1 dev eth0 metric 100
ip -6 route add default via 2001:db8:1::1 dev eth0 metric 100
timeout_rc=0
AWG_BIN="$WORK/fake-daemon-no-tun" AWG_IFACE=awgsc0 AWG_CONF="$WORK/early_exit.conf" \
    AWG_CONFIG_DIR="$WORK/empty_config" AWG_ADDR="10.8.1.2/32 fd00::2/128" AWG_NAT=off AWG_TUN_WAIT_TICKS=3 \
    sh "$entry" > "$WORK/tun_timeout.log" 2>&1 || timeout_rc=$?
if [ "$timeout_rc" -eq 1 ]; then
    ok "tun_wait_timeout: exited with status 1"
else
    fail "tun_wait_timeout: exit status" "expected 1, got $timeout_rc (log: $(cat "$WORK/tun_timeout.log"))"
fi
if grep -q "FATAL: awgsc0 did not appear" "$WORK/tun_timeout.log"; then
    ok "tun_wait_timeout: logged FATAL timeout"
else
    fail "tun_wait_timeout: FATAL log" "unexpected log: $(cat "$WORK/tun_timeout.log")"
fi
assert_route_dev "tun_wait_timeout: endpoint pinned via eth0" "" 198.51.100.7 eth0
assert_route_blocked "tun_wait_timeout: IPv4 blocked (no underlay fallback)" "" 203.0.113.10
assert_route_blocked "tun_wait_timeout: IPv6 blocked (no underlay fallback)" "-6" 2001:db8:2::10

# 18. Issue #72: Invalid WG_MTU after full-tunnel intent is known must preserve
#     the original FATAL error and leave the surviving namespace fail-closed.
reset_netns
ip link add eth0 type dummy
ip link set eth0 up
ip addr add 192.0.2.2/24 dev eth0
ip -6 addr add 2001:db8:1::2/64 dev eth0
ip route add default via 192.0.2.1 dev eth0 metric 100
ip -6 route add default via 2001:db8:1::1 dev eth0 metric 100
cat > "$WORK/invalid_mtu_v4.conf" <<EOF
private_key=$K_PRIV
public_key=$K_P1
endpoint=198.51.100.7:51820
allowed_ip=0.0.0.0/0
EOF
inv_mtu_rc=0
AWG_BIN="$WORK/fake-daemon" AWG_IFACE=awgsc0 AWG_CONF="$WORK/invalid_mtu_v4.conf" \
    AWG_CONFIG_DIR="$WORK/empty_config" AWG_ADDR="10.8.1.2/32" AWG_NAT=off WG_MTU=abc \
    sh "$entry" > "$WORK/invalid_wg_mtu.log" 2>&1 || inv_mtu_rc=$?
if [ "$inv_mtu_rc" -eq 1 ]; then
    ok "invalid_wg_mtu: exited with status 1"
else
    fail "invalid_wg_mtu: exit status" "expected 1, got $inv_mtu_rc (log: $(cat "$WORK/invalid_wg_mtu.log"))"
fi
if grep -q "FATAL: WG_MTU=abc is not an MTU" "$WORK/invalid_wg_mtu.log"; then
    ok "invalid_wg_mtu: preserved original FATAL error"
else
    fail "invalid_wg_mtu: FATAL log" "unexpected log: $(cat "$WORK/invalid_wg_mtu.log")"
fi
assert_route_blocked "invalid_wg_mtu: IPv4 blocked (no underlay fallback)" "" 203.0.113.10
assert_route_blocked "invalid_wg_mtu: unrouted IPv6 blocked (no underlay fallback)" "-6" 2001:db8:2::10

# 19. Issue #72: Invalid profile mtu= and late mtu= lines after full-tunnel intent
#     is known must also leave the surviving namespace blocked.
reset_netns
ip link add eth0 type dummy
ip link set eth0 up
ip addr add 192.0.2.2/24 dev eth0
ip -6 addr add 2001:db8:1::2/64 dev eth0
ip route add default via 192.0.2.1 dev eth0 metric 100
ip -6 route add default via 2001:db8:1::1 dev eth0 metric 100
cat > "$WORK/bad_prof_mtu.conf" <<EOF
mtu=bogus
private_key=$K_PRIV
public_key=$K_P1
endpoint=198.51.100.7:51820
allowed_ip=0.0.0.0/0
EOF
bad_prof_rc=0
AWG_BIN="$WORK/fake-daemon" AWG_IFACE=awgsc0 AWG_CONF="$WORK/bad_prof_mtu.conf" \
    AWG_CONFIG_DIR="$WORK/empty_config" AWG_ADDR="10.8.1.2/32" AWG_NAT=off \
    sh "$entry" > "$WORK/bad_prof_mtu.log" 2>&1 || bad_prof_rc=$?
if [ "$bad_prof_rc" -eq 1 ] && grep -q "starts with mtu=bogus, which is not an MTU" "$WORK/bad_prof_mtu.log"; then
    ok "invalid_profile_mtu: exited 1 with original FATAL error"
else
    fail "invalid_profile_mtu" "rc=$bad_prof_rc log=$(cat "$WORK/bad_prof_mtu.log")"
fi
assert_route_blocked "invalid_profile_mtu: IPv4 blocked (no underlay fallback)" "" 203.0.113.10
assert_route_blocked "invalid_profile_mtu: unrouted IPv6 blocked (no underlay fallback)" "-6" 2001:db8:2::10

reset_netns
ip link add eth0 type dummy
ip link set eth0 up
ip addr add 192.0.2.2/24 dev eth0
ip -6 addr add 2001:db8:1::2/64 dev eth0
ip route add default via 192.0.2.1 dev eth0 metric 100
ip -6 route add default via 2001:db8:1::1 dev eth0 metric 100
cat > "$WORK/late_mtu.conf" <<EOF
private_key=$K_PRIV
mtu=1400
public_key=$K_P1
endpoint=198.51.100.7:51820
allowed_ip=0.0.0.0/0
EOF
late_mtu_rc=0
AWG_BIN="$WORK/fake-daemon" AWG_IFACE=awgsc0 AWG_CONF="$WORK/late_mtu.conf" \
    AWG_CONFIG_DIR="$WORK/empty_config" AWG_ADDR="10.8.1.2/32" AWG_NAT=off \
    sh "$entry" > "$WORK/late_mtu.log" 2>&1 || late_mtu_rc=$?
if [ "$late_mtu_rc" -eq 1 ] && grep -q "FATAL: mtu=1400 is not the first line" "$WORK/late_mtu.log"; then
    ok "late_profile_mtu: exited 1 with original FATAL error"
else
    fail "late_profile_mtu" "rc=$late_mtu_rc log=$(cat "$WORK/late_mtu.log")"
fi
assert_route_blocked "late_profile_mtu: IPv4 blocked (no underlay fallback)" "" 203.0.113.10
assert_route_blocked "late_profile_mtu: unrouted IPv6 blocked (no underlay fallback)" "-6" 2001:db8:2::10

# 20. Issue #72: Existing live $IFACE tunnel must NOT be disrupted by duplicate
#     startup attempts (neither with valid MTU nor with invalid WG_MTU).
reset_netns
ip link add eth0 type dummy
ip link set eth0 up
ip addr add 192.0.2.2/24 dev eth0
ip route add 198.51.100.7/32 via 192.0.2.1 dev eth0
ip link add awgsc0 type dummy
ip link set awgsc0 up
ip addr add 10.8.1.2/32 dev awgsc0
ip route replace 0.0.0.0/0 dev awgsc0
preexist_rc=0
AWG_BIN="$WORK/fake-daemon" AWG_IFACE=awgsc0 AWG_CONF="$WORK/invalid_mtu_v4.conf" \
    AWG_CONFIG_DIR="$WORK/empty_config" AWG_ADDR="10.8.1.2/32" AWG_NAT=off \
    sh "$entry" > "$WORK/preexist_live.log" 2>&1 || preexist_rc=$?
if [ "$preexist_rc" -eq 1 ] && grep -q "FATAL: awgsc0 already exists before daemon start" "$WORK/preexist_live.log"; then
    ok "preexist_live_tunnel: duplicate start exits 1 with expected FATAL"
else
    fail "preexist_live_tunnel: duplicate start" "rc=$preexist_rc log=$(cat "$WORK/preexist_live.log")"
fi
assert_route_dev "preexist_live_tunnel: live tunnel route preserved on duplicate start" "" 203.0.113.10 awgsc0

preexist_mtu_rc=0
AWG_BIN="$WORK/fake-daemon" AWG_IFACE=awgsc0 AWG_CONF="$WORK/invalid_mtu_v4.conf" \
    AWG_CONFIG_DIR="$WORK/empty_config" AWG_ADDR="10.8.1.2/32" AWG_NAT=off WG_MTU=abc \
    sh "$entry" > "$WORK/preexist_live_mtu.log" 2>&1 || preexist_mtu_rc=$?
if [ "$preexist_mtu_rc" -eq 1 ] && grep -q "FATAL: WG_MTU=abc is not an MTU" "$WORK/preexist_live_mtu.log"; then
    ok "preexist_live_tunnel: invalid WG_MTU preserves original FATAL error"
else
    fail "preexist_live_tunnel: invalid WG_MTU" "rc=$preexist_mtu_rc log=$(cat "$WORK/preexist_live_mtu.log")"
fi
assert_route_dev "preexist_live_tunnel: live tunnel route preserved on invalid WG_MTU" "" 203.0.113.10 awgsc0
ip link del awgsc0 2>/dev/null || true

# --- Real-daemon (`AWG_BIN` unset) netns tests using `amnezia-rs` directly ---

# 21. Real full-tunnel `amnezia-rs container` (`memfd` + UAPI readiness +
#     `SIGTERM` ownership teardown including ip_forward restore).
reset_netns
ip link add eth0 type dummy
ip link set eth0 up
ip addr add 192.0.2.2/24 dev eth0
ip -6 addr add 2001:db8:1::2/64 dev eth0
ip route add default via 192.0.2.1 dev eth0 metric 100
ip -6 route add default via 2001:db8:1::1 dev eth0 metric 100
echo 0 > /proc/sys/net/ipv4/ip_forward
mkdir -p "$WORK/real_rt"
cat > "$WORK/real_full.conf" <<EOF
private_key=$K_PRIV
public_key=$K_P1
endpoint=198.51.100.7:51820
allowed_ip=0.0.0.0/0
EOF
(
    unset AWG_BIN
    AWG_CONF="$WORK/real_full.conf" \
        AWG_CONFIG_DIR="$WORK/empty_config" \
        AWG_RUNTIME_DIR="$WORK/real_rt" \
        AWG_NAT=off \
        AWG_ADDR="10.8.1.2/32" \
        sh "$entry" awgreal0
) > "$WORK/real_full.log" 2>&1 &
ep_pid=$!
wait_real_ready "$ep_pid" "$WORK/real_full.log" awgreal0
if grep -q "ready: awgreal0 up and policy installed" "$WORK/real_full.log"; then
    ok "real_full: ready logged"
    if grep -q "WG_CONFIG_FD" "$WORK/real_full.log"; then
        ok "real_full: used WG_CONFIG_FD memfd handoff"
    else
        fail "real_full: memfd handoff" "missing WG_CONFIG_FD in: $(cat "$WORK/real_full.log")"
    fi
    if grep -q "uapi: /var/run/amneziawg/awgreal0.sock ready" "$WORK/real_full.log"; then
        ok "real_full: UAPI socket readiness probed"
    else
        fail "real_full: UAPI readiness" "missing uapi ready in: $(cat "$WORK/real_full.log")"
    fi
    if [ -z "$(ls -A "$WORK/real_rt" 2>/dev/null)" ]; then
        ok "real_full: zero files written in AWG_RUNTIME_DIR"
    else
        fail "real_full: AWG_RUNTIME_DIR" "unexpected files: $(ls -la "$WORK/real_rt")"
    fi
    assert_route_dev "real_full: IPv4 internet via awgreal0" "" 203.0.113.10 awgreal0
    assert_route_dev "real_full: IPv4 endpoint pinned via eth0" "" 198.51.100.7 eth0
    assert_route_blocked "real_full: unrouted IPv6 blocked" "-6" 2001:db8:2::10
    if [ "$(cat /proc/sys/net/ipv4/ip_forward)" = 1 ]; then
        ok "real_full: ip_forward enabled while running"
    else
        fail "real_full: ip_forward while running" "expected 1, got $(cat /proc/sys/net/ipv4/ip_forward)"
    fi
else
    fail "real_full: setup" "did not reach ready: $(cat "$WORK/real_full.log")"
fi
kill -TERM "$ep_pid" 2>/dev/null || true
real_rc=0
wait "$ep_pid" 2>/dev/null || real_rc=$?
if [ "$real_rc" -eq 0 ]; then
    ok "real_full: SIGTERM exited cleanly (rc=0)"
else
    fail "real_full: SIGTERM exit" "expected 0, got $real_rc (log: $(cat "$WORK/real_full.log"))"
fi
if [ "$(cat /proc/sys/net/ipv4/ip_forward)" = 0 ]; then
    ok "real_full: ip_forward restored to 0 on teardown"
else
    fail "real_full: ip_forward teardown" "expected 0, got $(cat /proc/sys/net/ipv4/ip_forward)"
fi
assert_route_blocked "real_full: IPv4 fails closed after SIGTERM" "" 203.0.113.10
assert_route_dev "real_full: endpoint pin preserved after SIGTERM" "" 198.51.100.7 eth0

# 22a. Real mid-setup failure (`AWG_ADDR` invalid) with real `amnezia-rs`
#      (`AWG_BIN` unset): fails closed, stops daemon, cleans up TUN, and blocks
#      both IPv4 and IPv6 underlay traffic.
reset_netns
ip link add eth0 type dummy
ip link set eth0 up
ip addr add 192.0.2.2/24 dev eth0
ip -6 addr add 2001:db8:1::2/64 dev eth0
ip route add default via 192.0.2.1 dev eth0 metric 100
ip -6 route add default via 2001:db8:1::1 dev eth0 metric 100
cat > "$WORK/real_midfail.conf" <<EOF
private_key=$K_PRIV
public_key=$K_P1
endpoint=198.51.100.7:51820
allowed_ip=0.0.0.0/0
EOF
midfail_rc=0
(
    unset AWG_BIN
    AWG_CONF="$WORK/real_midfail.conf" \
        AWG_CONFIG_DIR="$WORK/empty_config" \
        AWG_NAT=off \
        AWG_ADDR="10.8.1.2/32 ff00::1/128" \
        sh "$entry" awgmid0
) > "$WORK/real_midfail.log" 2>&1 || midfail_rc=$?
if [ "$midfail_rc" -ne 0 ]; then
    ok "real_midfail: exited non-zero ($midfail_rc)"
else
    fail "real_midfail: exit code" "expected non-zero, got 0"
fi
if grep -q "FATAL:" "$WORK/real_midfail.log"; then
    ok "real_midfail: FATAL logged"
else
    fail "real_midfail: FATAL" "missing FATAL in: $(cat "$WORK/real_midfail.log")"
fi
if ! grep -q "ready:" "$WORK/real_midfail.log"; then
    ok "real_midfail: no ready line logged"
else
    fail "real_midfail: ready line" "unexpected ready in: $(cat "$WORK/real_midfail.log")"
fi
if ip link show awgmid0 >/dev/null 2>&1; then
    fail "real_midfail: daemon cleanup" "awgmid0 still exists after fail_setup"
else
    ok "real_midfail: real daemon stopped and awgmid0 removed"
fi
assert_route_blocked "real_midfail: IPv4 blocked (fail closed)" "" 203.0.113.10
assert_route_blocked "real_midfail: IPv6 blocked (fail closed)" "-6" 2001:db8:2::10

# 22b. Real occupied UDP listen_port fail-closed test (runs whenever python3
#      is available; silently omitted in minimal Alpine BusyBox without python3).
if command -v python3 >/dev/null 2>&1; then
    reset_netns
    ip link add eth0 type dummy
    ip link set eth0 up
    ip addr add 192.0.2.2/24 dev eth0
    ip -6 addr add 2001:db8:1::2/64 dev eth0
    ip route add default via 192.0.2.1 dev eth0 metric 100
    ip -6 route add default via 2001:db8:1::1 dev eth0 metric 100
    rm -f "$WORK/py_hold.ready"
    python3 - "$WORK/py_hold.ready" <<'PYEOF' &
import os, signal, socket, sys, time

ready_path = sys.argv[1]
s4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s4.bind(("0.0.0.0", 54321))
s6 = None
try:
    s6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s6.bind(("::", 54321))
except OSError:
    pass

with open(ready_path, "w") as f:
    f.write("ready\n")

stop = False
def _stop(_sig, _frm):
    global stop
    stop = True
signal.signal(signal.SIGTERM, _stop)
signal.signal(signal.SIGINT, _stop)
while not stop:
    time.sleep(0.05)
PYEOF
    hold_pid=$!
    _hi=0
    while [ "$_hi" -lt 80 ]; do
        [ -f "$WORK/py_hold.ready" ] && break
        kill -0 "$hold_pid" 2>/dev/null || break
        _hi=$((_hi + 1))
        sleep 0.05
    done
    if [ ! -f "$WORK/py_hold.ready" ]; then
        fail "real_port_conflict: holder" "python3 UDP holder did not bind port 54321"
    else
        cat > "$WORK/port_conflict.conf" <<EOF
private_key=$K_PRIV
listen_port=54321
public_key=$K_P1
endpoint=198.51.100.7:51820
allowed_ip=0.0.0.0/0
EOF
        port_rc=0
        (
            unset AWG_BIN
            AWG_CONF="$WORK/port_conflict.conf" \
                AWG_CONFIG_DIR="$WORK/empty_config" \
                AWG_NAT=off \
                AWG_ADDR="10.8.1.2/32" \
                AWG_TUN_WAIT_TICKS=20 \
                sh "$entry" awgport0
        ) > "$WORK/port_conflict.log" 2>&1 || port_rc=$?
        if [ "$port_rc" -ne 0 ]; then
            ok "real_port_conflict: exited non-zero ($port_rc)"
        else
            fail "real_port_conflict: exit code" "expected non-zero, got 0"
        fi
        if ! grep -q "ready:" "$WORK/port_conflict.log"; then
            ok "real_port_conflict: no ready line logged"
        else
            fail "real_port_conflict: ready line" "unexpected ready in: $(cat "$WORK/port_conflict.log")"
        fi
        if grep -q "FATAL:" "$WORK/port_conflict.log" \
                && grep -q "Address already in use" "$WORK/port_conflict.log"; then
            ok "real_port_conflict: FATAL and Address already in use logged"
        else
            fail "real_port_conflict: error log" "expected FATAL + Address already in use in: $(cat "$WORK/port_conflict.log")"
        fi
        assert_route_blocked "real_port_conflict: IPv4 blocked (fail closed)" "" 203.0.113.10
        assert_route_blocked "real_port_conflict: IPv6 blocked (fail closed)" "-6" 2001:db8:2::10
    fi
    kill -TERM "$hold_pid" 2>/dev/null || true
    wait "$hold_pid" 2>/dev/null || true
    ip link del awgport0 2>/dev/null || true
fi

# 23. Real server-mode `amnezia-rs container` (`memfd` + UAPI readiness +
#     `SIGTERM` teardown; accidental 0.0.0.0/0 ignored without hijacking default).
reset_netns
ip link add eth0 type dummy
ip link set eth0 up
ip addr add 192.0.2.2/24 dev eth0
ip -6 addr add 2001:db8:1::2/64 dev eth0
ip route add default via 192.0.2.1 dev eth0 metric 100
ip -6 route add default via 2001:db8:1::1 dev eth0 metric 100
cat > "$WORK/real_srv.conf" <<EOF
private_key=$K_PRIV
listen_port=51822
public_key=$K_P1
allowed_ip=10.8.0.2/32
allowed_ip=0.0.0.0/0
EOF
(
    unset AWG_BIN
    AWG_MODE=server \
        AWG_NAT=off \
        AWG_ADDR="10.8.0.1/24" \
        AWG_CONF="$WORK/real_srv.conf" \
        AWG_CONFIG_DIR="$WORK/empty_config" \
        sh "$entry" awgsrv0
) > "$WORK/real_srv.log" 2>&1 &
ep_pid=$!
wait_real_ready "$ep_pid" "$WORK/real_srv.log" awgsrv0
if grep -q "ready: awgsrv0 up and policy installed" "$WORK/real_srv.log"; then
    ok "real_server: ready logged"
    if grep -q "WARN: server mode ignoring default allowed_ip 0.0.0.0/0" "$WORK/real_srv.log"; then
        ok "real_server: warned ignoring default allowed_ip 0.0.0.0/0"
    else
        fail "real_server: default warn" "missing WARN in: $(cat "$WORK/real_srv.log")"
    fi
    assert_route_dev "real_server: peer 10.8.0.2 via awgsrv0" "" 10.8.0.2 awgsrv0
    assert_route_dev "real_server: default internet stays on eth0" "" 203.0.113.10 eth0
else
    fail "real_server: setup" "did not reach ready: $(cat "$WORK/real_srv.log")"
fi
kill -TERM "$ep_pid" 2>/dev/null || true
srv_rc=0
wait "$ep_pid" 2>/dev/null || srv_rc=$?
if [ "$srv_rc" -eq 0 ]; then
    ok "real_server: SIGTERM exited cleanly (rc=0)"
else
    fail "real_server: SIGTERM exit" "expected 0, got $srv_rc (log: $(cat "$WORK/real_srv.log"))"
fi
ip link del awgsrv0 2>/dev/null || true

# 24. Real split-tunnel pre-existing operator route conflict: fails closed,
#     preserves pre-existing operator route, and rolls back owned first prefix.
reset_netns
ip link add eth0 type dummy
ip link set eth0 up
ip addr add 192.0.2.2/24 dev eth0
ip route add default via 192.0.2.1 dev eth0 metric 100
ip route add 203.0.113.0/24 via 192.0.2.1 dev eth0
cat > "$WORK/split_conflict.conf" <<EOF
private_key=$K_PRIV
public_key=$K_P1
endpoint=198.18.0.7:51820
allowed_ip=198.51.100.0/24
allowed_ip=203.0.113.0/24
EOF
split_rc=0
(
    unset AWG_BIN
    AWG_CONF="$WORK/split_conflict.conf" \
        AWG_CONFIG_DIR="$WORK/empty_config" \
        AWG_ADDR="10.8.1.2/32" \
        AWG_NAT=off \
        sh "$entry" awgsplit0
) > "$WORK/split_conflict.log" 2>&1 || split_rc=$?
if [ "$split_rc" -ne 0 ]; then
    ok "real_split_conflict: exited non-zero ($split_rc)"
else
    fail "real_split_conflict: exit code" "expected non-zero, got 0 (log: $(cat "$WORK/split_conflict.log"))"
fi
if grep -q "FATAL: refusing to overwrite pre-existing IPv4 route for 203.0.113.0/24" "$WORK/split_conflict.log"; then
    ok "real_split_conflict: logged FATAL pre-existing route conflict"
else
    fail "real_split_conflict: FATAL log" "unexpected log: $(cat "$WORK/split_conflict.log")"
fi
route_dump=$(ip route show)
case "$route_dump" in
    *"203.0.113.0/24 via 192.0.2.1 dev eth0"*) ok "real_split_conflict: pre-existing operator route intact" ;;
    *) fail "real_split_conflict: operator route" "missing 203.0.113.0/24 via 192.0.2.1 dev eth0 in: $route_dump" ;;
esac
case "$route_dump" in
    *"198.51.100.0/24"*) fail "real_split_conflict: rollback" "198.51.100.0/24 remained in: $route_dump" ;;
    *) ok "real_split_conflict: first owned route 198.51.100.0/24 rolled back" ;;
esac
ip link del awgsplit0 2>/dev/null || true

# 25. Real kernel TOCTOU insertion conflict (IPv4 + IPv6): operator route is
#     inserted AFTER initial `ip [-6] route show exact` returns empty and
#     BEFORE `ip [-6] route add`. Exclusive kernel insertion (`NLM_F_EXCL`)
#     must reject the conflict, keep the operator route intact through
#     teardown, and roll back the first container-owned route.
reset_netns
ip link add eth0 type dummy
ip link set eth0 up
ip addr add 192.0.2.2/24 dev eth0
ip -6 addr add 2001:db8:1::2/64 dev eth0
ip route add default via 192.0.2.1 dev eth0 metric 100
ip -6 route add default via 2001:db8:1::1 dev eth0 metric 100

REAL_IP=$(command -v ip)
mkdir -p "$WORK/race_bin"
cat > "$WORK/race_bin/ip" <<EOF
#!/bin/sh
if [ "\$*" = "route show exact 203.0.113.0/24" ] && [ ! -f "$WORK/race_v4.injected" ]; then
    out=\$("$REAL_IP" "\$@")
    rc=\$?
    : > "$WORK/race_v4.injected"
    "$REAL_IP" route add 203.0.113.0/24 via 192.0.2.1 dev eth0
    [ -n "\$out" ] && printf '%s\n' "\$out"
    exit "\$rc"
fi
if [ "\$*" = "-6 route show exact 2001:db8:42::/48" ] && [ ! -f "$WORK/race_v6.injected" ]; then
    out=\$("$REAL_IP" "\$@")
    rc=\$?
    : > "$WORK/race_v6.injected"
    "$REAL_IP" -6 route add 2001:db8:42::/48 via 2001:db8:1::1 dev eth0
    [ -n "\$out" ] && printf '%s\n' "\$out"
    exit "\$rc"
fi
exec "$REAL_IP" "\$@"
EOF
chmod +x "$WORK/race_bin/ip"

rm -f "$WORK/race_v4.injected"
cat > "$WORK/race_v4.conf" <<EOF
private_key=$K_PRIV
public_key=$K_P1
endpoint=198.18.0.7:51820
allowed_ip=198.51.100.0/24
allowed_ip=203.0.113.0/24
EOF
race4_rc=0
(
    unset AWG_BIN
    PATH="$WORK/race_bin:$PATH" \
        AWG_CONF="$WORK/race_v4.conf" \
        AWG_CONFIG_DIR="$WORK/empty_config" \
        AWG_ADDR="10.8.1.2/32" \
        AWG_NAT=off \
        sh "$entry" awgrace4
) > "$WORK/race_v4.log" 2>&1 || race4_rc=$?
if [ "$race4_rc" -ne 0 ]; then
    ok "real_toctou_v4: exited non-zero ($race4_rc)"
else
    fail "real_toctou_v4: exit code" "expected non-zero, got 0 (log: $(cat "$WORK/race_v4.log"))"
fi
if grep -q "FATAL: refusing to overwrite pre-existing IPv4 route for 203.0.113.0/24" "$WORK/race_v4.log"; then
    ok "real_toctou_v4: logged FATAL pre-existing route conflict"
else
    fail "real_toctou_v4: FATAL log" "unexpected log: $(cat "$WORK/race_v4.log")"
fi
route4_dump=$(ip route show)
case "$route4_dump" in
    *"203.0.113.0/24 via 192.0.2.1 dev eth0"*) ok "real_toctou_v4: concurrent operator route intact after teardown" ;;
    *) fail "real_toctou_v4: operator route" "missing 203.0.113.0/24 via 192.0.2.1 dev eth0 in: $route4_dump" ;;
esac
case "$route4_dump" in
    *"198.51.100.0/24"*) fail "real_toctou_v4: rollback" "198.51.100.0/24 remained in: $route4_dump" ;;
    *) ok "real_toctou_v4: first owned route 198.51.100.0/24 rolled back" ;;
esac
ip link del awgrace4 2>/dev/null || true

rm -f "$WORK/race_v6.injected"
cat > "$WORK/race_v6.conf" <<EOF
private_key=$K_PRIV
public_key=$K_P1
endpoint=198.18.0.7:51820
allowed_ip=2001:db8:41::/48
allowed_ip=2001:db8:42::/48
EOF
race6_rc=0
(
    unset AWG_BIN
    PATH="$WORK/race_bin:$PATH" \
        AWG_CONF="$WORK/race_v6.conf" \
        AWG_CONFIG_DIR="$WORK/empty_config" \
        AWG_ADDR="fd00::2/128" \
        AWG_NAT=off \
        sh "$entry" awgrace6
) > "$WORK/race_v6.log" 2>&1 || race6_rc=$?
if [ "$race6_rc" -ne 0 ]; then
    ok "real_toctou_v6: exited non-zero ($race6_rc)"
else
    fail "real_toctou_v6: exit code" "expected non-zero, got 0 (log: $(cat "$WORK/race_v6.log"))"
fi
if grep -q "FATAL: refusing to overwrite pre-existing IPv6 route for 2001:db8:42::/48" "$WORK/race_v6.log"; then
    ok "real_toctou_v6: logged FATAL pre-existing route conflict"
else
    fail "real_toctou_v6: FATAL log" "unexpected log: $(cat "$WORK/race_v6.log")"
fi
route6_dump=$(ip -6 route show)
case "$route6_dump" in
    *"2001:db8:42::/48 via 2001:db8:1::1 dev eth0"*) ok "real_toctou_v6: concurrent operator route intact after teardown" ;;
    *) fail "real_toctou_v6: operator route" "missing 2001:db8:42::/48 via 2001:db8:1::1 dev eth0 in: $route6_dump" ;;
esac
case "$route6_dump" in
    *"2001:db8:41::/48"*) fail "real_toctou_v6: rollback" "2001:db8:41::/48 remained in: $route6_dump" ;;
    *) ok "real_toctou_v6: first owned route 2001:db8:41::/48 rolled back" ;;
esac
ip link del awgrace6 2>/dev/null || true

exit "$failed"
