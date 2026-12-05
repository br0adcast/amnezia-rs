#!/bin/sh
# Verifies fail-closed sidecar default routing of docker/entrypoint.sh in an
# isolated Linux network namespace (`unshare`): actual kernel route selection
# (`ip route get` / `ip -6 route get`) with higher-metric (`metric 100`)
# underlay default routes, missing tunnel address families, and tunnel loss
# while the shared namespace stays alive.
#
#   sh tests/container/entrypoint_sidecar_netns.sh
set -eu

here=$(cd "$(dirname "$0")" && pwd)
entry="$here/../../docker/entrypoint.sh"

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
        exec env AWG_SIDECAR_NETNS_INNER=1 \
            unshare -Urmnp --fork --mount-proc --map-root-user \
            sh "$self"
    elif [ "$(id -u)" = 0 ] && unshare -mnp --fork --mount-proc test -r "$self" 2>/dev/null; then
        exec env AWG_SIDECAR_NETNS_INNER=1 \
            unshare -mnp --fork --mount-proc \
            sh "$self"
    elif command -v sudo >/dev/null 2>&1 && sudo -n unshare -mnp --fork --mount-proc test -r "$self" 2>/dev/null; then
        exec sudo -n unshare -mnp --fork --mount-proc \
            env AWG_SIDECAR_NETNS_INNER=1 sh "$self"
    elif command -v sudo >/dev/null 2>&1 && sudo -n unshare -rmnp --fork --mount-proc test -r "$self" 2>/dev/null; then
        exec sudo -n unshare -rmnp --fork --mount-proc \
            env AWG_SIDECAR_NETNS_INNER=1 sh "$self"
    fi
    if [ "$require_netns" = 1 ]; then
        echo "FAIL: cannot create isolated net namespace (unprivileged unshare and sudo -n unshare unavailable)" >&2
        exit 1
    fi
    echo "skip: unprivileged user+net namespaces unavailable"
    exit 0
fi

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
        ok "$1"
    fi
}

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

# Fake daemon: creates a real dummy interface named after the iface arg so
# entrypoint.sh configures real kernel addresses and routes, then waits until
# killed (deleting the link on exit to simulate tunnel disappearance).
cat > "$WORK/fake-daemon" <<'EOF'
#!/bin/sh
set -eu
# Args: -f <iface> --config <conf>
iface=$2
ip link add "$iface" type dummy
trap 'ip link del "$iface" 2>/dev/null || true; exit 0' TERM INT
while true; do sleep 0.1; done
EOF
chmod +x "$WORK/fake-daemon"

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
    ip link del awgsc0 2>/dev/null || true
    ip link del eth0 2>/dev/null || true
    ip link del ppp0 2>/dev/null || true
    ip link del onl0 2>/dev/null || true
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
    if grep -q "FATAL:.*invalid allowed_ip syntax at line 5" "$3"; then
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

run_case dual_v4ep \
    "private_key=x
public_key=y
endpoint=198.51.100.7:51820
allowed_ip=0.0.0.0/0
allowed_ip=::/0
" \
    "10.8.1.2/32 fd00::2/128" \
    check_dual_v4ep

run_case v6only_dual_allowed \
    "private_key=x
public_key=y
endpoint=[2001:db8:9::1]:51820
allowed_ip=0.0.0.0/0
allowed_ip=::/0
" \
    "fd00::2/128" \
    check_v6only_dual_allowed

run_case v4only_dual_allowed \
    "private_key=x
public_key=y
endpoint=198.51.100.7:51820
allowed_ip=0.0.0.0/0
allowed_ip=::/0
" \
    "10.8.1.2/32" \
    check_v4only_dual_allowed

run_case dual_v4ep_expanded_v6def \
    "private_key=x
public_key=y
endpoint=198.51.100.7:51820
allowed_ip=0.0.0.0/0
allowed_ip=0:0:0:0:0:0:0:0/0
" \
    "10.8.1.2/32 fd00::2/128" \
    check_dual_v4ep

run_case v4only_expanded_v6def \
    "private_key=x
public_key=y
endpoint=198.51.100.7:51820
allowed_ip=0.0.0.0/0
allowed_ip=0:0:0:0:0:0:0:0/0
" \
    "10.8.1.2/32" \
    check_v4only_dual_allowed

run_case reject_signed_v6def \
    "private_key=x
public_key=y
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
    "private_key=x
public_key=y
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
    "private_key=x
public_key=y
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
    "private_key=x
public_key=y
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
    "private_key=x
public_key=y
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
    "private_key=x
public_key=y
endpoint=198.51.100.7:51820
allowed_ip=198.51.100.0/24
" \
    "10.8.1.2/32" \
    check_overlap_split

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
    "private_key=x
public_key=p1
endpoint=198.51.100.7:51820
allowed_ip=0.0.0.0/1
public_key=p2
endpoint=203.0.113.9:51820
allowed_ip=128.0.0.0/1
public_key=p3
endpoint=198.18.9.9:51820
public_key=p3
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
printf '%s' "private_key=x
public_key=y
endpoint=198.51.100.7:51820
allowed_ip=0.0.0.0/0
" > "$WORK/p2p.conf"
AWG_BIN="$WORK/fake-daemon" AWG_IFACE=awgsc0 AWG_CONF="$WORK/p2p.conf" \
    AWG_ADDR="10.8.1.2/32" AWG_NAT=off \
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
printf '%s' "private_key=x
public_key=p1
endpoint=198.51.100.7:51820
allowed_ip=0.0.0.0/0
public_key=p2
endpoint=[2001:db8:9::1]:51820
allowed_ip=::/0
" > "$WORK/onlink.conf"
AWG_BIN="$WORK/fake-daemon" AWG_IFACE=awgsc0 AWG_CONF="$WORK/onlink.conf" \
    AWG_ADDR="10.8.1.2/32 fd00::2/128" AWG_NAT=off \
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
printf '%s' "private_key=x
public_key=y
endpoint=198.51.100.7:51820
allowed_ip=0.0.0.0/0
" > "$WORK/restart.conf"
# Run 1
AWG_BIN="$WORK/fake-daemon" AWG_IFACE=awgsc0 AWG_CONF="$WORK/restart.conf" \
    AWG_ADDR="10.8.1.2/32" AWG_NAT=off \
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
    AWG_ADDR="10.8.1.2/32" AWG_NAT=off \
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
        AWG_ADDR="10.8.1.2/32" AWG_NAT=off \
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
    "private_key=x
public_key=y
endpoint=198.51.100.7:51820
allowed_ip=0.0.0.0/0
allowed_ip=::/0
" \
    "10.8.1.2/32 fd00::2/128" \
    check_ipv6_disabled_netns \
    AWG_PROC_SYS_IPV6="$WORK/no_such_ipv6"

exit "$failed"
