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
    if ! command -v unshare >/dev/null 2>&1; then
        echo "skip: unshare not available"
        exit 0
    fi
    if ! unshare -Urmnp --fork --mount-proc --map-root-user true 2>/dev/null; then
        echo "skip: unprivileged user+net namespaces unavailable"
        exit 0
    fi
    exec env AWG_SIDECAR_NETNS_INNER=1 \
        unshare -Urmnp --fork --mount-proc --map-root-user \
        sh "$0"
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
while true; do sleep 1; done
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

run_case() { # name, conf_body, addrs, check_fn
    cname=$1 cbody=$2 caddrs=$3 cfn=$4
    # Reset netns interfaces and routes cleanly per scenario.
    ip link del awgsc0 2>/dev/null || true
    ip link del eth0 2>/dev/null || true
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
    AWG_BIN="$WORK/fake-daemon" \
    AWG_IFACE=awgsc0 \
    AWG_CONF="$conf" \
    AWG_ADDR="$caddrs" \
    AWG_NAT=off \
        sh "$entry" > "$logf" 2>&1 &
    ep_pid=$!

    i=0
    while [ "$i" -lt 80 ]; do
        if grep -q "setup complete; waiting on daemon" "$logf" 2>/dev/null; then
            break
        fi
        if ! kill -0 "$ep_pid" 2>/dev/null; then
            break
        fi
        i=$((i + 1))
        sleep 0.05
    done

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

exit "$failed"
