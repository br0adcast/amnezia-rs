#!/bin/sh
# The main flow of docker/entrypoint.sh, start to finish, with stand-ins
# for `ip`, `iptables-legacy`, `ip6tables-legacy` and the daemon: the MTU the
# daemon is given, the FATAL exits, and the TCP MSS rules left across starts
# in one namespace. Runs under any POSIX shell and needs no root; it refuses
# root, as the entrypoint writes /proc/sys: `sh tests/container/entrypoint_flow.sh`.
set -u
here=$(cd "$(dirname "$0")" && pwd)
entry="$here/../../docker/entrypoint.sh"
if [ "$(id -u)" = 0 ]; then
    if [ "${AWG_REQUIRE_NONROOT:-0}" = 1 ] || [ "${CI:-}" = true ]; then
        echo "FAIL: must run as a non-root user"
        exit 1
    fi
    echo "skip: run this as a user other than root"
    exit 0
fi

failed=0
check() { # label, expected, actual
    if [ "$2" = "$3" ]; then
        echo "ok   $1"
    else
        echo "FAIL $1: expected '$2', got '$3'"
        failed=1
    fi
}
check_has() { # label, needle, file
    case "$(cat "$3")" in
        *"$2"*) echo "ok   $1" ;;
        *) echo "FAIL $1: '$2' not in:"; cat "$3"; failed=1 ;;
    esac
}
check_lacks() { # label, needle, file
    case "$(cat "$3")" in
        *"$2"*) echo "FAIL $1: unexpected '$2' in:"; cat "$3"; failed=1 ;;
        *) echo "ok   $1" ;;
    esac
}

FLOW_DIR=$(mktemp -d) || exit 1
export FLOW_DIR
mkdir "$FLOW_DIR/bin"
# The daemon records what it was started with, creates the link marker, and
# optionally simulates crashes or slow graceful shutdown via FLOW_DAEMON_MODE.
cat > "$FLOW_DIR/bin/daemon" <<'EOF'
#!/bin/sh
echo "WG_MTU=${WG_MTU:-unset} $*" >> "$FLOW_DIR/daemon"
case "${FLOW_DAEMON_MODE:-normal}" in
    crash42) exit 42 ;;
    notun)
        trap 'exit 0' TERM INT
        while true; do sleep 0.1; done
        ;;
    sigkill)
        : > "$FLOW_DIR/link.$2"
        (sleep 0.15; kill -KILL $$) &
        sleep 5
        exit 0
        ;;
    slowterm)
        : > "$FLOW_DIR/link.$2"
        trap 'sleep 0.25; exit 0' TERM INT
        while true; do sleep 1; done
        ;;
    *)
        : > "$FLOW_DIR/link.$2"
        ;;
esac
EOF
# iptables-legacy and ip6tables-legacy keep "<table> <chain> <spec>" lines in
# a file each, as the kernel keeps the rules of one namespace.
cat > "$FLOW_DIR/bin/iptables-legacy" <<'EOF'
#!/bin/sh
rules="$FLOW_DIR/rules.${0##*/}"
touch "$rules"
table=filter
if [ "$1" = -t ]; then table=$2; shift 2; fi
if [ "${FLOW_FAIL_NAT_TABLE:-0}" = 1 ] && [ "$table" = nat ]; then exit 1; fi
op=$1
shift
case "$op" in
    -L) ;;
    -C) grep -qxF "$table $*" "$rules" ;;
    -A)
        if [ "${FLOW_REFUSE_V4_SNAT:-0}" = 1 ] && [ "${0##*/}" = iptables-legacy ] \
                && [ "$table" = nat ]; then
            case "$*" in *"-j SNAT"*) exit 1 ;; esac
        fi
        if [ "${FLOW_REFUSE_V6_MASQ:-0}" = 1 ] && [ "${0##*/}" = ip6tables-legacy ] \
                && [ "$table" = nat ]; then
            case "$*" in *MASQUERADE*) exit 1 ;; esac
        fi
        if [ "${FLOW_REFUSE_PMTU:-0}" = 1 ] && [ "$table" = mangle ]; then
            case "$*" in *--clamp-mss-to-pmtu*) exit 1 ;; esac
        fi
        echo "$table $*" >> "$rules"
        ;;
    -D)
        if [ -n "${FLOW_IPT_OPS:-}" ]; then echo "${0##*/} -t $table -D $*" >> "$FLOW_IPT_OPS"; fi
        grep -qxF "$table $*" "$rules" || exit 1
        grep -vxF "$table $*" "$rules" > "$rules.new"
        mv "$rules.new" "$rules" ;;
    -S) sed -n "s/^$table \($1 \)/-A \1/p" "$rules" ;;
    *) exit 1 ;;
esac
EOF
cp "$FLOW_DIR/bin/iptables-legacy" "$FLOW_DIR/bin/ip6tables-legacy"
chmod +x "$FLOW_DIR/bin/daemon" "$FLOW_DIR/bin/iptables-legacy" \
    "$FLOW_DIR/bin/ip6tables-legacy"
PATH="$FLOW_DIR/bin:$PATH"

# `ip` is a function, as busybox sh runs its own `ip` applet before PATH. The
# default route leaves through an interface with no /sys entry, so the
# underlay is the entrypoint's fallback of 1500; the tunnel has an IPv4 address
# when flow_v4 is 1 and a global IPv6 address when flow_v6 is 1. Route replaces
# are logged to $FLOW_DIR/routes when present so tests can assert exact routing.
flow_v4=1
flow_v6=0
flow_gw4="default via 172.30.0.1 dev awgflowveth"
flow_gw6="default via fe80::1 dev awgflowveth"
flow_exact4=""
flow_exact6=""
flow_addr_mode=""
flow_route6_fail_iface=0
ip() {
    case "$*" in
        "link show "*)
            if [ -n "${FLOW_PAUSE_BEFORE_DAEMON:-}" ] && [ ! -e "$FLOW_PAUSE_BEFORE_DAEMON" ]; then
                sh -c 'echo $PPID' > "$FLOW_PAUSE_BEFORE_DAEMON.tmp"
                mv "$FLOW_PAUSE_BEFORE_DAEMON.tmp" "$FLOW_PAUSE_BEFORE_DAEMON"
                sleep 0.4
            fi
            [ -f "$FLOW_DIR/link.$3" ]
            ;;
        "-o link show "*) [ -f "$FLOW_DIR/link.$4" ] ;;
        "link set "*" up") [ -f "$FLOW_DIR/link.$3" ] ;;
        "addr add "*)
            if [ -n "${FLOW_ADDRS:-}" ]; then echo "$*" >> "$FLOW_ADDRS"; fi
            case "${flow_addr_mode:-}" in
                eexist_bb) echo "ip: RTNETLINK answers: File exists" >&2; return 2 ;;
                eexist_ipr2) echo "Error: ipv4: Address already assigned." >&2; return 2 ;;
                bad) echo "Error: invalid prefix $3" >&2; return 1 ;;
                fail_v6)
                    case "$3" in
                        *:*) echo "RTNETLINK answers: Invalid argument" >&2; return 2 ;;
                    esac
                    ;;
            esac
            case "$3" in
                *'*'*|*'?'*|*,*) echo "Error: invalid prefix $3" >&2; return 1 ;;
            esac
            ;;
        "route show exact "*) [ -n "$flow_exact4" ] && echo "$flow_exact4" ;;
        "-6 route show exact "*) [ -n "$flow_exact6" ] && echo "$flow_exact6" ;;
        "route show default") [ -n "$flow_gw4" ] && echo "$flow_gw4" ;;
        "-6 route show default") [ -n "$flow_gw6" ] && echo "$flow_gw6" ;;
        "route show") [ -n "$flow_gw4" ] && echo "$flow_gw4" ;;
        "-6 route show") [ -n "$flow_gw6" ] && echo "$flow_gw6" ;;
        "route del default")
            if [ -n "${FLOW_ROUTES:-}" ]; then echo "$*" >> "$FLOW_ROUTES"; fi
            [ -n "$flow_gw4" ] || return 1
            flow_gw4=""
            ;;
        "-6 route del default")
            if [ -n "${FLOW_ROUTES:-}" ]; then echo "$*" >> "$FLOW_ROUTES"; fi
            [ -n "$flow_gw6" ] || return 1
            flow_gw6=""
            ;;
        "-4 addr show dev "*" scope global") [ "$flow_v4" = 0 ] || echo "inet 10.8.1.2/32 scope global awgflow0" ;;
        "-6 addr show dev "*" scope global") [ "$flow_v6" = 0 ] || echo "inet6 fd00::2/128 scope global" ;;
        *"addr show dev "*" scope global") [ "$flow_v6" = 0 ] || echo "inet6 fd00::2/128" ;;
        "route replace "*|"-6 route replace "*)
            if [ "$flow_route6_fail_iface" = 1 ]; then
                case "$*" in
                    "-6 route replace "*" dev awgflow0")
                        echo "RTNETLINK answers: Permission denied" >&2
                        return 2
                        ;;
                esac
            fi
            if [ -n "${FLOW_ROUTES:-}" ]; then echo "$*" >> "$FLOW_ROUTES"; fi
            ;;
    esac
}

unset WG_MTU AWG_ENTRYPOINT_FUNCTIONS_ONLY
export AWG_BIN="$FLOW_DIR/bin/daemon" AWG_IFACE=awgflow0 AWG_ADDR=10.8.1.2/32
profile='s4=12\ncontent_padding_addition=10-100\nendpoint=198.51.100.7:51820\nallowed_ip=192.0.2.0/24\n'
printf "private_key=x\n$profile" > "$FLOW_DIR/plain.conf"
printf "mtu=1376\nprivate_key=x\n$profile" > "$FLOW_DIR/desktop.conf"
printf "private_key=x\nmtu=1400\n$profile" > "$FLOW_DIR/late.conf"

# start NAME [VAR=value...]: one start of the entrypoint in a subshell, its
# output and exit code in $FLOW_DIR/NAME.
start() {
    name=$1
    shift
    if [ "${FLOW_KEEP_LINK:-0}" != 1 ]; then
        rm -f "$FLOW_DIR"/link.*
    fi
    (
        for assignment in "$@"; do export "$assignment"; done
        set --
        . "$entry"
    ) > "$FLOW_DIR/$name" 2>&1
    echo "rc=$?" >> "$FLOW_DIR/$name"
}
inbound() { grep -- "-i awgflow0" "$FLOW_DIR/rules.$1"; }
rule="mangle FORWARD -i awgflow0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss"
daemon="-f awgflow0 --config $FLOW_DIR"

# The router's profile without a mtu= line: 1280, one inbound rule at 1280 - 40.
start plain AWG_CONF="$FLOW_DIR/plain.conf"
check_has "plain: the default" "mtu: 1280, the Amnezia apps' default" "$FLOW_DIR/plain"
check_has "plain: exit code" "rc=0" "$FLOW_DIR/plain"
check "plain: the daemon's MTU" "WG_MTU=1280 $daemon/plain.conf" "$(tail -n 1 "$FLOW_DIR/daemon")"
check "plain: inbound MSS" "$rule 1240" "$(inbound iptables-legacy)"

# A desktop export's mtu=1376, started again in the same namespace: honoured
# and warned about, and its inbound rule replaces the one for 1240.
start desktop AWG_CONF="$FLOW_DIR/desktop.conf"
check_has "desktop: warned" \
    "WARN: mtu: 1376 from the profile, but full datagrams then reach 1548 bytes" \
    "$FLOW_DIR/desktop"
check_has "desktop: exit code" "rc=0" "$FLOW_DIR/desktop"
check "desktop: the daemon's MTU" "WG_MTU=1376 $daemon/desktop.conf" \
    "$(tail -n 1 "$FLOW_DIR/daemon")"
check "desktop: one inbound MSS" "$rule 1336" "$(inbound iptables-legacy)"

# A bad WG_MTU and a late mtu= line stop the start before the daemon runs.
start badenv AWG_CONF="$FLOW_DIR/plain.conf" WG_MTU=abc
check_has "bad WG_MTU: FATAL" "FATAL: WG_MTU=abc is not an MTU" "$FLOW_DIR/badenv"
check_has "bad WG_MTU: exit code" "rc=1" "$FLOW_DIR/badenv"
start late AWG_CONF="$FLOW_DIR/late.conf"
check_has "late mtu=: FATAL" "FATAL: mtu=1400 is not the first line of $FLOW_DIR/late.conf" \
    "$FLOW_DIR/late"
check_has "late mtu=: exit code" "rc=1" "$FLOW_DIR/late"
check "neither started the daemon" 2 "$(grep -c '' "$FLOW_DIR/daemon")"

# A tunnel that carries IPv6: an inbound rule in ip6tables too, at 1280 - 60.
flow_v6=1
start v6 AWG_CONF="$FLOW_DIR/plain.conf" AWG_ADDR="10.8.1.2/32 fd00::2/128"
check_has "v6: exit code" "rc=0" "$FLOW_DIR/v6"
check "v6: inbound MSS" "$rule 1220" "$(inbound ip6tables-legacy)"

# Client mode with AWG_NAT=off skips NAT while keeping MSS clamping.
flow_v6=0
: > "$FLOW_DIR/rules.iptables-legacy"
start client_no_nat AWG_CONF="$FLOW_DIR/plain.conf" AWG_NAT=off
check_has "client nat=off: exit code" "rc=0" "$FLOW_DIR/client_no_nat"
check_has "client nat=off: logged disabled" "nat: disabled (AWG_NAT=off)" "$FLOW_DIR/client_no_nat"
check "client nat=off: no NAT rule" 0 "$(grep -c '^nat POSTROUTING' "$FLOW_DIR/rules.iptables-legacy" || true)"
check "client nat=off: keeps inbound MSS" "$rule 1240" "$(inbound iptables-legacy)"

# Invalid AWG_MODE / AWG_NAT fail before starting the daemon.
before_invalid=$(grep -c '' "$FLOW_DIR/daemon")
start bad_mode AWG_CONF="$FLOW_DIR/plain.conf" AWG_MODE=bogus
check_has "bad AWG_MODE: FATAL" "FATAL: AWG_MODE=bogus is not supported" "$FLOW_DIR/bad_mode"
check_has "bad AWG_MODE: exit code" "rc=1" "$FLOW_DIR/bad_mode"
start bad_nat AWG_CONF="$FLOW_DIR/plain.conf" AWG_NAT=bogus
check_has "bad AWG_NAT: FATAL" "FATAL: AWG_NAT=bogus is not supported" "$FLOW_DIR/bad_nat"
check_has "bad AWG_NAT: exit code" "rc=1" "$FLOW_DIR/bad_nat"
check "invalid mode/nat did not start daemon" "$before_invalid" "$(grep -c '' "$FLOW_DIR/daemon")"

# Issue #4: Full-tunnel routing across mixed IPv4/IPv6 endpoint families and
# fail-closed behavior when a same-family pin cannot be installed.
printf 'private_key=x\npublic_key=y\nendpoint=[2001:db8::1]:51820\nallowed_ip=0.0.0.0/0\n' \
    > "$FLOW_DIR/v6ep_v4full.conf"
printf 'private_key=x\npublic_key=y\nendpoint=[2001:db8::1]:51820\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\n' \
    > "$FLOW_DIR/v6ep_dual.conf"
printf 'private_key=x\npublic_key=y\nendpoint=198.51.100.7:51820\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\n' \
    > "$FLOW_DIR/v4ep_dual.conf"
printf 'private_key=x\npublic_key=y\nallowed_ip=0.0.0.0/0\n' \
    > "$FLOW_DIR/noep_v4full.conf"

# 1. IPv6 endpoint + IPv4 full-tunnel: installs 0.0.0.0/0 without IPv4 pin,
#    and by default (AWG_BLOCK_UNROUTED_FAMILY=on) pins the IPv6 endpoint,
#    flushes IPv6 default, and blocks unrouted IPv6 with unreachable ::/0.
flow_v4=1
flow_v6=0
: > "$FLOW_DIR/routes.v6ep_v4full"
start v6ep_v4full AWG_CONF="$FLOW_DIR/v6ep_v4full.conf" FLOW_ROUTES="$FLOW_DIR/routes.v6ep_v4full"
check_has "v6ep + v4 full: exit code" "rc=0" "$FLOW_DIR/v6ep_v4full"
check_has "v6ep + v4 full: installs 0.0.0.0/0" "route replace 0.0.0.0/0 dev awgflow0" "$FLOW_DIR/routes.v6ep_v4full"
check "v6ep + v4 full: no IPv4 endpoint pin" 0 "$(grep -c '/32 via ' "$FLOW_DIR/routes.v6ep_v4full" || true)"
check_has "v6ep + v4 full: pins IPv6 endpoint before blocking IPv6" "-6 route replace 2001:db8::1/128 via fe80::1 dev awgflowveth" "$FLOW_DIR/routes.v6ep_v4full"
check_has "v6ep + v4 full: flushes unrouted IPv6 default" "-6 route del default" "$FLOW_DIR/routes.v6ep_v4full"
check_has "v6ep + v4 full: blocks unrouted IPv6" "-6 route replace unreachable ::/0" "$FLOW_DIR/routes.v6ep_v4full"

# 1b. P1 #6 opt-out: AWG_BLOCK_UNROUTED_FAMILY=off leaves unrouted IPv6 intact.
: > "$FLOW_DIR/routes.v6ep_v4full_optout"
start v6ep_v4full_optout AWG_CONF="$FLOW_DIR/v6ep_v4full.conf" AWG_BLOCK_UNROUTED_FAMILY=off FLOW_ROUTES="$FLOW_DIR/routes.v6ep_v4full_optout"
check_has "v6ep + v4 full opt-out: exit code" "rc=0" "$FLOW_DIR/v6ep_v4full_optout"
check_has "v6ep + v4 full opt-out: installs 0.0.0.0/0" "route replace 0.0.0.0/0 dev awgflow0" "$FLOW_DIR/routes.v6ep_v4full_optout"
check_lacks "v6ep + v4 full opt-out: does not flush IPv6" "-6 route del default" "$FLOW_DIR/routes.v6ep_v4full_optout"
check_lacks "v6ep + v4 full opt-out: does not block IPv6" "unreachable ::/0" "$FLOW_DIR/routes.v6ep_v4full_optout"

# 2. Dual-stack full-tunnel with IPv6 endpoint: pins IPv6 endpoint, flushes
#    underlay defaults, and installs both tunnel defaults.
flow_v4=1
flow_v6=1
: > "$FLOW_DIR/routes.v6ep_dual"
start v6ep_dual AWG_CONF="$FLOW_DIR/v6ep_dual.conf" AWG_ADDR="10.8.1.2/32 fd00::2/128" FLOW_ROUTES="$FLOW_DIR/routes.v6ep_dual"
check_has "v6ep dual: exit code" "rc=0" "$FLOW_DIR/v6ep_dual"
check_has "v6ep dual: pins IPv6 endpoint" "-6 route replace 2001:db8::1/128 via fe80::1 dev awgflowveth" "$FLOW_DIR/routes.v6ep_dual"
check_has "v6ep dual: flushes IPv4 default" "route del default" "$FLOW_DIR/routes.v6ep_dual"
check_has "v6ep dual: flushes IPv6 default" "-6 route del default" "$FLOW_DIR/routes.v6ep_dual"
check_has "v6ep dual: installs 0.0.0.0/0" "route replace 0.0.0.0/0 dev awgflow0" "$FLOW_DIR/routes.v6ep_dual"
check_has "v6ep dual: installs ::/0" "-6 route replace ::/0 dev awgflow0" "$FLOW_DIR/routes.v6ep_dual"

# 3. IPv4 endpoint + dual-stack full-tunnel: pins IPv4 endpoint, installs both defaults.
flow_v4=1
flow_v6=1
: > "$FLOW_DIR/routes.v4ep_dual"
start v4ep_dual AWG_CONF="$FLOW_DIR/v4ep_dual.conf" AWG_ADDR="10.8.1.2/32 fd00::2/128" FLOW_ROUTES="$FLOW_DIR/routes.v4ep_dual"
check_has "v4ep dual: exit code" "rc=0" "$FLOW_DIR/v4ep_dual"
check_has "v4ep dual: pins IPv4 endpoint" "route replace 198.51.100.7/32 via 172.30.0.1 dev awgflowveth" "$FLOW_DIR/routes.v4ep_dual"
check_has "v4ep dual: installs 0.0.0.0/0" "route replace 0.0.0.0/0 dev awgflow0" "$FLOW_DIR/routes.v4ep_dual"
check_has "v4ep dual: installs ::/0" "-6 route replace ::/0 dev awgflow0" "$FLOW_DIR/routes.v4ep_dual"

# 4. Fail-closed when IPv4 endpoint cannot be pinned (no IPv4 default gateway).
flow_v4=1
flow_v6=0
flow_gw4=""
: > "$FLOW_DIR/routes.v4_nogw"
start v4_nogw AWG_CONF="$FLOW_DIR/v4ep_dual.conf" FLOW_ROUTES="$FLOW_DIR/routes.v4_nogw"
check_has "v4 no gw: FATAL" "FATAL:" "$FLOW_DIR/v4_nogw"
check_has "v4 no gw: exit code" "rc=1" "$FLOW_DIR/v4_nogw"
flow_gw4="default via 172.30.0.1 dev awgflowveth"

# 5. Fail-closed when IPv6 endpoint cannot be pinned (no IPv6 default gateway).
flow_v4=1
flow_v6=1
flow_gw6=""
: > "$FLOW_DIR/routes.v6_nogw"
start v6_nogw AWG_CONF="$FLOW_DIR/v6ep_dual.conf" AWG_ADDR="10.8.1.2/32 fd00::2/128" FLOW_ROUTES="$FLOW_DIR/routes.v6_nogw"
check_has "v6 no gw: FATAL" "FATAL:" "$FLOW_DIR/v6_nogw"
check_has "v6 no gw: exit code" "rc=1" "$FLOW_DIR/v6_nogw"
flow_gw6="default via fe80::1 dev awgflowveth"

# 6. Fail-closed when full-tunnel client profile has no endpoint at all.
flow_v4=1
flow_v6=0
start noep_v4full AWG_CONF="$FLOW_DIR/noep_v4full.conf"
check_has "no endpoint + 0.0.0.0/0: FATAL" "FATAL:" "$FLOW_DIR/noep_v4full"
check_has "no endpoint + 0.0.0.0/0: exit code" "rc=1" "$FLOW_DIR/noep_v4full"

# 7. IPv6-only tunnel with dual default AllowedIPs flushes underlay IPv4
#    default and installs unreachable 0.0.0.0/0 while installing ::/0 on tunnel.
flow_v4=0
flow_v6=1
: > "$FLOW_DIR/routes.v6only"
start v6only AWG_CONF="$FLOW_DIR/v6ep_dual.conf" AWG_ADDR="fd00::2/128" FLOW_ROUTES="$FLOW_DIR/routes.v6only"
check_has "v6-only tunnel: exit code" "rc=0" "$FLOW_DIR/v6only"
check_has "v6-only tunnel: flushes IPv4 default" "route del default" "$FLOW_DIR/routes.v6only"
check_has "v6-only tunnel: blocks IPv4 default" "route replace unreachable 0.0.0.0/0" "$FLOW_DIR/routes.v6only"
check_has "v6-only tunnel: installs ::/0" "-6 route replace ::/0 dev awgflow0" "$FLOW_DIR/routes.v6only"

# 8. IPv6-only tunnel requesting ONLY 0.0.0.0/0 has zero active default
#    families and must fail closed at startup.
flow_v4=0
flow_v6=1
start v6only_v4only_req AWG_CONF="$FLOW_DIR/v6ep_v4full.conf" AWG_ADDR="fd00::2/128"
check_has "v6-only tunnel + only 0.0.0.0/0: FATAL" "FATAL:" "$FLOW_DIR/v6only_v4only_req"
check_has "v6-only tunnel + only 0.0.0.0/0: exit code" "rc=1" "$FLOW_DIR/v6only_v4only_req"

# Issue #6: Raw UAPI blank-line framing must match daemon UAPI (stops at first
# blank line). Trailing empty terminator lines are valid; non-empty lines after
# a blank line must fail before starting the daemon or installing routes.
flow_v4=1
flow_v6=0
printf 'private_key=x\npublic_key=y\nendpoint=198.51.100.7:51820\nallowed_ip=192.0.2.0/24\n\n' \
    > "$FLOW_DIR/uapi_term.conf"
: > "$FLOW_DIR/routes.uapi_term"
start uapi_term AWG_CONF="$FLOW_DIR/uapi_term.conf" FLOW_ROUTES="$FLOW_DIR/routes.uapi_term"
check_has "uapi trailing blank terminator: exit code" "rc=0" "$FLOW_DIR/uapi_term"
check_has "uapi trailing blank terminator: route" "route replace 192.0.2.0/24 dev awgflow0" "$FLOW_DIR/routes.uapi_term"

before_blank=$(grep -c '' "$FLOW_DIR/daemon")
printf 'private_key=x\n\npublic_key=y\nendpoint=198.51.100.7:51820\nallowed_ip=192.0.2.0/24\n' \
    > "$FLOW_DIR/uapi_blank_before_peer.conf"
: > "$FLOW_DIR/routes.uapi_blank_before"
start uapi_blank_before AWG_CONF="$FLOW_DIR/uapi_blank_before_peer.conf" FLOW_ROUTES="$FLOW_DIR/routes.uapi_blank_before"
check_has "uapi blank before peer: FATAL" "FATAL:" "$FLOW_DIR/uapi_blank_before"
check_has "uapi blank before peer: exit code" "rc=1" "$FLOW_DIR/uapi_blank_before"
check "uapi blank before peer: no routes installed" 0 "$(grep -c 'route replace' "$FLOW_DIR/routes.uapi_blank_before" || true)"

printf 'private_key=x\npublic_key=p1\nendpoint=198.51.100.7:51820\nallowed_ip=192.0.2.0/24\n\npublic_key=p2\nallowed_ip=203.0.113.0/24\n' \
    > "$FLOW_DIR/uapi_blank_between_peers.conf"
: > "$FLOW_DIR/routes.uapi_blank_between"
start uapi_blank_between AWG_CONF="$FLOW_DIR/uapi_blank_between_peers.conf" FLOW_ROUTES="$FLOW_DIR/routes.uapi_blank_between"
check_has "uapi blank between peers: FATAL" "FATAL:" "$FLOW_DIR/uapi_blank_between"
check_has "uapi blank between peers: exit code" "rc=1" "$FLOW_DIR/uapi_blank_between"
check "uapi blank between peers: no routes installed" 0 "$(grep -c 'route replace' "$FLOW_DIR/routes.uapi_blank_between" || true)"
check "uapi blank-line errors did not start daemon" "$before_blank" "$(grep -c '' "$FLOW_DIR/daemon")"

# Issue #29: Fatal blank-line diagnostic must report line number only and never
# log raw line contents (such as private_key or preshared_key values).
printf 'public_key=p1\n\nprivate_key=SYNTHETIC_PRIV_MARKER_0001\n' \
    > "$FLOW_DIR/uapi_secret_priv.conf"
start uapi_secret_priv AWG_CONF="$FLOW_DIR/uapi_secret_priv.conf"
check_has "uapi secret priv: FATAL" "FATAL:" "$FLOW_DIR/uapi_secret_priv"
check_has "uapi secret priv: line number reported" "line 3" "$FLOW_DIR/uapi_secret_priv"
check_has "uapi secret priv: exit code" "rc=1" "$FLOW_DIR/uapi_secret_priv"
check_lacks "uapi secret priv: no secret leaked" "SYNTHETIC_PRIV_MARKER_0001" "$FLOW_DIR/uapi_secret_priv"

printf 'private_key=x\npublic_key=p1\n\npreshared_key=SYNTHETIC_PSK_MARKER_0002\n' \
    > "$FLOW_DIR/uapi_secret_psk.conf"
start uapi_secret_psk AWG_CONF="$FLOW_DIR/uapi_secret_psk.conf"
check_has "uapi secret psk: FATAL" "FATAL:" "$FLOW_DIR/uapi_secret_psk"
check_has "uapi secret psk: line number reported" "line 4" "$FLOW_DIR/uapi_secret_psk"
check_has "uapi secret psk: exit code" "rc=1" "$FLOW_DIR/uapi_secret_psk"
check_lacks "uapi secret psk: no secret leaked" "SYNTHETIC_PSK_MARKER_0002" "$FLOW_DIR/uapi_secret_psk"

# Peer marked remove=true must not get routes installed.
printf 'private_key=x\npublic_key=p1\nendpoint=198.51.100.7:51820\nallowed_ip=192.0.2.0/24\npublic_key=p2\nremove=true\nallowed_ip=203.0.113.0/24\n' \
    > "$FLOW_DIR/uapi_removed_peer.conf"
: > "$FLOW_DIR/routes.uapi_removed"
start uapi_removed AWG_CONF="$FLOW_DIR/uapi_removed_peer.conf" FLOW_ROUTES="$FLOW_DIR/routes.uapi_removed"
check_has "uapi removed peer: exit code" "rc=0" "$FLOW_DIR/uapi_removed"
check_has "uapi removed peer: active peer route" "route replace 192.0.2.0/24 dev awgflow0" "$FLOW_DIR/routes.uapi_removed"
check "uapi removed peer: removed peer route skipped" 0 "$(grep -c '203.0.113.0/24' "$FLOW_DIR/routes.uapi_removed" || true)"

# Issue #32: Effective per-peer AllowedIPs state across add-then-remove,
# repeated peer blocks, replace_allowed_ips, remove=true, ownership transfer,
# cross-peer removal, and update_only=true on nonexistent peers.
printf 'private_key=x\npublic_key=p1\nendpoint=198.51.100.7:51820\nallowed_ip=192.0.2.0/24\nallowed_ip=198.51.100.0/24\nallowed_ip=-192.0.2.0/24\n' \
    > "$FLOW_DIR/uapi_add_remove.conf"
: > "$FLOW_DIR/routes.uapi_add_remove"
start uapi_add_remove AWG_CONF="$FLOW_DIR/uapi_add_remove.conf" FLOW_ROUTES="$FLOW_DIR/routes.uapi_add_remove"
check_has "uapi add-then-remove: exit code" "rc=0" "$FLOW_DIR/uapi_add_remove"
check_has "uapi add-then-remove: keeps remaining prefix" "route replace 198.51.100.0/24 dev awgflow0" "$FLOW_DIR/routes.uapi_add_remove"
check "uapi add-then-remove: removed prefix skipped" 0 "$(grep -c '192.0.2.0/24' "$FLOW_DIR/routes.uapi_add_remove" || true)"

printf 'private_key=x\npublic_key=p1\nendpoint=198.51.100.7:51820\nallowed_ip=192.0.2.0/24\nallowed_ip=198.51.100.0/24\npublic_key=p2\nallowed_ip=203.0.113.0/24\npublic_key=p1\nallowed_ip=-192.0.2.0/24\npublic_key=p2\nreplace_allowed_ips=true\nallowed_ip=10.99.0.0/24\n' \
    > "$FLOW_DIR/uapi_repeated_peers.conf"
: > "$FLOW_DIR/routes.uapi_repeated"
start uapi_repeated AWG_CONF="$FLOW_DIR/uapi_repeated_peers.conf" FLOW_ROUTES="$FLOW_DIR/routes.uapi_repeated"
check_has "uapi repeated peers: exit code" "rc=0" "$FLOW_DIR/uapi_repeated"
check_has "uapi repeated peers: p1 kept prefix" "route replace 198.51.100.0/24 dev awgflow0" "$FLOW_DIR/routes.uapi_repeated"
check "uapi repeated peers: p1 removed prefix skipped" 0 "$(grep -c '192.0.2.0/24' "$FLOW_DIR/routes.uapi_repeated" || true)"
check "uapi repeated peers: p2 replaced old prefix skipped" 0 "$(grep -c '203.0.113.0/24' "$FLOW_DIR/routes.uapi_repeated" || true)"
check_has "uapi repeated peers: p2 new prefix installed" "route replace 10.99.0.0/24 dev awgflow0" "$FLOW_DIR/routes.uapi_repeated"

printf 'private_key=x\npublic_key=p1\nendpoint=198.51.100.7:51820\nallowed_ip=192.0.2.0/24\nallowed_ip=10.88.0.0/24\npublic_key=p2\nallowed_ip=192.0.2.0/24\nallowed_ip=-10.88.0.0/24\npublic_key=p2\nremove=true\npublic_key=p3\nupdate_only=true\nallowed_ip=10.77.0.0/24\n' \
    > "$FLOW_DIR/uapi_transfer_remove.conf"
: > "$FLOW_DIR/routes.uapi_transfer"
start uapi_transfer AWG_CONF="$FLOW_DIR/uapi_transfer_remove.conf" FLOW_ROUTES="$FLOW_DIR/routes.uapi_transfer"
check_has "uapi transfer+remove: exit code" "rc=0" "$FLOW_DIR/uapi_transfer"
check "uapi transfer+remove: transferred then removed skipped" 0 "$(grep -c '192.0.2.0/24' "$FLOW_DIR/routes.uapi_transfer" || true)"
check_has "uapi transfer+remove: cross-peer remove ignored" "route replace 10.88.0.0/24 dev awgflow0" "$FLOW_DIR/routes.uapi_transfer"
check "uapi transfer+remove: update_only nonexistent peer skipped" 0 "$(grep -c '10.77.0.0/24' "$FLOW_DIR/routes.uapi_transfer" || true)"

# Issue #39: Canonical IPv4/IPv6 CIDR normalization in AllowedIPs add/remove
# and ownership transfer across equivalent spellings, uppercase hex, host bits,
# and IPv4-embedded IPv6 forms.
flow_v4=1
flow_v6=1
printf 'private_key=x\npublic_key=p1\nendpoint=198.51.100.7:51820\nallowed_ip=2001:0db8:0:0::/64\nallowed_ip=-2001:db8::/64\nallowed_ip=2001:DB8:0001::1/64\nallowed_ip=-2001:db8:1::/64\nallowed_ip=192.0.2.5/24\nallowed_ip=-192.0.2.0/24\nallowed_ip=::ffff:192.0.2.5/120\nallowed_ip=-::ffff:c000:200/120\nallowed_ip=2001:0db8:0002:0:0:0:0:5/64\nallowed_ip=2001:db8:ffff::/33\nallowed_ip=2001:db8:0:0:1:0:0:1/128\nallowed_ip=198.51.100.77/24\nallowed_ip=10.255.255.255/9\nallowed_ip=2001:0db8:0003::/64\npublic_key=p2\nallowed_ip=2001:db8:3::/64\npublic_key=p2\nremove=true\n' \
    > "$FLOW_DIR/uapi_norm_cidr.conf"
: > "$FLOW_DIR/routes.uapi_norm_cidr"
start uapi_norm_cidr AWG_CONF="$FLOW_DIR/uapi_norm_cidr.conf" AWG_ADDR="10.8.1.2/32 fd00::2/128" FLOW_ROUTES="$FLOW_DIR/routes.uapi_norm_cidr"
check_has "uapi norm CIDR: exit code" "rc=0" "$FLOW_DIR/uapi_norm_cidr"
check "uapi norm CIDR: expanded v6 removed by compact" 0 "$(grep -Ec '2001:(0*db8:0:0|db8)::/64' "$FLOW_DIR/routes.uapi_norm_cidr" || true)"
check "uapi norm CIDR: uppercase+host-bit v6 removed" 0 "$(grep -c '2001:.*1::' "$FLOW_DIR/routes.uapi_norm_cidr" || true)"
check "uapi norm CIDR: host-bit v4 removed" 0 "$(grep -c '192\.0\.2\.' "$FLOW_DIR/routes.uapi_norm_cidr" || true)"
check "uapi norm CIDR: embedded-v4 v6 removed" 0 "$(grep -c 'ffff:' "$FLOW_DIR/routes.uapi_norm_cidr" || true)"
check "uapi norm CIDR: transferred equivalent v6 removed with p2" 0 "$(grep -c '2001:.*3::' "$FLOW_DIR/routes.uapi_norm_cidr" || true)"
check_has "uapi norm CIDR: kept v6 emitted canonically" "route replace 2001:db8:2::/64 dev awgflow0" "$FLOW_DIR/routes.uapi_norm_cidr"
check_has "uapi norm CIDR: partial-word v6 masked" "route replace 2001:db8:8000::/33 dev awgflow0" "$FLOW_DIR/routes.uapi_norm_cidr"
check_has "uapi norm CIDR: RFC 5952 leftmost tie-break" "route replace 2001:db8::1:0:0:1/128 dev awgflow0" "$FLOW_DIR/routes.uapi_norm_cidr"
check_has "uapi norm CIDR: kept v4 emitted canonically" "route replace 198.51.100.0/24 dev awgflow0" "$FLOW_DIR/routes.uapi_norm_cidr"
check_has "uapi norm CIDR: partial-octet v4 masked" "route replace 10.128.0.0/9 dev awgflow0" "$FLOW_DIR/routes.uapi_norm_cidr"

# Issue #37: Expanded IPv6 and non-canonical IPv4 default prefixes must go
# through fail-closed default-route handling, never the ordinary route path.
flow_v4=1
flow_v6=1
printf 'private_key=x\npublic_key=y\nendpoint=198.51.100.7:51820\nallowed_ip=1.2.3.4/0\nallowed_ip=0:0:0:0:0:0:0:0/0\n' \
    > "$FLOW_DIR/v4ep_expanded_dual.conf"
: > "$FLOW_DIR/routes.v4ep_expanded_dual"
start v4ep_expanded_dual AWG_CONF="$FLOW_DIR/v4ep_expanded_dual.conf" AWG_ADDR="10.8.1.2/32 fd00::2/128" FLOW_ROUTES="$FLOW_DIR/routes.v4ep_expanded_dual"
check_has "expanded default dual: exit code" "rc=0" "$FLOW_DIR/v4ep_expanded_dual"
check_has "expanded default dual: flushes IPv4 default" "route del default" "$FLOW_DIR/routes.v4ep_expanded_dual"
check_has "expanded default dual: flushes IPv6 default" "-6 route del default" "$FLOW_DIR/routes.v4ep_expanded_dual"
check_has "expanded default dual: installs 0.0.0.0/0" "route replace 0.0.0.0/0 dev awgflow0" "$FLOW_DIR/routes.v4ep_expanded_dual"
check_has "expanded default dual: installs ::/0" "-6 route replace ::/0 dev awgflow0" "$FLOW_DIR/routes.v4ep_expanded_dual"
check_lacks "expanded default dual: no raw expanded route" "0:0:0:0:0:0:0:0/0" "$FLOW_DIR/routes.v4ep_expanded_dual"

flow_v4=1
flow_v6=0
printf 'private_key=x\npublic_key=y\nendpoint=198.51.100.7:51820\nallowed_ip=0.0.0.0/0\nallowed_ip=::0/0\n' \
    > "$FLOW_DIR/v4only_expanded_v6def.conf"
: > "$FLOW_DIR/routes.v4only_expanded_v6def"
start v4only_expanded_v6def AWG_CONF="$FLOW_DIR/v4only_expanded_v6def.conf" AWG_ADDR="10.8.1.2/32" FLOW_ROUTES="$FLOW_DIR/routes.v4only_expanded_v6def"
check_has "v4only + ::0/0: exit code" "rc=0" "$FLOW_DIR/v4only_expanded_v6def"
check_has "v4only + ::0/0: flushes IPv6 default" "-6 route del default" "$FLOW_DIR/routes.v4only_expanded_v6def"
check_has "v4only + ::0/0: blocks IPv6 default" "-6 route replace unreachable ::/0" "$FLOW_DIR/routes.v4only_expanded_v6def"

printf 'private_key=x\npublic_key=y\nendpoint=198.51.100.7:51820\nallowed_ip=192.0.2.0/24\nallowed_ip=0:0:0:0:0:0:0:0/0\nallowed_ip=-::/0\n' \
    > "$FLOW_DIR/expanded_v6def_removed.conf"
: > "$FLOW_DIR/routes.expanded_v6def_removed"
start expanded_v6def_removed AWG_CONF="$FLOW_DIR/expanded_v6def_removed.conf" AWG_ADDR="10.8.1.2/32" FLOW_ROUTES="$FLOW_DIR/routes.expanded_v6def_removed"
check_has "expanded default removed by -::/0: exit code" "rc=0" "$FLOW_DIR/expanded_v6def_removed"
check_lacks "expanded default removed by -::/0: no v6 default flush" "-6 route del default" "$FLOW_DIR/routes.expanded_v6def_removed"
check_lacks "expanded default removed by -::/0: no v6 route" "::/0" "$FLOW_DIR/routes.expanded_v6def_removed"
check_lacks "expanded default removed by -::/0: no raw expanded v6 route" "0:0:0:0:0:0:0:0/0" "$FLOW_DIR/routes.expanded_v6def_removed"

# Issue #42: Non-canonical CIDR prefix lengths (signed `+0`/`+64`, leading
# zeros `00`/`08`, hex `0x0`, or malformed strings) must fail closed before
# starting the daemon or installing any routes, never passing through raw.
before_bad_cidr=$(grep -c '' "$FLOW_DIR/daemon")
for bad_case in \
    "signed_v6_default|::/+0|4" \
    "signed_v6_add_remove|2001:db8::/+64|4" \
    "signed_v6_remove|-2001:db8::/+64|4" \
    "leading_zero_v6|::/00|4" \
    "hex_v6|::/0x0|4" \
    "leading_zero_v4|192.0.2.0/08|4"
do
    cname=${bad_case%%|*}
    rest=${bad_case#*|}
    bad_val=${rest%%|*}
    bad_line=${rest##*|}
    if [ "$cname" = "signed_v6_add_remove" ]; then
        printf 'private_key=x\npublic_key=y\nendpoint=198.51.100.7:51820\nallowed_ip=%s\nallowed_ip=-2001:db8::/64\n' "$bad_val" \
            > "$FLOW_DIR/bad_${cname}.conf"
    else
        printf 'private_key=x\npublic_key=y\nendpoint=198.51.100.7:51820\nallowed_ip=%s\n' "$bad_val" \
            > "$FLOW_DIR/bad_${cname}.conf"
    fi
    : > "$FLOW_DIR/routes.bad_${cname}"
    start "bad_${cname}" AWG_CONF="$FLOW_DIR/bad_${cname}.conf" AWG_ADDR="10.8.1.2/32 fd00::2/128" FLOW_ROUTES="$FLOW_DIR/routes.bad_${cname}"
    check_has "bad CIDR ($cname): FATAL" "FATAL:" "$FLOW_DIR/bad_${cname}"
    check_has "bad CIDR ($cname): line number" "line $bad_line" "$FLOW_DIR/bad_${cname}"
    check_has "bad CIDR ($cname): exit code" "rc=1" "$FLOW_DIR/bad_${cname}"
    check_lacks "bad CIDR ($cname): value not logged" "$bad_val" "$FLOW_DIR/bad_${cname}"
    check "bad CIDR ($cname): no routes installed" 0 "$(grep -c 'route replace' "$FLOW_DIR/routes.bad_${cname}" || true)"
done
check "bad CIDR inputs did not start daemon" "$before_bad_cidr" "$(grep -c '' "$FLOW_DIR/daemon")"

# --- Issue #49 regression suite ---

# P1 #6: IPv6-only full-tunnel (::/0 without 0.0.0.0/0) pins IPv4 endpoint and
# blocks unrouted IPv4 by default, or leaves IPv4 untouched with opt-out.
printf 'private_key=x\npublic_key=y\nendpoint=198.51.100.7:51820\nallowed_ip=::/0\n' \
    > "$FLOW_DIR/v4ep_v6full.conf"
flow_v4=0
flow_v6=1
: > "$FLOW_DIR/routes.v4ep_v6full"
start v4ep_v6full AWG_CONF="$FLOW_DIR/v4ep_v6full.conf" AWG_ADDR="fd00::2/128" FLOW_ROUTES="$FLOW_DIR/routes.v4ep_v6full"
check_has "v4ep + v6 full: exit code" "rc=0" "$FLOW_DIR/v4ep_v6full"
check_has "v4ep + v6 full: pins IPv4 endpoint" "route replace 198.51.100.7/32 via 172.30.0.1 dev awgflowveth" "$FLOW_DIR/routes.v4ep_v6full"
check_has "v4ep + v6 full: flushes unrouted IPv4" "route del default" "$FLOW_DIR/routes.v4ep_v6full"
check_has "v4ep + v6 full: blocks unrouted IPv4" "route replace unreachable 0.0.0.0/0" "$FLOW_DIR/routes.v4ep_v6full"
check_has "v4ep + v6 full: installs ::/0" "-6 route replace ::/0 dev awgflow0" "$FLOW_DIR/routes.v4ep_v6full"

: > "$FLOW_DIR/routes.v4ep_v6full_off"
start v4ep_v6full_off AWG_CONF="$FLOW_DIR/v4ep_v6full.conf" AWG_ADDR="fd00::2/128" AWG_BLOCK_UNROUTED_FAMILY=off FLOW_ROUTES="$FLOW_DIR/routes.v4ep_v6full_off"
check_has "v4ep + v6 full opt-out: exit code" "rc=0" "$FLOW_DIR/v4ep_v6full_off"
check "v4ep + v6 full opt-out: leaves IPv4 default" 0 "$(grep -cx 'route del default' "$FLOW_DIR/routes.v4ep_v6full_off" || true)"
check_lacks "v4ep + v6 full opt-out: no unreachable v4" "unreachable 0.0.0.0/0" "$FLOW_DIR/routes.v4ep_v6full_off"

before_bad_buf=$(grep -c '' "$FLOW_DIR/daemon")
start bad_block_fam AWG_CONF="$FLOW_DIR/plain.conf" AWG_BLOCK_UNROUTED_FAMILY=bogus
check_has "bad AWG_BLOCK_UNROUTED_FAMILY: FATAL" "FATAL: AWG_BLOCK_UNROUTED_FAMILY=bogus is not supported" "$FLOW_DIR/bad_block_fam"
check_has "bad AWG_BLOCK_UNROUTED_FAMILY: exit code" "rc=1" "$FLOW_DIR/bad_block_fam"
check "bad AWG_BLOCK_UNROUTED_FAMILY did not start daemon" "$before_bad_buf" "$(grep -c '' "$FLOW_DIR/daemon")"

# P1 #7: Split-default (0.0.0.0/1 + 128.0.0.0/1, ::/1 + 8000::/1),
# endpoint-overlapping split allowed_ip, and exact /32 endpoint conflict.
flow_v4=1
flow_v6=0
printf 'private_key=x\npublic_key=y\nendpoint=198.51.100.7:51820\nallowed_ip=0.0.0.0/1\nallowed_ip=128.0.0.0/1\n' \
    > "$FLOW_DIR/split_v4.conf"
: > "$FLOW_DIR/routes.split_v4"
start split_v4 AWG_CONF="$FLOW_DIR/split_v4.conf" FLOW_ROUTES="$FLOW_DIR/routes.split_v4"
check_has "split-default v4: exit code" "rc=0" "$FLOW_DIR/split_v4"
check_has "split-default v4: pins endpoint" "route replace 198.51.100.7/32 via 172.30.0.1 dev awgflowveth" "$FLOW_DIR/routes.split_v4"
check_has "split-default v4: flushes v4 default" "route del default" "$FLOW_DIR/routes.split_v4"
check_has "split-default v4: installs unreachable v4 guard" "route replace unreachable 0.0.0.0/0" "$FLOW_DIR/routes.split_v4"
check_has "split-default v4: installs 0.0.0.0/1" "route replace 0.0.0.0/1 dev awgflow0" "$FLOW_DIR/routes.split_v4"
check_has "split-default v4: installs 128.0.0.0/1" "route replace 128.0.0.0/1 dev awgflow0" "$FLOW_DIR/routes.split_v4"
check_has "split-default v4: blocks unrouted v6" "-6 route replace unreachable ::/0" "$FLOW_DIR/routes.split_v4"

flow_v4=0
flow_v6=1
printf 'private_key=x\npublic_key=y\nendpoint=[2001:db8::1]:51820\nallowed_ip=::/1\nallowed_ip=8000::/1\n' \
    > "$FLOW_DIR/split_v6.conf"
: > "$FLOW_DIR/routes.split_v6"
start split_v6 AWG_CONF="$FLOW_DIR/split_v6.conf" AWG_ADDR="fd00::2/128" FLOW_ROUTES="$FLOW_DIR/routes.split_v6"
check_has "split-default v6: exit code" "rc=0" "$FLOW_DIR/split_v6"
check_has "split-default v6: pins v6 endpoint" "-6 route replace 2001:db8::1/128 via fe80::1 dev awgflowveth" "$FLOW_DIR/routes.split_v6"
check_has "split-default v6: flushes v6 default" "-6 route del default" "$FLOW_DIR/routes.split_v6"
check_has "split-default v6: installs unreachable v6 guard" "-6 route replace unreachable ::/0" "$FLOW_DIR/routes.split_v6"
check_has "split-default v6: installs ::/1" "-6 route replace ::/1 dev awgflow0" "$FLOW_DIR/routes.split_v6"
check_has "split-default v6: installs 8000::/1" "-6 route replace 8000::/1 dev awgflow0" "$FLOW_DIR/routes.split_v6"
check_has "split-default v6: blocks unrouted v4" "route replace unreachable 0.0.0.0/0" "$FLOW_DIR/routes.split_v6"

flow_v4=1
flow_v6=0
printf 'private_key=x\npublic_key=y\nendpoint=198.51.100.7:51820\nallowed_ip=198.51.100.0/24\n' \
    > "$FLOW_DIR/overlap_ep.conf"
: > "$FLOW_DIR/routes.overlap_ep"
start overlap_ep AWG_CONF="$FLOW_DIR/overlap_ep.conf" FLOW_ROUTES="$FLOW_DIR/routes.overlap_ep"
check_has "endpoint-overlap split: exit code" "rc=0" "$FLOW_DIR/overlap_ep"
check_has "endpoint-overlap split: pins endpoint" "route replace 198.51.100.7/32 via 172.30.0.1 dev awgflowveth" "$FLOW_DIR/routes.overlap_ep"
check_has "endpoint-overlap split: installs overlapping /24" "route replace 198.51.100.0/24 dev awgflow0" "$FLOW_DIR/routes.overlap_ep"
check_lacks "endpoint-overlap split: does not flush default" "route del default" "$FLOW_DIR/routes.overlap_ep"

before_exact=$(grep -c '' "$FLOW_DIR/daemon")
printf 'private_key=x\npublic_key=y\nendpoint=198.51.100.7:51820\nallowed_ip=198.51.100.7/32\n' \
    > "$FLOW_DIR/exact_ep_conflict.conf"
start exact_ep_conflict AWG_CONF="$FLOW_DIR/exact_ep_conflict.conf"
check_has "exact /32 endpoint conflict: FATAL" "FATAL: allowed_ip 198.51.100.7/32 matches active peer endpoint 198.51.100.7" "$FLOW_DIR/exact_ep_conflict"
check_has "exact /32 endpoint conflict: exit code" "rc=1" "$FLOW_DIR/exact_ep_conflict"
check "exact /32 endpoint conflict did not start daemon" "$before_exact" "$(grep -c '' "$FLOW_DIR/daemon")"

# P1 #8: P2P default dev ppp0, onlink default route, multi-peer active
# endpoints (last-wins, skipping removed), and surviving-netns restart.
flow_gw4="default dev ppp0 scope link"
: > "$FLOW_DIR/routes.p2p"
start p2p_pin AWG_CONF="$FLOW_DIR/v4ep_dual.conf" FLOW_ROUTES="$FLOW_DIR/routes.p2p"
check_has "P2P default pin: exit code" "rc=0" "$FLOW_DIR/p2p_pin"
check_has "P2P default pin: uses dev ppp0" "route replace 198.51.100.7/32 dev ppp0" "$FLOW_DIR/routes.p2p"
check_lacks "P2P default pin: never uses via ppp0" "via ppp0" "$FLOW_DIR/routes.p2p"

flow_gw4="default via 198.18.0.1 dev dummy1 onlink"
: > "$FLOW_DIR/routes.onlink"
start onlink_pin AWG_CONF="$FLOW_DIR/v4ep_dual.conf" FLOW_ROUTES="$FLOW_DIR/routes.onlink"
check_has "onlink default pin: exit code" "rc=0" "$FLOW_DIR/onlink_pin"
check_has "onlink default pin: preserves onlink" "route replace 198.51.100.7/32 via 198.18.0.1 dev dummy1 onlink" "$FLOW_DIR/routes.onlink"
flow_gw4="default via 172.30.0.1 dev awgflowveth"

printf 'private_key=x\npublic_key=p1\nendpoint=192.0.2.50:51820\nallowed_ip=0.0.0.0/1\npublic_key=p1\nendpoint=198.51.100.7:51820\npublic_key=p2\nendpoint=203.0.113.9:51820\nallowed_ip=128.0.0.0/1\npublic_key=p3\nendpoint=192.0.2.99:51820\npublic_key=p3\nremove=true\n' \
    > "$FLOW_DIR/multi_peer.conf"
: > "$FLOW_DIR/routes.multi_peer"
start multi_peer AWG_CONF="$FLOW_DIR/multi_peer.conf" FLOW_ROUTES="$FLOW_DIR/routes.multi_peer"
check_has "multi-peer pin: exit code" "rc=0" "$FLOW_DIR/multi_peer"
check_has "multi-peer pin: pins peer 1 last-wins endpoint" "route replace 198.51.100.7/32 via 172.30.0.1 dev awgflowveth" "$FLOW_DIR/routes.multi_peer"
check_has "multi-peer pin: pins peer 2 endpoint" "route replace 203.0.113.9/32 via 172.30.0.1 dev awgflowveth" "$FLOW_DIR/routes.multi_peer"
check_lacks "multi-peer pin: skips overwritten peer 1 endpoint" "192.0.2.50" "$FLOW_DIR/routes.multi_peer"
check_lacks "multi-peer pin: skips removed peer 3 endpoint" "192.0.2.99" "$FLOW_DIR/routes.multi_peer"

# Surviving sidecar netns restart: no underlay default, endpoint already pinned.
flow_gw4=""
flow_exact4="198.51.100.7 via 172.30.0.1 dev awgflowveth"
: > "$FLOW_DIR/routes.restart"
start restart_pinned AWG_CONF="$FLOW_DIR/v4ep_dual.conf" FLOW_ROUTES="$FLOW_DIR/routes.restart"
check_has "restart already-pinned: exit code" "rc=0" "$FLOW_DIR/restart_pinned"
check_has "restart already-pinned: logged reuse" "endpoint 198.51.100.7 already pinned via underlay" "$FLOW_DIR/restart_pinned"
check_has "restart already-pinned: installs 0.0.0.0/0" "route replace 0.0.0.0/0 dev awgflow0" "$FLOW_DIR/routes.restart"
flow_exact4=""
flow_gw4="default via 172.30.0.1 dev awgflowveth"

# P1 #9: Pre-existing $IFACE fails closed before starting daemon; immediate
# daemon crash fails fast with real exit code; fatal routing error flushes
# underlay defaults.
before_preexist=$(grep -c '' "$FLOW_DIR/daemon")
: > "$FLOW_DIR/link.awgflow0"
FLOW_KEEP_LINK=1 start preexist_iface AWG_CONF="$FLOW_DIR/plain.conf"
check_has "pre-existing IFACE: FATAL" "FATAL: awgflow0 already exists before daemon start" "$FLOW_DIR/preexist_iface"
check_has "pre-existing IFACE: exit code" "rc=1" "$FLOW_DIR/preexist_iface"
check "pre-existing IFACE did not start daemon" "$before_preexist" "$(grep -c '' "$FLOW_DIR/daemon")"
rm -f "$FLOW_DIR/link.awgflow0"

start crash_fast AWG_CONF="$FLOW_DIR/plain.conf" FLOW_DAEMON_MODE=crash42
check_has "immediate daemon crash: FATAL" "FATAL: daemon exited with status 42 before awgflow0 appeared" "$FLOW_DIR/crash_fast"
check_has "immediate daemon crash: preserves rc=42" "rc=42" "$FLOW_DIR/crash_fast"

# Fatal routing error in client full-tunnel flushes/blocks underlay defaults.
flow_v4=1
flow_v6=1
flow_gw6=""
: > "$FLOW_DIR/routes.fail_cleanup"
start fail_cleanup AWG_CONF="$FLOW_DIR/v6ep_dual.conf" AWG_ADDR="10.8.1.2/32 fd00::2/128" FLOW_ROUTES="$FLOW_DIR/routes.fail_cleanup"
check_has "fatal route error: exit code" "rc=1" "$FLOW_DIR/fail_cleanup"
check_has "fatal route error: flushes IPv4 default" "route del default" "$FLOW_DIR/routes.fail_cleanup"
check_has "fatal route error: blocks IPv4 default" "route replace unreachable 0.0.0.0/0" "$FLOW_DIR/routes.fail_cleanup"
flow_gw6="default via fe80::1 dev awgflowveth"

# P1 #10: Missing /proc/sys/net/ipv6 (ipv6.disable=1) with dual-stack profile
# succeeds cleanly without crashing on unreachable ::/0 or IPv6 addr add.
flow_v4=1
flow_v6=0
: > "$FLOW_DIR/routes.ipv6_dis"
start ipv6_disabled AWG_CONF="$FLOW_DIR/v4ep_dual.conf" AWG_ADDR="10.8.1.2/32 fd00::2/128" \
    AWG_PROC_SYS_IPV6="$FLOW_DIR/no_such_ipv6" FLOW_ROUTES="$FLOW_DIR/routes.ipv6_dis"
check_has "ipv6.disable=1: exit code" "rc=0" "$FLOW_DIR/ipv6_disabled"
check_has "ipv6.disable=1: installs 0.0.0.0/0" "route replace 0.0.0.0/0 dev awgflow0" "$FLOW_DIR/routes.ipv6_dis"
check_lacks "ipv6.disable=1: does not touch IPv6 routes" "-6 route" "$FLOW_DIR/routes.ipv6_dis"

# P2 #37: Leading-zero s4=08 and content_padding_addition=08-010 parse as decimal.
printf 'private_key=x\ns4=08\ncontent_padding_addition=08-010\nendpoint=198.51.100.7:51820\nallowed_ip=192.0.2.0/24\n' \
    > "$FLOW_DIR/octal_params.conf"
start octal_params AWG_CONF="$FLOW_DIR/octal_params.conf"
check_has "leading-zero s4/pad: exit code" "rc=0" "$FLOW_DIR/octal_params"
check_has "leading-zero s4/pad: decimal detail" "s4 8, max content padding 10" "$FLOW_DIR/octal_params"

# P2 #39: Invalid IFACE fails before daemon start.
before_bad_if=$(grep -c '' "$FLOW_DIR/daemon")
for bad_if in "../etc" "a/b" "-bad" ".dot" "a..b" "too_long_iface_name"; do
    start "bad_if" AWG_IFACE="$bad_if" AWG_CONF="$FLOW_DIR/plain.conf"
    check_has "bad IFACE '$bad_if': FATAL" "FATAL: invalid interface name" "$FLOW_DIR/bad_if"
    check_has "bad IFACE '$bad_if': exit code" "rc=1" "$FLOW_DIR/bad_if"
done
check "invalid IFACE did not start daemon" "$before_bad_if" "$(grep -c '' "$FLOW_DIR/daemon")"

# P2 #40: Signal crash preserves real exit code (137, not 127), and repeated
# SIGTERM waits cleanly for graceful daemon exit (0).
start sigkill_rc AWG_CONF="$FLOW_DIR/plain.conf" FLOW_DAEMON_MODE=sigkill
check_has "daemon SIGKILL: preserves rc=137" "rc=137" "$FLOW_DIR/sigkill_rc"

rm -f "$FLOW_DIR"/link.*
(
    export AWG_CONF="$FLOW_DIR/plain.conf" FLOW_DAEMON_MODE=slowterm
    set --
    . "$entry"
) > "$FLOW_DIR/repeat_term" 2>&1 &
rt_pid=$!
i=0
while [ "$i" -lt 40 ]; do
    grep -q "setup complete; waiting on daemon" "$FLOW_DIR/repeat_term" 2>/dev/null && break
    i=$((i + 1))
    sleep 0.05
done
kill -TERM "$rt_pid" 2>/dev/null
sleep 0.05
kill -TERM "$rt_pid" 2>/dev/null
wait "$rt_pid"
echo "rc=$?" >> "$FLOW_DIR/repeat_term"
check_has "repeated SIGTERM: graceful exit rc=0" "rc=0" "$FLOW_DIR/repeat_term"

# P2 #41: Case-insensitive public_key=, self-key dummy peer, CRLF raw UAPI,
# comma/CRLF AWG_ADDR normalization, EEXIST vs real ip addr add errors, glob safety.
# Synthetic sequential 00..1f scalar -> Curve25519 public key (computed programmatically).
syn_priv=$(awk 'BEGIN { for (i = 0; i < 32; i++) printf "%02x", i }')
syn_self_pub=$(printf '%s' "8F40C5AD B68F2562 4AE5B214 EA767A6E C94D829D 3D7B5E1A D1BA6F3E 2138285F" | tr -d ' ')
syn_active_pub=$(awk 'BEGIN { for (i = 32; i < 64; i++) printf "%02X", i }')
printf 'private_key=%s\npublic_key=%s\nallowed_ip=0.0.0.0/0\npublic_key=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nallowed_ip=192.0.2.0/24\npublic_key=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\nremove=true\npublic_key=%s\nendpoint=198.51.100.7:51820\nallowed_ip=203.0.113.0/24\n' \
    "$syn_priv" "$syn_self_pub" "$syn_active_pub" \
    > "$FLOW_DIR/case_dummy.conf"
: > "$FLOW_DIR/routes.case_dummy"
start case_dummy AWG_CONF="$FLOW_DIR/case_dummy.conf" FLOW_ROUTES="$FLOW_DIR/routes.case_dummy"
check_has "case-insensitive + dummy peer: exit code" "rc=0" "$FLOW_DIR/case_dummy"
check_has "case-insensitive + dummy peer: keeps active peer" "route replace 203.0.113.0/24 dev awgflow0" "$FLOW_DIR/routes.case_dummy"
check_lacks "case-insensitive + dummy peer: drops case-insensitive removed peer" "192.0.2.0/24" "$FLOW_DIR/routes.case_dummy"
check_lacks "case-insensitive + dummy peer: drops self-key dummy 0.0.0.0/0" "0.0.0.0/0" "$FLOW_DIR/routes.case_dummy"

printf 'private_key=x\r\npublic_key=y\r\nallowed_ip=192.0.2.0/24\r\n' > "$FLOW_DIR/crlf.conf"
: > "$FLOW_DIR/routes.crlf"
start crlf_uapi AWG_CONF="$FLOW_DIR/crlf.conf" FLOW_ROUTES="$FLOW_DIR/routes.crlf"
check_has "CRLF raw UAPI: exit code" "rc=0" "$FLOW_DIR/crlf_uapi"
check_has "CRLF raw UAPI: installs route" "route replace 192.0.2.0/24 dev awgflow0" "$FLOW_DIR/routes.crlf"

printf 'private_key=x\rfoo\npublic_key=y\nallowed_ip=192.0.2.0/24\n' > "$FLOW_DIR/bare_cr.conf"
start bare_cr_uapi AWG_CONF="$FLOW_DIR/bare_cr.conf"
check_has "bare CR raw UAPI: FATAL" "FATAL:" "$FLOW_DIR/bare_cr_uapi"
check_has "bare CR raw UAPI: exit code" "rc=1" "$FLOW_DIR/bare_cr_uapi"

flow_v4=1
flow_v6=1
: > "$FLOW_DIR/addrs.comma"
comma_addr=$(printf '10.8.1.2/32, fd00::2/128\r\n')
start comma_addrs AWG_CONF="$FLOW_DIR/plain.conf" AWG_ADDR="$comma_addr" FLOW_ADDRS="$FLOW_DIR/addrs.comma"
check_has "comma+CRLF AWG_ADDR: exit code" "rc=0" "$FLOW_DIR/comma_addrs"
check_has "comma+CRLF AWG_ADDR: adds IPv4 cleanly" "addr add 10.8.1.2/32 dev awgflow0" "$FLOW_DIR/addrs.comma"
check_has "comma+CRLF AWG_ADDR: adds IPv6 cleanly" "addr add fd00::2/128 dev awgflow0" "$FLOW_DIR/addrs.comma"

flow_v6=0
flow_addr_mode=eexist_bb
start addr_eexist_bb AWG_CONF="$FLOW_DIR/plain.conf"
check_has "addr EEXIST (BusyBox): exit code" "rc=0" "$FLOW_DIR/addr_eexist_bb"
flow_addr_mode=eexist_ipr2
start addr_eexist_ipr2 AWG_CONF="$FLOW_DIR/plain.conf"
check_has "addr EEXIST (iproute2): exit code" "rc=0" "$FLOW_DIR/addr_eexist_ipr2"
flow_addr_mode=bad
start addr_bad AWG_CONF="$FLOW_DIR/plain.conf"
check_has "addr non-EEXIST error: FATAL" "FATAL: could not add addr" "$FLOW_DIR/addr_bad"
check_has "addr non-EEXIST error: exit code" "rc=1" "$FLOW_DIR/addr_bad"
flow_addr_mode=""

start addr_glob AWG_CONF="$FLOW_DIR/plain.conf" AWG_ADDR="*"
check_has "addr glob '*': fails closed" "rc=1" "$FLOW_DIR/addr_glob"
check_has "addr glob '*': literal star not expanded" "addr *" "$FLOW_DIR/addr_glob"

# P2 #42: Independent -t mangle probe when -t nat fails, stale SNAT/MSS pruning,
# AWG_NAT=on fail-closed, client IPv6 SNAT fallback, and underlay6_if MTU selection.
: > "$FLOW_DIR/rules.iptables-legacy"
start no_nat_table AWG_CONF="$FLOW_DIR/plain.conf" AWG_NAT=off FLOW_FAIL_NAT_TABLE=1
check_has "no -t nat + AWG_NAT=off: exit code" "rc=0" "$FLOW_DIR/no_nat_table"
check "no -t nat + AWG_NAT=off: still clamps inbound MSS" "$rule 1240" "$(inbound iptables-legacy)"
check_has "no -t nat + AWG_NAT=off: still clamps outbound MSS" "mangle FORWARD -o awgflow0" "$FLOW_DIR/rules.iptables-legacy"

start nat_on_fail AWG_CONF="$FLOW_DIR/plain.conf" AWG_NAT=on FLOW_FAIL_NAT_TABLE=1
check_has "AWG_NAT=on with broken -t nat: FATAL" "FATAL:" "$FLOW_DIR/nat_on_fail"
check_has "AWG_NAT=on with broken -t nat: exit code" "rc=1" "$FLOW_DIR/nat_on_fail"

# Stale SNAT rule pruned on IP change in shared netns.
: > "$FLOW_DIR/rules.iptables-legacy"
start snat_first AWG_CONF="$FLOW_DIR/plain.conf" AWG_ADDR="10.8.1.2/32"
check_has "stale SNAT: installs 10.8.1.2" "nat POSTROUTING -o awgflow0 -j SNAT --to-source 10.8.1.2" "$FLOW_DIR/rules.iptables-legacy"
start snat_second AWG_CONF="$FLOW_DIR/plain.conf" AWG_ADDR="10.8.1.9/32"
check_has "stale SNAT: exit code" "rc=0" "$FLOW_DIR/snat_second"
check_has "stale SNAT: installs 10.8.1.9" "nat POSTROUTING -o awgflow0 -j SNAT --to-source 10.8.1.9" "$FLOW_DIR/rules.iptables-legacy"
check_lacks "stale SNAT: pruned old 10.8.1.2" "--to-source 10.8.1.2" "$FLOW_DIR/rules.iptables-legacy"

# Stale outbound --set-mss rule pruned when MTU changes under pmtu-unavailable fallback.
: > "$FLOW_DIR/rules.iptables-legacy"
start mss_out_1 AWG_CONF="$FLOW_DIR/plain.conf" FLOW_REFUSE_PMTU=1 WG_MTU=1360
check_has "stale outbound MSS: installs 1320" "mangle FORWARD -o awgflow0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1320" "$FLOW_DIR/rules.iptables-legacy"
start mss_out_2 AWG_CONF="$FLOW_DIR/plain.conf" FLOW_REFUSE_PMTU=1 WG_MTU=1280
check_has "stale outbound MSS: exit code" "rc=0" "$FLOW_DIR/mss_out_2"
check_has "stale outbound MSS: installs 1240" "mangle FORWARD -o awgflow0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1240" "$FLOW_DIR/rules.iptables-legacy"
check_lacks "stale outbound MSS: pruned old 1320" "--set-mss 1320" "$FLOW_DIR/rules.iptables-legacy"

# Client IPv6 SNAT fallback when MASQUERADE is refused.
flow_v4=1
flow_v6=1
: > "$FLOW_DIR/rules.ip6tables-legacy"
start v6_snat_fb AWG_CONF="$FLOW_DIR/plain.conf" AWG_ADDR="10.8.1.2/32 fd00::2/128" FLOW_REFUSE_V6_MASQ=1 AWG_NAT=on
check_has "client IPv6 SNAT fallback: exit code" "rc=0" "$FLOW_DIR/v6_snat_fb"
check_has "client IPv6 SNAT fallback: installed SNAT" "nat POSTROUTING -o awgflow0 -j SNAT --to-source fd00::2" "$FLOW_DIR/rules.ip6tables-legacy"

# underlay6_if MTU selected for IPv6 endpoint when underlay_if has a different MTU.
mkdir -p "$FLOW_DIR/sysnet/ethv4" "$FLOW_DIR/sysnet/ethv6"
echo 1500 > "$FLOW_DIR/sysnet/ethv4/mtu"
echo 1400 > "$FLOW_DIR/sysnet/ethv6/mtu"
flow_v4=1
flow_v6=0
flow_gw4="default via 172.30.0.1 dev ethv4"
flow_gw6="default via fe80::1 dev ethv6"
printf 'private_key=x\npublic_key=y\nendpoint=[2001:db8::1]:51820\nallowed_ip=192.0.2.0/24\n' \
    > "$FLOW_DIR/v6ep_mtu.conf"
start v6_underlay_mtu AWG_CONF="$FLOW_DIR/v6ep_mtu.conf" AWG_SYS_CLASS_NET="$FLOW_DIR/sysnet"
check_has "underlay6_if MTU: exit code" "rc=0" "$FLOW_DIR/v6_underlay_mtu"
check_has "underlay6_if MTU: uses ethv6 1400" "underlay 1400, outer headers 48" "$FLOW_DIR/v6_underlay_mtu"
flow_gw4="default via 172.30.0.1 dev awgflowveth"
flow_gw6="default via fe80::1 dev awgflowveth"

# --- Issue #62 regression tests ---

# 1. IPv4-mapped IPv6 endpoint ([::ffff:198.51.100.7]:51820) + allowed_ip=198.51.100.7/32
#    triggers exact_ep_conflict (FATAL) before daemon launch; overlap pins IPv4 & uses outer=28.
before_mapped=$(grep -c '' "$FLOW_DIR/daemon")
printf 'private_key=x\npublic_key=y\nendpoint=[::ffff:198.51.100.7]:51820\nallowed_ip=198.51.100.7/32\n' \
    > "$FLOW_DIR/mapped_conflict.conf"
start mapped_conflict AWG_CONF="$FLOW_DIR/mapped_conflict.conf"
check_has "mapped v6 endpoint /32 conflict: FATAL" \
    "FATAL: allowed_ip 198.51.100.7/32 matches active peer endpoint 198.51.100.7" \
    "$FLOW_DIR/mapped_conflict"
check_has "mapped v6 endpoint /32 conflict: exit code" "rc=1" "$FLOW_DIR/mapped_conflict"
check "mapped v6 endpoint /32 conflict did not start daemon" "$before_mapped" "$(grep -c '' "$FLOW_DIR/daemon")"

printf 'private_key=x\npublic_key=y\nendpoint=[::ffff:c633:6407]:51820\nallowed_ip=198.51.100.0/24\n' \
    > "$FLOW_DIR/mapped_overlap.conf"
: > "$FLOW_DIR/routes.mapped_overlap"
start mapped_overlap AWG_CONF="$FLOW_DIR/mapped_overlap.conf" FLOW_ROUTES="$FLOW_DIR/routes.mapped_overlap"
check_has "mapped v6 endpoint overlap: exit code" "rc=0" "$FLOW_DIR/mapped_overlap"
check_has "mapped v6 endpoint overlap: outer=28" "outer headers 28" "$FLOW_DIR/mapped_overlap"
check_has "mapped v6 endpoint overlap: pins v4 endpoint" \
    "route replace 198.51.100.7/32 via 172.30.0.1 dev awgflowveth" \
    "$FLOW_DIR/routes.mapped_overlap"

# 2. Scoped IPv6 endpoint ([fe80::1%eth0]:51820 / [fe80::1%3]:51820):
#    exact /128 conflict is FATAL; overlap/full-tunnel pins dev <zone>; invalid/unknown zones fail closed.
before_scoped=$(grep -c '' "$FLOW_DIR/daemon")
printf 'private_key=x\npublic_key=y\nendpoint=[fe80::1%%eth0]:51820\nallowed_ip=fe80::1/128\n' \
    > "$FLOW_DIR/scoped_conflict.conf"
start scoped_conflict AWG_CONF="$FLOW_DIR/scoped_conflict.conf" AWG_ADDR="fd00::2/128"
check_has "scoped v6 /128 conflict: FATAL" \
    "FATAL: allowed_ip fe80::1/128 matches active peer endpoint fe80::1%eth0" \
    "$FLOW_DIR/scoped_conflict"
check_has "scoped v6 /128 conflict: exit code" "rc=1" "$FLOW_DIR/scoped_conflict"

printf 'private_key=x\npublic_key=y\nendpoint=[fe80::1%%]:51820\nallowed_ip=::/0\n' \
    > "$FLOW_DIR/scoped_empty.conf"
start scoped_empty AWG_CONF="$FLOW_DIR/scoped_empty.conf" AWG_ADDR="fd00::2/128"
check_has "scoped v6 empty zone: FATAL" "FATAL: full-tunnel routing requires numeric peer endpoints" "$FLOW_DIR/scoped_empty"
check_has "scoped v6 empty zone: exit code" "rc=1" "$FLOW_DIR/scoped_empty"

printf 'private_key=x\npublic_key=y\nendpoint=[fe80::1%%../bad]:51820\nallowed_ip=::/0\n' \
    > "$FLOW_DIR/scoped_trav.conf"
start scoped_trav AWG_CONF="$FLOW_DIR/scoped_trav.conf" AWG_ADDR="fd00::2/128"
check_has "scoped v6 traversal zone: FATAL" "FATAL: full-tunnel routing requires numeric peer endpoints" "$FLOW_DIR/scoped_trav"
check_has "scoped v6 traversal zone: exit code" "rc=1" "$FLOW_DIR/scoped_trav"
check "scoped v6 pre-flight rejects did not start daemon" "$before_scoped" "$(grep -c '' "$FLOW_DIR/daemon")"

flow_v4=0
flow_v6=1
printf 'private_key=x\npublic_key=y\nendpoint=[fe80::1%%eth0]:51820\nallowed_ip=fe80::/64\n' \
    > "$FLOW_DIR/scoped_overlap.conf"
: > "$FLOW_DIR/routes.scoped_overlap"
start scoped_overlap AWG_CONF="$FLOW_DIR/scoped_overlap.conf" AWG_ADDR="fd00::2/128" FLOW_ROUTES="$FLOW_DIR/routes.scoped_overlap"
check_has "scoped v6 overlap: exit code" "rc=0" "$FLOW_DIR/scoped_overlap"
check_has "scoped v6 overlap: pins via dev eth0" "-6 route replace fe80::1/128 dev eth0" "$FLOW_DIR/routes.scoped_overlap"

echo 3 > "$FLOW_DIR/sysnet/ethv6/ifindex"
printf 'private_key=x\npublic_key=y\nendpoint=[fe80::1%%3]:51820\nallowed_ip=::/0\n' \
    > "$FLOW_DIR/scoped_num.conf"
: > "$FLOW_DIR/routes.scoped_num"
start scoped_num AWG_CONF="$FLOW_DIR/scoped_num.conf" AWG_ADDR="fd00::2/128" \
    AWG_SYS_CLASS_NET="$FLOW_DIR/sysnet" FLOW_ROUTES="$FLOW_DIR/routes.scoped_num"
check_has "scoped v6 numeric ifindex: exit code" "rc=0" "$FLOW_DIR/scoped_num"
check_has "scoped v6 numeric ifindex: uses ethv6 MTU 1400" "underlay 1400, outer headers 48" "$FLOW_DIR/scoped_num"
check_has "scoped v6 numeric ifindex: pins via dev ethv6" "-6 route replace fe80::1/128 dev ethv6" "$FLOW_DIR/routes.scoped_num"

printf 'private_key=x\npublic_key=y\nendpoint=[fe80::1%%999]:51820\nallowed_ip=::/0\n' \
    > "$FLOW_DIR/scoped_unknown.conf"
start scoped_unknown AWG_CONF="$FLOW_DIR/scoped_unknown.conf" AWG_ADDR="fd00::2/128" \
    AWG_SYS_CLASS_NET="$FLOW_DIR/sysnet"
check_has "scoped v6 unknown ifindex: FATAL" "FATAL: unknown IPv6 endpoint scope zone '999'" "$FLOW_DIR/scoped_unknown"
check_has "scoped v6 unknown ifindex: exit code" "rc=1" "$FLOW_DIR/scoped_unknown"

# 3. Bug #1: Dual-stack profile with WG_MTU < 1280 or conf/$IFACE/disable_ipv6=1
#    (all=0) skips IPv6 addr & non-default IPv6 routes on $IFACE with WARN while
#    keeping IPv4 working and blocking IPv6 underlay (unreachable ::/0).
flow_v4=1
flow_v6=0
flow_addr_mode=fail_v6
flow_route6_fail_iface=1
printf 'private_key=x\npublic_key=y\nendpoint=198.51.100.7:51820\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\nallowed_ip=2001:db8:42::/48\n' \
    > "$FLOW_DIR/dual_extra_v6.conf"
: > "$FLOW_DIR/routes.low_mtu_dual"
: > "$FLOW_DIR/addrs.low_mtu_dual"
start low_mtu_dual AWG_CONF="$FLOW_DIR/dual_extra_v6.conf" AWG_ADDR="10.8.1.2/32 fd00::2/128" \
    WG_MTU=1200 FLOW_ROUTES="$FLOW_DIR/routes.low_mtu_dual" FLOW_ADDRS="$FLOW_DIR/addrs.low_mtu_dual"
check_has "low MTU dual-stack: exit code" "rc=0" "$FLOW_DIR/low_mtu_dual"
check_has "low MTU dual-stack: warns skipping IPv6 addr" "WARN: skipping IPv6 address fd00::2/128: awgflow0 MTU (1200)" "$FLOW_DIR/low_mtu_dual"
check_has "low MTU dual-stack: warns skipping non-default IPv6 route" "WARN: skipping IPv6 route 2001:db8:42::/48: awgflow0 MTU (1200)" "$FLOW_DIR/low_mtu_dual"
check_lacks "low MTU dual-stack: never called ip addr add for v6" "fd00::2/128" "$FLOW_DIR/addrs.low_mtu_dual"
check_has "low MTU dual-stack: installs IPv4 default" "route replace 0.0.0.0/0 dev awgflow0" "$FLOW_DIR/routes.low_mtu_dual"
check_has "low MTU dual-stack: blocks IPv6 underlay" "-6 route replace unreachable ::/0" "$FLOW_DIR/routes.low_mtu_dual"
check_lacks "low MTU dual-stack: skips non-default IPv6 route" "2001:db8:42::/48" "$FLOW_DIR/routes.low_mtu_dual"

mkdir -p "$FLOW_DIR/proc_defdis/conf/all" "$FLOW_DIR/proc_defdis/conf/awgflow0"
echo 0 > "$FLOW_DIR/proc_defdis/conf/all/disable_ipv6"
echo 1 > "$FLOW_DIR/proc_defdis/conf/awgflow0/disable_ipv6"
: > "$FLOW_DIR/routes.defdis_dual"
: > "$FLOW_DIR/addrs.defdis_dual"
start defdis_dual AWG_CONF="$FLOW_DIR/dual_extra_v6.conf" AWG_ADDR="10.8.1.2/32 fd00::2/128" \
    AWG_PROC_SYS_IPV6="$FLOW_DIR/proc_defdis" FLOW_ROUTES="$FLOW_DIR/routes.defdis_dual" FLOW_ADDRS="$FLOW_DIR/addrs.defdis_dual"
check_has "iface disable_ipv6=1 dual-stack: exit code" "rc=0" "$FLOW_DIR/defdis_dual"
check_has "iface disable_ipv6=1 dual-stack: warns skipping IPv6 addr" "WARN: skipping IPv6 address fd00::2/128: IPv6 is disabled on awgflow0" "$FLOW_DIR/defdis_dual"
check_has "iface disable_ipv6=1 dual-stack: warns skipping non-default IPv6 route" "WARN: skipping IPv6 route 2001:db8:42::/48: IPv6 is disabled on awgflow0" "$FLOW_DIR/defdis_dual"
check_lacks "iface disable_ipv6=1 dual-stack: never called ip addr add for v6" "fd00::2/128" "$FLOW_DIR/addrs.defdis_dual"
check_has "iface disable_ipv6=1 dual-stack: installs IPv4 default" "route replace 0.0.0.0/0 dev awgflow0" "$FLOW_DIR/routes.defdis_dual"
check_has "iface disable_ipv6=1 dual-stack: blocks IPv6 underlay" "-6 route replace unreachable ::/0" "$FLOW_DIR/routes.defdis_dual"
check_lacks "iface disable_ipv6=1 dual-stack: skips non-default IPv6 route" "2001:db8:42::/48" "$FLOW_DIR/routes.defdis_dual"
flow_addr_mode=""
flow_route6_fail_iface=0

# 4. P3 #8: IPv4 client NAT restart when SNAT is refused preserves existing
#    MASQUERADE without deleting and re-adding it (no transient NAT drop).
: > "$FLOW_DIR/rules.iptables-legacy"
: > "$FLOW_DIR/ipt_ops.masq"
start nat_masq_1 AWG_CONF="$FLOW_DIR/plain.conf" FLOW_REFUSE_V4_SNAT=1 FLOW_IPT_OPS="$FLOW_DIR/ipt_ops.masq"
check_has "v4 SNAT refused run 1: exit code" "rc=0" "$FLOW_DIR/nat_masq_1"
check_has "v4 SNAT refused run 1: enabled masquerade" "nat POSTROUTING -o awgflow0 -j MASQUERADE" "$FLOW_DIR/rules.iptables-legacy"
: > "$FLOW_DIR/ipt_ops.masq"
start nat_masq_2 AWG_CONF="$FLOW_DIR/plain.conf" FLOW_REFUSE_V4_SNAT=1 FLOW_IPT_OPS="$FLOW_DIR/ipt_ops.masq"
check_has "v4 SNAT refused run 2: exit code" "rc=0" "$FLOW_DIR/nat_masq_2"
check_has "v4 SNAT refused run 2: kept existing masquerade" "nat: masquerade on awgflow0 already present" "$FLOW_DIR/nat_masq_2"
check_lacks "v4 SNAT refused run 2: never deleted MASQUERADE" "MASQUERADE" "$FLOW_DIR/ipt_ops.masq"

# 5. P3 #8: Signal-accurate abort_if_stopping exit code (SIGINT -> 130, SIGTERM -> 143).
# Run the entrypoint subshell in the foreground (so POSIX non-interactive `&`
# does not ignore SIGINT) and send the signal from a background helper.
for sig_spec in "INT:130" "TERM:143"; do
    sig_name=${sig_spec%%:*}
    sig_rc=${sig_spec##*:}
    rm -f "$FLOW_DIR/link.awgflow0" "$FLOW_DIR/pause.$sig_name" "$FLOW_DIR/pause.$sig_name.tmp"
    (
        _w=0
        while [ ! -s "$FLOW_DIR/pause.$sig_name" ] && [ "$_w" -lt 80 ]; do
            _w=$((_w + 1))
            sleep 0.05
        done
        if [ -s "$FLOW_DIR/pause.$sig_name" ]; then
            kill "-$sig_name" "$(cat "$FLOW_DIR/pause.$sig_name")" 2>/dev/null || true
        fi
    ) &
    _killer_pid=$!
    (
        export AWG_CONF="$FLOW_DIR/plain.conf" FLOW_PAUSE_BEFORE_DAEMON="$FLOW_DIR/pause.$sig_name"
        set --
        . "$entry"
    ) > "$FLOW_DIR/sig_abort_$sig_name" 2>&1
    echo "rc=$?" >> "$FLOW_DIR/sig_abort_$sig_name"
    wait "$_killer_pid" 2>/dev/null || true
    check_has "startup abort on SIG$sig_name exits $sig_rc" "rc=$sig_rc" "$FLOW_DIR/sig_abort_$sig_name"
done

# 6. Issue #65: Early daemon exit and TUN wait timeout in client full-tunnel mode
#    must pin endpoints and block underlay defaults (fail closed, no leak).
flow_v4=1
flow_v6=1
: > "$FLOW_DIR/routes.early_crash_full"
start early_crash_full AWG_CONF="$FLOW_DIR/v4ep_dual.conf" AWG_ADDR="10.8.1.2/32 fd00::2/128" \
    FLOW_DAEMON_MODE=crash42 FLOW_ROUTES="$FLOW_DIR/routes.early_crash_full"
check_has "early crash full-tunnel: FATAL" "FATAL: daemon exited with status 42 before awgflow0 appeared" "$FLOW_DIR/early_crash_full"
check_has "early crash full-tunnel: preserves rc=42" "rc=42" "$FLOW_DIR/early_crash_full"
check_has "early crash full-tunnel: pins endpoint" "route replace 198.51.100.7/32 via 172.30.0.1 dev awgflowveth" "$FLOW_DIR/routes.early_crash_full"
check_has "early crash full-tunnel: flushes IPv4 default" "route del default" "$FLOW_DIR/routes.early_crash_full"
check_has "early crash full-tunnel: blocks IPv4 default" "route replace unreachable 0.0.0.0/0" "$FLOW_DIR/routes.early_crash_full"
check_has "early crash full-tunnel: flushes IPv6 default" "-6 route del default" "$FLOW_DIR/routes.early_crash_full"
check_has "early crash full-tunnel: blocks IPv6 default" "-6 route replace unreachable ::/0" "$FLOW_DIR/routes.early_crash_full"

: > "$FLOW_DIR/routes.tun_timeout_full"
start tun_timeout_full AWG_CONF="$FLOW_DIR/v4ep_dual.conf" AWG_ADDR="10.8.1.2/32 fd00::2/128" \
    FLOW_DAEMON_MODE=notun AWG_TUN_WAIT_TICKS=2 FLOW_ROUTES="$FLOW_DIR/routes.tun_timeout_full"
check_has "TUN timeout full-tunnel: FATAL" "FATAL: awgflow0 did not appear" "$FLOW_DIR/tun_timeout_full"
check_has "TUN timeout full-tunnel: exit code" "rc=1" "$FLOW_DIR/tun_timeout_full"
check_has "TUN timeout full-tunnel: pins endpoint" "route replace 198.51.100.7/32 via 172.30.0.1 dev awgflowveth" "$FLOW_DIR/routes.tun_timeout_full"
check_has "TUN timeout full-tunnel: flushes IPv4 default" "route del default" "$FLOW_DIR/routes.tun_timeout_full"
check_has "TUN timeout full-tunnel: blocks IPv4 default" "route replace unreachable 0.0.0.0/0" "$FLOW_DIR/routes.tun_timeout_full"
check_has "TUN timeout full-tunnel: flushes IPv6 default" "-6 route del default" "$FLOW_DIR/routes.tun_timeout_full"
check_has "TUN timeout full-tunnel: blocks IPv6 default" "-6 route replace unreachable ::/0" "$FLOW_DIR/routes.tun_timeout_full"

# 7. Issue #72: Validation failures after client full-tunnel intent is known
#    (invalid WG_MTU, invalid/late profile mtu=, non-numeric endpoint, exact
#    endpoint conflict) must fail closed while preserving the original FATAL
#    error, without disrupting an already-existing $IFACE tunnel or split-tunnel
#    profiles.
cat > "$FLOW_DIR/full_v4_only.conf" <<'EOF'
private_key=x
public_key=y
endpoint=198.51.100.7:51820
allowed_ip=0.0.0.0/0
EOF
cat > "$FLOW_DIR/full_bad_prof_mtu.conf" <<'EOF'
mtu=bogus
private_key=x
public_key=y
endpoint=198.51.100.7:51820
allowed_ip=0.0.0.0/0
EOF
cat > "$FLOW_DIR/full_late_mtu.conf" <<'EOF'
private_key=x
mtu=1400
public_key=y
endpoint=198.51.100.7:51820
allowed_ip=0.0.0.0/0
EOF
cat > "$FLOW_DIR/full_non_num_ep.conf" <<'EOF'
private_key=x
public_key=y
endpoint=vpn.example.com:51820
allowed_ip=0.0.0.0/0
EOF
cat > "$FLOW_DIR/full_exact_conflict.conf" <<'EOF'
private_key=x
public_key=y
endpoint=198.51.100.7:51820
allowed_ip=0.0.0.0/0
allowed_ip=198.51.100.7/32
EOF

before_val=$(grep -c '' "$FLOW_DIR/daemon")
: > "$FLOW_DIR/routes.bad_wg_mtu_full"
start bad_wg_mtu_full AWG_CONF="$FLOW_DIR/full_v4_only.conf" WG_MTU=abc \
    FLOW_ROUTES="$FLOW_DIR/routes.bad_wg_mtu_full"
check_has "bad WG_MTU full-tunnel: FATAL" "FATAL: WG_MTU=abc is not an MTU" "$FLOW_DIR/bad_wg_mtu_full"
check_has "bad WG_MTU full-tunnel: exit code" "rc=1" "$FLOW_DIR/bad_wg_mtu_full"
check_has "bad WG_MTU full-tunnel: flushes IPv4 default" "route del default" "$FLOW_DIR/routes.bad_wg_mtu_full"
check_has "bad WG_MTU full-tunnel: blocks IPv4 default" "route replace unreachable 0.0.0.0/0" "$FLOW_DIR/routes.bad_wg_mtu_full"
check_has "bad WG_MTU full-tunnel: flushes IPv6 default" "-6 route del default" "$FLOW_DIR/routes.bad_wg_mtu_full"
check_has "bad WG_MTU full-tunnel: blocks IPv6 default" "-6 route replace unreachable ::/0" "$FLOW_DIR/routes.bad_wg_mtu_full"

: > "$FLOW_DIR/routes.bad_prof_mtu_full"
start bad_prof_mtu_full AWG_CONF="$FLOW_DIR/full_bad_prof_mtu.conf" \
    FLOW_ROUTES="$FLOW_DIR/routes.bad_prof_mtu_full"
check_has "bad profile mtu= full-tunnel: FATAL" "starts with mtu=bogus, which is not an MTU" "$FLOW_DIR/bad_prof_mtu_full"
check_has "bad profile mtu= full-tunnel: exit code" "rc=1" "$FLOW_DIR/bad_prof_mtu_full"
check_has "bad profile mtu= full-tunnel: blocks IPv4 default" "route replace unreachable 0.0.0.0/0" "$FLOW_DIR/routes.bad_prof_mtu_full"

: > "$FLOW_DIR/routes.late_mtu_full"
start late_mtu_full AWG_CONF="$FLOW_DIR/full_late_mtu.conf" \
    FLOW_ROUTES="$FLOW_DIR/routes.late_mtu_full"
check_has "late mtu= full-tunnel: FATAL" "FATAL: mtu=1400 is not the first line" "$FLOW_DIR/late_mtu_full"
check_has "late mtu= full-tunnel: exit code" "rc=1" "$FLOW_DIR/late_mtu_full"
check_has "late mtu= full-tunnel: blocks IPv4 default" "route replace unreachable 0.0.0.0/0" "$FLOW_DIR/routes.late_mtu_full"

: > "$FLOW_DIR/routes.non_num_ep_full"
start non_num_ep_full AWG_CONF="$FLOW_DIR/full_non_num_ep.conf" \
    FLOW_ROUTES="$FLOW_DIR/routes.non_num_ep_full"
check_has "non-numeric ep full-tunnel: FATAL" "FATAL: full-tunnel routing requires numeric peer endpoints (got vpn.example.com)" "$FLOW_DIR/non_num_ep_full"
check_has "non-numeric ep full-tunnel: exit code" "rc=1" "$FLOW_DIR/non_num_ep_full"
check_has "non-numeric ep full-tunnel: blocks IPv4 default" "route replace unreachable 0.0.0.0/0" "$FLOW_DIR/routes.non_num_ep_full"

: > "$FLOW_DIR/routes.exact_conflict_full"
start exact_conflict_full AWG_CONF="$FLOW_DIR/full_exact_conflict.conf" \
    FLOW_ROUTES="$FLOW_DIR/routes.exact_conflict_full"
check_has "exact conflict full-tunnel: FATAL" "FATAL: allowed_ip 198.51.100.7/32 matches active peer endpoint 198.51.100.7" "$FLOW_DIR/exact_conflict_full"
check_has "exact conflict full-tunnel: exit code" "rc=1" "$FLOW_DIR/exact_conflict_full"
check_has "exact conflict full-tunnel: blocks IPv4 default" "route replace unreachable 0.0.0.0/0" "$FLOW_DIR/routes.exact_conflict_full"

# Existing live $IFACE must NOT have its routes flushed on duplicate start or invalid WG_MTU.
: > "$FLOW_DIR/link.awgflow0"
: > "$FLOW_DIR/routes.preexist_bad_mtu"
FLOW_KEEP_LINK=1 start preexist_bad_mtu AWG_CONF="$FLOW_DIR/full_v4_only.conf" WG_MTU=abc \
    FLOW_ROUTES="$FLOW_DIR/routes.preexist_bad_mtu"
check_has "pre-existing IFACE + bad WG_MTU: preserves FATAL" "FATAL: WG_MTU=abc is not an MTU" "$FLOW_DIR/preexist_bad_mtu"
check_has "pre-existing IFACE + bad WG_MTU: exit code" "rc=1" "$FLOW_DIR/preexist_bad_mtu"
check_lacks "pre-existing IFACE + bad WG_MTU: no route del" "route del" "$FLOW_DIR/routes.preexist_bad_mtu"
check_lacks "pre-existing IFACE + bad WG_MTU: no unreachable" "unreachable" "$FLOW_DIR/routes.preexist_bad_mtu"
rm -f "$FLOW_DIR/link.awgflow0"

# Split-tunnel profile with invalid WG_MTU must NOT flush underlay defaults.
: > "$FLOW_DIR/routes.split_bad_mtu"
start split_bad_mtu AWG_CONF="$FLOW_DIR/plain.conf" WG_MTU=abc \
    FLOW_ROUTES="$FLOW_DIR/routes.split_bad_mtu"
check_has "split-tunnel bad WG_MTU: FATAL" "FATAL: WG_MTU=abc is not an MTU" "$FLOW_DIR/split_bad_mtu"
check_has "split-tunnel bad WG_MTU: exit code" "rc=1" "$FLOW_DIR/split_bad_mtu"
check_lacks "split-tunnel bad WG_MTU: no route del" "route del" "$FLOW_DIR/routes.split_bad_mtu"
check_lacks "split-tunnel bad WG_MTU: no unreachable" "unreachable" "$FLOW_DIR/routes.split_bad_mtu"
check "early validation failures never started daemon" "$before_val" "$(grep -c '' "$FLOW_DIR/daemon")"

rm -rf "$FLOW_DIR"
exit "$failed"
