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
# The daemon records what it was started with, and exits.
printf '%s\n' '#!/bin/sh' 'echo "WG_MTU=${WG_MTU:-unset} $*" >> "$FLOW_DIR/daemon"' \
    > "$FLOW_DIR/bin/daemon"
# iptables-legacy and ip6tables-legacy keep "<table> <chain> <spec>" lines in
# a file each, as the kernel keeps the rules of one namespace.
cat > "$FLOW_DIR/bin/iptables-legacy" <<'EOF'
#!/bin/sh
rules="$FLOW_DIR/rules.${0##*/}"
touch "$rules"
table=filter
if [ "$1" = -t ]; then table=$2; shift 2; fi
op=$1
shift
case "$op" in
    -L) ;;
    -C) grep -qxF "$table $*" "$rules" ;;
    -A) echo "$table $*" >> "$rules" ;;
    -D) grep -qxF "$table $*" "$rules" || exit 1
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
ip() {
    case "$*" in
        "route show default") [ -n "$flow_gw4" ] && echo "$flow_gw4" ;;
        "-6 route show default") [ -n "$flow_gw6" ] && echo "$flow_gw6" ;;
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

# 1. IPv6 endpoint + IPv4 full-tunnel: must install 0.0.0.0/0 without IPv4 pin.
flow_v4=1
flow_v6=0
: > "$FLOW_DIR/routes.v6ep_v4full"
start v6ep_v4full AWG_CONF="$FLOW_DIR/v6ep_v4full.conf" FLOW_ROUTES="$FLOW_DIR/routes.v6ep_v4full"
check_has "v6ep + v4 full: exit code" "rc=0" "$FLOW_DIR/v6ep_v4full"
check_has "v6ep + v4 full: installs 0.0.0.0/0" "route replace 0.0.0.0/0 dev awgflow0" "$FLOW_DIR/routes.v6ep_v4full"
check "v6ep + v4 full: no IPv4 endpoint pin" 0 "$(grep -c '/32 via ' "$FLOW_DIR/routes.v6ep_v4full" || true)"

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

rm -rf "$FLOW_DIR"
exit "$failed"
