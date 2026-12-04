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
# underlay is the entrypoint's fallback of 1500; the tunnel has a global IPv6
# address when flow_v6 is 1. Everything else succeeds quietly.
flow_v6=0
ip() {
    case "$*" in
        "route show default") echo "default via 172.30.0.1 dev awgflowveth" ;;
        *"addr show dev "*" scope global") [ "$flow_v6" = 0 ] || echo "inet6 fd00::2/128" ;;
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

rm -rf "$FLOW_DIR"
exit "$failed"
