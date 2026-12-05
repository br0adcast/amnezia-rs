#!/bin/sh
# Server mode and raw UAPI detection tests for docker/entrypoint.sh.
# Uses stand-ins for amnezia-rs, ip, iptables-legacy, and ip6tables-legacy.
# Runs under any POSIX shell without root: `sh tests/container/entrypoint_server.sh`.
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
    case "$(cat "$3" 2>/dev/null)" in
        *"$2"*) echo "ok   $1" ;;
        *) echo "FAIL $1: '$2' not in:"; cat "$3" 2>/dev/null; failed=1 ;;
    esac
}
check_lacks() { # label, needle, file
    case "$(cat "$3" 2>/dev/null)" in
        *"$2"*) echo "FAIL $1: '$2' unexpectedly in:"; cat "$3" 2>/dev/null; failed=1 ;;
        *) echo "ok   $1" ;;
    esac
}

S_DIR=$(mktemp -d) || exit 1
export S_DIR
mkdir "$S_DIR/bin" "$S_DIR/config" "$S_DIR/config_raw" "$S_DIR/config_def"

cat > "$S_DIR/bin/amnezia-rs" <<'EOF'
#!/bin/sh
if [ "$1" = convert ]; then
    input=$2
    shift 2
    out=""
    addr=""
    while [ $# -gt 0 ]; do
        case $1 in
            --out) out=$2; shift 2 ;;
            --address-out) addr=$2; shift 2 ;;
            *) shift ;;
        esac
    done
    if [ "$input" = - ]; then data=$(cat); else data=$(cat "$input"); fi
    echo "convert $input" >> "$S_DIR/converts"
    cat > "$out" <<'UAPI'
private_key=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
listen_port=51820
s4=12
content_padding_addition=10-100
public_key=202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f
allowed_ip=10.8.0.2/32
public_key=d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef
allowed_ip=10.8.0.3/32
UAPI
    case "$data" in
        *NESTED_COVER_TEST*)
            printf 'allowed_ip=0.0.0.0/1\nallowed_ip=128.0.0.0/1\nallowed_ip=::/1\nallowed_ip=8000::/1\npublic_key=e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff\nallowed_ip=0.0.0.0/2\nallowed_ip=64.0.0.0/2\nallowed_ip=128.0.0.0/2\nallowed_ip=192.0.0.0/2\nallowed_ip=::/2\nallowed_ip=4000::/2\nallowed_ip=8000::/2\nallowed_ip=c000::/2\nallowed_ip=fd00::3/128\n' >> "$out"
            ;;
        *SPLIT_DEFAULT_TEST*) printf 'allowed_ip=0.0.0.0/1\nallowed_ip=128.0.0.0/1\nallowed_ip=::/1\nallowed_ip=8000::/1\nallowed_ip=fd00::3/128\n' >> "$out" ;;
        *EXPANDED_DEFAULT_TEST*) printf 'allowed_ip=1.2.3.4/0\nallowed_ip=0:0:0:0:0:0:0:0/0\n' >> "$out" ;;
        *DEFAULT_TEST*) printf 'allowed_ip=0.0.0.0/0\nallowed_ip=::/0\n' >> "$out" ;;
        *V6_TEST*) printf 'allowed_ip=fd00::3/128\n' >> "$out" ;;
    esac
    if [ -n "$addr" ]; then
        case "$data" in
            *V6_TEST*|*SPLIT_DEFAULT_TEST*|*NESTED_COVER_TEST*) echo "10.8.0.1/24 fd00::1/64" > "$addr" ;;
            *) echo "10.8.0.1/24" > "$addr" ;;
        esac
    fi
    echo "note: input: .conf file" >&2
    exit 0
fi
: > "$S_DIR/link.$2"
echo "WG_MTU=${WG_MTU:-unset} $*" >> "$S_DIR/daemon"
EOF

cat > "$S_DIR/bin/iptables-legacy" <<'EOF'
#!/bin/sh
rules="$S_DIR/rules.${0##*/}"
touch "$rules"
table=filter
if [ "$1" = -t ]; then table=$2; shift 2; fi
if [ "${SRV_FAIL_NAT_TABLE:-0}" = 1 ] && [ "$table" = nat ]; then exit 1; fi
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
cp "$S_DIR/bin/iptables-legacy" "$S_DIR/bin/ip6tables-legacy"
chmod +x "$S_DIR/bin/amnezia-rs" "$S_DIR/bin/iptables-legacy" "$S_DIR/bin/ip6tables-legacy"
PATH="$S_DIR/bin:$PATH"

srv_v6=0
srv_gw4="default via 172.30.0.1 dev eth0"
srv_gw6="default via fe80::1 dev eth0"
ip() {
    case "$*" in
        "link show "*) [ -f "$S_DIR/link.$3" ] ;;
        "route show default") [ -n "$srv_gw4" ] && echo "$srv_gw4" ;;
        "-6 route show default") [ -n "$srv_gw6" ] && echo "$srv_gw6" ;;
        "-4 addr show dev "*" scope global") echo "inet 10.8.0.1/24 scope global awgsrv0" ;;
        *"addr show dev "*" scope global") [ "$srv_v6" = 0 ] || echo "inet6 fd00::1/64" ;;
        "addr add "*) echo "$*" >> "$S_DIR/addrs" ;;
        "route replace "*|"-6 route replace "*) echo "$*" >> "$S_DIR/routes" ;;
    esac
}

unset WG_MTU AWG_KEY AWG_ADDR AWG_NAT AWG_ENTRYPOINT_FUNCTIONS_ONLY
export AWG_BIN="$S_DIR/bin/amnezia-rs" AWG_IFACE=awgsrv0 AWG_RUNTIME_DIR="$S_DIR/run" \
    AWG_CONF="$S_DIR/missing.conf" AWG_MODE=server

start() {
    name=$1
    shift
    rm -f "$S_DIR"/link.*
    : > "$S_DIR/routes"
    : > "$S_DIR/addrs"
    : > "$S_DIR/rules.iptables-legacy"
    : > "$S_DIR/rules.ip6tables-legacy"
    (
        for assignment in "$@"; do export "$assignment"; done
        set --
        . "$entry"
    ) > "$S_DIR/$name" 2>&1
    echo "rc=$?" >> "$S_DIR/$name"
}

# 1. Multi-peer server .conf with AWG_NAT=auto (default -> egress NAT on eth0)
cat > "$S_DIR/config/server.conf" <<'EOF'
[Interface]
PrivateKey = 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
Address = 10.8.0.1/24
ListenPort = 51820

[Peer]
PublicKey = 202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f
AllowedIPs = 10.8.0.2/32

[Peer]
PublicKey = d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef
AllowedIPs = 10.8.0.3/32
EOF
: > "$S_DIR/converts"
start srv_auto "AWG_CONFIG_DIR=$S_DIR/config"
check_has "server auto: exit code" "rc=0" "$S_DIR/srv_auto"
check "server auto: called convert once" 1 "$(wc -l < "$S_DIR/converts" | tr -d ' ')"
check_has "server auto: daemon started" "WG_MTU=1280 -f awgsrv0 --config $S_DIR/run/awgsrv0.conf" "$S_DIR/daemon"
check_has "server auto: tun addr" "addr add 10.8.0.1/24 dev awgsrv0" "$S_DIR/addrs"
check_has "server auto: peer 1 route" "route replace 10.8.0.2/32 dev awgsrv0" "$S_DIR/routes"
check_has "server auto: peer 2 route" "route replace 10.8.0.3/32 dev awgsrv0" "$S_DIR/routes"
check_lacks "server auto: no 0.0.0.0/0 route" "0.0.0.0/0" "$S_DIR/routes"
check_has "server auto: egress NAT on eth0" "nat POSTROUTING -o eth0 -j MASQUERADE" "$S_DIR/rules.iptables-legacy"
check_lacks "server auto: no NAT on tun" "-o awgsrv0 -j" "$S_DIR/rules.iptables-legacy"
check_has "server auto: outbound MSS clamp" "mangle FORWARD -o awgsrv0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu" "$S_DIR/rules.iptables-legacy"
check_has "server auto: inbound MSS clamp" "mangle FORWARD -i awgsrv0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1240" "$S_DIR/rules.iptables-legacy"

# 2. Server .conf with accidental 0.0.0.0/0 and ::/0: ignored with warning, no default hijack
cp "$S_DIR/config/server.conf" "$S_DIR/config_def/server.conf"
echo "# DEFAULT_TEST" >> "$S_DIR/config_def/server.conf"
start srv_def "AWG_CONFIG_DIR=$S_DIR/config_def" AWG_NAT=on
check_has "server default ignore: exit code" "rc=0" "$S_DIR/srv_def"
check_has "server default ignore: warned 0.0.0.0/0" "ignoring default allowed_ip 0.0.0.0/0" "$S_DIR/srv_def"
check_has "server default ignore: warned ::/0" "ignoring default allowed_ip ::/0" "$S_DIR/srv_def"
check_lacks "server default ignore: no 0.0.0.0/0 route" "0.0.0.0/0" "$S_DIR/routes"
check_lacks "server default ignore: no ::/0 route" "::/0" "$S_DIR/routes"
check_has "server default ignore: NAT on eth0" "nat POSTROUTING -o eth0 -j MASQUERADE" "$S_DIR/rules.iptables-legacy"

# 2b. Server .conf with expanded default spellings (1.2.3.4/0 and 0:0:0:0:0:0:0:0/0):
#     normalized and ignored with warning, no default hijack.
mkdir -p "$S_DIR/config_expdef"
cp "$S_DIR/config/server.conf" "$S_DIR/config_expdef/server.conf"
echo "# EXPANDED_DEFAULT_TEST" >> "$S_DIR/config_expdef/server.conf"
start srv_expdef "AWG_CONFIG_DIR=$S_DIR/config_expdef" AWG_NAT=on
check_has "server expanded default ignore: exit code" "rc=0" "$S_DIR/srv_expdef"
check_has "server expanded default ignore: warned 0.0.0.0/0" "ignoring default allowed_ip 0.0.0.0/0" "$S_DIR/srv_expdef"
check_has "server expanded default ignore: warned ::/0" "ignoring default allowed_ip ::/0" "$S_DIR/srv_expdef"
check_lacks "server expanded default ignore: no 0.0.0.0/0 route" "0.0.0.0/0" "$S_DIR/routes"
check_lacks "server expanded default ignore: no 1.2.3.4/0 route" "1.2.3.4/0" "$S_DIR/routes"
check_lacks "server expanded default ignore: no ::/0 route" "::/0" "$S_DIR/routes"
check_lacks "server expanded default ignore: no expanded v6 route" "0:0:0:0:0:0:0:0/0" "$S_DIR/routes"

# 3. AWG_NAT=off disables egress NAT while preserving routes & MSS clamping
start srv_nat_off "AWG_CONFIG_DIR=$S_DIR/config" AWG_NAT=off
check_has "server nat=off: exit code" "rc=0" "$S_DIR/srv_nat_off"
check_has "server nat=off: logged disabled" "nat: disabled (AWG_NAT=off)" "$S_DIR/srv_nat_off"
check_lacks "server nat=off: no nat POSTROUTING" "nat POSTROUTING" "$S_DIR/rules.iptables-legacy"
check_has "server nat=off: keeps routes" "route replace 10.8.0.2/32 dev awgsrv0" "$S_DIR/routes"
check_has "server nat=off: keeps MSS clamp" "mangle FORWARD -o awgsrv0" "$S_DIR/rules.iptables-legacy"

# 4. Raw UAPI file in /config: detected directly without calling convert
cat > "$S_DIR/config_raw/awgsrv0.conf" <<'EOF'
private_key=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
listen_port=51820
s4=12
content_padding_addition=10-100
public_key=202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f
allowed_ip=10.8.0.2/32
EOF
: > "$S_DIR/converts"
start srv_raw "AWG_CONFIG_DIR=$S_DIR/config_raw" AWG_ADDR="10.8.0.1/24"
check_has "server raw UAPI: exit code" "rc=0" "$S_DIR/srv_raw"
check "server raw UAPI: convert NOT called" 0 "$(wc -l < "$S_DIR/converts" | tr -d ' ')"
check_has "server raw UAPI: logged raw UAPI" "profile: raw UAPI $S_DIR/config_raw/awgsrv0.conf" "$S_DIR/srv_raw"
check_has "server raw UAPI: daemon uses raw path" "WG_MTU=1280 -f awgsrv0 --config $S_DIR/config_raw/awgsrv0.conf" "$S_DIR/daemon"
check_has "server raw UAPI: peer route installed" "route replace 10.8.0.2/32 dev awgsrv0" "$S_DIR/routes"
check_has "server raw UAPI: egress NAT on eth0" "nat POSTROUTING -o eth0 -j MASQUERADE" "$S_DIR/rules.iptables-legacy"

# 5. Server IPv6 tunnel + egress NAT6 + IPv6 MSS clamping
srv_v6=1
cp "$S_DIR/config/server.conf" "$S_DIR/config/server_v6.conf"
rm -f "$S_DIR/config/server.conf"
echo "# V6_TEST" >> "$S_DIR/config/server_v6.conf"
start srv_v6 "AWG_CONFIG_DIR=$S_DIR/config"
check_has "server v6: exit code" "rc=0" "$S_DIR/srv_v6"
check_has "server v6: peer v6 route" "route replace fd00::3/128 dev awgsrv0" "$S_DIR/routes"
check_has "server v6: egress NAT6 on eth0" "nat POSTROUTING -o eth0 -j MASQUERADE" "$S_DIR/rules.ip6tables-legacy"
check_has "server v6: inbound MSS6" "mangle FORWARD -i awgsrv0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1220" "$S_DIR/rules.ip6tables-legacy"

# 6. P1 #7: Server .conf with split-default pairs (0.0.0.0/1 + 128.0.0.0/1,
#    ::/1 + 8000::/1): default-covering splits are ignored with warnings while
#    normal peer routes are preserved.
mkdir -p "$S_DIR/config_splitdef"
cp "$S_DIR/config/server_v6.conf" "$S_DIR/config_splitdef/server.conf"
echo "# SPLIT_DEFAULT_TEST" >> "$S_DIR/config_splitdef/server.conf"
srv_v6=1
start srv_splitdef "AWG_CONFIG_DIR=$S_DIR/config_splitdef" AWG_NAT=on
check_has "server split-default: exit code" "rc=0" "$S_DIR/srv_splitdef"
check_has "server split-default: warned 0.0.0.0/1" "ignoring default-covering allowed_ip 0.0.0.0/1" "$S_DIR/srv_splitdef"
check_has "server split-default: warned 128.0.0.0/1" "ignoring default-covering allowed_ip 128.0.0.0/1" "$S_DIR/srv_splitdef"
check_has "server split-default: warned ::/1" "ignoring default-covering allowed_ip ::/1" "$S_DIR/srv_splitdef"
check_has "server split-default: warned 8000::/1" "ignoring default-covering allowed_ip 8000::/1" "$S_DIR/srv_splitdef"
check_lacks "server split-default: no 0.0.0.0/1 route" "0.0.0.0/1" "$S_DIR/routes"
check_lacks "server split-default: no 128.0.0.0/1 route" "128.0.0.0/1" "$S_DIR/routes"
check_lacks "server split-default: no ::/1 route" "::/1" "$S_DIR/routes"
check_lacks "server split-default: no 8000::/1 route" "8000::/1" "$S_DIR/routes"
check_has "server split-default: keeps normal v4 peer route" "route replace 10.8.0.2/32 dev awgsrv0" "$S_DIR/routes"
check_has "server split-default: keeps normal v6 peer route" "route replace fd00::3/128 dev awgsrv0" "$S_DIR/routes"

# 6b. Issue #62 (Bug #9): Redundant nested full-space covers (/1x2 on Peer 1
#     and /2x4 on Peer 2, for both IPv4 and IPv6) must ALL be ignored in server
#     mode while keeping normal peer routes.
mkdir -p "$S_DIR/config_nesteddef"
cp "$S_DIR/config/server_v6.conf" "$S_DIR/config_nesteddef/server.conf"
echo "# NESTED_COVER_TEST" >> "$S_DIR/config_nesteddef/server.conf"
srv_v6=1
start srv_nesteddef "AWG_CONFIG_DIR=$S_DIR/config_nesteddef" AWG_NAT=on
check_has "server nested covers: exit code" "rc=0" "$S_DIR/srv_nesteddef"
for pfx in 0.0.0.0/1 128.0.0.0/1 0.0.0.0/2 64.0.0.0/2 128.0.0.0/2 192.0.0.0/2 ::/1 8000::/1 ::/2 4000::/2 8000::/2 c000::/2; do
    check_has "server nested covers: warned $pfx" "ignoring default-covering allowed_ip $pfx" "$S_DIR/srv_nesteddef"
    check_lacks "server nested covers: no $pfx route" "$pfx" "$S_DIR/routes"
done
check_has "server nested covers: keeps normal v4 peer route" "route replace 10.8.0.2/32 dev awgsrv0" "$S_DIR/routes"
check_has "server nested covers: keeps normal v6 peer route" "route replace fd00::3/128 dev awgsrv0" "$S_DIR/routes"

# 7. P2 #42: Server mode with AWG_NAT=on fails closed if egress interface is
#    missing or -t nat fails; AWG_NAT=off still installs -t mangle MSS rules
#    even when -t nat is unavailable.
srv_v6=0
srv_gw4=""
start srv_nat_on_noegress "AWG_CONFIG_DIR=$S_DIR/config_raw" AWG_ADDR="10.8.0.1/24" AWG_NAT=on
check_has "server nat=on no egress: FATAL" "FATAL:" "$S_DIR/srv_nat_on_noegress"
check_has "server nat=on no egress: exit code" "rc=1" "$S_DIR/srv_nat_on_noegress"
srv_gw4="default via 172.30.0.1 dev eth0"

start srv_nat_on_fail "AWG_CONFIG_DIR=$S_DIR/config_raw" AWG_ADDR="10.8.0.1/24" AWG_NAT=on SRV_FAIL_NAT_TABLE=1
check_has "server nat=on -t nat unavailable: FATAL" "FATAL:" "$S_DIR/srv_nat_on_fail"
check_has "server nat=on -t nat unavailable: exit code" "rc=1" "$S_DIR/srv_nat_on_fail"

start srv_nat_off_mangle_ok "AWG_CONFIG_DIR=$S_DIR/config_raw" AWG_ADDR="10.8.0.1/24" AWG_NAT=off SRV_FAIL_NAT_TABLE=1
check_has "server nat=off no -t nat: exit code" "rc=0" "$S_DIR/srv_nat_off_mangle_ok"
check_has "server nat=off no -t nat: keeps outbound MSS" "mangle FORWARD -o awgsrv0" "$S_DIR/rules.iptables-legacy"
check_has "server nat=off no -t nat: keeps inbound MSS" "mangle FORWARD -i awgsrv0" "$S_DIR/rules.iptables-legacy"

rm -rf "$S_DIR"
exit "$failed"
