#!/bin/sh
# End-to-end profile discovery tests through docker/entrypoint.sh ->
# `amnezia-rs container`: AWG_KEY, single file in /config (.conf, Amnezia JSON,
# raw UAPI), or baked profile. Uses stand-ins for the daemon (`AWG_BIN`), `ip`,
# and iptables; runs under any POSIX shell without root:
# `sh tests/container/entrypoint_profile.sh`.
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
        *"$2"*) echo "FAIL $1: '$2' in:"; cat "$3"; failed=1 ;;
        *) echo "ok   $1" ;;
    esac
}

T=$(mktemp -d) || exit 1
trap 'rm -rf "$T"' EXIT
export T
mkdir "$T/bin" "$T/config"

# Deterministic synthetic test-only keys (0x00..0x1f private, 0x20..0x3f peer)
# and RFC 5737 test endpoint 198.51.100.7.
K_PRIV="000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
K_P1="202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
SYNTH_VPN_KEY="vpn://AAABcXjaRZBPb8IwDMW_S84Qnu3-SbmhHXabJu2ww4RQ2qQsGrRV6UAb4rvP3ZB2iKXn9_Kz7Ktp-m7yqYvjyazfrv_SrI0_dvE7-aW_7M3CbP7U66NZa-yQYjfthjGddx_xS8MACAxBhhwFSjhU8KjRICCiJRARk1BGORVUkqOKPNXUUKBIrU44xfEcx93wWd-ZDCZmFs4454JLdlyx55obDhy5FQgJi0gmuRRSipNKvNTSSJAoM_O9P01P_hiVRpWzOVkCbKnO0I-TdnNyDJX3jdIwJ2GdJcsrYXX84dBfYlBrPpFi2MLqW3Fmtgvzks0_5uCD3k4Zzz6E1O03WqfUd7-8pU41t9v29gPsDWce"

# Daemon stand-in (`AWG_BIN`): records AWG_KEY visibility, config permissions,
# and daemon args BEFORE creating the link marker (matching the real daemon,
# after which `amnezia-rs container` removes the temporary runtime secret file).
cat > "$T/bin/daemon" <<'EOF'
#!/bin/sh
echo "AWG_KEY=${AWG_KEY:-unset}" >> "$T/daemon_env"
if [ -n "${4:-}" ] && [ -e "$4" ]; then
    stat -c %a "$4" >> "$T/daemon_conf_mode"
fi
echo "WG_MTU=${WG_MTU:-unset} $*" >> "$T/daemon"
: > "$T/link.$2"
if [ "${PROFILE_DAEMON_LIVE:-0}" = 1 ]; then
    _live_conf="${4:-}"
    _live_i=0
    _live_cleaned=no
    while [ "$_live_i" -lt 40 ]; do
        if [ ! -e "$_live_conf" ]; then
            _live_cleaned=yes
            break
        fi
        _live_i=$((_live_i + 1))
        sleep 0.05
    done
    echo "live_cleaned=$_live_cleaned" > "$T/live_check"
fi
EOF

cat > "$T/bin/ip" <<'EOF'
#!/bin/sh
case "$*" in
    "link show "*) [ -f "$T/link.$3" ] ;;
    "-o link show "*) [ -f "$T/link.$4" ] ;;
    "link set "*" up") [ -f "$T/link.$3" ] ;;
    "route show default") if [ -s "$T/state.gw4" ]; then cat "$T/state.gw4"; fi ;;
    "-6 route show default") ;;
    "route del default")
        [ -s "$T/state.gw4" ] || exit 1
        : > "$T/state.gw4"
        ;;
    "addr add "*) echo "$*" >> "$T/addrs" ;;
    "-4 addr show dev "*" scope global") echo "inet 10.8.1.2/32 scope global awgflow0" ;;
    "-6 addr show dev "*" scope global") ;;
    "-o addr show "*) ;;
    "route add "*|"-6 route add "*|"route replace "*|"-6 route replace "*) ;;
    "route del "*|"-6 route del "*) ;;
    "route get "*|"-6 route get "*) ;;
    "route show exact "*|"-6 route show exact "*) ;;
    "route show"|"-6 route show") ;;
esac
EOF

printf '%s\n' '#!/bin/sh' 'exit 0' > "$T/bin/iptables-legacy"
cp "$T/bin/iptables-legacy" "$T/bin/ip6tables-legacy"
chmod +x "$T/bin/daemon" "$T/bin/ip" "$T/bin/iptables-legacy" "$T/bin/ip6tables-legacy"
PATH="$T/bin:$PATH"
export PATH

unset WG_MTU AWG_KEY AWG_ADDR
export AWG_BIN="$T/bin/daemon" AWG_IFACE=awgflow0 AWG_CONFIG_DIR="$T/config" \
    AWG_RUNTIME_DIR="$T/run" AWG_CONF="$T/baked.conf"
runtime="$T/run/awgflow0.conf"

# start NAME [VAR=value...]: one start of the entrypoint in a subshell, its
# output and exit code in $T/NAME.
start() {
    name=$1
    shift
    rm -f "$T"/link.*
    : > "$T/addrs"
    echo "default via 172.30.0.1 dev awgflowveth" > "$T/state.gw4"
    (
        for assignment in "$@"; do export "$assignment"; done
        sh "$entry"
    ) > "$T/$name" 2>&1
    echo "rc=$?" >> "$T/$name"
}
starts() { grep -c '' "$T/daemon" 2>/dev/null || echo 0; }

# Nothing anywhere: a clear FATAL, no daemon.
start none
check_has "none: FATAL" "FATAL: no profile: put the file or key issued by the AmneziaVPN app into the directory mounted at $T/config, or set AWG_KEY" "$T/none"
check_has "none: exit code" "rc=1" "$T/none"
check "none: no daemon" 0 "$(starts)"

# A baked profile only: used as it is, without conversion.
printf 'private_key=%s\npublic_key=%s\nendpoint=198.51.100.7:51820\nallowed_ip=192.0.2.0/24\n' \
    "$K_PRIV" "$K_P1" > "$T/baked.conf"
start baked
check_has "baked: source" "profile: baked $T/baked.conf" "$T/baked"
check_has "baked: exit code" "rc=0" "$T/baked"
check "baked: the daemon's start" "WG_MTU=1280 -f awgflow0 --config $T/baked.conf" "$(tail -n 1 "$T/daemon")"

# One .conf file in /config (a README and a dotfile beside it do not count):
# wins over the baked profile, its MTU is ignored, 1280 is taken.
cat > "$T/config/profile.conf" <<EOF
[Interface]
PrivateKey = $K_PRIV
Address = 10.8.1.2/32
MTU = 1376
S4 = 12
ContentPaddingAddition = 10-100

[Peer]
PublicKey = $K_P1
Endpoint = 198.51.100.7:51820
AllowedIPs = 192.0.2.0/24
EOF
echo "hint" > "$T/config/README.txt"
echo "editor state" > "$T/config/.profile.conf.swp"
start file
check_has "file: source" "profile: from $T/config/profile.conf (.conf file)" "$T/file"
check_has "file: MTU note" "mtu: 1376 from the profile ignored; set WG_MTU to override" "$T/file"
check_has "file: address" "addr: 10.8.1.2/32 dev awgflow0" "$T/file"
check_has "file: exit code" "rc=0" "$T/file"
check "file: the daemon's start" "WG_MTU=1280 -f awgflow0 --config $runtime" "$(tail -n 1 "$T/daemon")"
check "file: runtime directory mode" 700 "$(stat -c %a "$T/run")"
# The tmpfs warning is about the default /dev/shm only: AWG_RUNTIME_DIR names
# the place, so nothing is said about it here.
check_lacks "file: no tmpfs warning for AWG_RUNTIME_DIR" "is not a tmpfs" "$T/file"

# Amnezia JSON export in /config works directly too.
json_dir="$T/config_json"
mkdir "$json_dir"
cat > "$json_dir/export.json" <<EOF
{
    "containers": [{
        "container": "amnezia-awg",
        "AmneziaWG": {
            "client_priv_key": "$K_PRIV",
            "server_pub_key": "$K_P1",
            "hostName": "198.51.100.7",
            "port": "51820",
            "client_ip": "10.8.1.2/32",
            "allowed_ips": ["192.0.2.0/24"],
            "S4": "12",
            "ContentPaddingAddition": "10-100"
        }
    }]
}
EOF
start json_file "AWG_CONFIG_DIR=$json_dir"
check_has "json: source" "profile: from $json_dir/export.json (Amnezia JSON export)" "$T/json_file"
check_has "json: address" "addr: 10.8.1.2/32 dev awgflow0" "$T/json_file"
check_has "json: exit code" "rc=0" "$T/json_file"

# WG_MTU still wins over everything.
start file_mtu WG_MTU=1240
check "WG_MTU: the daemon's start" "WG_MTU=1240 -f awgflow0 --config $runtime" "$(tail -n 1 "$T/daemon")"

# AWG_KEY wins over the file, which is named as ignored; the key is warned
# about and never logged.
start key "AWG_KEY=$SYNTH_VPN_KEY"
check_has "key: source" "profile: from AWG_KEY (vpn key)" "$T/key"
check_has "key: file ignored" "file $T/config/profile.conf ignored: AWG_KEY is set" "$T/key"
check_has "key: warning" "WARN: AWG_KEY is visible in /export and /container print; a file in $T/config is not" "$T/key"
check_lacks "key: not in the log" "AAABcXjaRZBPb8Iw" "$T/key"
check_has "key: address from vpn key" "addr: 10.8.1.2/32 dev awgflow0" "$T/key"
check_has "key: exit code" "rc=0" "$T/key"

# A file named with a space (common for a file the app hands out, e.g. "My
# Profile.conf"): the ignored line names the whole path, not split on the
# space, and the key still wins.
space_dir="$T/config_space"
mkdir "$space_dir"
printf 'private_key=%s\npublic_key=%s\nendpoint=198.51.100.7:51820\nallowed_ip=192.0.2.0/24\n' \
    "$K_PRIV" "$K_P1" > "$space_dir/My Profile.conf"
start key_space "AWG_KEY=$SYNTH_VPN_KEY" "AWG_CONFIG_DIR=$space_dir"
check_has "key with a space: source" "profile: from AWG_KEY (vpn key)" "$T/key_space"
check_has "key with a space: file ignored" "file $space_dir/My Profile.conf ignored: AWG_KEY is set" "$T/key_space"
check "key with a space: exactly one ignored line" 1 "$(grep -c 'ignored: AWG_KEY is set' "$T/key_space")"
check_has "key with a space: exit code" "rc=0" "$T/key_space"

# A bad key is fatal even with a good file present: no fallback.
before=$(starts)
start badkey AWG_KEY=bad-key
check_has "bad key: convert reason" "FATAL: unrecognised input" "$T/badkey"
check_has "bad key: what failed" "could not build the profile from AWG_KEY" "$T/badkey"
check_has "bad key: exit code" "rc=1" "$T/badkey"
check "bad key: no daemon" "$before" "$(starts)"

# Two files: fatal, both named.
echo "second" > "$T/config/other.conf"
start two
check_has "two files: FATAL" "FATAL: $T/config holds 2 files (other.conf profile.conf); keep only the profile" "$T/two"
check_has "two files: exit code" "rc=1" "$T/two"

# Raw UAPI file in /config: used directly without conversion.
raw_dir="$T/config_raw"
mkdir "$raw_dir"
printf 'private_key=%s\npublic_key=%s\nendpoint=198.51.100.7:51820\nallowed_ip=192.0.2.0/24\n' \
    "$K_PRIV" "$K_P1" > "$raw_dir/awg0.conf"
start raw_file "AWG_CONFIG_DIR=$raw_dir" AWG_ADDR="10.8.1.2/32"
check_has "raw UAPI: source" "profile: raw UAPI $raw_dir/awg0.conf" "$T/raw_file"
check_has "raw UAPI: exit code" "rc=0" "$T/raw_file"
check "raw UAPI: daemon config" "WG_MTU=1280 -f awgflow0 --config $raw_dir/awg0.conf" "$(tail -n 1 "$T/daemon")"

# Raw UAPI without AWG_ADDR adds no addresses.
start raw_noaddr "AWG_CONFIG_DIR=$raw_dir"
check_has "raw UAPI no AWG_ADDR: exit code" "rc=0" "$T/raw_noaddr"
check "raw UAPI no AWG_ADDR: no addr add" 0 "$(wc -l < "$T/addrs" | tr -d ' ')"

# Converted runtime secrets are created under mode 0600, cleaned up after
# startup/exit, and AWG_KEY is unset before daemon launch.
check "cleanup: runtime .conf removed" no "$([ -e "$T/run/awgflow0.conf" ] && echo yes || echo no)"

: > "$T/daemon_env"
: > "$T/daemon_conf_mode"
start key_env "AWG_KEY=$SYNTH_VPN_KEY"
check_has "key_env: exit code" "rc=0" "$T/key_env"
check "key_env: converted conf mode 600" "600" "$(tail -n 1 "$T/daemon_conf_mode")"
check "key_env: AWG_KEY unset in daemon env" "AWG_KEY=unset" "$(tail -n 1 "$T/daemon_env")"
check "key_env: runtime .conf cleaned up" no "$([ -e "$T/run/awgflow0.conf" ] && echo yes || echo no)"

# Live-daemon secret cleanup (converted .conf removed immediately after $IFACE
# appears, while the daemon is still running) and cleanup on mid-setup failure.
rm -f "$T/live_check"
start key_live_cleanup "AWG_KEY=$SYNTH_VPN_KEY" PROFILE_DAEMON_LIVE=1
check_has "live cleanup: exit code" "rc=0" "$T/key_live_cleanup"
check "live cleanup: secrets removed while daemon live" "live_cleaned=yes" "$(cat "$T/live_check" 2>/dev/null)"

before_midfail=$(starts)
start key_midfail "AWG_KEY=$SYNTH_VPN_KEY" WG_MTU=not_an_mtu
check_has "mid-setup fail cleanup: FATAL" "FATAL: WG_MTU=not_an_mtu is not an MTU" "$T/key_midfail"
check_has "mid-setup fail cleanup: exit code" "rc=1" "$T/key_midfail"
check "mid-setup fail cleanup: daemon not started" "$before_midfail" "$(starts)"
check "mid-setup fail cleanup: .conf removed" no "$([ -e "$T/run/awgflow0.conf" ] && echo yes || echo no)"

# Failed convert leaves no leftover files in $RUNTIME_DIR.
start badkey_clean AWG_KEY=bad-clean
check_has "badkey_clean: exit code" "rc=1" "$T/badkey_clean"
check "badkey_clean: no leftover .conf" no "$([ -e "$T/run/awgflow0.conf" ] && echo yes || echo no)"

# CRLF raw UAPI with mtu=1380 starts cleanly; bare mid-line CR fails closed.
raw_crlf_dir="$T/config_raw_crlf"
mkdir "$raw_crlf_dir"
printf 'mtu=1380\r\nprivate_key=%s\r\npublic_key=%s\r\nendpoint=198.51.100.7:51820\r\nallowed_ip=192.0.2.0/24\r\n' \
    "$K_PRIV" "$K_P1" > "$raw_crlf_dir/awg0.conf"
start raw_crlf "AWG_CONFIG_DIR=$raw_crlf_dir" AWG_ADDR="10.8.1.2/32"
check_has "raw CRLF: source" "profile: raw UAPI $raw_crlf_dir/awg0.conf" "$T/raw_crlf"
check_has "raw CRLF: exit code" "rc=0" "$T/raw_crlf"
check "raw CRLF: daemon config and mtu" "WG_MTU=1380 -f awgflow0 --config $raw_crlf_dir/awg0.conf" "$(tail -n 1 "$T/daemon")"

raw_bare_cr_dir="$T/config_raw_bare_cr"
mkdir "$raw_bare_cr_dir"
printf 'private_key=%s\rfoo\npublic_key=%s\nendpoint=198.51.100.7:51820\nallowed_ip=192.0.2.0/24\n' \
    "$K_PRIV" "$K_P1" > "$raw_bare_cr_dir/awg0.conf"
before_bare_cr=$(starts)
start raw_bare_cr "AWG_CONFIG_DIR=$raw_bare_cr_dir" AWG_ADDR="10.8.1.2/32"
check_has "raw bare CR: FATAL" "FATAL:" "$T/raw_bare_cr"
check_has "raw bare CR: mentions bare CR" "bare CR" "$T/raw_bare_cr"
check_has "raw bare CR: exit code" "rc=1" "$T/raw_bare_cr"
check "raw bare CR: daemon not started" "$before_bare_cr" "$(starts)"

# Invalid IFACE with path traversal fails before conversion/file creation.
before_iface=$(starts)
start bad_iface AWG_IFACE="../escape" "AWG_KEY=$SYNTH_VPN_KEY"
check_has "bad IFACE traversal: FATAL" "FATAL: invalid interface name" "$T/bad_iface"
check_has "bad IFACE traversal: exit code" "rc=1" "$T/bad_iface"
check "bad IFACE traversal: no escaped file" no "$([ -e "$T/escape.conf" ] && echo yes || echo no)"
check "bad IFACE traversal: daemon not started" "$before_iface" "$(starts)"

# wg-quick keys (DNS, PostUp) and DNS endpoint notes are logged cleanly while
# the profile still starts.
wgquick_dir="$T/config_wgquick"
mkdir "$wgquick_dir"
cat > "$wgquick_dir/profile.conf" <<EOF
[Interface]
PrivateKey = $K_PRIV
Address = 10.8.1.2/32
DNS = 1.1.1.1
PostUp = echo test

[Peer]
PublicKey = $K_P1
Endpoint = localhost:51820
AllowedIPs = 192.0.2.0/24
EOF
start wgquick "AWG_CONFIG_DIR=$wgquick_dir"
check_has "wg-quick keys: exit code" "rc=0" "$T/wgquick"
check_has "wg-quick keys: endpoint note" "endpoint: localhost:51820 -> " "$T/wgquick"
check_has "wg-quick keys: WARN DNS" "WARN: ignored wg-quick key DNS" "$T/wgquick"
check_has "wg-quick keys: WARN PostUp" "WARN: ignored wg-quick key PostUp" "$T/wgquick"

exit "$failed"
