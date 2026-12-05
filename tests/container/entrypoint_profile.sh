#!/bin/sh
# Where docker/entrypoint.sh takes the profile from: AWG_KEY, the one
# file in the /config directory, or the baked profile. A stand-in plays
# `amnezia-rs` (both `convert` and the daemon); `ip` and the iptables are
# stand-ins too. Runs under any POSIX shell and needs no root:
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
export T
mkdir "$T/bin" "$T/config"
# The stand-in `amnezia-rs`. `convert` records its input, writes a profile
# and an address, and says what it read, as the real one does; an input
# starting with "bad" fails. Otherwise it is the daemon: it records its start
# and exits.
cat > "$T/bin/amnezia-rs" <<'EOF'
#!/bin/sh
if [ "$1" = convert ]; then
    input=$2
    shift 2
    while [ $# -gt 0 ]; do
        case $1 in
            --out) out=$2; shift 2 ;;
            --address-out) addr=$2; shift 2 ;;
            *) shift ;;
        esac
    done
    if [ "$input" = - ]; then data=$(cat); else data=$(cat "$input"); fi
    echo "convert $input: $data" >> "$T/converts"
    case $data in
        bad*) echo "amnezia-rs convert: unrecognised input" >&2; exit 1 ;;
    esac
    printf 'private_key=x\ns4=12\ncontent_padding_addition=10-100\nendpoint=198.51.100.7:51820\nallowed_ip=192.0.2.0/24\n' > "$out"
    [ -n "${addr:-}" ] && echo 10.8.1.2/32 > "$addr"
    case $data in
        vpn://*) echo "note: input: vpn key" >&2 ;;
        *) echo "note: input: .conf file" >&2 ;;
    esac
    case $data in
        *MTU*) echo "note: mtu 1376 from the profile left out" >&2 ;;
    esac
    case $data in
        *"Endpoint = localhost"*) echo "note: endpoint localhost:51820 -> 127.0.0.1:51820" >&2 ;;
    esac
    case $data in
        *DNS*) echo "warning: ignored wg-quick key DNS in [Interface] (not executed by amnezia-rs)" >&2 ;;
    esac
    case $data in
        *PostUp*) echo "warning: ignored wg-quick key PostUp in [Interface] (not executed by amnezia-rs)" >&2 ;;
    esac
    exit 0
fi
# Record env visibility of AWG_KEY, config mode, and invocation BEFORE creating
# the link marker (matching the real daemon, which reads `--config` before
# creating the TUN device, after which entrypoint.sh removes runtime secrets).
echo "AWG_KEY=${AWG_KEY:-unset}" >> "$T/daemon_env"
if [ -n "${4:-}" ] && [ -e "$4" ]; then
    stat -c %a "$4" >> "$T/daemon_conf_mode"
fi
echo "WG_MTU=${WG_MTU:-unset} $*" >> "$T/daemon"
: > "$T/link.$2"
if [ "${PROFILE_DAEMON_LIVE:-0}" = 1 ]; then
    # Stay alive after creating $IFACE and verify entrypoint removes converted
    # runtime secrets (.conf and .addr) while the daemon is still running.
    _live_conf="${4:-}"
    _live_addr="${_live_conf%.conf}.addr"
    _live_i=0
    _live_cleaned=no
    while [ "$_live_i" -lt 40 ]; do
        if [ ! -e "$_live_conf" ] && [ ! -e "$_live_addr" ]; then
            _live_cleaned=yes
            break
        fi
        _live_i=$((_live_i + 1))
        sleep 0.05
    done
    echo "live_cleaned=$_live_cleaned" > "$T/live_check"
fi
EOF
printf '%s\n' '#!/bin/sh' 'exit 0' > "$T/bin/iptables-legacy"
cp "$T/bin/iptables-legacy" "$T/bin/ip6tables-legacy"
chmod +x "$T/bin/amnezia-rs" "$T/bin/iptables-legacy" "$T/bin/ip6tables-legacy"
PATH="$T/bin:$PATH"
# `ip` is a function, as busybox sh runs its own `ip` applet before PATH.
ip() {
    case "$*" in
        "link show "*) [ -f "$T/link.$3" ] ;;
        "route show default") echo "default via 172.30.0.1 dev awgflowveth" ;;
        "addr add "*) echo "$*" >> "$T/addrs" ;;
    esac
}

unset WG_MTU AWG_KEY AWG_ADDR AWG_ENTRYPOINT_FUNCTIONS_ONLY
export AWG_BIN="$T/bin/amnezia-rs" AWG_IFACE=awgflow0 AWG_CONFIG_DIR="$T/config" \
    AWG_RUNTIME_DIR="$T/run" AWG_CONF="$T/baked.conf"
runtime="$T/run/awgflow0.conf"

# start NAME [VAR=value...]: one start of the entrypoint in a subshell, its
# output and exit code in $T/NAME.
start() {
    name=$1
    shift
    rm -f "$T"/link.*
    : > "$T/addrs"
    (
        for assignment in "$@"; do export "$assignment"; done
        set --
        . "$entry"
    ) > "$T/$name" 2>&1
    echo "rc=$?" >> "$T/$name"
}
starts() { grep -c '' "$T/daemon" 2>/dev/null || echo 0; }

# Nothing anywhere: a clear FATAL, no daemon.
start none
check_has "none: FATAL" "FATAL: no profile: put the file or key issued by the AmneziaVPN app into the directory mounted at $T/config, or set AWG_KEY" "$T/none"
check_has "none: exit code" "rc=1" "$T/none"
check "none: no daemon" 0 "$(starts)"

# A baked profile only: used as it is, without convert.
printf 'private_key=x\nendpoint=198.51.100.7:51820\nallowed_ip=192.0.2.0/24\n' > "$T/baked.conf"
start baked
check_has "baked: source" "profile: baked $T/baked.conf" "$T/baked"
check_has "baked: exit code" "rc=0" "$T/baked"
check "baked: the daemon's start" "WG_MTU=1280 -f awgflow0 --config $T/baked.conf" "$(tail -n 1 "$T/daemon")"
check "baked: no convert" 0 "$(grep -c '' "$T/converts" 2>/dev/null || echo 0)"

# One file in /config (a README and a dot file beside it do not count): it
# wins over the baked profile, its MTU is left out, 1280 is taken.
printf '[Interface]\nMTU = 1376\n' > "$T/config/profile.conf"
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

# WG_MTU still wins over everything.
start file_mtu WG_MTU=1240
check "WG_MTU: the daemon's start" "WG_MTU=1240 -f awgflow0 --config $runtime" "$(tail -n 1 "$T/daemon")"

# AWG_KEY wins over the file, which is named as ignored; the key is warned
# about and never logged.
: > "$T/converts"
start key AWG_KEY=vpn://test-only-key
check_has "key: source" "profile: from AWG_KEY (vpn key)" "$T/key"
check_has "key: file ignored" "file $T/config/profile.conf ignored: AWG_KEY is set" "$T/key"
check_has "key: warning" "WARN: AWG_KEY is visible in /export and /container print; a file in $T/config is not" "$T/key"
check_lacks "key: not in the log" "test-only-key" "$T/key"
check "key: converted from stdin" "convert -: vpn://test-only-key" "$(cat "$T/converts")"
check_has "key: exit code" "rc=0" "$T/key"

# A file named with a space (common for a file the app hands out, e.g. "My
# Profile.conf"): the ignored line names the whole path, not split on the
# space, and the key still wins.
space_dir="$T/config_space"
mkdir "$space_dir"
printf 'private_key=x\nendpoint=198.51.100.7:51820\nallowed_ip=192.0.2.0/24\n' > "$space_dir/My Profile.conf"
: > "$T/converts"
start key_space AWG_KEY=vpn://test-only-key "AWG_CONFIG_DIR=$space_dir"
check_has "key with a space: source" "profile: from AWG_KEY (vpn key)" "$T/key_space"
check_has "key with a space: file ignored" "file $space_dir/My Profile.conf ignored: AWG_KEY is set" "$T/key_space"
check "key with a space: exactly one ignored line" 1 "$(grep -c 'ignored: AWG_KEY is set' "$T/key_space")"
check_has "key with a space: exit code" "rc=0" "$T/key_space"

# A bad key is fatal even with a good file present: no fallback.
: > "$T/converts"
before=$(starts)
start badkey AWG_KEY=bad-key
check_has "bad key: convert's reason" "FATAL: amnezia-rs convert: unrecognised input" "$T/badkey"
check_has "bad key: what failed" "FATAL: could not build the profile from AWG_KEY" "$T/badkey"
check_has "bad key: exit code" "rc=1" "$T/badkey"
check "bad key: the file was not tried" 1 "$(grep -c '' "$T/converts")"
check "bad key: no daemon" "$before" "$(starts)"

# Two files: fatal, both named.
echo "second" > "$T/config/other.conf"
start two
check_has "two files: FATAL" "FATAL: $T/config holds 2 files (other.conf profile.conf); keep only the profile" "$T/two"
check_has "two files: exit code" "rc=1" "$T/two"

# Raw UAPI file in /config: used directly without invoking convert.
raw_dir="$T/config_raw"
mkdir "$raw_dir"
printf 'private_key=x\nendpoint=198.51.100.7:51820\nallowed_ip=192.0.2.0/24\n' > "$raw_dir/awg0.conf"
: > "$T/converts"
start raw_file "AWG_CONFIG_DIR=$raw_dir" AWG_ADDR="10.8.1.2/32"
check_has "raw UAPI: source" "profile: raw UAPI $raw_dir/awg0.conf" "$T/raw_file"
check_has "raw UAPI: exit code" "rc=0" "$T/raw_file"
check "raw UAPI: no convert" 0 "$(wc -l < "$T/converts" | tr -d ' ')"
check "raw UAPI: daemon config" "WG_MTU=1280 -f awgflow0 --config $raw_dir/awg0.conf" "$(tail -n 1 "$T/daemon")"

# P2 #38: Converted runtime secrets are created under umask 077 (0600),
# cleaned up after startup/exit, and AWG_KEY is unset before daemon launch.
check "cleanup: runtime .conf removed" no "$([ -e "$T/run/awgflow0.conf" ] && echo yes || echo no)"
check "cleanup: runtime .addr removed" no "$([ -e "$T/run/awgflow0.addr" ] && echo yes || echo no)"
check "cleanup: convert.*.log removed" "" "$(ls "$T/run"/convert*.log 2>/dev/null || true)"

: > "$T/daemon_env"
: > "$T/daemon_conf_mode"
start key_env AWG_KEY=vpn://secret-env-check-key
check_has "key_env: exit code" "rc=0" "$T/key_env"
check "key_env: converted conf mode 600" "600" "$(tail -n 1 "$T/daemon_conf_mode")"
check "key_env: AWG_KEY unset in daemon env" "AWG_KEY=unset" "$(tail -n 1 "$T/daemon_env")"
check "key_env: runtime .conf cleaned up" no "$([ -e "$T/run/awgflow0.conf" ] && echo yes || echo no)"
check "key_env: runtime .addr cleaned up" no "$([ -e "$T/run/awgflow0.addr" ] && echo yes || echo no)"
check "key_env: convert.*.log cleaned up" "" "$(ls "$T/run"/convert*.log 2>/dev/null || true)"

# Issue #62: Live-daemon secret cleanup (converted .conf and .addr are removed
# immediately after $IFACE appears, while the daemon is still running) and EXIT
# trap cleanup on mid-setup failure before daemon launch.
rm -f "$T/live_check"
start key_live_cleanup AWG_KEY=vpn://secret-live-cleanup-key PROFILE_DAEMON_LIVE=1
check_has "live cleanup: exit code" "rc=0" "$T/key_live_cleanup"
check "live cleanup: secrets removed while daemon live" "live_cleaned=yes" "$(cat "$T/live_check" 2>/dev/null)"

before_midfail=$(starts)
start key_midfail AWG_KEY=vpn://secret-midfail-key WG_MTU=not_an_mtu
check_has "mid-setup fail cleanup: FATAL" "FATAL: WG_MTU=not_an_mtu is not an MTU" "$T/key_midfail"
check_has "mid-setup fail cleanup: exit code" "rc=1" "$T/key_midfail"
check "mid-setup fail cleanup: daemon not started" "$before_midfail" "$(starts)"
check "mid-setup fail cleanup: .conf removed by EXIT trap" no "$([ -e "$T/run/awgflow0.conf" ] && echo yes || echo no)"
check "mid-setup fail cleanup: .addr removed by EXIT trap" no "$([ -e "$T/run/awgflow0.addr" ] && echo yes || echo no)"
check "mid-setup fail cleanup: convert.*.log removed" "" "$(ls "$T/run"/convert*.log 2>/dev/null || true)"

# Failed convert leaves no leftover files in $RUNTIME_DIR.
start badkey_clean AWG_KEY=bad-clean
check_has "badkey_clean: exit code" "rc=1" "$T/badkey_clean"
check "badkey_clean: no leftover .conf" no "$([ -e "$T/run/awgflow0.conf" ] && echo yes || echo no)"
check "badkey_clean: no leftover .addr" no "$([ -e "$T/run/awgflow0.addr" ] && echo yes || echo no)"
check "badkey_clean: no leftover convert.*.log" "" "$(ls "$T/run"/convert*.log 2>/dev/null || true)"

# P2 #41 / #82: Raw UAPI in /config clears ADDR_FILE so no stale/baked .addr is inherited,
# CRLF raw UAPI starts cleanly without calling convert, and bare mid-line CR fails closed.
raw_noaddr_dir="$T/config_raw_noaddr"
mkdir "$raw_noaddr_dir"
printf 'private_key=x\nendpoint=198.51.100.7:51820\nallowed_ip=192.0.2.0/24\n' > "$raw_noaddr_dir/awg0.conf"
(
    export AWG_ENTRYPOINT_FUNCTIONS_ONLY=1 AWG_CONFIG_DIR="$raw_noaddr_dir" AWG_IFACE=awgflow0
    . "$entry"
    ADDR_FILE="$T/fake_baked.addr"
    echo "10.99.99.99/32" > "$ADDR_FILE"
    select_profile >/dev/null 2>&1
    echo "ADDR_FILE=$ADDR_FILE"
) > "$T/raw_clears_addr"
check "raw UAPI clears ADDR_FILE" "ADDR_FILE=" "$(cat "$T/raw_clears_addr")"

raw_crlf_dir="$T/config_raw_crlf"
mkdir "$raw_crlf_dir"
printf 'mtu=1380\r\nprivate_key=x\r\nendpoint=198.51.100.7:51820\r\nallowed_ip=192.0.2.0/24\r\n' > "$raw_crlf_dir/awg0.conf"
: > "$T/converts"
start raw_crlf "AWG_CONFIG_DIR=$raw_crlf_dir" AWG_ADDR="10.8.1.2/32"
check_has "raw CRLF: source" "profile: raw UAPI $raw_crlf_dir/awg0.conf" "$T/raw_crlf"
check_has "raw CRLF: exit code" "rc=0" "$T/raw_crlf"
check "raw CRLF: no convert" 0 "$(wc -l < "$T/converts" | tr -d ' ')"
check "raw CRLF: daemon config and mtu" "WG_MTU=1380 -f awgflow0 --config $raw_crlf_dir/awg0.conf" "$(tail -n 1 "$T/daemon")"

raw_bare_cr_dir="$T/config_raw_bare_cr"
mkdir "$raw_bare_cr_dir"
printf 'private_key=x\rfoo\nendpoint=198.51.100.7:51820\nallowed_ip=192.0.2.0/24\n' > "$raw_bare_cr_dir/awg0.conf"
before_bare_cr=$(starts)
start raw_bare_cr "AWG_CONFIG_DIR=$raw_bare_cr_dir" AWG_ADDR="10.8.1.2/32"
check_has "raw bare CR: FATAL" "FATAL:" "$T/raw_bare_cr"
check_has "raw bare CR: mentions bare CR" "bare CR" "$T/raw_bare_cr"
check_has "raw bare CR: exit code" "rc=1" "$T/raw_bare_cr"
check "raw bare CR: daemon not started" "$before_bare_cr" "$(starts)"

# P2 #39: Invalid IFACE with path traversal fails before convert/file creation.
before_iface=$(starts)
start bad_iface AWG_IFACE="../escape" AWG_KEY=vpn://test-only-key
check_has "bad IFACE traversal: FATAL" "FATAL: invalid interface name" "$T/bad_iface"
check_has "bad IFACE traversal: exit code" "rc=1" "$T/bad_iface"
check "bad IFACE traversal: no escaped file" no "$([ -e "$T/escape.conf" ] && echo yes || echo no)"
check "bad IFACE traversal: daemon not started" "$before_iface" "$(starts)"

# Issue #83: wg-quick keys (DNS, PostUp) and DNS endpoint notes are logged
# cleanly while the profile still starts.
wgquick_dir="$T/config_wgquick"
mkdir "$wgquick_dir"
printf '[Interface]\nPrivateKey = x\nDNS = 1.1.1.1\nPostUp = echo test\n[Peer]\nPublicKey = y\nEndpoint = localhost:51820\nAllowedIPs = 0.0.0.0/0\n' > "$wgquick_dir/profile.conf"
start wgquick "AWG_CONFIG_DIR=$wgquick_dir"
check_has "wg-quick keys: exit code" "rc=0" "$T/wgquick"
check_has "wg-quick keys: endpoint note" "endpoint: localhost:51820 -> 127.0.0.1:51820" "$T/wgquick"
check_has "wg-quick keys: WARN DNS" "WARN: ignored wg-quick key DNS" "$T/wgquick"
check_has "wg-quick keys: WARN PostUp" "WARN: ignored wg-quick key PostUp" "$T/wgquick"

rm -rf "$T"
exit "$failed"
