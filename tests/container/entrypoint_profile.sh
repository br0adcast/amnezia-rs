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
    echo 10.8.1.2/32 > "$addr"
    case $data in
        vpn://*) echo "note: input: vpn key" >&2 ;;
        *) echo "note: input: .conf file" >&2 ;;
    esac
    case $data in
        *MTU*) echo "note: mtu 1376 from the profile left out" >&2 ;;
    esac
    exit 0
fi
echo "WG_MTU=${WG_MTU:-unset} $*" >> "$T/daemon"
EOF
printf '%s\n' '#!/bin/sh' 'exit 0' > "$T/bin/iptables-legacy"
cp "$T/bin/iptables-legacy" "$T/bin/ip6tables-legacy"
chmod +x "$T/bin/amnezia-rs" "$T/bin/iptables-legacy" "$T/bin/ip6tables-legacy"
PATH="$T/bin:$PATH"
# `ip` is a function, as busybox sh runs its own `ip` applet before PATH.
ip() {
    case "$*" in
        "route show default") echo "default via 172.30.0.1 dev awgflowveth" ;;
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

rm -rf "$T"
exit "$failed"
