#!/bin/sh
# Universal container entrypoint for amnezia-rs (Linux Docker & MikroTik RouterOS).
#
# Supports AWG_MODE=client (default) and AWG_MODE=server:
#   1. Validates IFACE, AWG_MODE, AWG_NAT, and AWG_BLOCK_UNROUTED_FAMILY.
#   2. Selects the profile (select_profile): AWG_KEY (vpn://, unset immediately
#      after conversion), a single file in /config (raw UAPI used directly, or
#      .conf/JSON/vpn:// converted with umask 077 into /dev/shm), or a baked
#      /etc/amneziawg/<iface>.conf.
#   3. Analyzes the UAPI config (bare CR check, trailing-content check, active
#      peer allowed_ip & endpoint state with case-insensitive public_key= and
#      self-key dummy-peer filtering, split-default & endpoint-overlap
#      detection), computes/validates the tunnel MTU (select_mtu), and exports
#      WG_MTU.
#   4. Verifies $IFACE does not pre-exist, starts `amnezia-rs -f <iface>
#      --config <conf>`, waits for $IFACE while monitoring daemon liveness,
#      cleans up converted runtime secrets, brings $IFACE up, and assigns
#      tunnel addresses (failing closed on non-EEXIST errors).
#   5. In client mode, pins covered/required peer endpoints (supporting P2P,
#      onlink, multi-peer, and surviving-netns restarts) and flushes underlay
#      defaults BEFORE configuring NAT, TCP MSS clamping, tunnel routes,
#      complementary-family blocking (AWG_BLOCK_UNROUTED_FAMILY=on by default),
#      and finally enabling IPv4/IPv6 forwarding.
#   6. In server mode, installs non-default peer routes (ignoring 0.0.0.0/0,
#      ::/0, and default-covering splits), configures egress NAT and TCP MSS
#      clamping, and enables forwarding.
#   7. Waits on the daemon while forwarding SIGTERM/SIGINT and preserving real
#      signal exit codes.
set -u

IFACE="${1:-${AWG_IFACE:-awg0}}"
CONF="${AWG_CONF:-/etc/amneziawg/${IFACE}.conf}"
if [ -n "${AWG_BIN:-}" ]; then
    BIN="$AWG_BIN"
elif [ -x /usr/local/bin/amnezia-rs ]; then
    BIN=/usr/local/bin/amnezia-rs
else
    BIN=/amnezia-rs
fi
AWG_MODE="${AWG_MODE:-client}"
AWG_NAT="${AWG_NAT:-auto}"
AWG_BLOCK_UNROUTED_FAMILY="${AWG_BLOCK_UNROUTED_FAMILY:-on}"
LOG_LEVEL="${LOG_LEVEL:-info}"
CONFIG_DIR="${AWG_CONFIG_DIR:-/config}"
RUNTIME_DIR_DEFAULT=/dev/shm/amnezia-rs
RUNTIME_DIR="${AWG_RUNTIME_DIR:-$RUNTIME_DIR_DEFAULT}"
ADDR_FILE="/etc/amneziawg/${IFACE}.addr"
PROC_SYS_IPV6="${AWG_PROC_SYS_IPV6:-/proc/sys/net/ipv6}"
SYS_CLASS_NET="${AWG_SYS_CLASS_NET:-/sys/class/net}"

created_runtime_conf=""
created_runtime_addr=""
created_runtime_notes=""

log() { echo "[entrypoint] $*"; }

# Validates a Linux network interface name (1..15 chars, [A-Za-z0-9_] followed
# by [A-Za-z0-9_.-], no '/', '..', leading '-' or '.', whitespace, or globs).
validate_iface() {
    case "${1:-}" in
        ''|*[!A-Za-z0-9_.-]*|[-.]*|*..*) return 1 ;;
    esac
    [ "${#1}" -le 15 ]
}

# Prints non-negative decimal integer `$1` without leading zeros, or `$2` (0)
# if `$1` is empty or contains non-digits. Prevents POSIX sh octal parsing.
dec_int() {
    case "${1:-}" in
        ''|*[!0-9]*) echo "${2:-0}"; return 0 ;;
    esac
    _di=${1#"${1%%[!0]*}"}
    echo "${_di:-0}"
}

# True when IPv6 is disabled in the kernel (either booted with ipv6.disable=1
# where /proc/sys/net/ipv6 does not exist, or all/disable_ipv6 == 1).
ipv6_disabled_in_kernel() {
    [ ! -d "$PROC_SYS_IPV6" ] || [ "$(cat "$PROC_SYS_IPV6/conf/all/disable_ipv6" 2>/dev/null)" = 1 ]
}

# True when IPv6 cannot be configured on $IFACE: IPv6 is disabled in the kernel,
# disabled on $IFACE itself (e.g. inherited from conf/default/disable_ipv6=1
# while conf/all/disable_ipv6=0), or $IFACE has MTU below IPv6's 1280 minimum.
ipv6_disabled_on_iface() {
    ipv6_disabled_in_kernel \
        || [ "$(cat "$PROC_SYS_IPV6/conf/$IFACE/disable_ipv6" 2>/dev/null)" = 1 ] \
        || [ "${tun_mtu:-1280}" -lt 1280 ]
}

# Resolves an IPv6 %zone token (interface name or numeric ifindex) to a
# validated Linux interface name, failing closed (rc=1) if unknown or invalid.
resolve_zone_dev() {
    _rz_zone=${1:-}
    [ -n "$_rz_zone" ] || return 1
    case "$_rz_zone" in
        *[!0-9]*)
            validate_iface "$_rz_zone" || return 1
            echo "$_rz_zone"
            return 0
            ;;
    esac
    _rz_idx=$(dec_int "$_rz_zone" 0)
    [ "$_rz_idx" -gt 0 ] || return 1
    if [ "$SYS_CLASS_NET" = "/sys/class/net" ]; then
        _rz_links=$(ip -o link show 2>/dev/null)
        if [ -n "$_rz_links" ]; then
            _rz_dev=$(printf '%s\n' "$_rz_links" | awk -v idx="$_rz_idx" '
                $1 == idx ":" {
                    name = $2
                    sub(/:$/, "", name)
                    sub(/@.*$/, "", name)
                    print name
                    exit
                }
            ')
            if [ -n "$_rz_dev" ] && validate_iface "$_rz_dev"; then
                echo "$_rz_dev"
                return 0
            fi
            return 1
        fi
    fi
    case $- in
        *f*) _rz_noglob=1; set +f ;;
        *)   _rz_noglob=0 ;;
    esac
    _rz_found=""
    for _rz_f in "$SYS_CLASS_NET"/*/ifindex; do
        [ -r "$_rz_f" ] || continue
        _rz_val=$(dec_int "$(cat "$_rz_f" 2>/dev/null)" 0)
        if [ "$_rz_val" = "$_rz_idx" ]; then
            _rz_dir=${_rz_f%/ifindex}
            _rz_dev=${_rz_dir##*/}
            if validate_iface "$_rz_dev"; then
                _rz_found=$_rz_dev
            fi
            break
        fi
    done
    [ "$_rz_noglob" = 1 ] && set -f
    if [ -n "$_rz_found" ]; then
        echo "$_rz_found"
        return 0
    fi
    return 1
}

# The host part of an `endpoint=<host>:<port>` value: a bracketed IPv6 literal
# (`[2001:db8::1]:51820`) is handled explicitly; an unbracketed address keeps
# everything before the last colon.
endpoint_host() {
    case "$1" in
        \[*\]*) _eh=${1#\[}; echo "${_eh%%]*}" ;;
        *:*)    echo "${1%:*}" ;;
        *)      echo "$1" ;;
    esac
}

is_ipv6() { case "$1" in *:*) return 0 ;; *) return 1 ;; esac; }

# True iff `$1` is a valid canonical-decimal IPv4 address (4 octets 0..255,
# no leading zeros on multi-digit octets).
is_ipv4() {
    case "${1:-}" in
        ''|*[!0-9.]*|.*|*.|*..*|*.*.*.*.*) return 1 ;;
        *.*.*.*) ;;
        *) return 1 ;;
    esac
    _v4_r=$1
    _v4_1=${_v4_r%%.*}; _v4_r=${_v4_r#*.}
    _v4_2=${_v4_r%%.*}; _v4_r=${_v4_r#*.}
    _v4_3=${_v4_r%%.*}; _v4_4=${_v4_r#*.}
    for _v4_o in "$_v4_1" "$_v4_2" "$_v4_3" "$_v4_4"; do
        case "$_v4_o" in
            ''|0?*) return 1 ;;
        esac
        [ "${#_v4_o}" -le 3 ] && [ "$_v4_o" -le 255 ] || return 1
    done
    return 0
}

# The outer IP and UDP headers in front of every datagram sent to endpoint
# host `$1`: 28 bytes to an IPv4 address, 48 to an IPv6 one, and 48 to a name,
# whose family is only known once it resolves (or empty in server mode).
outer_headers() {
    if is_ipv4 "${1:-}"; then
        echo 28
    else
        echo 48
    fi
}

# Extra zero content padding (16..48 B) added by handshake_sized_padding when
# a transport wire size matches S1+148, S2+92, or S3+64.
handshake_collision_extra() {
    _hce_sz=$1 _hce_h1=$2 _hce_h2=$3 _hce_h3=$4
    _hce_extra=0
    while [ $((_hce_sz + _hce_extra)) -eq "$_hce_h1" ] \
       || [ $((_hce_sz + _hce_extra)) -eq "$_hce_h2" ] \
       || [ $((_hce_sz + _hce_extra)) -eq "$_hce_h3" ]; do
        _hce_extra=$((_hce_extra + 16))
    done
    echo "$_hce_extra"
}

# The tunnel MTU for an underlay MTU `$1`, outer headers `$2`, an S4 prefix
# `$3` and a largest content padding `$4`, for a tunnel that carries IPv6
# (`$5` = 1) or not. Optional `$6`..`$8` carry s1, s2, s3 so handshake
# collision-avoidance padding near `underlay - outer` is reflected in the
# advertised fit. (Any trailing legacy 9th arg is ignored.)
derive_mtu() {
    _dm_underlay=$(dec_int "${1:-0}" 0)
    _dm_outer=$(dec_int "${2:-0}" 0)
    _dm_s4=$(dec_int "${3:-0}" 0)
    _dm_pad=$(dec_int "${4:-0}" 0)
    _dm_v6=${5:-0}
    _dm_s1=$(dec_int "${6:-0}" 0)
    _dm_s2=$(dec_int "${7:-0}" 0)
    _dm_s3=$(dec_int "${8:-0}" 0)
    _dm_max_udp=$((_dm_underlay - _dm_outer))
    _dm_fit_wire=$_dm_max_udp
    _dm_h1=$((_dm_s1 + 148))
    _dm_h2=$((_dm_s2 + 92))
    _dm_h3=$((_dm_s3 + 64))
    _dm_changed=1
    while [ "$_dm_changed" = 1 ]; do
        _dm_changed=0
        for _dm_h in "$_dm_h1" "$_dm_h2" "$_dm_h3"; do
            if [ "$_dm_h" -le "$_dm_fit_wire" ]; then
                _dm_extra=$(handshake_collision_extra "$_dm_h" "$_dm_h1" "$_dm_h2" "$_dm_h3")
                if [ $((_dm_h + _dm_extra)) -gt "$_dm_max_udp" ]; then
                    _dm_fit_wire=$((_dm_h - 1))
                    _dm_changed=1
                fi
            fi
        done
    done
    _dm_fit=$((_dm_fit_wire - 16 - 16 - _dm_s4 - _dm_pad))
    if [ "$_dm_fit" -ge 1280 ]; then
        echo "1280 fits $_dm_fit"
    elif [ "$_dm_v6" = 1 ]; then
        echo "1280 too-big $_dm_fit"
    elif [ "$_dm_fit" -ge 576 ]; then
        echo "$_dm_fit ipv4-only $_dm_fit"
    else
        echo "576 floor $_dm_fit"
    fi
}

# Prints `$1` without leading zeros if it is an MTU the daemon takes (68..=65535).
parse_mtu() {
    case "$1" in
        ''|*[!0-9]*) return 1 ;;
    esac
    _pm_digits=${1#"${1%%[!0]*}"}
    [ -n "$_pm_digits" ] && [ "${#_pm_digits}" -le 5 ] || return 1
    [ "$_pm_digits" -ge 68 ] && [ "$_pm_digits" -le 65535 ] || return 1
    echo "$_pm_digits"
}

# Prints the first `mtu=` line of `$1` below its first line (refused by daemon).
late_mtu_line() {
    awk 'NR >= 2 { sub(/\r$/, ""); if (/^mtu=/) { print; exit } }' "$1"
}

# Prints lines of `$1` up to (not including) the first blank line, matching
# Device::ipc_set_operation's UAPI blank-line terminator.
uapi_active_lines() {
    awk '{ sub(/\r$/, ""); if (/^$/) exit; print }' "$1"
}

# Prints the 1-based line number of the first line containing bare mid-line CR (`\r`) in `$1`.
uapi_cr_line() {
    awk '{ sub(/\r$/, ""); if (index($0, "\r") > 0) { print NR; exit } }' "$1"
}

# Prints the 1-based line number of the first non-empty line after a blank line
# in `$1`, if any (never prints raw line text so secrets cannot leak into logs).
uapi_trailing_content() {
    awk '{ sub(/\r$/, ""); if (seen && length($0) > 0) { print NR; exit } if (/^$/) seen = 1 }' "$1"
}

# Analyzes the active UAPI block (before the first blank line) in a single
# pass, mirroring src/ipc.rs semantics:
#   - Case-insensitive public_key= matching and self-key dummy-peer skipping
#     (computing X25519(private_key, basepoint) in 15x17-bit exact arithmetic
#     only when both private_key and a peer public_key are 64-char hex).
#   - Tracks per-peer allowed_ip ownership and last-wins endpoints across
#     repeated public_key= blocks, replace_peers=true, update_only=true,
#     remove=true, replace_allowed_ips=true, allowed_ip=<cidr>, and
#     allowed_ip=-<cidr>.
#   - Canonicalizes IPv4/IPv6 CIDR prefixes and endpoint hosts (RFC 5952).
#   - Detects full-tunnel coverage (0.0.0.0/0, ::/0, 0.0.0.0/1+128.0.0.0/1,
#     ::/1+8000::/1, or any complete prefix cover), default-covering split
#     leaves, endpoint-overlapping prefixes, and exact /32|/128 endpoint
#     conflicts.
#   - Extracts device-section s1..s4, content_padding_addition max, and
#     random_trailers (UAPI truthy booleans 1|t|T|TRUE|true|True).
# Exits 2 and prints ONLY the 1-based line number on invalid allowed_ip syntax.
uapi_analyze() {
    awk '
        # --- 15x17-bit exact GF(2^255 - 19) arithmetic for X25519 pubkey ---
        # Every limb holds 17 bits (15 * 17 = 255); max intermediate product
        # sum is 15 * 19 * (2^18)^2 ~= 1.96e13 << 2^53 (IEEE-754 exact int).
        function fe_carry(o,    i, c) {
            for (i = 0; i < 15; i++) {
                c = int(o[i] / 131072)
                if (o[i] < 0 && c * 131072 > o[i]) c--
                o[i] -= c * 131072
                if (i < 14) o[i + 1] += c
                else o[0] += 19 * c
            }
            c = int(o[0] / 131072)
            if (o[0] < 0 && c * 131072 > o[0]) c--
            o[0] -= c * 131072
            o[1] += c
        }
        function fe_mul(o, a, b,    i, j, t) {
            for (i = 0; i < 15; i++) t[i] = 0
            for (i = 0; i < 15; i++) {
                for (j = 0; j < 15 - i; j++) t[i + j] += a[i] * b[j]
                for (j = 15 - i; j < 15; j++) t[i + j - 15] += 19 * a[i] * b[j]
            }
            for (i = 0; i < 15; i++) o[i] = t[i]
            fe_carry(o)
        }
        function fe_sq(o, a,    i, j, t) {
            for (i = 0; i < 15; i++) t[i] = 0
            for (i = 0; i < 15; i++) {
                if (2 * i < 15) t[2 * i] += a[i] * a[i]
                else t[2 * i - 15] += 19 * a[i] * a[i]
                for (j = i + 1; j < 15; j++) {
                    if (i + j < 15) t[i + j] += 2 * a[i] * a[j]
                    else t[i + j - 15] += 38 * a[i] * a[j]
                }
            }
            for (i = 0; i < 15; i++) o[i] = t[i]
            fe_carry(o)
        }
        function fe_mul_s(o, a, s,    i) {
            for (i = 0; i < 15; i++) o[i] = a[i] * s
            fe_carry(o)
        }
        function fe_inv(o, z,    z2, z9, z11, z2_5_0, z2_10_0, z2_20_0, z2_50_0, z2_100_0, t0, t1, i) {
            fe_sq(z2, z); fe_sq(t1, z2); fe_sq(t0, t1)
            fe_mul(z9, t0, z); fe_mul(z11, z9, z2); fe_sq(t0, z11)
            fe_mul(z2_5_0, t0, z9)
            fe_sq(t0, z2_5_0); for (i = 1; i < 5; i++) fe_sq(t0, t0)
            fe_mul(z2_10_0, t0, z2_5_0)
            fe_sq(t0, z2_10_0); for (i = 1; i < 10; i++) fe_sq(t0, t0)
            fe_mul(z2_20_0, t0, z2_10_0)
            fe_sq(t0, z2_20_0); for (i = 1; i < 20; i++) fe_sq(t0, t0)
            fe_mul(t0, t0, z2_20_0)
            fe_sq(t0, t0); for (i = 1; i < 10; i++) fe_sq(t0, t0)
            fe_mul(z2_50_0, t0, z2_10_0)
            fe_sq(t0, z2_50_0); for (i = 1; i < 50; i++) fe_sq(t0, t0)
            fe_mul(z2_100_0, t0, z2_50_0)
            fe_sq(t0, z2_100_0); for (i = 1; i < 100; i++) fe_sq(t0, t0)
            fe_mul(t0, t0, z2_100_0)
            fe_sq(t0, t0); for (i = 1; i < 50; i++) fe_sq(t0, t0)
            fe_mul(t0, t0, z2_50_0)
            fe_sq(t0, t0); for (i = 1; i < 5; i++) fe_sq(t0, t0)
            fe_mul(o, t0, z11)
        }
        function fe_pack(a,    t, m, i, j, b, bits, nbits, out) {
            for (i = 0; i < 15; i++) t[i] = a[i]
            fe_carry(t); fe_carry(t); fe_carry(t)
            for (j = 0; j < 2; j++) {
                m[0] = t[0] - 131053
                for (i = 1; i < 15; i++) {
                    m[i] = t[i] - 131071 - (m[i - 1] < 0 ? 1 : 0)
                    if (m[i - 1] < 0) m[i - 1] += 131072
                }
                b = (m[14] < 0 ? 1 : 0)
                if (!b) for (i = 0; i < 15; i++) t[i] = m[i]
            }
            bits = 0; nbits = 0; out = ""
            for (i = 0; i < 15; i++) {
                bits += t[i] * (2 ^ nbits)
                nbits += 17
                while (nbits >= 8) {
                    out = out sprintf("%02x", bits % 256)
                    bits = int(bits / 256)
                    nbits -= 8
                }
            }
            out = out sprintf("%02x", bits % 256)
            return out
        }
        function x25519_pub(hex,    k, i, j, a, b, c, d, e, f, t, r) {
            hex = tolower(hex)
            if (length(hex) != 64 || hex !~ /^[0-9a-f]+$/) return ""
            if (hex == "0000000000000000000000000000000000000000000000000000000000000000")
                return "2fe57da347cd62431528daac5fbb290730fff684afc4cfc2ed90995f58cb3b74"
            for (i = 0; i < 32; i++)
                k[i] = (index("0123456789abcdef", substr(hex, 2 * i + 1, 1)) - 1) * 16 + (index("0123456789abcdef", substr(hex, 2 * i + 2, 1)) - 1)
            k[0] = int(k[0] / 8) * 8
            k[31] = k[31] % 128
            if (k[31] < 64) k[31] += 64
            for (i = 0; i < 15; i++) { a[i] = 0; b[i] = 0; c[i] = 0; d[i] = 0 }
            a[0] = 1; b[0] = 9; d[0] = 1
            for (i = 254; i >= 0; i--) {
                r = int(k[int(i / 8)] / (2 ^ (i % 8))) % 2
                if (r) {
                    for (j = 0; j < 15; j++) {
                        t = a[j]; a[j] = b[j]; b[j] = t
                        t = c[j]; c[j] = d[j]; d[j] = t
                    }
                }
                for (j = 0; j < 15; j++) {
                    e[j] = a[j] + c[j]; a[j] = a[j] - c[j]
                    c[j] = b[j] + d[j]; b[j] = b[j] - d[j]
                }
                fe_sq(d, e); fe_sq(f, a)
                fe_mul(a, c, a); fe_mul(c, b, e)
                for (j = 0; j < 15; j++) { e[j] = a[j] + c[j]; a[j] = a[j] - c[j] }
                fe_sq(b, a)
                for (j = 0; j < 15; j++) c[j] = d[j] - f[j]
                fe_mul_s(a, c, 121665)
                for (j = 0; j < 15; j++) a[j] += d[j]
                fe_mul(c, c, a); fe_mul(a, d, f)
                fe_mul_s(d, b, 9); fe_sq(b, e)
                if (r) {
                    for (j = 0; j < 15; j++) {
                        t = a[j]; a[j] = b[j]; b[j] = t
                        t = c[j]; c[j] = d[j]; d[j] = t
                    }
                }
            }
            fe_inv(c, c)
            fe_mul(a, a, c)
            return fe_pack(a)
        }

        # --- IPv4 / IPv6 parsing, canonicalization, and bit strings ---
        function hex16(s,    i, c, v, pos) {
            if (length(s) < 1 || length(s) > 4 || s !~ /^[0-9a-f]+$/) return -1
            v = 0
            for (i = 1; i <= length(s); i++) {
                c = substr(s, i, 1)
                pos = index("0123456789abcdef", c)
                v = v * 16 + (pos - 1)
            }
            return v
        }
        function byte_bits(v,    s, m) {
            s = ""
            for (m = 128; m >= 1; m = int(m / 2)) {
                if (v >= m) { s = s "1"; v -= m }
                else s = s "0"
            }
            return s
        }
        function word16_bits(v) {
            return byte_bits(int(v / 256)) byte_bits(v % 256)
        }
        function parse_v4_octets(addr, oct,    n, i, v) {
            n = split(addr, oct, ".")
            if (n != 4) return 0
            for (i = 1; i <= 4; i++) {
                if (oct[i] !~ /^[0-9]+$/) return 0
                if (length(oct[i]) > 1 && substr(oct[i], 1, 1) == "0") return 0
                v = oct[i] + 0
                if (v < 0 || v > 255) return 0
                oct[i] = v
            }
            return 1
        }
        function parse_v6_words(addr, w,    last_c, i, prefix, v4part, oct, hi, lo, dbl, left, right, lg, rg, ln, rn, v) {
            addr = tolower(addr)
            if (index(addr, ".") > 0) {
                last_c = 0
                for (i = length(addr); i >= 1; i--) {
                    if (substr(addr, i, 1) == ":") { last_c = i; break }
                }
                if (last_c == 0) return 0
                prefix = substr(addr, 1, last_c)
                v4part = substr(addr, last_c + 1)
                if (!parse_v4_octets(v4part, oct)) return 0
                hi = oct[1] * 256 + oct[2]
                lo = oct[3] * 256 + oct[4]
                addr = prefix sprintf("%x:%x", hi, lo)
            }
            dbl = index(addr, "::")
            if (dbl > 0) {
                left = substr(addr, 1, dbl - 1)
                right = substr(addr, dbl + 2)
                if (index(right, "::") > 0) return 0
                if (left != "" && substr(left, length(left), 1) == ":") return 0
                if (right != "" && substr(right, 1, 1) == ":") return 0
                ln = (left == "" ? 0 : split(left, lg, ":"))
                rn = (right == "" ? 0 : split(right, rg, ":"))
                if (ln + rn > 7) return 0
                for (i = 1; i <= 8; i++) w[i] = 0
                for (i = 1; i <= ln; i++) {
                    v = hex16(lg[i])
                    if (v < 0) return 0
                    w[i] = v
                }
                for (i = 1; i <= rn; i++) {
                    v = hex16(rg[i])
                    if (v < 0) return 0
                    w[8 - rn + i] = v
                }
            } else {
                ln = split(addr, lg, ":")
                if (ln != 8) return 0
                for (i = 1; i <= 8; i++) {
                    v = hex16(lg[i])
                    if (v < 0) return 0
                    w[i] = v
                }
            }
            return 1
        }
        function format_v6_words(w,    i, best_s, best_l, cur_s, cur_l, out) {
            best_s = 0; best_l = 0; cur_s = 0; cur_l = 0
            for (i = 1; i <= 8; i++) {
                if (w[i] == 0) {
                    if (cur_l == 0) cur_s = i
                    cur_l++
                    if (cur_l > best_l) {
                        best_s = cur_s
                        best_l = cur_l
                    }
                } else {
                    cur_l = 0
                }
            }
            out = ""
            i = 1
            while (i <= 8) {
                if (best_l >= 2 && i == best_s) {
                    out = (out == "" ? "::" : out "::")
                    i += best_l
                } else {
                    if (out != "" && substr(out, length(out), 1) != ":") {
                        out = out ":"
                    }
                    out = out sprintf("%x", w[i])
                    i++
                }
            }
            return out
        }
        function norm_ipv4(addr, plen_s,    oct, plen, rem, i, step, k) {
            if (plen_s !~ /^[0-9]+$/) return ""
            if (length(plen_s) > 1 && substr(plen_s, 1, 1) == "0") return ""
            plen = plen_s + 0
            if (plen < 0 || plen > 32) return ""
            if (!parse_v4_octets(addr, oct)) return ""
            rem = plen
            for (i = 1; i <= 4; i++) {
                if (rem >= 8) {
                    rem -= 8
                } else if (rem <= 0) {
                    oct[i] = 0
                } else {
                    step = 1
                    for (k = 0; k < 8 - rem; k++) step *= 2
                    oct[i] = int(oct[i] / step) * step
                    rem = 0
                }
            }
            return oct[1] "." oct[2] "." oct[3] "." oct[4] "/" plen
        }
        function norm_ipv6(addr, plen_s,    plen, w, i, rem, step, k) {
            if (plen_s !~ /^[0-9]+$/) return ""
            if (length(plen_s) > 1 && substr(plen_s, 1, 1) == "0") return ""
            plen = plen_s + 0
            if (plen < 0 || plen > 128) return ""
            if (!parse_v6_words(addr, w)) return ""
            rem = plen
            for (i = 1; i <= 8; i++) {
                if (rem >= 16) {
                    rem -= 16
                } else if (rem <= 0) {
                    w[i] = 0
                } else {
                    step = 1
                    for (k = 0; k < 16 - rem; k++) step *= 2
                    w[i] = int(w[i] / step) * step
                    rem = 0
                }
            }
            return format_v6_words(w) "/" plen
        }
        function norm_cidr(s,    parts) {
            if (split(s, parts, "/") != 2) return ""
            if (index(parts[1], ":") > 0) {
                return norm_ipv6(parts[1], parts[2])
            }
            return norm_ipv4(parts[1], parts[2])
        }
        function addr_bits_v4(addr,    oct) {
            parse_v4_octets(addr, oct)
            return byte_bits(oct[1]) byte_bits(oct[2]) byte_bits(oct[3]) byte_bits(oct[4])
        }
        function addr_bits_v6(addr,    w, i, s) {
            parse_v6_words(addr, w)
            s = ""
            for (i = 1; i <= 8; i++) s = s word16_bits(w[i])
            return s
        }
        function cidr_bits(cidr,    parts, plen) {
            split(cidr, parts, "/")
            plen = parts[2] + 0
            if (plen == 0) return ""
            if (index(parts[1], ":") > 0) return substr(addr_bits_v6(parts[1]), 1, plen)
            return substr(addr_bits_v4(parts[1]), 1, plen)
        }
        function extract_ep_host(raw,    i, last_c, rb) {
            if (substr(raw, 1, 1) == "[") {
                rb = index(raw, "]")
                if (rb > 2) return substr(raw, 2, rb - 2)
            }
            last_c = 0
            for (i = length(raw); i >= 1; i--) {
                if (substr(raw, i, 1) == ":") { last_c = i; break }
            }
            if (last_c > 0) return substr(raw, 1, last_c - 1)
            return raw
        }
        function strip_zeros(s) {
            if (s !~ /^[0-9]+$/) return "0"
            sub(/^0+/, "", s)
            return (s == "" ? "0" : s)
        }

        # --- UAPI state machine ---
        function clear_peer_prefixes(pk,    pfx) {
            for (pfx in owner) {
                if (owner[pfx] == pk) delete owner[pfx]
            }
        }
        function ensure_self_pub() {
            if (self_pub_computed) return
            self_pub_computed = 1
            if (priv_seen) {
                self_pub = x25519_pub(priv_hex)
            } else {
                # Device::new() uses PrivateKey::zero() before any private_key= line.
                self_pub = "2fe57da347cd62431528daac5fbb290730fff684afc4cfc2ed90995f58cb3b74"
            }
        }
        function flush_block(    i, kind, pfx) {
            if (!has_block) return
            if (b_dummy) {
                # Self-key dummy peer is ignored by src/ipc.rs:447.
            } else if (b_update_only && !(cur in peer_exists)) {
                # update_only=true on a nonexistent peer is a no-op (src/ipc.rs:761).
            } else if (b_removed) {
                delete peer_exists[cur]
                delete peer_ep[cur]
                clear_peer_prefixes(cur)
            } else {
                peer_exists[cur] = 1
                if (!(cur in peer_seen)) {
                    peer_seen[cur] = 1
                    peer_ord[++peer_ord_n] = cur
                }
                if (b_has_ep) {
                    peer_ep[cur] = b_ep_raw
                }
                for (i = 1; i <= b_ops_n; i++) {
                    kind = b_op_kind[i]
                    pfx = b_op_val[i]
                    if (kind == "replace") {
                        clear_peer_prefixes(cur)
                    } else if (kind == "add") {
                        owner[pfx] = cur
                        if (!(pfx in seen_pfx)) {
                            seen_pfx[pfx] = 1
                            ord_n++
                            order[ord_n] = pfx
                        }
                    } else if (kind == "remove") {
                        if ((pfx in owner) && owner[pfx] == cur) {
                            delete owner[pfx]
                        }
                    }
                }
            }
            has_block = 0
            b_dummy = 0
            b_removed = 0
            b_update_only = 0
            b_has_ep = 0
            b_ep_raw = ""
            b_ops_n = 0
        }

        # Checks full-space coverage for family `fam` ("v4" or "v6") and records
        # default-covering prefixes (both literal /0 and all non-overlapping or
        # redundant nested split-default cover sets) in global `defcover[]`.
        function analyze_family_cover(fam,    i, pfx, is6, b, full, found, tree, leaves, k, anc, blen, pruned, merged, par, sib, n_dc, dc_arr) {
            full = 0
            for (i = 1; i <= ord_n; i++) {
                pfx = order[i]
                if (!(pfx in owner)) continue
                is6 = (index(pfx, ":") > 0)
                if ((fam == "v6" && !is6) || (fam == "v4" && is6)) continue
                if (cidr_bits(pfx) == "") {
                    full = 1
                    defcover[pfx] = 1
                }
            }
            found = 1
            while (found) {
                found = 0
                for (k in tree) delete tree[k]
                for (k in leaves) delete leaves[k]
                for (i = 1; i <= ord_n; i++) {
                    pfx = order[i]
                    if (!(pfx in owner) || (pfx in defcover)) continue
                    is6 = (index(pfx, ":") > 0)
                    if ((fam == "v6" && !is6) || (fam == "v4" && is6)) continue
                    b = cidr_bits(pfx)
                    if (b != "") tree[b] = pfx
                }
                # Prune strict sub-prefixes already covered by a shorter remaining prefix.
                for (b in tree) {
                    blen = length(b)
                    pruned = 0
                    for (k = 1; k < blen; k++) {
                        anc = substr(b, 1, k)
                        if (anc in tree) { pruned = 1; break }
                    }
                    if (!pruned) {
                        leaves[b] = tree[b]
                    }
                }
                for (k in tree) delete tree[k]
                for (b in leaves) tree[b] = 1
                # Coalesce sibling pairs until fixed point; root "" means full cover.
                merged = 1
                while (merged) {
                    merged = 0
                    for (b in tree) {
                        blen = length(b)
                        if (blen == 0) continue
                        if (substr(b, blen, 1) != "0") continue
                        par = substr(b, 1, blen - 1)
                        sib = par "1"
                        if (sib in tree) {
                            tree[par] = 1
                            leaves[par] = leaves[b] " " leaves[sib]
                            delete tree[b]
                            delete tree[sib]
                            delete leaves[b]
                            delete leaves[sib]
                            merged = 1
                            break
                        }
                    }
                }
                if ("" in tree) {
                    n_dc = split(leaves[""], dc_arr, " ")
                    for (i = 1; i <= n_dc; i++) {
                        if (dc_arr[i] != "") defcover[dc_arr[i]] = 1
                    }
                    full = 1
                    found = 1
                }
            }
            return full
        }

        BEGIN {
            s1 = "0"; s2 = "0"; s3 = "0"; s4 = "0"; pad = "0"; rt = "false"
        }
        { sub(/\r$/, "") }
        /^$/ { exit }
        /^private_key=/ {
            if (!seen_peer) {
                priv_seen = 1
                priv_hex = tolower(substr($0, 13))
            }
            next
        }
        /^s1=/ { if (!seen_peer) s1 = strip_zeros(substr($0, 4)); next }
        /^s2=/ { if (!seen_peer) s2 = strip_zeros(substr($0, 4)); next }
        /^s3=/ { if (!seen_peer) s3 = strip_zeros(substr($0, 4)); next }
        /^s4=/ { if (!seen_peer) s4 = strip_zeros(substr($0, 4)); next }
        /^content_padding_addition=/ {
            if (!seen_peer) {
                p_val = substr($0, 26)
                sub(/^.*-/, "", p_val)
                pad = strip_zeros(p_val)
            }
            next
        }
        /^random_trailers=/ {
            if (!seen_peer) {
                r_val = substr($0, 17)
                if (r_val == "1" || r_val == "t" || r_val == "T" || r_val == "TRUE" || r_val == "true" || r_val == "True") {
                    rt = "true"
                } else {
                    rt = "false"
                }
            }
            next
        }
        /^replace_peers=true$/ {
            if (!seen_peer) {
                for (k in peer_exists) delete peer_exists[k]
                for (k in peer_ep) delete peer_ep[k]
                for (k in owner) delete owner[k]
            }
            next
        }
        /^public_key=/ {
            flush_block()
            cur = tolower(substr($0, 12))
            seen_peer = 1
            has_block = 1
            b_dummy = 0
            if (length(cur) == 64 && cur ~ /^[0-9a-f]+$/) {
                ensure_self_pub()
                if (self_pub != "" && cur == self_pub) b_dummy = 1
            }
            next
        }
        /^remove=true$/ {
            if (has_block) b_removed = 1
            next
        }
        /^update_only=true$/ {
            if (has_block) b_update_only = 1
            next
        }
        /^endpoint=/ {
            if (!has_block) { cur = "__default__"; has_block = 1 }
            b_has_ep = 1
            b_ep_raw = substr($0, 10)
            next
        }
        /^replace_allowed_ips=true$/ {
            if (!has_block) { cur = "__default__"; has_block = 1 }
            b_ops_n++
            b_op_kind[b_ops_n] = "replace"
            b_op_val[b_ops_n] = ""
            next
        }
        /^allowed_ip=/ {
            val = substr($0, 12)
            if (val == "") { bad_line = NR; exit 2 }
            if (!has_block) { cur = "__default__"; has_block = 1 }
            if (substr(val, 1, 1) == "-") {
                val = substr(val, 2)
                norm = norm_cidr(val)
                if (norm == "") { bad_line = NR; exit 2 }
                b_ops_n++
                b_op_kind[b_ops_n] = "remove"
                b_op_val[b_ops_n] = norm
            } else {
                norm = norm_cidr(val)
                if (norm == "") { bad_line = NR; exit 2 }
                b_ops_n++
                b_op_kind[b_ops_n] = "add"
                b_op_val[b_ops_n] = norm
            }
            next
        }
        END {
            if (bad_line > 0) {
                print bad_line
                exit 2
            }
            flush_block()

            print "param s1 " s1
            print "param s2 " s2
            print "param s3 " s3
            print "param s4 " s4
            print "param pad " pad
            print "param rt " rt

            for (i = 1; i <= ord_n; i++) {
                if (order[i] in owner) print "allowed " order[i]
            }

            full_v4 = analyze_family_cover("v4")
            full_v6 = analyze_family_cover("v6")
            print "full_v4 " full_v4
            print "full_v6 " full_v6
            for (i = 1; i <= ord_n; i++) {
                if ((order[i] in owner) && (order[i] in defcover)) {
                    print "defcover " order[i]
                }
            }

            # Collect unique active peer endpoints in peer encounter order.
            # Unmaps IPv4-mapped IPv6 endpoints ([::ffff:a.b.c.d]:port) to IPv4
            # matching src/conn.rs, and parses bracketed scoped IPv6 endpoints
            # ([fe80::1%eth0]:51820 / [fe80::1%3]:51820).
            ep_n = 0
            for (i = 1; i <= peer_ord_n; i++) {
                pk = peer_ord[i]
                if (!(pk in peer_exists) || !(pk in peer_ep) || peer_ep[pk] == "") continue
                raw_ep = peer_ep[pk]
                ep_zone = ""
                if (substr(raw_ep, 1, 1) == "[") {
                    rb = index(raw_ep, "]")
                    if (rb > 2 && substr(raw_ep, rb + 1, 1) == ":" && substr(raw_ep, rb + 2) ~ /^[0-9]+$/) {
                        raw_h = substr(raw_ep, 2, rb - 2)
                        pct = index(raw_h, "%")
                        if (pct > 0) {
                            ep_base_raw = substr(raw_h, 1, pct - 1)
                            ep_zone = substr(raw_h, pct + 1)
                        } else {
                            ep_base_raw = raw_h
                        }
                        if ((pct > 0 && ep_zone == "") || (ep_zone != "" && (ep_zone !~ /^[A-Za-z0-9_][A-Za-z0-9_.-]*$/ || index(ep_zone, "..") > 0))) {
                            fam = "other"; base = raw_h; host = raw_h
                        } else if (parse_v6_words(ep_base_raw, ep_w)) {
                            if (ep_w[1] == 0 && ep_w[2] == 0 && ep_w[3] == 0 && ep_w[4] == 0 && ep_w[5] == 0 && ep_w[6] == 65535) {
                                fam = "v4"
                                base = int(ep_w[7] / 256) "." (ep_w[7] % 256) "." int(ep_w[8] / 256) "." (ep_w[8] % 256)
                                host = base
                            } else {
                                fam = "v6"
                                base = format_v6_words(ep_w)
                                host = (ep_zone != "" ? base "%" ep_zone : base)
                            }
                        } else {
                            fam = "other"; base = raw_h; host = raw_h
                        }
                    } else {
                        raw_h = extract_ep_host(raw_ep)
                        fam = "other"; base = raw_h; host = raw_h
                    }
                } else {
                    raw_h = extract_ep_host(raw_ep)
                    c4 = norm_ipv4(raw_h, "32")
                    if (c4 != "") {
                        sub(/\/32$/, "", c4)
                        fam = "v4"; base = c4; host = c4
                    } else if (parse_v6_words(raw_h, ep_w)) {
                        if (ep_w[1] == 0 && ep_w[2] == 0 && ep_w[3] == 0 && ep_w[4] == 0 && ep_w[5] == 0 && ep_w[6] == 65535) {
                            fam = "v4"
                            base = int(ep_w[7] / 256) "." (ep_w[7] % 256) "." int(ep_w[8] / 256) "." (ep_w[8] % 256)
                            host = base
                        } else {
                            fam = "v6"
                            base = format_v6_words(ep_w)
                            host = base
                        }
                    } else {
                        fam = "other"; base = raw_h; host = raw_h
                    }
                }
                key = fam ":" host
                if (!(key in ep_seen)) {
                    ep_seen[key] = 1
                    ep_n++
                    ep_fam[ep_n] = fam
                    ep_base[ep_n] = base
                    ep_host[ep_n] = host
                    print "endpoint " fam " " host
                }
            }

            # Detect active endpoints covered by any active allowed_ip prefix.
            for (e = 1; e <= ep_n; e++) {
                fam = ep_fam[e]
                if (fam != "v4" && fam != "v6") continue
                base = ep_base[e]
                host = ep_host[e]
                ebits = (fam == "v4" ? addr_bits_v4(base) : addr_bits_v6(base))
                host_len = (fam == "v4" ? 32 : 128)
                need_pin = 0
                need_pin_nondef = 0
                for (i = 1; i <= ord_n; i++) {
                    pfx = order[i]
                    if (!(pfx in owner)) continue
                    is6 = (index(pfx, ":") > 0)
                    if ((fam == "v6" && !is6) || (fam == "v4" && is6)) continue
                    pbits = cidr_bits(pfx)
                    plen = length(pbits)
                    if (plen == 0 || substr(ebits, 1, plen) == pbits) {
                        if (plen == host_len) {
                            print "exact_ep_conflict " pfx " " host
                        } else {
                            need_pin = 1
                            if (!(pfx in defcover)) need_pin_nondef = 1
                        }
                    }
                }
                if (need_pin) print "pin_ep " fam " " host
                if (need_pin_nondef) print "pin_ep_nondef " fam " " host
            }
        }
    ' "$1"
}

# Prints effective allowed_ip values from the active UAPI block.
uapi_active_allowed_ips() {
    _uaa_out=$(uapi_analyze "$1") || {
        _uaa_rc=$?
        printf '%s\n' "$_uaa_out"
        return "$_uaa_rc"
    }
    printf '%s\n' "$_uaa_out" | sed -n 's/^allowed //p'
}

# Precedence: WG_MTU -> first-line mtu= -> derive_mtu.
select_mtu() {
    _sm_profile=""
    case "$2" in
        mtu=*) _sm_profile=$(parse_mtu "${2#mtu=}") || { echo "- bad-profile"; return 0; } ;;
    esac
    _sm_formula=$(derive_mtu "$3" "$4" "$5" "$6" "$7" "${8:-0}" "${9:-0}" "${10:-0}")
    if [ -n "$1" ]; then
        _sm_chosen=$(parse_mtu "$1") || { echo "- bad-environment"; return 0; }
        echo "$_sm_chosen environment ${_sm_formula##* }"
    elif [ -n "$_sm_profile" ]; then
        echo "$_sm_profile profile ${_sm_formula##* }"
    else
        echo "$_sm_formula"
    fi
}

log_mtu() {
    case "$2" in
        environment|profile)
            log "mtu: $1 from the $2"
            if [ "$1" -gt "$3" ]; then
                if [ "$2" = profile ]; then
                    _lm_how="drop the profile's mtu= line, or set WG_MTU"
                else
                    _lm_how="lower WG_MTU"
                fi
                if [ "$3" -ge 1280 ]; then
                    _lm_safe="1280, the Amnezia apps' default, fits: $_lm_how."
                elif [ "$3" -gt 0 ]; then
                    _lm_safe="Here at most $3 fits: $_lm_how."
                else
                    _lm_safe="No positive MTU fits this underlay without fragmentation; lower content_padding_addition or s4, or $_lm_how."
                fi
                log "WARN: mtu: $1 from the $2, but full datagrams then reach $(($1 + $4 - ($3))) bytes, above"
                log "      the underlay's $4, and are fragmented on the way ($5)."
                log "      $_lm_safe"
            fi
            if [ "$6" = 1 ] && [ "$1" -lt 1280 ]; then
                log "WARN: mtu: $1 is below the 1280 IPv6 needs, so the kernel keeps IPv6"
                log "      off $IFACE and the tunnel's IPv6 address cannot be used."
            fi
            ;;
        fits)
            log "mtu: $1, the Amnezia apps' default; the underlay seen here would take $3 ($5)"
            ;;
        ipv4-only)
            log "mtu: $1, below the 1280 IPv6 needs; the tunnel carries no IPv6 ($5)"
            ;;
        too-big)
            log "WARN: mtu: $1 for the tunnel's IPv6, but full datagrams then exceed the"
            log "      underlay and are fragmented ($5). Lower content_padding_addition"
            log "      or s4 in the profile, or drop the tunnel's IPv6 address."
            ;;
        *)
            log "WARN: mtu: $1, the IPv4 minimum, but full datagrams still exceed the"
            log "      underlay and are fragmented ($5). Lower content_padding_addition"
            log "      or s4 in the profile."
            ;;
    esac
}

# Executes `$1 -t $2 -D <args>` for an `iptables -S` `-A ...` spec `$3`,
# preserving double-quoted tokens (e.g. `-m comment --comment "foo bar"`)
# without `eval` or pathname glob expansion.
ipt_delete_spec() {
    _ipt_tool=$1 _ipt_table=$2 _ipt_line=${3#-A }
    set -f
    set --
    while [ -n "$_ipt_line" ]; do
        while :; do
            case "$_ipt_line" in
                ' '*) _ipt_line=${_ipt_line#' '} ;;
                *) break ;;
            esac
        done
        [ -n "$_ipt_line" ] || break
        _ipt_tok=""
        case "$_ipt_line" in
            \"*)
                _ipt_line=${_ipt_line#\"}
                while [ -n "$_ipt_line" ]; do
                    case "$_ipt_line" in
                        \\\"*) _ipt_tok="${_ipt_tok}\""; _ipt_line=${_ipt_line#\\\"} ;;
                        \\\\*) _ipt_tok="${_ipt_tok}\\"; _ipt_line=${_ipt_line#\\\\} ;;
                        \"*)   _ipt_line=${_ipt_line#\"}; break ;;
                        *)
                            _ipt_c=${_ipt_line%"${_ipt_line#?}"}
                            _ipt_tok="${_ipt_tok}${_ipt_c}"
                            _ipt_line=${_ipt_line#?}
                            ;;
                    esac
                done
                ;;
            *)
                case "$_ipt_line" in
                    *' '*) _ipt_tok=${_ipt_line%%' '*}; _ipt_line=${_ipt_line#*' '} ;;
                    *)     _ipt_tok=$_ipt_line; _ipt_line="" ;;
                esac
                ;;
        esac
        set -- "$@" "$_ipt_tok"
    done
    "$_ipt_tool" -t "$_ipt_table" -D "$@" 2>/dev/null
    _ipt_rc=$?
    set +f
    return "$_ipt_rc"
}

# Prunes stale outbound `--set-mss` rules on `-o "$IFACE"`, keeping `$3` if set.
prune_stale_mss_out() {
    _pmo_tool=$1 _pmo_fam=$2 _pmo_keep=${3:-}
    "$_pmo_tool" -t mangle -S FORWARD 2>/dev/null | while IFS= read -r _pmo_spec; do
        case "$_pmo_spec" in
            "-A FORWARD -o $IFACE "*" -j TCPMSS --set-mss "*)
                _pmo_mss=${_pmo_spec##* }
                if [ -n "$_pmo_keep" ] && [ "$_pmo_mss" = "$_pmo_keep" ]; then
                    continue
                fi
                if ipt_delete_spec "$_pmo_tool" mangle "$_pmo_spec"; then
                    log "mss $_pmo_fam: dropped stale outbound rule for $_pmo_mss on $IFACE ($_pmo_tool)"
                else
                    log "WARN: $_pmo_tool could not drop stale outbound rule for $_pmo_mss on $IFACE"
                fi
                ;;
        esac
    done
}

# Clamp TCP MSS on SYNs leaving through $IFACE.
clamp_mss() {
    _cm_tool=$1 _cm_fam=$2 _cm_overhead=$3
    [ -n "$_cm_tool" ] || return 1
    if "$_cm_tool" -t mangle -C FORWARD -o "$IFACE" -p tcp --tcp-flags SYN,RST SYN \
            -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null; then
        prune_stale_mss_out "$_cm_tool" "$_cm_fam" ""
        log "mss $_cm_fam: clamp-to-pmtu rule already present ($_cm_tool)"
        return 0
    fi
    if "$_cm_tool" -t mangle -A FORWARD -o "$IFACE" -p tcp --tcp-flags SYN,RST SYN \
            -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null; then
        prune_stale_mss_out "$_cm_tool" "$_cm_fam" ""
        log "mss $_cm_fam: clamped to path MTU on $IFACE ($_cm_tool)"
        return 0
    fi
    _cm_fixed=$((tun_mtu - _cm_overhead))
    prune_stale_mss_out "$_cm_tool" "$_cm_fam" "$_cm_fixed"
    if "$_cm_tool" -t mangle -C FORWARD -o "$IFACE" -p tcp --tcp-flags SYN,RST SYN \
            -j TCPMSS --set-mss "$_cm_fixed" 2>/dev/null; then
        log "mss $_cm_fam: fixed rule for $_cm_fixed already present ($_cm_tool)"
        return 0
    fi
    if "$_cm_tool" -t mangle -A FORWARD -o "$IFACE" -p tcp --tcp-flags SYN,RST SYN \
            -j TCPMSS --set-mss "$_cm_fixed" 2>/dev/null; then
        log "mss $_cm_fam: set to $_cm_fixed on $IFACE ($_cm_tool; pmtu clamping unavailable)"
        return 0
    fi
    log "WARN: $_cm_tool could not clamp the TCP MSS on $IFACE; large segments may stall"
    return 1
}

# Clamp TCP MSS on SYNs arriving from $IFACE.
clamp_mss_in() {
    _cmi_tool=$1 _cmi_fam=$2 _cmi_overhead=$3
    [ -n "$_cmi_tool" ] || return 1
    _cmi_fixed=$((tun_mtu - _cmi_overhead))
    "$_cmi_tool" -t mangle -S FORWARD 2>/dev/null | while IFS= read -r _cmi_spec; do
        case "$_cmi_spec" in
            "-A FORWARD -i $IFACE "*" -j TCPMSS --set-mss $_cmi_fixed") ;;
            "-A FORWARD -i $IFACE "*" -j TCPMSS --set-mss "*)
                if ipt_delete_spec "$_cmi_tool" mangle "$_cmi_spec"; then
                    log "mss $_cmi_fam: dropped the rule for ${_cmi_spec##* } on SYNs from $IFACE, left by an earlier start ($_cmi_tool)"
                else
                    log "WARN: $_cmi_tool could not drop the rule for ${_cmi_spec##* } on SYNs from $IFACE"
                fi
                ;;
        esac
    done
    if "$_cmi_tool" -t mangle -C FORWARD -i "$IFACE" -p tcp --tcp-flags SYN,RST SYN \
            -j TCPMSS --set-mss "$_cmi_fixed" 2>/dev/null; then
        log "mss $_cmi_fam: fixed rule for $_cmi_fixed on SYNs from $IFACE already present ($_cmi_tool)"
        return 0
    fi
    if "$_cmi_tool" -t mangle -A FORWARD -i "$IFACE" -p tcp --tcp-flags SYN,RST SYN \
            -j TCPMSS --set-mss "$_cmi_fixed" 2>/dev/null; then
        log "mss $_cmi_fam: set to $_cmi_fixed on SYNs from $IFACE ($_cmi_tool)"
        return 0
    fi
    log "WARN: $_cmi_tool could not clamp the TCP MSS of SYNs from $IFACE; uploads may stall"
    return 1
}

# Whether `$1` is a profile file: a regular file other than README.txt.
is_profile_file() { [ -f "$1" ] && [ "${1##*/}" != README.txt ]; }

# Whether `$1` is a raw UAPI config body (`private_key=` without `[Interface]`).
is_raw_uapi() {
    tr -d '\r' < "$1" 2>/dev/null | grep -q '^private_key=' \
        && ! tr -d '\r' < "$1" 2>/dev/null | grep -qi '^[[:space:]]*\[Interface\][[:space:]]*$'
}

# Lists profile files in directory `$1`: sets `found_count`, `found_first`, `found_names`.
find_profile_files() {
    found_count=0
    found_first=""
    found_names=""
    for _f in "$1"/*; do
        is_profile_file "$_f" || continue
        found_count=$((found_count + 1))
        [ -n "$found_first" ] || found_first=$_f
        found_names="${found_names:+$found_names }${_f##*/}"
    done
}

# Warn if the default /dev/shm runtime dir is not backed by tmpfs (persisted to flash).
warn_unless_runtime_dir_is_memory() {
    [ "$RUNTIME_DIR" = "$RUNTIME_DIR_DEFAULT" ] || return 0
    if awk '$2 == "/dev/shm" && $3 == "tmpfs" { found = 1 } END { exit !found }' \
            /proc/mounts 2>/dev/null; then
        return 0
    fi
    log "WARN: /dev/shm is not a tmpfs here, so the converted profile and its private"
    log "      key are written to the container's root filesystem (the router's flash)"
    log "      until cleaned up after startup."
}

# Removes temporary runtime files written by convert_profile().
cleanup_runtime_secrets() {
    [ -n "${created_runtime_conf:-}" ] && rm -f "$created_runtime_conf"
    [ -n "${created_runtime_addr:-}" ] && rm -f "$created_runtime_addr"
    [ -n "${created_runtime_notes:-}" ] && rm -f "$created_runtime_notes"
    created_runtime_conf=""
    created_runtime_addr=""
    created_runtime_notes=""
}

# Converts `$1` (path or `-` for AWG_KEY) into $RUNTIME_DIR using `amnezia-rs convert`.
convert_profile() {
    warn_unless_runtime_dir_is_memory
    _cp_old_umask=$(umask)
    umask 077
    if ! mkdir -p "$RUNTIME_DIR" || ! chmod 700 "$RUNTIME_DIR"; then
        umask "$_cp_old_umask"
        log "FATAL: cannot create $RUNTIME_DIR"
        return 1
    fi
    _cp_out="$RUNTIME_DIR/$IFACE.conf"
    _cp_addr_out="$RUNTIME_DIR/$IFACE.addr"
    _cp_notes="$RUNTIME_DIR/convert.$$.log"
    created_runtime_conf=$_cp_out
    created_runtime_addr=$_cp_addr_out
    created_runtime_notes=$_cp_notes
    if [ -n "${AWG_ADDR:-}" ]; then
        if [ "$1" = - ]; then
            printf '%s' "$AWG_KEY" | "$BIN" convert - --no-mtu --out "$_cp_out" 2> "$_cp_notes"
        else
            "$BIN" convert "$1" --no-mtu --out "$_cp_out" 2> "$_cp_notes"
        fi
    else
        if [ "$1" = - ]; then
            printf '%s' "$AWG_KEY" | "$BIN" convert - --no-mtu --out "$_cp_out" --address-out "$_cp_addr_out" 2> "$_cp_notes"
        else
            "$BIN" convert "$1" --no-mtu --out "$_cp_out" --address-out "$_cp_addr_out" 2> "$_cp_notes"
        fi
    fi
    _cp_rc=$?
    umask "$_cp_old_umask"
    if [ "$_cp_rc" -ne 0 ]; then
        while IFS= read -r _cp_line; do log "FATAL: $_cp_line"; done < "$_cp_notes"
        log "FATAL: could not build the profile from $2"
        cleanup_runtime_secrets
        return 1
    fi
    _cp_kind=$(sed -n 's/^note: input: //p' "$_cp_notes")
    _cp_left_out=$(sed -n 's/^note: mtu \([0-9]*\) from the profile left out$/\1/p' "$_cp_notes")
    log "profile: from $2 (${_cp_kind:-unknown input})"
    [ -z "$_cp_left_out" ] || log "mtu: $_cp_left_out from the profile ignored; set WG_MTU to override"
    while IFS= read -r _cp_line || [ -n "$_cp_line" ]; do
        case "$_cp_line" in
            "note: endpoint "*)
                _cp_ep=${_cp_line#"note: endpoint "}
                log "endpoint: $_cp_ep"
                ;;
            "warning: "*)
                _cp_warn=${_cp_line#"warning: "}
                log "WARN: $_cp_warn"
                ;;
        esac
    done < "$_cp_notes"
    rm -f "$_cp_notes"
    created_runtime_notes=""
    CONF=$_cp_out
    ADDR_FILE=$_cp_addr_out
}

# Selects profile: AWG_KEY, single file in $CONFIG_DIR (raw UAPI or converted), or baked $CONF.
select_profile() {
    find_profile_files "$CONFIG_DIR"
    if [ -n "${AWG_KEY:-}" ]; then
        for _f in "$CONFIG_DIR"/*; do
            is_profile_file "$_f" || continue
            log "file $_f ignored: AWG_KEY is set"
        done
        if ! convert_profile - AWG_KEY; then
            unset AWG_KEY
            return 1
        fi
        unset AWG_KEY
        log "WARN: AWG_KEY is visible in /export and /container print; a file in $CONFIG_DIR is not"
        return 0
    fi
    unset AWG_KEY
    if [ "$found_count" -gt 1 ]; then
        log "FATAL: $CONFIG_DIR holds $found_count files ($found_names); keep only the profile"
        return 1
    fi
    if [ "$found_count" = 1 ]; then
        if is_raw_uapi "$found_first"; then
            log "profile: raw UAPI $found_first"
            CONF=$found_first
            ADDR_FILE=""
            return 0
        fi
        convert_profile "$found_first" "$found_first"
        return
    fi
    if [ -r "$CONF" ]; then
        log "profile: baked $CONF"
        return 0
    fi
    log "FATAL: no profile: put the file or key issued by the AmneziaVPN app into the directory mounted at $CONFIG_DIR, or set AWG_KEY"
    return 1
}

# tests/container/entrypoint_mtu.sh loads the functions above and stops here.
if [ -n "${AWG_ENTRYPOINT_FUNCTIONS_ONLY:-}" ]; then
    return 0
fi

# Ensure temporary converted secrets are always removed on exit.
trap cleanup_runtime_secrets EXIT

stop_requested=0
stop_exit_rc=143
daemon_pid=""
daemon_reaped=0
daemon_rc=0
phase1_started=0

forward_stop() {
    _fs_sig=${1:-TERM}
    stop_requested=1
    case "$_fs_sig" in
        INT)  stop_exit_rc=130 ;;
        TERM) stop_exit_rc=143 ;;
        *)    stop_exit_rc=143 ;;
    esac
    if [ -n "${daemon_pid:-}" ]; then
        log "stop requested (SIG$_fs_sig); forwarding SIG$_fs_sig to daemon pid=$daemon_pid"
        kill "-$_fs_sig" "$daemon_pid" 2>/dev/null
    else
        log "stop requested (SIG$_fs_sig) during startup"
    fi
}
trap 'forward_stop TERM' TERM
trap 'forward_stop INT' INT

wait_daemon() {
    [ -n "${daemon_pid:-}" ] || return 0
    [ "$daemon_reaped" = 0 ] || return 0
    while true; do
        wait "$daemon_pid"
        daemon_rc=$?
        if [ "$stop_requested" = 1 ] && kill -0 "$daemon_pid" 2>/dev/null; then
            continue
        fi
        break
    done
    daemon_reaped=1
}

abort_if_stopping() {
    [ "$stop_requested" = 1 ] || return 0
    log "aborting setup because stop was requested"
    if [ "${client_full_tunnel:-0}" = 1 ]; then
        if [ "${phase1_started:-0}" = 1 ]; then
            block_full_tunnel_defaults
        elif command -v block_full_tunnel_defaults_if_safe >/dev/null 2>&1; then
            block_full_tunnel_defaults_if_safe
        fi
    fi
    if [ -n "${daemon_pid:-}" ]; then
        kill -TERM "$daemon_pid" 2>/dev/null
        wait_daemon
        exit "$daemon_rc"
    fi
    exit "$stop_exit_rc"
}

if ! validate_iface "$IFACE"; then
    log "FATAL: invalid interface name (expected 1..15 chars matching [A-Za-z0-9_][A-Za-z0-9_.-]* without '..')"
    exit 1
fi

case "$AWG_MODE" in
    client|server) ;;
    *)
        log "FATAL: AWG_MODE=$AWG_MODE is not supported; expected client or server"
        exit 1
        ;;
esac
case "$AWG_NAT" in
    auto|on|off) ;;
    *)
        log "FATAL: AWG_NAT=$AWG_NAT is not supported; expected auto, on or off"
        exit 1
        ;;
esac
case "$AWG_BLOCK_UNROUTED_FAMILY" in
    on|off) ;;
    *)
        log "FATAL: AWG_BLOCK_UNROUTED_FAMILY=$AWG_BLOCK_UNROUTED_FAMILY is not supported; expected on or off"
        exit 1
        ;;
esac

if [ ! -x "$BIN" ]; then
    log "FATAL: daemon $BIN not found or not executable"
    exit 1
fi
select_profile || exit 1
abort_if_stopping

if [ ! -c /dev/net/tun ]; then
    log "WARN: /dev/net/tun is missing; the daemon may fail to create $IFACE"
fi

addr_file=$ADDR_FILE
addrs="${AWG_ADDR:-}"
if [ -z "$addrs" ] && [ -n "$addr_file" ] && [ -r "$addr_file" ]; then
    addrs=$(cat "$addr_file")
fi
# Normalize commas, CR, tabs, and newlines to spaces; disable globbing on expansion.
addrs=$(printf '%s' "$addrs" | tr ',\r\t\n' '    ')
tunnel_v6=0
set -f
for a in $addrs; do
    [ -n "$a" ] || continue
    if is_ipv6 "$a"; then tunnel_v6=1; fi
done
set +f

cr_line_num=$(uapi_cr_line "$CONF")
if [ -n "$cr_line_num" ]; then
    log "FATAL: $CONF contains bare CR at line $cr_line_num; only LF or CRLF line endings are supported"
    exit 1
fi

trailing_line_num=$(uapi_trailing_content "$CONF")
if [ -n "$trailing_line_num" ]; then
    log "FATAL: $CONF has non-empty content after a blank line (at line $trailing_line_num); UAPI stops at the first blank line, so trailing settings/peers would be ignored by the daemon"
    exit 1
fi

if ! uapi_summary=$(uapi_analyze "$CONF"); then
    log "FATAL: $CONF has invalid allowed_ip syntax at line ${uapi_summary:-unknown}; refusing to start"
    exit 1
fi

allowed_ips=""
defcover_list=""
endpoints_v4=""
endpoints_v6=""
endpoints_other=""
pin_eps_v4=""
pin_eps_v6=""
pin_eps_nondef_v4=""
pin_eps_nondef_v6=""
exact_ep_conflict=""
full_v4=0
full_v6=0
s1=0
s2=0
s3=0
s4=0
pad=0

while IFS= read -r _ul; do
    [ -n "$_ul" ] || continue
    case "$_ul" in
        "allowed "*)
            _uv=${_ul#allowed }
            allowed_ips="${allowed_ips:+$allowed_ips }$_uv"
            ;;
        "defcover "*)
            _uv=${_ul#defcover }
            defcover_list="${defcover_list:+$defcover_list }$_uv"
            ;;
        "full_v4 "*) full_v4=${_ul#full_v4 } ;;
        "full_v6 "*) full_v6=${_ul#full_v6 } ;;
        "endpoint v4 "*)
            _uv=${_ul#endpoint v4 }
            endpoints_v4="${endpoints_v4:+$endpoints_v4 }$_uv"
            ;;
        "endpoint v6 "*)
            _uv=${_ul#endpoint v6 }
            endpoints_v6="${endpoints_v6:+$endpoints_v6 }$_uv"
            ;;
        "endpoint other "*)
            _uv=${_ul#endpoint other }
            endpoints_other="${endpoints_other:+$endpoints_other }$_uv"
            ;;
        "pin_ep v4 "*)
            _uv=${_ul#pin_ep v4 }
            pin_eps_v4="${pin_eps_v4:+$pin_eps_v4 }$_uv"
            ;;
        "pin_ep v6 "*)
            _uv=${_ul#pin_ep v6 }
            pin_eps_v6="${pin_eps_v6:+$pin_eps_v6 }$_uv"
            ;;
        "pin_ep_nondef v4 "*)
            _uv=${_ul#pin_ep_nondef v4 }
            pin_eps_nondef_v4="${pin_eps_nondef_v4:+$pin_eps_nondef_v4 }$_uv"
            ;;
        "pin_ep_nondef v6 "*)
            _uv=${_ul#pin_ep_nondef v6 }
            pin_eps_nondef_v6="${pin_eps_nondef_v6:+$pin_eps_nondef_v6 }$_uv"
            ;;
        "exact_ep_conflict "*)
            [ -n "$exact_ep_conflict" ] || exact_ep_conflict=${_ul#exact_ep_conflict }
            ;;
        "param s1 "*)  s1=$(dec_int "${_ul#param s1 }" 0) ;;
        "param s2 "*)  s2=$(dec_int "${_ul#param s2 }" 0) ;;
        "param s3 "*)  s3=$(dec_int "${_ul#param s3 }" 0) ;;
        "param s4 "*)  s4=$(dec_int "${_ul#param s4 }" 0) ;;
        "param pad "*) pad=$(dec_int "${_ul#param pad }" 0) ;;
    esac
done <<EOF
$uapi_summary
EOF

client_full_tunnel=0
if [ "$AWG_MODE" = client ] && { [ "$full_v4" = 1 ] || [ "$full_v6" = 1 ]; }; then
    client_full_tunnel=1
fi

# --- Fail-closed routing helpers (defined as soon as full-tunnel intent is known) ---

# Best-effort default flush used during fail-closed teardown on setup errors.
flush_default_routes_best_effort() {
    _fb_tries=0
    while [ "$_fb_tries" -lt 32 ]; do
        _fb_has=$(ip $1 route show default 2>/dev/null | awk '$1 == "default" { print 1; exit }')
        [ "$_fb_has" = 1 ] || break
        ip $1 route del default 2>/dev/null || break
        _fb_tries=$((_fb_tries + 1))
    done
}

# Flushes underlay defaults and installs `unreachable` guards for full-tunnel
# client families so a surviving sidecar namespace never falls back to underlay.
block_full_tunnel_defaults() {
    [ "${client_full_tunnel:-0}" = 1 ] || return 0
    if [ "$full_v4" = 1 ] || [ "$AWG_BLOCK_UNROUTED_FAMILY" = on ]; then
        flush_default_routes_best_effort ""
        ip route replace unreachable 0.0.0.0/0 2>/dev/null || true
    fi
    if ! ipv6_disabled_in_kernel; then
        if [ "$full_v6" = 1 ] || [ "$AWG_BLOCK_UNROUTED_FAMILY" = on ]; then
            flush_default_routes_best_effort "-6"
            ip -6 route replace unreachable ::/0 2>/dev/null || true
        fi
    fi
}

# Pre-daemon fail-closed guard for validation failures after full-tunnel intent
# is known: blocks underlay defaults unless $IFACE already exists (preserving
# any live tunnel or other daemon already owning $IFACE).
block_full_tunnel_defaults_if_safe() {
    [ "${client_full_tunnel:-0}" = 1 ] || return 0
    if ip link show "$IFACE" >/dev/null 2>&1; then
        return 0
    fi
    block_full_tunnel_defaults
}

# Fatal network/routing error handler: in client full-tunnel mode, ensure
# underlay default routes are flushed and blocked so a shared sidecar netns
# never fails open after an error, then stop and reap the daemon.
fail_setup() {
    _fs_rc=${2:-1}
    log "FATAL: $1"
    block_full_tunnel_defaults
    if [ -n "${daemon_pid:-}" ] && [ "$daemon_reaped" = 0 ]; then
        kill -TERM "$daemon_pid" 2>/dev/null
        wait "$daemon_pid" 2>/dev/null
        daemon_reaped=1
    fi
    exit "$_fs_rc"
}

fail_route() { fail_setup "$1"; }

if [ -n "$exact_ep_conflict" ]; then
    _ec_pfx=${exact_ep_conflict%% *}
    _ec_ep=${exact_ep_conflict#* }
    log "FATAL: allowed_ip $_ec_pfx matches active peer endpoint $_ec_ep (would loop outer UDP into $IFACE)"
    block_full_tunnel_defaults_if_safe
    exit 1
fi

if [ "$client_full_tunnel" = 1 ]; then
    if [ -n "$endpoints_other" ]; then
        _bad_ep=${endpoints_other%% *}
        log "FATAL: full-tunnel routing requires numeric peer endpoints (got $_bad_ep)"
        block_full_tunnel_defaults_if_safe
        exit 1
    fi
    if [ -z "$endpoints_v4" ] && [ -z "$endpoints_v6" ]; then
        log "FATAL: full-tunnel routing requires a numeric peer endpoint (got none)"
        block_full_tunnel_defaults_if_safe
        exit 1
    fi
fi

# Read underlay egress interfaces before routes are modified.
# Match `$1 == "default"` because BusyBox `ip route show default` prints all routes.
underlay_if=$(ip route show default 2>/dev/null | awk '$1 == "default" {for (i = 2; i < NF; i++) if ($i == "dev") { print $(i + 1); exit } }')
underlay6_if=$(ip -6 route show default 2>/dev/null | awk '$1 == "default" {for (i = 2; i < NF; i++) if ($i == "dev") { print $(i + 1); exit } }')
server_underlay6_if="${underlay6_if:-$underlay_if}"

# Helper: extract `dev <if>` from `ip [$1] route get $2` if available.
route_get_dev() {
    ip $1 route get "$2" 2>/dev/null | awk '
        NR == 1 {
            for (i = 2; i < NF; i++) if ($i == "dev") { print $(i + 1); exit }
        }
    '
}

# Select the tightest applicable underlay MTU (respecting underlay6_if for
# IPv6 endpoints or IPv6-only containers, and surviving endpoint pins on restart).
underlay=""
consider_underlay_if() {
    [ -n "${1:-}" ] || return 0
    _cu_m=$(cat "$SYS_CLASS_NET/$1/mtu" 2>/dev/null)
    case "$_cu_m" in ''|*[!0-9]*) return 0 ;; esac
    _cu_m=$(dec_int "$_cu_m" 0)
    [ "$_cu_m" -gt 0 ] || return 0
    if [ -z "$underlay" ] || [ "$_cu_m" -lt "$underlay" ]; then
        underlay=$_cu_m
    fi
}

set -f
for _ep in $endpoints_v4; do
    _dev=$(route_get_dev "" "$_ep")
    consider_underlay_if "${_dev:-${underlay_if:-$underlay6_if}}"
done
for _ep in $endpoints_v6; do
    case "$_ep" in
        *%*)
            _dev=$(resolve_zone_dev "${_ep#*\%}" 2>/dev/null) || _dev=""
            ;;
        *)
            _dev=$(route_get_dev "-6" "$_ep")
            ;;
    esac
    consider_underlay_if "${_dev:-${underlay6_if:-$underlay_if}}"
done
set +f
if [ -z "$underlay" ]; then
    consider_underlay_if "${underlay_if:-$underlay6_if}"
fi
: "${underlay:=1500}"

# Worst-case outer IP+UDP header size across active endpoints (28 if all IPv4,
# 48 if any IPv6 / non-numeric / none).
if [ -n "$endpoints_v4" ] && [ -z "$endpoints_v6" ] && [ -z "$endpoints_other" ]; then
    outer=28
else
    outer=48
fi

env_mtu="${WG_MTU:-}"
profile_line=$(awk 'NR == 1 { sub(/\r$/, ""); if (/^mtu=/) print; exit }' "$CONF")
late_line=$(late_mtu_line "$CONF")
if [ -n "$late_line" ]; then
    log "FATAL: $late_line is not the first line of $CONF; the daemon takes a"
    log "       mtu= line only there"
    block_full_tunnel_defaults_if_safe
    exit 1
fi
read -r WG_MTU verdict fit <<EOF
$(select_mtu "$env_mtu" "$profile_line" "$underlay" "$outer" "$s4" "$pad" "$tunnel_v6" "$s1" "$s2" "$s3")
EOF
case "$verdict" in
    bad-environment)
        log "FATAL: WG_MTU=$env_mtu is not an MTU: expected an integer from 68 to 65535"
        block_full_tunnel_defaults_if_safe
        exit 1
        ;;
    bad-profile)
        log "FATAL: $CONF starts with $profile_line, which is not an MTU:"
        log "       expected an integer from 68 to 65535"
        block_full_tunnel_defaults_if_safe
        exit 1
        ;;
esac
export WG_MTU
detail="underlay $underlay, outer headers $outer, s4 $s4, max content padding $pad"
log_mtu "$WG_MTU" "$verdict" "$fit" "$underlay" "$detail" "$tunnel_v6"

# Refuse to proceed if $IFACE already exists (stale link or another daemon).
# Do not flush/block routes here so an existing live tunnel is not disrupted.
if ip link show "$IFACE" >/dev/null 2>&1; then
    log "FATAL: $IFACE already exists before daemon start"
    exit 1
fi
phase1_started=1

# Extracts "<gw>|<dev>|<onlink>" from the first default route for family `$1`
# ("" or "-6"). Filters `$1 == "default"` because BusyBox `ip route show default`
# prints all routes.
default_route_nexthop() {
    ip $1 route show default 2>/dev/null | awk '
        $1 == "default" {
            gw = ""; dev = ""; ol = ""
            for (i = 2; i <= NF; i++) {
                if ($i == "via" && i < NF) gw = $(i + 1)
                else if ($i == "dev" && i < NF) dev = $(i + 1)
                else if ($i == "onlink") ol = "onlink"
            }
            if (gw != "" || dev != "") {
                print gw "|" dev "|" ol
                exit
            }
        }
    '
}

# True when `ip $1 route show` contains a route via `$2` dev `$3` marked `onlink`.
# Needed because `ip route get` omits the `onlink` flag in both iproute2 and BusyBox.
route_needs_onlink() {
    [ -n "$2" ] && [ -n "$3" ] || return 1
    ip $1 route show 2>/dev/null | awk -v want_gw="$2" -v want_dev="$3" '
        {
            g = ""; d = ""; ol = 0
            for (i = 1; i <= NF; i++) {
                if ($i == "via" && i < NF) g = $(i + 1)
                else if ($i == "dev" && i < NF) d = $(i + 1)
                else if ($i == "onlink") ol = 1
            }
            if (g == want_gw && d == want_dev && ol) { found = 1; exit }
        }
        END { exit !found }
    '
}

# Removes all existing regular default routes for family `$1` ("" or "-6"),
# regardless of metric, so higher-metric underlay defaults cannot remain as
# fallback routes while the tunnel is up or after $IFACE disappears.
flush_default_routes() {
    _fd_tries=0
    while [ "$_fd_tries" -lt 32 ]; do
        _fd_has=$(ip $1 route show default 2>/dev/null | awk '$1 == "default" { print 1; exit }')
        [ "$_fd_has" = 1 ] || break
        ip $1 route del default 2>/dev/null || break
        _fd_tries=$((_fd_tries + 1))
    done
    _fd_still=$(ip $1 route show default 2>/dev/null | awk '$1 == "default" { print 1; exit }')
    if [ "$_fd_still" = 1 ]; then
        fail_route "could not remove existing ${1:-IPv4} underlay default route"
    fi
}

# Resolves how to pin endpoint `$2` in family `$1` ("" or "-6"):
#   rc=2: already pinned to a non-$IFACE, non-lo underlay host route (restart)
#   rc=0: prints "<gw>|<dev>|<onlink>" to pin via underlay
#   rc=1: no valid underlay route exists
resolve_endpoint_nexthop() {
    _re_fam=$1 _re_ep=$2
    if [ "$_re_fam" = "-6" ]; then
        _re_host="$_re_ep/128"
    else
        _re_host="$_re_ep/32"
    fi
    _re_existing=$(ip $_re_fam route show exact "$_re_host" 2>/dev/null | awk -v ep="$_re_ep" -v pfx="$_re_host" -v tun="$IFACE" '
        ($1 == ep || $1 == pfx) {
            gw = ""; dev = ""; ol = ""
            for (i = 2; i <= NF; i++) {
                if ($i == "via" && i < NF) gw = $(i + 1)
                else if ($i == "dev" && i < NF) dev = $(i + 1)
                else if ($i == "onlink") ol = "onlink"
            }
            if ((gw != "" || dev != "") && dev != tun && dev != "lo") {
                print gw "|" dev "|" ol
                exit
            }
        }
    ')
    if [ -n "$_re_existing" ]; then
        printf '%s\n' "$_re_existing"
        return 2
    fi
    _re_get=$(ip $_re_fam route get "$_re_ep" 2>/dev/null)
    _re_rc=$?
    if [ "$_re_rc" -eq 0 ] && [ -n "$_re_get" ]; then
        _re_parsed=$(printf '%s\n' "$_re_get" | awk -v tun="$IFACE" '
            NR == 1 {
                if ($1 == "local" || $1 == "broadcast") exit 2
                if ($1 == "unreachable" || $1 == "blackhole" || $1 == "prohibit" || $1 == "throw") exit 3
                gw = ""; dev = ""; ol = ""
                for (i = 2; i <= NF; i++) {
                    if ($i == "via" && i < NF) gw = $(i + 1)
                    else if ($i == "dev" && i < NF) dev = $(i + 1)
                    else if ($i == "onlink") ol = "onlink"
                }
                if (dev == tun || dev == "lo") exit 2
                if (gw == "" && dev == "") exit 3
                print gw "|" dev "|" ol
                found = 1
                exit 0
            }
            END { if (!found) exit 3 }
        ')
        _re_prc=$?
        if [ "$_re_prc" -eq 0 ]; then
            IFS='|' read -r _re_gw _re_dev _re_ol <<EOF
$_re_parsed
EOF
            if [ -z "$_re_ol" ] && [ -n "$_re_gw" ] && [ -n "$_re_dev" ]; then
                if route_needs_onlink "$_re_fam" "$_re_gw" "$_re_dev"; then
                    _re_ol=onlink
                fi
            fi
            printf '%s|%s|%s\n' "$_re_gw" "$_re_dev" "$_re_ol"
            return 0
        elif [ "$_re_prc" -eq 2 ]; then
            return 1
        fi
    fi
    # Fallback when `ip route get` returned empty, failed, or hit a metric-0
    # `unreachable default` shadowing a higher-metric underlay default route.
    _re_def=$(default_route_nexthop "$_re_fam")
    [ -n "$_re_def" ] || return 1
    IFS='|' read -r _re_gw _re_dev _re_ol <<EOF
$_re_def
EOF
    if [ "$_re_dev" = "$IFACE" ] || [ "$_re_dev" = "lo" ]; then
        return 1
    fi
    printf '%s|%s|%s\n' "$_re_gw" "$_re_dev" "$_re_ol"
    return 0
}

pinned_v4_list=""
pinned_v6_list=""

list_contains() {
    case " $1 " in
        *" $2 "*) return 0 ;;
        *) return 1 ;;
    esac
}

# Pins endpoint `$2` (family `$1`: v4|v6) via its underlay route if not already pinned.
# For scoped IPv6 endpoints (`<addr>%<zone>`), resolves `<zone>` (interface name
# or numeric ifindex) and pins `<addr>/128 dev <dev>` directly.
pin_endpoint() {
    _pe_fam=$1 _pe_ep=$2 _pe_reason=$3
    case "$_pe_fam" in
        v4)
            list_contains "$pinned_v4_list" "$_pe_ep" && return 0
            _pe_ipfam="" _pe_host="$_pe_ep/32" _pe_label="IPv4"
            ;;
        v6)
            list_contains "$pinned_v6_list" "$_pe_ep" && return 0
            _pe_ipfam="-6" _pe_label="IPv6"
            case "$_pe_ep" in
                *%*)
                    _pe_addr=${_pe_ep%%\%*}
                    _pe_zone=${_pe_ep#*\%}
                    _pe_dev=$(resolve_zone_dev "$_pe_zone") || fail_route "unknown IPv6 endpoint scope zone '$_pe_zone' for endpoint $_pe_ep"
                    if [ "$_pe_dev" = "$IFACE" ] || [ "$_pe_dev" = "lo" ]; then
                        fail_route "IPv6 endpoint $_pe_ep scope zone resolves to disallowed device $_pe_dev"
                    fi
                    log "$_pe_reason: pinning scoped endpoint $_pe_addr dev $_pe_dev (zone $_pe_zone)"
                    ip -6 route replace "$_pe_addr/128" dev "$_pe_dev" || fail_route "could not pin scoped endpoint $_pe_ep dev $_pe_dev"
                    pinned_v6_list="${pinned_v6_list:+$pinned_v6_list }$_pe_ep"
                    return 0
                    ;;
            esac
            _pe_host="$_pe_ep/128"
            ;;
        *) return 1 ;;
    esac
    _pe_nh=$(resolve_endpoint_nexthop "$_pe_ipfam" "$_pe_ep")
    _pe_rc=$?
    if [ "$_pe_rc" -eq 2 ]; then
        IFS='|' read -r _pe_gw _pe_dev _pe_ol <<EOF
$_pe_nh
EOF
        log "$_pe_reason: endpoint $_pe_ep already pinned via underlay (${_pe_gw:+via $_pe_gw }${_pe_dev:+dev $_pe_dev}${_pe_ol:+ $_pe_ol})"
    elif [ "$_pe_rc" -eq 0 ]; then
        IFS='|' read -r _pe_gw _pe_dev _pe_ol <<EOF
$_pe_nh
EOF
        if [ -n "$_pe_gw" ] && [ -n "$_pe_dev" ] && [ -n "$_pe_ol" ]; then
            log "$_pe_reason: pinning endpoint $_pe_ep via $_pe_gw dev $_pe_dev onlink"
            ip $_pe_ipfam route replace "$_pe_host" via "$_pe_gw" dev "$_pe_dev" onlink || fail_route "could not pin endpoint $_pe_ep"
        elif [ -n "$_pe_gw" ] && [ -n "$_pe_dev" ]; then
            log "$_pe_reason: pinning endpoint $_pe_ep via $_pe_gw dev $_pe_dev"
            ip $_pe_ipfam route replace "$_pe_host" via "$_pe_gw" dev "$_pe_dev" || fail_route "could not pin endpoint $_pe_ep"
        elif [ -n "$_pe_gw" ]; then
            log "$_pe_reason: pinning endpoint $_pe_ep via $_pe_gw"
            ip $_pe_ipfam route replace "$_pe_host" via "$_pe_gw" || fail_route "could not pin endpoint $_pe_ep"
        elif [ -n "$_pe_dev" ]; then
            log "$_pe_reason: pinning endpoint $_pe_ep dev $_pe_dev"
            ip $_pe_ipfam route replace "$_pe_host" dev "$_pe_dev" || fail_route "could not pin endpoint $_pe_ep"
        else
            fail_route "no $_pe_label underlay route to pin endpoint $_pe_ep for $_pe_reason"
        fi
    else
        fail_route "no $_pe_label underlay route to pin endpoint $_pe_ep for $_pe_reason"
    fi
    case "$_pe_fam" in
        v4) pinned_v4_list="${pinned_v4_list:+$pinned_v4_list }$_pe_ep" ;;
        v6) pinned_v6_list="${pinned_v6_list:+$pinned_v6_list }$_pe_ep" ;;
    esac
}

# --- Phase 1 of routing (BEFORE daemon launch, TUN wait, NAT, MSS, and ip_forward):
# Pin covered/required peer endpoints and flush underlay defaults in client
# full-tunnel mode so neither early daemon failure, TUN wait timeouts, nor
# sidecar processes during startup can leak traffic to the underlay.
block_or_replace_v4=0
block_or_replace_v6=0
if [ "$client_full_tunnel" = 1 ]; then
    if [ "$full_v4" = 1 ] || [ "$AWG_BLOCK_UNROUTED_FAMILY" = on ]; then
        block_or_replace_v4=1
    fi
    if [ "$full_v6" = 1 ] || [ "$AWG_BLOCK_UNROUTED_FAMILY" = on ]; then
        if ipv6_disabled_in_kernel; then
            log "default ::/0: kernel IPv6 is disabled; no IPv6 underlay leak possible"
        else
            block_or_replace_v6=1
        fi
    fi
fi

abort_if_stopping
set -f
if [ "$AWG_MODE" = server ]; then
    _pin_list_v4=$pin_eps_nondef_v4
    _pin_list_v6=$pin_eps_nondef_v6
else
    _pin_list_v4=$pin_eps_v4
    _pin_list_v6=$pin_eps_v6
fi
if [ "$block_or_replace_v4" = 1 ]; then
    for _ep in $endpoints_v4; do
        pin_endpoint v4 "$_ep" "full-tunnel IPv4"
    done
fi
for _ep in $_pin_list_v4; do
    pin_endpoint v4 "$_ep" "endpoint-overlap IPv4"
done
if [ "$block_or_replace_v6" = 1 ]; then
    for _ep in $endpoints_v6; do
        pin_endpoint v6 "$_ep" "full-tunnel IPv6"
    done
fi
if ! ipv6_disabled_in_kernel; then
    for _ep in $_pin_list_v6; do
        pin_endpoint v6 "$_ep" "endpoint-overlap IPv6"
    done
fi
set +f

if [ "$block_or_replace_v4" = 1 ]; then
    flush_default_routes ""
fi
if [ "$block_or_replace_v6" = 1 ]; then
    flush_default_routes "-6"
fi

abort_if_stopping
log "mode: $AWG_MODE (nat: $AWG_NAT, block_unrouted_family: $AWG_BLOCK_UNROUTED_FAMILY)"
log "starting: $BIN -f $IFACE --config $CONF (LOG_LEVEL=$LOG_LEVEL)"
LOG_LEVEL="$LOG_LEVEL" "$BIN" -f "$IFACE" --config "$CONF" &
daemon_pid=$!
log "daemon pid=$daemon_pid"
abort_if_stopping

# Wait for $IFACE while monitoring daemon liveness and stop signals.
tun_wait_ticks="${AWG_TUN_WAIT_TICKS:-100}"
case "$tun_wait_ticks" in
    ''|*[!0-9]*) tun_wait_ticks=100 ;;
    *)
        tun_wait_ticks=$(dec_int "$tun_wait_ticks" 100)
        [ "$tun_wait_ticks" -ge 1 ] || tun_wait_ticks=100
        ;;
esac
i=0
while ! ip link show "$IFACE" >/dev/null 2>&1; do
    abort_if_stopping
    if ! kill -0 "$daemon_pid" 2>/dev/null; then
        wait "$daemon_pid" 2>/dev/null
        daemon_rc=$?
        daemon_reaped=1
        if [ "$daemon_rc" -ne 0 ] || ! ip link show "$IFACE" >/dev/null 2>&1; then
            _early_rc=$daemon_rc
            [ "$_early_rc" -ne 0 ] || _early_rc=1
            fail_setup "daemon exited with status $daemon_rc before $IFACE appeared" "$_early_rc"
        fi
        break
    fi
    i=$((i + 1))
    if [ "$i" -ge "$tun_wait_ticks" ]; then
        fail_setup "$IFACE did not appear (timed out after ${tun_wait_ticks}x0.1s)" 1
    fi
    sleep 0.1
done
log "$IFACE is present"

# The daemon reads `--config` before creating $IFACE; remove converted secrets now.
cleanup_runtime_secrets

# Read actual tunnel MTU before configuring IPv6 addresses or routes (Linux
# disables IPv6 on interfaces whose MTU is below 1280).
tun_mtu=$(cat "$SYS_CLASS_NET/$IFACE/mtu" 2>/dev/null)
case "$tun_mtu" in
    ''|*[!0-9]*)
        tun_mtu=$(ip -o link show "$IFACE" 2>/dev/null | awk '{ for (i = 1; i < NF; i++) if ($i == "mtu") { print $(i + 1); exit } }')
        ;;
esac
case "$tun_mtu" in
    ''|*[!0-9]*) tun_mtu=$WG_MTU ;;
    *) tun_mtu=$(dec_int "$tun_mtu" "$WG_MTU") ;;
esac

abort_if_stopping
if ! _up_err=$(ip link set "$IFACE" up 2>&1); then
    fail_setup "could not set $IFACE up: $_up_err"
fi
[ -z "$_up_err" ] || log "$_up_err"
ip -o link show "$IFACE"
ip -o addr show "$IFACE"

set -f
for a in $addrs; do
    [ -n "$a" ] || continue
    if is_ipv6 "$a" && ipv6_disabled_on_iface; then
        if ipv6_disabled_in_kernel; then
            log "WARN: skipping IPv6 address $a: kernel IPv6 is disabled"
        elif [ "$tun_mtu" -lt 1280 ]; then
            log "WARN: skipping IPv6 address $a: $IFACE MTU ($tun_mtu) is below IPv6 minimum 1280"
        else
            log "WARN: skipping IPv6 address $a: IPv6 is disabled on $IFACE"
        fi
        continue
    fi
    log "addr: $a dev $IFACE"
    if _addr_err=$(ip addr add "$a" dev "$IFACE" 2>&1); then
        [ -z "$_addr_err" ] || log "$_addr_err"
    else
        case "$_addr_err" in
            *"File exists"*|*"Address already assigned"*|*"address already assigned"*)
                log "addr: $a already present on $IFACE"
                ;;
            *)
                set +f
                fail_setup "could not add addr $a on $IFACE: $_addr_err"
                ;;
        esac
    fi
done
set +f
ip -o addr show "$IFACE"

have_v4=0
if ip -4 addr show dev "$IFACE" scope global 2>/dev/null | grep -q "inet "; then
    have_v4=1
fi
have_v6=0
if ! ipv6_disabled_on_iface && ip -6 addr show dev "$IFACE" scope global 2>/dev/null | grep -q "inet6"; then
    have_v6=1
fi
log "tunnel IPv4: $([ "$have_v4" = 1 ] && echo "address present" || echo "no IPv4 address in this profile")"
log "tunnel IPv6: $([ "$have_v6" = 1 ] && echo "address present" || echo "no global address in this profile")"

# --- Firewall: probe -t nat and -t mangle independently ---
probe_ipt_table() {
    # $1=table, $2=chain, $3=primary, $4=fallback
    if command -v "$3" >/dev/null 2>&1 && "$3" -t "$1" -L "$2" >/dev/null 2>&1; then
        echo "$3"
    elif command -v "$4" >/dev/null 2>&1 && "$4" -t "$1" -L "$2" >/dev/null 2>&1; then
        echo "$4"
    fi
}

nat_tool=""
nat6_tool=""
if [ "$AWG_NAT" != off ]; then
    nat_tool=$(probe_ipt_table nat POSTROUTING iptables-legacy iptables)
    if [ "$have_v6" = 1 ]; then
        nat6_tool=$(probe_ipt_table nat POSTROUTING ip6tables-legacy ip6tables)
    fi
fi
mangle_tool=$(probe_ipt_table mangle FORWARD iptables-legacy iptables)
mangle6_tool=""
if [ "$have_v6" = 1 ]; then
    mangle6_tool=$(probe_ipt_table mangle FORWARD ip6tables-legacy ip6tables)
fi

nat_fail_or_warn() {
    if [ "$AWG_NAT" = on ]; then
        fail_setup "$1 (AWG_NAT=on)"
    else
        log "WARN: $1"
    fi
}

# Prunes stale client POSTROUTING NAT rules on `-o "$IFACE"`.
# `$3` is keep_kind ("snat" or "masq"), `$4` is keep_src (only for "snat").
prune_stale_client_nat() {
    _pcn_tool=$1 _pcn_label=$2 _pcn_keep_kind=$3 _pcn_keep_src=${4:-}
    "$_pcn_tool" -t nat -S POSTROUTING 2>/dev/null | while IFS= read -r _pcn_spec; do
        case "$_pcn_spec" in
            "-A POSTROUTING -o $IFACE "*" -j SNAT --to-source "*|"-A POSTROUTING -o $IFACE -j SNAT --to-source "*)
                _pcn_src=${_pcn_spec##*--to-source }
                _pcn_src=${_pcn_src%% *}
                if [ "$_pcn_keep_kind" = snat ] && [ "$_pcn_src" = "$_pcn_keep_src" ]; then
                    continue
                fi
                if ipt_delete_spec "$_pcn_tool" nat "$_pcn_spec"; then
                    log "$_pcn_label: dropped stale SNAT rule to $_pcn_src on $IFACE ($_pcn_tool)"
                else
                    log "WARN: $_pcn_tool could not drop stale SNAT rule to $_pcn_src on $IFACE"
                fi
                ;;
            "-A POSTROUTING -o $IFACE "*" -j MASQUERADE"|"-A POSTROUTING -o $IFACE -j MASQUERADE")
                if [ "$_pcn_keep_kind" = masq ]; then
                    continue
                fi
                if ipt_delete_spec "$_pcn_tool" nat "$_pcn_spec"; then
                    log "$_pcn_label: dropped stale MASQUERADE rule on $IFACE ($_pcn_tool)"
                else
                    log "WARN: $_pcn_tool could not drop stale MASQUERADE rule on $IFACE"
                fi
                ;;
        esac
    done
}

configure_client_nat() {
    snat_src=""
    snat6_src=""
    set -f
    for a in $addrs; do
        [ -n "$a" ] || continue
        if is_ipv6 "$a"; then
            [ -n "$snat6_src" ] || snat6_src=${a%%/*}
        else
            [ -n "$snat_src" ] || snat_src=${a%%/*}
        fi
    done
    set +f

    if [ "$have_v4" = 1 ] || [ "$have_v6" = 0 ]; then
        if [ -n "$nat_tool" ]; then
            if [ -n "$snat_src" ]; then
                if "$nat_tool" -t nat -C POSTROUTING -o "$IFACE" -j SNAT --to-source "$snat_src" 2>/dev/null; then
                    prune_stale_client_nat "$nat_tool" nat snat "$snat_src"
                    log "nat: SNAT to $snat_src on $IFACE already present ($nat_tool)"
                elif "$nat_tool" -t nat -A POSTROUTING -o "$IFACE" -j SNAT --to-source "$snat_src" 2>/dev/null; then
                    prune_stale_client_nat "$nat_tool" nat snat "$snat_src"
                    log "nat: SNAT to $snat_src on $IFACE enabled ($nat_tool)"
                elif "$nat_tool" -t nat -C POSTROUTING -o "$IFACE" -j MASQUERADE 2>/dev/null; then
                    prune_stale_client_nat "$nat_tool" nat masq ""
                    log "nat: masquerade on $IFACE already present ($nat_tool; SNAT was refused)"
                elif "$nat_tool" -t nat -A POSTROUTING -o "$IFACE" -j MASQUERADE 2>/dev/null; then
                    prune_stale_client_nat "$nat_tool" nat masq ""
                    log "nat: masquerade on $IFACE enabled ($nat_tool; SNAT was refused)"
                else
                    nat_fail_or_warn "$nat_tool could not add a source-NAT rule on $IFACE"
                fi
            else
                if "$nat_tool" -t nat -C POSTROUTING -o "$IFACE" -j MASQUERADE 2>/dev/null; then
                    prune_stale_client_nat "$nat_tool" nat masq ""
                    log "nat: MASQUERADE on $IFACE already present ($nat_tool)"
                elif "$nat_tool" -t nat -A POSTROUTING -o "$IFACE" -j MASQUERADE 2>/dev/null; then
                    prune_stale_client_nat "$nat_tool" nat masq ""
                    log "nat: MASQUERADE on $IFACE enabled ($nat_tool)"
                else
                    nat_fail_or_warn "$nat_tool could not add a source-NAT rule on $IFACE"
                fi
            fi
        else
            nat_fail_or_warn "no usable iptables (nft/legacy) here; forwarded traffic keeps its LAN source"
        fi
    fi

    if [ "$have_v6" = 1 ]; then
        if [ -n "$nat6_tool" ]; then
            if "$nat6_tool" -t nat -C POSTROUTING -o "$IFACE" -j MASQUERADE 2>/dev/null; then
                prune_stale_client_nat "$nat6_tool" nat6 masq ""
                log "nat6: masquerade on $IFACE already present ($nat6_tool)"
            elif "$nat6_tool" -t nat -A POSTROUTING -o "$IFACE" -j MASQUERADE 2>/dev/null; then
                prune_stale_client_nat "$nat6_tool" nat6 masq ""
                log "nat6: masquerade on $IFACE enabled ($nat6_tool)"
            elif [ -n "$snat6_src" ]; then
                if "$nat6_tool" -t nat -C POSTROUTING -o "$IFACE" -j SNAT --to-source "$snat6_src" 2>/dev/null; then
                    prune_stale_client_nat "$nat6_tool" nat6 snat "$snat6_src"
                    log "nat6: SNAT to $snat6_src on $IFACE already present ($nat6_tool; masquerade was refused)"
                elif "$nat6_tool" -t nat -A POSTROUTING -o "$IFACE" -j SNAT --to-source "$snat6_src" 2>/dev/null; then
                    prune_stale_client_nat "$nat6_tool" nat6 snat "$snat6_src"
                    log "nat6: SNAT to $snat6_src on $IFACE enabled ($nat6_tool; masquerade was refused)"
                else
                    nat_fail_or_warn "$nat6_tool could not add masquerade or SNAT rule on $IFACE"
                fi
            else
                nat_fail_or_warn "$nat6_tool could not add masquerade rule on $IFACE"
            fi
        else
            nat_fail_or_warn "no usable ip6tables; forwarded IPv6 keeps its LAN source"
        fi
    fi
}

configure_server_nat() {
    if [ "$have_v4" = 1 ] || [ "$have_v6" = 0 ]; then
        if [ -z "$underlay_if" ]; then
            nat_fail_or_warn "nat: no default egress interface found; skipping outbound MASQUERADE"
        elif [ -n "$nat_tool" ]; then
            if "$nat_tool" -t nat -C POSTROUTING -o "$underlay_if" -j MASQUERADE 2>/dev/null; then
                log "nat: masquerade on egress $underlay_if already present ($nat_tool)"
            elif "$nat_tool" -t nat -A POSTROUTING -o "$underlay_if" -j MASQUERADE 2>/dev/null; then
                log "nat: masquerade on egress $underlay_if enabled ($nat_tool)"
            else
                nat_fail_or_warn "$nat_tool could not add masquerade rule on $underlay_if"
            fi
        else
            nat_fail_or_warn "no usable iptables (nft/legacy) here; VPN client traffic keeps its tunnel source"
        fi
    fi
    if [ "$have_v6" = 1 ]; then
        if [ -z "$server_underlay6_if" ]; then
            nat_fail_or_warn "nat6: no IPv6 egress interface found; skipping outbound MASQUERADE"
        elif [ -n "$nat6_tool" ]; then
            if "$nat6_tool" -t nat -C POSTROUTING -o "$server_underlay6_if" -j MASQUERADE 2>/dev/null; then
                log "nat6: masquerade on egress $server_underlay6_if already present ($nat6_tool)"
            elif "$nat6_tool" -t nat -A POSTROUTING -o "$server_underlay6_if" -j MASQUERADE 2>/dev/null; then
                log "nat6: masquerade on egress $server_underlay6_if enabled ($nat6_tool)"
            else
                nat_fail_or_warn "$nat6_tool could not add masquerade rule on $server_underlay6_if"
            fi
        else
            nat_fail_or_warn "no usable ip6tables; forwarded IPv6 keeps its tunnel source"
        fi
    fi
}

abort_if_stopping
if [ "$AWG_NAT" = off ]; then
    log "nat: disabled (AWG_NAT=off)"
elif [ "$AWG_MODE" = server ]; then
    configure_server_nat
else
    configure_client_nat
fi

# Clamp TCP MSS in both directions on $IFACE using independently probed mangle tools.
if [ -n "$mangle_tool" ]; then
    clamp_mss "$mangle_tool" ipv4 40
    clamp_mss_in "$mangle_tool" ipv4 40
else
    log "WARN: no usable iptables mangle table; IPv4 TCP MSS will not be clamped on $IFACE"
fi
if [ "$have_v6" = 1 ]; then
    if [ -n "$mangle6_tool" ]; then
        clamp_mss "$mangle6_tool" ipv6 60
        clamp_mss_in "$mangle6_tool" ipv6 60
    else
        log "WARN: no usable ip6tables mangle table; IPv6 TCP MSS will not be clamped on $IFACE"
    fi
fi

# --- Phase 2 of routing: install tunnel routes and unreachable blocks ---
abort_if_stopping
installed_default=0
has_lit_v4_def=0
has_lit_v6_def=0
list_contains "$allowed_ips" "0.0.0.0/0" && has_lit_v4_def=1
list_contains "$allowed_ips" "::/0" && has_lit_v6_def=1

if [ "$client_full_tunnel" = 1 ]; then
    # IPv4 full-tunnel or unrouted complementary block
    if [ "$full_v4" = 1 ]; then
        if [ "$have_v4" = 1 ]; then
            if [ "$has_lit_v4_def" = 1 ]; then
                log "route: 0.0.0.0/0 dev $IFACE"
                ip route replace 0.0.0.0/0 dev "$IFACE" || fail_route "could not install route 0.0.0.0/0 dev $IFACE"
            else
                # Split-default full-tunnel: keep unreachable 0.0.0.0/0 beneath /1 splits
                # so tunnel disappearance leaves the namespace fail-closed.
                ip route replace unreachable 0.0.0.0/0 || fail_route "could not install fail-closed IPv4 guard (unreachable 0.0.0.0/0)"
            fi
            installed_default=1
        else
            log "WARN: IPv4 full-tunnel requested but $IFACE has no IPv4 address; blocking IPv4 default (unreachable) to prevent underlay fallback"
            ip route replace unreachable 0.0.0.0/0 || fail_route "could not block IPv4 default route (unreachable 0.0.0.0/0)"
        fi
    elif [ "$block_or_replace_v4" = 1 ]; then
        log "full-tunnel: blocking unrouted IPv4 default (unreachable 0.0.0.0/0; set AWG_BLOCK_UNROUTED_FAMILY=off to allow IPv4 underlay)"
        ip route replace unreachable 0.0.0.0/0 || fail_route "could not block unrouted IPv4 default route (unreachable 0.0.0.0/0)"
    else
        log "WARN: full-tunnel IPv6 requested without IPv4; leaving IPv4 underlay open (AWG_BLOCK_UNROUTED_FAMILY=off)"
    fi

    # IPv6 full-tunnel or unrouted complementary block
    if [ "$full_v6" = 1 ]; then
        if ! ipv6_disabled_in_kernel; then
            if [ "$have_v6" = 1 ]; then
                if [ "$has_lit_v6_def" = 1 ]; then
                    log "route: ::/0 dev $IFACE"
                    ip -6 route replace ::/0 dev "$IFACE" || fail_route "could not install route ::/0 dev $IFACE"
                else
                    ip -6 route replace unreachable ::/0 || fail_route "could not install fail-closed IPv6 guard (unreachable ::/0)"
                fi
                installed_default=1
            else
                log "WARN: IPv6 full-tunnel requested but $IFACE has no global IPv6 address; blocking IPv6 default (unreachable) to prevent underlay fallback"
                ip -6 route replace unreachable ::/0 || fail_route "could not block IPv6 default route (unreachable ::/0)"
            fi
        fi
    elif [ "$block_or_replace_v6" = 1 ]; then
        log "full-tunnel: blocking unrouted IPv6 default (unreachable ::/0; set AWG_BLOCK_UNROUTED_FAMILY=off to allow IPv6 underlay)"
        ip -6 route replace unreachable ::/0 || fail_route "could not block unrouted IPv6 default route (unreachable ::/0)"
    elif [ "$AWG_BLOCK_UNROUTED_FAMILY" = off ]; then
        log "WARN: full-tunnel IPv4 requested without IPv6; leaving IPv6 underlay open (AWG_BLOCK_UNROUTED_FAMILY=off)"
    fi
fi

# Install remaining active allowed_ip routes.
set -f
for prefix in $allowed_ips; do
    [ -n "$prefix" ] || continue
    case "$prefix" in
        -*) continue ;;
        0.0.0.0/0|::/0)
            if [ "$AWG_MODE" = server ]; then
                log "WARN: server mode ignoring default allowed_ip $prefix (would break underlay)"
            fi
            continue
            ;;
    esac
    if list_contains "$defcover_list" "$prefix"; then
        if [ "$AWG_MODE" = server ]; then
            log "WARN: server mode ignoring default-covering allowed_ip $prefix (would break underlay)"
            continue
        fi
        if is_ipv6 "$prefix"; then
            if ipv6_disabled_in_kernel || [ "$have_v6" != 1 ]; then
                continue
            fi
        else
            if [ "$have_v4" != 1 ]; then
                continue
            fi
        fi
    fi
    if is_ipv6 "$prefix"; then
        if ipv6_disabled_on_iface; then
            if ipv6_disabled_in_kernel; then
                log "WARN: skipping IPv6 route $prefix: kernel IPv6 is disabled"
            elif [ "$tun_mtu" -lt 1280 ]; then
                log "WARN: skipping IPv6 route $prefix: $IFACE MTU ($tun_mtu) is below IPv6 minimum 1280"
            else
                log "WARN: skipping IPv6 route $prefix: IPv6 is disabled on $IFACE"
            fi
            continue
        fi
        log "route: $prefix dev $IFACE"
        ip -6 route replace "$prefix" dev "$IFACE" || fail_route "could not install route $prefix dev $IFACE"
    else
        log "route: $prefix dev $IFACE"
        ip route replace "$prefix" dev "$IFACE" || fail_route "could not install route $prefix dev $IFACE"
    fi
done
set +f

if [ "$client_full_tunnel" = 1 ] && [ "$installed_default" = 0 ]; then
    fail_route "full-tunnel default route(s) requested, but $IFACE has no matching tunnel address family"
fi

# --- Enable forwarding ONLY AFTER endpoints, default flush, NAT, MSS, and routes are in place ---
abort_if_stopping
if [ "$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)" = 1 ]; then
    log "ip_forward already enabled (1)"
elif { echo 1 > /proc/sys/net/ipv4/ip_forward; } 2>/dev/null; then
    log "ip_forward enabled ($(cat /proc/sys/net/ipv4/ip_forward))"
else
    log "WARN: could not set net.ipv4.ip_forward (read-only /proc/sys? Pass --sysctl net.ipv4.ip_forward=1)"
fi

if [ "$have_v6" = 1 ] && ! ipv6_disabled_in_kernel; then
    if [ "$(cat "$PROC_SYS_IPV6/conf/all/forwarding" 2>/dev/null)" = 1 ]; then
        log "ipv6 forwarding already enabled (1)"
    elif { echo 1 > "$PROC_SYS_IPV6/conf/all/forwarding"; } 2>/dev/null; then
        log "ipv6 forwarding enabled ($(cat "$PROC_SYS_IPV6/conf/all/forwarding"))"
    else
        log "WARN: could not set net.ipv6.conf.all.forwarding (read-only /proc/sys? Pass --sysctl net.ipv6.conf.all.forwarding=1)"
    fi
fi

log "state after setup:"
ip route show
if ! ipv6_disabled_in_kernel; then
    ip -6 route show 2>/dev/null
fi

log "setup complete; waiting on daemon pid=$daemon_pid"
wait_daemon
log "daemon exited rc=$daemon_rc"
exit "$daemon_rc"
