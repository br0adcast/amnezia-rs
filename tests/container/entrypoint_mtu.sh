#!/bin/sh
# The MTU choice and the TCP MSS rules of docker/entrypoint.sh, on the
# cases that matter. Loads the entrypoint's functions only
# (AWG_ENTRYPOINT_FUNCTIONS_ONLY) and runs under any POSIX shell:
# `sh tests/container/entrypoint_mtu.sh`. tests/container/entrypoint_flow.sh
# runs the rest of the script.
set -u
here=$(cd "$(dirname "$0")" && pwd)
AWG_ENTRYPOINT_FUNCTIONS_ONLY=1
. "$here/../../docker/entrypoint.sh"

failed=0
check() { # label, expected, actual
    if [ "$2" = "$3" ]; then
        echo "ok   $1"
    else
        echo "FAIL $1: expected '$2', got '$3'"
        failed=1
    fi
}
check_has() { # label, needle, text
    case "$3" in
        *"$2"*) echo "ok   $1" ;;
        *) echo "FAIL $1: '$2' not in '$3'"; failed=1 ;;
    esac
}
check_lacks() { # label, needle, text
    case "$3" in
        *"$2"*) echo "FAIL $1: '$2' in '$3'"; failed=1 ;;
        *) echo "ok   $1" ;;
    esac
}

check "host of host:port" 198.51.100.7 "$(endpoint_host 198.51.100.7:51820)"
check "host of [v6]:port" 2001:db8::1 "$(endpoint_host '[2001:db8::1]:51820')"
check "outer headers, IPv4" 28 "$(outer_headers 198.51.100.7)"
check "outer headers, IPv6" 48 "$(outer_headers 2001:db8::1)"
check "outer headers, a name" 48 "$(outer_headers vpn.example.com)"
check "outer headers, no endpoint" 48 "$(outer_headers '')"

# --- the formula: MTU, verdict, what fits ---

# No obfuscation overhead: 1440 would fit, the Amnezia apps' 1280 is taken.
check "plain" "1280 fits 1440" "$(derive_mtu 1500 28 0 0 0)"
# The router's profile, s4 = 12 and padding up to 100: 1500 - 28 - 16 - 16 -
# 12 - 100 = 1328 fits a 1500 underlay, but its datagrams (up to 1500) do not
# fit a 1476 path further out, and 1280 (up to 1452) does.
check "router profile" "1280 fits 1328" "$(derive_mtu 1500 28 12 100 0)"
# s4 = 32 and padding up to 64: 1344, and 20 bytes less to an IPv6 endpoint.
check "moderate, IPv4 endpoint" "1280 fits 1344" "$(derive_mtu 1500 28 32 64 0)"
check "moderate, IPv6 endpoint" "1280 fits 1324" "$(derive_mtu 1500 48 32 64 0)"
# Exactly 1280 still fits a tunnel that carries IPv6.
check "exactly 1280" "1280 fits 1280" "$(derive_mtu 1388 28 16 32 1)"
# s4 = 128 and padding up to 200 (heavy profile) derive 1112: an
# IPv4-only tunnel takes it ...
check "heavy, IPv4-only tunnel" "1112 ipv4-only 1112" "$(derive_mtu 1500 28 128 200 0)"
# ... one that carries IPv6 cannot go below 1280, and is warned about.
check "heavy, IPv6 in the tunnel" "1280 too-big 1112" "$(derive_mtu 1500 28 128 200 1)"
# A small underlay under heavy padding: the IPv4 minimum, warned about.
check "tiny underlay" "576 floor 492" "$(derive_mtu 900 48 128 200 0)"
# Issue #8: When S1+148, S2+92, or S3+64 sits near underlay - outer and
# random_trailers is off, handshake_sized_padding adds +16..+48 bytes; fit
# must tighten so advertised fitting packets never fragment.
check "boundary S1 collision tightens fit" "1280 fits 1439" "$(derive_mtu 1500 28 0 0 0 1324 0 0 false)"
check "boundary S1 collision tightens fit even with random_trailers=true" "1280 fits 1439" "$(derive_mtu 1500 28 0 0 0 1324 0 0 true)"
check "stacked S1+S2 boundary collision tightens fit" "1280 fits 1423" "$(derive_mtu 1500 28 0 0 0 1308 1380 0 false)"
check "normal small S1/S2/S3 does not reduce fit" "1280 fits 1440" "$(derive_mtu 1500 28 0 0 0 15 25 18 false)"

# --- precedence: WG_MTU, then the profile's mtu= line, then the formula ---

# select_mtu takes WG_MTU, the config's `mtu=` first line, then derive_mtu's
# inputs; `pick` fills those in for the router's profile. The third field is
# what fits, whoever chose the MTU.
pick() { select_mtu "$1" "$2" 1500 28 12 100 0; }
check "WG_MTU wins" "1400 environment 1328" "$(pick 1400 mtu=1300)"
check "profile over the formula" "1300 profile 1328" "$(pick '' mtu=1300)"
# A desktop export's MTU is honoured, though it does not fit (see the log).
check "desktop export" "1376 profile 1328" "$(pick '' mtu=1376)"
check "neither: the formula" "1280 fits 1328" "$(pick '' '')"
# The formula below 1280 is still the formula's.
check "neither, heavy profile" "1112 ipv4-only 1112" "$(select_mtu '' '' 1500 28 128 200 0)"
check "neither, heavy, IPv6" "1280 too-big 1112" "$(select_mtu '' '' 1500 28 128 200 1)"
# The accepted range is the daemon's (config.rs MIN_MTU..=MAX_MTU), leading
# zeros dropped.
check "WG_MTU 68" "68 environment 1328" "$(pick 68 '')"
check "WG_MTU 65535" "65535 environment 1328" "$(pick 65535 '')"
check "WG_MTU leading zeros" "1280 environment 1328" "$(pick 01280 '')"
check "profile leading zeros" "1240 profile 1328" "$(pick '' mtu=001240)"

# --- invalid values stop the container, as they stop the daemon ---

for bad in abc 0 00 67 65536 99999999999999999999 -1 +1400 1e3 ' 1400' '1400 ' 14.0; do
    check "WG_MTU '$bad'" "- bad-environment" "$(pick "$bad" '')"
    check "mtu=$bad" "- bad-profile" "$(pick '' "mtu=$bad")"
done
check "empty mtu=" "- bad-profile" "$(pick '' mtu=)"
# The daemon refuses the file whatever WG_MTU says, so the entrypoint does too.
check "bad profile under WG_MTU" "- bad-profile" "$(pick 1400 mtu=abc)"

# --- a mtu= line anywhere but first, which the daemon refuses ---

conf=$(mktemp) || exit 1
printf 'private_key=x\nmtu=1400\n' > "$conf"
check "late mtu= line" "mtu=1400" "$(late_mtu_line "$conf")"
printf 'mtu=1400\nprivate_key=x\nmtu=1300\nmtu=1200\n' > "$conf"
check "a second mtu= line" "mtu=1300" "$(late_mtu_line "$conf")"
printf 'mtu=1400\nprivate_key=x\n' > "$conf"
check "a first-line mtu= is not late" "" "$(late_mtu_line "$conf")"
printf 'private_key=x\nendpoint=192.0.2.1:51820\n' > "$conf"
check "no mtu= line" "" "$(late_mtu_line "$conf")"
rm -f "$conf"

# --- what the log says ---

# log_mtu takes the MTU, its verdict, what fits, the underlay, derive_mtu's
# inputs, and whether the tunnel carries IPv6.
detail="underlay 1500, outer headers 28, s4 12, max content padding 100"
out=$(log_mtu 1280 fits 1328 1500 "$detail" 0)
check_has "fits names the default" "mtu: 1280, the Amnezia apps' default" "$out"
check_has "fits keeps the detail" "1328 ($detail)" "$out"
check "from the environment" "[entrypoint] mtu: 1300 from the environment" \
    "$(log_mtu 1300 environment 1328 1500 "$detail" 0)"
check "from the profile" "[entrypoint] mtu: 1300 from the profile" \
    "$(log_mtu 1300 profile 1328 1500 "$detail" 0)"
check_lacks "explicit, just fits" "WARN" "$(log_mtu 1328 profile 1328 1500 "$detail" 0)"
# A desktop export's 1376 under the router's padding: datagrams of up to
# 1376 + 1500 - 1328 = 1548 bytes.
out=$(log_mtu 1376 profile 1328 1500 "$detail" 0)
check_has "desktop MTU warned" \
    "WARN: mtu: 1376 from the profile, but full datagrams then reach 1548 bytes" "$out"
check_has "desktop MTU, where" "the underlay's 1500, and are fragmented on the way" "$out"
check_has "desktop MTU, what is safe" "1280, the Amnezia apps' default, fits" "$out"
check_has "desktop MTU, how" "drop the profile's mtu= line, or set WG_MTU" "$out"
out=$(log_mtu 1420 environment 1328 1500 "$detail" 0)
check_has "WG_MTU too big warned" \
    "WARN: mtu: 1420 from the environment, but full datagrams then reach 1592 bytes" "$out"
check_has "WG_MTU too big, how" "lower WG_MTU" "$out"
# When even 1280 does not fit, the warning names what does.
check_has "explicit, heavy profile" "at most 1112 fits" \
    "$(log_mtu 1200 profile 1112 1500 "$detail" 0)"
# A tunnel that carries IPv6 cannot run below 1280, whoever asked for it.
check_has "IPv6 below 1280 warned" "WARN: mtu: 1240 is below the 1280" \
    "$(log_mtu 1240 profile 1328 1500 "$detail" 1)"
check_has "IPv6 below 1280, environment" "WARN: mtu: 1200 is below the 1280" \
    "$(log_mtu 1200 environment 1328 1500 "$detail" 1)"
check_lacks "IPv4-only below 1280 not warned" "WARN" \
    "$(log_mtu 1240 profile 1328 1500 "$detail" 0)"
check_lacks "IPv6 at 1280 not warned" "WARN" \
    "$(log_mtu 1280 environment 1328 1500 "$detail" 1)"
check_has "too-big warned" "WARN: mtu: 1280 for the tunnel's IPv6" \
    "$(log_mtu 1280 too-big 1112 1500 "$detail" 1)"

# --- TCP MSS of SYNs arriving from the tunnel ---

# A stand-in for iptables: prints each call on fd 3; `-S` lists fake_rules,
# `-C` finds the rule when fake_has_rule is 1, `-A` succeeds unless
# fake_refuse is 1, and `-D` succeeds.
fake_has_rule=0
fake_refuse=0
fake_rules=""
fake_ipt() {
    echo "call: $*" >&3
    case "$3" in
        -S) [ -z "$fake_rules" ] || printf '%s\n' "$fake_rules" ;;
        -C) [ "$fake_has_rule" = 1 ] ;;
        -A) [ "$fake_refuse" != 1 ] ;;
        -D) return 0 ;;
        *) return 1 ;;
    esac
}
tun_mtu=1280
rule="FORWARD -i awg0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss"

out=$(clamp_mss_in fake_ipt ipv4 40 3>&1)
check "mss in, ipv4, added" "call: -t mangle -S FORWARD
call: -t mangle -C $rule 1240
call: -t mangle -A $rule 1240
[entrypoint] mss ipv4: set to 1240 on SYNs from awg0 (fake_ipt)" "$out"

fake_has_rule=1
out=$(clamp_mss_in fake_ipt ipv6 60 3>&1)
check "mss in, ipv6, already present" "call: -t mangle -S FORWARD
call: -t mangle -C $rule 1220
[entrypoint] mss ipv6: fixed rule for 1220 on SYNs from awg0 already present (fake_ipt)" "$out"

# An earlier start in the same namespace, with other MTUs, left rules that
# would win (`--set-mss` never raises an MSS). They go and the current one
# stays; other interfaces and the other direction are left alone.
listed="FORWARD -i awg0 -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss"
fake_rules="-P FORWARD ACCEPT
-A FORWARD -o awg0 -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
-A $listed 1360
-A FORWARD -i awg01 -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1000
-A $listed 1240
-A $listed 1072"
out=$(clamp_mss_in fake_ipt ipv4 40 3>&1)
check "mss in, stale rules dropped" "call: -t mangle -S FORWARD
call: -t mangle -D $listed 1360
[entrypoint] mss ipv4: dropped the rule for 1360 on SYNs from awg0, left by an earlier start (fake_ipt)
call: -t mangle -D $listed 1072
[entrypoint] mss ipv4: dropped the rule for 1072 on SYNs from awg0, left by an earlier start (fake_ipt)
call: -t mangle -C $rule 1240
[entrypoint] mss ipv4: fixed rule for 1240 on SYNs from awg0 already present (fake_ipt)" "$out"
fake_rules=""

fake_has_rule=0
fake_refuse=1
out=$(clamp_mss_in fake_ipt ipv4 40 3>&1)
check_has "mss in, refused, warned" "WARN: fake_ipt could not clamp the TCP MSS of SYNs from awg0" "$out"

out=$(clamp_mss_in '' ipv4 40 3>&1)
check "mss in, no iptables" "" "$out"

exit "$failed"
