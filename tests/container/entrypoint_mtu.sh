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

# --- P2 #39: IFACE validation ---

for good_if in awg0 wg_1 a tun-0.1 123456789012345; do
    if validate_iface "$good_if"; then
        check "validate_iface '$good_if'" ok ok
    else
        check "validate_iface '$good_if'" ok fail
    fi
done
for bad_if in '' 1234567890123456 '../etc/passwd' 'a/b' '.' '..' '.hidden' '-f' 'a..b' 'awg 0' 'awg*' 'awg?'; do
    if validate_iface "$bad_if"; then
        check "validate_iface rejects '$bad_if'" reject accept
    else
        check "validate_iface rejects '$bad_if'" reject reject
    fi
done

# --- P2 #37: decimal stripping (no octal crash or miscalculation) ---

check "dec_int 0" 0 "$(dec_int 0)"
check "dec_int 000" 0 "$(dec_int 000)"
check "dec_int 08" 8 "$(dec_int 08)"
check "dec_int 010" 10 "$(dec_int 010)"
check "dec_int 001500" 1500 "$(dec_int 001500)"
check "dec_int non-digit fallback" 1500 "$(dec_int abc 1500)"
check "derive_mtu leading-zero 010 is decimal 10" "1280 fits 1430" "$(derive_mtu 1500 28 010 0 0 0 0 0)"
check "derive_mtu leading-zero 08/09 does not fail" "1280 fits 1423" "$(derive_mtu 1500 28 08 09 0 08 09 010)"
check "derive_mtu leading-zero underlay/outer" "1280 fits 1328" "$(derive_mtu 01500 028 012 0100 0)"

# --- P3 #12: strict is_ipv4, negative-fit log_mtu, quoted-comment iptables rules ---

for good_v4 in 0.0.0.0 198.51.100.7 255.255.255.255 1.2.3.3; do
    if is_ipv4 "$good_v4"; then
        check "is_ipv4 '$good_v4'" ok ok
    else
        check "is_ipv4 '$good_v4'" ok fail
    fi
done
for bad_v4 in '' 1.2.3 1.2.3.4.5 999.999.999.999 256.0.0.1 01.2.3.4 1..2.3 .1.2.3 1.2.3. 2001:db8::1 vpn.example.com; do
    if is_ipv4 "$bad_v4"; then
        check "is_ipv4 rejects '$bad_v4'" reject accept
    else
        check "is_ipv4 rejects '$bad_v4'" reject reject
    fi
done
check "outer_headers rejects 999.999.999.999" 48 "$(outer_headers 999.999.999.999)"
check "outer_headers rejects 1.2.3.4.5" 48 "$(outer_headers 1.2.3.4.5)"

out=$(log_mtu 1280 profile -20 1500 "$detail" 0)
check_lacks "log_mtu negative fit avoids 'at most -20'" "at most -20" "$out"
check_has "log_mtu negative fit explains overhead" "No positive MTU fits" "$out"
check_has "log_mtu negative fit datagram size" "reach 2800 bytes" "$out"
out=$(log_mtu 1280 environment 0 1500 "$detail" 0)
check_lacks "log_mtu zero fit avoids 'at most 0'" "at most 0" "$out"

# Quoted comment with spaces, escaped quotes, glob, and command substitution syntax
# must be passed to -D as a single literal argument (no eval, no word splitting).
fake_ipt_argv() {
    case "$3" in
        -S) [ -z "$fake_rules" ] || printf '%s\n' "$fake_rules" ;;
        -C) return 1 ;;
        -A) return 0 ;;
        -D)
            printf 'D:' >&3
            for _a in "$@"; do printf '[%s]' "$_a" >&3; done
            printf '\n' >&3
            return 0
            ;;
    esac
}
fake_rules='-A FORWARD -i awg0 -p tcp -m comment --comment "hello \"world\" * $(echo PWNED)" --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1360'
out=$(clamp_mss_in fake_ipt_argv ipv4 40 3>&1)
check_has "mss in quoted comment preserved as single argv" \
    '[--comment][hello "world" * $(echo PWNED)][--tcp-flags]' "$out"
check_lacks "mss in quoted comment never executed" "PWNED]" "$out"
fake_rules=""

# Outbound clamp_mss prunes stale --set-mss rules both under pmtu and fixed fallback.
out_listed="FORWARD -o awg0 -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss"
fake_has_rule=0
fake_refuse=0
fake_rules="-A $out_listed 1200
-A FORWARD -i awg0 -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1240
-A FORWARD -o awg01 -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1000"
out=$(clamp_mss fake_ipt ipv4 40 3>&1)
check_has "mss out pmtu prunes stale outbound --set-mss" "call: -t mangle -D $out_listed 1200" "$out"
check_lacks "mss out pmtu keeps inbound rule" "call: -t mangle -D FORWARD -i awg0" "$out"
check_lacks "mss out pmtu keeps other iface" "call: -t mangle -D FORWARD -o awg01" "$out"

# Fallback when pmtu is refused: prunes stale 1360, keeps 1240.
fake_ipt_nopmtu() {
    echo "call: $*" >&3
    case "$*" in
        *"--clamp-mss-to-pmtu"*) return 1 ;;
    esac
    case "$3" in
        -S) [ -z "$fake_rules" ] || printf '%s\n' "$fake_rules" ;;
        -C) return 1 ;;
        -A) return 0 ;;
        -D) return 0 ;;
    esac
}
fake_rules="-A $out_listed 1360
-A $out_listed 1240"
out=$(clamp_mss fake_ipt_nopmtu ipv4 40 3>&1)
check_has "mss out fallback prunes stale 1360" "call: -t mangle -D $out_listed 1360" "$out"
check_lacks "mss out fallback keeps 1240" "call: -t mangle -D $out_listed 1240" "$out"
fake_rules=""

# --- P1 #7, #8 & P2 #41 & P3 #12: uapi_analyze unit tests ---
uconf=$(mktemp) || exit 1
# Synthetic sequential 00..1f private scalar -> X25519 public key (verified against RFC 7748 / Curve25519):
#   8f40c5ad b68f2562 4ae5b214 ea767a6e c94d829d 3d7b5e1a d1ba6f3e 2138285f
# Peer 1 = device's own pubkey (dummy peer -> must be ignored!)
# Peer 2 = synthetic 20..3f pubkey (uppercase then lowercase override, last-wins endpoint)
# Peer 3 = removed with opposite case
syn_priv=$(awk 'BEGIN { for (i = 0; i < 32; i++) printf "%02x", i }')
syn_self_pub_upper=$(printf '%s' "8F40C5AD B68F2562 4AE5B214 EA767A6E C94D829D 3D7B5E1A D1BA6F3E 2138285F" | tr -d ' ')
syn_peer2_lower=$(awk 'BEGIN { for (i = 32; i < 64; i++) printf "%02x", i }')
syn_peer2_upper=$(awk 'BEGIN { for (i = 32; i < 64; i++) printf "%02X", i }')
cat > "$uconf" <<EOF
private_key=$syn_priv
s4=08
content_padding_addition=01-010
random_trailers=T
public_key=$syn_self_pub_upper
endpoint=192.0.2.55:51820
allowed_ip=0.0.0.0/0
public_key=$syn_peer2_upper
endpoint=198.51.100.7:51820
allowed_ip=198.51.100.0/24
public_key=$syn_peer2_lower
endpoint=203.0.113.9:51820
allowed_ip=203.0.113.0/24
public_key=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
endpoint=192.0.2.99:51820
allowed_ip=192.0.2.0/24
public_key=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
remove=true
EOF
uout=$(uapi_analyze "$uconf")
check_has "uapi_analyze strips leading zeros s4=08" "param s4 8" "$uout"
check_has "uapi_analyze strips leading zeros pad=010" "param pad 10" "$uout"
check_has "uapi_analyze truthy random_trailers=T" "param rt true" "$uout"
check_lacks "uapi_analyze skips self-key dummy allowed_ip" "allowed 0.0.0.0/0" "$uout"
check_lacks "uapi_analyze skips self-key dummy endpoint" "192.0.2.55" "$uout"
check_has "uapi_analyze keeps Bob last-wins endpoint" "endpoint v4 203.0.113.9" "$uout"
check_lacks "uapi_analyze drops Bob overwritten endpoint" "endpoint v4 198.51.100.7" "$uout"
check_has "uapi_analyze detects Bob endpoint overlap" "pin_ep v4 203.0.113.9" "$uout"
check_lacks "uapi_analyze case-insensitive remove drops prefix" "192.0.2.0/24" "$uout"
check_lacks "uapi_analyze case-insensitive remove drops endpoint" "192.0.2.99" "$uout"
check_has "uapi_analyze full_v4 is 0 without dummy" "full_v4 0" "$uout"

# Split-default pair detection + exact /32 endpoint conflict detection
cat > "$uconf" <<'EOF'
private_key=x
public_key=p1
endpoint=198.51.100.7:51820
allowed_ip=0.0.0.0/1
allowed_ip=128.0.0.0/1
allowed_ip=::/1
allowed_ip=8000::/1
allowed_ip=10.8.0.2/32
EOF
uout=$(uapi_analyze "$uconf")
check_has "uapi_analyze split-default full_v4=1" "full_v4 1" "$uout"
check_has "uapi_analyze split-default full_v6=1" "full_v6 1" "$uout"
check_has "uapi_analyze defcover includes 0.0.0.0/1" "defcover 0.0.0.0/1" "$uout"
check_has "uapi_analyze defcover includes 128.0.0.0/1" "defcover 128.0.0.0/1" "$uout"
check_has "uapi_analyze defcover includes ::/1" "defcover ::/1" "$uout"
check_has "uapi_analyze defcover includes 8000::/1" "defcover 8000::/1" "$uout"
check_lacks "uapi_analyze defcover excludes normal peer 10.8.0.2/32" "defcover 10.8.0.2/32" "$uout"
check_has "uapi_analyze split-default marks endpoint for pin" "pin_ep v4 198.51.100.7" "$uout"

cat > "$uconf" <<'EOF'
private_key=x
public_key=p1
endpoint=198.51.100.7:51820
allowed_ip=198.51.100.7/32
EOF
uout=$(uapi_analyze "$uconf")
check_has "uapi_analyze detects exact /32 endpoint conflict" "exact_ep_conflict 198.51.100.7/32 198.51.100.7" "$uout"

# Issue #62: IPv4-mapped IPv6 endpoints unmap to v4 (dotted and hex forms)
cat > "$uconf" <<'EOF'
private_key=x
public_key=p1
endpoint=[::ffff:198.51.100.7]:51820
allowed_ip=198.51.100.0/24
public_key=p2
endpoint=[0:0:0:0:0:FFFF:cb00:7109]:51820
allowed_ip=203.0.113.9/32
EOF
uout=$(uapi_analyze "$uconf")
check_has "uapi_analyze unmaps [::ffff:198.51.100.7] to v4" "endpoint v4 198.51.100.7" "$uout"
check_has "uapi_analyze pins unmapped v4 overlap" "pin_ep v4 198.51.100.7" "$uout"
check_has "uapi_analyze unmaps hex [::ffff:cb00:7109] to v4" "endpoint v4 203.0.113.9" "$uout"
check_has "uapi_analyze detects /32 conflict on unmapped endpoint" "exact_ep_conflict 203.0.113.9/32 203.0.113.9" "$uout"

# Issue #62: Scoped IPv6 endpoints ([fe80::1%eth0]:51820 / [fe80::1%3]:51820)
cat > "$uconf" <<'EOF'
private_key=x
public_key=p1
endpoint=[fe80::0001%eth0]:51820
allowed_ip=fe80::/64
public_key=p2
endpoint=[fe80::2%3]:51820
allowed_ip=fe80::2/128
public_key=p3
endpoint=[fe80::3%]:51820
public_key=p4
endpoint=[fe80::4%../bad]:51820
EOF
uout=$(uapi_analyze "$uconf")
check_has "uapi_analyze parses scoped v6 name" "endpoint v6 fe80::1%eth0" "$uout"
check_has "uapi_analyze pins scoped v6 overlap" "pin_ep v6 fe80::1%eth0" "$uout"
check_has "uapi_analyze parses scoped v6 numeric ifindex" "endpoint v6 fe80::2%3" "$uout"
check_has "uapi_analyze detects /128 conflict on scoped v6 base" "exact_ep_conflict fe80::2/128 fe80::2%3" "$uout"
check_has "uapi_analyze rejects empty %zone as other" "endpoint other fe80::3%" "$uout"
check_has "uapi_analyze rejects traversal %zone as other" "endpoint other fe80::4%../bad" "$uout"

# Issue #62: Redundant nested full-space covers (/1x2 + /2x4) put ALL prefixes in defcover
cat > "$uconf" <<'EOF'
private_key=x
public_key=p1
allowed_ip=0.0.0.0/1
allowed_ip=128.0.0.0/1
allowed_ip=::/1
allowed_ip=8000::/1
public_key=p2
allowed_ip=0.0.0.0/2
allowed_ip=64.0.0.0/2
allowed_ip=128.0.0.0/2
allowed_ip=192.0.0.0/2
allowed_ip=::/2
allowed_ip=4000::/2
allowed_ip=8000::/2
allowed_ip=c000::/2
allowed_ip=10.8.0.2/32
allowed_ip=fd00::2/128
EOF
uout=$(uapi_analyze "$uconf")
for pfx in 0.0.0.0/1 128.0.0.0/1 0.0.0.0/2 64.0.0.0/2 128.0.0.0/2 192.0.0.0/2 ::/1 8000::/1 ::/2 4000::/2 8000::/2 c000::/2; do
    check_has "uapi_analyze nested defcover includes $pfx" "defcover $pfx" "$uout"
done
check_lacks "uapi_analyze nested defcover excludes 10.8.0.2/32" "defcover 10.8.0.2/32" "$uout"
check_lacks "uapi_analyze nested defcover excludes fd00::2/128" "defcover fd00::2/128" "$uout"

# Issue #62: ipv6_disabled_on_iface and resolve_zone_dev helpers
tmp_sys=$(mktemp -d) || exit 1
mkdir -p "$tmp_sys/proc/conf/all" "$tmp_sys/proc/conf/awg0" "$tmp_sys/sys/eth0"
echo 0 > "$tmp_sys/proc/conf/all/disable_ipv6"
echo 0 > "$tmp_sys/proc/conf/awg0/disable_ipv6"
echo 7 > "$tmp_sys/sys/eth0/ifindex"
old_proc=$PROC_SYS_IPV6
old_sys=$SYS_CLASS_NET
PROC_SYS_IPV6="$tmp_sys/proc"
SYS_CLASS_NET="$tmp_sys/sys"
tun_mtu=1280
if ipv6_disabled_on_iface; then
    check "ipv6_disabled_on_iface enabled at 1280" false true
else
    check "ipv6_disabled_on_iface enabled at 1280" false false
fi
tun_mtu=1200
if ipv6_disabled_on_iface; then
    check "ipv6_disabled_on_iface true when tun_mtu < 1280" true true
else
    check "ipv6_disabled_on_iface true when tun_mtu < 1280" true false
fi
tun_mtu=1280
echo 1 > "$tmp_sys/proc/conf/awg0/disable_ipv6"
if ipv6_disabled_on_iface; then
    check "ipv6_disabled_on_iface true when conf/iface/disable_ipv6=1" true true
else
    check "ipv6_disabled_on_iface true when conf/iface/disable_ipv6=1" true false
fi
if ipv6_disabled_in_kernel; then
    check "ipv6_disabled_in_kernel stays false when only iface disabled" false true
else
    check "ipv6_disabled_in_kernel stays false when only iface disabled" false false
fi
check "resolve_zone_dev interface name" "eth0" "$(resolve_zone_dev eth0)"
set -f
check "resolve_zone_dev numeric ifindex under set -f" "eth0" "$(resolve_zone_dev 7)"
set +f
if resolve_zone_dev 99 >/dev/null 2>&1; then
    check "resolve_zone_dev rejects unknown ifindex" fail pass
else
    check "resolve_zone_dev rejects unknown ifindex" fail fail
fi
if resolve_zone_dev "../bad" >/dev/null 2>&1; then
    check "resolve_zone_dev rejects traversal name" fail pass
else
    check "resolve_zone_dev rejects traversal name" fail fail
fi
PROC_SYS_IPV6=$old_proc
SYS_CLASS_NET=$old_sys
rm -rf "$tmp_sys"
rm -f "$uconf"

exit "$failed"
