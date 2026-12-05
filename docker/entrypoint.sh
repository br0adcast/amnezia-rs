#!/bin/sh
# Universal container entrypoint for amnezia-rs (Linux Docker & MikroTik RouterOS).
#
# Supports AWG_MODE=client (default) and AWG_MODE=server:
#   1. Selects the profile (select_profile): AWG_KEY (vpn://), a single file
#      in /config (raw UAPI used directly, or .conf/JSON/vpn:// converted via
#      `amnezia-rs convert` into /dev/shm), or a baked /etc/amneziawg/<iface>.conf.
#   2. Computes/validates the tunnel MTU (select_mtu), exports WG_MTU, and starts
#      `amnezia-rs -f <iface> --config <conf>` in the foreground of a background
#      job so its stdout/stderr reach container logs, forwarding SIGTERM/SIGINT.
#   3. Waits for the TUN interface, brings it up, assigns tunnel addresses, and
#      enables IPv4 (and IPv6 if present) forwarding.
#   4. Configures NAT (unless AWG_NAT=off):
#        - client: SNAT/MASQUERADE on outgoing TUN ($IFACE)
#        - server: outbound MASQUERADE on underlay egress ($underlay_if)
#      and clamps TCP MSS in both directions on $IFACE.
#   5. Installs routes for every allowed_ip= entry:
#        - client: pins endpoint via default gateway before 0.0.0.0/0 or ::/0
#        - server: installs peer allowed_ip routes, ignoring 0.0.0.0/0 or ::/0
#          with a warning rather than hijacking the underlay.
#   6. Dumps link/addr/route state and waits on the daemon.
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
LOG_LEVEL="${LOG_LEVEL:-info}"
CONFIG_DIR="${AWG_CONFIG_DIR:-/config}"
RUNTIME_DIR_DEFAULT=/dev/shm/amnezia-rs
RUNTIME_DIR="${AWG_RUNTIME_DIR:-$RUNTIME_DIR_DEFAULT}"
ADDR_FILE="/etc/amneziawg/${IFACE}.addr"

log() { echo "[entrypoint] $*"; }

# The host part of an `endpoint=<host>:<port>` value: a bracketed IPv6 literal
# (`[2001:db8::1]:51820`) is handled explicitly; an unbracketed address keeps
# everything before the last colon.
endpoint_host() {
    case "$1" in
        \[*\]*) host=${1#\[}; echo "${host%%]*}" ;;
        *:*)    echo "${1%:*}" ;;
        *)      echo "$1" ;;
    esac
}

is_ipv6() { case "$1" in *:*) return 0 ;; *) return 1 ;; esac; }

is_ipv4() {
    case "$1" in
        ''|*[!0-9.]*) return 1 ;;
        *.*.*.*) return 0 ;;
        *) return 1 ;;
    esac
}

# The outer IP and UDP headers in front of every datagram sent to endpoint
# host `$1`: 28 bytes to an IPv4 address, 48 to an IPv6 one, and 48 to a name,
# whose family is only known once it resolves (or empty in server mode).
outer_headers() {
    if is_ipv6 "$1"; then
        echo 48
        return
    fi
    case "$1" in
        ''|*[!0-9.]*) echo 48 ;;
        *) echo 28 ;;
    esac
}

# Extra zero content padding (16..48 B) added by handshake_sized_padding when
# a transport wire size matches S1+148, S2+92, or S3+64.
handshake_collision_extra() {
    sz=$1 h1=$2 h2=$3 h3=$4
    extra=0
    while [ $((sz + extra)) -eq "$h1" ] || [ $((sz + extra)) -eq "$h2" ] || [ $((sz + extra)) -eq "$h3" ]; do
        extra=$((extra + 16))
    done
    echo "$extra"
}

# The tunnel MTU for an underlay MTU `$1`, outer headers `$2`, an S4 prefix
# `$3` and a largest content padding `$4`, for a tunnel that carries IPv6
# (`$5` = 1) or not. Optional `$6`..`$8` carry s1, s2, s3 so handshake
# collision-avoidance padding near `underlay - outer` is reflected in the
# advertised fit.
derive_mtu() {
    max_udp=$(($1 - $2))
    fit_wire=$max_udp
    h1=$((${6:-0} + 148))
    h2=$((${7:-0} + 92))
    h3=$((${8:-0} + 64))
    changed=1
    while [ "$changed" = 1 ]; do
        changed=0
        for h in "$h1" "$h2" "$h3"; do
            if [ "$h" -le "$fit_wire" ]; then
                extra=$(handshake_collision_extra "$h" "$h1" "$h2" "$h3")
                if [ $((h + extra)) -gt "$max_udp" ]; then
                    fit_wire=$((h - 1))
                    changed=1
                fi
            fi
        done
    done
    fit=$((fit_wire - 16 - 16 - $3 - $4))
    if [ "$fit" -ge 1280 ]; then
        echo "1280 fits $fit"
    elif [ "$5" = 1 ]; then
        echo "1280 too-big $fit"
    elif [ "$fit" -ge 576 ]; then
        echo "$fit ipv4-only $fit"
    else
        echo "576 floor $fit"
    fi
}

# Prints `$1` without leading zeros if it is an MTU the daemon takes (68..=65535).
parse_mtu() {
    case "$1" in
        ''|*[!0-9]*) return 1 ;;
    esac
    digits=${1#"${1%%[!0]*}"}
    [ -n "$digits" ] && [ "${#digits}" -le 5 ] || return 1
    [ "$digits" -ge 68 ] && [ "$digits" -le 65535 ] || return 1
    echo "$digits"
}

# Prints the first `mtu=` line of `$1` below its first line (refused by daemon).
late_mtu_line() {
    sed -n '2,${/^mtu=/p;}' "$1" | head -n 1
}

# Prints lines of `$1` up to (not including) the first blank line, matching
# Device::ipc_set_operation's UAPI blank-line terminator.
uapi_active_lines() {
    awk '/^$/ { exit } { print }' "$1"
}

# Prints the 1-based line number of the first non-empty line after a blank line
# in `$1`, if any (never prints raw line text so secrets cannot leak into logs).
uapi_trailing_content() {
    awk 'seen && length($0) > 0 { print NR; exit } /^$/ { seen = 1 }' "$1"
}

# Prints effective allowed_ip values from the active UAPI block (before the
# first blank line), mirroring src/ipc.rs apply_peer semantics in encounter
# order: validates and canonicalizes IPv4/IPv6 CIDR prefixes (unsigned decimal
# prefix length without signs or leading zeros, host-bit masking, and RFC 5952
# IPv6 compression), tracks per-peer ownership across repeated public_key=
# blocks, and applies allowed_ip=<prefix>, allowed_ip=-<prefix>,
# replace_allowed_ips=true, remove=true, replace_peers=true, and
# update_only=true. Exits 2 and prints only the 1-based line number on invalid
# allowed_ip syntax.
uapi_active_allowed_ips() {
    awk '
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
        function norm_ipv6(addr, plen_s,    plen, last_c, i, prefix, v4part, oct, hi, lo, dbl, left, right, lg, rg, ln, rn, w, v, rem, step, k, best_s, best_l, cur_s, cur_l, out) {
            if (plen_s !~ /^[0-9]+$/) return ""
            if (length(plen_s) > 1 && substr(plen_s, 1, 1) == "0") return ""
            plen = plen_s + 0
            if (plen < 0 || plen > 128) return ""
            addr = tolower(addr)
            if (index(addr, ".") > 0) {
                last_c = 0
                for (i = length(addr); i >= 1; i--) {
                    if (substr(addr, i, 1) == ":") { last_c = i; break }
                }
                if (last_c == 0) return ""
                prefix = substr(addr, 1, last_c)
                v4part = substr(addr, last_c + 1)
                if (!parse_v4_octets(v4part, oct)) return ""
                hi = oct[1] * 256 + oct[2]
                lo = oct[3] * 256 + oct[4]
                addr = prefix sprintf("%x:%x", hi, lo)
            }
            dbl = index(addr, "::")
            if (dbl > 0) {
                left = substr(addr, 1, dbl - 1)
                right = substr(addr, dbl + 2)
                if (index(right, "::") > 0) return ""
                if (left != "" && substr(left, length(left), 1) == ":") return ""
                if (right != "" && substr(right, 1, 1) == ":") return ""
                ln = (left == "" ? 0 : split(left, lg, ":"))
                rn = (right == "" ? 0 : split(right, rg, ":"))
                if (ln + rn > 7) return ""
                for (i = 1; i <= 8; i++) w[i] = 0
                for (i = 1; i <= ln; i++) {
                    v = hex16(lg[i])
                    if (v < 0) return ""
                    w[i] = v
                }
                for (i = 1; i <= rn; i++) {
                    v = hex16(rg[i])
                    if (v < 0) return ""
                    w[8 - rn + i] = v
                }
            } else {
                ln = split(addr, lg, ":")
                if (ln != 8) return ""
                for (i = 1; i <= 8; i++) {
                    v = hex16(lg[i])
                    if (v < 0) return ""
                    w[i] = v
                }
            }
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
            return out "/" plen
        }
        function norm_cidr(s,    parts) {
            if (split(s, parts, "/") != 2) return ""
            if (index(parts[1], ":") > 0) {
                return norm_ipv6(parts[1], parts[2])
            }
            return norm_ipv4(parts[1], parts[2])
        }
        function clear_peer_prefixes(pk,    pfx) {
            for (pfx in owner) {
                if (owner[pfx] == pk) delete owner[pfx]
            }
        }
        function flush_block(    i, kind, pfx) {
            if (!has_block) return
            if (b_update_only && !(cur in peer_exists)) {
                # update_only=true on a nonexistent peer is a no-op (src/ipc.rs:761).
            } else if (b_removed) {
                delete peer_exists[cur]
                clear_peer_prefixes(cur)
            } else {
                peer_exists[cur] = 1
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
            b_removed = 0
            b_update_only = 0
            b_ops_n = 0
        }
        /^$/ { exit }
        /^replace_peers=true$/ {
            if (!seen_peer) {
                for (k in peer_exists) delete peer_exists[k]
                for (k in owner) delete owner[k]
            }
            next
        }
        /^public_key=/ {
            flush_block()
            cur = substr($0, 12)
            seen_peer = 1
            has_block = 1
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
            for (i = 1; i <= ord_n; i++) {
                if (order[i] in owner) print order[i]
            }
        }
    ' "$1"
}

# Precedence: WG_MTU -> first-line mtu= -> derive_mtu.
select_mtu() {
    profile=""
    case "$2" in
        mtu=*) profile=$(parse_mtu "${2#mtu=}") || { echo "- bad-profile"; return 0; } ;;
    esac
    formula=$(derive_mtu "$3" "$4" "$5" "$6" "$7" "${8:-0}" "${9:-0}" "${10:-0}" "${11:-false}")
    if [ -n "$1" ]; then
        chosen=$(parse_mtu "$1") || { echo "- bad-environment"; return 0; }
        echo "$chosen environment ${formula##* }"
    elif [ -n "$profile" ]; then
        echo "$profile profile ${formula##* }"
    else
        echo "$formula"
    fi
}

log_mtu() {
    case "$2" in
        environment|profile)
            log "mtu: $1 from the $2"
            if [ "$1" -gt "$3" ]; then
                if [ "$2" = profile ]; then
                    how="drop the profile's mtu= line, or set WG_MTU"
                else
                    how="lower WG_MTU"
                fi
                if [ "$3" -ge 1280 ]; then
                    safe="1280, the Amnezia apps' default, fits"
                else
                    safe="Here at most $3 fits"
                fi
                log "WARN: mtu: $1 from the $2, but full datagrams then reach $(($1 + $4 - $3)) bytes, above"
                log "      the underlay's $4, and are fragmented on the way ($5)."
                log "      $safe: $how."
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

# Clamp TCP MSS on SYNs leaving through $IFACE.
clamp_mss() {
    tool="$1"; fam="$2"; overhead="$3"
    [ -n "$tool" ] || return 1
    if "$tool" -t mangle -C FORWARD -o "$IFACE" -p tcp --tcp-flags SYN,RST SYN \
            -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null; then
        log "mss $fam: clamp-to-pmtu rule already present ($tool)"
        return 0
    fi
    if "$tool" -t mangle -A FORWARD -o "$IFACE" -p tcp --tcp-flags SYN,RST SYN \
            -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null; then
        log "mss $fam: clamped to path MTU on $IFACE ($tool)"
        return 0
    fi
    fixed=$((tun_mtu - overhead))
    if "$tool" -t mangle -C FORWARD -o "$IFACE" -p tcp --tcp-flags SYN,RST SYN \
            -j TCPMSS --set-mss "$fixed" 2>/dev/null; then
        log "mss $fam: fixed rule for $fixed already present ($tool)"
        return 0
    fi
    if "$tool" -t mangle -A FORWARD -o "$IFACE" -p tcp --tcp-flags SYN,RST SYN \
            -j TCPMSS --set-mss "$fixed" 2>/dev/null; then
        log "mss $fam: set to $fixed on $IFACE ($tool; pmtu clamping unavailable)"
        return 0
    fi
    log "WARN: $tool could not clamp the TCP MSS on $IFACE; large segments may stall"
    return 1
}

# Clamp TCP MSS on SYNs arriving from $IFACE.
clamp_mss_in() {
    tool="$1"; fam="$2"; overhead="$3"
    [ -n "$tool" ] || return 1
    fixed=$((tun_mtu - overhead))
    "$tool" -t mangle -S FORWARD 2>/dev/null | while IFS= read -r spec; do
        case "$spec" in
            "-A FORWARD -i $IFACE "*" -j TCPMSS --set-mss $fixed") ;;
            "-A FORWARD -i $IFACE "*" -j TCPMSS --set-mss "*)
                set -f
                if "$tool" -t mangle -D ${spec#-A } 2>/dev/null; then
                    log "mss $fam: dropped the rule for ${spec##* } on SYNs from $IFACE, left by an earlier start ($tool)"
                else
                    log "WARN: $tool could not drop the rule for ${spec##* } on SYNs from $IFACE"
                fi
                set +f
                ;;
        esac
    done
    if "$tool" -t mangle -C FORWARD -i "$IFACE" -p tcp --tcp-flags SYN,RST SYN \
            -j TCPMSS --set-mss "$fixed" 2>/dev/null; then
        log "mss $fam: fixed rule for $fixed on SYNs from $IFACE already present ($tool)"
        return 0
    fi
    if "$tool" -t mangle -A FORWARD -i "$IFACE" -p tcp --tcp-flags SYN,RST SYN \
            -j TCPMSS --set-mss "$fixed" 2>/dev/null; then
        log "mss $fam: set to $fixed on SYNs from $IFACE ($tool)"
        return 0
    fi
    log "WARN: $tool could not clamp the TCP MSS of SYNs from $IFACE; uploads may stall"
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
    for f in "$1"/*; do
        is_profile_file "$f" || continue
        found_count=$((found_count + 1))
        [ -n "$found_first" ] || found_first=$f
        found_names="${found_names:+$found_names }${f##*/}"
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
    log "      and stay there after the container stops."
}

# Converts `$1` (path or `-` for AWG_KEY) into $RUNTIME_DIR using `amnezia-rs convert`.
convert_profile() {
    warn_unless_runtime_dir_is_memory
    if ! mkdir -p "$RUNTIME_DIR" || ! chmod 700 "$RUNTIME_DIR"; then
        log "FATAL: cannot create $RUNTIME_DIR"
        return 1
    fi
    out="$RUNTIME_DIR/$IFACE.conf"
    addr_out="$RUNTIME_DIR/$IFACE.addr"
    notes="$RUNTIME_DIR/convert.log"
    if [ -n "${AWG_ADDR:-}" ]; then
        if [ "$1" = - ]; then
            printf '%s' "$AWG_KEY" | "$BIN" convert - --no-mtu --out "$out" 2> "$notes"
        else
            "$BIN" convert "$1" --no-mtu --out "$out" 2> "$notes"
        fi
    else
        if [ "$1" = - ]; then
            printf '%s' "$AWG_KEY" | "$BIN" convert - --no-mtu --out "$out" --address-out "$addr_out" 2> "$notes"
        else
            "$BIN" convert "$1" --no-mtu --out "$out" --address-out "$addr_out" 2> "$notes"
        fi
    fi
    rc=$?
    if [ "$rc" -ne 0 ]; then
        while IFS= read -r line; do log "FATAL: $line"; done < "$notes"
        log "FATAL: could not build the profile from $2"
        rm -f "$notes"
        return 1
    fi
    kind=$(sed -n 's/^note: input: //p' "$notes")
    left_out=$(sed -n 's/^note: mtu \([0-9]*\) from the profile left out$/\1/p' "$notes")
    rm -f "$notes"
    log "profile: from $2 (${kind:-unknown input})"
    [ -z "$left_out" ] || log "mtu: $left_out from the profile ignored; set WG_MTU to override"
    CONF=$out
    ADDR_FILE=$addr_out
}

# Selects profile: AWG_KEY, single file in $CONFIG_DIR (raw UAPI or converted), or baked $CONF.
select_profile() {
    find_profile_files "$CONFIG_DIR"
    if [ -n "${AWG_KEY:-}" ]; then
        for f in "$CONFIG_DIR"/*; do
            is_profile_file "$f" || continue
            log "file $f ignored: AWG_KEY is set"
        done
        convert_profile - AWG_KEY || return 1
        log "WARN: AWG_KEY is visible in /export and /container print; a file in $CONFIG_DIR is not"
        return 0
    fi
    if [ "$found_count" -gt 1 ]; then
        log "FATAL: $CONFIG_DIR holds $found_count files ($found_names); keep only the profile"
        return 1
    fi
    if [ "$found_count" = 1 ]; then
        if is_raw_uapi "$found_first"; then
            log "profile: raw UAPI $found_first"
            CONF=$found_first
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

if [ ! -x "$BIN" ]; then
    log "FATAL: daemon $BIN not found or not executable"
    exit 1
fi
select_profile || exit 1

if [ ! -c /dev/net/tun ]; then
    log "WARN: /dev/net/tun is missing; the daemon may fail to create $IFACE"
fi

addr_file=$ADDR_FILE
addrs="${AWG_ADDR:-}"
if [ -z "$addrs" ] && [ -r "$addr_file" ]; then
    addrs=$(cat "$addr_file")
fi
tunnel_v6=0
for a in $addrs; do
    if is_ipv6 "$a"; then tunnel_v6=1; fi
done

trailing_line_num=$(uapi_trailing_content "$CONF")
if [ -n "$trailing_line_num" ]; then
    log "FATAL: $CONF has non-empty content after a blank line (at line $trailing_line_num); UAPI stops at the first blank line, so trailing settings/peers would be ignored by the daemon"
    exit 1
fi

if ! allowed_ips=$(uapi_active_allowed_ips "$CONF"); then
    log "FATAL: $CONF has invalid allowed_ip syntax at line ${allowed_ips:-unknown}; refusing to start"
    exit 1
fi

endpoint_ip=$(endpoint_host "$(uapi_active_lines "$CONF" | sed -n 's/^endpoint=//p' | head -n1)")

# Read the underlay interfaces before the daemon or routes modify the routing table.
# Match `$1 == "default"` because BusyBox `ip route show default` prints all routes.
underlay_if=$(ip route show default 2>/dev/null | awk '$1 == "default" {for (i = 2; i < NF; i++) if ($i == "dev") { print $(i + 1); exit } }')
underlay6_if=$(ip -6 route show default 2>/dev/null | awk '$1 == "default" {for (i = 2; i < NF; i++) if ($i == "dev") { print $(i + 1); exit } }')
[ -n "$underlay6_if" ] || underlay6_if="$underlay_if"
underlay=$(cat "/sys/class/net/${underlay_if:-none}/mtu" 2>/dev/null)
case "$underlay" in ''|*[!0-9]*) underlay=1500 ;; esac
s1=$(uapi_active_lines "$CONF" | sed -n 's/^s1=//p' | head -n1)
case "$s1" in ''|*[!0-9]*) s1=0 ;; esac
s2=$(uapi_active_lines "$CONF" | sed -n 's/^s2=//p' | head -n1)
case "$s2" in ''|*[!0-9]*) s2=0 ;; esac
s3=$(uapi_active_lines "$CONF" | sed -n 's/^s3=//p' | head -n1)
case "$s3" in ''|*[!0-9]*) s3=0 ;; esac
s4=$(uapi_active_lines "$CONF" | sed -n 's/^s4=//p' | head -n1)
case "$s4" in ''|*[!0-9]*) s4=0 ;; esac
rand_trailers=$(uapi_active_lines "$CONF" | sed -n 's/^random_trailers=//p' | head -n1)
case "$rand_trailers" in true) ;; *) rand_trailers=false ;; esac
pad=$(uapi_active_lines "$CONF" | sed -n 's/^content_padding_addition=//p' | head -n1)
pad=${pad##*-}
case "$pad" in ''|*[!0-9]*) pad=0 ;; esac
outer=$(outer_headers "$endpoint_ip")
env_mtu="${WG_MTU:-}"
profile_line=$(sed -n '1{/^mtu=/p;}' "$CONF")
late_line=$(late_mtu_line "$CONF")
if [ -n "$late_line" ]; then
    log "FATAL: $late_line is not the first line of $CONF; the daemon takes a"
    log "       mtu= line only there"
    exit 1
fi
read -r WG_MTU verdict fit <<EOF
$(select_mtu "$env_mtu" "$profile_line" "$underlay" "$outer" "$s4" "$pad" "$tunnel_v6" "$s1" "$s2" "$s3" "$rand_trailers")
EOF
case "$verdict" in
    bad-environment)
        log "FATAL: WG_MTU=$env_mtu is not an MTU: expected an integer from 68 to 65535"
        exit 1
        ;;
    bad-profile)
        log "FATAL: $CONF starts with $profile_line, which is not an MTU:"
        log "       expected an integer from 68 to 65535"
        exit 1
        ;;
esac
export WG_MTU
detail="underlay $underlay, outer headers $outer, s4 $s4, max content padding $pad"
log_mtu "$WG_MTU" "$verdict" "$fit" "$underlay" "$detail" "$tunnel_v6"

log "mode: $AWG_MODE (nat: $AWG_NAT)"
log "starting: $BIN -f $IFACE --config $CONF (LOG_LEVEL=$LOG_LEVEL)"
LOG_LEVEL="$LOG_LEVEL" "$BIN" -f "$IFACE" --config "$CONF" &
daemon_pid=$!
log "daemon pid=$daemon_pid"

# Forward SIGTERM/SIGINT to the daemon so graceful shutdown runs before SIGKILL.
forward_stop() {
    log "stop requested; forwarding SIGTERM to daemon pid=$daemon_pid"
    kill -TERM "$daemon_pid" 2>/dev/null
}
trap forward_stop TERM INT

i=0
while ! ip link show "$IFACE" >/dev/null 2>&1; do
    i=$((i + 1))
    if [ "$i" -ge 100 ]; then
        log "FATAL: $IFACE did not appear after 10s"
        kill "$daemon_pid" 2>/dev/null
        wait "$daemon_pid"
        exit 1
    fi
    sleep 0.1
done
log "$IFACE is present"
ip link set "$IFACE" up 2>&1 || log "WARN: could not set $IFACE up"
ip -o link show "$IFACE"
ip -o addr show "$IFACE"

for a in $addrs; do
    [ -n "$a" ] || continue
    log "addr: $a dev $IFACE"
    ip addr add "$a" dev "$IFACE" 2>&1 || log "WARN: could not add addr $a (already set?)"
done
ip -o addr show "$IFACE"

have_v4=0
if ip -4 addr show dev "$IFACE" scope global 2>/dev/null | grep -q "inet "; then
    have_v4=1
fi
have_v6=0
if ip -6 addr show dev "$IFACE" scope global 2>/dev/null | grep -q "inet6"; then
    have_v6=1
fi
log "tunnel IPv4: $([ "$have_v4" = 1 ] && echo "address present" || echo "no IPv4 address in this profile")"
log "tunnel IPv6: $([ "$have_v6" = 1 ] && echo "address present" || echo "no global address in this profile")"

if [ "$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)" = 1 ]; then
    log "ip_forward already enabled (1)"
elif { echo 1 > /proc/sys/net/ipv4/ip_forward; } 2>/dev/null; then
    log "ip_forward enabled ($(cat /proc/sys/net/ipv4/ip_forward))"
else
    log "WARN: could not set net.ipv4.ip_forward (read-only /proc/sys? Pass --sysctl net.ipv4.ip_forward=1)"
fi

if [ "$have_v6" = 1 ]; then
    if [ "$(cat /proc/sys/net/ipv6/conf/all/forwarding 2>/dev/null)" = 1 ]; then
        log "ipv6 forwarding already enabled (1)"
    elif { echo 1 > /proc/sys/net/ipv6/conf/all/forwarding; } 2>/dev/null; then
        log "ipv6 forwarding enabled ($(cat /proc/sys/net/ipv6/conf/all/forwarding))"
    else
        log "WARN: could not set net.ipv6.conf.all.forwarding (read-only /proc/sys? Pass --sysctl net.ipv6.conf.all.forwarding=1)"
    fi
fi

# Prefer iptables-legacy (ip_tables); fall back to nft-based iptables.
nat_tool=""
if command -v iptables-legacy >/dev/null 2>&1 && iptables-legacy -t nat -L POSTROUTING >/dev/null 2>&1; then
    nat_tool=iptables-legacy
elif command -v iptables >/dev/null 2>&1 && iptables -t nat -L POSTROUTING >/dev/null 2>&1; then
    nat_tool=iptables
fi

nat6_tool=""
if [ "$have_v6" = 1 ]; then
    if command -v ip6tables-legacy >/dev/null 2>&1 && ip6tables-legacy -t nat -L POSTROUTING >/dev/null 2>&1; then
        nat6_tool=ip6tables-legacy
    elif command -v ip6tables >/dev/null 2>&1 && ip6tables -t nat -L POSTROUTING >/dev/null 2>&1; then
        nat6_tool=ip6tables
    fi
fi

configure_client_nat() {
    snat_src=""
    for a in $addrs; do
        case "$a" in
            *:*) : ;;
            *) snat_src=${a%%/*}; break ;;
        esac
    done
    if [ -n "$nat_tool" ]; then
        nat_rule="MASQUERADE"
        set -- -j MASQUERADE
        if [ -n "$snat_src" ]; then
            nat_rule="SNAT to $snat_src"
            set -- -j SNAT --to-source "$snat_src"
        fi
        if "$nat_tool" -t nat -C POSTROUTING -o "$IFACE" "$@" 2>/dev/null; then
            log "nat: $nat_rule on $IFACE already present ($nat_tool)"
        elif "$nat_tool" -t nat -A POSTROUTING -o "$IFACE" "$@" 2>/dev/null; then
            log "nat: $nat_rule on $IFACE enabled ($nat_tool)"
        elif "$nat_tool" -t nat -A POSTROUTING -o "$IFACE" -j MASQUERADE 2>/dev/null; then
            log "nat: masquerade on $IFACE enabled ($nat_tool; SNAT was refused)"
        else
            log "WARN: $nat_tool could not add a source-NAT rule on $IFACE"
        fi
    else
        log "WARN: no usable iptables (nft/legacy) here; forwarded traffic keeps its LAN source"
    fi
    if [ "$have_v6" = 1 ]; then
        if [ -n "$nat6_tool" ]; then
            if "$nat6_tool" -t nat -C POSTROUTING -o "$IFACE" -j MASQUERADE 2>/dev/null; then
                log "nat6: masquerade on $IFACE already present ($nat6_tool)"
            elif "$nat6_tool" -t nat -A POSTROUTING -o "$IFACE" -j MASQUERADE 2>/dev/null; then
                log "nat6: masquerade on $IFACE enabled ($nat6_tool)"
            else
                log "WARN: $nat6_tool could not add masquerade rule on $IFACE"
            fi
        else
            log "WARN: no usable ip6tables; forwarded IPv6 keeps its LAN source"
        fi
    fi
}

configure_server_nat() {
    if [ -z "$underlay_if" ]; then
        log "WARN: nat: no default egress interface found; skipping outbound MASQUERADE"
    elif [ -n "$nat_tool" ]; then
        if "$nat_tool" -t nat -C POSTROUTING -o "$underlay_if" -j MASQUERADE 2>/dev/null; then
            log "nat: masquerade on egress $underlay_if already present ($nat_tool)"
        elif "$nat_tool" -t nat -A POSTROUTING -o "$underlay_if" -j MASQUERADE 2>/dev/null; then
            log "nat: masquerade on egress $underlay_if enabled ($nat_tool)"
        else
            log "WARN: $nat_tool could not add masquerade rule on $underlay_if"
        fi
    else
        log "WARN: no usable iptables (nft/legacy) here; VPN client traffic keeps its tunnel source"
    fi
    if [ "$have_v6" = 1 ]; then
        if [ -z "$underlay6_if" ]; then
            log "WARN: nat6: no IPv6 egress interface found; skipping outbound MASQUERADE"
        elif [ -n "$nat6_tool" ]; then
            if "$nat6_tool" -t nat -C POSTROUTING -o "$underlay6_if" -j MASQUERADE 2>/dev/null; then
                log "nat6: masquerade on egress $underlay6_if already present ($nat6_tool)"
            elif "$nat6_tool" -t nat -A POSTROUTING -o "$underlay6_if" -j MASQUERADE 2>/dev/null; then
                log "nat6: masquerade on egress $underlay6_if enabled ($nat6_tool)"
            else
                log "WARN: $nat6_tool could not add masquerade rule on $underlay6_if"
            fi
        else
            log "WARN: no usable ip6tables; forwarded IPv6 keeps its tunnel source"
        fi
    fi
}

if [ "$AWG_NAT" = off ]; then
    log "nat: disabled (AWG_NAT=off)"
elif [ "$AWG_MODE" = server ]; then
    configure_server_nat
else
    configure_client_nat
fi

# Clamp TCP MSS in both directions on $IFACE.
tun_mtu=$(cat "/sys/class/net/$IFACE/mtu" 2>/dev/null)
case "$tun_mtu" in
    ''|*[!0-9]*) tun_mtu=$WG_MTU ;;
esac
clamp_mss "$nat_tool" ipv4 40
clamp_mss_in "$nat_tool" ipv4 40
if [ "$have_v6" = 1 ]; then
    clamp_mss "$nat6_tool" ipv6 60
    clamp_mss_in "$nat6_tool" ipv6 60
fi

fail_route() {
    log "FATAL: $1"
    kill "$daemon_pid" 2>/dev/null
    wait "$daemon_pid" 2>/dev/null
    exit 1
}

# Extracts "<gw> <dev>" from the first default route for family `$1` ("" or "-6").
# Filters `$1 == "default"` because BusyBox `ip route show default` prints all routes.
default_route_nexthop() {
    ip $1 route show default 2>/dev/null | awk '
        $1 == "default" {
            gw = ""; dev = ""
            for (i = 2; i < NF; i++) {
                if ($i == "via") gw = $(i + 1)
                if ($i == "dev") dev = $(i + 1)
            }
            if (gw != "" || dev != "") {
                print gw, dev
                exit
            }
        }
    '
}

# Removes all existing default routes for family `$1` ("" or "-6"), regardless
# of metric, so higher-metric underlay defaults cannot remain as fallback routes
# while the tunnel is up or after the tunnel interface disappears.
flush_default_routes() {
    tries=0
    while [ "$tries" -lt 32 ]; do
        has_def=$(ip $1 route show default 2>/dev/null | awk '$1 == "default" { print 1; exit }')
        [ "$has_def" = 1 ] || break
        ip $1 route del default 2>/dev/null || break
        tries=$((tries + 1))
    done
    still_def=$(ip $1 route show default 2>/dev/null | awk '$1 == "default" { print 1; exit }')
    if [ "$still_def" = 1 ]; then
        fail_route "could not remove existing ${1:-IPv4} underlay default route"
    fi
}

# Pins the peer endpoint to the underlay default gateway when it belongs to
# family `$1` (v4|v6), before removing default routes for that family.
pin_endpoint_for_family() {
    fam=$1 prefix=$2
    case "$fam" in
        v4)
            is_ipv4 "$endpoint_ip" || return 0
            read -r gw dev <<EOF
$(default_route_nexthop "")
EOF
            if [ -n "$gw" ] && [ -n "$dev" ]; then
                log "default $prefix: pinning endpoint $endpoint_ip via $gw dev $dev"
                ip route replace "$endpoint_ip/32" via "$gw" dev "$dev" || fail_route "could not pin endpoint $endpoint_ip"
            elif [ -n "$gw" ]; then
                log "default $prefix: pinning endpoint $endpoint_ip via $gw"
                ip route replace "$endpoint_ip/32" via "$gw" || fail_route "could not pin endpoint $endpoint_ip"
            elif [ -n "$dev" ]; then
                log "default $prefix: pinning endpoint $endpoint_ip dev $dev"
                ip route replace "$endpoint_ip/32" dev "$dev" || fail_route "could not pin endpoint $endpoint_ip"
            else
                fail_route "no IPv4 default gateway to pin endpoint $endpoint_ip for $prefix"
            fi
            ;;
        v6)
            is_ipv6 "$endpoint_ip" || return 0
            read -r gw dev <<EOF
$(default_route_nexthop "-6")
EOF
            if [ -n "$gw" ] && [ -n "$dev" ]; then
                log "default $prefix: pinning endpoint $endpoint_ip via $gw dev $dev"
                ip -6 route replace "$endpoint_ip/128" via "$gw" dev "$dev" || fail_route "could not pin endpoint $endpoint_ip"
            elif [ -n "$gw" ]; then
                log "default $prefix: pinning endpoint $endpoint_ip via $gw"
                ip -6 route replace "$endpoint_ip/128" via "$gw" || fail_route "could not pin endpoint $endpoint_ip"
            elif [ -n "$dev" ]; then
                log "default $prefix: pinning endpoint $endpoint_ip dev $dev"
                ip -6 route replace "$endpoint_ip/128" dev "$dev" || fail_route "could not pin endpoint $endpoint_ip"
            else
                fail_route "no IPv6 default gateway to pin endpoint $endpoint_ip for $prefix"
            fi
            ;;
    esac
}

# Full-tunnel (default) allowed_ip in client mode:
# 1. Require a numeric peer endpoint so outer UDP family is unambiguous.
# 2. Pin any same-family endpoint via the underlay default gateway.
# 3. Flush ALL underlay default routes in that family (including higher-metric
#    defaults) so traffic cannot fall back to the underlay during setup or if
#    $IFACE later disappears in a surviving sidecar namespace.
# 4. Install the default via $IFACE if the tunnel carries that family, or
#    install `unreachable <default>` if the tunnel lacks an address in that
#    family (and fail closed if no requested default family is active).
install_default_route() {
    prefix=$1
    if ! is_ipv4 "$endpoint_ip" && ! is_ipv6 "$endpoint_ip"; then
        fail_route "$prefix requires a numeric peer endpoint (got ${endpoint_ip:-none})"
    fi
    requested_default=1
    case "$prefix" in
        0.0.0.0/0)
            pin_endpoint_for_family v4 "$prefix"
            if is_ipv6 "$endpoint_ip"; then
                log "default $prefix: endpoint $endpoint_ip is IPv6; the underlay needs no IPv4 pin"
            fi
            flush_default_routes ""
            if [ "$have_v4" = 1 ]; then
                log "route: $prefix dev $IFACE"
                ip route replace 0.0.0.0/0 dev "$IFACE" || fail_route "could not install route $prefix dev $IFACE"
                installed_default=1
            else
                log "WARN: $prefix requested but $IFACE has no IPv4 address; blocking IPv4 default (unreachable) to prevent underlay fallback"
                ip route replace unreachable 0.0.0.0/0 || fail_route "could not block IPv4 default route (unreachable 0.0.0.0/0)"
            fi
            ;;
        ::/0)
            if [ "$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null)" = 1 ]; then
                if [ "$have_v6" = 1 ]; then
                    fail_route "::/0 requested with IPv6 disabled in kernel"
                fi
                log "default $prefix: kernel IPv6 is disabled; no IPv6 underlay leak possible"
                return 0
            fi
            pin_endpoint_for_family v6 "$prefix"
            if is_ipv4 "$endpoint_ip"; then
                log "default $prefix: endpoint $endpoint_ip is IPv4; the underlay needs no IPv6 pin"
            fi
            flush_default_routes "-6"
            if [ "$have_v6" = 1 ]; then
                log "route: $prefix dev $IFACE"
                ip -6 route replace ::/0 dev "$IFACE" || fail_route "could not install route $prefix dev $IFACE"
                installed_default=1
            else
                log "WARN: $prefix requested but $IFACE has no global IPv6 address; blocking IPv6 default (unreachable) to prevent underlay fallback"
                ip -6 route replace unreachable ::/0 || fail_route "could not block IPv6 default route (unreachable ::/0)"
            fi
            ;;
    esac
}

requested_default=0
installed_default=0
for prefix in $allowed_ips; do
    [ -n "$prefix" ] || continue
    case "$prefix" in
        -*) continue ;;
        0.0.0.0/0|::/0)
            if [ "$AWG_MODE" = server ]; then
                log "WARN: server mode ignoring default allowed_ip $prefix (would break underlay)"
                continue
            fi
            install_default_route "$prefix"
            continue
            ;;
    esac
    log "route: $prefix dev $IFACE"
    ip route replace "$prefix" dev "$IFACE" || fail_route "could not install route $prefix dev $IFACE"
done
if [ "$AWG_MODE" != server ] && [ "$requested_default" = 1 ] && [ "$installed_default" = 0 ]; then
    fail_route "full-tunnel default route(s) requested, but $IFACE has no matching tunnel address family"
fi

log "state after setup:"
ip route show
ip -6 route show 2>/dev/null

log "setup complete; waiting on daemon pid=$daemon_pid"
wait "$daemon_pid"
rc=$?
if [ "$rc" -gt 128 ]; then
    wait "$daemon_pid" 2>/dev/null
    rc=$?
fi
log "daemon exited rc=$rc"
exit "$rc"
