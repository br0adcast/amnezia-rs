# AmneziaWG obfuscation parameters, peer B (Gate 2 fixture, cookies enabled).
#
# Identical to `awg-config.a`: the obfuscation set (S/H/J/I, header-protection
# key, content padding, timings, trailer/cookie flags) is symmetric and MUST
# match on both peers. Only the runtime-generated peer keys and endpoint differ,
# and those are injected by the harness, not stored here. TEST-ONLY values.
s1=32
s2=48
s3=64
s4=128
h1=100000-100100
h2=200000-200100
h3=300000-300100
h4=400000-400100
jc=3
jmin=24
jmax=64
i1=<b 0xdeadbeef><r 128><t>
i2=<rc 48>
i3=<rd 16>
i4=<dz 64>
i5=<b 0x0a0b0c0d>
header_protection_key=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
content_padding_addition=0-200
rekey_after_time=120-140
rekey_timeout=5-7
reject_after_time=180-200
keepalive_timeout=10-15
max_handshake_attempts=18-20
random_trailers=true
disable_cookies=false
