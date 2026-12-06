//! Pure-Rust dataplane microbenchmark suite (`cargo bench --bench dataplane`).
//!
//! Uses only `std::time::Instant` and `std::hint::black_box` (no external
//! benchmark crates) so `Cargo.lock` and `deny.toml` stay minimal and pure Rust.

use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use amnezia_rs::awg::hdrprot::{
    apply_batch_16, keystream_blocks_x4, protect, unprotect, HeaderProtectionCipher,
};
use amnezia_rs::awg::obfchain::ObfChain;
use amnezia_rs::conn::Endpoint;
use amnezia_rs::crypto::{ChaCha20Poly1305Cipher, HeaderCipherKey, PublicKey, TAG_SIZE};
use amnezia_rs::device::allowedips::{AllowedIPs, IpPrefix};
use amnezia_rs::device::gso::{
    ones_complement_checksum, split as gso_split, verify_tcp_ipv4_checksums, Coalescer, Push,
};
use amnezia_rs::device::peer::Peer;
use amnezia_rs::device::queue::event_channel;
use amnezia_rs::device::ratelimiter::RateLimiter;
use amnezia_rs::tun::{VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_TCPV4, VNET_HDR_LEN};
use amnezia_rs::util::{fill_crypto_random, UintRange};

struct BenchResult {
    name: &'static str,
    ns_per_op: f64,
    mb_per_s: Option<f64>,
}

fn measure<F>(name: &'static str, bytes_per_op: Option<usize>, mut f: F) -> BenchResult
where
    F: FnMut(u64),
{
    // Warmup for ~40ms to stabilize caches and CPU frequency.
    let warmup_start = Instant::now();
    let mut iters = 1u64;
    let mut step = 0u64;
    while warmup_start.elapsed() < Duration::from_millis(40) {
        for _ in 0..iters {
            f(step);
            step = step.wrapping_add(1);
        }
        iters = (iters * 2).min(1_000_000);
    }

    // Calibrate batch size so each timed sample lasts ~50ms (5 samples -> ~250ms).
    let mut batch = 64u64;
    loop {
        let t0 = Instant::now();
        for _ in 0..batch {
            f(step);
            step = step.wrapping_add(1);
        }
        let elapsed = t0.elapsed();
        if elapsed >= Duration::from_millis(40) || batch >= 10_000_000 {
            if elapsed < Duration::from_millis(10) {
                batch *= 4;
            }
            break;
        }
        let factor = (50_000_000u128 / elapsed.as_nanos().max(1)).clamp(2, 16) as u64;
        batch = batch.saturating_mul(factor);
    }

    let mut samples = [0.0f64; 5];
    for sample in &mut samples {
        let t0 = Instant::now();
        for _ in 0..batch {
            f(step);
            step = step.wrapping_add(1);
        }
        let ns = t0.elapsed().as_nanos() as f64;
        *sample = ns / (batch as f64);
    }
    samples.sort_by(|a, b| a.total_cmp(b));
    let ns_per_op = samples[samples.len() / 2];
    let mb_per_s = bytes_per_op.map(|b| (b as f64) * 1000.0 / ns_per_op);
    BenchResult {
        name,
        ns_per_op,
        mb_per_s,
    }
}

fn measure_setup<S, B, F>(
    name: &'static str,
    bytes_per_op: Option<usize>,
    batch_ops: u64,
    mut setup: S,
    mut body: F,
) -> BenchResult
where
    S: FnMut() -> B,
    F: FnMut(&mut B),
{
    let warmup_start = Instant::now();
    while warmup_start.elapsed() < Duration::from_millis(40) {
        let mut state = setup();
        for _ in 0..batch_ops {
            body(&mut state);
        }
    }

    let mut samples = Vec::with_capacity(5);
    let target = Duration::from_millis(50);
    for _ in 0..5 {
        let mut total_ns = 0u128;
        let mut total_ops = 0u64;
        while total_ns < target.as_nanos() {
            let mut state = setup();
            let t0 = Instant::now();
            for _ in 0..batch_ops {
                body(&mut state);
            }
            total_ns += t0.elapsed().as_nanos();
            total_ops += batch_ops;
        }
        samples.push((total_ns as f64) / (total_ops as f64));
    }
    samples.sort_by(|a, b| a.total_cmp(b));
    let ns_per_op = samples[samples.len() / 2];
    let mb_per_s = bytes_per_op.map(|b| (b as f64) * 1000.0 / ns_per_op);
    BenchResult {
        name,
        ns_per_op,
        mb_per_s,
    }
}

fn fill_pattern(buf: &mut [u8], seed: u8) {
    for (i, b) in buf.iter_mut().enumerate() {
        *b = seed.wrapping_add((i as u8).wrapping_mul(31));
    }
}

fn ones_complement_ref(data: &[u8], mut sum: u64) -> u64 {
    for pair in data.chunks(2) {
        let hi = u64::from(pair[0]) << 8;
        let lo = pair.get(1).copied().map_or(0, u64::from);
        sum += hi + lo;
    }
    sum
}

fn fold_ref(mut sum: u64) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

fn build_tcp_ipv4_segment(seq: u32, payload_len: usize, flags: u8) -> Vec<u8> {
    let total = 40 + payload_len;
    let mut pkt = vec![0u8; total];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    pkt[6] = 0x40; // DF
    pkt[8] = 64; // TTL
    pkt[9] = 6; // TCP
    pkt[12..16].copy_from_slice(&[10, 0, 0, 1]);
    pkt[16..20].copy_from_slice(&[10, 0, 0, 2]);
    pkt[20..22].copy_from_slice(&44321u16.to_be_bytes());
    pkt[22..24].copy_from_slice(&5201u16.to_be_bytes());
    pkt[24..28].copy_from_slice(&seq.to_be_bytes());
    pkt[28..32].copy_from_slice(&1u32.to_be_bytes());
    pkt[32] = 5 << 4;
    pkt[33] = flags;
    pkt[34..36].copy_from_slice(&64240u16.to_be_bytes());
    fill_pattern(&mut pkt[40..], (seq & 0xff) as u8);

    let ip_csum = !fold_ref(ones_complement_ref(&pkt[..20], 0));
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    let mut tcp_sum = ones_complement_ref(&pkt[12..16], 0);
    tcp_sum = ones_complement_ref(&pkt[16..20], tcp_sum);
    tcp_sum += 6 + (20 + payload_len) as u64;
    let tcp_csum = !fold_ref(ones_complement_ref(&pkt[20..], tcp_sum));
    pkt[36..38].copy_from_slice(&tcp_csum.to_be_bytes());
    pkt
}

fn build_gso_super_packet(segments: usize, gso_size: usize) -> ([u8; VNET_HDR_LEN], Vec<u8>) {
    let payload_len = segments * gso_size;
    let total = 40 + payload_len;
    let mut pkt = vec![0u8; total];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    pkt[6] = 0x40;
    pkt[8] = 64;
    pkt[9] = 6;
    pkt[12..16].copy_from_slice(&[10, 0, 0, 1]);
    pkt[16..20].copy_from_slice(&[10, 0, 0, 2]);
    pkt[20..22].copy_from_slice(&44321u16.to_be_bytes());
    pkt[22..24].copy_from_slice(&5201u16.to_be_bytes());
    pkt[24..28].copy_from_slice(&1000u32.to_be_bytes());
    pkt[28..32].copy_from_slice(&1u32.to_be_bytes());
    pkt[32] = 5 << 4;
    pkt[33] = 0x18; // PSH | ACK
    pkt[34..36].copy_from_slice(&64240u16.to_be_bytes());
    fill_pattern(&mut pkt[40..], 0x5a);

    let mut hdr = [0u8; VNET_HDR_LEN];
    hdr[0] = VIRTIO_NET_HDR_F_NEEDS_CSUM;
    hdr[1] = VIRTIO_NET_HDR_GSO_TCPV4;
    hdr[2..4].copy_from_slice(&40u16.to_le_bytes());
    hdr[4..6].copy_from_slice(&(gso_size as u16).to_le_bytes());
    hdr[6..8].copy_from_slice(&20u16.to_le_bytes());
    hdr[8..10].copy_from_slice(&16u16.to_le_bytes());
    (hdr, pkt)
}

fn build_allowed_ips() -> AllowedIPs<u32> {
    let mut table = AllowedIPs::new();
    table.insert(IpPrefix::V4(Ipv4Addr::new(0, 0, 0, 0), 0), 1);
    for a in 1u8..=16 {
        table.insert(IpPrefix::V4(Ipv4Addr::new(10, a, 0, 0), 16), u32::from(a));
        for b in 0u8..8 {
            table.insert(
                IpPrefix::V4(Ipv4Addr::new(10, a, b * 16, 0), 20),
                u32::from(a) * 100 + u32::from(b),
            );
            table.insert(
                IpPrefix::V4(Ipv4Addr::new(192, 168, a, b), 32),
                u32::from(a) * 1000 + u32::from(b),
            );
        }
    }
    table.insert(IpPrefix::V6(Ipv6Addr::UNSPECIFIED, 0), 1);
    for a in 1u16..=16 {
        table.insert(
            IpPrefix::V6(Ipv6Addr::new(0x2001, 0x0db8, a, 0, 0, 0, 0, 0), 48),
            u32::from(a),
        );
        for b in 0u16..8 {
            table.insert(
                IpPrefix::V6(Ipv6Addr::new(0x2001, 0x0db8, a, b, 0, 0, 0, 1), 128),
                u32::from(a) * 100 + u32::from(b),
            );
        }
    }
    table
}

fn should_run(filter: Option<&str>, name: &str) -> bool {
    match filter {
        Some(f) => name.contains(f),
        None => true,
    }
}

fn main() {
    let filter = std::env::args().skip(1).find(|a| !a.starts_with('-'));
    let mut results = Vec::new();

    macro_rules! run {
        ($name:expr, $bytes:expr, $expr:expr) => {
            if should_run(filter.as_deref(), $name) {
                results.push(measure($name, $bytes, $expr));
            }
        };
    }

    let key = [0x42u8; 32];
    let nonce_base = [0x11u8; 12];
    let aad = [0u8; 0];
    let stitched = ChaCha20Poly1305Cipher::new(&key);
    let portable = ChaCha20Poly1305Cipher::portable(&key);

    for &size in &[1280usize, 1420usize] {
        let mut pt = vec![0u8; size];
        fill_pattern(&mut pt, 0x33);
        let mut ct = vec![0u8; size + TAG_SIZE];
        let mut out = vec![0u8; size];
        stitched.seal(&mut ct, &nonce_base, &aad, &pt).unwrap();

        let (name_seal, name_in_place, name_open, name_new_in_place, name_new_open) =
            if size == 1280 {
                (
                    "aead/stitched_seal_1280B",
                    "aead/stitched_seal_in_place_1280B",
                    "aead/stitched_open_1280B",
                    "aead/new_stitched_seal_in_place_1280B",
                    "aead/new_stitched_open_1280B",
                )
            } else {
                (
                    "aead/stitched_seal_1420B",
                    "aead/stitched_seal_in_place_1420B",
                    "aead/stitched_open_1420B",
                    "aead/new_stitched_seal_in_place_1420B",
                    "aead/new_stitched_open_1420B",
                )
            };

        let mut dst = vec![0u8; size + TAG_SIZE];
        run!(name_seal, Some(size), |i| {
            let mut n = nonce_base;
            n[4..12].copy_from_slice(&i.to_le_bytes());
            stitched
                .seal(black_box(&mut dst), &n, &aad, black_box(&pt))
                .unwrap();
        });

        let mut buf = vec![0u8; size + TAG_SIZE];
        buf[..size].copy_from_slice(&pt);
        run!(name_in_place, Some(size), |i| {
            let mut n = nonce_base;
            n[4..12].copy_from_slice(&i.to_le_bytes());
            stitched
                .seal_in_place(black_box(&mut buf), &n, &aad, size)
                .unwrap();
        });

        run!(name_open, Some(size), |_| {
            stitched
                .open(black_box(&mut out), &nonce_base, &aad, black_box(&ct))
                .unwrap();
        });

        if size == 1420 {
            let mut plain = Vec::with_capacity(size);
            run!("aead/stitched_open_into_vec_1420B", Some(size), |_| {
                plain.clear();
                stitched
                    .open_into_vec(&mut plain, &nonce_base, &aad, black_box(&ct))
                    .unwrap();
                black_box(&plain);
            });
        }

        run!(name_new_in_place, Some(size), |i| {
            let mut n = nonce_base;
            n[4..12].copy_from_slice(&i.to_le_bytes());
            ChaCha20Poly1305Cipher::new(&key)
                .seal_in_place(black_box(&mut buf), &n, &aad, size)
                .unwrap();
        });

        run!(name_new_open, Some(size), |_| {
            ChaCha20Poly1305Cipher::new(&key)
                .open(black_box(&mut out), &nonce_base, &aad, black_box(&ct))
                .unwrap();
        });

        let (p_seal, p_open) = if size == 1280 {
            ("aead/portable_seal_1280B", "aead/portable_open_1280B")
        } else {
            ("aead/portable_seal_1420B", "aead/portable_open_1420B")
        };

        run!(p_seal, Some(size), |i| {
            let mut n = nonce_base;
            n[4..12].copy_from_slice(&i.to_le_bytes());
            portable
                .seal(black_box(&mut dst), &n, &aad, black_box(&pt))
                .unwrap();
        });

        run!(p_open, Some(size), |_| {
            portable
                .open(black_box(&mut out), &nonce_base, &aad, black_box(&ct))
                .unwrap();
        });
    }

    // AWG Header Protection (hdrprot)
    let hp_key = HeaderCipherKey::from_bytes([0x77u8; 32]);
    let hp_zero = HeaderCipherKey::from_bytes([0u8; 32]);
    let salt = [0x99u8; 12];
    let hp_cip = HeaderProtectionCipher::new(&hp_key, &salt).unwrap();
    let mut hp_hdr16 = [0xabu8; 16];
    let mut hp_init148 = [0xcdu8; 148];

    run!("hdrprot/cached_apply_16B", Some(16), |_| {
        hp_cip.apply(black_box(&mut hp_hdr16));
    });
    run!("hdrprot/cached_apply_148B", Some(148), |_| {
        hp_cip.apply(black_box(&mut hp_init148));
    });
    run!("hdrprot/protect_enabled_16B", Some(16), |_| {
        protect(&hp_key, &salt, black_box(&mut hp_hdr16));
    });
    run!("hdrprot/unprotect_enabled_148B", Some(148), |_| {
        unprotect(&hp_key, &salt, black_box(&mut hp_init148));
    });
    run!("hdrprot/protect_disabled_zero_key_16B", Some(16), |_| {
        protect(&hp_zero, &salt, black_box(&mut hp_hdr16));
    });
    run!("hdrprot/keystream_block_64B", Some(64), |_| {
        black_box(hp_cip.keystream_block());
    });
    let salts4 = [[0x11u8; 12], [0x22u8; 12], [0x33u8; 12], [0x44u8; 12]];
    let salt_refs = [&salts4[0], &salts4[1], &salts4[2], &salts4[3]];
    let mut hp_hdrs4 = [[0xabu8; 16]; 4];
    run!("hdrprot/apply_batch_16x4", Some(64), |_| {
        let [h0, h1, h2, h3] = &mut hp_hdrs4;
        apply_batch_16(
            &hp_key,
            salt_refs,
            [black_box(h0), black_box(h1), black_box(h2), black_box(h3)],
        );
    });
    run!("hdrprot/keystream_blocks_64x4", Some(256), |_| {
        black_box(keystream_blocks_x4(&hp_key, salt_refs));
    });

    // AWG ObfChain (I1..I5 from tests/interop/awg-config.a plus <d>/<ds>)
    let i1 = ObfChain::parse("<b 0xdeadbeef><r 128><t>")
        .unwrap()
        .unwrap();
    let i2 = ObfChain::parse("<rc 48>").unwrap().unwrap();
    let i3 = ObfChain::parse("<rd 16>").unwrap().unwrap();
    let i4 = ObfChain::parse("<dz 64>").unwrap().unwrap();
    let i5 = ObfChain::parse("<b 0x0a0b0c0d>").unwrap().unwrap();
    let ds_chain = ObfChain::parse("<ds>").unwrap().unwrap();

    let mut i1_buf = vec![0u8; i1.obfuscated_len(0)];
    let mut i2_buf = vec![0u8; i2.obfuscated_len(0)];
    let mut i3_buf = vec![0u8; i3.obfuscated_len(0)];
    let mut i4_buf = vec![0u8; i4.obfuscated_len(0)];
    let mut i5_buf = vec![0u8; i5.obfuscated_len(0)];
    let total_i1_i5_bytes =
        i1_buf.len() + i2_buf.len() + i3_buf.len() + i4_buf.len() + i5_buf.len();

    run!("obfchain/i1_obfuscate", Some(i1_buf.len()), |_| {
        i1.obfuscate(black_box(&mut i1_buf), &[]);
    });
    run!("obfchain/i2_rc48_obfuscate", Some(i2_buf.len()), |_| {
        i2.obfuscate(black_box(&mut i2_buf), &[]);
    });
    run!("obfchain/i3_rd16_obfuscate", Some(i3_buf.len()), |_| {
        i3.obfuscate(black_box(&mut i3_buf), &[]);
    });
    run!(
        "obfchain/i1_i5_all_obfuscate",
        Some(total_i1_i5_bytes),
        |_| {
            i1.obfuscate(black_box(&mut i1_buf), &[]);
            i2.obfuscate(black_box(&mut i2_buf), &[]);
            i3.obfuscate(black_box(&mut i3_buf), &[]);
            i4.obfuscate(black_box(&mut i4_buf), &[]);
            i5.obfuscate(black_box(&mut i5_buf), &[]);
        }
    );

    i1.obfuscate(&mut i1_buf, &[]);
    i2.obfuscate(&mut i2_buf, &[]);
    i3.obfuscate(&mut i3_buf, &[]);
    i4.obfuscate(&mut i4_buf, &[]);
    i5.obfuscate(&mut i5_buf, &[]);
    let mut empty_dst = [];
    run!(
        "obfchain/i1_i5_all_deobfuscate",
        Some(total_i1_i5_bytes),
        |_| {
            assert!(i1.deobfuscate(&mut empty_dst, black_box(&i1_buf)));
            assert!(i2.deobfuscate(&mut empty_dst, black_box(&i2_buf)));
            assert!(i3.deobfuscate(&mut empty_dst, black_box(&i3_buf)));
            assert!(i4.deobfuscate(&mut empty_dst, black_box(&i4_buf)));
            assert!(i5.deobfuscate(&mut empty_dst, black_box(&i5_buf)));
        }
    );

    let ds_src = [0x55u8; 148];
    let mut ds_buf = vec![0u8; ds_chain.obfuscated_len(ds_src.len())];
    let mut ds_out = vec![0u8; ds_chain.deobfuscated_len(ds_buf.len())];
    run!("obfchain/ds_148B_obfuscate", Some(ds_src.len()), |_| {
        ds_chain.obfuscate(black_box(&mut ds_buf), black_box(&ds_src));
    });
    ds_chain.obfuscate(&mut ds_buf, &ds_src);
    run!("obfchain/ds_148B_deobfuscate", Some(ds_buf.len()), |_| {
        assert!(ds_chain.deobfuscate(black_box(&mut ds_out), black_box(&ds_buf)));
    });

    // IPv4/TCP checksum & GSO segmentation & coalescing
    let tcp_seg = build_tcp_ipv4_segment(1000, 1380, 0x10);
    assert!(verify_tcp_ipv4_checksums(&tcp_seg));
    run!("gso/ones_complement_1420B", Some(tcp_seg.len()), |_| {
        black_box(ones_complement_checksum(black_box(&tcp_seg)));
    });
    run!(
        "gso/verify_tcp_ipv4_checksums_1420B",
        Some(tcp_seg.len()),
        |_| {
            assert!(black_box(verify_tcp_ipv4_checksums(black_box(&tcp_seg))));
        }
    );

    let (gso_hdr, gso_super) = build_gso_super_packet(16, 1380);
    let mut gso_scratch = Vec::with_capacity(1420);
    run!("gso/split_16x1420B", Some(gso_super.len()), |_| {
        gso_split(
            black_box(&gso_hdr),
            black_box(&gso_super),
            &mut gso_scratch,
            |seg| {
                black_box(seg);
            },
        )
        .unwrap();
    });

    let segs16: Vec<Vec<u8>> = (0..16)
        .map(|i| build_tcp_ipv4_segment(1000 + i * 1380, 1380, 0x10))
        .collect();
    let coalesced_bytes = segs16.iter().map(Vec::len).sum::<usize>();
    let mut coalescer = Coalescer::new();
    run!("gso/coalesce_16x1420B", Some(coalesced_bytes), |_| {
        for seg in &segs16 {
            assert_eq!(coalescer.push(black_box(seg)), Push::Absorbed);
        }
        black_box(coalescer.finish().unwrap());
        coalescer.clear();
    });

    let pure_ack = build_tcp_ipv4_segment(1000, 0, 0x10);
    run!("gso/coalesce_single_ack_40B", Some(pure_ack.len()), |_| {
        let _ = black_box(coalescer.push(black_box(&pure_ack)));
        if let Some(res) = coalescer.finish() {
            black_box(res);
            coalescer.clear();
        }
    });

    // AllowedIps lookup (IPv4 & IPv6)
    let table = build_allowed_ips();
    let v4_hit32 = IpAddr::V4(Ipv4Addr::new(192, 168, 7, 3));
    let v4_hit16 = IpAddr::V4(Ipv4Addr::new(10, 9, 250, 42));
    let v4_default = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
    let v6_hit128 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 7, 3, 0, 0, 0, 1));
    let v6_hit48 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 9, 0x1234, 0, 0, 0, 7));
    let v6_default = IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 1));

    run!("allowedips/lookup_v4_hit32", None, |_| {
        black_box(table.lookup(black_box(v4_hit32)));
    });
    run!("allowedips/lookup_v4_hit16", None, |_| {
        black_box(table.lookup(black_box(v4_hit16)));
    });
    run!("allowedips/lookup_v4_default", None, |_| {
        black_box(table.lookup(black_box(v4_default)));
    });
    run!("allowedips/lookup_v6_hit128", None, |_| {
        black_box(table.lookup(black_box(v6_hit128)));
    });
    run!("allowedips/lookup_v6_hit48", None, |_| {
        black_box(table.lookup(black_box(v6_hit48)));
    });
    run!("allowedips/lookup_v6_default", None, |_| {
        black_box(table.lookup(black_box(v6_default)));
    });

    // RateLimiter::allow (hit & miss)
    let mut rl_hit = RateLimiter::new();
    let hit_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let mut rl_now = Instant::now();
    assert!(rl_hit.allow(hit_ip, rl_now));
    run!("ratelimiter/allow_hit", None, |_| {
        rl_now += Duration::from_millis(50);
        assert!(black_box(rl_hit.allow(black_box(hit_ip), rl_now)));
    });

    if should_run(filter.as_deref(), "ratelimiter/allow_miss") {
        let ips: Vec<IpAddr> = (0..128u8)
            .map(|i| IpAddr::V4(Ipv4Addr::new(203, 0, 113, i)))
            .collect();
        let now = Instant::now();
        results.push(measure_setup(
            "ratelimiter/allow_miss",
            None,
            128,
            || (RateLimiter::new(), 0usize),
            |(rl, idx)| {
                let ip = ips[*idx];
                *idx += 1;
                assert!(black_box(rl.allow(black_box(ip), now)));
            },
        ));
    }

    // Dataplane hot micro-helpers (CSPRNG, UintRange, Peer::set_endpoint)
    let mut rnd32 = [0u8; 32];
    let mut rnd128 = [0u8; 128];
    run!("util/fill_crypto_random_32B", Some(32), |_| {
        fill_crypto_random(black_box(&mut rnd32));
    });
    run!("util/fill_crypto_random_128B", Some(128), |_| {
        fill_crypto_random(black_box(&mut rnd128));
    });

    let r_const = UintRange::from_u32(4, 4);
    let r_span = UintRange::from_u32(400_000, 400_100);
    run!("util/uint_range_pick_const", None, |_| {
        black_box(black_box(r_const).pick_one_random());
    });
    run!("util/uint_range_pick_span", None, |_| {
        black_box(black_box(r_span).pick_one_random());
    });

    let (tx, _rx) = event_channel();
    let peer = Peer::new(PublicKey::from_bytes([1u8; 32]), [2u8; 32], tx);
    let ep = Endpoint::parse("10.77.0.2:51830").unwrap();
    peer.set_endpoint(ep.clone());
    run!("peer/set_endpoint_unchanged", None, |_| {
        peer.set_endpoint(black_box(ep.clone()));
    });

    println!();
    println!("{:<42} {:>12} {:>12}", "benchmark", "ns/op", "MB/s");
    println!("{}", "-".repeat(68));
    for r in results {
        match r.mb_per_s {
            Some(mb) => println!("{:<42} {:>12.2} {:>12.1}", r.name, r.ns_per_op, mb),
            None => println!("{:<42} {:>12.2} {:>12}", r.name, r.ns_per_op, "-"),
        }
    }
    println!();
}
