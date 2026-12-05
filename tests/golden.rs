//! Byte-level golden-vector tests.
//!
//! The vectors in `tests/golden/vectors/` are produced by the Go reference
//! generator in `tools/golden` (`go run . -out ../../tests/golden/vectors`).
//! Every random field (ephemeral keys, indices, timestamp, cookie) is recorded
//! in the sibling `.json`, so these tests recompute the actual cryptography
//! rather than comparing random packet bytes blindly.
//!
//! Set `GOLDEN_VECTORS` to load a different directory (e.g. a scratch
//! regeneration in `/tmp`).

use std::path::PathBuf;
use std::time::Instant;

use amnezia_rs::awg::{HeaderProtectionCipher, ObfChain};
use amnezia_rs::crypto::{
    blake2s128, blake2s256_concat, ChaCha20Poly1305Cipher, HeaderCipherKey, PresharedKey,
    PrivateKey, PublicKey, XChaCha20Poly1305Cipher,
};
use amnezia_rs::device::noise::{
    initial_chain_key, initial_hash, kdf1, kdf2, kdf3, mix_hash, Handshake, MessageCookieReply,
    MessageInitiation, MessageResponse, MessageTransport, MESSAGE_TRANSPORT_HEADER_SIZE,
    WG_LABEL_COOKIE, WG_LABEL_MAC1, ZERO_NONCE,
};
use amnezia_rs::util::{hex_decode, hex_decode_exact, hex_encode};
use serde_json::Value;

fn vectors_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("GOLDEN_VECTORS") {
        return PathBuf::from(dir);
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/golden/vectors")
}

struct Vector {
    json: Value,
    bin: Vec<u8>,
}

fn load(name: &str) -> Vector {
    let dir = vectors_dir();
    let json_path = dir.join(format!("{name}.json"));
    let bin_path = dir.join(format!("{name}.bin"));
    let json: Value = serde_json::from_str(
        &std::fs::read_to_string(&json_path)
            .unwrap_or_else(|e| panic!("read {}: {e}", json_path.display())),
    )
    .unwrap_or_else(|e| panic!("parse {}: {e}", json_path.display()));
    let bin =
        std::fs::read(&bin_path).unwrap_or_else(|e| panic!("read {}: {e}", bin_path.display()));
    Vector { json, bin }
}

fn field<'a>(v: &'a Vector, key: &str) -> &'a Value {
    v.json
        .get(key)
        .unwrap_or_else(|| panic!("vector {} missing field {key}", v.json["kind"]))
}

fn hex_field(v: &Vector, key: &str) -> Vec<u8> {
    hex_decode(field(v, key).as_str().unwrap()).unwrap()
}

fn hex_opt(v: &Vector, key: &str) -> Option<Vec<u8>> {
    v.json
        .get(key)
        .and_then(|x| x.as_str())
        .map(|s| hex_decode(s).unwrap())
}

fn hex32(hex_str: &str) -> [u8; 32] {
    hex_decode_exact::<32>(hex_str).unwrap()
}

fn pubkey(v: &Vector, key: &str) -> PublicKey {
    PublicKey::from_hex(field(v, key).as_str().unwrap()).unwrap()
}

fn privkey(v: &Vector, key: &str) -> PrivateKey {
    PrivateKey::from_hex(field(v, key).as_str().unwrap()).unwrap()
}

fn psk(v: &Vector) -> PresharedKey {
    PresharedKey::from_hex(field(v, "preshared_key").as_str().unwrap()).unwrap()
}

fn u32_field(v: &Vector, key: &str) -> u32 {
    field(v, key).as_u64().unwrap() as u32
}

/// Recomputes MAC1 for a message whose last 32 bytes are `mac1 || mac2`.
fn recompute_mac1(recipient: &PublicKey, packet: &[u8]) -> [u8; 16] {
    let key = blake2s256_concat(WG_LABEL_MAC1.as_bytes(), recipient.as_bytes());
    let smac1 = packet.len() - 32;
    blake2s128(&key, &packet[..smac1])
}

/// Recomputes MAC2 (keyed by the 16-byte cookie) over `packet[..len-16]`.
fn recompute_mac2(cookie: &[u8], packet: &[u8]) -> [u8; 16] {
    let smac2 = packet.len() - 16;
    blake2s128(cookie, &packet[..smac2])
}

/// Replays the initiator side of the handshake from the recorded ephemerals and
/// returns the derived send key. Verifies the static, timestamp and empty AEADs
/// along the way.
fn derive_initiator_send_key(
    init: &Vector,
    resp: &Vector,
    msg_i: &MessageInitiation,
    msg_r: &MessageResponse,
) -> [u8; 32] {
    let init_priv = privkey(init, "initiator_static_private");
    let resp_pub = pubkey(init, "responder_static_public");
    let pre_shared = psk(init);

    let a_eph = privkey(init, "ephemeral_private");
    let a_eph_pub = pubkey(init, "ephemeral_public");
    let b_eph_pub = pubkey(resp, "ephemeral_public");
    assert_eq!(a_eph.public_key(), a_eph_pub, "recorded ephemeral mismatch");

    let mut hash = initial_hash();
    let mut ck = initial_chain_key();

    hash = mix_hash(&hash, resp_pub.as_bytes());
    hash = mix_hash(&hash, a_eph_pub.as_bytes());
    ck = kdf1(&ck, a_eph_pub.as_bytes());

    // Encrypted static key.
    let mut ss = a_eph.shared_secret(&resp_pub).unwrap();
    let (next_ck, mut key) = kdf2(&ck, &ss);
    ck = next_ck;
    ss.fill(0);
    let mut static_pt = [0u8; 32];
    ChaCha20Poly1305Cipher::new(&key)
        .open(&mut static_pt, &ZERO_NONCE, &hash, &msg_i.static_)
        .expect("initiation static must decrypt");
    key.fill(0);
    assert_eq!(
        static_pt,
        *init_priv.public_key().as_bytes(),
        "static plaintext"
    );
    hash = mix_hash(&hash, &msg_i.static_);

    // Encrypted timestamp.
    let mut ss = init_priv.shared_secret(&resp_pub).unwrap();
    let (next_ck, mut key) = kdf2(&ck, &ss);
    ck = next_ck;
    ss.fill(0);
    let mut timestamp = [0u8; 12];
    ChaCha20Poly1305Cipher::new(&key)
        .open(&mut timestamp, &ZERO_NONCE, &hash, &msg_i.timestamp)
        .expect("initiation timestamp must decrypt");
    key.fill(0);
    assert_eq!(
        timestamp.to_vec(),
        hex_field(init, "timestamp"),
        "timestamp plaintext"
    );
    hash = mix_hash(&hash, &msg_i.timestamp);

    // Response: finish the 3-way DH and authenticate the empty payload.
    hash = mix_hash(&hash, b_eph_pub.as_bytes());
    ck = kdf1(&ck, b_eph_pub.as_bytes());
    let mut ss = a_eph.shared_secret(&b_eph_pub).unwrap();
    ck = kdf1(&ck, &ss);
    ss.fill(0);
    let mut ss = init_priv.shared_secret(&b_eph_pub).unwrap();
    ck = kdf1(&ck, &ss);
    ss.fill(0);
    let (next_ck, tau, mut key) = kdf3(&ck, pre_shared.as_bytes());
    ck = next_ck;
    hash = mix_hash(&hash, &tau);
    let mut empty: [u8; 0] = [];
    ChaCha20Poly1305Cipher::new(&key)
        .open(&mut empty, &ZERO_NONCE, &hash, &msg_r.empty)
        .expect("response empty payload must authenticate");
    key.fill(0);

    let (send_key, _recv_key) = kdf2(&ck, &[]);
    send_key
}

#[test]
fn initiation_macs_and_full_handshake_decrypt() {
    let init = load("initiation");
    let msg = MessageInitiation::from_bytes(&init.bin).unwrap();

    // MAC1 must recompute against the responder's public key.
    let expected = recompute_mac1(&pubkey(&init, "recipient_public"), &init.bin);
    assert_eq!(expected, msg.mac1, "initiation mac1");
    assert_eq!(msg.mac2, [0u8; 16], "initiation mac2 (no cookie yet)");

    // MAC1 must actually cover the packet: flipping a covered byte breaks it.
    let mut tampered = init.bin.clone();
    tampered[20] ^= 0x40;
    assert_ne!(
        recompute_mac1(&pubkey(&init, "recipient_public"), &tampered),
        msg.mac1
    );

    // Full responder-side consume: decrypts static + timestamp and checks
    // replay/flood state.
    let init_pub = pubkey(&init, "initiator_static_public");
    let resp_priv = privkey(&init, "responder_static_private");
    let ss = resp_priv.shared_secret(&init_pub).unwrap();
    let mut hs = Handshake::new(psk(&init), init_pub, ss);
    let consumed = hs
        .consume_initiation(&resp_priv, &msg, Instant::now())
        .expect("responder must consume initiation");
    assert_eq!(consumed.peer_static, init_pub);
    assert_eq!(consumed.sender, u32_field(&init, "sender"));
    assert_eq!(
        consumed.timestamp.to_bytes().to_vec(),
        hex_field(&init, "timestamp")
    );

    // A tampered static field must be rejected.
    let mut bad = msg;
    bad.static_[0] ^= 0x01;
    let mut hs2 = Handshake::new(psk(&init), init_pub, ss);
    assert!(hs2
        .consume_initiation(&resp_priv, &bad, Instant::now())
        .is_err());
}

#[test]
fn response_macs_and_full_initiator_transcript() {
    let init = load("initiation");
    let resp = load("response");
    let msg_i = MessageInitiation::from_bytes(&init.bin).unwrap();
    let msg_r = MessageResponse::from_bytes(&resp.bin).unwrap();

    let expected = recompute_mac1(&pubkey(&resp, "recipient_public"), &resp.bin);
    assert_eq!(expected, msg_r.mac1, "response mac1");
    assert_eq!(msg_r.mac2, [0u8; 16], "response mac2 (no cookie yet)");

    // Replay the whole initiator transcript and derive the transport key.
    let derived = derive_initiator_send_key(&init, &resp, &msg_i, &msg_r);

    // Cross-check against the key the Go device actually used.
    let t0 = load("transport_0");
    assert_eq!(derived.to_vec(), hex_field(&t0, "key"), "derived send key");
}

#[test]
fn cookie_reply_decrypts_and_retry_adds_valid_mac2() {
    let cookie_vec = load("cookie_reply");
    let reply = MessageCookieReply::from_bytes(&cookie_vec.bin).unwrap();

    let b_pub = pubkey(&cookie_vec, "recipient_public");
    let enc_key = blake2s256_concat(WG_LABEL_COOKIE.as_bytes(), b_pub.as_bytes());
    let aad = hex_field(&cookie_vec, "cookie_aad");
    let mut cookie = [0u8; 16];
    XChaCha20Poly1305Cipher::new(&enc_key)
        .open(&mut cookie, &reply.nonce, &aad, &reply.cookie)
        .expect("cookie reply must decrypt");
    assert_eq!(
        cookie.to_vec(),
        hex_field(&cookie_vec, "cookie"),
        "cookie plaintext"
    );

    // Wrong AAD must fail.
    let mut bad_aad = aad.clone();
    bad_aad[0] ^= 1;
    assert!(XChaCha20Poly1305Cipher::new(&enc_key)
        .open(&mut cookie, &reply.nonce, &bad_aad, &reply.cookie)
        .is_err());

    // The retry initiation carries MAC2 keyed by the recovered cookie.
    let retry = load("initiation_retry");
    let msg = MessageInitiation::from_bytes(&retry.bin).unwrap();
    assert_eq!(
        recompute_mac1(&pubkey(&retry, "recipient_public"), &retry.bin),
        msg.mac1,
        "retry mac1"
    );
    assert_eq!(recompute_mac2(&cookie, &retry.bin), msg.mac2, "retry mac2");
    assert_ne!(msg.mac2, [0u8; 16]);
}

#[test]
fn transport_vectors_decrypt_and_reject_tampering() {
    let init = load("initiation");
    let resp = load("response");
    let msg_i = MessageInitiation::from_bytes(&init.bin).unwrap();
    let msg_r = MessageResponse::from_bytes(&resp.bin).unwrap();
    let derived = derive_initiator_send_key(&init, &resp, &msg_i, &msg_r);

    for counter in 0u64..3 {
        let tv = load(&format!("transport_{counter}"));
        let msg = MessageTransport::from_bytes(&tv.bin).unwrap();
        assert_eq!(msg.counter, counter, "transport counter");
        assert_eq!(
            msg.receiver,
            u32_field(&tv, "receiver"),
            "transport receiver"
        );

        let key = hex32(tv.json["key"].as_str().unwrap());
        assert_eq!(
            key, derived,
            "transport key matches full-handshake derivation"
        );

        let expected_plaintext = hex_opt(&tv, "plaintext").unwrap_or_default();
        let mut plaintext = vec![0u8; msg.content.len() - 16];
        ChaCha20Poly1305Cipher::new(&key)
            .open(&mut plaintext, &counter_nonce(counter), &[], &msg.content)
            .unwrap_or_else(|e| panic!("transport_{counter} decrypt: {e:?}"));
        assert_eq!(
            plaintext, expected_plaintext,
            "transport_{counter} plaintext"
        );

        // Tampering with the ciphertext or tag must be rejected.
        let mut bad = msg.content.clone();
        bad[0] ^= 0x01;
        assert!(ChaCha20Poly1305Cipher::new(&key)
            .open(&mut plaintext, &counter_nonce(counter), &[], &bad)
            .is_err());
        let mut bad_tag = msg.content.clone();
        let last = bad_tag.len() - 1;
        bad_tag[last] ^= 0x01;
        assert!(ChaCha20Poly1305Cipher::new(&key)
            .open(&mut plaintext, &counter_nonce(counter), &[], &bad_tag)
            .is_err());
    }
}

fn counter_nonce(counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    nonce
}

/// Cross-checks the Rust obf chain against the Go reference vectors emitted by
/// `tools/golden` (`gen_obf.go` -> `obf.json`).
///
/// Deterministic tags (`b`/`d`/`ds`/`dz`/`t`) must reproduce byte-for-byte,
/// including the injected timestamp. Random tags (`r`/`rc`/`rd`) are checked for
/// the recorded length plus the charset/digit post-processing only, since Go
/// reads `crypto/rand`.
#[test]
fn obf_vectors_match_go_reference() {
    let dir = vectors_dir();
    let path = dir.join("obf.json");
    let json: Value = serde_json::from_str(
        &std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display())),
    )
    .unwrap_or_else(|e| panic!("parse {}: {e}", path.display()));
    let entries = json["entries"].as_array().expect("entries array");
    assert!(!entries.is_empty(), "no obf entries");

    for entry in entries {
        let tag = entry["tag"].as_str().unwrap();
        let arg = entry["arg"].as_str().unwrap();
        let src = hex_decode(entry["src"].as_str().unwrap()).unwrap();
        assert_eq!(src.len(), entry["src_len"].as_u64().unwrap() as usize);
        let spec = if arg.is_empty() {
            format!("<{tag}>")
        } else {
            format!("<{tag} {arg}>")
        };
        let now = entry
            .get("now")
            .and_then(Value::as_u64)
            .map(|v| v as u32)
            .unwrap_or(0);

        let chain = ObfChain::parse_seeded(&spec, 0, now)
            .unwrap_or_else(|e| panic!("parse {spec}: {e}"))
            .unwrap_or_else(|| panic!("{spec} produced no chain"));

        let obf_len = entry["obf_len"].as_u64().unwrap() as usize;
        assert_eq!(chain.obfuscated_len(src.len()), obf_len, "spec {spec}");

        let mut dst = vec![0u8; obf_len];
        chain.obfuscate(&mut dst, &src);
        assert_eq!(
            chain.deobfuscated_len(dst.len()),
            entry["deobf_len"].as_u64().unwrap() as usize,
            "spec {spec}"
        );

        let mut back = vec![0u8; chain.deobfuscated_len(dst.len())];
        assert!(
            chain.deobfuscate(&mut back, &dst),
            "spec {spec} deobfuscate"
        );

        if entry["random"].as_bool().unwrap() {
            match tag {
                "rc" => assert!(
                    dst.iter().all(|b| b.is_ascii_alphabetic()),
                    "spec {spec} charset"
                ),
                "rd" => assert!(dst.iter().all(|b| b.is_ascii_digit()), "spec {spec} digits"),
                _ => {}
            }
        } else {
            let out = entry["out"].as_str().unwrap_or("");
            assert_eq!(hex_encode(&dst), out, "spec {spec} byte mismatch");
            match tag {
                "d" | "ds" => assert_eq!(back, src, "spec {spec} roundtrip"),
                _ => assert!(back.is_empty(), "spec {spec} dynamic payload"),
            }
        }
    }
}

#[test]
fn hdrprot_vectors_match_go_reference() {
    let dir = vectors_dir();
    let path = dir.join("hdrprot.json");
    let json: Value = serde_json::from_str(
        &std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display())),
    )
    .unwrap_or_else(|e| panic!("parse {}: {e}", path.display()));

    let key = HeaderCipherKey::from_bytes(hex32(json["key"].as_str().unwrap()));
    assert!(!key.is_zero());
    let entries = json["entries"].as_array().expect("entries array");
    assert_eq!(entries.len(), 4, "one entry per message kind");

    for entry in entries {
        let kind = entry["kind"].as_str().unwrap();
        let pad = hex_decode(entry["pad"].as_str().unwrap()).unwrap();
        let message = hex_decode(entry["message"].as_str().unwrap()).unwrap();
        let protected = hex_decode(entry["protected"].as_str().unwrap()).unwrap();
        let trailer = hex_decode(entry["trailer"].as_str().unwrap()).unwrap();
        assert!(
            pad.len() >= 12,
            "kind {kind}: S-pad must supply a 12-byte nonce"
        );

        // The XOR slice depends on the kind: initiation/response/cookie protect
        // the whole packed message; transport protects only the 16-byte
        // Type/Receiver/Counter header (`send.go:170,227,275,594,640`).
        match kind {
            "transport" => {
                assert_eq!(
                    message.len(),
                    MESSAGE_TRANSPORT_HEADER_SIZE,
                    "transport HP covers exactly the 16-byte header"
                );
                assert!(
                    !trailer.is_empty(),
                    "transport must carry an untouched sealed body"
                );
            }
            "initiation" | "response" | "cookie" => {
                assert!(
                    !message.is_empty(),
                    "kind {kind}: whole-message protection expected"
                );
            }
            other => panic!("unexpected kind {other}"),
        }

        // The nonce is the first 12 bytes of the S-pad, per
        // `send.go:165,222,270,632`.
        let salt: [u8; 12] = pad[..12].try_into().unwrap();
        let cip = HeaderProtectionCipher::new(&key, &salt).expect("key set");
        assert!(
            HeaderProtectionCipher::from_pad(&key, &pad).is_some(),
            "kind {kind}: from_pad"
        );

        let mut buf = Vec::with_capacity(pad.len() + message.len() + trailer.len());
        buf.extend_from_slice(&pad);
        buf.extend_from_slice(&message);
        buf.extend_from_slice(&trailer);
        let (m_off, t_off) = (pad.len(), pad.len() + message.len());

        cip.apply(&mut buf[m_off..t_off]);
        assert_eq!(
            hex_encode(&buf[m_off..t_off]),
            hex_encode(&protected),
            "kind {kind}: protected bytes mismatch"
        );
        assert_eq!(&buf[..m_off], &pad[..], "kind {kind}: pad touched");
        assert_eq!(&buf[t_off..], &trailer[..], "kind {kind}: trailer touched");

        cip.apply(&mut buf[m_off..t_off]);
        assert_eq!(&buf[m_off..t_off], &message[..], "kind {kind}: roundtrip");
    }
}

#[test]
fn vector_inventory_is_complete() {
    for name in [
        "initiation",
        "response",
        "cookie_reply",
        "initiation_retry",
        "transport_0",
        "transport_1",
        "transport_2",
    ] {
        let v = load(name);
        assert!(!v.bin.is_empty(), "{name} bin empty");
        assert!(!v.json["kind"].as_str().unwrap().is_empty());
        assert_eq!(v.json["file"].as_str().unwrap(), format!("{name}.bin"));
        // A couple of sanity checks on the committed static labels.
        assert!(v.json["initiator_static_public"].as_str().is_some());
        assert!(v.json["responder_static_public"].as_str().is_some());
    }
    // Keep the hex helper exercised.
    assert_eq!(hex_encode(&[0x00, 0xff]), "00ff");
}

/// Full end-to-end round-trip with non-default AmneziaWG parameters all active
/// simultaneously: `S1..S4 > 0` (distinct wire sizes), custom `H1..H4` ranges,
/// non-zero `header_protection_key`, `random_trailers = true`, and a multi-tag
/// `I1` chain. Exercises initiation, `I1`, under-load bounded cookie challenge,
/// retry initiation, response, and encrypted transport data between two live
/// loopback devices.
#[test]
fn non_default_awg_full_roundtrip_with_hp_trailers_and_multitag_i1() {
    use std::net::UdpSocket;
    use std::time::Duration;

    use amnezia_rs::conn::{Endpoint, IpFamily, UdpBind};
    use amnezia_rs::device::allowedips::IpPrefix;
    use amnezia_rs::device::device::{Device, Logger};
    use amnezia_rs::util::UintRange;

    let make_params = || {
        let mut p = amnezia_rs::device::device::AwgParams::default();
        p.s1 = 16; // 16 + 148 = 164
        p.s2 = 24; // 24 + 92  = 116
        p.s3 = 32; // 32 + 64  = 96
        p.s4 = 20;
        p.h1 = UintRange::from_u32(1000, 1999);
        p.h2 = UintRange::from_u32(2000, 2999);
        p.h3 = UintRange::from_u32(3000, 3999);
        p.h4 = UintRange::from_u32(4000, 4999);
        p.jc = 2;
        p.jmin = 40;
        p.jmax = 80;
        p.header_protection_key = HeaderCipherKey::from_bytes(core::array::from_fn(|i| {
            (i as u8).wrapping_mul(13).wrapping_add(5)
        }));
        p.random_trailers = true;
        p.disable_cookies = false;
        p.ipackets[0] = ObfChain::parse("<b 0xdeadbeef><t><r 16><rc 8><rd 6>").unwrap();
        p.validate().unwrap();
        p
    };

    let params = make_params();
    // Verify multi-tag I1 chain produces the expected byte layout.
    let i1 = params.ipackets[0].as_ref().unwrap();
    assert_eq!(i1.obfuscated_len(0), 4 + 4 + 16 + 8 + 6);
    let mut i1_buf = vec![0u8; i1.obfuscated_len(0)];
    i1.obfuscate(&mut i1_buf, &[]);
    assert_eq!(&i1_buf[..4], &[0xde, 0xad, 0xbe, 0xef]);
    assert!(i1_buf[24..32].iter().all(|b| b.is_ascii_alphabetic()));
    assert!(i1_buf[32..38].iter().all(|b| b.is_ascii_digit()));
    assert!(i1.deobfuscate(&mut [], &i1_buf));

    // Set up two live loopback devices with the full non-default AWG profile.
    let a_priv = PrivateKey::from_bytes([0x21u8; 32]);
    let b_priv = PrivateKey::from_bytes([0x42u8; 32]);
    let a_pub = a_priv.public_key();
    let b_pub = b_priv.public_key();
    let psk = PresharedKey::from_bytes([0x63u8; 32]);

    let (bind_a, port_a) = UdpBind::open(0).unwrap();
    let (bind_b, port_b) = UdpBind::open(0).unwrap();

    let mut dev_a = Device::new(None, Some(bind_a), Logger::new());
    let mut dev_b = Device::new(None, Some(bind_b), Logger::new());
    dev_a.set_private_key(a_priv);
    dev_b.set_private_key(b_priv);
    *dev_a.params_mut() = make_params();
    *dev_b.params_mut() = make_params();

    dev_a.new_peer(b_pub).unwrap();
    dev_a.lookup_peer(&b_pub).unwrap().set_preshared_key(psk);
    dev_a
        .lookup_peer(&b_pub)
        .unwrap()
        .set_endpoint(Endpoint::parse(&format!("127.0.0.1:{port_b}")).unwrap());
    dev_a.add_allowed_ip(
        &b_pub,
        IpPrefix::from_addr("10.10.0.2".parse().unwrap(), 32),
    );

    dev_b.new_peer(a_pub).unwrap();
    dev_b.lookup_peer(&a_pub).unwrap().set_preshared_key(psk);
    dev_b
        .lookup_peer(&a_pub)
        .unwrap()
        .set_endpoint(Endpoint::parse(&format!("127.0.0.1:{port_a}")).unwrap());
    dev_b.add_allowed_ip(
        &a_pub,
        IpPrefix::from_addr("10.10.0.1".parse().unwrap(), 32),
    );

    dev_a.up().unwrap();
    dev_b.up().unwrap();

    // First verify I1 + junk + protected trailed initiation leave on the wire.
    let spy = UdpSocket::bind("127.0.0.1:0").unwrap();
    spy.set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let spy_port = spy.local_addr().unwrap().port();
    dev_a
        .lookup_peer(&b_pub)
        .unwrap()
        .set_endpoint(Endpoint::parse(&format!("127.0.0.1:{spy_port}")).unwrap());
    dev_a.send_handshake_initiation(&b_pub, false);

    let mut captured = Vec::new();
    let mut buf = [0u8; 2048];
    while let Ok(n) = spy.recv(&mut buf) {
        captured.push(buf[..n].to_vec());
        if captured.len() == 4 {
            spy.set_read_timeout(Some(Duration::from_millis(20)))
                .unwrap();
        }
    }
    spy.set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    // Expect 1 (I1) + 2 (Jc) + 1 (Initiation) = 4 datagrams.
    assert_eq!(captured.len(), 4, "expected I1 + 2 junk + initiation");
    assert_eq!(&captured[0][..4], &[0xde, 0xad, 0xbe, 0xef]);
    assert!(captured[3].len() >= 16 + 148);
    // First initiation must carry an all-zero MAC2 before the cookie challenge.
    let mut unmasked_init1 = captured[3][16..16 + 148].to_vec();
    HeaderProtectionCipher::from_pad(&params.header_protection_key, &captured[3][..16])
        .unwrap()
        .apply(&mut unmasked_init1);
    assert_eq!(
        MessageInitiation::from_bytes(&unmasked_init1).unwrap().mac2,
        [0u8; 16],
        "first initiation must not carry MAC2"
    );

    // Put dev_b genuinely under load via a burst of QUEUE_HANDSHAKE_SIZE / 8
    // AWG-protected initiations (127 invalid-MAC1 + 1 valid-MAC1 so we only
    // spend 1 cookie_ratelimiter token and 0 valid-MAC2 ratelimiter tokens).
    let load_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut invalid_mac1_init = vec![0xAAu8; 16 + 148];
    invalid_mac1_init[16..20].copy_from_slice(&1500u32.to_le_bytes());
    HeaderProtectionCipher::from_pad(&params.header_protection_key, &invalid_mac1_init[..16])
        .unwrap()
        .apply(&mut invalid_mac1_init[16..16 + 148]);
    let mut valid_mac1_init = vec![0xBBu8; 16 + 148];
    valid_mac1_init[16..20].copy_from_slice(&1500u32.to_le_bytes());
    let mac1 = recompute_mac1(&b_pub, &valid_mac1_init[16..16 + 148]);
    valid_mac1_init[16 + 148 - 32..16 + 148 - 16].copy_from_slice(&mac1);
    HeaderProtectionCipher::from_pad(&params.header_protection_key, &valid_mac1_init[..16])
        .unwrap()
        .apply(&mut valid_mac1_init[16..16 + 148]);
    for _ in 0..(amnezia_rs::device::device::QUEUE_HANDSHAKE_SIZE / 8 - 1) {
        load_sock
            .send_to(&invalid_mac1_init, ("127.0.0.1", port_b))
            .unwrap();
    }
    load_sock
        .send_to(&valid_mac1_init, ("127.0.0.1", port_b))
        .unwrap();
    dev_b.recv_from_bind(IpFamily::V4);
    assert!(
        dev_b.is_under_load_at(Instant::now()),
        "dev_b must be under load after QUEUE_HANDSHAKE_SIZE/8 handshake drain"
    );

    // Exercise the under-load cookie challenge through `handle_udp_packet`:
    // 1. Feed captured[3] (no MAC2) from spy_ep so we can inspect the bounded
    //    AWG-protected cookie reply on the wire.
    let spy_ep = Endpoint::parse(&format!("127.0.0.1:{spy_port}")).unwrap();
    dev_b.handle_udp_packet(&captured[3], spy_ep, Instant::now());
    assert!(
        dev_b
            .lookup_peer(&a_pub)
            .unwrap()
            .keypairs()
            .incoming()
            .is_none(),
        "under-load dev_b must reject initiation without MAC2"
    );
    let n = spy
        .recv(&mut buf)
        .expect("under-load B must automatically send an AWG-protected cookie reply");
    let cookie_wire = buf[..n].to_vec();
    assert!(
        cookie_wire.len() >= 32 + 64 && cookie_wire.len() <= captured[3].len(),
        "cookie reply len {} out of bounds [96..={}]",
        cookie_wire.len(),
        captured[3].len()
    );

    // 2. Feed captured[3] from A's real endpoint `from_a` so B issues a cookie
    //    bound to `from_a` directly to A's bind, and A consumes it via
    //    `recv_from_bind`.
    let from_a = Endpoint::parse(&format!("127.0.0.1:{port_a}")).unwrap();
    dev_b.handle_udp_packet(&captured[3], from_a.clone(), Instant::now());
    assert!(
        dev_b
            .lookup_peer(&a_pub)
            .unwrap()
            .keypairs()
            .incoming()
            .is_none(),
        "under-load dev_b must still reject MAC2-less initiation from A"
    );
    let cookie_deadline = Instant::now() + Duration::from_secs(2);
    while !dev_a
        .lookup_peer(&b_pub)
        .unwrap()
        .cookie_generator()
        .has_cookie()
    {
        assert!(
            Instant::now() < cookie_deadline,
            "A did not consume cookie reply from B"
        );
        dev_a.recv_from_bind(IpFamily::V4);
        std::thread::sleep(Duration::from_millis(1));
    }

    // 3. Rewind A's rekey-min-timeout stamp and retry initiation to spy so we
    //    verify the retry carries a non-zero MAC2 derived from the cookie reply.
    if let Some(past) = Instant::now().checked_sub(Duration::from_secs(10)) {
        dev_a
            .lookup_peer(&b_pub)
            .unwrap()
            .set_last_sent_handshake(past);
    }
    dev_a.send_handshake_initiation(&b_pub, true);
    let mut retry_captured = Vec::new();
    while let Ok(n) = spy.recv(&mut buf) {
        retry_captured.push(buf[..n].to_vec());
        if retry_captured.len() == 4 {
            spy.set_read_timeout(Some(Duration::from_millis(20)))
                .unwrap();
        }
    }
    assert_eq!(
        retry_captured.len(),
        4,
        "expected I1 + 2 junk + retry initiation"
    );
    let mut unmasked_init2 = retry_captured[3][16..16 + 148].to_vec();
    HeaderProtectionCipher::from_pad(&params.header_protection_key, &retry_captured[3][..16])
        .unwrap()
        .apply(&mut unmasked_init2);
    assert_ne!(
        MessageInitiation::from_bytes(&unmasked_init2).unwrap().mac2,
        [0u8; 16],
        "retry initiation must carry non-zero MAC2 after consuming cookie reply"
    );

    // 4. Point A back at B and feed the MAC2-authenticated retry while B is
    //    STILL under load: B must accept it and send a protected Response!
    dev_a
        .lookup_peer(&b_pub)
        .unwrap()
        .set_endpoint(Endpoint::parse(&format!("127.0.0.1:{port_b}")).unwrap());
    assert!(
        dev_b.is_under_load_at(Instant::now()),
        "dev_b should still be under load when accepting MAC2 retry"
    );
    dev_b.handle_udp_packet(&retry_captured[3], from_a, Instant::now());
    assert!(
        dev_b
            .lookup_peer(&a_pub)
            .unwrap()
            .keypairs()
            .incoming()
            .is_some(),
        "under-load dev_b must accept retry initiation with valid MAC2"
    );

    // B sent a protected, trailed Response to A; receive it on A, then receive
    // A's confirmation keepalive on B.
    let deadline = Instant::now() + Duration::from_secs(2);
    while dev_a
        .lookup_peer(&b_pub)
        .unwrap()
        .keypairs()
        .current()
        .is_none()
    {
        assert!(Instant::now() < deadline, "A did not receive AWG response");
        dev_a.recv_from_bind(IpFamily::V4);
        std::thread::sleep(Duration::from_millis(2));
    }
    while dev_b
        .lookup_peer(&a_pub)
        .unwrap()
        .keypairs()
        .current()
        .is_none()
    {
        assert!(
            Instant::now() < deadline,
            "B did not receive AWG keepalive confirmation"
        );
        dev_b.recv_from_bind(IpFamily::V4);
        std::thread::sleep(Duration::from_millis(2));
    }

    // Exchange an IPv4 transport data packet with S4 + HP + random_trailers enabled.
    let mut ipv4 = vec![0u8; 64];
    let total_len = ipv4.len() as u16;
    ipv4[0] = 0x45;
    ipv4[2..4].copy_from_slice(&total_len.to_be_bytes());
    ipv4[12..16].copy_from_slice(&[10, 10, 0, 1]);
    ipv4[16..20].copy_from_slice(&[10, 10, 0, 2]);
    let rx_before = dev_b.lookup_peer(&a_pub).unwrap().rx_bytes();
    dev_a.handle_tun_packet(&ipv4);
    while dev_b.lookup_peer(&a_pub).unwrap().rx_bytes() == rx_before {
        assert!(
            Instant::now() < deadline,
            "B did not decrypt AWG transport data"
        );
        dev_b.recv_from_bind(IpFamily::V4);
        std::thread::sleep(Duration::from_millis(2));
    }

    dev_a.close();
    dev_b.close();
}
