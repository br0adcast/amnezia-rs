//! `amnezia-rs convert` as the container's entrypoint runs it: the files it
//! writes, their mode, and the notes on standard error.

use std::io::Write;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_amnezia-rs");

/// Builds a 32-byte deterministic base64 test key from `[start..start+32]`.
fn seq_b64(start: u8) -> String {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes: [u8; 32] = std::array::from_fn(|i| start.wrapping_add(i as u8));
    let mut out = String::with_capacity(44);
    for chunk in bytes.chunks(3) {
        let (b0, b1) = (chunk[0] as usize, chunk[1] as usize);
        let b2 = chunk.get(2).copied().unwrap_or(0) as usize;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64[(n >> 18) & 0x3f] as char);
        out.push(B64[(n >> 12) & 0x3f] as char);
        out.push(B64[(n >> 6) & 0x3f] as char);
        out.push(if chunk.len() == 3 {
            B64[n & 0x3f] as char
        } else {
            '='
        });
    }
    out
}

/// A bare client config without a tunnel address (synthetic test keys).
fn no_address_json() -> String {
    let priv_key = "11".repeat(32);
    let pub_key = "22".repeat(32);
    format!(
        r#"{{"client_priv_key":"{priv_key}","server_pub_key":"{pub_key}","endpoint":"192.0.2.9:1234"}}"#
    )
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("awg-convert-cli-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run(args: &[&str], stdin: Option<&str>) -> Output {
    let mut child = Command::new(BIN)
        .arg("convert")
        .args(args)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(text) = stdin {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(text.as_bytes())
            .unwrap();
    }
    child.wait_with_output().unwrap()
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn expected_awg_client_uapi() -> String {
    // Deterministic synthetic fixture keys from tests/fixtures/amnezia_awg_client.json
    // (documented in tests/fixtures/README.md).
    let priv_hex: String = [
        0xa0u8, 0xb1, 0xc2, 0xd3, 0xe4, 0xf5, 0x06, 0x17, 0x28, 0x39, 0x4a, 0x5b, 0x6c, 0x7d, 0x8e,
        0x9f, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
        0xee, 0x5f,
    ]
    .iter()
    .map(|b| format!("{b:02x}"))
    .collect();
    let hpk_hex: String = (0u8..16)
        .cycle()
        .take(32)
        .map(|n| format!("{n:x}{n:x}"))
        .collect();
    let server_pub_hex = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9";
    let psk_hex = "22".repeat(32);
    format!(
        "mtu=1280\n\
private_key={priv_hex}\n\
jc=5\n\
jmin=500\n\
jmax=1000\n\
s1=15\n\
s2=18\n\
s3=20\n\
s4=25\n\
h1=123456-123500\n\
h2=67543-67550\n\
h3=123123-123200\n\
h4=32345-32350\n\
i1=<b 0xf6ab3267fa>\n\
i2=<r 10>\n\
header_protection_key={hpk_hex}\n\
content_padding_addition=10-20\n\
rekey_after_time=100-200\n\
rekey_timeout=5-10\n\
reject_after_time=180-200\n\
keepalive_timeout=10-15\n\
max_handshake_attempts=18\n\
random_trailers=true\n\
disable_cookies=true\n\
public_key={server_pub_hex}\n\
preshared_key={psk_hex}\n\
endpoint=192.0.2.1:51820\n\
persistent_keepalive_interval=25\n\
allowed_ip=0.0.0.0/0\n\
allowed_ip=::/0\n"
    )
}

#[test]
fn writes_the_profile_and_the_addresses_with_mode_0600() {
    let dir = scratch("files");
    let (out, addr) = (dir.join("awg0.conf"), dir.join("awg0.addr"));
    std::fs::write(&out, "old").unwrap();
    std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o644)).unwrap();
    let input = fixture("amnezia_awg_client.json");
    let output = run(
        &[
            input.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
            "--address-out",
            addr.to_str().unwrap(),
        ],
        None,
    );
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        std::fs::read_to_string(&out).unwrap(),
        expected_awg_client_uapi()
    );
    assert_eq!(std::fs::read_to_string(&addr).unwrap(), "10.8.1.2/32\n");
    assert_eq!((mode(&out), mode(&addr)), (0o600, 0o600));
    assert_eq!(stderr(&output), "note: input: Amnezia JSON export\n");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn no_mtu_leaves_the_line_out_and_says_so() {
    let dir = scratch("no-mtu");
    let out = dir.join("awg0.conf");
    let input = fixture("amnezia_awg_client.json");
    let output = run(
        &[
            input.to_str().unwrap(),
            "--no-mtu",
            "--out",
            out.to_str().unwrap(),
        ],
        None,
    );
    assert!(output.status.success(), "{}", stderr(&output));
    let text = std::fs::read_to_string(&out).unwrap();
    let expected = expected_awg_client_uapi();
    let expected = expected.strip_prefix("mtu=1280\n").unwrap();
    assert_eq!(text, expected);
    assert_eq!(
        stderr(&output),
        "note: input: Amnezia JSON export\nnote: mtu 1280 from the profile left out\n"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reads_standard_input_for_a_dash() {
    let text = std::fs::read_to_string(fixture("amnezia_awg_client.json")).unwrap();
    let output = run(&["-"], Some(&text));
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        expected_awg_client_uapi()
    );
}

#[test]
fn a_bad_input_fails_and_writes_nothing() {
    let dir = scratch("bad");
    let out = dir.join("awg0.conf");
    let output = run(&["-", "--out", out.to_str().unwrap()], Some("{not json"));
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).starts_with("amnezia-rs convert: "),
        "{}",
        stderr(&output)
    );
    assert!(!out.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn address_out_without_an_address_fails_and_writes_nothing() {
    let dir = scratch("no-address");
    let (out, addr) = (dir.join("awg0.conf"), dir.join("awg0.addr"));
    let output = run(
        &[
            "-",
            "--out",
            out.to_str().unwrap(),
            "--address-out",
            addr.to_str().unwrap(),
        ],
        Some(&no_address_json()),
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).contains("no tunnel address"),
        "{}",
        stderr(&output)
    );
    assert!(!out.exists() && !addr.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn convert_server_conf_multi_peer_without_endpoints() {
    let dir = scratch("server-multi");
    let (input, out, addr) = (
        dir.join("server.conf"),
        dir.join("awg0.conf"),
        dir.join("awg0.addr"),
    );
    let priv_b64 = seq_b64(0x00);
    let peer1_pub = seq_b64(0x20);
    let peer1_psk = seq_b64(0x40);
    let peer2_pub = "d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef";
    let peer2_psk = "3333333333333333333333333333333333333333333333333333333333333333";
    std::fs::write(
        &input,
        format!(
            "[Interface]\n\
             PrivateKey = {priv_b64}\n\
             Address = 10.8.0.1/24\n\
             ListenPort = 51820\n\
             Jc = 4\n\
             S1 = 56\n\
             S2 = 85\n\
             S3 = 61\n\
             S4 = 12\n\
             H1 = 1\n\
             H2 = 2\n\
             H3 = 3\n\
             H4 = 4\n\
             \n\
             [Peer]\n\
             PublicKey = {peer1_pub}\n\
             PresharedKey = {peer1_psk}\n\
             AllowedIPs = 10.8.0.2/32\n\
             \n\
             [Peer]\n\
             PublicKey = {peer2_pub}\n\
             PresharedKey = {peer2_psk}\n\
             AllowedIPs = 10.8.0.3/32\n"
        ),
    )
    .unwrap();
    let output = run(
        &[
            input.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
            "--address-out",
            addr.to_str().unwrap(),
        ],
        None,
    );
    assert!(output.status.success(), "{}", stderr(&output));
    let body = std::fs::read_to_string(&out).unwrap();
    assert!(body.contains("listen_port=51820\n"), "{body}");
    assert!(!body.contains("endpoint="), "{body}");
    assert!(body.contains("allowed_ip=10.8.0.2/32\n"), "{body}");
    assert!(body.contains("allowed_ip=10.8.0.3/32\n"), "{body}");
    assert_eq!(std::fs::read_to_string(&addr).unwrap(), "10.8.0.1/24\n");
    assert_eq!((mode(&out), mode(&addr)), (0o600, 0o600));
    assert_eq!(stderr(&output), "note: input: .conf file\n");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn convert_server_conf_zero_peers() {
    let dir = scratch("server-zero");
    let (out, addr) = (dir.join("awg0.conf"), dir.join("awg0.addr"));
    let priv_b64 = seq_b64(0x00);
    let conf = format!(
        "[Interface]\n\
         PrivateKey = {priv_b64}\n\
         Address = 10.8.0.1/24\n\
         ListenPort = 51820\n"
    );
    let output = run(
        &[
            "-",
            "--out",
            out.to_str().unwrap(),
            "--address-out",
            addr.to_str().unwrap(),
        ],
        Some(&conf),
    );
    assert!(output.status.success(), "{}", stderr(&output));
    let body = std::fs::read_to_string(&out).unwrap();
    assert!(body.contains("listen_port=51820\n"), "{body}");
    assert!(!body.contains("public_key="), "{body}");
    assert_eq!(std::fs::read_to_string(&addr).unwrap(), "10.8.0.1/24\n");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn convert_server_conf_invalid_listen_port_rejected() {
    let dir = scratch("server-bad-port");
    let out = dir.join("awg0.conf");
    let priv_b64 = seq_b64(0x00);
    for port in ["99999", "abc"] {
        let conf = format!(
            "[Interface]\n\
             PrivateKey = {priv_b64}\n\
             Address = 10.8.0.1/24\n\
             ListenPort = {port}\n"
        );
        let output = run(&["-", "--out", out.to_str().unwrap()], Some(&conf));
        assert_eq!(output.status.code(), Some(1));
        assert!(
            stderr(&output).contains("listen_port"),
            "{}",
            stderr(&output)
        );
        assert!(!out.exists());
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rejects_identical_out_and_address_out_without_modifying_file() {
    let dir = scratch("same-path");
    let same = dir.join("awg0.conf");
    std::fs::write(&same, "original-content").unwrap();
    let input = fixture("amnezia_awg_client.json");
    let output = run(
        &[
            input.to_str().unwrap(),
            "--out",
            same.to_str().unwrap(),
            "--address-out",
            same.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).contains("same"),
        "expected collision error, got: {}",
        stderr(&output)
    );
    assert_eq!(std::fs::read_to_string(&same).unwrap(), "original-content");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rejects_symlink_and_relative_path_collisions() {
    let dir = scratch("symlink-collision");
    let out = dir.join("awg0.conf");
    std::fs::write(&out, "keep-out").unwrap();
    let link = dir.join("awg0.link");
    symlink(&out, &link).unwrap();
    let dot_out = dir.join(".").join("awg0.conf");
    let input = fixture("amnezia_awg_client.json");

    for colliding in [&link, &dot_out] {
        let output = run(
            &[
                input.to_str().unwrap(),
                "--out",
                out.to_str().unwrap(),
                "--address-out",
                colliding.to_str().unwrap(),
            ],
            None,
        );
        assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
        assert!(stderr(&output).contains("same"), "{}", stderr(&output));
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "keep-out");
    }

    // Also reject non-existent relative-path aliases (`dir/new.conf` vs `dir/./new.conf`).
    let new_a = dir.join("new.conf");
    let new_b = dir.join(".").join("new.conf");
    let output = run(
        &[
            input.to_str().unwrap(),
            "--out",
            new_a.to_str().unwrap(),
            "--address-out",
            new_b.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(!new_a.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rejects_address_out_aliases_of_file_input_before_writing() {
    let dir = scratch("input-alias");
    let original = std::fs::read(fixture("amnezia_awg_client.json")).unwrap();
    let input = dir.join("input.json");
    std::fs::write(&input, &original).unwrap();
    std::fs::create_dir(dir.join("sub")).unwrap();
    std::fs::hard_link(&input, dir.join("hard")).unwrap();
    symlink("input.json", dir.join("link")).unwrap();
    let out = dir.join("profile");
    std::fs::write(&out, "previous-profile").unwrap();

    for (source, alias) in [
        ("input.json", "input.json"),
        ("input.json", "sub/../input.json"),
        ("input.json", "hard"),
        ("input.json", "link"),
        ("link", "input.json"),
    ] {
        let path = dir.join(alias);
        let before = std::fs::symlink_metadata(&path).unwrap();
        for paired in [false, true] {
            let mut cmd = Command::new(BIN);
            cmd.current_dir(&dir)
                .args(["convert", source, "--address-out", alias]);
            if paired {
                cmd.args(["--out", "profile"]);
            }
            let output = cmd.output().unwrap();
            assert_eq!(
                output.status.code(),
                Some(1),
                "{source} -> {alias}, paired={paired}"
            );
            assert!(
                stderr(&output).contains("--address-out"),
                "{}",
                stderr(&output)
            );
            assert!(output.stdout.is_empty());
            assert!(std::fs::read(&input).unwrap() == original);
            assert_eq!(
                std::fs::symlink_metadata(&path).unwrap().ino(),
                before.ino()
            );
            assert_eq!(std::fs::read_to_string(&out).unwrap(), "previous-profile");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rejects_special_files_and_symlinks_for_both_outputs() {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::net::UnixListener;

    let dir = scratch("special");
    let fifo = dir.join("fifo");
    let name = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: name is a live NUL-terminated path in the test directory.
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    let socket = dir.join("socket");
    let _listener = UnixListener::bind(&socket).unwrap();
    let target = dir.join("target");
    std::fs::write(&target, "keep-target").unwrap();
    let link = dir.join("link");
    symlink(&target, &link).unwrap();
    let dangling = dir.join("dangling");
    symlink("missing", &dangling).unwrap();
    let other = dir.join("other");
    std::fs::write(&other, "keep-other").unwrap();
    let input = fixture("amnezia_awg_client.json");
    for path in [&fifo, &socket, &link, &dangling] {
        let before = std::fs::symlink_metadata(path).unwrap();
        for (flag, second) in [("--out", "--address-out"), ("--address-out", "--out")] {
            for paired in [false, true] {
                let mut args = vec![input.to_str().unwrap(), flag, path.to_str().unwrap()];
                if paired {
                    args.extend([second, other.to_str().unwrap()]);
                }
                let output = run(&args, None);
                assert_eq!(
                    output.status.code(),
                    Some(1),
                    "{flag} {path:?}, paired={paired}"
                );
                assert!(output.stdout.is_empty());
                let after = std::fs::symlink_metadata(path).unwrap();
                assert_eq!(after.file_type(), before.file_type());
                assert_eq!(after.ino(), before.ino());
                assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep-target");
                assert_eq!(std::fs::read_to_string(&other).unwrap(), "keep-other");
                assert!(!dir.join("missing").exists());
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn allows_in_place_profile_conversion_with_separate_address_output() {
    let dir = scratch("in-place");
    let input = dir.join("profile");
    std::fs::copy(fixture("amnezia_awg_client.json"), &input).unwrap();
    // Parent symlinks are traversed normally for both output paths.
    let parent = dir.join("via-link");
    symlink(".", &parent).unwrap();
    let addr = parent.join("addr");
    let profile = parent.join("profile");
    let path = profile.to_str().unwrap();
    let output = run(
        &[path, "--out", path, "--address-out", addr.to_str().unwrap()],
        None,
    );
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        std::fs::read_to_string(&input).unwrap(),
        expected_awg_client_uapi()
    );
    assert_eq!(std::fs::read_to_string(&addr).unwrap(), "10.8.1.2/32\n");
    assert_eq!((mode(&input), mode(&addr)), (0o600, 0o600));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn failed_address_out_leaves_out_untouched_and_cleans_temp_files() {
    let dir = scratch("partial-fail");
    let out = dir.join("awg0.conf");
    std::fs::write(&out, "previous-profile").unwrap();
    let bad_addr = dir.join("missing-subdir").join("awg0.addr");
    let input = fixture("amnezia_awg_client.json");

    let output = run(
        &[
            input.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
            "--address-out",
            bad_addr.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        std::fs::read_to_string(&out).unwrap(),
        "previous-profile",
        "failing --address-out must not overwrite or truncate --out"
    );
    let entries: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(
        entries.len(),
        1,
        "no temporary files should remain: {entries:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn trailing_slash_nonexistent_address_out_fails_without_overwriting_existing_out() {
    let dir = scratch("trailing-slash");
    let out = dir.join("awg0.conf");
    std::fs::write(&out, "keep-existing-profile").unwrap();
    let bad_addr = format!("{}/nonexistent/", dir.display());
    let input = fixture("amnezia_awg_client.json");

    let output = run(
        &[
            input.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
            "--address-out",
            &bad_addr,
        ],
        None,
    );
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        std::fs::read_to_string(&out).unwrap(),
        "keep-existing-profile",
        "trailing-slash --address-out must not overwrite --out"
    );
    let entries: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(
        entries.len(),
        1,
        "no temporary or backup files should remain: {entries:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_supports_long_output_filename_near_name_max() {
    let dir = scratch("long-name");
    let out = dir.join("c".repeat(255));
    let input = fixture("amnezia_awg_client.json");
    let output = run(
        &[input.to_str().unwrap(), "--out", out.to_str().unwrap()],
        None,
    );
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(std::fs::read_to_string(&out)
        .unwrap()
        .starts_with("mtu=1280\nprivate_key="));
    assert_eq!(mode(&out), 0o600);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_reports_oversized_valid_utf8_input_as_limit_not_utf8() {
    let dir = scratch("oversized-utf8");
    // 4-byte emoji placed across byte 1 MiB + 1 so naive truncation breaks UTF-8.
    let mut payload = "a".repeat((1 << 20) - 1);
    payload.push('😀');

    // Stdin path.
    let output = run(&["-"], Some(&payload));
    assert_eq!(output.status.code(), Some(1));
    let err = stderr(&output);
    assert!(
        err.contains("limit") && !err.contains("UTF-8"),
        "stdin oversized valid UTF-8 misreported: {err}"
    );

    // Regular file path.
    let file = dir.join("oversized.conf");
    std::fs::write(&file, &payload).unwrap();
    let output = run(&[file.to_str().unwrap()], None);
    assert_eq!(output.status.code(), Some(1));
    let err = stderr(&output);
    assert!(
        err.contains("limit") && !err.contains("UTF-8"),
        "file oversized valid UTF-8 misreported: {err}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_hardened_validation_rejects_malformed_profiles_and_preserves_fwmark_and_fallback() {
    let priv_b64 = seq_b64(0x00);
    let pub_b64 = seq_b64(0x20);

    // FwMark emitted and strict `f` toggle mapped to `false`.
    let good_conf = format!(
        "[Interface]\n\
         PrivateKey = {priv_b64}\n\
         FwMark = 51820\n\
         DisableCookies = f\n\
         [Peer]\n\
         PublicKey = {pub_b64}\n\
         Endpoint = 192.0.2.1:51820\n\
         AllowedIPs = 10.8.0.2\n"
    );
    let output = run(&["-"], Some(&good_conf));
    assert!(output.status.success(), "{}", stderr(&output));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("fwmark=51820\n"), "{stdout}");
    assert!(stdout.contains("disable_cookies=false\n"), "{stdout}");
    assert!(stdout.contains("allowed_ip=10.8.0.2/32\n"), "{stdout}");

    // Bad cases fail with exit 1 and never leak secret tokens.
    const SENTINEL: &str = "SYNTHETIC_CLI_SECRET_7712";
    let bad_pad_b64 = format!("{}/", &priv_b64[..42]);
    let bad_mixed_b64 = format!("{}-{}", "+/".repeat(10), "A".repeat(22));
    let bad_inputs = [
        format!("[Interface]\nPrivateKey = {priv_b64}\nDisableCookies = not_a_bool\n"),
        format!("[Interface]\nPrivateKey = {priv_b64}\nHeaderProectionKey = {SENTINEL}\n"),
        format!("[Interface]\nPrivateKey = {priv_b64}\n[Peers]\nPublicKey = {pub_b64}\n"),
        format!("[Interface]\nPrivateKey = {priv_b64}\nPrivateKey {SENTINEL}\n"),
        format!("[Interface]\nPrivateKey = {bad_pad_b64}\n"),
        format!("[Interface]\nPrivateKey = {bad_mixed_b64}=\n"),
        format!(
            "[Interface]\nPrivateKey = {priv_b64}\n[Peer]\nPublicKey = {pub_b64}\nAllowedIPs = -0.0.0.0/0\n"
        ),
        format!(
            "[Interface]\nPrivateKey = {priv_b64}\n[Peer]\nPublicKey = {pub_b64}\nEndpoint = 192.0.2.1:0\n"
        ),
        format!(
            r#"{{"client_priv_key":"{}","server_pub_key":"{}","hostName":"192.0.2.1","port":"+51820"}}"#,
            "11".repeat(32),
            "22".repeat(32)
        ),
        format!(
            r#"{{"client_priv_key":"{}","server_pub_key":"{}","endpoint":"192.0.2.1:51820","mtu":01280}}"#,
            "11".repeat(32),
            "22".repeat(32)
        ),
    ];
    for bad in bad_inputs {
        let output = run(&["-"], Some(&bad));
        assert_eq!(output.status.code(), Some(1), "should fail for:\n{bad}");
        let err = stderr(&output);
        assert!(
            !err.contains(SENTINEL),
            "CLI error leaked secret for {bad:?}: {err}"
        );
    }
}

#[test]
fn cli_warns_on_wg_quick_keys_and_omits_them_from_output() {
    let priv_b64 = seq_b64(0x00);
    let pub_b64 = seq_b64(0x20);
    let conf = format!(
        "[Interface]\n\
         PrivateKey = {priv_b64}\n\
         DNS = 1.1.1.1\n\
         PostUp = echo hello\n\
         [Peer]\n\
         PublicKey = {pub_b64}\n\
         Endpoint = 192.0.2.1:51820\n\
         AllowedIPs = 0.0.0.0/0\n"
    );
    let output = run(&["-"], Some(&conf));
    assert!(output.status.success(), "{}", stderr(&output));
    let stdout = String::from_utf8_lossy(&output.stdout);
    for forbidden in ["DNS", "PostUp", "1.1.1.1", "echo hello"] {
        assert!(
            !stdout.contains(forbidden),
            "unexpected {forbidden:?}: {stdout}"
        );
    }
    let err = stderr(&output);
    assert!(
        err.contains("warning: ignored wg-quick key DNS"),
        "missing DNS warning in stderr: {err}"
    );
    assert!(
        err.contains("warning: ignored wg-quick key PostUp"),
        "missing PostUp warning in stderr: {err}"
    );
}

#[test]
fn cli_no_dns_and_dns_resolution_notes() {
    let priv_b64 = seq_b64(0x00);
    let pub_b64 = seq_b64(0x20);
    let numeric_conf = format!(
        "[Interface]\n\
         PrivateKey = {priv_b64}\n\
         [Peer]\n\
         PublicKey = {pub_b64}\n\
         Endpoint = 10.0.0.1:51820\n\
         AllowedIPs = 0.0.0.0/0\n"
    );
    let ok_numeric = run(&["-", "--no-dns"], Some(&numeric_conf));
    assert!(ok_numeric.status.success(), "{}", stderr(&ok_numeric));
    assert!(
        !stderr(&ok_numeric).contains("note: endpoint "),
        "unexpected DNS note for numeric endpoint: {}",
        stderr(&ok_numeric)
    );

    let host_conf = format!(
        "[Interface]\n\
         PrivateKey = {priv_b64}\n\
         [Peer]\n\
         PublicKey = {pub_b64}\n\
         Endpoint = localhost:51820\n\
         AllowedIPs = 0.0.0.0/0\n"
    );
    let denied_host = run(&["-", "--no-dns"], Some(&host_conf));
    assert_eq!(denied_host.status.code(), Some(1));
    assert!(
        stderr(&denied_host).contains("--no-dns"),
        "expected --no-dns error, got: {}",
        stderr(&denied_host)
    );

    let resolved_host = run(&["-"], Some(&host_conf));
    assert!(resolved_host.status.success(), "{}", stderr(&resolved_host));
    assert!(
        stderr(&resolved_host).contains("note: endpoint localhost:51820 -> "),
        "missing DNS resolution note in stderr: {}",
        stderr(&resolved_host)
    );
}
