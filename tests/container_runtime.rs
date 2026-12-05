//! End-to-end CLI and `WG_CONFIG_FD` integration tests for `amnezia-rs container`
//! and foreground `memfd` config handoff.

use std::io::{Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use amnezia_rs::container::runtime::reserve_low_fds_through;

const BIN: &str = env!("CARGO_BIN_EXE_amnezia-rs");

fn scratch_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("awg-container-rt-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn container_help_prints_usage_and_exits_zero() {
    let out = Command::new(BIN)
        .args(["container", "--help"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("AWG_MODE"), "stdout: {stdout}");
    assert!(stdout.contains("WG_MTU"), "stdout: {stdout}");
    assert!(stdout.contains("LOG_LEVEL"), "stdout: {stdout}");
}

#[test]
fn container_rejects_invalid_interface_name() {
    let out = Command::new(BIN)
        .args(["container", "../bad"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        combined.contains("FATAL: invalid interface name"),
        "output: {combined}"
    );
}

#[test]
fn container_rejects_invalid_awg_mode() {
    let out = Command::new(BIN)
        .arg("container")
        .env("AWG_MODE", "bogus")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("FATAL: AWG_MODE=bogus"), "stdout: {stdout}");
}

#[test]
fn container_missing_profile_exits_one() {
    let dir = scratch_dir("missing-profile");
    let cfg_dir = dir.join("config");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    let missing_conf = dir.join("nonexistent.conf");

    let out = Command::new(BIN)
        .arg("container")
        .env_remove("AWG_KEY")
        .env_remove("AWG_MODE")
        .env("AWG_CONFIG_DIR", &cfg_dir)
        .env("AWG_CONF", &missing_conf)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("no profile"), "stdout: {stdout}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn foreground_rejects_invalid_wg_config_fd_env() {
    let out = Command::new(BIN)
        .args(["-f", "awg-bad-fd"])
        .env("WG_CONFIG_FD", "notanfd")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("invalid file descriptor"),
        "stderr: {stderr}"
    );
}

#[test]
fn foreground_reads_memfd_via_wg_config_fd_and_fails_before_tun_on_invalid_uapi() {
    // SAFETY: static NUL-terminated name; `MFD_CLOEXEC` keeps it out of unrelated execs.
    let raw_fd = unsafe { libc::memfd_create(c"awg-test-bad-uapi".as_ptr(), libc::MFD_CLOEXEC) };
    assert!(raw_fd >= 0);
    // SAFETY: `raw_fd` is newly created and exclusively owned here.
    let mut file = unsafe { std::fs::File::from_raw_fd(raw_fd) };
    file.write_all(b"private_key=not-hex\n").unwrap();
    file.seek(SeekFrom::Start(0)).unwrap();

    let src_fd = file.as_raw_fd();
    let _reserved = reserve_low_fds_through(3).unwrap();

    let mut cmd = Command::new(BIN);
    cmd.args(["-f", "awg-memfd-bad"])
        .env("WG_CONFIG_FD", "3")
        .stdin(Stdio::null());

    // SAFETY: `pre_exec` only calls async-signal-safe `fcntl`/`dup2`/`close`.
    unsafe {
        cmd.pre_exec(move || {
            if src_fd == 3 {
                let flags = libc::fcntl(3, libc::F_GETFD);
                if flags < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if (flags & libc::FD_CLOEXEC) != 0
                    && libc::fcntl(3, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0
                {
                    return Err(std::io::Error::last_os_error());
                }
            } else {
                while libc::dup2(src_fd, 3) < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() != Some(libc::EINTR) {
                        return Err(err);
                    }
                }
                if src_fd > 3 {
                    libc::close(src_fd);
                }
            }
            Ok(())
        });
    }

    let out = cmd.output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("(<WG_CONFIG_FD>)"),
        "expected <WG_CONFIG_FD> diagnostic, got stderr: {stderr}"
    );
    assert!(
        !stderr.contains("Failed to create TUN device"),
        "invalid UAPI on WG_CONFIG_FD must fail before TUN creation, got stderr: {stderr}"
    );
}
