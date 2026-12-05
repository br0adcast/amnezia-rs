//! Mockable OS command execution and `/proc`/`/sys` filesystem traits.

use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Captured result of running an external command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmdOutput {
    pub status_code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl CmdOutput {
    /// Returns `true` when the command exited with status `0`.
    pub fn success(&self) -> bool {
        self.status_code == 0
    }

    /// Joins non-empty trimmed stdout and stderr for diagnostics.
    pub fn combined_trimmed(&self) -> String {
        let out = self.stdout.trim();
        let err = self.stderr.trim();
        match (out.is_empty(), err.is_empty()) {
            (true, true) => String::new(),
            (false, true) => out.to_string(),
            (true, false) => err.to_string(),
            (false, false) => format!("{out}; {err}"),
        }
    }
}

/// Interface for spawning external commands (`ip`, `iptables`, etc.).
pub trait CmdRunner {
    fn run(&mut self, program: &str, args: &[&str]) -> io::Result<CmdOutput>;
    fn command_exists(&self, program: &str) -> bool;
}

/// Real OS command runner backed by [`std::process::Command`].
#[derive(Debug, Default, Clone, Copy)]
pub struct OsRunner;

pub(crate) fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

impl CmdRunner for OsRunner {
    fn run(&mut self, program: &str, args: &[&str]) -> io::Result<CmdOutput> {
        let output = Command::new(program).args(args).output()?;
        Ok(CmdOutput {
            status_code: output.status.code().unwrap_or(1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }

    fn command_exists(&self, program: &str) -> bool {
        if program.is_empty() {
            return false;
        }
        if program.contains('/') {
            return is_executable_file(Path::new(program));
        }
        let Some(path_var) = std::env::var_os("PATH") else {
            return false;
        };
        std::env::split_paths(&path_var).any(|dir| is_executable_file(&dir.join(program)))
    }
}

/// Interface for reading and writing `/proc` and `/sys` entries.
pub trait SysFs {
    fn exists(&self, path: &Path) -> bool;
    fn is_dir(&self, path: &Path) -> bool;
    fn read_to_string(&self, path: &Path) -> io::Result<String>;
    fn write(&mut self, path: &Path, content: &str) -> io::Result<()>;
    fn list_dir(&self, path: &Path) -> io::Result<Vec<PathBuf>>;
}

/// Real OS filesystem implementation backed by [`std::fs`].
#[derive(Debug, Default, Clone, Copy)]
pub struct OsSysFs;

impl SysFs for OsSysFs {
    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn is_dir(&self, path: &Path) -> bool {
        path.is_dir()
    }

    fn read_to_string(&self, path: &Path) -> io::Result<String> {
        std::fs::read_to_string(path)
    }

    fn write(&mut self, path: &Path, content: &str) -> io::Result<()> {
        std::fs::write(path, content)
    }

    fn list_dir(&self, path: &Path) -> io::Result<Vec<PathBuf>> {
        let mut entries = Vec::new();
        for entry in std::fs::read_dir(path)? {
            entries.push(entry?.path());
        }
        Ok(entries)
    }
}

#[cfg(test)]
pub(crate) mod mock {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet, VecDeque};

    type MockHandler = Box<dyn FnMut(&str, &[&str]) -> io::Result<CmdOutput>>;

    /// In-memory [`CmdRunner`] for unit tests.
    pub(crate) struct MockRunner {
        pub calls: Vec<(String, Vec<String>)>,
        available: BTreeSet<String>,
        queued: VecDeque<io::Result<CmdOutput>>,
        handler: Option<MockHandler>,
        default_status: i32,
    }

    impl Default for MockRunner {
        fn default() -> Self {
            Self::new()
        }
    }

    impl MockRunner {
        pub fn new() -> Self {
            Self {
                calls: Vec::new(),
                available: BTreeSet::new(),
                queued: VecDeque::new(),
                handler: None,
                default_status: 0,
            }
        }

        pub fn with_commands(cmds: &[&str]) -> Self {
            let mut runner = Self::new();
            for cmd in cmds {
                runner.allow_command(cmd);
            }
            runner
        }

        pub fn allow_command(&mut self, cmd: &str) {
            self.available.insert(cmd.to_string());
        }

        pub fn disallow_command(&mut self, cmd: &str) {
            self.available.remove(cmd);
        }

        pub fn push_response(&mut self, resp: io::Result<CmdOutput>) {
            self.queued.push_back(resp);
        }

        pub fn push_ok(&mut self, stdout: &str) {
            self.push_response(Ok(CmdOutput {
                status_code: 0,
                stdout: stdout.to_string(),
                stderr: String::new(),
            }));
        }

        pub fn push_fail(&mut self, status_code: i32, stderr: &str) {
            self.push_response(Ok(CmdOutput {
                status_code,
                stdout: String::new(),
                stderr: stderr.to_string(),
            }));
        }

        pub fn set_handler<F>(&mut self, f: F)
        where
            F: FnMut(&str, &[&str]) -> io::Result<CmdOutput> + 'static,
        {
            self.handler = Some(Box::new(f));
        }

        pub fn set_default_status(&mut self, status_code: i32) {
            self.default_status = status_code;
        }
    }

    impl CmdRunner for MockRunner {
        fn run(&mut self, program: &str, args: &[&str]) -> io::Result<CmdOutput> {
            self.calls.push((
                program.to_string(),
                args.iter().map(|s| (*s).to_string()).collect(),
            ));
            if let Some(resp) = self.queued.pop_front() {
                return resp;
            }
            if let Some(handler) = self.handler.as_mut() {
                return handler(program, args);
            }
            Ok(CmdOutput {
                status_code: self.default_status,
                stdout: String::new(),
                stderr: String::new(),
            })
        }

        fn command_exists(&self, program: &str) -> bool {
            self.available.contains(program)
        }
    }

    /// In-memory [`SysFs`] for unit tests, supporting read-only paths.
    #[derive(Debug, Default, Clone)]
    pub(crate) struct MockSysFs {
        files: BTreeMap<PathBuf, String>,
        dirs: BTreeSet<PathBuf>,
        read_only: BTreeSet<PathBuf>,
    }

    impl MockSysFs {
        pub fn new() -> Self {
            Self::default()
        }

        pub fn add_dir(&mut self, path: impl AsRef<Path>) {
            for ancestor in path.as_ref().ancestors() {
                if !ancestor.as_os_str().is_empty() {
                    self.dirs.insert(ancestor.to_path_buf());
                }
            }
        }

        pub fn add_file(&mut self, path: impl AsRef<Path>, content: impl Into<String>) {
            let path = path.as_ref();
            if let Some(parent) = path.parent() {
                self.add_dir(parent);
            }
            self.files.insert(path.to_path_buf(), content.into());
        }

        pub fn mark_read_only(&mut self, path: impl AsRef<Path>) {
            self.read_only.insert(path.as_ref().to_path_buf());
        }

        pub fn get_file(&self, path: impl AsRef<Path>) -> Option<&str> {
            self.files.get(path.as_ref()).map(String::as_str)
        }
    }

    impl SysFs for MockSysFs {
        fn exists(&self, path: &Path) -> bool {
            self.files.contains_key(path) || self.dirs.contains(path)
        }

        fn is_dir(&self, path: &Path) -> bool {
            self.dirs.contains(path)
        }

        fn read_to_string(&self, path: &Path) -> io::Result<String> {
            self.files.get(path).cloned().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("no such file: {}", path.display()),
                )
            })
        }

        fn write(&mut self, path: &Path, content: &str) -> io::Result<()> {
            if path.ancestors().any(|a| self.read_only.contains(a)) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("read-only file system: {}", path.display()),
                ));
            }
            self.add_file(path, content);
            Ok(())
        }

        fn list_dir(&self, path: &Path) -> io::Result<Vec<PathBuf>> {
            if !self.is_dir(path) {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("no such directory: {}", path.display()),
                ));
            }
            let mut children = BTreeSet::new();
            for p in self.files.keys().chain(self.dirs.iter()) {
                if p != path && p.parent() == Some(path) {
                    children.insert(p.clone());
                }
            }
            Ok(children.into_iter().collect())
        }
    }
}

#[cfg(test)]
pub(crate) use mock::{MockRunner, MockSysFs};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmd_output_success_and_combined_trimmed() {
        let ok = CmdOutput {
            status_code: 0,
            stdout: "  line1 \n".to_string(),
            stderr: String::new(),
        };
        assert!(ok.success());
        assert_eq!(ok.combined_trimmed(), "line1");

        let both = CmdOutput {
            status_code: 2,
            stdout: " out \n".to_string(),
            stderr: " err \n".to_string(),
        };
        assert!(!both.success());
        assert_eq!(both.combined_trimmed(), "out; err");

        let empty = CmdOutput {
            status_code: 1,
            stdout: " \n ".to_string(),
            stderr: "\t".to_string(),
        };
        assert_eq!(empty.combined_trimmed(), "");
    }

    #[test]
    fn os_runner_command_exists_checks_executable_bits() {
        let tmp = tempfile_dir("cmd_exists_test");
        let exec_path = tmp.join("tool_ok");
        let noexec_path = tmp.join("tool_noexec");
        std::fs::write(&exec_path, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::write(&noexec_path, "plain\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&exec_path, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::set_permissions(&noexec_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }

        let runner = OsRunner;
        assert!(!runner.command_exists(""));
        assert!(!runner.command_exists("/nonexistent/amnezia_rs_missing_bin"));
        assert!(runner.command_exists(exec_path.to_str().unwrap()));
        #[cfg(unix)]
        assert!(!runner.command_exists(noexec_path.to_str().unwrap()));
        assert!(!runner.command_exists(tmp.to_str().unwrap()));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn mock_runner_records_calls_and_uses_queue_then_handler() {
        let mut runner = MockRunner::with_commands(&["ip", "iptables"]);
        assert!(runner.command_exists("ip"));
        assert!(!runner.command_exists("nft"));
        runner.disallow_command("iptables");
        assert!(!runner.command_exists("iptables"));

        let mut bare = MockRunner::new();
        bare.set_default_status(7);
        assert_eq!(bare.run("ip", &["link"]).unwrap().status_code, 7);

        runner.push_ok("first");
        runner.set_handler(|prog, args| {
            Ok(CmdOutput {
                status_code: 0,
                stdout: format!("{prog}:{}", args.join(" ")),
                stderr: String::new(),
            })
        });

        let out1 = runner.run("ip", &["route", "show"]).unwrap();
        let out2 = runner.run("iptables", &["-t", "nat", "-L"]).unwrap();
        assert_eq!(out1.stdout, "first");
        assert_eq!(out2.stdout, "iptables:-t nat -L");
        assert_eq!(
            runner.calls,
            vec![
                (
                    "ip".to_string(),
                    vec!["route".to_string(), "show".to_string()]
                ),
                (
                    "iptables".to_string(),
                    vec!["-t".to_string(), "nat".to_string(), "-L".to_string()]
                ),
            ]
        );
    }

    #[test]
    fn mock_sysfs_handles_dirs_listing_and_read_only() {
        let mut fs = MockSysFs::new();
        fs.add_file("/sys/class/net/eth0/ifindex", "2\n");
        fs.add_file("/sys/class/net/lo/ifindex", "1\n");
        fs.add_file("/proc/sys/net/ipv4/ip_forward", "0\n");
        fs.mark_read_only("/proc/sys");

        assert!(fs.is_dir(Path::new("/sys/class/net")));
        assert!(fs.exists(Path::new("/sys/class/net/eth0/ifindex")));
        let listed = fs.list_dir(Path::new("/sys/class/net")).unwrap();
        assert_eq!(
            listed,
            vec![
                PathBuf::from("/sys/class/net/eth0"),
                PathBuf::from("/sys/class/net/lo"),
            ]
        );

        let err = fs
            .write(Path::new("/proc/sys/net/ipv4/ip_forward"), "1")
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            fs.read_to_string(Path::new("/proc/sys/net/ipv4/ip_forward"))
                .unwrap(),
            "0\n"
        );
    }

    fn tempfile_dir(prefix: &str) -> PathBuf {
        let mut dir = std::env::temp_dir();
        let unique = format!(
            "amnezia_rs_{prefix}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        dir.push(unique);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
}
