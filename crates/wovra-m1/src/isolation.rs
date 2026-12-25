//! Isolated runner for node verification and combo-test commands.
//!
//! These commands execute repository code, so they run under a deny-by-default macOS seatbelt
//! profile: only the attempt's work and scratch directories are writable, only system
//! toolchains are readable besides them, and there is no network or launchd access. The
//! environment is empty apart from a private `HOME`/`TMPDIR` and a minimal `PATH`.
//! On platforms without a verified sandbox the runner refuses instead of degrading.

use crate::{
    error::{ErrorCode, Result, fail},
    supervisor::{self, Hooks, Limits, SpawnHook},
};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::AtomicBool,
};

/// Recorded in every test digest, so results from different sandboxes never compare equal.
pub const ISOLATION_LABEL: &str = "macos-seatbelt-v2";
const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";

const PROFILE: &str = r#"(version 1)
(deny default)
(allow process-fork)
(allow process-exec*)
(allow signal (target same-sandbox))
(allow process-info* (target same-sandbox))
(allow sysctl-read)
(allow mach-lookup (global-name "com.apple.system.opendirectoryd.libinfo"))
(allow file-read-metadata
  (path-ancestors (param "WORK")) (path-ancestors (param "SCRATCH")) (path-ancestors (param "DEV")))
(allow file-read*
  (literal "/") (literal "/var") (literal "/etc") (literal "/tmp")
  (subpath "/usr") (subpath "/bin") (subpath "/sbin") (subpath "/System")
  (subpath "/Library/Developer") (subpath "/Library/Apple")
  (subpath "/opt/homebrew/bin") (subpath "/opt/homebrew/Cellar")
  (subpath "/opt/homebrew/opt") (subpath "/opt/homebrew/lib")
  (subpath "/private/var/db/dyld") (subpath "/private/var/db/timezone")
  (subpath "/private/var/select") (literal "/private/etc/localtime")
  (literal "/dev/null") (literal "/dev/zero") (literal "/dev/random") (literal "/dev/urandom")
  (subpath (param "DEV")))
(allow file-write-data (literal "/dev/null") (literal "/dev/zero"))
(allow file-read* file-write* (subpath (param "WORK")) (subpath (param "SCRATCH")))
(deny file-read* file-write* (subpath (param "DENIED")))
"#;

/// Read-only profile for Git queries in the user's workspace: the repository, the system
/// toolchain and nothing else. Nothing can be written and nothing outside can be reached,
/// whatever the repository's links or configuration point to.
const GIT_PROFILE: &str = r#"(version 1)
(deny default)
(allow process-fork)
(allow process-exec* (subpath "/usr/bin") (subpath "/usr/libexec") (subpath (param "DEV")))
(allow signal (target same-sandbox))
(allow process-info* (target same-sandbox))
(allow sysctl-read)
(allow file-read-metadata
  (path-ancestors (param "ROOT")) (path-ancestors (param "GITDIR")) (path-ancestors (param "COMMON"))
  (path-ancestors (param "DEV")))
(allow file-read*
  (literal "/") (literal "/var") (literal "/etc") (literal "/tmp")
  (subpath "/usr") (subpath "/bin") (subpath "/System") (subpath "/Library/Developer") (subpath "/Library/Apple")
  (subpath "/private/var/db/dyld") (subpath "/private/var/db/timezone") (literal "/private/etc/localtime")
  (literal "/dev/null") (literal "/dev/random") (literal "/dev/urandom")
  (subpath (param "DEV")) (subpath (param "ROOT")) (subpath (param "GITDIR")) (subpath (param "COMMON")))
(allow file-write-data (literal "/dev/null"))
"#;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Active Xcode or Command Line Tools directory, used directly to bypass the `xcrun` shims.
pub(crate) fn developer_dir() -> PathBuf {
    fs::read_link("/var/db/xcode_select_link")
        .ok()
        .into_iter()
        .chain(["/Applications/Xcode.app/Contents/Developer", "/Library/Developer/CommandLineTools"].map(PathBuf::from))
        .find(|p| p.join("usr/bin").is_dir())
        .unwrap_or_else(|| PathBuf::from("/usr"))
}

pub(crate) fn minimal_path() -> String {
    format!("{}/usr/bin:/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin", developer_dir().display())
}

pub fn available() -> bool {
    cfg!(target_os = "macos") && Path::new(SANDBOX_EXEC).is_file()
}

fn require() -> Result<()> {
    if available() {
        return Ok(());
    }
    fail(ErrorCode::IsolationUnavailable, "no verified sandbox on this platform; these commands are disabled")
}

/// The start of a read-only sandboxed Git command line.
pub(crate) fn git_query(root: &Path, git_dir: &Path, common: &Path) -> Result<Command> {
    require()?;
    let mut cmd = Command::new(SANDBOX_EXEC);
    cmd.arg("-p").arg(GIT_PROFILE);
    let dev = developer_dir();
    for (key, path) in [("ROOT", root), ("GITDIR", git_dir), ("COMMON", common), ("DEV", &dev)] {
        cmd.arg("-D").arg(format!("{key}={}", path.display()));
    }
    // The real program, because the `xcrun` shim needs files this profile hides.
    let git = dev.join("usr/bin/git");
    cmd.arg(if git.is_file() { git } else { "/usr/bin/git".into() });
    Ok(cmd)
}

/// Where and how one check command runs.
pub struct Isolated<'a> {
    pub work: &'a Path,
    /// Private to this command, for its `HOME` and `TMPDIR`.
    pub scratch: &'a Path,
    /// Refused explicitly on top of the default denial, whether it exists or not.
    pub denied: &'a Path,
    /// Appears in the process arguments so an orphan can be recognised after a daemon crash.
    pub tag: &'a str,
    pub limits: Limits,
    pub cancel: &'a AtomicBool,
}

impl<'a> Isolated<'a> {
    /// Runs `command`. `on_spawn` records the process before the command starts.
    pub fn run(&self, command: &str, on_spawn: SpawnHook<'a>) -> Result<CommandOutput> {
        require()?;
        let work = fs::canonicalize(self.work)?;
        let scratch = fs::canonicalize(self.scratch)?;
        let denied = match (self.denied.parent(), self.denied.file_name()) {
            (Some(dir), Some(name)) => fs::canonicalize(dir)?.join(name),
            _ => return fail(ErrorCode::InvalidArgument, "the denied directory has no name"),
        };
        let (home, tmp) = (scratch.join("home"), scratch.join("tmp"));
        fs::create_dir_all(&home)?;
        fs::create_dir_all(&tmp)?;

        let mut cmd = Command::new(SANDBOX_EXEC);
        cmd.arg("-p").arg(PROFILE);
        for (key, path) in [("WORK", &work), ("SCRATCH", &scratch), ("DENIED", &denied), ("DEV", &developer_dir())] {
            cmd.arg("-D").arg(format!("{key}={}", path.display()));
        }
        // `eval` keeps this shell, and with it the tag in its arguments, alive until the end.
        cmd.args(["/bin/sh", "-c", "eval \"$1\"; exit $?", self.tag, command])
            .current_dir(&work)
            .env_clear()
            .env("HOME", &home)
            .env("TMPDIR", &tmp)
            .env("PATH", minimal_path())
            .env("DEVELOPER_DIR", developer_dir())
            .env("LANG", "en_US.UTF-8")
            .env("PYTHONDONTWRITEBYTECODE", "1");
        let hooks = Hooks { cancel: Some(self.cancel), on_spawn: Some(on_spawn), ..Hooks::default() };
        let out = supervisor::run(cmd, self.limits, hooks)?.completed("verification command")?;
        Ok(CommandOutput {
            exit_code: out.exit_code.unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use std::{net::TcpListener, time::Duration};

    #[test]
    fn commands_cannot_leave_the_attempt_directory() {
        let dir = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(dir.path()).unwrap();
        let (work, scratch, outside) = (base.join("work"), base.join("scratch"), base.join("outside"));
        let engine = work.join("engine");
        for d in [&work, &scratch, &outside, &engine] {
            fs::create_dir(d).unwrap();
        }
        fs::write(engine.join("auth.json"), "FAKE-CREDENTIAL").unwrap();
        let marker = outside.join("marker.txt");
        fs::write(&marker, "NON_SENSITIVE_MARKER").unwrap();
        let limits = Limits::new(Duration::from_secs(20), 65536, 65536);
        let cancel = AtomicBool::new(false);
        let sh = |c: &str| {
            Isolated { work: &work, scratch: &scratch, denied: &engine, tag: "attempt-test", limits, cancel: &cancel }
                .run(c, &mut |_| Ok(()))
                .unwrap()
        };

        let ok = sh("echo hi > a.txt && cat a.txt && python3 -c 'print(6*7)'");
        assert_eq!((ok.exit_code, ok.stdout.as_str()), (0, "hi\n42\n"), "{}", ok.stderr);

        // Reads, directly, through a child, and through a symlink made inside the sandbox.
        for cmd in [
            format!("cat '{}'", marker.display()),
            format!("/bin/sh -c \"/bin/cat '{}'\"", marker.display()),
            format!("ln -s '{}' link && cat link", marker.display()),
            format!("python3 -c 'print(open(\"{}\").read())'", marker.display()),
        ] {
            let out = sh(&cmd);
            assert_ne!(out.exit_code, 0, "{cmd}");
            assert!(!out.stdout.contains("NON_SENSITIVE_MARKER"), "{cmd}");
        }
        // The engine's directory is refused even where the working directory would allow it.
        for cmd in ["cat engine/auth.json", "ls engine", "echo x > engine/new", "rm engine/auth.json"] {
            let out = sh(cmd);
            assert_ne!(out.exit_code, 0, "{cmd}");
            assert!(!out.stdout.contains("FAKE-CREDENTIAL"), "{cmd}");
        }
        assert_eq!(fs::read_dir(&engine).unwrap().count(), 1);

        // Writes, directly and from a detached child process.
        sh(&format!("echo changed > '{}'", marker.display()));
        sh(&format!("nohup sh -c \"echo x > '{}/child'\" >/dev/null 2>&1 & wait", outside.display()));
        assert_eq!(fs::read_to_string(&marker).unwrap(), "NON_SENSITIVE_MARKER");
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 1);

        // Real home listing and loopback network.
        let home = std::env::var("HOME").unwrap();
        assert_ne!(sh(&format!("ls '{home}'")).exit_code, 0);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let net = sh(&format!("python3 -c 'import socket; socket.create_connection((\"127.0.0.1\", {port}), 2)'"));
        assert_ne!(net.exit_code, 0);
        assert!(net.stderr.contains("Operation not permitted"), "{}", net.stderr);

        // The host environment is not inherited.
        let env = sh("env");
        assert!(!env.stdout.contains(&home), "{}", env.stdout);
        assert!(env.stdout.contains(&format!("HOME={}", scratch.join("home").display())));
    }
}
