//! Isolated runner for node verification and combo-test commands, and the sandbox of agents
//! that do not bring one of their own.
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
"#;
const DENIED_RULE: &str = "(deny file-read* file-write* (subpath (param \"DENIED\")))\n";

/// Read-only profile for Git queries in the user's workspace: the repository, the system
/// toolchain and nothing else. Nothing can be written and nothing outside can be reached,
/// whatever the repository's links or configuration point to.
#[cfg(not(windows))]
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
        .chain(
            ["/Applications/Xcode.app/Contents/Developer", "/Library/Developer/CommandLineTools"]
                .map(PathBuf::from),
        )
        .find(|p| p.join("usr/bin").is_dir())
        .unwrap_or_else(|| PathBuf::from("/usr"))
}

pub(crate) fn minimal_path() -> String {
    #[cfg(windows)]
    {
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let prog_files = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
        format!(r"{sys_root}\System32;{sys_root};{prog_files}\Git\cmd;{prog_files}\Git\usr\bin")
    }
    #[cfg(not(windows))]
    {
        format!(
            "{}/usr/bin:/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin",
            developer_dir().display()
        )
    }
}

/// Git by its full path, the first one in [`minimal_path`].
///
/// The standard library starts a bare name with a `PATH` of its own through `fork`. On macOS the
/// child then aborts, before it is Git, if another thread is just setting up `libnotify`: the
/// command ends without a word. With a full path it uses `posix_spawn`, which has no such moment.
///
/// So there is no falling back to the bare name: without an executable Git this is an error.
pub(crate) fn git_program() -> Result<PathBuf> {
    if cfg!(windows) {
        return Ok("git".into());
    }
    git_in(&minimal_path())
}

fn git_in(path: &str) -> Result<PathBuf> {
    match find_program(Path::new("git"), path) {
        Some(git) => Ok(git),
        None => fail(ErrorCode::Git, format!("no executable git in {path}")),
    }
}

/// The first file called `name` in `path` that can be run, like a shell looks for it.
fn find_program(name: &Path, path: &str) -> Option<PathBuf> {
    std::env::split_paths(path).map(|dir| dir.join(name)).find(|p| crate::adapter::is_executable(p))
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
/// On macOS runs under seatbelt `GIT_PROFILE`; on Windows runs controlled read-only `git`
/// (all hooks/filters/external config disabled by `git_iso.rs`), while arbitrary untrusted
/// shell verification commands remain strictly fail-closed via [`require`].
pub(crate) fn git_query(root: &Path, git_dir: &Path, common: &Path) -> Result<Command> {
    #[cfg(windows)]
    {
        let _ = (root, git_dir, common);
        Ok(Command::new("git"))
    }
    #[cfg(not(windows))]
    {
        require()?;
        let mut cmd = Command::new(SANDBOX_EXEC);
        cmd.arg("-p").arg(GIT_PROFILE);
        let dev = developer_dir();
        for (key, path) in [("ROOT", root), ("GITDIR", git_dir), ("COMMON", common), ("DEV", &dev)] {
            cmd.arg("-D").arg(format!("{key}={}", path.display()));
        }
        // The real program, because the `xcrun` shim needs files this profile hides.
        let git = dev.join("usr/bin/git");
        cmd.arg(if crate::adapter::is_executable(&git) { git } else { "/usr/bin/git".into() });
        Ok(cmd)
    }
}

/// Network confinement mode for [`AgentBox`] (ADR-002 §2.3).
///
/// Under BOTH `BrokerOnly` (`BrokeredStrict`) and `ProxyOnly` (`ScopedEgressSubscription`),
/// general outbound TCP is DENIED; the sandbox may connect ONLY to the explicitly pinned
/// host-side broker/proxy UDS socket(s) or exact localhost port(s).
#[derive(Debug, Clone, Copy)]
pub(crate) enum AgentNetworkMode<'a> {
    /// Completely offline (no `system-socket`, no `network-outbound`).
    #[cfg_attr(not(any(test, feature = "test-fixtures")), allow(dead_code))]
    Disabled,
    /// `BrokeredStrict`: strictly restricted to the attempt-exclusive host broker endpoint.
    BrokerOnly { local_ports: &'a [u16], unix_sockets: &'a [PathBuf] },
    /// `ScopedEgressSubscription`: strictly restricted to the host `HTTP CONNECT` proxy endpoint.
    ProxyOnly { local_ports: &'a [u16], unix_sockets: &'a [PathBuf] },
}

/// The sandbox of one agent process: the profile of the check commands plus the agent's own
/// program and, if it has to reach its model, strictly the host broker/proxy endpoint. The
/// user's home, other attempts, general internet TCP, and unrelated local services stay invisible.
pub(crate) struct AgentBox<'a> {
    pub work: &'a Path,
    /// Holds the agent's `home` and `tmp`, both created here (unless `home_override` is set).
    pub private: &'a Path,
    pub program: &'a Path,
    /// Further directories the program is loaded from.
    pub runtime: &'a [PathBuf],
    /// Exact canonical files allowlisted for read-only access without exposing sibling files in
    /// the same parent directory (P1 #5: pinned CLI/SDK artifacts).
    pub allowed_files: &'a [PathBuf],
    /// When `true` (pinned launches), disables the implicit `node_modules` ancestor directory read
    /// grant so ONLY the exact verified pinned files are readable inside the sandbox (P1 #5).
    pub pinned_launch: bool,
    /// Optional preserved `$HOME` directory mounted strictly for authenticated `session/resume`
    /// (P0 #1). When `None`, a fresh `private/home` directory is created for the attempt.
    pub home_override: Option<&'a Path>,
    pub network: AgentNetworkMode<'a>,
}

pub(crate) struct SeatbeltProfileSpec {
    pub profile: String,
    pub params: Vec<(String, PathBuf)>,
    pub work: PathBuf,
    pub program: PathBuf,
    pub home: PathBuf,
    pub tmp: PathBuf,
}

impl AgentBox<'_> {
    /// Generates the Seatbelt profile string and `-D` parameters (testable without spawning).
    pub(crate) fn build_seatbelt_profile(&self) -> Result<SeatbeltProfileSpec> {
        let (work, private) = (fs::canonicalize(self.work)?, fs::canonicalize(self.private)?);
        let program = fs::canonicalize(self.program)?;
        let (home, tmp) = match self.home_override {
            Some(preserved_home) => {
                let canonical_home = fs::canonicalize(preserved_home)?;
                let tmp = private.join("tmp");
                crate::util::create_private_dir(&tmp)?;
                (canonical_home, tmp)
            }
            None => {
                let (home, tmp) = (private.join("home"), private.join("tmp"));
                for dir in [&home, &tmp] {
                    crate::util::create_private_dir(dir)?;
                }
                (home, tmp)
            }
        };
        let mut runtime = Vec::new();
        for dir in self.runtime {
            runtime.push(fs::canonicalize(dir)?);
        }
        // An npm installation loads its packages from the directories next to it, EXCEPT on
        // pinned launches where ONLY the exact verified pinned files are readable (P1 #5).
        if !self.pinned_launch {
            runtime.extend(
                program.ancestors().filter(|p| p.ends_with("node_modules")).last().map(Path::to_owned),
            );
        }

        let mut profile = PROFILE.to_owned();
        let mut params = vec![
            ("WORK".to_owned(), work.clone()),
            ("SCRATCH".into(), private.clone()),
            ("DEV".into(), developer_dir()),
            ("PROGRAM".into(), program.clone()),
        ];
        // Staged turn attachments live under `<private>/wovra-attachments` and are strictly read-only.
        let attachments_dir = private.join(crate::adapter::ATTACHMENTS_DIR_NAME);
        if attachments_dir.is_dir()
            && let Ok(canonical_att) = fs::canonicalize(&attachments_dir)
        {
            profile.push_str(
                "(allow file-read* (subpath (param \"ATTACHMENTS\")))\n\
                 (deny file-write* (subpath (param \"ATTACHMENTS\")))\n",
            );
            params.push(("ATTACHMENTS".to_owned(), canonical_att));
        }
        if self.home_override.is_some() {
            profile.push_str(
                "(allow file-read* file-write* (subpath (param \"HOME_DIR\")))\n\
                 (allow file-read-metadata (path-ancestors (param \"HOME_DIR\")))\n",
            );
            params.push(("HOME_DIR".to_owned(), home.clone()));
        }
        profile.push_str("(allow file-read* (literal (param \"PROGRAM\")))\n");
        profile.push_str("(allow file-read-metadata (path-ancestors (param \"PROGRAM\")))\n");
        for (i, dir) in runtime.into_iter().enumerate() {
            profile.push_str(&format!(
                "(allow file-read* (subpath (param \"RUNTIME{i}\")))\n\
                 (allow file-read-metadata (path-ancestors (param \"RUNTIME{i}\")))\n"
            ));
            params.push((format!("RUNTIME{i}"), dir));
        }
        for (i, file) in self.allowed_files.iter().enumerate() {
            let canonical_file = fs::canonicalize(file)?;
            profile.push_str(&format!(
                "(allow file-read* (literal (param \"PINFILE{i}\")))\n\
                 (allow file-read-metadata (path-ancestors (param \"PINFILE{i}\")))\n"
            ));
            params.push((format!("PINFILE{i}"), canonical_file));
        }
        match self.network {
            AgentNetworkMode::Disabled => {}
            AgentNetworkMode::BrokerOnly { local_ports, unix_sockets }
            | AgentNetworkMode::ProxyOnly { local_ports, unix_sockets } => {
                // ADR-002 §2.3: NEVER emit `(allow network-outbound (remote tcp))`!
                // Confine network strictly to the host broker/proxy UDS or exact localhost port(s).
                profile.push_str("(allow system-socket)\n");
                profile.push_str("(deny network-outbound)\n");
                for port in local_ports {
                    profile.push_str(&format!("(allow network-outbound (remote ip \"localhost:{port}\"))\n"));
                }
                for (i, sock) in unix_sockets.iter().enumerate() {
                    let canonical_sock = match (sock.parent(), sock.file_name()) {
                        (Some(parent), Some(name)) => fs::canonicalize(parent)?.join(name),
                        _ => sock.clone(),
                    };
                    profile.push_str(&format!(
                        "(allow network-outbound (literal (param \"SOCK{i}\")))\n\
                         (allow file-read* file-write* (literal (param \"SOCK{i}\")))\n\
                         (allow file-read-metadata (path-ancestors (param \"SOCK{i}\")))\n"
                    ));
                    params.push((format!("SOCK{i}"), canonical_sock));
                }
            }
        }
        Ok(SeatbeltProfileSpec { profile, params, work, program, home, tmp })
    }

    /// The command line, with an environment that holds nothing of ours.
    pub fn command<S: AsRef<std::ffi::OsStr>>(&self, args: impl IntoIterator<Item = S>) -> Result<Command> {
        require()?;
        let SeatbeltProfileSpec { profile, params, work, program, home, tmp } =
            self.build_seatbelt_profile()?;
        let mut cmd = Command::new(SANDBOX_EXEC);
        cmd.arg("-p").arg(profile);
        for (key, path) in params {
            cmd.arg("-D").arg(format!("{key}={}", path.display()));
        }
        // The shell stays alive as the leader of the group. Its arguments name the attempt's
        // directory, by which an orphan is recognised after a daemon crash.
        cmd.args(["/bin/sh", "-c", "\"$@\"; exit $?"]).arg(&work).arg(program).args(args);
        cmd.current_dir(&work)
            .env_clear()
            .env("HOME", &home)
            .env("TMPDIR", &tmp)
            .env("PATH", minimal_path())
            .env("LANG", "en_US.UTF-8")
            .env("PYTHONDONTWRITEBYTECODE", "1");
        Ok(cmd)
    }
}

/// Writes an executable POSIX wrapper script inside `dir` that clears all forbidden proxy/API
/// environment variables (`WOVRA_ATTEMPT_TOKEN`, `WOVRA_PROXY_*`, `*_API_KEY`, `*_TOKEN`,
/// `*_PROXY`, etc.) before `exec`ing a nested child tool command inside a turn (ADR-002 §2.3).
#[cfg(unix)]
pub fn write_sanitized_tool_wrapper(dir: &Path, home: &Path, tmp: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt;

    let wrapper = dir.join("wovra-sanitized-tool");
    let env_map = wovra_proxy::SanitizedToolEnv::new(home, tmp).build_env_map();
    let mut script = String::from("#!/bin/sh\nexec /usr/bin/env -i");
    for (k, v) in env_map {
        let escaped = v.replace('\'', "'\\''");
        script.push_str(&format!(" '{k}={escaped}'"));
    }
    script.push_str(" \"$@\"\n");
    fs::write(&wrapper, script)?;
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o700))?;
    Ok(wrapper)
}

/// Resolves a bare tool program name against [`minimal_path`] so [`AgentBox`] can canonicalize
/// and sandbox-confine it strictly without inheriting host `PATH`.
pub(crate) fn resolve_tool_program(program: &Path) -> Result<PathBuf> {
    if program.is_absolute() || program.components().count() > 1 {
        return fs::canonicalize(program).map_err(|e| {
            crate::error::M1Error::new(
                ErrorCode::InvalidArgument,
                format!("tool program {:?} cannot be resolved: {e}", program),
            )
        });
    }
    if let Some(found) = find_program(program, &minimal_path()) {
        return fs::canonicalize(&found).map_err(Into::into);
    }
    fail(ErrorCode::InvalidArgument, format!("tool program {:?} not found in minimal PATH", program))
}

/// Builds a sandbox-confined, env-sanitized [`Command`] for an ACP `terminal/create` or nested
/// child tool process (ADR-002 §2.3, P0 #2).
///
/// Enforces ALL of:
/// 1. [`wovra_proxy::SanitizedToolEnv`] validation — refuses forbidden proxy/API/token env vars.
/// 2. [`AgentBox`] Seatbelt confinement with [`AgentNetworkMode::Disabled`] (blocks outbound TCP,
///    blocks broker UDS, blocks host `$HOME`, exposes only `work` + `tool_scratch`).
/// 3. Clean child environment containing ZERO proxy tokens, API keys, or proxy routing vars.
pub(crate) fn build_confined_sanitized_tool_command(
    work: &Path,
    tool_scratch: &Path,
    program: &Path,
    args: &[&str],
    extra_env: &[(String, String)],
) -> Result<Command> {
    // Validate extra_env BEFORE creating scratch subdirs or spawning anything.
    let mut precheck =
        wovra_proxy::SanitizedToolEnv::new(tool_scratch.join("home"), tool_scratch.join("tmp"));
    for (k, v) in extra_env {
        precheck.insert_safe(k.clone(), v.clone()).map_err(|e| {
            crate::error::M1Error::new(
                ErrorCode::PolicyDenied,
                format!("refused unsafe child tool env var {k:?}: {e}"),
            )
        })?;
    }
    let resolved_program = resolve_tool_program(program)?;
    let mut cmd = AgentBox {
        work,
        private: tool_scratch,
        program: &resolved_program,
        runtime: &[],
        allowed_files: &[],
        pinned_launch: false,
        home_override: None,
        network: AgentNetworkMode::Disabled,
    }
    .command(args)?;
    let canonical_scratch = fs::canonicalize(tool_scratch)?;
    let mut sanitized =
        wovra_proxy::SanitizedToolEnv::new(canonical_scratch.join("home"), canonical_scratch.join("tmp"));
    for (k, v) in extra_env {
        sanitized.insert_safe(k.clone(), v.clone()).map_err(|e| {
            crate::error::M1Error::new(
                ErrorCode::PolicyDenied,
                format!("refused unsafe child tool env var {k:?}: {e}"),
            )
        })?;
    }
    sanitized.apply_to_command(&mut cmd);
    cmd.env("PATH", minimal_path())
        .env("DEVELOPER_DIR", developer_dir())
        .env("LANG", "en_US.UTF-8")
        .env("PYTHONDONTWRITEBYTECODE", "1");
    Ok(cmd)
}

/// Runs a child tool command inside a confined [`AgentBox`] (`AgentNetworkMode::Disabled`) with
/// [`wovra_proxy::SanitizedToolEnv`] applied directly to the spawned process so ZERO proxy tokens,
/// API keys, or proxy routing vars can ever be inherited and the child cannot escape the attempt
/// sandbox (ADR-002 §2.3, P0 #2).
pub fn run_sanitized_tool(
    work: &Path,
    _home: &Path,
    tmp: &Path,
    program: &Path,
    args: &[&str],
    extra_env: &[(String, String)],
    limits: Limits,
) -> Result<CommandOutput> {
    static NEXT_TOOL_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let seq = NEXT_TOOL_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tool_scratch = tmp.join(format!("tool-{}-{seq}", std::process::id()));
    crate::util::create_private_dir(&tool_scratch)?;
    let cmd = build_confined_sanitized_tool_command(work, &tool_scratch, program, args, extra_env)?;
    let out = supervisor::run(cmd, limits, Hooks::default())?.completed("sanitized tool")?;
    let _ = fs::remove_dir_all(&tool_scratch);
    Ok(CommandOutput {
        exit_code: out.exit_code.unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    })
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
        cmd.arg("-p").arg([PROFILE, DENIED_RULE].concat());
        for (key, path) in
            [("WORK", &work), ("SCRATCH", &scratch), ("DENIED", &denied), ("DEV", &developer_dir())]
        {
            cmd.arg("-D").arg(format!("{key}={}", path.display()));
        }
        // `eval` keeps this shell, and with it the tag in its arguments, alive until the end.
        cmd.args(["/bin/sh", "-c", "eval \"$1\"; exit $?", self.tag, command]).current_dir(&work);
        wovra_proxy::SanitizedToolEnv::new(&home, &tmp).apply_to_command(&mut cmd);
        cmd.env("PATH", minimal_path()).env("DEVELOPER_DIR", developer_dir()).env("LANG", "en_US.UTF-8");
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
    fn git_is_started_by_its_full_path() {
        let git = git_program().unwrap();
        assert!(git.is_absolute() && git.is_file(), "{}", git.display());
    }

    #[test]
    fn a_git_that_cannot_be_run_is_passed_over_and_none_at_all_is_an_error() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let at = |dir: &str, mode: u32| {
            let dir = tmp.path().join(dir);
            fs::create_dir(&dir).unwrap();
            fs::write(dir.join("git"), "#!/bin/sh\n").unwrap();
            fs::set_permissions(dir.join("git"), fs::Permissions::from_mode(mode)).unwrap();
            dir.display().to_string()
        };
        let (plain, good) = (at("plain", 0o644), at("good", 0o755));
        let folder = tmp.path().join("folder");
        fs::create_dir_all(folder.join("git")).unwrap();
        let unusable = format!("{}:{plain}:{}", folder.display(), tmp.path().join("missing").display());
        assert_eq!(git_in(&format!("{unusable}:{good}")).unwrap(), Path::new(&good).join("git"));
        let e = git_in(&unusable).unwrap_err();
        assert!(e.code() == ErrorCode::Git && e.message().contains("no executable git"), "{e}");
    }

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
            Isolated {
                work: &work,
                scratch: &scratch,
                denied: &engine,
                tag: "attempt-test",
                limits,
                cancel: &cancel,
            }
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
        let net =
            sh(&format!("python3 -c 'import socket; socket.create_connection((\"127.0.0.1\", {port}), 2)'"));
        assert_ne!(net.exit_code, 0);
        assert!(net.stderr.contains("Operation not permitted"), "{}", net.stderr);

        // The host environment is not inherited.
        let env = sh("env");
        assert!(!env.stdout.contains(&home), "{}", env.stdout);
        assert!(env.stdout.contains(&format!("HOME={}", scratch.join("home").display())));
    }
}
