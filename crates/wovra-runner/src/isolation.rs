//! Honest platform isolation probe & sandboxed command execution (ADR §7 / §9.2, P0-3, P0-4):
//! - Isolation probe executes a real self-test with the EXACT same production sandbox runtime &
//!   profile (Linux requires real `bwrap` execution; `unshare` alone NEVER qualifies).
//! - Clears host environment (`env_clear()`) and injects ONLY a minimal allowlist (`PATH`, private
//!   attempt `HOME`, private attempt `TMPDIR`, `LC_ALL=C.UTF-8`, isolated `GIT_CONFIG_*`).
//! - macOS `sandbox-exec`: default-deny `network*`, `file-write*`, and `file-read-data`, allowing
//!   reads ONLY for necessary system runtime directories plus this attempt's workdir/tmp/home
//!   (blocking sibling task directories and the user's real `$HOME`!).
//!   Xcode and the Command Line Tools are readable; `/usr/bin/git` is only a stub that loads them.
//! - [`SandboxMode::ReadOnlySnapshot`] also denies writing the work directory.
//! - Linux `bwrap`: `--unshare-net --unshare-pid --die-with-parent`, read-only minimal system dirs (`/usr`, `/bin`, `/lib`, `/lib64`),
//!   `--tmpfs /tmp` mounted BEFORE `--bind <attempt_workdir>` so `/tmp`-hosted workdirs are never shadowed.
//! - Async process-group supervision (`run_sandboxed_command_async`) terminates the entire child
//!   process group on `cancel_rx` or `stop_deadline` and awaits OS reaping before returning.

mod clock;
mod wsl2;

pub use clock::{ClockAnomaly, ClockJumpMonitor, ClockSample, FreezeGate};
pub use wsl2::{Wsl2HostFacts, Wsl2QualificationConfig, qualify_wsl2};

use crate::{Result, RunnerError};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::Instant,
};
use tokio::sync::watch;
use wovra_net::IsolationLevel;

#[cfg(any(target_os = "macos", target_os = "linux"))]
const SANDBOX_PATH_ALLOWLIST: &str = "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformIsolation {
    pub os: String,
    pub arch: String,
    pub isolation_level: IsolationLevel,
    pub max_verified_level: IsolationLevel,
    pub verified_platform: bool,
    pub arbitrary_cli_allowed: bool,
    pub probe_notes: Vec<String>,
    /// Closed after sleep or a clock anomaly. Commands started with this value do not start
    /// while it is closed, and those that run are stopped until it opens again.
    #[serde(skip)]
    pub freeze: FreezeGate,
}

/// What a sandboxed command may write besides its private scratch directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxMode {
    WorkspaceWrite,
    /// Nothing. `HOME` is then inside the scratch `TMPDIR`, the only place left to write.
    ReadOnlySnapshot,
}

impl PlatformIsolation {
    /// Hard guard invoked before opening any arbitrary shell / CLI execution on a Runner.
    pub fn ensure_arbitrary_cli_allowed(&self) -> Result<()> {
        if !self.verified_platform || !self.arbitrary_cli_allowed {
            return Err(RunnerError::UnverifiedPlatform(format!(
                "os={} arch={} isolation={} verified={} arbitrary_cli_allowed={}",
                self.os,
                self.arch,
                self.isolation_level.as_str(),
                self.verified_platform,
                self.arbitrary_cli_allowed
            )));
        }
        Ok(())
    }

    /// Hard guard enforcing a task's minimum isolation level on the Runner itself (P0-3).
    pub fn ensure_meets(&self, required: IsolationLevel) -> Result<()> {
        if self.isolation_level < required {
            return Err(RunnerError::InsufficientIsolation(format!(
                "runner verified isolation '{}' is below task requirement '{}'",
                self.isolation_level.as_str(),
                required.as_str()
            )));
        }
        Ok(())
    }
}

struct SandboxScratch {
    _root: tempfile::TempDir,
    #[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
    home_dir: PathBuf,
    #[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
    tmp_dir: PathBuf,
}

impl SandboxScratch {
    fn create(mode: SandboxMode) -> Result<Self> {
        let root = tempfile::tempdir()?;
        let tmp_dir = root.path().join("tmp");
        let home_dir = match mode {
            SandboxMode::WorkspaceWrite => root.path().join("home"),
            SandboxMode::ReadOnlySnapshot => tmp_dir.join("home"),
        };
        fs::create_dir_all(&home_dir)?;
        fs::create_dir_all(&tmp_dir)?;
        let home_dir = fs::canonicalize(&home_dir)?;
        let tmp_dir = fs::canonicalize(&tmp_dir)?;
        Ok(Self { _root: root, home_dir, tmp_dir })
    }
}

#[cfg(target_os = "macos")]
fn escape_sbpl(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "\\\\").replace('"', "\\\"")
}

#[cfg(target_os = "macos")]
fn build_macos_seatbelt_profile(
    canon_work: &Path,
    canon_home: &Path,
    canon_tmp: &Path,
    extra_exec_literal: Option<&Path>,
    mode: SandboxMode,
) -> String {
    let work_s = escape_sbpl(canon_work);
    let home_s = escape_sbpl(canon_home);
    let tmp_s = escape_sbpl(canon_tmp);
    let extra_rule = extra_exec_literal
        .map(|p| format!("(allow file-read-data (literal \"{}\"))\n", escape_sbpl(p)))
        .unwrap_or_default();
    let xcode_rules: String = xcode_read_roots()
        .iter()
        .map(|p| format!("(allow file-read-data (subpath \"{}\"))\n", escape_sbpl(p)))
        .collect();
    // The last matching rule wins, so the workspace stays read-only wherever it is.
    let work_write = match mode {
        SandboxMode::WorkspaceWrite => format!("(allow file-write* (subpath \"{work_s}\"))\n"),
        SandboxMode::ReadOnlySnapshot => format!("(deny file-write* (subpath \"{work_s}\"))\n"),
    };
    format!(
        "(version 1)\n\
         (allow default)\n\
         (deny network*)\n\
         (deny file-write*)\n\
         (deny file-read-data)\n\
         (allow file-read-data\n\
           (literal \"/\")\n\
           (subpath \"/usr\")\n\
           (subpath \"/bin\")\n\
           (subpath \"/sbin\")\n\
           (subpath \"/System\")\n\
           (subpath \"/Library\")\n\
           (subpath \"/private/var/db\")\n\
           (subpath \"/dev\")\n\
           (subpath \"/etc\")\n\
           (subpath \"/private/etc\")\n\
           (subpath \"/opt/homebrew\")\n\
           (subpath \"{work_s}\")\n\
           (subpath \"{tmp_s}\")\n\
           (subpath \"{home_s}\"))\n\
         {extra_rule}\
         {xcode_rules}\
         (allow file-write*\n\
           (subpath \"{tmp_s}\")\n\
           (subpath \"{home_s}\")\n\
           (literal \"/dev/null\"))\n\
         {work_write}"
    )
}

/// Developer tools behind the stubs in `/usr/bin`: the standard places and, if another Xcode in
/// `/Applications` was selected, that one. The selection is a link only root can change.
#[cfg(target_os = "macos")]
fn xcode_read_roots() -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> =
        ["/Applications/Xcode.app", "/Library/Developer/CommandLineTools"].map(PathBuf::from).into();
    let selected = fs::canonicalize("/var/db/xcode_select_link").ok();
    let app =
        selected.as_deref().and_then(|p| p.ancestors().find(|a| a.extension().is_some_and(|e| e == "app")));
    if let Some(app) = app
        && app.parent() == Some(Path::new("/Applications"))
        && !roots.iter().any(|r| r == app)
    {
        roots.push(app.to_owned());
    }
    roots
}

#[cfg(target_os = "macos")]
fn resolve_extra_exec_literal(program: &str) -> Option<PathBuf> {
    let p = Path::new(program);
    if !p.is_absolute() {
        return None;
    }
    let canon = fs::canonicalize(p).ok()?;
    for prefix in ["/usr", "/bin", "/sbin", "/System", "/Library", "/opt/homebrew"] {
        if canon.starts_with(prefix) {
            return None;
        }
    }
    Some(canon)
}

/// P0-3: Minimal read-only system runtime dirs ONLY (never `--ro-bind / /`), and `--tmpfs /tmp`
/// mounted BEFORE the attempt's directories so `/tmp`-hosted ones are never shadowed.
#[cfg(any(target_os = "linux", all(test, unix)))]
fn bwrap_args(work: &Path, home: &Path, tmp: &Path, mode: SandboxMode) -> Vec<std::ffi::OsString> {
    let mut args: Vec<std::ffi::OsString> = vec![];
    let mut add = |list: &[&std::ffi::OsStr]| args.extend(list.iter().map(|a| (*a).to_owned()));
    // With its own PID namespace, everything inside ends together with its first process,
    // including what has left the process group.
    for flag in ["--unshare-net", "--unshare-pid", "--die-with-parent"] {
        add(&[flag.as_ref()]);
    }
    for dir in ["/usr", "/bin", "/lib", "/lib64", "/etc/alternatives"] {
        if matches!(dir, "/usr" | "/bin" | "/lib") || Path::new(dir).exists() {
            add(&["--ro-bind".as_ref(), dir.as_ref(), dir.as_ref()]);
        }
    }
    for arg in ["--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp"] {
        add(&[arg.as_ref()]);
    }
    let work_bind = match mode {
        SandboxMode::WorkspaceWrite => "--bind",
        SandboxMode::ReadOnlySnapshot => "--ro-bind",
    };
    // `tmp` first: in read-only mode `home` is inside it.
    for (bind, dir) in [(work_bind, work), ("--bind", tmp), ("--bind", home)] {
        add(&[bind.as_ref(), dir.as_os_str(), dir.as_os_str()]);
    }
    add(&["--chdir".as_ref(), work.as_os_str()]);
    args
}

#[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(unused_variables))]
fn build_sandbox_std_command(
    canon_work: &Path,
    scratch: &SandboxScratch,
    program: &str,
    args: &[&str],
    mode: SandboxMode,
) -> Result<Command> {
    #[cfg(target_os = "macos")]
    {
        if Path::new("/usr/bin/sandbox-exec").is_file() {
            let extra_exec = resolve_extra_exec_literal(program);
            let profile = build_macos_seatbelt_profile(
                canon_work,
                &scratch.home_dir,
                &scratch.tmp_dir,
                extra_exec.as_deref(),
                mode,
            );
            let mut cmd = Command::new("/usr/bin/sandbox-exec");
            cmd.arg("-p")
                .arg(&profile)
                .arg(program)
                .args(args)
                .current_dir(canon_work)
                .env_clear()
                .env("PATH", SANDBOX_PATH_ALLOWLIST)
                .env("HOME", &scratch.home_dir)
                .env("TMPDIR", &scratch.tmp_dir)
                .env("LC_ALL", "C.UTF-8")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_TERMINAL_PROMPT", "0");
            return Ok(cmd);
        }
    }

    #[cfg(target_os = "linux")]
    {
        let host = Wsl2HostFacts::read();
        if host.is_wsl() {
            host.check_work_dir(canon_work).map_err(RunnerError::UnverifiedPlatform)?;
        }
        let mut cmd = Command::new("bwrap");
        cmd.args(bwrap_args(canon_work, &scratch.home_dir, &scratch.tmp_dir, mode))
            .arg("--")
            .arg(program)
            .args(args)
            .env_clear()
            .env("PATH", SANDBOX_PATH_ALLOWLIST)
            .env("HOME", &scratch.home_dir)
            .env("TMPDIR", &scratch.tmp_dir)
            .env("LC_ALL", "C.UTF-8")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_TERMINAL_PROMPT", "0");
        return Ok(cmd);
    }

    #[allow(unreachable_code)]
    Err(RunnerError::UnverifiedPlatform(format!(
        "no verified OS sandbox runtime available on {}/{}",
        std::env::consts::OS,
        std::env::consts::ARCH
    )))
}

/// Runs a real self-test using the exact production sandbox builder to prove the sandbox
/// runtime actually works on this host (P0-3).
fn self_test_production_sandbox() -> bool {
    tempfile::tempdir().is_ok_and(|work| self_test_production_sandbox_in(work.path()))
}

fn self_test_production_sandbox_in(work: &Path) -> bool {
    let run = || -> Result<Output> {
        let mode = SandboxMode::WorkspaceWrite;
        let scratch = SandboxScratch::create(mode)?;
        let work = fs::canonicalize(work)?;
        let mut cmd =
            build_sandbox_std_command(&work, &scratch, "/bin/echo", &["wovra-sandbox-probe"], mode)?;
        Ok(cmd.stdin(Stdio::null()).output()?)
    };
    run().is_ok_and(|o| {
        o.status.success() && String::from_utf8_lossy(&o.stdout).contains("wovra-sandbox-probe")
    })
}

#[cfg(windows)]
const WINDOWS_CREATE_NO_WINDOW: u32 = 0x0800_0000;
#[cfg(windows)]
const WINDOWS_CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

fn hide_windows_console(cmd: &mut Command) -> &mut Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(WINDOWS_CREATE_NO_WINDOW);
    }
    cmd
}

/// Honestly probes actual host isolation capabilities by executing the exact production sandbox
/// self-test (P0-3):
/// - Never reports a higher `isolation_level` than what the host actually probed and verified!
/// - On Linux: ONLY `bwrap` self-test passing qualifies for `WorkspaceSandbox` (never `unshare` alone!).
/// - `verified_override_for_test == Some(false)` simulates an unverified platform.
/// - Inside WSL2 this reports nothing usable; see [`probe_platform_isolation_with_wsl2`].
pub fn probe_platform_isolation(
    requested_level: IsolationLevel,
    verified_override_for_test: Option<bool>,
) -> PlatformIsolation {
    probe_platform_isolation_with_wsl2(
        requested_level,
        verified_override_for_test,
        &Wsl2QualificationConfig::default(),
    )
}

/// [`probe_platform_isolation`] for a Runner that may be inside WSL2. There, `WorkspaceSandbox`
/// needs everything [`qualify_wsl2`] asks for. Elsewhere `wsl2` is without effect.
pub fn probe_platform_isolation_with_wsl2(
    requested_level: IsolationLevel,
    verified_override_for_test: Option<bool>,
    wsl2: &Wsl2QualificationConfig,
) -> PlatformIsolation {
    let os = std::env::consts::OS.to_owned();
    let arch = std::env::consts::ARCH.to_owned();
    let mut notes = Vec::new();

    let mut git_cmd = Command::new("git");
    hide_windows_console(&mut git_cmd);
    let git_ok = git_cmd.arg("--version").output().is_ok_and(|o| o.status.success());
    notes.push(format!("git_available={git_ok}"));

    let max_verified_level = match os.as_str() {
        "macos" => {
            let sandbox_ok = Path::new("/usr/bin/sandbox-exec").is_file() && self_test_production_sandbox();
            notes.push(format!("macos_sandbox_exec_selftest={sandbox_ok}"));
            if git_ok && sandbox_ok { IsolationLevel::WorkspaceSandbox } else { IsolationLevel::None }
        }
        "linux" => {
            // P0-3: Only real `bwrap` self-test qualifies for WorkspaceSandbox (NEVER `unshare` alone!).
            let host = Wsl2HostFacts::read();
            let bwrap_ok = if host.is_wsl() {
                let qualified = qualify_wsl2(wsl2, &host, self_test_production_sandbox_in);
                if let Err(why) = &qualified {
                    notes.push(format!("wsl2_refused={why}"));
                }
                qualified.is_ok()
            } else {
                self_test_production_sandbox()
            };
            notes.push(format!("linux_bwrap_selftest={bwrap_ok}"));
            if git_ok && bwrap_ok { IsolationLevel::WorkspaceSandbox } else { IsolationLevel::None }
        }
        "windows" => {
            // ADR §2 & §7 M3: Windows has no hardware-verified OS sandbox yet; honestly report
            // at most `Worktree` when Git is present and keep arbitrary shell execution fail-closed!
            notes.push("windows_os_sandbox_unverified=true".into());
            if git_ok { IsolationLevel::Worktree } else { IsolationLevel::None }
        }
        _ => {
            notes.push("unsupported_or_unverified_os".into());
            IsolationLevel::None
        }
    };

    let (verified_platform, effective_level) = match verified_override_for_test {
        Some(false) => {
            notes.push("verified_override=false".into());
            (false, IsolationLevel::None)
        }
        Some(true) => {
            // Even when tests force `verified=true`, NEVER inflate beyond actual probed max!
            let eff = requested_level.min(max_verified_level);
            notes.push(format!("verified_override=true;capped_level={}", eff.as_str()));
            (eff >= IsolationLevel::Worktree, eff)
        }
        None => {
            let eff = requested_level.min(max_verified_level);
            let verified = match os.as_str() {
                "macos" => {
                    eff >= IsolationLevel::Worktree && max_verified_level >= IsolationLevel::WorkspaceSandbox
                }
                "linux" => eff >= IsolationLevel::WorkspaceSandbox,
                _ => false,
            };
            (verified, if verified { eff } else { IsolationLevel::None })
        }
    };

    let arbitrary_cli_allowed = verified_platform && effective_level >= IsolationLevel::Worktree;
    if !arbitrary_cli_allowed {
        notes.push("arbitrary_cli_refused_unverified_or_unisolated".into());
    }

    PlatformIsolation {
        os,
        arch,
        isolation_level: effective_level,
        max_verified_level,
        verified_platform,
        arbitrary_cli_allowed,
        probe_notes: notes,
        freeze: FreezeGate::default(),
    }
}

/// Runs a controlled command synchronously inside the verified production OS sandbox confined to
/// `work_dir` (network denied, host env cleared, reads/writes restricted to attempt dirs).
pub fn run_sandboxed_command(
    work_dir: &Path,
    program: &str,
    args: &[&str],
    isolation: &PlatformIsolation,
) -> Result<Output> {
    run_sandboxed_command_in_mode(work_dir, program, args, isolation, SandboxMode::WorkspaceWrite)
}

/// [`run_sandboxed_command`] with a choice of what may be written.
pub fn run_sandboxed_command_in_mode(
    work_dir: &Path,
    program: &str,
    args: &[&str],
    isolation: &PlatformIsolation,
    mode: SandboxMode,
) -> Result<Output> {
    isolation.ensure_arbitrary_cli_allowed()?;
    if isolation.freeze.is_frozen() {
        return Err(RunnerError::Cancelled("frozen after a clock anomaly; nothing is started".into()));
    }
    let canon_work = fs::canonicalize(work_dir)?;
    let scratch = SandboxScratch::create(mode)?;
    let mut cmd = build_sandbox_std_command(&canon_work, &scratch, program, args, mode)?;
    hide_windows_console(&mut cmd);
    cmd.stdin(Stdio::null());
    Ok(cmd.output()?)
}

#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq)]
enum SignalOutcome {
    Delivered,
    NoSuchProcess,
    Failed(String),
}

#[cfg(unix)]
fn signal_process_group(pgid: u32, signal: &str) -> SignalOutcome {
    let target = format!("-{pgid}");
    match Command::new("/bin/kill")
        .args([signal, "--", &target])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
    {
        Ok(out) if out.status.success() => SignalOutcome::Delivered,
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
            if stderr.to_ascii_lowercase().contains("no such process") {
                SignalOutcome::NoSuchProcess
            } else {
                SignalOutcome::Failed(format!(
                    "kill {signal} -{pgid} failed ({:?}): {stderr}",
                    out.status.code()
                ))
            }
        }
        Err(e) => SignalOutcome::Failed(format!("failed to invoke /bin/kill {signal} -{pgid}: {e}")),
    }
}

#[cfg(unix)]
fn kill_process_group_hard(pgid: u32) -> std::result::Result<(), String> {
    match signal_process_group(pgid, "-KILL") {
        SignalOutcome::Delivered | SignalOutcome::NoSuchProcess => Ok(()),
        SignalOutcome::Failed(why) => Err(why),
    }
}

/// Headroom reserved INSIDE the single original `stop_deadline` so kill + reap + pgid check +
/// stream cutoff + scratch cleanup all complete strictly before `stop_deadline` (ZERO extra
/// post-deadline grace!).
const KILL_HEADROOM: std::time::Duration = std::time::Duration::from_millis(250);

fn kill_trigger_for(stop_deadline: Instant) -> Instant {
    let now = Instant::now();
    let rem = stop_deadline.saturating_duration_since(now);
    if rem > std::time::Duration::from_millis(400) {
        stop_deadline.checked_sub(KILL_HEADROOM).unwrap_or(now)
    } else if !rem.is_zero() {
        now + rem / 2
    } else {
        stop_deadline
    }
}

/// Actively verifies that every process in `pgid` has exited (`kill -0 -- -pgid` reports ESRCH)
/// strictly before `deadline` (rechecking `Instant::now() >= deadline` even when ESRCH is observed!).
#[cfg(unix)]
async fn verify_process_group_empty(pgid: u32, deadline: Instant) -> std::result::Result<(), String> {
    loop {
        if Instant::now() >= deadline {
            return Err(format!("process group {pgid} exit not proven before cutoff deadline"));
        }
        match signal_process_group(pgid, "-0") {
            SignalOutcome::NoSuchProcess => {
                if Instant::now() >= deadline {
                    return Err(format!("process group {pgid} emptied only at or after cutoff deadline"));
                }
                return Ok(());
            }
            SignalOutcome::Failed(why) => return Err(why),
            SignalOutcome::Delivered => {
                if Instant::now() >= deadline {
                    return Err(format!("process group {pgid} still has live members at cutoff deadline"));
                }
                let _ = kill_process_group_hard(pgid);
                let step = std::time::Duration::from_millis(15)
                    .min(deadline.saturating_duration_since(Instant::now()));
                if step.is_zero() {
                    return Err(format!("process group {pgid} still has live members at cutoff deadline"));
                }
                tokio::time::sleep(step).await;
            }
        }
    }
}

#[cfg(windows)]
fn kill_process_group_hard(pid: u32) -> std::result::Result<(), String> {
    let mut cmd = Command::new("taskkill");
    hide_windows_console(&mut cmd);
    match cmd
        .args(["/F", "/T", "/PID", &pid.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
    {
        Ok(out) if out.status.success() || out.status.code() == Some(128) => Ok(()),
        Ok(out) => Err(format!(
            "taskkill /F /T /PID {pid} failed ({:?}): {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).trim()
        )),
        Err(e) => Err(format!("failed to invoke taskkill /F /T /PID {pid}: {e}")),
    }
}

/// On Windows without a verified Job Object enclosing all descendants, full process-tree exit
/// proof cannot be guaranteed — fail closed as `Indeterminate` rather than falsely returning `Ok`!
#[cfg(windows)]
async fn verify_process_group_empty(_pid: u32, _deadline: Instant) -> std::result::Result<(), String> {
    Err("Windows lacks full-descendant Job Object exit proof".into())
}

/// Retains any unfinished child reap / process-group kill / pipe cleanup in a detached background
/// reaper so the caller can return `Err(RunnerError::Indeterminate)` immediately at `stop_deadline`
/// without leaking zombies or running unbounded `child.kill().await` inline (Round-3 P0).
fn spawn_background_reaper(
    mut child: Option<tokio::process::Child>,
    pid: Option<u32>,
    stdout_task: Option<tokio::task::JoinHandle<Vec<u8>>>,
    stderr_task: Option<tokio::task::JoinHandle<Vec<u8>>>,
) {
    tokio::spawn(async move {
        #[cfg(any(unix, windows))]
        if let Some(pgid) = pid {
            let _ = kill_process_group_hard(pgid);
        }
        if let Some(ref mut ch) = child {
            let _ = ch.start_kill();
            let _ = ch.wait().await;
        }
        #[cfg(any(unix, windows))]
        if let Some(pgid) = pid {
            let _ = kill_process_group_hard(pgid);
        }
        for handle in [stdout_task, stderr_task].into_iter().flatten() {
            handle.abort();
            let _ = handle.await;
        }
    });
}

/// Kills the child process group non-blockingly (`killpg` + `start_kill`, NEVER unbounded
/// `ch.kill().await`), bounds OS reaping and pipe EOF verification strictly to ONE single
/// original `stop_deadline`, retains any unfinished cleanup in [`spawn_background_reaper`], and
/// rechecks `Instant::now() >= deadline` before returning `Ok(())` (ADR-002 §2.4, Round-3 P0).
///
/// Returns `Ok(())` ONLY when full process-group termination AND output stream cutoff are
/// proven strictly BEFORE `stop_deadline`; otherwise returns `Err(reason)` so the caller
/// MUST propagate `Indeterminate` rather than falsely reporting `Stopped` or `passed`.
async fn terminate_and_verify_cutoff(
    mut child: Option<tokio::process::Child>,
    pid: Option<u32>,
    stdout_task: &mut Option<tokio::task::JoinHandle<Vec<u8>>>,
    stderr_task: &mut Option<tokio::task::JoinHandle<Vec<u8>>>,
    stop_deadline: Option<Instant>,
) -> std::result::Result<(), String> {
    let cutoff_deadline =
        stop_deadline.unwrap_or_else(|| Instant::now() + std::time::Duration::from_millis(400));
    let mut unproven: Vec<String> = Vec::new();
    #[cfg(any(unix, windows))]
    if let Some(pgid) = pid
        && let Err(why) = kill_process_group_hard(pgid)
    {
        unproven.push(why);
    }
    if let Some(ref mut ch) = child {
        // Issue non-blocking kill signal ONLY — never `ch.kill().await`, which awaits reap unboundedly!
        let _ = ch.start_kill();
    }

    if Instant::now() >= cutoff_deadline {
        spawn_background_reaper(child.take(), pid, stdout_task.take(), stderr_task.take());
        unproven.push("cutoff deadline already reached before reap and stream cutoff".into());
        return Err(unproven.join("; "));
    }

    if let Some(mut ch) = child.take() {
        let rem = cutoff_deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            spawn_background_reaper(Some(ch), pid, stdout_task.take(), stderr_task.take());
            unproven.push("child process failed to reap before stop_deadline".into());
            return Err(unproven.join("; "));
        }
        match tokio::time::timeout(rem, ch.wait()).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => unproven.push(format!("child reap failed: {e}")),
            Err(_) => {
                spawn_background_reaper(Some(ch), pid, stdout_task.take(), stderr_task.take());
                unproven.push("child process failed to reap before stop_deadline".into());
                return Err(unproven.join("; "));
            }
        }
    }
    #[cfg(any(unix, windows))]
    if let Some(pgid) = pid
        && let Err(why) = verify_process_group_empty(pgid, cutoff_deadline).await
    {
        unproven.push(why);
    }

    // Verify both stdout and stderr pipes reach EOF cleanly strictly before `cutoff_deadline`
    // (an escaped descendant outside the process group holding a pipe open fails this check!).
    for (name, task) in [("stdout", stdout_task), ("stderr", stderr_task)] {
        if let Some(mut handle) = task.take() {
            let rem = cutoff_deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                spawn_background_reaper(None, pid, Some(handle), None);
                unproven.push(format!(
                    "{name} stream remained open past cutoff deadline (possible escaped descendant)"
                ));
                continue;
            }
            match tokio::time::timeout(rem, &mut handle).await {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => unproven.push(format!("{name} pipe task failed: {e}")),
                Err(_) => {
                    spawn_background_reaper(None, pid, Some(handle), None);
                    unproven.push(format!(
                        "{name} stream remained open past cutoff deadline (possible escaped descendant)"
                    ));
                }
            }
        }
    }

    if Instant::now() >= cutoff_deadline {
        spawn_background_reaper(None, pid, None, None);
        unproven.push("termination and stream cutoff reached or overran original stop_deadline".into());
    }

    if unproven.is_empty() { Ok(()) } else { Err(unproven.join("; ")) }
}

/// Runs a controlled command asynchronously inside its own Unix process group under the verified
/// production OS sandbox while supervising BOTH `cancel_rx` (`StopOrder` / shutdown) AND
/// `stop_deadline_rx` (conservative lease stop-line) in real time (P0-3, P0-4):
/// - Immediately kills the ENTIRE child process group (`SIGKILL`) on cancellation or stop-line expiry.
/// - Strictly awaits OS reaping (`child.wait().await`) BEFORE returning `Err(RunnerError::Cancelled)`.
/// - Stops the process group (`SIGSTOP`) while `isolation.freeze` is closed, and lets it go on
///   afterwards. Cancellation and stop-line still end it meanwhile. Windows cannot stop a
///   process tree, so there it is ended.
pub async fn run_sandboxed_command_async(
    work_dir: &Path,
    program: &str,
    args: &[&str],
    isolation: &PlatformIsolation,
    cancel_rx: watch::Receiver<bool>,
    stop_deadline_rx: watch::Receiver<Option<Instant>>,
) -> Result<Output> {
    let mode = SandboxMode::WorkspaceWrite;
    run_sandboxed_command_async_in_mode(work_dir, program, args, isolation, cancel_rx, stop_deadline_rx, mode)
        .await
}

/// [`run_sandboxed_command_async`] with a choice of what may be written.
pub async fn run_sandboxed_command_async_in_mode(
    work_dir: &Path,
    program: &str,
    args: &[&str],
    isolation: &PlatformIsolation,
    mut cancel_rx: watch::Receiver<bool>,
    mut stop_deadline_rx: watch::Receiver<Option<Instant>>,
    mode: SandboxMode,
) -> Result<Output> {
    isolation.ensure_arbitrary_cli_allowed()?;
    let mut freeze_rx = isolation.freeze.subscribe();
    if *freeze_rx.borrow() {
        crate::handoff::wait_or_cancel(
            isolation.freeze.wait_released(),
            &cancel_rx,
            &stop_deadline_rx,
            "cancelled while frozen, before launch",
        )
        .await?;
    }
    if *cancel_rx.borrow() {
        return Err(RunnerError::Cancelled("cancelled before launch".into()));
    }
    if let Some(dl) = *stop_deadline_rx.borrow()
        && Instant::now() >= dl
    {
        return Err(RunnerError::Cancelled("stop-line already expired before launch".into()));
    }

    let canon_work = fs::canonicalize(work_dir)?;
    let scratch = SandboxScratch::create(mode)?;
    let std_cmd = build_sandbox_std_command(&canon_work, &scratch, program, args, mode)?;
    let mut cmd = tokio::process::Command::from(std_cmd);
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    #[cfg(unix)]
    {
        // Safe Rust API (std 1.64+): place child in its own process group (pgid == child.pid).
        cmd.process_group(0);
    }
    #[cfg(windows)]
    {
        // Safe Rust std API: CREATE_NEW_PROCESS_GROUP (0x0000_0200) lets `taskkill /F /T /PID`
        // terminate the entire child process tree cleanly; CREATE_NO_WINDOW (0x0800_0000) prevents
        // flashing a console window when launched from a detached/GUI daemon.
        cmd.creation_flags(WINDOWS_CREATE_NEW_PROCESS_GROUP | WINDOWS_CREATE_NO_WINDOW);
    }

    let mut child = cmd.spawn()?;
    let child_pid = child.id();
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let mut stdout_task = Some(tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(mut r) = stdout_pipe {
            let _ = tokio::io::AsyncReadExt::read_to_end(&mut r, &mut buf).await;
        }
        buf
    }));
    let mut stderr_task = Some(tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(mut r) = stderr_pipe {
            let _ = tokio::io::AsyncReadExt::read_to_end(&mut r, &mut buf).await;
        }
        buf
    }));

    #[cfg(unix)]
    let mut stopped = false;
    let mut deadline_watch_open = true;
    loop {
        let frozen = *freeze_rx.borrow_and_update();
        #[cfg(unix)]
        if frozen != stopped
            && let Some(pgid) = child_pid
        {
            let sig = if frozen { "-STOP" } else { "-CONT" };
            match signal_process_group(pgid, sig) {
                SignalOutcome::Delivered => {
                    stopped = frozen;
                }
                SignalOutcome::NoSuchProcess => {
                    stopped = frozen;
                }
                SignalOutcome::Failed(why) => {
                    let orig_dl = *stop_deadline_rx.borrow();
                    let cutoff = terminate_and_verify_cutoff(
                        Some(child),
                        child_pid,
                        &mut stdout_task,
                        &mut stderr_task,
                        orig_dl,
                    )
                    .await;
                    return match cutoff {
                        Ok(()) => Err(RunnerError::Cancelled(format!(
                            "killed process group after freeze signal {sig} failed: {why}"
                        ))),
                        Err(e) => Err(RunnerError::Indeterminate(format!(
                            "freeze signal {sig} failed ({why}) and termination cutoff unproven: {e}"
                        ))),
                    };
                }
            }
        }
        #[cfg(not(unix))]
        if frozen {
            let orig_dl = *stop_deadline_rx.borrow();
            return match terminate_and_verify_cutoff(
                Some(child),
                child_pid,
                &mut stdout_task,
                &mut stderr_task,
                orig_dl,
            )
            .await
            {
                Ok(()) => Err(RunnerError::Cancelled("killed process tree after a clock anomaly".into())),
                Err(why) => {
                    Err(RunnerError::Indeterminate(format!("clock-anomaly kill cutoff unproven: {why}")))
                }
            };
        }
        let maybe_deadline = *stop_deadline_rx.borrow();
        // Round-3 P0: Check cancel & absolute deadline BEFORE polling `child.wait()` so a delayed
        // poll can NEVER prefer a late `Ok(exit_code == 0)` over an already-expired stop-line!
        if *cancel_rx.borrow() {
            return match terminate_and_verify_cutoff(
                Some(child),
                child_pid,
                &mut stdout_task,
                &mut stderr_task,
                maybe_deadline,
            )
            .await
            {
                Ok(()) => Err(RunnerError::Cancelled("killed process group on StopOrder/cancel".into())),
                Err(why) => Err(RunnerError::Indeterminate(format!(
                    "StopOrder/cancel termination or stream cutoff unproven: {why}"
                ))),
            };
        }
        if let Some(dl) = maybe_deadline
            && Instant::now() >= dl
        {
            return match terminate_and_verify_cutoff(
                Some(child),
                child_pid,
                &mut stdout_task,
                &mut stderr_task,
                Some(dl),
            )
            .await
            {
                Ok(()) => Err(RunnerError::Indeterminate(
                    "stop-line expired before child exit could be accepted".into(),
                )),
                Err(why) => Err(RunnerError::Indeterminate(format!(
                    "stop-line expiry termination or stream cutoff unproven: {why}"
                ))),
            };
        }
        let sleep_deadline = async move {
            match maybe_deadline {
                Some(dl) => {
                    tokio::time::sleep_until(tokio::time::Instant::from_std(kill_trigger_for(dl))).await
                }
                None => std::future::pending::<()>().await,
            }
        };

        // Round-3 P0: `biased;` checks deadline & cancel arms FIRST before `child.wait()`!
        tokio::select! {
            biased;
            _ = sleep_deadline => {
                let orig_dl = *stop_deadline_rx.borrow();
                return match terminate_and_verify_cutoff(
                    Some(child),
                    child_pid,
                    &mut stdout_task,
                    &mut stderr_task,
                    orig_dl,
                )
                .await
                {
                    Ok(()) => Err(RunnerError::Cancelled(
                        "killed process group on conservative stop-line expiry".into(),
                    )),
                    Err(why) => Err(RunnerError::Indeterminate(format!(
                        "stop-line expiry termination or stream cutoff unproven: {why}"
                    ))),
                };
            }
            changed = cancel_rx.changed() => {
                if changed.is_err() || *cancel_rx.borrow() {
                    let orig_dl = *stop_deadline_rx.borrow();
                    return match terminate_and_verify_cutoff(
                        Some(child),
                        child_pid,
                        &mut stdout_task,
                        &mut stderr_task,
                        orig_dl,
                    )
                    .await
                    {
                        Ok(()) => Err(RunnerError::Cancelled(
                            "killed process group on StopOrder/cancel".into(),
                        )),
                        Err(why) => Err(RunnerError::Indeterminate(format!(
                            "StopOrder/cancel termination or stream cutoff unproven: {why}"
                        ))),
                    };
                }
            }
            _ = freeze_rx.changed() => {}
            dl_changed = stop_deadline_rx.changed(), if deadline_watch_open => {
                if dl_changed.is_err() {
                    // Sender dropped; disable only this arm so the last known `stop_deadline`,
                    // `cancel_rx`, and `child.wait()` continue operating without hanging!
                    deadline_watch_open = false;
                }
                // Re-arm sleep_until with the renewed stop-line on the next loop iteration!
            }
            status_res = child.wait() => {
                let status = status_res?;
                let orig_dl_on_exit = *stop_deadline_rx.borrow();
                if *cancel_rx.borrow() {
                    return match terminate_and_verify_cutoff(
                        None,
                        child_pid,
                        &mut stdout_task,
                        &mut stderr_task,
                        orig_dl_on_exit,
                    )
                    .await
                    {
                        Ok(()) => Err(RunnerError::Cancelled(
                            "cancelled as child exited".into(),
                        )),
                        Err(why) => Err(RunnerError::Indeterminate(format!(
                            "cancel cutoff unproven after child exit: {why}"
                        ))),
                    };
                }
                if let Some(dl) = orig_dl_on_exit
                    && Instant::now() >= dl
                {
                    let _ = terminate_and_verify_cutoff(
                        None,
                        child_pid,
                        &mut stdout_task,
                        &mut stderr_task,
                        Some(dl),
                    )
                    .await;
                    return Err(RunnerError::Indeterminate(
                        "child exit observed at or after stop_deadline".into(),
                    ));
                }
                // P1-1 & P1-2: Bound stdout/stderr pipe draining + remaining process-group cleanup
                // under the SAME overall deadline (`min(exit + 2s, deadline)`), `cancel_rx`, AND
                // `freeze_rx`, tracking each `JoinHandle` in an `Option` so an already-finished pipe
                // is NEVER polled/awaited twice!
                let post_exit_cap = Instant::now() + std::time::Duration::from_secs(2);
                let mut stdout_buf: Option<Vec<u8>> = None;
                let mut stderr_buf: Option<Vec<u8>> = None;

                while stdout_task.is_some() || stderr_task.is_some() {
                    let cur_dl = *stop_deadline_rx.borrow();
                    if *cancel_rx.borrow() {
                        return match terminate_and_verify_cutoff(
                            None,
                            child_pid,
                            &mut stdout_task,
                            &mut stderr_task,
                            cur_dl,
                        )
                        .await
                        {
                            Ok(()) => Err(RunnerError::Cancelled(
                                "killed lingering process group during output drain on cancel".into(),
                            )),
                            Err(why) => Err(RunnerError::Indeterminate(format!(
                                "lingering output drain cancel cutoff unproven: {why}"
                            ))),
                        };
                    }
                    if let Some(dl) = cur_dl
                        && Instant::now() >= dl
                    {
                        let _ = terminate_and_verify_cutoff(
                            None,
                            child_pid,
                            &mut stdout_task,
                            &mut stderr_task,
                            Some(dl),
                        )
                        .await;
                        return Err(RunnerError::Indeterminate(
                            "stop_deadline expired while draining child output pipes".into(),
                        ));
                    }
                    let drain_deadline = match cur_dl {
                        Some(dl) => kill_trigger_for(dl).min(post_exit_cap),
                        None => post_exit_cap,
                    };
                    let frozen_drain = *freeze_rx.borrow_and_update();
                    #[cfg(unix)]
                    if frozen_drain != stopped
                        && let Some(pgid) = child_pid
                    {
                        let sig = if frozen_drain { "-STOP" } else { "-CONT" };
                        let _ = signal_process_group(pgid, sig);
                        stopped = frozen_drain;
                    }
                    #[cfg(not(unix))]
                    if frozen_drain {
                        let orig_dl = *stop_deadline_rx.borrow();
                        return match terminate_and_verify_cutoff(
                            None,
                            child_pid,
                            &mut stdout_task,
                            &mut stderr_task,
                            orig_dl,
                        )
                        .await
                        {
                            Ok(()) => Err(RunnerError::Cancelled(
                                "killed lingering process tree during output drain after clock anomaly".into(),
                            )),
                            Err(why) => Err(RunnerError::Indeterminate(format!(
                                "output drain clock-anomaly kill cutoff unproven: {why}"
                            ))),
                        };
                    }
                    // Round-3 P0: Check deadline & cancel arms FIRST before pipe completion arms!
                    tokio::select! {
                        biased;
                        _ = tokio::time::sleep_until(tokio::time::Instant::from_std(drain_deadline)) => {
                            let orig_dl = *stop_deadline_rx.borrow();
                            let deadline_triggered = orig_dl.is_some_and(|dl| Instant::now() >= kill_trigger_for(dl));
                            return match terminate_and_verify_cutoff(
                                None,
                                child_pid,
                                &mut stdout_task,
                                &mut stderr_task,
                                orig_dl,
                            )
                            .await
                            {
                                Ok(()) if deadline_triggered => Err(RunnerError::Cancelled(
                                    "killed lingering process group holding output pipes before deadline expiry".into(),
                                )),
                                Ok(()) => Err(RunnerError::Cancelled(
                                    "killed lingering grandchild process group holding output pipes open after parent exit".into(),
                                )),
                                Err(why) => Err(RunnerError::Indeterminate(format!(
                                    "escaped descendant or unproven stream cutoff after parent exit: {why}"
                                ))),
                            };
                        }
                        changed = cancel_rx.changed() => {
                            if changed.is_err() || *cancel_rx.borrow() {
                                let orig_dl = *stop_deadline_rx.borrow();
                                return match terminate_and_verify_cutoff(
                                    None,
                                    child_pid,
                                    &mut stdout_task,
                                    &mut stderr_task,
                                    orig_dl,
                                )
                                .await
                                {
                                    Ok(()) => Err(RunnerError::Cancelled(
                                        "killed lingering process group during output drain on cancel".into(),
                                    )),
                                    Err(why) => Err(RunnerError::Indeterminate(format!(
                                        "lingering output drain cancel cutoff unproven: {why}"
                                    ))),
                                };
                            }
                        }
                        _ = freeze_rx.changed() => {}
                        res = async {
                            match stdout_task.as_mut() {
                                Some(h) => h.await,
                                None => std::future::pending().await,
                            }
                        } => {
                            stdout_task = None;
                            stdout_buf = Some(res.unwrap_or_default());
                        }
                        res = async {
                            match stderr_task.as_mut() {
                                Some(h) => h.await,
                                None => std::future::pending().await,
                            }
                        } => {
                            stderr_task = None;
                            stderr_buf = Some(res.unwrap_or_default());
                        }
                    }
                }

                // P1-1 & Round-3 P0: Even on normal exit after both pipes close, hard-kill any
                // surviving detached grandchild still in the child's process group and verify the
                // group is empty strictly BEFORE the original `stop_deadline`!
                #[cfg(any(unix, windows))]
                if let Some(pgid) = child_pid {
                    let orig_dl = *stop_deadline_rx.borrow();
                    if let Some(dl) = orig_dl
                        && Instant::now() >= dl
                    {
                        spawn_background_reaper(None, child_pid, None, None);
                        return Err(RunnerError::Indeterminate(
                            "stop_deadline reached before post-exit process-group verification".into(),
                        ));
                    }
                    let cleanup_dl =
                        orig_dl.unwrap_or_else(|| Instant::now() + std::time::Duration::from_millis(300));
                    if let Err(why) = kill_process_group_hard(pgid) {
                        return Err(RunnerError::Indeterminate(format!(
                            "post-exit process-group cleanup failed: {why}"
                        )));
                    }
                    if let Err(why) = verify_process_group_empty(pgid, cleanup_dl).await {
                        spawn_background_reaper(None, child_pid, None, None);
                        return Err(RunnerError::Indeterminate(format!(
                            "post-exit process-group emptiness unproven: {why}"
                        )));
                    }
                }
                if *cancel_rx.borrow() {
                    return Err(RunnerError::Indeterminate(
                        "cancel observed before returning command output".into(),
                    ));
                }
                if let Some(dl) = *stop_deadline_rx.borrow()
                    && Instant::now() >= dl
                {
                    return Err(RunnerError::Indeterminate(
                        "command completion observed at or after stop_deadline".into(),
                    ));
                }
                return Ok(Output {
                    status,
                    stdout: stdout_buf.unwrap_or_default(),
                    stderr: stderr_buf.unwrap_or_default(),
                });
            }
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn bwrap_isolates_network_and_processes_and_binds_the_workspace_as_asked() {
        let (work, home, tmp) = (Path::new("/w"), Path::new("/s/tmp/home"), Path::new("/s/tmp"));
        for (mode, bind) in [
            (SandboxMode::WorkspaceWrite, "--bind /w /w"),
            (SandboxMode::ReadOnlySnapshot, "--ro-bind /w /w"),
        ] {
            let args: Vec<_> =
                bwrap_args(work, home, tmp, mode).into_iter().map(|a| a.into_string().unwrap()).collect();
            let line = format!(" {} ", args.join(" "));
            assert!(line.starts_with(" --unshare-net --unshare-pid --die-with-parent "), "{line}");
            assert!(line.contains(&format!(" {bind} ")), "{line}");
            let at = |s: &str| line.find(s).unwrap();
            assert!(at("--tmpfs /tmp") < at(bind) && at("--bind /s/tmp ") < at("--bind /s/tmp/home "));
        }
    }
}
