//! Honest platform isolation probe & sandboxed command execution (ADR §7 / §9.2, P0-3, P0-4):
//! - Isolation probe executes a real self-test with the EXACT same production sandbox runtime &
//!   profile (Linux requires real `bwrap` execution; `unshare` alone NEVER qualifies).
//! - Clears host environment (`env_clear()`) and injects ONLY a minimal allowlist (`PATH`, private
//!   attempt `HOME`, private attempt `TMPDIR`, `LC_ALL=C.UTF-8`, isolated `GIT_CONFIG_*`).
//! - macOS `sandbox-exec`: default-deny `network*`, `file-write*`, and `file-read-data`, allowing
//!   reads ONLY for necessary system runtime directories plus this attempt's workdir/tmp/home
//!   (blocking sibling task directories and the user's real `$HOME`!).
//! - Linux `bwrap`: `--unshare-net`, read-only minimal system dirs (`/usr`, `/bin`, `/lib`, `/lib64`),
//!   `--tmpfs /tmp` mounted BEFORE `--bind <attempt_workdir>` so `/tmp`-hosted workdirs are never shadowed.
//! - Async process-group supervision (`run_sandboxed_command_async`) terminates the entire child
//!   process group on `cancel_rx` or `stop_deadline` and awaits OS reaping before returning.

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
const SANDBOX_PATH_ALLOWLIST: &str =
    "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformIsolation {
    pub os: String,
    pub arch: String,
    pub isolation_level: IsolationLevel,
    pub max_verified_level: IsolationLevel,
    pub verified_platform: bool,
    pub arbitrary_cli_allowed: bool,
    pub probe_notes: Vec<String>,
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
    fn create() -> Result<Self> {
        let root = tempfile::tempdir()?;
        let home_dir = root.path().join("home");
        let tmp_dir = root.path().join("tmp");
        fs::create_dir_all(&home_dir)?;
        fs::create_dir_all(&tmp_dir)?;
        let home_dir = fs::canonicalize(&home_dir)?;
        let tmp_dir = fs::canonicalize(&tmp_dir)?;
        Ok(Self {
            _root: root,
            home_dir,
            tmp_dir,
        })
    }
}

#[cfg(target_os = "macos")]
fn escape_sbpl(p: &Path) -> String {
    p.to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
}

#[cfg(target_os = "macos")]
fn build_macos_seatbelt_profile(
    canon_work: &Path,
    canon_home: &Path,
    canon_tmp: &Path,
    extra_exec_literal: Option<&Path>,
) -> String {
    let work_s = escape_sbpl(canon_work);
    let home_s = escape_sbpl(canon_home);
    let tmp_s = escape_sbpl(canon_tmp);
    let extra_rule = extra_exec_literal
        .map(|p| format!("(allow file-read-data (literal \"{}\"))\n", escape_sbpl(p)))
        .unwrap_or_default();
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
         (allow file-write*\n\
           (subpath \"{work_s}\")\n\
           (subpath \"{tmp_s}\")\n\
           (subpath \"{home_s}\")\n\
           (literal \"/dev/null\"))\n"
    )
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

#[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(unused_variables))]
fn build_sandbox_std_command(
    canon_work: &Path,
    scratch: &SandboxScratch,
    program: &str,
    args: &[&str],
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
        let mut cmd = Command::new("bwrap");
        // P0-3: Minimal read-only system runtime dirs ONLY (never `--ro-bind / /`),
        // and mount `--tmpfs /tmp` BEFORE `--bind <attempt_workdir>` so `/tmp`-hosted
        // work directories are never shadowed!
        cmd.args([
            "--unshare-net",
            "--die-with-parent",
            "--ro-bind",
            "/usr",
            "/usr",
            "--ro-bind",
            "/bin",
            "/bin",
            "--ro-bind",
            "/lib",
            "/lib",
        ]);
        if Path::new("/lib64").exists() {
            cmd.args(["--ro-bind", "/lib64", "/lib64"]);
        }
        if Path::new("/etc/alternatives").exists() {
            cmd.args(["--ro-bind", "/etc/alternatives", "/etc/alternatives"]);
        }
        cmd.args(["--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp"])
            .arg("--bind")
            .arg(canon_work)
            .arg(canon_work)
            .arg("--bind")
            .arg(&scratch.home_dir)
            .arg(&scratch.home_dir)
            .arg("--bind")
            .arg(&scratch.tmp_dir)
            .arg(&scratch.tmp_dir)
            .arg("--chdir")
            .arg(canon_work)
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
    let Ok(work_tmp) = tempfile::tempdir() else {
        return false;
    };
    let Ok(canon_work) = fs::canonicalize(work_tmp.path()) else {
        return false;
    };
    let Ok(scratch) = SandboxScratch::create() else {
        return false;
    };
    let Ok(mut cmd) = build_sandbox_std_command(
        &canon_work,
        &scratch,
        "/bin/echo",
        &["wovra-sandbox-probe"],
    ) else {
        return false;
    };
    cmd.stdin(Stdio::null())
        .output()
        .is_ok_and(|o| {
            o.status.success()
                && String::from_utf8_lossy(&o.stdout).contains("wovra-sandbox-probe")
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
pub fn probe_platform_isolation(
    requested_level: IsolationLevel,
    verified_override_for_test: Option<bool>,
) -> PlatformIsolation {
    let os = std::env::consts::OS.to_owned();
    let arch = std::env::consts::ARCH.to_owned();
    let mut notes = Vec::new();

    let mut git_cmd = Command::new("git");
    hide_windows_console(&mut git_cmd);
    let git_ok = git_cmd
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    notes.push(format!("git_available={git_ok}"));

    let max_verified_level = match os.as_str() {
        "macos" => {
            let sandbox_ok = Path::new("/usr/bin/sandbox-exec").is_file()
                && self_test_production_sandbox();
            notes.push(format!("macos_sandbox_exec_selftest={sandbox_ok}"));
            if git_ok && sandbox_ok {
                IsolationLevel::WorkspaceSandbox
            } else {
                IsolationLevel::None
            }
        }
        "linux" => {
            // P0-3: Only real `bwrap` self-test qualifies for WorkspaceSandbox (NEVER `unshare` alone!).
            let bwrap_ok = Command::new("bwrap")
                .arg("--version")
                .output()
                .is_ok_and(|o| o.status.success())
                && self_test_production_sandbox();
            notes.push(format!("linux_bwrap_selftest={bwrap_ok}"));
            if git_ok && bwrap_ok {
                IsolationLevel::WorkspaceSandbox
            } else {
                IsolationLevel::None
            }
        }
        "windows" => {
            // ADR §2 & §7 M3: Windows has no hardware-verified OS sandbox yet; honestly report
            // at most `Worktree` when Git is present and keep arbitrary shell execution fail-closed!
            notes.push("windows_os_sandbox_unverified=true".into());
            if git_ok {
                IsolationLevel::Worktree
            } else {
                IsolationLevel::None
            }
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
            notes.push(format!(
                "verified_override=true;capped_level={}",
                eff.as_str()
            ));
            (eff >= IsolationLevel::Worktree, eff)
        }
        None => {
            let eff = requested_level.min(max_verified_level);
            let verified = match os.as_str() {
                "macos" => eff >= IsolationLevel::Worktree && max_verified_level >= IsolationLevel::WorkspaceSandbox,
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
    isolation.ensure_arbitrary_cli_allowed()?;
    let canon_work = fs::canonicalize(work_dir)?;
    let scratch = SandboxScratch::create()?;
    let mut cmd = build_sandbox_std_command(&canon_work, &scratch, program, args)?;
    hide_windows_console(&mut cmd);
    cmd.stdin(Stdio::null());
    Ok(cmd.output()?)
}

#[cfg(unix)]
fn kill_process_group_hard(pgid: u32) {
    let target = format!("-{pgid}");
    let _ = Command::new("/bin/kill")
        .args(["-KILL", "--", &target])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

#[cfg(windows)]
fn kill_process_group_hard(pid: u32) {
    let mut cmd = Command::new("taskkill");
    hide_windows_console(&mut cmd);
    let _ = cmd
        .args(["/F", "/T", "/PID", &pid.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

async fn terminate_and_reap(child: &mut tokio::process::Child, pid: Option<u32>) {
    #[cfg(any(unix, windows))]
    if let Some(pgid) = pid {
        kill_process_group_hard(pgid);
    }
    let _ = child.kill().await;
    // Strictly await OS process exit & reaping BEFORE returning!
    let _ = child.wait().await;
}

/// Runs a controlled command asynchronously inside its own Unix process group under the verified
/// production OS sandbox while supervising BOTH `cancel_rx` (`StopOrder` / shutdown) AND
/// `stop_deadline_rx` (conservative lease stop-line) in real time (P0-3, P0-4):
/// - Immediately kills the ENTIRE child process group (`SIGKILL`) on cancellation or stop-line expiry.
/// - Strictly awaits OS reaping (`child.wait().await`) BEFORE returning `Err(RunnerError::Cancelled)`.
pub async fn run_sandboxed_command_async(
    work_dir: &Path,
    program: &str,
    args: &[&str],
    isolation: &PlatformIsolation,
    mut cancel_rx: watch::Receiver<bool>,
    mut stop_deadline_rx: watch::Receiver<Option<Instant>>,
) -> Result<Output> {
    isolation.ensure_arbitrary_cli_allowed()?;
    if *cancel_rx.borrow() {
        return Err(RunnerError::Cancelled("cancelled before launch".into()));
    }
    if let Some(dl) = *stop_deadline_rx.borrow()
        && Instant::now() >= dl
    {
        return Err(RunnerError::Cancelled("stop-line already expired before launch".into()));
    }

    let canon_work = fs::canonicalize(work_dir)?;
    let scratch = SandboxScratch::create()?;
    let std_cmd = build_sandbox_std_command(&canon_work, &scratch, program, args)?;
    let mut cmd = tokio::process::Command::from(std_cmd);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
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

    async fn cleanup_remaining_pgid_and_pipes(
        pid: Option<u32>,
        stdout_task: &mut Option<tokio::task::JoinHandle<Vec<u8>>>,
        stderr_task: &mut Option<tokio::task::JoinHandle<Vec<u8>>>,
    ) {
        #[cfg(any(unix, windows))]
        if let Some(pgid) = pid {
            kill_process_group_hard(pgid);
        }
        if let Some(h) = stdout_task.take() {
            h.abort();
            let _ = h.await;
        }
        if let Some(h) = stderr_task.take() {
            h.abort();
            let _ = h.await;
        }
    }

    loop {
        let maybe_deadline = *stop_deadline_rx.borrow();
        let sleep_deadline = async move {
            match maybe_deadline {
                Some(dl) => tokio::time::sleep_until(tokio::time::Instant::from_std(dl)).await,
                None => std::future::pending::<()>().await,
            }
        };

        tokio::select! {
            biased;
            status_res = child.wait() => {
                let status = status_res?;
                // P1-1 & P1-2: Bound stdout/stderr pipe draining + remaining process-group cleanup
                // under the SAME overall deadline (`min(exit + 2s, deadline)`) AND `cancel_rx`,
                // tracking each `JoinHandle` in an `Option` so an already-finished pipe is NEVER
                // polled/awaited twice!
                let post_exit_cap = Instant::now() + std::time::Duration::from_secs(2);
                let drain_deadline = match *stop_deadline_rx.borrow() {
                    Some(dl) => dl.min(post_exit_cap),
                    None => post_exit_cap,
                };
                let mut stdout_buf: Option<Vec<u8>> = None;
                let mut stderr_buf: Option<Vec<u8>> = None;

                while stdout_task.is_some() || stderr_task.is_some() {
                    tokio::select! {
                        biased;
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
                        changed = cancel_rx.changed() => {
                            if changed.is_err() || *cancel_rx.borrow() {
                                cleanup_remaining_pgid_and_pipes(
                                    child_pid,
                                    &mut stdout_task,
                                    &mut stderr_task,
                                )
                                .await;
                                return Err(RunnerError::Cancelled(
                                    "killed lingering process group during output drain on cancel".into(),
                                ));
                            }
                        }
                        _ = tokio::time::sleep_until(tokio::time::Instant::from_std(drain_deadline)) => {
                            let deadline_expired = stop_deadline_rx
                                .borrow()
                                .is_some_and(|dl| Instant::now() >= dl);
                            cleanup_remaining_pgid_and_pipes(
                                child_pid,
                                &mut stdout_task,
                                &mut stderr_task,
                            )
                            .await;
                            if deadline_expired {
                                return Err(RunnerError::Cancelled(
                                    "killed lingering process group holding output pipes after deadline expiry".into(),
                                ));
                            }
                            return Err(RunnerError::Cancelled(
                                "killed lingering grandchild process group holding output pipes open after parent exit".into(),
                            ));
                        }
                    }
                }

                // P1-1: Even on normal exit after both pipes close, hard-kill any surviving
                // detached grandchild still in the child's process group (e.g. closed stdout+stderr)!
                #[cfg(any(unix, windows))]
                if let Some(pgid) = child_pid {
                    kill_process_group_hard(pgid);
                }
                return Ok(Output {
                    status,
                    stdout: stdout_buf.unwrap_or_default(),
                    stderr: stderr_buf.unwrap_or_default(),
                });
            }
            changed = cancel_rx.changed() => {
                if changed.is_err() || *cancel_rx.borrow() {
                    terminate_and_reap(&mut child, child_pid).await;
                    cleanup_remaining_pgid_and_pipes(child_pid, &mut stdout_task, &mut stderr_task).await;
                    return Err(RunnerError::Cancelled("killed process group on StopOrder/cancel".into()));
                }
            }
            _ = sleep_deadline => {
                terminate_and_reap(&mut child, child_pid).await;
                cleanup_remaining_pgid_and_pipes(child_pid, &mut stdout_task, &mut stderr_task).await;
                return Err(RunnerError::Cancelled("killed process group on conservative stop-line expiry".into()));
            }
            dl_changed = stop_deadline_rx.changed() => {
                if dl_changed.is_err() {
                    // Sender dropped; keep waiting on cancel_rx or child exit.
                    std::future::pending::<()>().await;
                }
                // Re-arm sleep_until with the renewed stop-line on the next loop iteration!
            }
        }
    }
}
