//! Bounded child-process supervisor shared by Git, Codex and verification commands.
//!
//! Every child runs in its own process group with a deadline and byte caps on both output
//! streams. All exits, including early errors, pass through [`ChildGuard`], which kills the
//! whole group and reaps the child.
//!
//! A run counts as finished only when the child exited and both streams were read to their
//! real end. A read error or a pipe that something still holds open is reported as such.
//! Reading on after the exit ends at a time fixed when the child exits, never later than the
//! deadline of the whole run; output that keeps trickling in does not extend it.
//!
//! With an `on_spawn` hook the child starts behind a gate: it waits until the hook has
//! recorded it and runs nothing if the daemon dies first.
//!
//! A child that is talked to while it runs gets its input through a channel, and `on_poll` is
//! asked in every round whether the conversation is over.

use crate::{
    error::{ErrorCode, M1Error, Result, fail},
    process::{self, ProcessExitProof},
};
use std::{
    io::{Read, Write},
    process::{Child, Command, Stdio},
    sync::{
        Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

/// Held while a child is started. macOS cannot create a pipe that is closed on `exec` from the
/// beginning, so a child started at the same moment could inherit the pipes of another one and
/// keep them open; that run would then seem to have left a process behind.
static SPAWN: Mutex<()> = Mutex::new(());
const POLL: Duration = Duration::from_millis(20);
/// How long pipes may stay open after the child exited, whatever still arrives through them.
const DRAIN: Duration = Duration::from_secs(2);
/// Teardown margin reserved before `Hooks::stop_deadline` for gated/brokered agent processes so
/// background tree kill + reap + descendant exit proof complete strictly within `stop_deadline`
/// even under heavy parallel load (clamped to 1/2 of the run window, P0 #4).
const TEARDOWN_MARGIN: Duration = Duration::from_millis(300);
/// Unread chunks per run. A full queue makes the child wait instead of filling our memory.
const QUEUE: usize = 32;
#[cfg(unix)]
const GATE: &str = r#"IFS= read -r go && [ "$go" = start ] && exec "$@"; exit 125"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Termination {
    Exited,
    TimedOut,
    Cancelled,
    OutputLimit,
    /// The child exited, but reading its output failed.
    ReadError,
    /// The child exited, but something still held its output open when the time was up. Whether
    /// that is still running is not known.
    Undrained,
}

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub timeout: Duration,
    pub max_stdout: usize,
    pub max_stderr: usize,
}

impl Limits {
    pub const fn new(timeout: Duration, max_stdout: usize, max_stderr: usize) -> Self {
        Self { timeout, max_stdout, max_stderr }
    }
}

#[derive(Debug)]
pub struct Supervised {
    pub termination: Termination,
    /// `None` when the child was killed by a signal.
    pub exit_code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub elapsed: Duration,
    /// Error returned by `Hooks::on_cutoff` (invoked BEFORE `ChildGuard::stop` on every stop cause).
    pub cutoff_error: Option<String>,
    /// Recorded root child PID/start-time captured right after spawn (when available).
    pub root_pid: Option<process::RecordedProcess>,
    /// Always `true` once `cmd.spawn()` succeeded; distinguishes a spawned process whose PID
    /// start-time identification failed (`Unproven`) from an attempt that never spawned a child.
    pub spawned: bool,
    /// `true` when child reaping or process-group signaling could not be confirmed by
    /// `Hooks::stop_deadline`. Callers must report `ProcessExitProof::Indeterminate`.
    pub reap_unproven: bool,
}

impl Supervised {
    /// Turns a forced stop into its error code; an ordinary exit passes through.
    pub fn completed(self, what: &str) -> Result<Self> {
        if self.reap_unproven {
            return fail(
                ErrorCode::ProcessUnconfirmed,
                format!("{what} teardown did not finish before stop_deadline"),
            );
        }
        let code = match self.termination {
            Termination::Exited => return Ok(self),
            Termination::TimedOut => ErrorCode::ProcessTimeout,
            Termination::Cancelled => ErrorCode::ProcessCancelled,
            Termination::OutputLimit => ErrorCode::ProcessOutputLimit,
            Termination::Undrained => {
                return fail(
                    ErrorCode::ProcessUnconfirmed,
                    format!(
                        "{what} exited, but a process it started still holds its output open and may be running"
                    ),
                );
            }
            Termination::ReadError => {
                return fail(
                    ErrorCode::ProcessStream,
                    format!("{what} exited, but its output could not be read to the end"),
                );
            }
        };
        fail(code, format!("{what} was stopped after {} ms", self.elapsed.as_millis()))
    }
}

pub type SpawnHook<'a> = &'a mut dyn FnMut(process::RecordedProcess) -> Result<()>;
pub type PreReleaseHook<'a> = &'a mut dyn FnMut() -> Result<()>;
pub type CutoffHook<'a> = &'a mut dyn FnMut() -> std::result::Result<(), String>;
pub type OutputHook<'a> = &'a mut dyn FnMut(&[u8]);
/// `true` stops the run as [`Termination::Cancelled`].
pub type PollHook<'a> = &'a mut dyn FnMut() -> bool;

/// Optional hooks for a supervised run.
#[derive(Default)]
pub struct Hooks<'a> {
    pub stdin: Option<Vec<u8>>,
    /// Further input, written as it arrives. Standard input ends when the sender is dropped.
    pub input: Option<mpsc::Receiver<Vec<u8>>>,
    pub cancel: Option<&'a AtomicBool>,
    /// Called once with the child's recorded PID and start time before releasing the start gate.
    /// A failure to identify or register the child keeps the gate closed.
    pub on_spawn: Option<SpawnHook<'a>>,
    /// Called AFTER spawn serialization & `on_spawn` PID registration and IMMEDIATELY BEFORE
    /// releasing the process start gate (P0 #4). An error aborts and reaps the gated child before
    /// the target binary ever executes.
    pub pre_release_check: Option<PreReleaseHook<'a>>,
    /// Called IMMEDIATELY BEFORE `ChildGuard::stop` on EVERY stop cause (cancel, timeout,
    /// output limit, undrained, or normal exit) so host proxy streams are cut off before teardown.
    pub on_cutoff: Option<CutoffHook<'a>>,
    pub on_stdout: Option<OutputHook<'a>>,
    /// Called on the supervising thread at least every few ten milliseconds.
    pub on_poll: Option<PollHook<'a>>,
    /// Standard output goes to `on_stdout` only. It is neither kept nor limited in size.
    pub stream_only: bool,
    /// Optional absolute `stop_deadline` that bounds BOTH execution AND child teardown/reap so
    /// neither cutoff nor `wait()` can overrun `stop_deadline` (P0 #4).
    pub stop_deadline: Option<Instant>,
}

struct ChildGuard {
    child: Option<Child>,
    /// Recorded children may start tools in groups of their own; those are stopped too.
    tree: bool,
    /// Bounds fallback cleanup on unwinding.
    stop_deadline: Option<Instant>,
}

impl ChildGuard {
    fn child_mut(&mut self) -> &mut Child {
        self.child.as_mut().expect("child handle still present while running")
    }

    fn pid(&self) -> u32 {
        self.child.as_ref().map_or(0, Child::id)
    }

    /// Terminates the child and its process group/tree, then waits for the child to be reaped.
    fn stop_bounded(&mut self, deadline: Option<Instant>) -> bool {
        let Some(child) = self.child.take() else {
            return true;
        };
        let pid = child.id();
        let tree = self.tree;
        let stop = move || {
            let mut child = child;
            // Find detached descendants before the group leader exits and they are reparented.
            if tree {
                process::kill_tree_bounded(pid, deadline);
            }
            kill_group(pid);
            let _ = child.kill();
            child.wait().is_ok()
        };
        match deadline {
            Some(deadline) => run_bounded(deadline, stop).unwrap_or(false),
            None => stop(),
        }
    }

    fn abort(&mut self, error: M1Error, cutoff: Option<CutoffHook<'_>>, at_gate: bool) -> SupervisionError {
        let cutoff_error = cutoff.and_then(|cutoff| cutoff().err());
        let reaped = self.stop_bounded(self.stop_deadline);
        let mut failure = SupervisionError { error, exit_proof: None };
        if !reaped {
            failure.mark_unconfirmed("child teardown unproven");
        } else if at_gate && cfg!(unix) {
            failure.exit_proof = Some(ProcessExitProof::Stopped);
        } else {
            failure.mark_unconfirmed("could not prove process tree exit");
        }
        if let Some(reason) = cutoff_error {
            failure.mark_unconfirmed(&format!("proxy stream cutoff unproven: {reason}"));
        }
        failure
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.stop_bounded(self.stop_deadline);
    }
}

fn background<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> mpsc::Receiver<(Instant, T)> {
    let (send, receive) = mpsc::channel();
    let _ = std::thread::Builder::new().spawn(move || {
        let result = work();
        let _ = send.send((Instant::now(), result));
    });
    receive
}

fn wait_until<T>(receive: mpsc::Receiver<(Instant, T)>, deadline: Instant) -> Option<T> {
    let (finished, result) = receive.recv_timeout(deadline.saturating_duration_since(Instant::now())).ok()?;
    (finished <= deadline).then_some(result)
}

/// Keeps blocking process operations off the caller thread and lets them finish after a timeout.
pub(crate) fn run_bounded<T: Send + 'static>(
    deadline: Instant,
    work: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    wait_until(background(work), deadline)
}

/// Kills a process group we created. `std` has no safe `killpg`, so `/bin/kill` sends it.
#[cfg(unix)]
pub(crate) fn kill_group(pgid: u32) {
    if pgid > 1 {
        #[cfg(test)]
        let _ = crate::fault::hit("supervisor.kill_group", &pgid.to_string());
        let _ = Command::new("/bin/kill")
            .args(["-KILL", "--", &format!("-{pgid}")])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

#[cfg(windows)]
pub(crate) fn kill_group(pid: u32) {
    if pid > 0 {
        let mut cmd = Command::new("taskkill");
        crate::util::hide_windows_console(&mut cmd);
        let _ = cmd
            .args(["/F", "/T", "/PID", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn kill_group(_pgid: u32) {}

enum Event {
    Out(Vec<u8>),
    Err(Vec<u8>),
    /// One stream ended; `false` means with a read error.
    End(bool),
}

fn pump(mut pipe: impl Read + Send + 'static, tx: mpsc::SyncSender<Event>, wrap: fn(Vec<u8>) -> Event) {
    std::thread::spawn(move || {
        let mut buf = [0u8; 16 * 1024];
        let clean = loop {
            match pipe.read(&mut buf) {
                Ok(0) => break true,
                Ok(n) => {
                    if tx.send(wrap(buf[..n].to_vec())).is_err() {
                        return;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => break false,
            }
        };
        let _ = tx.send(Event::End(clean));
    });
}

/// Puts the gate in front of `cmd`. The child's arguments and directory stay the same; its
/// environment is exactly what the caller set, because registered commands never inherit ours.
#[cfg(unix)]
fn gated(cmd: &Command) -> Command {
    let mut gate = Command::new("/bin/sh");
    gate.args(["-c", GATE, "wovra-gate"]).arg(cmd.get_program()).args(cmd.get_args()).env_clear();
    gate.envs(cmd.get_envs().filter_map(|(k, v)| Some((k, v?))));
    if let Some(dir) = cmd.get_current_dir() {
        gate.current_dir(dir);
    }
    gate
}

pub fn run(cmd: Command, limits: Limits, hooks: Hooks<'_>) -> Result<Supervised> {
    run_with_proof(cmd, limits, hooks).map_err(SupervisionError::into_error)
}

#[derive(Debug)]
pub(crate) struct SupervisionError {
    error: M1Error,
    pub(crate) exit_proof: Option<ProcessExitProof>,
}

impl SupervisionError {
    pub(crate) fn mark_unconfirmed(&mut self, reason: &str) {
        let prior = match &self.exit_proof {
            Some(ProcessExitProof::Indeterminate { reason }) => reason.clone(),
            _ => self.error.to_string(),
        };
        self.exit_proof = Some(ProcessExitProof::Indeterminate { reason: format!("{prior}; {reason}") });
    }

    pub(crate) fn into_error(self) -> M1Error {
        match self.exit_proof {
            Some(ProcessExitProof::Indeterminate { reason }) => {
                M1Error::new(ErrorCode::ProcessUnconfirmed, reason)
            }
            _ => self.error,
        }
    }
}

pub(crate) fn run_with_proof(
    mut cmd: Command,
    limits: Limits,
    mut hooks: Hooks<'_>,
) -> std::result::Result<Supervised, SupervisionError> {
    let what = cmd.get_program().to_string_lossy().into_owned();
    let mut stdin = hooks.stdin.take();
    let input = hooks.input.take();
    let use_gate = hooks.on_spawn.is_some() || hooks.pre_release_check.is_some();
    #[cfg(unix)]
    if use_gate {
        cmd = gated(&cmd);
        stdin = Some([b"start\n", stdin.unwrap_or_default().as_slice()].concat());
    }
    if input.is_some() {
        stdin.get_or_insert_default();
    }
    cmd.stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NEW_PROCESS_GROUP (0x0000_0200): 100% safe std API so `taskkill /F /T /PID`
        // terminates the spawned child and its entire descendant process tree cleanly.
        // CREATE_NO_WINDOW (0x0800_0000): never flash a console window when spawned from a
        // detached/GUI daemon (`wovrad`).
        cmd.creation_flags(
            crate::util::WINDOWS_CREATE_NEW_PROCESS_GROUP | crate::util::WINDOWS_CREATE_NO_WINDOW,
        );
    }
    let started = Instant::now();
    let spawned = {
        let _one_at_a_time = SPAWN.lock().unwrap_or_else(PoisonError::into_inner);
        cmd.spawn()
    };
    let child = spawned.map_err(|e| SupervisionError {
        error: M1Error::new(ErrorCode::Io, format!("cannot start {what}: {e}")),
        exit_proof: None,
    })?;
    let mut guard = ChildGuard { child: Some(child), tree: use_gate, stop_deadline: hooks.stop_deadline };
    let mut root_pid = None;
    let mut cutoff = hooks.on_cutoff.take();
    let gate_result = (|| {
        if let Some(on_spawn) = hooks.on_spawn.take() {
            let child = process::identify_bounded(guard.pid(), hooks.stop_deadline)?;
            root_pid = Some(child.clone());
            on_spawn(child)?;
        } else if use_gate || cutoff.is_some() {
            root_pid = process::identify_bounded(guard.pid(), hooks.stop_deadline).ok();
        }
        // Revalidate live authorization immediately before releasing the gate.
        hooks.pre_release_check.take().map_or(Ok(()), |check| check())
    })();
    if let Err(error) = gate_result {
        return Err(guard.abort(error, cutoff, true));
    }

    if let (Some(bytes), Some(mut pipe)) = (stdin, guard.child_mut().stdin.take()) {
        // A child that exits early closes the pipe; that is reported through its exit status.
        std::thread::spawn(move || {
            if pipe.write_all(&bytes).is_ok() {
                for more in input.into_iter().flatten() {
                    if pipe.write_all(&more).is_err() {
                        break;
                    }
                }
            }
        });
    }
    let (tx, rx) = mpsc::sync_channel(QUEUE);
    let mut open = 0;
    if let Some(p) = guard.child_mut().stdout.take() {
        open += 1;
        pump(p, tx.clone(), Event::Out);
    }
    if let Some(p) = guard.child_mut().stderr.take() {
        open += 1;
        pump(p, tx.clone(), Event::Err);
    }
    drop(tx);

    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let mut exit: Option<std::process::ExitStatus> = None;
    let mut clean = true;
    let mut cutoff_error = None;
    let mut group_reaper = None;
    let deadline = match hooks.stop_deadline {
        Some(dl) if use_gate || cutoff.is_some() => {
            let window = dl.saturating_duration_since(started);
            let margin = TEARDOWN_MARGIN.min(window / 2);
            let reserved = dl.checked_sub(margin).unwrap_or(dl);
            (started + limits.timeout).min(reserved)
        }
        Some(dl) => (started + limits.timeout).min(dl),
        None => started + limits.timeout,
    };
    let mut drain_until = deadline;
    let termination = loop {
        let active_deadline = if exit.is_none() { deadline } else { drain_until };
        let poll_wait = POLL.min(active_deadline.saturating_duration_since(Instant::now()));
        let event = if poll_wait.is_zero() {
            Err(mpsc::RecvTimeoutError::Timeout)
        } else {
            rx.recv_timeout(poll_wait)
        };
        let over = match event {
            Ok(Event::Out(bytes)) => {
                let over = !hooks.stream_only && append(&mut stdout, &bytes, limits.max_stdout);
                if let Some(cb) = hooks.on_stdout.as_mut() {
                    cb(&bytes);
                }
                over
            }
            Ok(Event::Err(bytes)) => append(&mut stderr, &bytes, limits.max_stderr),
            Ok(Event::End(ok)) => {
                open -= 1;
                clean &= ok;
                false
            }
            Err(mpsc::RecvTimeoutError::Timeout) => false,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                // A reader that vanished without a word did not reach the end either.
                clean &= open == 0;
                open = 0;
                if exit.is_none() {
                    std::thread::sleep(POLL.min(active_deadline.saturating_duration_since(Instant::now())));
                }
                false
            }
        };
        if over {
            break Termination::OutputLimit;
        }
        // The end of everything comes first: a finished run is not turned into a stopped one.
        if exit.is_some() && open == 0 {
            break if clean { Termination::Exited } else { Termination::ReadError };
        }
        let over = hooks.on_poll.as_mut().is_some_and(|poll| poll());
        if over || hooks.cancel.is_some_and(|c| c.load(Ordering::SeqCst)) {
            break Termination::Cancelled;
        }
        if exit.is_none() {
            if Instant::now() >= deadline {
                break Termination::TimedOut;
            }
            let status = match guard.child_mut().try_wait() {
                Ok(status) => status,
                Err(error) => return Err(guard.abort(error.into(), cutoff, false)),
            };
            if let Some(status) = status {
                exit = Some(status);
                let pid = guard.pid();
                drop(guard.child.take());
                // Background processes in the group could keep the output pipes open.
                if guard.tree || open != 0 {
                    cutoff_error = cutoff.take().and_then(|cutoff| cutoff().err());
                    if let Some(deadline) = hooks.stop_deadline {
                        group_reaper = Some((background(move || kill_group(pid)), deadline));
                    } else {
                        kill_group(pid);
                    }
                }
                if open == 0 {
                    break if clean { Termination::Exited } else { Termination::ReadError };
                }
                drain_until = deadline.min(Instant::now() + DRAIN);
            }
        } else if Instant::now() >= drain_until {
            break Termination::Undrained;
        }
    };
    // P0 #4: Initiate host-side proxy cutoff BEFORE `guard.stop_bounded` on EVERY stop cause,
    // and bound teardown/reap strictly within `hooks.stop_deadline`!
    let cutoff_error = cutoff_error.or_else(|| cutoff.take().and_then(|cutoff| cutoff().err()));
    let reaped = guard.stop_bounded(hooks.stop_deadline)
        && group_reaper.is_none_or(|(reaper, deadline)| wait_until(reaper, deadline).is_some());
    Ok(Supervised {
        termination,
        exit_code: exit.and_then(|s| s.code()),
        stdout,
        stderr,
        elapsed: started.elapsed(),
        cutoff_error,
        root_pid,
        spawned: true,
        reap_unproven: !reaped,
    })
}

fn append(buf: &mut Vec<u8>, bytes: &[u8], cap: usize) -> bool {
    let room = cap.saturating_sub(buf.len());
    buf.extend_from_slice(&bytes[..bytes.len().min(room)]);
    bytes.len() > room
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn sh(script: &str) -> Command {
        let mut c = Command::new("/bin/sh");
        c.arg("-c").arg(script);
        c
    }

    const SMALL: Limits = Limits::new(Duration::from_secs(10), 4096, 4096);

    #[test]
    fn times_out_and_kills_the_whole_group() {
        let dir = tempfile::tempdir().unwrap();
        let mark = dir.path().join("late");
        let script = format!("(sleep 1; echo x > '{}') & sleep 30", mark.display());
        let limits = Limits { timeout: Duration::from_millis(200), ..SMALL };
        let out = run(sh(&script), limits, Hooks::default()).unwrap();
        assert_eq!(out.termination, Termination::TimedOut);
        assert_eq!(out.completed("x").unwrap_err().code(), ErrorCode::ProcessTimeout);
        std::thread::sleep(Duration::from_millis(1300));
        assert!(!mark.exists(), "grandchild outlived its group");
    }

    #[test]
    fn output_is_capped() {
        let out = run(sh("yes"), SMALL, Hooks::default()).unwrap();
        assert_eq!(out.termination, Termination::OutputLimit);
        assert_eq!(out.stdout.len(), 4096);
    }

    #[test]
    fn cancel_and_stdin_and_exit_code() {
        let cancel = AtomicBool::new(true);
        let hooks = Hooks { cancel: Some(&cancel), ..Hooks::default() };
        assert_eq!(run(sh("sleep 30"), SMALL, hooks).unwrap().termination, Termination::Cancelled);

        let hooks = Hooks { stdin: Some(b"abc".to_vec()), ..Hooks::default() };
        let out = run(sh("cat; echo err >&2; exit 7"), SMALL, hooks).unwrap();
        assert_eq!((out.exit_code, out.stdout, out.stderr), (Some(7), b"abc".to_vec(), b"err\n".to_vec()));
    }

    #[test]
    fn failing_spawn_hook_still_reaps_the_child() {
        let dir = tempfile::tempdir().unwrap();
        let ran = dir.path().join("ran");
        let mut pid = 0;
        let mut hook = |child: process::RecordedProcess| {
            pid = child.pid;
            fail(ErrorCode::Storage, "simulated")
        };
        let hooks = Hooks { on_spawn: Some(&mut hook), ..Hooks::default() };
        let script = format!("echo x > '{}'; sleep 30", ran.display());
        assert_eq!(run(sh(&script), SMALL, hooks).unwrap_err().code(), ErrorCode::Storage);
        let alive = Command::new("/bin/kill").args(["-0", &pid.to_string()]).stderr(Stdio::null()).status();
        assert!(!alive.unwrap().success());
        assert!(!ran.exists(), "an unrecorded child must not run anything");
    }

    #[test]
    fn slow_group_signal_leaves_teardown_unproven_on_exit_and_gate_abort() {
        for fail_registration in [false, true] {
            let (release, blocked) = mpsc::channel();
            let blocked = std::sync::Arc::new(Mutex::new(blocked));
            let mut fault = None;
            let mut on_spawn = |child: process::RecordedProcess| {
                assert!(!child.start.is_empty());
                let blocked = std::sync::Arc::clone(&blocked);
                fault = Some(crate::fault::Fault::set(
                    "supervisor.kill_group",
                    &child.pid.to_string(),
                    move || {
                        let _ = blocked.lock().unwrap().recv_timeout(Duration::from_secs(3));
                        Ok(())
                    },
                ));
                if fail_registration { fail(ErrorCode::Io, "registration failed") } else { Ok(()) }
            };
            let deadline = Instant::now() + Duration::from_millis(600);
            let out = run_with_proof(
                sh("exit 0"),
                SMALL,
                Hooks { on_spawn: Some(&mut on_spawn), stop_deadline: Some(deadline), ..Hooks::default() },
            );
            let elapsed_past_deadline = deadline.elapsed();
            let _ = release.send(());
            assert!(fault.is_some());
            // The group signal stays blocked for 3 s, so waiting for it would be far over this. The
            // allowance is for a busy machine waking this thread late, not for work past the deadline.
            assert!(elapsed_past_deadline < Duration::from_secs(1), "{elapsed_past_deadline:?}");
            if fail_registration {
                let failure = out.unwrap_err();
                assert!(matches!(failure.exit_proof, Some(ProcessExitProof::Indeterminate { .. })));
                let error = failure.into_error();
                assert_eq!(error.code(), ErrorCode::ProcessUnconfirmed);
                assert!(error.message().contains("ERR_IO: registration failed"));
            } else {
                let out = out.unwrap();
                assert_eq!(out.termination, Termination::Exited);
                assert!(out.reap_unproven);
                assert_eq!(out.completed("test command").unwrap_err().code(), ErrorCode::ProcessUnconfirmed);
            }
        }
    }

    #[test]
    fn a_recorded_child_waits_at_the_gate_and_keeps_its_input() {
        let dir = tempfile::tempdir().unwrap();
        let ran = dir.path().join("ran");
        let mut cmd =
            sh(&format!("echo x > '{}'; cat; echo \"$KEEP\"; echo \"[${{USER:-none}}]\"", ran.display()));
        cmd.env_clear().env("KEEP", "a b\"c").env("PATH", "/usr/bin:/bin");
        let mut hook = |_| {
            std::thread::sleep(Duration::from_millis(200));
            assert!(!ran.exists(), "started before it was recorded");
            Ok(())
        };
        let hooks =
            Hooks { on_spawn: Some(&mut hook), stdin: Some(b"line 1\nstart\n".to_vec()), ..Hooks::default() };
        let out = run(cmd, SMALL, hooks).unwrap().completed("x").unwrap();
        assert_eq!(String::from_utf8(out.stdout).unwrap(), "line 1\nstart\na b\"c\n[none]\n");
        assert!(ran.exists());
    }

    /// What the child sees if the daemon is killed between starting and recording it.
    #[test]
    fn the_gate_opens_for_nobody_but_a_living_daemon() {
        let dir = tempfile::tempdir().unwrap();
        let ran = dir.path().join("ran");
        let mut child =
            gated(&sh(&format!("echo x > '{}'", ran.display()))).stdin(Stdio::piped()).spawn().unwrap();
        drop(child.stdin.take());
        assert_eq!(child.wait().unwrap().code(), Some(125));
        assert!(!ran.exists());
    }

    #[test]
    fn output_held_open_or_unreadable_is_not_a_clean_end() {
        // The background process leaves the group first, so it survives the group's end.
        let out =
            run(sh("perl -MPOSIX -e 'setsid(); sleep 6' & sleep 0.5; echo done"), SMALL, Hooks::default())
                .unwrap();
        assert_eq!((out.termination, out.exit_code), (Termination::Undrained, Some(0)));
        assert_eq!(out.completed("x").unwrap_err().code(), ErrorCode::ProcessUnconfirmed);

        // Nor does it matter that it keeps writing: the end was fixed when the child exited, and
        // is never later than the deadline of the run. A cancellation still counts meanwhile.
        let chatty = "perl -MPOSIX -e 'setsid(); $| = 1; for (1..40) { print \"x\"; select(undef, undef, undef, 0.2) }' & sleep 0.5";
        for (timeout, least, most) in [(10_000, 2400, 4000), (1500, 1400, 2200)] {
            let limits = Limits { timeout: Duration::from_millis(timeout), ..SMALL };
            let out = run(sh(chatty), limits, Hooks::default()).unwrap();
            assert_eq!((out.termination, out.exit_code), (Termination::Undrained, Some(0)));
            assert!((least..most).contains(&out.elapsed.as_millis()), "{timeout}: {:?}", out.elapsed);
            assert!(out.stdout.len() > 2, "it did keep writing");
        }
        let cancel = AtomicBool::new(false);
        let out = std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(Duration::from_millis(1200));
                cancel.store(true, Ordering::SeqCst);
            });
            run(sh(chatty), SMALL, Hooks { cancel: Some(&cancel), ..Hooks::default() }).unwrap()
        });
        assert_eq!(out.termination, Termination::Cancelled);
        assert!(out.elapsed < Duration::from_millis(2000), "{:?}", out.elapsed);

        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("simulated"))
            }
        }
        for (clean, source) in
            [(false, Box::new(Broken) as Box<dyn Read + Send>), (true, Box::new(std::io::empty()))]
        {
            let (tx, rx) = mpsc::sync_channel(1);
            pump(source, tx, Event::Out);
            assert!(matches!(rx.recv(), Ok(Event::End(c)) if c == clean));
        }
    }

    #[test]
    fn a_conversation_goes_on_until_its_sender_or_the_poll_ends_it() {
        // Every line is answered only after the previous answer arrived.
        let (tx, rx) = mpsc::channel();
        tx.send(b"1\n".to_vec()).unwrap();
        let mut tx = Some(tx);
        let mut seen = String::new();
        let mut talk = |b: &[u8]| {
            seen.push_str(std::str::from_utf8(b).unwrap());
            if seen.lines().count() < 3 {
                tx.as_ref().unwrap().send(b"next\n".to_vec()).unwrap();
            } else {
                tx = None;
            }
        };
        let hooks = Hooks { input: Some(rx), on_stdout: Some(&mut talk), ..Hooks::default() };
        let out = run(sh("while read -r l; do echo \"got $l\"; done; echo end"), SMALL, hooks).unwrap();
        assert_eq!((out.termination, out.exit_code), (Termination::Exited, Some(0)));
        assert_eq!(String::from_utf8(out.stdout).unwrap(), "got 1\ngot next\ngot next\nend\n");

        let begun = Instant::now();
        let mut poll = || begun.elapsed() > Duration::from_millis(200);
        let out = run(sh("sleep 30"), SMALL, Hooks { on_poll: Some(&mut poll), ..Hooks::default() }).unwrap();
        assert_eq!(out.termination, Termination::Cancelled);
    }

    /// The last output of a child arrives completely even when it is larger than the queue.
    #[test]
    fn a_slow_reader_loses_nothing() {
        let mut seen = 0usize;
        let mut slow = |b: &[u8]| {
            seen += b.len();
            std::thread::sleep(Duration::from_millis(1));
        };
        let hooks = Hooks { on_stdout: Some(&mut slow), ..Hooks::default() };
        let limits = Limits::new(Duration::from_secs(30), 8 << 20, 4096);
        let out = run(sh("head -c 3000000 /dev/zero"), limits, hooks).unwrap().completed("x").unwrap();
        assert_eq!((out.stdout.len(), seen), (3_000_000, 3_000_000));
    }

    #[test]
    fn pre_release_check_aborts_before_start_gate_and_cutoff_runs_before_teardown_on_timeout_and_cancel() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("ran.txt");

        // 1. Failing pre_release_check AFTER on_spawn MUST kill gated child BEFORE it executes!
        let mut spawned_pid = 0u32;
        let mut on_spawn = |child: process::RecordedProcess| {
            spawned_pid = child.pid;
            Ok(())
        };
        let mut pre_release = || fail(ErrorCode::PolicyDenied, "revoked right before gate release");
        let err = run(
            sh(&format!("echo ran > '{}'", marker.display())),
            SMALL,
            Hooks {
                on_spawn: Some(&mut on_spawn),
                pre_release_check: Some(&mut pre_release),
                ..Hooks::default()
            },
        )
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::PolicyDenied);
        assert!(spawned_pid > 0);
        std::thread::sleep(Duration::from_millis(100));
        assert!(!marker.exists(), "child must NEVER execute when pre_release_check fails");

        // 2. On timeout AND cancel, on_cutoff runs BEFORE guard.stop() kills the child!
        for is_cancel in [false, true] {
            let cancel = AtomicBool::new(false);
            let spawned = std::sync::atomic::AtomicU32::new(0);
            let mut cutoff_saw_alive = false;
            let mut on_spawn = |child: process::RecordedProcess| {
                spawned.store(child.pid, Ordering::SeqCst);
                if is_cancel {
                    cancel.store(true, Ordering::SeqCst);
                }
                Ok(())
            };
            let mut on_cutoff = || -> std::result::Result<(), String> {
                // Verify child is STILL alive when on_cutoff executes (i.e. BEFORE guard.stop())!
                let pid = spawned.load(Ordering::SeqCst);
                let alive = Command::new("/bin/ps")
                    .args(["-p", &pid.to_string(), "-o", "pid="])
                    .output()
                    .map(|o| o.status.success())
                    .unwrap_or(false);
                cutoff_saw_alive = alive;
                Ok(())
            };
            let limits = Limits::new(
                if is_cancel { Duration::from_secs(5) } else { Duration::from_millis(150) },
                4096,
                4096,
            );
            let out = run(
                sh("sleep 30"),
                limits,
                Hooks {
                    cancel: Some(&cancel),
                    on_spawn: Some(&mut on_spawn),
                    on_cutoff: Some(&mut on_cutoff),
                    ..Hooks::default()
                },
            )
            .unwrap();
            assert_eq!(
                out.termination,
                if is_cancel { Termination::Cancelled } else { Termination::TimedOut }
            );
            assert!(cutoff_saw_alive, "on_cutoff MUST fire BEFORE guard.stop() (is_cancel={is_cancel})");
            assert!(out.cutoff_error.is_none());
        }
    }
}
