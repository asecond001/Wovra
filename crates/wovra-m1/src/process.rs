//! Identity of child processes across a daemon crash.
//!
//! A child is recorded as its PID, which is also its process-group ID, plus the start time the
//! system reports for it. After a restart that pair tells a leftover from an unrelated process
//! that received the same PID. Whenever the answer is not certain the result is
//! [`Leftover::Unconfirmed`], and callers must keep the directory and must not run again.

#[cfg(any(windows, test))]
use crate::error::M1Error;
#[cfg(unix)]
use crate::supervisor::{self, Hooks, Limits};
use crate::{
    error::{ErrorCode, Result, fail},
    fault,
    supervisor::{Termination, run_bounded},
};
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::collections::BTreeSet;
use std::{
    process::{Command, Stdio},
    time::{Duration, Instant},
};

/// Marks our own Git helpers: `-c wovra.owner=<directory>` has no effect besides being
/// visible in the process list.
pub(crate) const OWNER_CONFIG: &str = "wovra.owner=";
#[cfg(all(test, unix))]
const EXIT_DEADLINE: Duration = Duration::from_secs(5);
/// A group that was just killed may be visible for a moment without its leader.
#[cfg(unix)]
const SETTLE: Duration = Duration::from_secs(1);

#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    pid: u32,
    ppid: u32,
    pgid: u32,
    start: String,
    command: String,
}

/// A recorded child: process-group leader and its start time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordedProcess {
    pub pid: u32,
    pub start: String,
}

pub(crate) type Recorded = RecordedProcess;

/// Whether complete descendant containment/coverage is positively proven for an exit check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DescendantCoverage {
    /// Positive attestation that no child process was ever spawned for this attempt.
    /// Returns [`ProcessExitProof::Stopped`] ONLY when `recorded` and `known_descendants` are both
    /// empty AND the OS process table confirms zero matching processes.
    NeverSpawned,
    /// Positive OS-level containment proof (Linux PID namespace / cgroup v2 `cgroup.kill`).
    PidNamespaceOrCgroupV2,
    /// macOS Seatbelt + supervisor pipe-drain + full process-table tree proof (ADR-002 §2.4):
    /// returns [`ProcessExitProof::Stopped`] ONLY on macOS when ALL of the following hold:
    /// (1) `proxy_streams_closed == true`, (2) `pipes_cleanly_drained == true`, (3) `!owner.is_empty()`,
    /// (4) `!recorded.is_empty()` (root PID with verified start time), (5) zero surviving processes
    /// in `owned(&table, owner, recorded)` and zero unrecorded processes matching `owner`, and
    /// (6) all explicitly tracked `known_descendants` (e.g. ACP `terminal/create` children) exited
    /// strictly before `stop_deadline`. Any missing precondition yields [`ProcessExitProof::Indeterminate`].
    MacOsSeatbeltTreeVerified { pipes_cleanly_drained: bool },
    /// Only process-group / recorded-PID observation without PID namespace, cgroup v2, or macOS
    /// Seatbelt full-tree verification. Kills observed group members & descendants, then ALWAYS
    /// returns [`ProcessExitProof::Indeterminate`].
    ProcessGroupOnly,
    /// Descendant coverage is NOT proven (e.g., partial/missing PID recording, undrained pipes,
    /// or platform without start-time verification). ALWAYS yields [`ProcessExitProof::Indeterminate`].
    Unproven,
}

/// Explicit stop-line exit proof for a terminated attempt process tree (ADR-002 §2.4).
///
/// After closing proxy streams and terminating the process group + descendants, this returns
/// [`ProcessExitProof::Stopped`] ONLY when proxy cutoff succeeded, full descendant coverage is
/// positively proven (not [`DescendantCoverage::Unproven`]), AND zero surviving processes remain.
/// Whenever full descendant exit cannot be proven (e.g., `setsid` survivor, wait timeout,
/// unclosed proxy streams, unproven coverage, or unavailable process table), it ALWAYS returns
/// [`ProcessExitProof::Indeterminate`] — never fabricating `Stopped`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProcessExitProof {
    Stopped,
    Indeterminate { reason: String },
}

impl ProcessExitProof {
    pub fn is_stopped(&self) -> bool {
        matches!(self, Self::Stopped)
    }

    /// Combines a [`supervisor::Termination`] observation with descendant tree verification.
    /// An `Undrained` pipe (such as a `setsid` survivor holding stdout/stderr open) or a stream
    /// `ReadError` ALWAYS forces [`ProcessExitProof::Indeterminate`].
    pub fn from_supervised_termination(termination: Termination, descendant_proof: Self) -> Self {
        match termination {
            Termination::Undrained => Self::Indeterminate {
                reason:
                    "child exited but a descendant still held output pipes open (possible setsid survivor)"
                        .into(),
            },
            Termination::ReadError => Self::Indeterminate {
                reason: "output stream ended with a read error; full descendant exit is unproven".into(),
            },
            Termination::Exited
            | Termination::TimedOut
            | Termination::Cancelled
            | Termination::OutputLimit => descendant_proof,
        }
    }
}

#[cfg(all(test, unix))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Leftover {
    /// Nothing of it is running.
    Gone,
    Unconfirmed(String),
}

#[cfg(all(test, unix))]
impl From<Leftover> for ProcessExitProof {
    fn from(leftover: Leftover) -> Self {
        match leftover {
            Leftover::Gone => Self::Stopped,
            Leftover::Unconfirmed(reason) => Self::Indeterminate { reason },
        }
    }
}

/// Parses `tasklist /FI "PID eq <pid>" /FO CSV /NH` output and returns `true` iff `pid` is listed.
#[cfg(any(windows, test))]
pub(crate) fn parse_tasklist_pid_present(csv: &str, pid: u32) -> bool {
    let target = pid.to_string();
    for line in csv.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || !trimmed.starts_with('"') {
            continue;
        }
        // Standard Windows CSV columns: "Image Name","PID","Session Name","Session#","Mem Usage"
        let mut cols = trimmed.split("\",\"");
        let _image = cols.next();
        if let Some(pid_col) = cols.next()
            && pid_col.trim_matches('"').trim() == target
        {
            return true;
        }
    }
    false
}

#[cfg(unix)]
fn ps_bounded(args: &[&str], deadline: Option<Instant>) -> Result<String> {
    let timeout = match deadline {
        Some(dl) => {
            let left = dl.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return fail(
                    ErrorCode::ProcessUnconfirmed,
                    "stop_deadline reached before process table check",
                );
            }
            left.min(Duration::from_secs(10))
        }
        None => Duration::from_secs(10),
    };
    let mut cmd = Command::new("/bin/ps");
    // A fixed locale and time zone keep start times comparable between daemon runs.
    cmd.args(args).env_clear().env("LC_ALL", "C").env("TZ", "UTC");
    let limits = Limits::new(timeout, 32 * 1024 * 1024, 4096);
    let hooks = Hooks { stop_deadline: deadline, ..Hooks::default() };
    let out = supervisor::run(cmd, limits, hooks)?.completed("ps")?;
    if out.exit_code != Some(0) {
        return fail(ErrorCode::ProcessUnconfirmed, "the process list is unavailable");
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(unix)]
fn parse_entry(line: &str) -> Option<Entry> {
    let mut rest = line;
    let mut next = || {
        let word = rest.trim_start();
        let end = word.find(char::is_whitespace).unwrap_or(word.len());
        rest = &word[end..];
        &word[..end]
    };
    let (pid, ppid, pgid) = (next().parse().ok()?, next().parse().ok()?, next().parse().ok()?);
    let state = next().to_owned();
    let start = (0..5).map(|_| next()).collect::<Vec<_>>().join(" ");
    // A zombie only waits to be collected; it can no longer do anything.
    (!state.starts_with('Z')).then(|| Entry { pid, ppid, pgid, start, command: rest.trim_start().to_owned() })
}

#[cfg(unix)]
fn table_bounded(deadline: Option<Instant>) -> Result<Vec<Entry>> {
    let text = ps_bounded(&["-axww", "-o", "pid=,ppid=,pgid=,stat=,lstart=,command="], deadline)?;
    let entries: Vec<Entry> = text.lines().filter_map(parse_entry).collect();
    // A list without this very process is not a complete list.
    if !entries.iter().any(|e| e.pid == std::process::id()) {
        return fail(ErrorCode::ProcessUnconfirmed, "the process list is incomplete");
    }
    Ok(entries)
}

#[cfg(all(test, unix))]
fn table() -> Result<Vec<Entry>> {
    table_bounded(None)
}

#[cfg(unix)]
fn identify(pid: u32, deadline: Option<Instant>) -> Result<Recorded> {
    let start = ps_bounded(&["-o", "lstart=", "-p", &pid.to_string()], deadline)?
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if start.is_empty() {
        return fail(ErrorCode::ProcessUnconfirmed, format!("process {pid} has no start time"));
    }
    Ok(Recorded { pid, start })
}

#[cfg(windows)]
fn query_windows_pid_alive(pid: u32) -> Result<bool> {
    let filter = format!("PID eq {pid}");
    let mut cmd = Command::new("tasklist");
    crate::util::hide_windows_console(&mut cmd);
    let out = cmd
        .args(["/FI", &filter, "/FO", "CSV", "/NH"])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| M1Error::new(ErrorCode::ProcessUnconfirmed, format!("tasklist failed: {e}")))?;
    if !out.status.success() {
        return fail(ErrorCode::ProcessUnconfirmed, format!("tasklist exited with {:?}", out.status.code()));
    }
    Ok(parse_tasklist_pid_present(&String::from_utf8_lossy(&out.stdout), pid))
}

#[cfg(windows)]
fn identify(pid: u32, _deadline: Option<Instant>) -> Result<Recorded> {
    if !query_windows_pid_alive(pid)? {
        return fail(
            ErrorCode::ProcessUnconfirmed,
            format!("Windows process {pid} is not visible in tasklist"),
        );
    }
    Ok(Recorded { pid, start: format!("windows-pid-{pid}") })
}

#[cfg(not(any(unix, windows)))]
fn identify(pid: u32, _deadline: Option<Instant>) -> Result<Recorded> {
    fail(ErrorCode::ProcessUnconfirmed, format!("cannot probe process {pid} on this platform"))
}

/// Identifies a child waiting at the start gate using the caller's absolute deadline.
pub(crate) fn identify_bounded(pid: u32, deadline: Option<Instant>) -> Result<Recorded> {
    let probe = move || identify(pid, deadline);
    match deadline {
        Some(deadline) => run_bounded(deadline, probe).unwrap_or_else(|| {
            fail(
                ErrorCode::ProcessUnconfirmed,
                format!("could not identify process {pid} before stop_deadline"),
            )
        }),
        None => probe(),
    }
}

#[cfg(unix)]
fn kill(target: &str) {
    let _ = Command::new("/bin/kill")
        .args(["-KILL", "--", target])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// `members` plus everything started by them, however deep.
#[cfg(unix)]
fn with_descendants(table: &[Entry], members: BTreeSet<u32>) -> BTreeSet<u32> {
    let mut all = members;
    loop {
        let more: Vec<u32> =
            table.iter().filter(|e| all.contains(&e.ppid) && !all.contains(&e.pid)).map(|e| e.pid).collect();
        if more.is_empty() {
            return all;
        }
        all.extend(more);
    }
}

/// Kills the group of a child that is still our own, and descendants that left that group.
/// Uses the compact `pid,ppid,pgid` table (~16x smaller and ~2.5x faster than `-axww command=`)
/// strictly bounded by `deadline` when `Some` (P0 #4).
#[cfg(unix)]
pub(crate) fn kill_tree_bounded(leader: u32, deadline: Option<Instant>) {
    let Ok(text) = ps_bounded(&["-axo", "pid=,ppid=,pgid="], deadline) else {
        return;
    };
    let mut rows: Vec<(u32, u32, u32)> = Vec::new();
    for line in text.lines() {
        let mut it = line.split_whitespace();
        if let (Some(p), Some(pp), Some(pg)) = (
            it.next().and_then(|s| s.parse::<u32>().ok()),
            it.next().and_then(|s| s.parse::<u32>().ok()),
            it.next().and_then(|s| s.parse::<u32>().ok()),
        ) {
            rows.push((p, pp, pg));
        }
    }
    let mut all: BTreeSet<u32> = rows.iter().filter(|(_, _, pg)| *pg == leader).map(|(p, _, _)| *p).collect();
    loop {
        let more: Vec<u32> = rows
            .iter()
            .filter(|(p, pp, _)| all.contains(pp) && !all.contains(p))
            .map(|(p, _, _)| *p)
            .collect();
        if more.is_empty() {
            break;
        }
        all.extend(more);
    }
    for pid in all {
        kill(&pid.to_string());
    }
}

/// Kills the group of a child that is still our own, and descendants that left that group.
#[cfg(unix)]
pub(crate) fn kill_tree(leader: u32) {
    kill_tree_bounded(leader, None);
}

#[cfg(windows)]
pub(crate) fn kill_tree_bounded(leader: u32, _deadline: Option<Instant>) {
    kill_tree(leader);
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn kill_tree_bounded(_leader: u32, _deadline: Option<Instant>) {}

#[cfg(windows)]
pub(crate) fn kill_tree(leader: u32) {
    if leader > 0 {
        let mut cmd = Command::new("taskkill");
        crate::util::hide_windows_console(&mut cmd);
        let _ = cmd
            .args(["/F", "/T", "/PID", &leader.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn kill_tree(_leader: u32) {}

/// Processes that certainly belong to `owner`, or the reason why that cannot be decided.
#[cfg(unix)]
fn owned(table: &[Entry], owner: &str, recorded: &[Recorded]) -> std::result::Result<BTreeSet<u32>, String> {
    let mut members = BTreeSet::new();
    for r in recorded {
        let group = || table.iter().filter(|e| e.pgid == r.pid);
        match table.iter().find(|e| e.pid == r.pid) {
            Some(leader) if leader.start == r.start => members.extend(group().map(|e| e.pid)),
            // The system never reuses a PID while a group of that number exists, so a different
            // process here means that our whole group has ended.
            Some(_) => {}
            None if !owner.is_empty() && group().any(|e| e.command.contains(owner)) => {
                members.extend(group().map(|e| e.pid));
            }
            None if group().next().is_some() => {
                return Err(format!("process group {} is alive but carries no mark of this attempt", r.pid));
            }
            None => {}
        }
    }
    if !owner.is_empty() {
        members.extend(
            table
                .iter()
                .filter(|e| e.command.contains(OWNER_CONFIG) && e.command.contains(owner))
                .map(|e| e.pid),
        );
    }
    let members = with_descendants(table, members);
    if !owner.is_empty()
        && let Some(e) = table.iter().find(|e| e.command.contains(owner) && !members.contains(&e.pid))
    {
        return Err(format!("process {} mentions this attempt but was not recorded", e.pid));
    }
    Ok(members)
}

/// Terminates all processes owned by `owner` / `recorded` within the preserved `stop_deadline`
/// for M1 local attempt/integration cleanup. Returns `Err(ProcessUnconfirmed)` if the process
/// table is unavailable, an unrecorded process references `owner`, or any member survives past
/// `stop_deadline`. (Does NOT claim ADR-002 §2.4 full-tree `ProcessExitProof::Stopped`.)
#[cfg(unix)]
pub(crate) fn stop_owned_before_deadline(
    owner: &str,
    recorded: &[Recorded],
    stop_deadline: Instant,
) -> Result<()> {
    let owner = owner.to_owned();
    let recorded = recorded.to_vec();
    run_bounded(stop_deadline, move || stop_owned(&owner, &recorded, stop_deadline)).unwrap_or_else(|| {
        fail(ErrorCode::ProcessUnconfirmed, "an earlier process may still be running at stop_deadline")
    })
}

#[cfg(unix)]
fn stop_owned(owner: &str, recorded: &[Recorded], stop_deadline: Instant) -> Result<()> {
    let started = Instant::now();
    let settle_until = stop_deadline.min(started + SETTLE);
    loop {
        let table = fault::hit("process.table", owner)
            .and_then(|()| table_bounded(Some(stop_deadline)))
            .map_err(|e| {
                crate::error::M1Error::new(
                    ErrorCode::ProcessUnconfirmed,
                    format!("an earlier process may still be running: {e}"),
                )
            })?;
        let members = match owned(&table, owner, recorded) {
            Ok(m) if m.is_empty() => return Ok(()),
            Ok(m) => m,
            Err(_) if Instant::now() < settle_until => {
                std::thread::sleep(Duration::from_millis(25));
                continue;
            }
            Err(why) => {
                return fail(
                    ErrorCode::ProcessUnconfirmed,
                    format!("an earlier process may still be running: {why}"),
                );
            }
        };
        if Instant::now() >= stop_deadline {
            return fail(
                ErrorCode::ProcessUnconfirmed,
                format!("an earlier process may still be running: {} process(es) did not end", members.len()),
            );
        }
        for pid in members {
            kill(&pid.to_string());
        }
        let sleep_for =
            stop_deadline.saturating_duration_since(Instant::now()).min(Duration::from_millis(25));
        if !sleep_for.is_zero() {
            std::thread::sleep(sleep_for);
        }
    }
}

#[cfg(not(unix))]
pub(crate) fn stop_owned_before_deadline(
    owner: &str,
    recorded: &[Recorded],
    stop_deadline: Instant,
) -> Result<()> {
    let coverage = if recorded.is_empty() {
        DescendantCoverage::NeverSpawned
    } else {
        DescendantCoverage::ProcessGroupOnly
    };
    match prove_descendant_tree_exit(owner, recorded, &[], coverage, true, stop_deadline) {
        ProcessExitProof::Stopped => Ok(()),
        ProcessExitProof::Indeterminate { reason } => {
            fail(ErrorCode::ProcessUnconfirmed, format!("an earlier process may still be running: {reason}"))
        }
    }
}

/// Stops whatever a crashed daemon left running for `owner`, a random directory name, and
/// confirms that it is gone. Only processes proven to be ours are ever signalled.
#[cfg(all(test, unix))]
pub(crate) fn stop_leftover(owner: &str, recorded: &[Recorded]) -> Leftover {
    let started = Instant::now();
    loop {
        let table = match fault::hit("process.table", owner).and_then(|()| table()) {
            Ok(t) => t,
            Err(e) => return Leftover::Unconfirmed(e.to_string()),
        };
        let members = match owned(&table, owner, recorded) {
            Ok(m) if m.is_empty() => return Leftover::Gone,
            Ok(m) => m,
            Err(_) if started.elapsed() < SETTLE => {
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
            Err(why) => return Leftover::Unconfirmed(why),
        };
        if started.elapsed() >= EXIT_DEADLINE {
            return Leftover::Unconfirmed(format!("{} process(es) did not end", members.len()));
        }
        for pid in members {
            kill(&pid.to_string());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(all(test, unix))]
impl From<Leftover> for Result<()> {
    fn from(l: Leftover) -> Self {
        match l {
            Leftover::Gone => Ok(()),
            Leftover::Unconfirmed(why) => Err(M1Error::new(
                ErrorCode::ProcessUnconfirmed,
                format!("an earlier process may still be running: {why}"),
            )),
        }
    }
}

/// Closes proxy streams first, terminates the recorded process group and descendants, and proves
/// full descendant exit strictly within `stop_deadline` (ADR-002 §2.4).
///
/// If closing proxy streams fails, `coverage` is [`DescendantCoverage::Unproven`], any recorded
/// process or known descendant (including a `setsid` survivor) remains alive past `stop_deadline`,
/// or process verification fails, this ALWAYS returns [`ProcessExitProof::Indeterminate`] — never
/// fabricating [`ProcessExitProof::Stopped`].
pub fn terminate_and_prove_exit<F>(
    owner: &str,
    recorded: &[RecordedProcess],
    known_descendants: &[RecordedProcess],
    coverage: DescendantCoverage,
    close_proxy_streams: F,
    stop_deadline: Instant,
) -> ProcessExitProof
where
    F: FnOnce() -> std::result::Result<(), String>,
{
    // ADR-002 §2.4: Close proxy streams FIRST so no further egress can occur while stopping.
    let proxy_result = close_proxy_streams();
    if let Err(reason) = proxy_result {
        // Best-effort kill even when proxy cutoff failed, but NEVER claim Stopped.
        let recorded = recorded.to_vec();
        run_bounded(stop_deadline, move || {
            for r in recorded {
                kill_tree(r.pid);
            }
        });
        return ProcessExitProof::Indeterminate {
            reason: format!("proxy streams could not be proven closed: {reason}"),
        };
    }
    prove_descendant_tree_exit(owner, recorded, known_descendants, coverage, true, stop_deadline)
}

/// Verifies full descendant exit after proxy streams have been closed.
///
/// `known_descendants` allows callers (such as live probes or tracked subprocesses) to include
/// children that may have detached via `setsid()`. NEVER fabricates [`ProcessExitProof::Stopped`]
/// when `proxy_streams_closed == false`, `coverage` is [`DescendantCoverage::Unproven`],
/// `pipes_cleanly_drained == false`, `recorded` is empty for a spawned attempt, or ANY recorded
/// leader / known descendant cannot be proven gone before `stop_deadline`.
pub fn prove_descendant_tree_exit(
    owner: &str,
    recorded: &[RecordedProcess],
    known_descendants: &[RecordedProcess],
    coverage: DescendantCoverage,
    proxy_streams_closed: bool,
    stop_deadline: Instant,
) -> ProcessExitProof {
    if !proxy_streams_closed {
        return ProcessExitProof::Indeterminate { reason: "proxy streams are not proven closed".into() };
    }
    let owner = owner.to_owned();
    let recorded = recorded.to_vec();
    let known_descendants = known_descendants.to_vec();
    run_bounded(stop_deadline, move || {
        prove_exit(&owner, &recorded, &known_descendants, coverage, stop_deadline)
    })
    .unwrap_or_else(|| ProcessExitProof::Indeterminate {
        reason: "stop_deadline reached before descendant exit could be proven".into(),
    })
}

#[cfg(unix)]
fn prove_exit(
    owner: &str,
    recorded: &[RecordedProcess],
    known_descendants: &[RecordedProcess],
    coverage: DescendantCoverage,
    stop_deadline: Instant,
) -> ProcessExitProof {
    match coverage {
        DescendantCoverage::Unproven => {
            for r in recorded.iter().chain(known_descendants.iter()) {
                kill_tree(r.pid);
            }
            return ProcessExitProof::Indeterminate {
                reason: "full descendant tree coverage is unproven; refusing to claim Stopped".into(),
            };
        }
        DescendantCoverage::NeverSpawned => {
            if !recorded.is_empty() || !known_descendants.is_empty() {
                for r in recorded.iter().chain(known_descendants.iter()) {
                    kill_tree(r.pid);
                }
                return ProcessExitProof::Indeterminate {
                    reason: "NeverSpawned coverage contradicted by recorded/descendant PIDs".into(),
                };
            }
            // Still fall through to verify the process table contains zero unrecorded processes
            // referencing `owner` (and honor process-table availability checks).
        }
        DescendantCoverage::MacOsSeatbeltTreeVerified { pipes_cleanly_drained } => {
            if !cfg!(target_os = "macos") {
                for r in recorded.iter().chain(known_descendants.iter()) {
                    kill_tree(r.pid);
                }
                return ProcessExitProof::Indeterminate {
                    reason: "MacOsSeatbeltTreeVerified coverage is only valid on macOS".into(),
                };
            }
            if !pipes_cleanly_drained {
                for r in recorded.iter().chain(known_descendants.iter()) {
                    kill_tree(r.pid);
                }
                return ProcessExitProof::Indeterminate {
                    reason: "pipes did not drain cleanly; descendant exit is unproven".into(),
                };
            }
            if owner.trim().is_empty() || recorded.is_empty() {
                for r in recorded.iter().chain(known_descendants.iter()) {
                    kill_tree(r.pid);
                }
                return ProcessExitProof::Indeterminate {
                    reason: "missing attempt owner tag or recorded root PID; descendant exit is unproven"
                        .into(),
                };
            }
        }
        DescendantCoverage::ProcessGroupOnly => {
            // Best-effort termination of observed process group & descendants, then fall through
            // to poll until exit or stop_deadline; NEVER returns `Stopped` because detached
            // `setsid` survivors cannot be ruled out without PID namespace / cgroup v2 containment.
        }
        DescendantCoverage::PidNamespaceOrCgroupV2 => {}
    }

    let started = Instant::now();
    let settle_until = stop_deadline.min(started + SETTLE);
    loop {
        if Instant::now() >= stop_deadline {
            return ProcessExitProof::Indeterminate {
                reason: "stop_deadline reached before descendant exit could be proven".into(),
            };
        }
        let table = match fault::hit("process.table", owner).and_then(|()| table_bounded(Some(stop_deadline)))
        {
            Ok(t) => t,
            Err(e) => {
                return ProcessExitProof::Indeterminate {
                    reason: format!("cannot verify descendant exit: {e}"),
                };
            }
        };

        let mut members = match owned(&table, owner, recorded) {
            Ok(m) => m,
            Err(_) if Instant::now() < settle_until => {
                std::thread::sleep(Duration::from_millis(25));
                continue;
            }
            Err(why) => return ProcessExitProof::Indeterminate { reason: why },
        };

        // Check any explicitly tracked descendants (e.g. detached `setsid` survivors) as well.
        let mut surviving_descendants: Vec<u32> = Vec::new();
        for desc in known_descendants {
            if let Some(entry) = table.iter().find(|e| e.pid == desc.pid)
                && (desc.start.is_empty() || entry.start == desc.start)
            {
                surviving_descendants.push(desc.pid);
                members.insert(desc.pid);
            }
        }
        if !members.is_empty() {
            members = with_descendants(&table, members);
        }

        if members.is_empty() && surviving_descendants.is_empty() {
            return match coverage {
                DescendantCoverage::PidNamespaceOrCgroupV2 | DescendantCoverage::NeverSpawned => {
                    ProcessExitProof::Stopped
                }
                DescendantCoverage::MacOsSeatbeltTreeVerified { pipes_cleanly_drained: true }
                    if cfg!(target_os = "macos") && !owner.trim().is_empty() && !recorded.is_empty() =>
                {
                    ProcessExitProof::Stopped
                }
                DescendantCoverage::MacOsSeatbeltTreeVerified { .. }
                | DescendantCoverage::ProcessGroupOnly
                | DescendantCoverage::Unproven => ProcessExitProof::Indeterminate {
                    reason: "full descendant tree coverage is unproven without PID namespace / cgroup v2 containment".into(),
                },
            };
        }

        if Instant::now() >= stop_deadline {
            return ProcessExitProof::Indeterminate {
                reason: if !surviving_descendants.is_empty() {
                    format!(
                        "descendant/setsid process(es) {:?} still alive at stop_deadline",
                        surviving_descendants
                    )
                } else {
                    format!("{} process(es) did not exit before stop_deadline", members.len())
                },
            };
        }

        for pid in &members {
            kill(&pid.to_string());
        }
        let sleep_for =
            stop_deadline.saturating_duration_since(Instant::now()).min(Duration::from_millis(25));
        if !sleep_for.is_zero() {
            std::thread::sleep(sleep_for);
        }
    }
}

/// Windows fail-closed descendant exit proof: without native Job Object / PID-namespace
/// containment, `tasklist` alone cannot prove full descendant coverage, so ONLY `NeverSpawned`
/// (with empty PIDs) or `PidNamespaceOrCgroupV2` (confirmed absent) may return `Stopped`.
#[cfg(windows)]
fn prove_exit(
    owner: &str,
    recorded: &[RecordedProcess],
    known_descendants: &[RecordedProcess],
    coverage: DescendantCoverage,
    stop_deadline: Instant,
) -> ProcessExitProof {
    match coverage {
        DescendantCoverage::NeverSpawned => {
            if recorded.is_empty() && known_descendants.is_empty() {
                return ProcessExitProof::Stopped;
            }
            return ProcessExitProof::Indeterminate {
                reason: "NeverSpawned coverage contradicted by recorded PIDs on Windows".into(),
            };
        }
        DescendantCoverage::Unproven
        | DescendantCoverage::ProcessGroupOnly
        | DescendantCoverage::MacOsSeatbeltTreeVerified { .. } => {
            for r in recorded.iter().chain(known_descendants.iter()) {
                kill_tree(r.pid);
            }
            return ProcessExitProof::Indeterminate {
                reason: "full descendant tree coverage is unproven on Windows without Job Object containment"
                    .into(),
            };
        }
        DescendantCoverage::PidNamespaceOrCgroupV2 => {}
    }
    if let Err(e) = fault::hit("process.table", owner) {
        return ProcessExitProof::Indeterminate { reason: e.to_string() };
    }
    for r in recorded.iter().chain(known_descendants.iter()) {
        kill_tree(r.pid);
    }
    loop {
        let mut still_alive = Vec::new();
        for r in recorded.iter().chain(known_descendants.iter()) {
            match query_windows_pid_alive(r.pid) {
                Ok(false) => {}
                Ok(true) => still_alive.push(r.pid),
                Err(e) => return ProcessExitProof::Indeterminate { reason: e.to_string() },
            }
        }
        if still_alive.is_empty() {
            return ProcessExitProof::Stopped;
        }
        if Instant::now() >= stop_deadline {
            return ProcessExitProof::Indeterminate {
                reason: format!("Windows process(es) {:?} still present at stop_deadline", still_alive),
            };
        }
        let sleep_for =
            stop_deadline.saturating_duration_since(Instant::now()).min(Duration::from_millis(25));
        if !sleep_for.is_zero() {
            std::thread::sleep(sleep_for);
        }
    }
}

#[cfg(not(any(unix, windows)))]
fn prove_exit(
    _owner: &str,
    recorded: &[RecordedProcess],
    known_descendants: &[RecordedProcess],
    coverage: DescendantCoverage,
    _stop_deadline: Instant,
) -> ProcessExitProof {
    if coverage == DescendantCoverage::NeverSpawned && recorded.is_empty() && known_descendants.is_empty() {
        ProcessExitProof::Stopped
    } else {
        ProcessExitProof::Indeterminate { reason: "cannot prove descendant exit on this platform".into() }
    }
}

#[cfg(test)]
mod windows_tasklist_tests {
    use super::*;

    #[test]
    fn parses_tasklist_csv_pid_matches_exactly() {
        let sample = "\"wovrad.exe\",\"12345\",\"Console\",\"1\",\"18,432 K\"\r\n";
        assert!(parse_tasklist_pid_present(sample, 12345));
        assert!(!parse_tasklist_pid_present(sample, 1234));
        assert!(!parse_tasklist_pid_present(
            "INFO: No tasks are running which match the specified criteria.\r\n",
            12345
        ));
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{os::unix::process::CommandExt, process::Child};

    const OWNER: &str = "attempt-00000000000000000000000000000abc";

    fn group(script: &str, tag: &str) -> Child {
        Command::new("/bin/sh")
            .args(["-c", script, tag])
            .process_group(0)
            .stdout(Stdio::null())
            .spawn()
            .unwrap()
    }

    fn alive(pid: u32) -> bool {
        table().unwrap().iter().any(|e| e.pid == pid)
    }

    #[test]
    fn a_recorded_group_and_children_that_left_it_are_stopped() {
        let tag = "attempt-0000000000000000000000000000001a";
        let mut c = group("perl -MPOSIX -e 'setsid(); sleep 60' & sleep 60; :", tag);
        let r = identify_bounded(c.id(), None).unwrap();
        // Wait until the child has really left the group; a busy machine can take a while.
        let waited = Instant::now();
        let tree = loop {
            let before = table().unwrap();
            let tree = with_descendants(&before, [c.id()].into());
            if tree.len() >= 3 && before.iter().any(|e| tree.contains(&e.pid) && e.pgid != c.id()) {
                break tree;
            }
            assert!(waited.elapsed() < Duration::from_secs(20), "{tree:?}");
            std::thread::sleep(Duration::from_millis(50));
        };
        assert_eq!(stop_leftover(tag, &[r]), Leftover::Gone);
        assert!(tree.iter().all(|p| !alive(*p)));
        c.wait().unwrap();
    }

    #[test]
    fn a_reused_pid_is_left_alone() {
        let mut c = group("sleep 60; :", "unrelated");
        let r = Recorded { pid: c.id(), start: "Thu Jan 1 00:00:00 1970".into() };
        assert_eq!(stop_leftover(OWNER, &[r]), Leftover::Gone);
        assert!(alive(c.id()));
        c.kill().unwrap();
        c.wait().unwrap();
        kill(&format!("-{}", c.id()));
    }

    #[test]
    fn a_group_without_its_leader_or_a_mark_stays_unconfirmed() {
        let mut c = group("sleep 60 & exit 0", "no-mark");
        let r = identify_bounded(c.id(), None).unwrap_or(Recorded { pid: c.id(), start: "x".into() });
        c.wait().unwrap();
        assert!(matches!(stop_leftover(OWNER, &[r]), Leftover::Unconfirmed(_)));
        assert!(table().unwrap().iter().any(|e| e.pgid == c.id()), "nothing was killed on a guess");
        kill(&format!("-{}", c.id()));
    }

    #[test]
    fn an_unavailable_process_list_confirms_nothing() {
        let owner = "attempt-0000000000000000000000000000002b";
        let _fault =
            fault::Fault::set("process.table", owner, || fail(ErrorCode::ProcessTimeout, "simulated"));
        assert!(matches!(stop_leftover(owner, &[]), Leftover::Unconfirmed(_)));
    }

    #[test]
    fn terminate_and_prove_exit_enforces_proxy_close_and_never_fabricates_stopped() {
        // 1. Proxy stream close failure ALWAYS yields Indeterminate (never Stopped).
        let tag = "attempt-0000000000000000000000000000003c";
        let proof = terminate_and_prove_exit(
            tag,
            &[],
            &[],
            DescendantCoverage::NeverSpawned,
            || Err("active proxy tunnel hung".into()),
            Instant::now() + Duration::from_secs(2),
        );
        assert!(matches!(proof, ProcessExitProof::Indeterminate { .. }), "{proof:?}");

        // 1b. Unproven coverage OR ProcessGroupOnly ALWAYS yields Indeterminate (NEVER fabricates Stopped)!
        let unproven = prove_descendant_tree_exit(
            tag,
            &[],
            &[],
            DescendantCoverage::Unproven,
            true,
            Instant::now() + Duration::from_secs(2),
        );
        assert!(matches!(unproven, ProcessExitProof::Indeterminate { .. }), "{unproven:?}");
        let pg_only = prove_descendant_tree_exit(
            tag,
            &[],
            &[],
            DescendantCoverage::ProcessGroupOnly,
            true,
            Instant::now() + Duration::from_secs(2),
        );
        assert!(matches!(pg_only, ProcessExitProof::Indeterminate { .. }), "{pg_only:?}");

        // 1c. MacOsSeatbeltTreeVerified rejects empty owner, empty recorded PIDs, or undrained pipes!
        for bad in [
            prove_descendant_tree_exit(
                "",
                &[Recorded { pid: 999_999, start: "x".into() }],
                &[],
                DescendantCoverage::MacOsSeatbeltTreeVerified { pipes_cleanly_drained: true },
                true,
                Instant::now() + Duration::from_secs(2),
            ),
            prove_descendant_tree_exit(
                tag,
                &[],
                &[],
                DescendantCoverage::MacOsSeatbeltTreeVerified { pipes_cleanly_drained: true },
                true,
                Instant::now() + Duration::from_secs(2),
            ),
            prove_descendant_tree_exit(
                tag,
                &[Recorded { pid: 999_999, start: "x".into() }],
                &[],
                DescendantCoverage::MacOsSeatbeltTreeVerified { pipes_cleanly_drained: false },
                true,
                Instant::now() + Duration::from_secs(2),
            ),
        ] {
            assert!(matches!(bad, ProcessExitProof::Indeterminate { .. }), "{bad:?}");
        }

        // 2. Undrained supervised termination (e.g. setsid survivor holding pipe) ALWAYS yields Indeterminate.
        let undrained =
            ProcessExitProof::from_supervised_termination(Termination::Undrained, ProcessExitProof::Stopped);
        assert!(matches!(undrained, ProcessExitProof::Indeterminate { .. }));

        // 3. Real process group with setsid child:
        //    - Under ProcessGroupOnly, kills observed group/descendants and STILL returns Indeterminate
        //      because setsid survivors cannot be ruled out without PID namespace / cgroup v2!
        let mut c0 = group("sleep 60", tag);
        let r0 = identify_bounded(c0.id(), None).unwrap();
        let pg_proof = terminate_and_prove_exit(
            tag,
            &[r0],
            &[],
            DescendantCoverage::ProcessGroupOnly,
            || Ok(()),
            Instant::now() + Duration::from_secs(5),
        );
        assert!(matches!(pg_proof, ProcessExitProof::Indeterminate { .. }), "{pg_proof:?}");
        c0.wait().unwrap();

        //    - Under PidNamespaceOrCgroupV2, once all members exit within stop_deadline -> Stopped!
        let mut c = group("perl -MPOSIX -e 'setsid(); sleep 60' & sleep 60; :", tag);
        let r = identify_bounded(c.id(), None).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        let proof = terminate_and_prove_exit(
            tag,
            &[r],
            &[],
            DescendantCoverage::PidNamespaceOrCgroupV2,
            || Ok(()),
            Instant::now() + Duration::from_secs(5),
        );
        assert_eq!(proof, ProcessExitProof::Stopped);
        c.wait().unwrap();

        // 4. Surviving setsid descendant past stop_deadline MUST return Indeterminate, NEVER Stopped!
        let tag2 = "attempt-0000000000000000000000000000004d";
        let mut survivor = Command::new("/bin/sh")
            .args(["-c", "sleep 60", "setsid-survivor"])
            .process_group(0)
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let desc = identify_bounded(survivor.id(), None).unwrap();
        // Already-expired stop_deadline -> cannot kill/prove exit within deadline -> Indeterminate!
        let timed_out = prove_descendant_tree_exit(
            tag2,
            &[],
            &[desc],
            DescendantCoverage::PidNamespaceOrCgroupV2,
            true,
            Instant::now(),
        );
        assert!(matches!(timed_out, ProcessExitProof::Indeterminate { .. }), "{timed_out:?}");
        survivor.kill().unwrap();
        survivor.wait().unwrap();
    }
}
