//! Identity of child processes across a daemon crash.
//!
//! A child is recorded as its PID, which is also its process-group ID, plus the start time the
//! system reports for it. After a restart that pair tells a leftover from an unrelated process
//! that received the same PID. Whenever the answer is not certain the result is
//! [`Leftover::Unconfirmed`], and callers must keep the directory and must not run again.

use crate::{
    error::{ErrorCode, M1Error, Result, fail},
    fault,
    supervisor::{self, Hooks, Limits},
};
use std::{
    collections::BTreeSet,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

/// Marks our own Git helpers: `-c wovra.owner=<directory>` has no effect besides being
/// visible in the process list.
pub(crate) const OWNER_CONFIG: &str = "wovra.owner=";
const EXIT_DEADLINE: Duration = Duration::from_secs(5);
/// A group that was just killed may be visible for a moment without its leader.
const SETTLE: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    pid: u32,
    ppid: u32,
    pgid: u32,
    start: String,
    command: String,
}

/// A recorded child: process-group leader and its start time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Recorded {
    pub pid: u32,
    pub start: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Leftover {
    /// Nothing of it is running.
    Gone,
    Unconfirmed(String),
}

fn ps(args: &[&str]) -> Result<String> {
    let mut cmd = Command::new("/bin/ps");
    // A fixed locale and time zone keep start times comparable between daemon runs.
    cmd.args(args).env_clear().env("LC_ALL", "C").env("TZ", "UTC");
    let limits = Limits::new(Duration::from_secs(10), 32 * 1024 * 1024, 4096);
    let out = supervisor::run(cmd, limits, Hooks::default())?.completed("ps")?;
    if out.exit_code != Some(0) {
        return fail(ErrorCode::ProcessUnconfirmed, "the process list is unavailable");
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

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

fn table() -> Result<Vec<Entry>> {
    let text = ps(&["-axww", "-o", "pid=,ppid=,pgid=,stat=,lstart=,command="])?;
    let entries: Vec<Entry> = text.lines().filter_map(parse_entry).collect();
    // A list without this very process is not a complete list.
    if !entries.iter().any(|e| e.pid == std::process::id()) {
        return fail(ErrorCode::ProcessUnconfirmed, "the process list is incomplete");
    }
    Ok(entries)
}

/// Start time of a live child of ours, recorded before the child may do any work.
pub(crate) fn identify(pid: u32) -> Result<Recorded> {
    let start = ps(&["-o", "lstart=", "-p", &pid.to_string()])?.split_whitespace().collect::<Vec<_>>().join(" ");
    if start.is_empty() {
        return fail(ErrorCode::ProcessUnconfirmed, format!("process {pid} has no start time"));
    }
    Ok(Recorded { pid, start })
}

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
fn with_descendants(table: &[Entry], members: BTreeSet<u32>) -> BTreeSet<u32> {
    let mut all = members;
    loop {
        let more: Vec<u32> = table.iter().filter(|e| all.contains(&e.ppid) && !all.contains(&e.pid)).map(|e| e.pid).collect();
        if more.is_empty() {
            return all;
        }
        all.extend(more);
    }
}

/// Kills the group of a child that is still our own, and descendants that left that group.
pub(crate) fn kill_tree(leader: u32) {
    if let Ok(table) = table() {
        let group = table.iter().filter(|e| e.pgid == leader).map(|e| e.pid).collect();
        for pid in with_descendants(&table, group) {
            kill(&pid.to_string());
        }
    }
}

/// Processes that certainly belong to `owner`, or the reason why that cannot be decided.
fn owned(table: &[Entry], owner: &str, recorded: &[Recorded]) -> std::result::Result<BTreeSet<u32>, String> {
    let mut members = BTreeSet::new();
    for r in recorded {
        let group = || table.iter().filter(|e| e.pgid == r.pid);
        match table.iter().find(|e| e.pid == r.pid) {
            Some(leader) if leader.start == r.start => members.extend(group().map(|e| e.pid)),
            // The system never reuses a PID while a group of that number exists, so a different
            // process here means that our whole group has ended.
            Some(_) => {}
            None if group().any(|e| e.command.contains(owner)) => members.extend(group().map(|e| e.pid)),
            None if group().next().is_some() => {
                return Err(format!("process group {} is alive but carries no mark of this attempt", r.pid));
            }
            None => {}
        }
    }
    members.extend(table.iter().filter(|e| e.command.contains(OWNER_CONFIG) && e.command.contains(owner)).map(|e| e.pid));
    let members = with_descendants(table, members);
    match table.iter().find(|e| e.command.contains(owner) && !members.contains(&e.pid)) {
        Some(e) => Err(format!("process {} mentions this attempt but was not recorded", e.pid)),
        None => Ok(members),
    }
}

/// Stops whatever a crashed daemon left running for `owner`, a random directory name, and
/// confirms that it is gone. Only processes proven to be ours are ever signalled.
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

impl From<Leftover> for Result<()> {
    fn from(l: Leftover) -> Self {
        match l {
            Leftover::Gone => Ok(()),
            Leftover::Unconfirmed(why) => {
                Err(M1Error::new(ErrorCode::ProcessUnconfirmed, format!("an earlier process may still be running: {why}")))
            }
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{os::unix::process::CommandExt, process::Child};

    const OWNER: &str = "attempt-00000000000000000000000000000abc";

    fn group(script: &str, tag: &str) -> Child {
        Command::new("/bin/sh").args(["-c", script, tag]).process_group(0).stdout(Stdio::null()).spawn().unwrap()
    }

    fn alive(pid: u32) -> bool {
        table().unwrap().iter().any(|e| e.pid == pid)
    }

    #[test]
    fn a_recorded_group_and_children_that_left_it_are_stopped() {
        let tag = "attempt-0000000000000000000000000000001a";
        let mut c = group("perl -MPOSIX -e 'setsid(); sleep 60' & sleep 60; :", tag);
        let r = identify(c.id()).unwrap();
        std::thread::sleep(Duration::from_millis(400));
        let before = table().unwrap();
        let tree = with_descendants(&before, [c.id()].into());
        assert!(tree.len() >= 3 && before.iter().any(|e| tree.contains(&e.pid) && e.pgid != c.id()), "{tree:?}");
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
        let r = identify(c.id()).unwrap_or(Recorded { pid: c.id(), start: "x".into() });
        c.wait().unwrap();
        assert!(matches!(stop_leftover(OWNER, &[r]), Leftover::Unconfirmed(_)));
        assert!(table().unwrap().iter().any(|e| e.pgid == c.id()), "nothing was killed on a guess");
        kill(&format!("-{}", c.id()));
    }

    #[test]
    fn an_unavailable_process_list_confirms_nothing() {
        let owner = "attempt-0000000000000000000000000000002b";
        let _fault = fault::Fault::set("process.table", owner, || fail(ErrorCode::ProcessTimeout, "simulated"));
        assert!(matches!(stop_leftover(owner, &[]), Leftover::Unconfirmed(_)));
    }
}
