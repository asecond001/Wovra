//! Runs the official provider programs for short questions such as "who is signed in".

use std::{
    io::{BufRead, BufReader, Read, Write},
    path::Path,
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
use wovra_m1::{ErrorCode, M1Error};

/// What is kept of each stream. The rest is read and dropped, so the program never waits.
const KEPT: usize = 512 * 1024;
/// How long to wait for output after the program itself has ended.
const DRAIN: Duration = Duration::from_millis(500);

pub struct CliOutput {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl CliOutput {
    pub fn success(&self) -> bool {
        self.code == Some(0)
    }
}

/// Puts the program into a group of its own, so that helpers it starts can be ended with it.
pub fn own_group(cmd: &mut Command) -> &mut Command {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    cmd
}

/// Ends a program started with [`own_group`] together with its helpers, and reaps it.
pub fn kill_group(child: &mut Child) {
    #[cfg(unix)]
    if let Some(pid) = rustix::process::Pid::from_raw(child.id() as i32) {
        let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Reads a stream to its end on its own thread and hands over the first [`KEPT`] bytes.
pub fn drain(mut from: impl Read + Send + 'static) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut buf = [0u8; 16 * 1024];
        let mut kept = 0;
        while let Ok(n @ 1..) = from.read(&mut buf) {
            let keep = n.min(KEPT - kept);
            kept += keep;
            if keep > 0 && tx.send(buf[..keep].to_vec()).is_err() {
                // Nobody listens any more; the pipe closes with this thread.
                break;
            }
        }
    });
    rx
}

pub fn collect(rx: &mpsc::Receiver<Vec<u8>>, until: Instant) -> String {
    let mut out = Vec::new();
    while let Ok(part) = rx.recv_timeout(until.saturating_duration_since(Instant::now())) {
        out.extend(part);
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Runs `binary` to its end, for at most `timeout`. Both outputs are read while it runs: a
/// program that prints more than a pipe holds would otherwise wait for its reader forever.
pub fn run(binary: &Path, args: &[&str], timeout: Duration) -> Result<CliOutput, M1Error> {
    let name = binary.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let mut cmd = Command::new(binary);
    cmd.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = own_group(&mut cmd)
        .spawn()
        .map_err(|e| M1Error::new(ErrorCode::Io, format!("{name} could not be started: {}", e.kind())))?;
    let (out, err) = match (child.stdout.take(), child.stderr.take()) {
        (Some(o), Some(e)) => (drain(o), drain(e)),
        _ => {
            kill_group(&mut child);
            return Err(M1Error::new(ErrorCode::Internal, format!("{name} has no output pipes")));
        }
    };
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(15)),
            other => {
                kill_group(&mut child);
                other?;
                return Err(M1Error::new(
                    ErrorCode::ProcessTimeout,
                    format!("{name} did not answer within {} s", timeout.as_secs()),
                ));
            }
        }
    };
    let until = Instant::now() + DRAIN;
    Ok(CliOutput { code: status.code(), stdout: collect(&out, until), stderr: collect(&err, until) })
}

/// Starts `binary`, sends it `lines` and waits until one of its own lines satisfies `answered`.
/// Then the program is ended. `None` if it ends or `timeout` passes before that.
pub fn ask(
    binary: &Path,
    args: &[&str],
    lines: &str,
    timeout: Duration,
    answered: impl Fn(&str) -> bool,
) -> Result<Option<String>, M1Error> {
    let mut cmd = Command::new(binary);
    cmd.args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
    let mut child = own_group(&mut cmd).spawn()?;
    let (tx, rx) = mpsc::channel();
    if let Some(out) = child.stdout.take() {
        thread::spawn(move || {
            let mut out = BufReader::new(out);
            let mut line = Vec::new();
            while let Ok(1..) = (&mut out).take(KEPT as u64).read_until(b'\n', &mut line) {
                if tx.send(String::from_utf8_lossy(&line).into_owned()).is_err() {
                    break;
                }
                line.clear();
            }
        });
    }
    // Kept open until the answer is there: a program may stop when its input ends.
    let mut input = child.stdin.take();
    if let Some(i) = &mut input {
        let _ = i.write_all(lines.as_bytes()).and_then(|()| i.flush());
    }
    let deadline = Instant::now() + timeout;
    let mut found = None;
    while let Ok(line) = rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        if answered(&line) {
            found = Some(line);
            break;
        }
    }
    drop(input);
    kill_group(&mut child);
    Ok(found)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn sh(script: &str, timeout: Duration) -> Result<CliOutput, M1Error> {
        run(Path::new("/bin/sh"), &["-c", script], timeout)
    }

    #[test]
    fn output_larger_than_a_pipe_on_both_streams_does_not_block() {
        let begun = Instant::now();
        let script =
            "head -c 3000000 /dev/zero | tr '\\0' x >&2; head -c 3000000 /dev/zero | tr '\\0' y; exit 3";
        let out = sh(script, Duration::from_secs(20)).unwrap();
        assert_eq!((out.code, out.stdout.len(), out.stderr.len()), (Some(3), KEPT, KEPT));
        assert!(begun.elapsed() < Duration::from_secs(15));
    }

    #[test]
    fn a_program_that_hangs_is_killed_with_its_helpers() {
        let tmp = tempfile::tempdir().unwrap();
        let pid = tmp.path().join("pid");
        let script = format!("sleep 60 & echo $! > {}; wait", pid.display());
        let begun = Instant::now();
        let e = sh(&script, Duration::from_millis(700)).err().unwrap();
        assert_eq!(e.code(), ErrorCode::ProcessTimeout);
        assert!(begun.elapsed() < Duration::from_secs(5));
        let helper = std::fs::read_to_string(pid).unwrap();
        thread::sleep(Duration::from_millis(200));
        let alive = Command::new("kill").args(["-0", helper.trim()]).stderr(Stdio::null()).status().unwrap();
        assert!(!alive.success(), "the helper is gone too");
    }

    #[test]
    fn a_question_gets_its_answer_from_a_program_that_would_go_on() {
        let answer = |script: &str| {
            ask(Path::new("/bin/sh"), &["-c", script], "one\ntwo\n", Duration::from_millis(1500), |l| {
                l.contains("two")
            })
            .unwrap()
        };
        assert_eq!(answer("while read l; do echo \"got $l\"; done; sleep 60").as_deref(), Some("got two\n"));
        assert_eq!(answer("exit 3"), None);
        assert_eq!(answer("sleep 60"), None);
    }

    #[test]
    fn a_helper_that_keeps_the_pipe_open_does_not_hold_up_the_answer() {
        let begun = Instant::now();
        let out = sh("echo ready; sleep 5 &", Duration::from_secs(10)).unwrap();
        assert_eq!((out.success(), out.stdout.as_str()), (true, "ready\n"));
        assert!(begun.elapsed() < Duration::from_secs(3));
    }
}
