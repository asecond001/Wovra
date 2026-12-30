//! Local interactive terminals powered by `portable-pty`.
//!
//! Security boundary (ADR-002 G3): only the trusted local user reaches this, over owner-only
//! IPC. A terminal belongs to one project, and input meant for another project is refused.
//!
//! Every terminal has three threads: one reads its output, one writes its input from a bounded
//! queue, one owns the child process and reaps it. The table of terminals is locked only to
//! look something up, so a program that stops reading its input blocks nobody else.

use crate::EventBus;
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use portable_pty::{CommandBuilder, MasterPty, PtySize, native_pty_system};
use serde::Serialize;
use serde_json::json;
use std::{
    collections::{HashMap, VecDeque},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex, MutexGuard,
        atomic::{AtomicU64, AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};
use wovra_m1::{ErrorCode, M1Error, util::canonical_path};

pub const MAX_CONCURRENT_PTYS: usize = 8;
const MAX_WRITE_BYTES: usize = 256 * 1024;
/// Input a terminal has not taken yet. More is refused, not collected.
const MAX_QUEUED_BYTES: usize = 1024 * 1024;
const MAX_QUEUED_WRITES: usize = 256;
/// Output shown again to a window that comes back to a terminal.
const SCROLLBACK: usize = 256 * 1024;
/// How often the owner of a child looks whether it has exited.
const REAP_INTERVAL: Duration = Duration::from_millis(20);
/// Time for the last output of an exited child. Something it left behind may keep the
/// terminal open for longer; the exit is reported regardless.
const DRAIN: Duration = Duration::from_millis(300);
const STOP: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Serialize)]
pub struct PtySessionInfo {
    pub pty_id: String,
    pub project_id: Option<String>,
    pub cwd: String,
    pub shell: String,
    pub cols: u16,
    pub rows: u16,
    pub alive: bool,
}

/// A terminal as a returning window sees it: what was printed so far, up to `end_offset`.
/// Output events carry the same offsets, so nothing is shown twice or left out.
#[derive(Debug, Clone, Serialize)]
pub struct PtyAttachment {
    pub pty: PtySessionInfo,
    pub scrollback_b64: String,
    pub end_offset: u64,
}

#[derive(Default)]
struct Output {
    tail: VecDeque<u8>,
    /// Bytes printed since the start.
    end: u64,
}

struct PtyEntry {
    info: PtySessionInfo,
    master: Arc<Mutex<Box<dyn MasterPty + Send>>>,
    input: mpsc::SyncSender<Vec<u8>>,
    queued: Arc<AtomicUsize>,
    output: Arc<Mutex<Output>>,
    stop: mpsc::Sender<()>,
}

#[derive(Default)]
struct Table {
    live: HashMap<String, PtyEntry>,
    /// Slots taken by terminals that are still being started.
    starting: usize,
    closed: bool,
}

#[derive(Default)]
struct Shared {
    table: Mutex<Table>,
    /// Signalled whenever a terminal leaves the table.
    left: Condvar,
}

impl Shared {
    fn table(&self) -> MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// One of the limited slots, given back unless the terminal really starts.
struct Slot<'a>(Option<&'a Shared>);

impl<'a> Slot<'a> {
    fn take(shared: &'a Shared) -> Result<Self, M1Error> {
        let mut t = shared.table();
        if t.closed || t.live.len() + t.starting >= MAX_CONCURRENT_PTYS {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                format!("ERR_PTY_LIMIT: maximum concurrent PTYs ({MAX_CONCURRENT_PTYS}) reached"),
            ));
        }
        t.starting += 1;
        Ok(Self(Some(shared)))
    }

    /// Turns the slot into the terminal, in one step.
    fn fill(mut self, entry: PtyEntry) {
        if let Some(shared) = self.0.take() {
            let mut t = shared.table();
            t.starting -= 1;
            t.live.insert(entry.info.pty_id.clone(), entry);
        }
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        if let Some(shared) = self.0.take() {
            shared.table().starting -= 1;
        }
    }
}

fn internal(what: &str, e: impl std::fmt::Display) -> M1Error {
    M1Error::new(ErrorCode::Internal, format!("{what} failed: {e}"))
}

/// Refuses a terminal of another project than the one the user is looking at.
fn check_project(info: &PtySessionInfo, project_id: Option<&str>) -> Result<(), M1Error> {
    if info.project_id.as_deref() == project_id {
        return Ok(());
    }
    Err(M1Error::new(
        ErrorCode::PolicyDenied,
        format!(
            "ERR_PTY_PROJECT_MISMATCH: terminal {} belongs to project {:?}, not to {:?}",
            info.pty_id,
            info.project_id.as_deref().unwrap_or("none"),
            project_id.unwrap_or("none")
        ),
    ))
}

pub struct PtyManager {
    events: Arc<EventBus>,
    next_id: AtomicU64,
    shared: Arc<Shared>,
}

impl PtyManager {
    pub fn new(events: Arc<EventBus>) -> Self {
        Self { events, next_id: AtomicU64::new(1), shared: Arc::default() }
    }

    pub fn spawn(
        &self,
        project_id: Option<String>,
        cwd: &Path,
        cols: u16,
        rows: u16,
    ) -> Result<PtySessionInfo, M1Error> {
        let mut cmd = CommandBuilder::new(default_shell());
        cmd.env("TERM", "xterm-256color");
        cmd.env("COLORTERM", "truecolor");
        cmd.env("WOVRA_LOCAL_PTY", "1");
        self.spawn_command(project_id, cwd, cols, rows, cmd)
    }

    fn spawn_command(
        &self,
        project_id: Option<String>,
        cwd: &Path,
        cols: u16,
        rows: u16,
        mut cmd: CommandBuilder,
    ) -> Result<PtySessionInfo, M1Error> {
        if !cwd.is_dir() {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                format!("PTY cwd does not exist: {}", cwd.display()),
            ));
        }
        let cwd = canonical_path(cwd)?;
        let size =
            PtySize { rows: rows.clamp(5, 200), cols: cols.clamp(20, 400), pixel_width: 0, pixel_height: 0 };
        let slot = Slot::take(&self.shared)?;

        let pair = native_pty_system().openpty(size).map_err(|e| internal("openpty", e))?;
        let mut reader = pair.master.try_clone_reader().map_err(|e| internal("clone PTY reader", e))?;
        let mut writer = pair.master.take_writer().map_err(|e| internal("take PTY writer", e))?;
        cmd.cwd(&cwd);
        let shell = cmd.get_argv().first().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        let mut child = pair.slave.spawn_command(cmd).map_err(|e| internal("spawn PTY shell", e))?;
        drop(pair.slave);

        let pty_id = format!("pty-{}", self.next_id.fetch_add(1, Ordering::Relaxed));
        let info = PtySessionInfo {
            pty_id: pty_id.clone(),
            project_id: project_id.clone(),
            cwd: cwd.display().to_string(),
            shell,
            cols: size.cols,
            rows: size.rows,
            alive: true,
        };
        let output = Arc::new(Mutex::new(Output::default()));
        let queued = Arc::new(AtomicUsize::new(0));
        let (input, input_rx) = mpsc::sync_channel::<Vec<u8>>(MAX_QUEUED_WRITES);
        let (stop, stop_rx) = mpsc::channel();
        let (drained, drained_rx) = mpsc::channel::<()>();

        let read = {
            let (events, output) = (Arc::clone(&self.events), Arc::clone(&output));
            let (pty_id, project_id) = (pty_id.clone(), project_id.clone());
            move || {
                let _drained = drained;
                let mut buf = [0u8; 8192];
                while let Ok(n @ 1..) = reader.read(&mut buf) {
                    // Counted and announced under one lock, so offsets and events agree.
                    let mut out = output.lock().unwrap_or_else(|e| e.into_inner());
                    let offset = out.end;
                    out.end += n as u64;
                    out.tail.extend(&buf[..n]);
                    let excess = out.tail.len().saturating_sub(SCROLLBACK);
                    out.tail.drain(..excess);
                    events.emit(
                        "pty.output",
                        json!({
                            "pty_id": pty_id, "project_id": project_id, "offset": offset,
                            "data_b64": B64.encode(&buf[..n]), "bytes": n
                        }),
                    );
                }
            }
        };
        let write = {
            let queued = Arc::clone(&queued);
            move || {
                // Ends with the terminal, whose entry holds the only sender.
                for data in input_rx {
                    let ok = writer.write_all(&data).and_then(|()| writer.flush()).is_ok();
                    queued.fetch_sub(data.len(), Ordering::SeqCst);
                    if !ok {
                        break;
                    }
                }
            }
        };
        let own = {
            let (events, shared) = (Arc::clone(&self.events), Arc::clone(&self.shared));
            let pty_id = pty_id.clone();
            move || {
                let status = loop {
                    match child.try_wait() {
                        Ok(Some(status)) => break Some(status),
                        Ok(None) => {}
                        Err(_) => break None,
                    }
                    // Asked to stop, or the manager is gone.
                    if stop_rx.recv_timeout(REAP_INTERVAL) != Err(mpsc::RecvTimeoutError::Timeout) {
                        let _ = child.kill();
                        break child.wait().ok();
                    }
                };
                // The child is reaped. Its last output comes before its exit.
                let _ = drained_rx.recv_timeout(DRAIN);
                let entry = shared.table().live.remove(&pty_id);
                shared.left.notify_all();
                drop(entry);
                events.emit(
                    "pty.exit",
                    json!({
                        "pty_id": pty_id, "project_id": project_id,
                        "exit_code": status.map(|s| s.exit_code())
                    }),
                );
            }
        };
        let entry = PtyEntry {
            info: info.clone(),
            master: Arc::new(Mutex::new(pair.master)),
            input,
            queued,
            output,
            stop,
        };
        // In the table before any thread can want to take it out again. If a thread cannot be
        // started, the closures and with them the child's owner are dropped with the entry.
        slot.fill(entry);
        let started = thread::Builder::new()
            .name(format!("wovra-{pty_id}-own"))
            .spawn(own)
            .and_then(|_| thread::Builder::new().name(format!("wovra-{pty_id}-in")).spawn(write))
            .and_then(|_| thread::Builder::new().name(format!("wovra-{pty_id}-out")).spawn(read));
        if let Err(e) = started {
            // Dropping the entry tells the owner thread, if there is one, to kill the child.
            drop(self.shared.table().live.remove(&pty_id));
            return Err(internal("start PTY threads", e));
        }
        Ok(info)
    }

    fn with<T>(
        &self,
        pty_id: &str,
        project_id: Option<&str>,
        f: impl FnOnce(&mut PtyEntry) -> T,
    ) -> Result<T, M1Error> {
        let mut table = self.shared.table();
        let entry = table
            .live
            .get_mut(pty_id)
            .ok_or_else(|| M1Error::new(ErrorCode::NotFound, format!("PTY {pty_id:?} not found")))?;
        check_project(&entry.info, project_id)?;
        Ok(f(entry))
    }

    /// Queues input. Returns at once, also if the program in the terminal reads nothing.
    pub fn write(&self, pty_id: &str, project_id: Option<&str>, data_b64: &str) -> Result<usize, M1Error> {
        let raw = B64
            .decode(data_b64)
            .map_err(|e| M1Error::new(ErrorCode::InvalidArgument, format!("invalid base64 data: {e}")))?;
        if raw.len() > MAX_WRITE_BYTES {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                format!("PTY write exceeds {MAX_WRITE_BYTES} bytes"),
            ));
        }
        let len = raw.len();
        self.with(pty_id, project_id, |entry| {
            let busy = || {
                M1Error::new(
                    ErrorCode::InvalidArgument,
                    "ERR_PTY_BUSY: the terminal has not taken its earlier input yet; try again",
                )
            };
            // Writes to one terminal are queued under the lock, so this cannot be overtaken.
            if entry.queued.load(Ordering::SeqCst) + len > MAX_QUEUED_BYTES {
                return Err(busy());
            }
            entry.queued.fetch_add(len, Ordering::SeqCst);
            entry.input.try_send(raw).map_err(|_| {
                entry.queued.fetch_sub(len, Ordering::SeqCst);
                busy()
            })
        })??;
        Ok(len)
    }

    pub fn resize(
        &self,
        pty_id: &str,
        project_id: Option<&str>,
        cols: u16,
        rows: u16,
    ) -> Result<PtySessionInfo, M1Error> {
        let (cols, rows) = (cols.clamp(20, 400), rows.clamp(5, 200));
        let master = self.with(pty_id, project_id, |e| Arc::clone(&e.master))?;
        master
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .resize(PtySize { rows, cols, pixel_width: 0, pixel_height: 0 })
            .map_err(|e| internal("PTY resize", e))?;
        self.with(pty_id, project_id, |e| {
            (e.info.cols, e.info.rows) = (cols, rows);
            e.info.clone()
        })
    }

    pub fn attach(&self, pty_id: &str, project_id: Option<&str>) -> Result<PtyAttachment, M1Error> {
        let (pty, output) = self.with(pty_id, project_id, |e| (e.info.clone(), Arc::clone(&e.output)))?;
        let out = output.lock().unwrap_or_else(|e| e.into_inner());
        let tail: Vec<u8> = out.tail.iter().copied().collect();
        Ok(PtyAttachment { pty, scrollback_b64: B64.encode(tail), end_offset: out.end })
    }

    /// Ends a terminal and returns once its process has been reaped and its slot is free.
    pub fn kill(&self, pty_id: &str, project_id: Option<&str>) -> Result<bool, M1Error> {
        match self.with(pty_id, project_id, |e| _ = e.stop.send(())) {
            Err(e) if e.code() == ErrorCode::NotFound => return Ok(false),
            other => other?,
        }
        if self.wait_until(|t| !t.live.contains_key(pty_id)) {
            return Ok(true);
        }
        Err(M1Error::new(ErrorCode::ProcessUnconfirmed, format!("the shell of {pty_id} did not end in time")))
    }

    /// Ends every terminal of a project, e.g. because the project is removed.
    pub fn kill_project(&self, project_id: &str) {
        let of = |t: &Table| -> Vec<String> {
            t.live
                .values()
                .filter(|e| e.info.project_id.as_deref() == Some(project_id))
                .map(|e| e.info.pty_id.clone())
                .collect()
        };
        let ids = of(&self.shared.table());
        for id in ids {
            let _ = self.kill(&id, Some(project_id));
        }
    }

    pub fn list(&self) -> Vec<PtySessionInfo> {
        let mut all: Vec<_> = self.shared.table().live.values().map(|e| e.info.clone()).collect();
        all.sort_by(|a, b| (a.pty_id.len(), &a.pty_id).cmp(&(b.pty_id.len(), &b.pty_id)));
        all
    }

    fn wait_until(&self, done: impl Fn(&Table) -> bool) -> bool {
        let deadline = Instant::now() + STOP;
        let mut table = self.shared.table();
        while !done(&table) {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            table = self.shared.left.wait_timeout(table, left).unwrap_or_else(|e| e.into_inner()).0;
        }
        true
    }

    /// Ends every terminal. None can be started afterwards.
    pub fn shutdown_all(&self) {
        {
            let mut table = self.shared.table();
            table.closed = true;
            for e in table.live.values() {
                let _ = e.stop.send(());
            }
        }
        self.wait_until(|t| t.live.is_empty() && t.starting == 0);
    }
}

impl Drop for PtyManager {
    fn drop(&mut self) {
        self.shutdown_all();
    }
}

fn default_shell() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(comspec) = std::env::var("COMSPEC")
            && !comspec.trim().is_empty()
        {
            return PathBuf::from(comspec);
        }
        PathBuf::from("powershell.exe")
    }
    #[cfg(unix)]
    {
        if let Ok(shell) = std::env::var("SHELL")
            && !shell.trim().is_empty()
            && Path::new(&shell).is_file()
        {
            return PathBuf::from(shell);
        }
        if Path::new("/bin/zsh").is_file() { PathBuf::from("/bin/zsh") } else { PathBuf::from("/bin/sh") }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn manager() -> (PtyManager, tokio::sync::broadcast::Receiver<crate::local_v1::LocalEvent>) {
        let bus = Arc::new(EventBus::new());
        let rx = bus.subscribe();
        (PtyManager::new(bus), rx)
    }

    fn sh(script: &str) -> CommandBuilder {
        let mut cmd = CommandBuilder::new("/bin/sh");
        cmd.args(["-c", script]);
        cmd
    }

    fn until(what: &str, mut ok: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !ok() {
            assert!(Instant::now() < deadline, "timed out: {what}");
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn text(a: &PtyAttachment) -> String {
        String::from_utf8_lossy(&B64.decode(&a.scrollback_b64).unwrap()).into_owned()
    }

    #[test]
    fn a_terminal_runs_commands_and_belongs_to_one_project() {
        let (mgr, mut rx) = manager();
        let tmp = tempfile::tempdir().unwrap();
        let info = mgr.spawn(Some("proj-a".into()), tmp.path(), 80, 24).unwrap();
        let (id, a) = (info.pty_id.as_str(), Some("proj-a"));
        assert_eq!((info.cols, info.rows), (80, 24));
        let resized = mgr.resize(id, a, 132, 40).unwrap();
        assert_eq!((resized.cols, resized.rows), (132, 40));

        // The echoed command line does not contain the joined word; only its output does.
        let cmd = B64.encode(b"printf '%s%s\\n' WOVRA_ PTY_OK\n");
        for wrong in [Some("proj-b"), None] {
            for refused in [
                mgr.write(id, wrong, &cmd).map(drop),
                mgr.resize(id, wrong, 80, 24).map(drop),
                mgr.attach(id, wrong).map(drop),
                mgr.kill(id, wrong).map(drop),
            ] {
                assert!(refused.unwrap_err().to_string().contains("ERR_PTY_PROJECT_MISMATCH"));
            }
        }
        mgr.write(id, a, &cmd).unwrap();
        until("output", || text(&mgr.attach(id, a).unwrap()).contains("WOVRA_PTY_OK"));

        // Events and scrollback describe the same bytes.
        let seen = mgr.attach(id, a).unwrap();
        assert!(mgr.kill(id, a).unwrap());
        let mut streamed = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            let v: serde_json::Value = serde_json::from_str(&ev.payload_json).unwrap();
            if ev.kind == "pty.output" {
                assert_eq!(
                    (&v["project_id"], v["offset"].as_u64()),
                    (&json!("proj-a"), Some(streamed.len() as u64))
                );
                streamed.extend(B64.decode(v["data_b64"].as_str().unwrap()).unwrap());
            }
        }
        assert_eq!(&streamed[..seen.end_offset as usize], B64.decode(&seen.scrollback_b64).unwrap());
        assert!(mgr.list().is_empty() && !mgr.kill(id, a).unwrap());
    }

    #[test]
    fn concurrent_starts_never_exceed_the_limit_and_failures_give_slots_back() {
        let (mgr, _rx) = manager();
        let tmp = tempfile::tempdir().unwrap();
        for _ in 0..2 * MAX_CONCURRENT_PTYS {
            assert!(
                mgr.spawn_command(None, tmp.path(), 80, 24, CommandBuilder::new("/no/such/shell")).is_err()
            );
        }
        let started = AtomicUsize::new(0);
        thread::scope(|s| {
            for _ in 0..3 * MAX_CONCURRENT_PTYS {
                s.spawn(|| {
                    if mgr.spawn_command(None, tmp.path(), 80, 24, sh("sleep 30")).is_ok() {
                        started.fetch_add(1, Ordering::SeqCst);
                    }
                });
            }
        });
        assert_eq!(started.load(Ordering::SeqCst), MAX_CONCURRENT_PTYS);
        assert_eq!(mgr.list().len(), MAX_CONCURRENT_PTYS);
        mgr.shutdown_all();
        assert!(mgr.list().is_empty());
        assert!(mgr.spawn(None, tmp.path(), 80, 24).is_err(), "nothing starts after the shutdown");
    }

    #[test]
    fn a_child_that_exits_on_its_own_is_reaped_and_frees_its_slot() {
        let (mgr, mut rx) = manager();
        let tmp = tempfile::tempdir().unwrap();
        for _ in 0..3 {
            for _ in 0..MAX_CONCURRENT_PTYS {
                mgr.spawn_command(Some("p".into()), tmp.path(), 80, 24, sh("echo bye; exit 7")).unwrap();
            }
            until("slots", || mgr.list().is_empty());
        }
        let mut exits = 0;
        until("exits", || {
            while let Ok(ev) = rx.try_recv() {
                let v: serde_json::Value = serde_json::from_str(&ev.payload_json).unwrap();
                if ev.kind == "pty.exit" {
                    assert_eq!((&v["exit_code"], &v["project_id"]), (&json!(7), &json!("p")));
                    exits += 1;
                }
            }
            exits == 3 * MAX_CONCURRENT_PTYS
        });
    }

    #[test]
    fn a_program_that_reads_nothing_blocks_neither_others_nor_its_own_end() {
        let (mgr, _rx) = manager();
        let tmp = tempfile::tempdir().unwrap();
        let deaf = mgr
            .spawn_command(None, tmp.path(), 80, 24, sh("stty raw -echo; echo ready; exec sleep 60"))
            .unwrap()
            .pty_id;
        until("ready", || text(&mgr.attach(&deaf, None).unwrap()).contains("ready"));
        let chunk = B64.encode(vec![b'x'; 64 * 1024]);
        let begun = Instant::now();
        let refused =
            (0..64).find_map(|_| mgr.write(&deaf, None, &chunk).err()).expect("the queue is bounded");
        assert!(refused.to_string().contains("ERR_PTY_BUSY"), "{refused}");

        let other =
            mgr.spawn_command(None, tmp.path(), 80, 24, sh("read x; echo got-$x; sleep 60")).unwrap().pty_id;
        mgr.write(&other, None, &B64.encode(b"it\n")).unwrap();
        until("the other terminal", || text(&mgr.attach(&other, None).unwrap()).contains("got-it"));
        assert!(mgr.kill(&deaf, None).unwrap() && mgr.kill(&other, None).unwrap());
        assert!(begun.elapsed() < Duration::from_secs(8), "{:?}", begun.elapsed());
    }
}
