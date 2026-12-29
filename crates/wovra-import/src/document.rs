//! Unpacks Loro documents in a process of its own.
//!
//! A small document can stand for a very large one, and the library has no limit for what it
//! unpacks. So this is done where nothing else is lost with it: a second process with a limited
//! memory, which is ended when it takes too long. It gets the document through its standard input
//! and answers on its standard output. It opens no file.

use crate::source::Limits;
use loro::{LoroDoc, LoroValue};
use serde_json::{Value, json};
use std::{
    env,
    io::{self, BufRead, BufReader, BufWriter, Read, Write},
    path::PathBuf,
    process::{Command, ExitCode, Stdio},
    sync::mpsc,
    thread,
    time::Duration,
};

/// The allocator of a program that calls [`serve_document`], to begin with
/// `LimitedAllocator::new(System, usize::MAX)`.
pub type LimitedAllocator = cap::Cap<std::alloc::System>;

/// The argument that makes `wovrad` such a process.
pub const READ_DOCUMENT: &str = "--read-lody-document";

const DAMAGED: &str = "its document is damaged";

/// A program that calls [`serve_document`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentReader {
    pub program: PathBuf,
    pub args: Vec<String>,
}

impl DocumentReader {
    /// `wovrad`, if that is what is running or if it is beside it.
    pub fn of_this_program() -> Option<Self> {
        let this = env::current_exe().ok()?;
        let is_daemon = this.file_stem().is_some_and(|s| s.to_string_lossy().starts_with("wovrad"));
        let program =
            if is_daemon { this } else { this.with_file_name(format!("wovrad{}", env::consts::EXE_SUFFIX)) };
        program.is_file().then(|| Self { program, args: vec![READ_DOCUMENT.into()] })
    }

    /// Unpacks the document `write` writes the parts of: all of it, or nothing.
    pub fn read(
        &self,
        limits: &Limits,
        write: impl FnOnce(&mut Parts<'_>) -> Result<(), String>,
    ) -> Result<Value, String> {
        let mut child = Command::new(&self.program)
            .args(&self.args)
            // It needs nothing of what is in there.
            .env_clear()
            .envs(env::var_os("SystemRoot").map(|v| ("SystemRoot", v)))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("its document cannot be unpacked: {e}"))?;
        let (input, output) = (child.stdin.take(), child.stdout.take());
        let (Some(input), Some(output)) = (input, output) else { return Err("no connection".into()) };
        let (done, ended) = mpsc::channel::<()>();
        let time = Duration::from_millis(limits.document_ms);
        // Whatever happens, the process does not outlive this call.
        let watch = thread::spawn(move || {
            let late = ended.recv_timeout(time) == Err(mpsc::RecvTimeoutError::Timeout);
            let _ = child.kill();
            let _ = child.wait();
            late
        });

        let mut input = BufWriter::new(input);
        let about = json!({
            "updates": limits.document_updates, "ops": limits.document_ops, "bytes": limits.document_bytes,
            "values": limits.document_values, "text": limits.document_text, "memory": limits.document_memory,
        });
        // It may have said no before it has read everything. Then there is an answer.
        let _ = writeln!(input, "{about}");
        let written = write(&mut Parts(&mut input));
        let _ = input.flush();
        drop(input);
        // Text in JSON takes six bytes for one at most, and a value few more.
        let max = limits.document_text.saturating_mul(6).saturating_add(limits.document_values * 32);
        let mut answer = Vec::new();
        let read = match &written {
            Ok(()) => output.take(max + 1).read_to_end(&mut answer),
            Err(_) => Ok(0),
        };
        drop(done);
        let late = watch.join().unwrap_or(true);
        written?;
        if late {
            return Err("its document takes too long to be unpacked".into());
        }
        let too_large = || "its document needs too much memory or is damaged".to_owned();
        read.map_err(|_| too_large())?;
        match answer.split_first() {
            Some((b'V', v)) if (v.len() as u64) < max => {
                serde_json::from_slice(v).map_err(|_| DAMAGED.to_owned())
            }
            Some((b'E', why)) => Err(String::from_utf8_lossy(why).into_owned()),
            _ => Err(too_large()),
        }
    }
}

/// The way to the other process.
pub struct Parts<'a>(&'a mut dyn Write);

impl Parts<'_> {
    pub fn add(&mut self, part: &[u8]) {
        let _ = self.0.write_all(&(part.len() as u64).to_le_bytes()).and_then(|()| self.0.write_all(part));
    }
}

/// Unpacks one document from the standard input and is done. Too much memory ends the process.
pub fn serve_document(memory: &LimitedAllocator) -> ExitCode {
    let answer = unpack(&mut BufReader::new(io::stdin().lock()), memory);
    let mut out = BufWriter::new(io::stdout().lock());
    let written = match answer {
        Ok(v) => out.write_all(b"V").and_then(|()| Ok(serde_json::to_writer(&mut out, &v)?)),
        Err(why) => write!(out, "E{why}"),
    };
    if written.and_then(|()| out.flush()).is_ok() { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}

fn unpack(input: &mut impl BufRead, memory: &LimitedAllocator) -> Result<LoroValue, String> {
    let damaged = |_| DAMAGED.to_owned();
    let mut about = String::new();
    input.take(4_096).read_line(&mut about).map_err(|e| e.to_string())?;
    let about: Value = serde_json::from_str(&about).map_err(|e| e.to_string())?;
    let limit = |name: &str| about[name].as_u64().ok_or_else(|| format!("no limit for {name}"));
    let limited = memory.set_limit(usize::try_from(limit("memory")?).unwrap_or(usize::MAX));
    limited.map_err(|()| "its document needs too much memory")?;

    // The snapshot and every change of it, as long as they are within what is allowed.
    let mut parts: Vec<Vec<u8>> = vec![];
    let (mut bytes, mut updates, mut ops) = (limit("bytes")?, limit("updates")?, limit("ops")?);
    let mut len = [0; 8];
    while input.read_exact(&mut len).is_ok() {
        let too_large = || "its document is too large".to_owned();
        let len = u64::from_le_bytes(len);
        bytes = bytes.checked_sub(len).ok_or_else(too_large)?;
        updates = updates.checked_sub(1).ok_or_else(too_large)?;
        let mut part = vec![0; usize::try_from(len).map_err(|_| too_large())?];
        input.read_exact(&mut part).map_err(|e| e.to_string())?;
        // What it says it contains is known before it is unpacked.
        let about = LoroDoc::decode_import_blob_meta(&part, true).map_err(|_| DAMAGED)?;
        for (peer, end) in about.partial_end_vv.iter() {
            let start = about.partial_start_vv.get(peer).copied().unwrap_or(0);
            let new = u64::try_from(i64::from(*end) - i64::from(start)).unwrap_or(0);
            ops = ops.checked_sub(new).ok_or("the history of its document is too long")?;
        }
        parts.push(part);
    }
    let doc = LoroDoc::new();
    let status = doc.import_batch(&parts).map_err(|_| DAMAGED)?;
    drop(parts);
    if status.pending.is_some() {
        return Err("some changes of its document are missing".into());
    }
    let v = doc.get_deep_value();
    if !fits(&v, &mut (limit("values")?, limit("text")?), 0) {
        return Err("its document is too large".into());
    }
    // Numbers that JSON does not have, for example.
    serde_json::to_writer(io::sink(), &v).map_err(|e| e.to_string()).map_err(damaged)?;
    Ok(v)
}

/// Whether a value has no more values and text than are left, and is not nested without end.
fn fits(v: &LoroValue, left: &mut (u64, u64), depth: usize) -> bool {
    let mut take = |values: u64, text: usize| {
        let after = (left.0.checked_sub(values), left.1.checked_sub(text as u64));
        let (Some(values), Some(text)) = after else { return false };
        *left = (values, text);
        true
    };
    if depth > 100 {
        return false;
    }
    match v {
        LoroValue::String(s) => take(1, s.len()),
        LoroValue::Binary(b) => take(1, b.len()),
        LoroValue::List(l) => take(1, 0) && l.iter().all(|v| fits(v, left, depth + 1)),
        LoroValue::Map(m) => {
            take(1, 0) && m.keys().all(|k| take(0, k.len())) && m.values().all(|v| fits(v, left, depth + 1))
        }
        _ => take(1, 0),
    }
}
