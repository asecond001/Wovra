//! Reading files of other programs without leaving a trace in their directories.

use crate::document::DocumentReader;
use rusqlite::{Connection, OpenFlags};
use serde_json::Value;
use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Read},
    path::{Component, Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// What is read of one source at most. Whatever is larger is skipped as a whole and named in a
/// warning: half a conversation must not pass for all of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    /// One line of a log. A longer one is no message any more.
    pub line_bytes: u64,
    /// One log, which is one conversation.
    pub log_bytes: u64,
    /// One exported file.
    pub export_bytes: u64,
    /// The copy of a database that is in use, with its write-ahead log.
    pub copy_bytes: u64,
    /// The rows of one conversation in a database.
    pub rows_bytes: u64,
    /// One entry in a list of conversations or projects, and how many entries there may be.
    pub row_bytes: u64,
    pub list_rows: u64,
    /// The snapshot and all updates of one document together.
    pub document_bytes: u64,
    pub document_updates: u64,
    /// Operations in the history of a document. A small file can stand for very many.
    pub document_ops: u64,
    /// Values in a document once it is unpacked, and the size of their text.
    pub document_values: u64,
    pub document_text: u64,
    /// What a document may take to be unpacked: memory, and milliseconds.
    pub document_memory: u64,
    pub document_ms: u64,
}

impl Default for Limits {
    fn default() -> Self {
        const MB: u64 = 1024 * 1024;
        Self {
            line_bytes: 64 * MB,
            log_bytes: 256 * MB,
            export_bytes: 256 * MB,
            copy_bytes: 4096 * MB,
            rows_bytes: 256 * MB,
            row_bytes: MB,
            list_rows: 100_000,
            document_bytes: 128 * MB,
            document_updates: 50_000,
            document_ops: 20_000_000,
            document_values: 2_000_000,
            document_text: 128 * MB,
            document_memory: 1024 * MB,
            document_ms: 60_000,
        }
    }
}

/// Whether a file is likely to hold credentials. Those are not opened, whoever asks.
pub fn is_private_file(path: &Path) -> bool {
    if path.is_dir() {
        return false;
    }
    let name = path.file_name().unwrap_or_default().to_string_lossy().to_ascii_lowercase();
    let stem = name.split('.').find(|p| !p.is_empty()).unwrap_or_default();
    ["credential", "secret", "keychain", "cookie", "password", "oauth", "login data", "token"]
        .iter()
        .any(|w| name.contains(w))
        || stem == "auth"
        || stem.ends_with("-auth")
        || stem == "env"
        || [".pem", ".key", ".p12", ".pfx", ".keychain-db"].iter().any(|e| name.ends_with(e))
}

/// Whether an ID of a source can be the name of one file or directory, and nothing else.
pub fn is_plain_name(id: &str) -> bool {
    !id.is_empty()
        && id != "."
        && id != ".."
        && !id.contains(|c: char| matches!(c, '/' | '\\' | ':') || c.is_control())
}

/// The kinds of files that are read. Nothing else is ever opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Log,
    Json,
    Database,
    /// The write-ahead log beside a database.
    Wal,
}

impl Kind {
    fn fits(self, name: &str) -> bool {
        match self {
            Self::Log => name.ends_with(".jsonl"),
            Self::Json => name.ends_with(".json"),
            Self::Database => is_database(name),
            Self::Wal => name.strip_suffix("-wal").is_some_and(is_database),
        }
    }
}

fn refused(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, why)
}

/// The directory of a source. Every file of it is found and opened through here: inside that
/// directory, without following a link, a regular file, and of a kind that is read.
#[derive(Debug, Clone)]
pub struct Root {
    dir: PathBuf,
    pub limits: Limits,
    /// What unpacks documents.
    pub reader: Option<DocumentReader>,
}

impl Root {
    /// `path` is the directory, or the one file that was chosen. It has no links in it itself.
    pub fn new(path: &Path, limits: &Limits) -> Self {
        let dir = if path.is_dir() { path } else { path.parent().unwrap_or(path) };
        Self { dir: dir.to_owned(), limits: limits.clone(), reader: None }
    }

    /// The same limits for another directory.
    pub fn at(&self, dir: &Path) -> Self {
        Self { dir: dir.to_owned(), ..self.clone() }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Looks at `path` step by step. `NotFound` if it does not exist.
    fn look(&self, path: &Path) -> io::Result<fs::Metadata> {
        let inside = path.strip_prefix(&self.dir).map_err(|_| refused("it is outside of the source"))?;
        let mut at = self.dir.clone();
        let mut found = fs::symlink_metadata(&at)?;
        for part in inside.components() {
            let Component::Normal(name) = part else {
                return Err(refused("it is outside of the source"));
            };
            at.push(name);
            found = fs::symlink_metadata(&at)?;
            if found.file_type().is_symlink() {
                return Err(refused("it is a link, and links are not followed"));
            }
        }
        Ok(found)
    }

    /// Whether there is something at `path`, even if it is refused later.
    pub fn has(&self, path: &Path) -> bool {
        !matches!(self.look(path), Err(e) if e.kind() == io::ErrorKind::NotFound
            || e.kind() == io::ErrorKind::NotADirectory)
    }

    pub fn is_dir(&self, path: &Path) -> bool {
        self.look(path).is_ok_and(|m| m.is_dir())
    }

    /// Checks a file without opening it.
    fn check(&self, path: &Path, kind: Kind) -> io::Result<fs::Metadata> {
        if is_private_file(path) {
            return Err(refused("it may hold credentials"));
        }
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        if !kind.fits(&name) {
            return Err(refused("it is no kind of file that is read"));
        }
        let found = self.look(path)?;
        if !found.is_file() {
            return Err(refused("it is no regular file"));
        }
        Ok(found)
    }

    fn open(&self, path: &Path, kind: Kind) -> io::Result<File> {
        let before = self.check(path, kind)?;
        let file = File::open(path)?;
        // What was opened has to be what was looked at, and still be there.
        let (opened, after) = (file.metadata()?, self.check(path, kind)?);
        if !same_file(&before, &opened) || !same_file(&opened, &after) {
            return Err(refused("it was replaced while it was opened"));
        }
        Ok(file)
    }

    /// Calls `each` with the number and the text of every line. `None` for one that is too long.
    /// A log that is too large as a whole is an error.
    pub fn lines(&self, path: &Path, mut each: impl FnMut(usize, Option<&str>)) -> io::Result<()> {
        let too_large = || io::Error::other("it is too large and is skipped");
        let file = self.open(path, Kind::Log)?;
        if file.metadata()?.len() > self.limits.log_bytes {
            return Err(too_large());
        }
        let max = self.limits.line_bytes;
        // It may grow while it is read.
        let mut reader = BufReader::with_capacity(256 * 1024, file.take(self.limits.log_bytes + 1));
        let (mut buf, mut total) = (Vec::new(), 0);
        for number in 1.. {
            buf.clear();
            let n = (&mut reader).take(max).read_until(b'\n', &mut buf)?;
            total += n as u64;
            if n == 0 {
                break;
            }
            if buf.len() as u64 == max && buf.last() != Some(&b'\n') {
                // The rest of it, in pieces.
                loop {
                    buf.clear();
                    let n = (&mut reader).take(max).read_until(b'\n', &mut buf)?;
                    total += n as u64;
                    if n == 0 || buf.last() == Some(&b'\n') {
                        break;
                    }
                }
                each(number, None);
            } else {
                let text = String::from_utf8_lossy(&buf);
                if !text.trim().is_empty() {
                    each(number, Some(text.trim()));
                }
            }
            if total > self.limits.log_bytes {
                return Err(too_large());
            }
        }
        Ok(())
    }

    pub fn json(&self, path: &Path) -> io::Result<Value> {
        let mut raw = Vec::new();
        let max = self.limits.export_bytes;
        self.open(path, Kind::Json)?.take(max + 1).read_to_end(&mut raw)?;
        if raw.len() as u64 > max {
            return Err(io::Error::other("it is too large"));
        }
        serde_json::from_slice(&raw).map_err(|e| {
            // Never says what is in the file.
            io::Error::other(format!("no valid JSON at line {}", e.line()))
        })
    }

    /// Files under `dir` that `wanted` accepts, in order of their names. Links are not followed.
    pub fn files(&self, dir: &Path, depth: usize, wanted: &dyn Fn(&str) -> bool) -> Vec<PathBuf> {
        let mut out = Vec::new();
        if self.is_dir(dir) {
            collect(dir, depth, wanted, &mut out);
        }
        out
    }

    /// Directories directly in `dir`, in order of their names.
    pub fn dirs(&self, dir: &Path) -> Vec<PathBuf> {
        if !self.is_dir(dir) {
            return vec![];
        }
        let entries = fs::read_dir(dir).into_iter().flatten().flatten();
        let mut out: Vec<_> =
            entries.filter(|e| e.file_type().is_ok_and(|t| t.is_dir())).map(|e| e.path()).collect();
        out.sort();
        out
    }

    /// When a file was changed, in milliseconds.
    pub fn modified_ms(&self, path: &Path) -> u64 {
        let time = self.look(path).and_then(|m| m.modified()).ok();
        time.and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_millis() as u64)
    }

    /// Opens a database without touching its directory. SQLite creates `-shm` and `-wal` files
    /// even for a reader, unless it is told that the file cannot change. That is only true
    /// without a write-ahead log; with one, both are copied and the copy is read.
    pub fn database(&self, path: &Path) -> Result<Database, String> {
        self.database_with(path, &env::temp_dir())
    }

    fn database_with(&self, path: &Path, copies: &Path) -> Result<Database, String> {
        let text = |e: io::Error| e.to_string();
        let mut head = [0; 16];
        let mut file = self.open(path, Kind::Database).map_err(text)?;
        if file.read_exact(&mut head).is_err() || &head != b"SQLite format 3\0" {
            return Err("it is no SQLite database".into());
        }
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        let sql = |e: rusqlite::Error| e.to_string();
        // The files beside it may be missing, but not be something else.
        let len = |suffix: &str| match self.look(&beside(path, suffix)) {
            Ok(m) if m.is_file() => Ok(m.len()),
            Ok(_) => Err(format!("its {suffix} file is no regular file")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(0),
            Err(e) => Err(format!("its {suffix} file: {e}")),
        };
        if len("-journal")? > 0 {
            return Err("a change to it is not finished; close the program and try again".into());
        }
        if len("-wal")? == 0 {
            let conn = Connection::open_with_flags(immutable_uri(path)?, flags).map_err(sql)?;
            // SQLite opened a name. That has to be the file that was checked, and still is there.
            let opened = conn.path().map(Path::new).unwrap_or(path);
            let checked = file.metadata().map_err(text)?;
            let same = |m: io::Result<fs::Metadata>| m.is_ok_and(|m| same_file(&m, &checked));
            if !same(fs::symlink_metadata(opened)) || !same(self.check(path, Kind::Database)) {
                return Err("it was replaced while it was opened".into());
            }
            return Ok(Database { conn, limits: self.limits.clone(), _copy: None });
        }
        for _ in 0..4 {
            let before = self.stamp(path);
            let (dir, copy) = self.private_copy(path, copies).map_err(text)?;
            if self.stamp(path) == before {
                let conn = Connection::open_with_flags(&copy, flags).map_err(sql)?;
                return Ok(Database { conn, limits: self.limits.clone(), _copy: Some(dir) });
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Err("it keeps changing; close the program and try again".into())
    }

    fn stamp(&self, path: &Path) -> Stamp {
        [path.to_owned(), beside(path, "-wal")].map(|p| {
            let m = self.look(&p).ok()?;
            Some((m.len(), m.modified().ok()?))
        })
    }

    /// Copies a database and its log to a new directory in `copies` that only this user can look
    /// into. It goes with what is returned, or at once if something fails.
    fn private_copy(&self, path: &Path, copies: &Path) -> io::Result<(tempfile::TempDir, PathBuf)> {
        let mut builder = tempfile::Builder::new();
        builder.prefix("wovra-import");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(fs::Permissions::from_mode(0o700));
        }
        // SQLite refuses a name with links in it here.
        let dir = builder.tempdir_in(fs::canonicalize(copies)?)?;
        let copy = dir.path().join("copy.db");
        let mut left = self.limits.copy_bytes;
        for (from, to, kind) in [
            (path.to_owned(), copy.clone(), Kind::Database),
            (beside(path, "-wal"), beside(&copy, "-wal"), Kind::Wal),
        ] {
            let from = match self.open(&from, kind) {
                Err(e) if kind == Kind::Wal && e.kind() == io::ErrorKind::NotFound => continue,
                other => other?,
            };
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            let mut to = options.open(to)?;
            let n = io::copy(&mut from.take(left + 1), &mut to)?;
            if n > left {
                return Err(io::Error::other(
                    "it is too large to be copied; close the program and try again",
                ));
            }
            left -= n;
        }
        Ok((dir, copy))
    }
}

#[cfg(unix)]
fn same_file(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    (a.dev(), a.ino()) == (b.dev(), b.ino())
}

#[cfg(not(unix))]
fn same_file(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    a.file_type() == b.file_type() && a.created().ok() == b.created().ok()
}

fn collect(dir: &Path, depth: usize, wanted: &dyn Fn(&str) -> bool, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    let mut entries: Vec<_> = entries.flatten().collect();
    entries.sort_by_key(fs::DirEntry::file_name);
    for e in entries {
        let Ok(kind) = e.file_type() else { continue };
        if kind.is_dir() && depth > 0 {
            collect(&e.path(), depth - 1, wanted, out);
        } else if kind.is_file() && wanted(&e.file_name().to_string_lossy()) && !is_private_file(&e.path()) {
            out.push(e.path());
        }
    }
}

pub fn is_database(name: &str) -> bool {
    [".db", ".sqlite", ".sqlite3"].iter().any(|e| name.ends_with(e))
}

/// A database of another program, opened read-only.
pub struct Database {
    pub conn: Connection,
    pub limits: Limits,
    /// The copy that is read, if there is one. Removed with it.
    _copy: Option<tempfile::TempDir>,
}

fn beside(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    s.into()
}

type Stamp = [Option<(u64, SystemTime)>; 2];

/// The name of a file for SQLite. A backslash separates directories on Windows only; elsewhere
/// it is a character like any other, and a name need not even be text.
fn immutable_uri(path: &Path) -> Result<String, String> {
    #[cfg(unix)]
    let name = std::os::unix::ffi::OsStrExt::as_bytes(path.as_os_str()).to_vec();
    #[cfg(not(unix))]
    let name = {
        let text = path.to_str().ok_or("its name is not valid Unicode")?.replace('\\', "/");
        format!("/{}", text.trim_start_matches("//?/")).into_bytes()
    };
    let mut uri = String::from("file:");
    // Two of them would begin the name of a host.
    if name.starts_with(b"//") {
        uri.push_str("//");
    }
    for b in name {
        match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'/' | b'.' | b'-' | b'_' | b':' => uri.push(b as char),
            _ => uri.push_str(&format!("%{b:02X}")),
        }
    }
    Ok(uri + "?immutable=1")
}

/// When something was, in milliseconds: from seconds, milliseconds, microseconds or ISO 8601.
pub fn time_ms(v: &Value) -> Option<u64> {
    let number = |n: f64| {
        let ms = if n < 1e11 {
            n * 1000.0
        } else if n < 1e14 {
            n
        } else {
            n / 1000.0
        };
        (n > 0.0 && n.is_finite()).then_some(ms as u64)
    };
    match v {
        Value::Number(n) => number(n.as_f64()?),
        Value::String(s) => match s.trim().parse::<f64>() {
            Ok(n) => number(n),
            Err(_) => iso_ms(s.trim()),
        },
        _ => None,
    }
}

fn iso_ms(s: &str) -> Option<u64> {
    let digits = |range: std::ops::Range<usize>| -> Option<i64> {
        let part = s.get(range)?;
        part.bytes().all(|b| b.is_ascii_digit()).then(|| part.parse().ok())?
    };
    let (y, m, d) = (digits(0..4)?, digits(5..7)?, digits(8..10)?);
    let (h, min, sec) = (digits(11..13)?, digits(14..16)?, digits(17..19)?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let rest = &s[19..];
    let fraction: String = rest
        .strip_prefix('.')
        .map(|r| r.chars().take_while(char::is_ascii_digit).collect())
        .unwrap_or_default();
    let ms: i64 = format!("{fraction:0<3}").get(..3)?.parse().ok()?;
    let zone = rest.trim_start_matches(|c: char| c == '.' || c.is_ascii_digit());
    let offset = match zone.as_bytes().first() {
        Some(sign @ (b'+' | b'-')) => {
            let z: String = zone[1..].chars().filter(char::is_ascii_digit).collect();
            let minutes =
                z.get(..2)?.parse::<i64>().ok()? * 60 + z.get(2..4).unwrap_or("0").parse::<i64>().ok()?;
            if *sign == b'+' { minutes } else { -minutes }
        }
        _ => 0,
    };
    // Days since 1970, counted in years that begin in March.
    let y = if m <= 2 { y - 1 } else { y };
    let day_of_year = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    let days = 365 * y + y.div_euclid(4) - y.div_euclid(100) + y.div_euclid(400) + day_of_year - 719_468;
    u64::try_from((((days * 24 + h) * 60 + min - offset) * 60 + sec) * 1000 + ms).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn times_are_read_in_every_usual_form() {
        for (v, ms) in [
            (json!("2026-12-30T05:09:01.250Z"), 1_798_607_341_250),
            (json!("2026-12-30T06:09:01+01:00"), 1_798_607_341_000),
            (json!("2026-12-30 05:09:01"), 1_798_607_341_000),
            (json!("2024-02-29T00:00:00Z"), 1_709_164_800_000),
            (json!(1_798_607_341), 1_798_607_341_000),
            (json!(1_798_607_341_250_u64), 1_798_607_341_250),
            (json!("1798607341"), 1_798_607_341_000),
        ] {
            assert_eq!(time_ms(&v), Some(ms), "{v}");
        }
        for v in [
            json!("yesterday"),
            json!(null),
            json!(0),
            json!("2026-13-01T00:00:00Z"),
            json!("二〇二六年十二月三十日"),
        ] {
            assert_eq!(time_ms(&v), None, "{v}");
        }
    }

    #[test]
    fn files_with_credentials_are_known_by_name() {
        for name in [
            "auth.json",
            ".credentials.json",
            "Cookies",
            "native-provider-auth.json",
            "id.pem",
            ".env",
            "token.json",
        ] {
            assert!(is_private_file(Path::new(name)), "{name}");
            let root = Root::new(Path::new("."), &Limits::default());
            assert!(root.json(Path::new(name)).unwrap_err().to_string().contains("credentials"));
        }
        for name in ["history.jsonl", "cindy-local.db", "repo.sqlite3", "authors.jsonl", "export.json"] {
            assert!(!is_private_file(Path::new(name)), "{name}");
        }
    }

    fn world() -> (tempfile::TempDir, Root) {
        let tmp = tempfile::tempdir().unwrap();
        let dir = fs::canonicalize(tmp.path()).unwrap().join("source");
        fs::create_dir(&dir).unwrap();
        (tmp, Root::new(&dir, &Limits::default()))
    }

    #[cfg(unix)]
    #[test]
    fn only_regular_files_inside_the_source_are_opened() {
        use std::os::unix::{fs::symlink, net::UnixListener};
        let (_tmp, root) = world();
        let dir = root.dir().to_owned();
        let outside = dir.parent().unwrap().join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("a.jsonl"), "{}\n").unwrap();
        fs::write(outside.join("a.json"), "{}").unwrap();
        drop(Connection::open(outside.join("a.db")).unwrap().execute_batch("CREATE TABLE t (x)"));
        symlink(&outside, dir.join("dir")).unwrap();
        for name in ["a.jsonl", "a.json", "a.db"] {
            symlink(outside.join(name), dir.join(name)).unwrap();
        }
        fs::create_dir(dir.join("d.json")).unwrap();
        let _socket = UnixListener::bind(dir.join("s.json")).unwrap();
        fs::write(dir.join("notes.txt"), "{}").unwrap();
        fs::write(dir.join("ok.json"), "{}").unwrap();

        assert!(root.json(&dir.join("ok.json")).is_ok());
        for name in ["a.json", "dir/a.json", "../outside/a.json", "d.json", "s.json", "notes.txt"] {
            let e = root.json(&dir.join(name)).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{name}: {e}");
        }
        assert!(root.json(&outside.join("a.json")).is_err());
        for name in ["a.jsonl", "dir/a.jsonl"] {
            assert!(root.lines(&dir.join(name), |_, _| panic!("read")).is_err());
        }
        assert!(root.database(&dir.join("a.db")).is_err() && root.database(&dir.join("dir/a.db")).is_err());
        assert!(
            root.files(&dir.join("dir"), 3, &|_| true).is_empty() && root.dirs(&dir.join("dir")).is_empty()
        );
        assert_eq!(root.files(&dir, 3, &|n| n.ends_with(".json")), [dir.join("ok.json")]);

        // The files beside a database are part of it.
        for suffix in ["-wal", "-journal"] {
            fs::copy(outside.join("a.db"), dir.join("b.db")).unwrap();
            assert!(root.database(&dir.join("b.db")).is_ok());
            fs::write(outside.join("log"), "x").unwrap();
            symlink(outside.join("log"), dir.join(format!("b.db{suffix}"))).unwrap();
            let e = root.database(&dir.join("b.db")).err().unwrap();
            assert!(e.contains("link"), "{e}");
            fs::remove_file(dir.join(format!("b.db{suffix}"))).unwrap();
        }
        fs::write(dir.join("c.db"), "no database at all").unwrap();
        assert!(root.database(&dir.join("c.db")).err().unwrap().contains("no SQLite"));
    }

    #[cfg(unix)]
    #[test]
    fn a_backslash_in_a_name_is_no_directory() {
        let (_tmp, root) = world();
        // Two that are the same if one takes it for a separator.
        for (n, dir) in ["a\\b", "a/b", "100% ?x=1#\\", "ä \u{1F600}"].iter().enumerate() {
            let dir = root.dir().join(dir);
            fs::create_dir_all(&dir).unwrap();
            for (name, journal) in [("x\\y.db", "DELETE"), ("wal\\.db", "WAL")] {
                let running = Connection::open(dir.join(name)).unwrap();
                running
                    .execute_batch(&format!(
                        "PRAGMA journal_mode = {journal}; CREATE TABLE t (x); INSERT INTO t VALUES ({n});"
                    ))
                    .unwrap();
                let db = root.database(&dir.join(name)).unwrap();
                let got: isize = db.conn.query_row("SELECT x FROM t", [], |r| r.get(0)).unwrap();
                assert_eq!(got, n as isize, "{}", dir.join(name).display());
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_copy_of_a_database_is_private_and_goes_again() {
        use std::os::unix::fs::PermissionsExt;
        let (_tmp, mut root) = world();
        let db = root.dir().join("x.db");
        let running = Connection::open(&db).unwrap();
        running
            .execute_batch("PRAGMA journal_mode = WAL; CREATE TABLE t (x); INSERT INTO t VALUES (7);")
            .unwrap();
        // Everybody may read the original.
        for suffix in ["", "-wal", "-shm"] {
            fs::set_permissions(beside(&db, suffix), fs::Permissions::from_mode(0o666)).unwrap();
        }
        let copies = root.dir().parent().unwrap().join("copies");
        fs::create_dir(&copies).unwrap();
        let entries = || fs::read_dir(&copies).unwrap().flatten().map(|e| e.path()).collect::<Vec<_>>();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;

        let open = root.database_with(&db, &copies).unwrap();
        assert_eq!(open.conn.query_row("SELECT x FROM t", [], |r| r.get::<_, i64>(0)).unwrap(), 7);
        let [dir] = entries().try_into().unwrap();
        assert_eq!(mode(&dir), 0o700);
        let files: Vec<_> = fs::read_dir(&dir).unwrap().flatten().map(|e| e.path()).collect();
        assert!(files.len() >= 2, "{files:?}");
        for f in files {
            assert_eq!(mode(&f), 0o600, "{}", f.display());
        }
        drop(open);
        assert!(entries().is_empty());

        // Too large: also what was copied until then is gone.
        root.limits.copy_bytes = fs::metadata(&db).unwrap().len() + 1;
        assert!(root.database_with(&db, &copies).err().unwrap().contains("too large"));
        assert!(entries().is_empty());
        root.limits = Limits::default();
        fs::write(beside(&db, "-wal"), "damaged").unwrap();
        drop(root.database_with(&db, &copies));
        assert!(entries().is_empty());
    }

    #[test]
    fn a_log_that_is_too_large_is_an_error_and_a_long_line_is_not() {
        let (_tmp, mut root) = world();
        let file = root.dir().join("a.jsonl");
        fs::write(&file, format!("one\n{}\ntwo\n", "x".repeat(50))).unwrap();
        root.limits.line_bytes = 16;
        let mut seen = vec![];
        root.lines(&file, |n, l| seen.push((n, l.map(str::to_owned)))).unwrap();
        assert_eq!(seen, [(1, Some("one".into())), (2, None), (3, Some("two".into()))]);
        root.limits.log_bytes = 40;
        assert!(root.lines(&file, |_, _| {}).unwrap_err().to_string().contains("too large"));
    }
}
