//! Reading files of other programs without leaving a trace in their directories.

use rusqlite::{Connection, OpenFlags};
use serde_json::Value;
use std::{
    fs::{self, File},
    io::{self, BufRead, BufReader, Read},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// A longer line is no message any more.
const MAX_LINE: u64 = 64 * 1024 * 1024;
const MAX_JSON: u64 = 256 * 1024 * 1024;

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

fn open(path: &Path) -> io::Result<File> {
    if is_private_file(path) {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "it may hold credentials"));
    }
    File::open(path)
}

/// Calls `each` with the number and the text of every line. `None` for one that is too long.
pub fn lines(path: &Path, mut each: impl FnMut(usize, Option<&str>)) -> io::Result<()> {
    let mut reader = BufReader::with_capacity(256 * 1024, open(path)?);
    let mut buf = Vec::new();
    for number in 1.. {
        buf.clear();
        if (&mut reader).take(MAX_LINE).read_until(b'\n', &mut buf)? == 0 {
            break;
        }
        if buf.len() as u64 == MAX_LINE && buf.last() != Some(&b'\n') {
            // The rest of it, in pieces.
            loop {
                buf.clear();
                let n = (&mut reader).take(MAX_LINE).read_until(b'\n', &mut buf)?;
                if n == 0 || buf.last() == Some(&b'\n') {
                    break;
                }
            }
            each(number, None);
            continue;
        }
        let text = String::from_utf8_lossy(&buf);
        if !text.trim().is_empty() {
            each(number, Some(text.trim()));
        }
    }
    Ok(())
}

pub fn json(path: &Path) -> io::Result<Value> {
    let mut raw = Vec::new();
    open(path)?.take(MAX_JSON + 1).read_to_end(&mut raw)?;
    if raw.len() as u64 > MAX_JSON {
        return Err(io::Error::other("it is too large"));
    }
    serde_json::from_slice(&raw).map_err(|e| {
        // Never says what is in the file.
        io::Error::other(format!("no valid JSON at line {}", e.line()))
    })
}

/// Files under `dir` that `wanted` accepts, in order of their names. Links are not followed.
pub fn files(dir: &Path, depth: usize, wanted: &dyn Fn(&str) -> bool) -> Vec<PathBuf> {
    let mut out = Vec::new();
    collect(dir, depth, wanted, &mut out);
    out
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

/// Directories directly in `dir`, in order of their names.
pub fn dirs(dir: &Path) -> Vec<PathBuf> {
    let entries = fs::read_dir(dir).into_iter().flatten().flatten();
    let mut out: Vec<_> =
        entries.filter(|e| e.file_type().is_ok_and(|t| t.is_dir())).map(|e| e.path()).collect();
    out.sort();
    out
}

pub fn is_database(name: &str) -> bool {
    [".db", ".sqlite", ".sqlite3"].iter().any(|e| name.ends_with(e))
}

/// A database of another program, opened read-only.
pub struct Database {
    pub conn: Connection,
    /// The copy that is read, if there is one. Removed with it.
    _copy: Option<tempfile::TempDir>,
}

fn beside(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    s.into()
}

type Stamp = [Option<(u64, SystemTime)>; 2];

fn stamp(path: &Path) -> Stamp {
    [path.to_owned(), beside(path, "-wal")].map(|p| {
        let m = fs::metadata(p).ok()?;
        Some((m.len(), m.modified().ok()?))
    })
}

/// Opens a database without touching its directory. SQLite creates `-shm` and `-wal` files even
/// for a reader, unless it is told that the file cannot change. That is only true without a
/// write-ahead log; with one, both are copied and the copy is read.
pub fn database(path: &Path) -> Result<Database, String> {
    if is_private_file(path) {
        return Err("it may hold credentials".into());
    }
    let flags =
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let sql = |e: rusqlite::Error| e.to_string();
    let len = |suffix: &str| fs::metadata(beside(path, suffix)).map_or(0, |m| m.len());
    if len("-journal") > 0 {
        return Err("a change to it is not finished; close the program and try again".into());
    }
    if len("-wal") == 0 {
        let mut uri = String::from("file:");
        let text = path.to_str().ok_or("its name is not valid Unicode")?.replace('\\', "/");
        if cfg!(windows) {
            uri.push('/');
        }
        for b in text.trim_start_matches("//?/").bytes() {
            match b {
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'/' | b'.' | b'-' | b'_' | b':' => {
                    uri.push(b as char)
                }
                _ => uri.push_str(&format!("%{b:02X}")),
            }
        }
        let conn = Connection::open_with_flags(format!("{uri}?immutable=1"), flags).map_err(sql)?;
        return Ok(Database { conn, _copy: None });
    }
    for _ in 0..4 {
        let before = stamp(path);
        // Only this user can look into it.
        let dir = tempfile::Builder::new().prefix("wovra-import").tempdir().map_err(|e| e.to_string())?;
        let copy = dir.path().join("copy.db");
        fs::copy(path, &copy).map_err(|e| e.to_string())?;
        match fs::copy(beside(path, "-wal"), beside(&copy, "-wal")) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.to_string()),
            _ => {}
        }
        if stamp(path) == before {
            let conn = Connection::open_with_flags(&copy, flags).map_err(sql)?;
            return Ok(Database { conn, _copy: Some(dir) });
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err("it keeps changing; close the program and try again".into())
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

pub fn modified_ms(path: &Path) -> u64 {
    let time = fs::metadata(path).and_then(|m| m.modified()).ok();
    time.and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_millis() as u64)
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
            assert!(lines(Path::new(name), |_, _| {}).unwrap_err().to_string().contains("credentials"));
        }
        for name in ["history.jsonl", "cindy-local.db", "repo.sqlite3", "authors.jsonl", "export.json"] {
            assert!(!is_private_file(Path::new(name)), "{name}");
        }
    }
}
