//! Small shared helpers: digests, clocks, identifiers and private directories.

use crate::error::{ErrorCode, M1Error, Result, fail};
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, TryLockError},
    io,
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub fn now_wall_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    Sha256::digest(bytes).iter().fold(String::with_capacity(64), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// 128 random bits from SQLite's CSPRNG (seeded from the operating system).
pub(crate) fn random_hex(conn: &Connection) -> Result<String> {
    Ok(conn.query_row("SELECT lower(hex(randomblob(16)))", [], |r| r.get(0))?)
}

/// Names Windows resolves to devices regardless of extension.
pub(crate) fn is_windows_reserved(component: &str) -> bool {
    let stem = component.split('.').next().unwrap_or("").trim_end().to_ascii_uppercase();
    if matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$") {
        return true;
    }
    let mut chars = stem.chars();
    let prefix: String = chars.by_ref().take(3).collect();
    let rest: Vec<char> = chars.collect();
    matches!(prefix.as_str(), "COM" | "LPT")
        && rest.len() == 1
        && matches!(rest[0], '1'..='9' | '¹' | '²' | '³')
}

/// Accepts only `[A-Za-z0-9][A-Za-z0-9._-]{0,63}` without `..`, a trailing dot or a device name.
/// Identifiers are never used as path components, this only keeps them unambiguous.
pub fn validate_id(kind: &str, id: &str) -> Result<()> {
    let first_ok = id.chars().next().is_some_and(|c| c.is_ascii_alphanumeric());
    let chars_ok = id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if !first_ok
        || !chars_ok
        || id.len() > 64
        || id.contains("..")
        || id.ends_with('.')
        || is_windows_reserved(id)
    {
        return fail(ErrorCode::InvalidId, format!("{kind} id {:?} is not allowed", clip(id, 80)));
    }
    Ok(())
}

/// Longest prefix of at most `max` bytes that ends on a character boundary.
pub fn clip(text: &str, max: usize) -> &str {
    &text[..text.floor_char_boundary(max)]
}

#[cfg(unix)]
pub(crate) fn dev_ino(meta: &fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (meta.dev(), meta.ino())
}

#[cfg(not(unix))]
pub(crate) fn dev_ino(_meta: &fs::Metadata) -> (u64, u64) {
    (0, 0)
}

/// Exclusively creates one directory readable only by the current user.
pub fn create_private_dir(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

/// Creates `path` as a private directory, or checks that an existing one is already private.
/// Permissions of an existing directory are never changed.
pub fn ensure_private_dir(path: &Path) -> Result<PathBuf> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    match create_private_dir(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_dir() {
        return fail(
            ErrorCode::StateDirUnsafe,
            format!("{} is not a real directory", path.display()),
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return fail(
                ErrorCode::StateDirUnsafe,
                format!("{} has mode {mode:o}; it must be 700", path.display()),
            );
        }
        // Only an owner can create here, so a successful probe also proves ownership.
        let probe = path.join(format!(".probe-{}", std::process::id()));
        let _ = fs::remove_dir(&probe);
        create_private_dir(&probe).map_err(|e| {
            M1Error::new(ErrorCode::StateDirUnsafe, format!("{}: {e}", path.display()))
        })?;
        use std::os::unix::fs::MetadataExt;
        let owner = fs::symlink_metadata(&probe)?.uid();
        fs::remove_dir(&probe)?;
        if owner != meta.uid() {
            return fail(
                ErrorCode::StateDirUnsafe,
                format!("{} belongs to another user", path.display()),
            );
        }
    }
    Ok(fs::canonicalize(path)?)
}

/// Takes the exclusive lock on `file`; `false` if another process keeps it.
///
/// A child that is just being spawned shares the lock of its parent for an instant, and a
/// killed daemon takes one to disappear, so a held lock is tried again before it counts.
pub fn lock_exclusive(file: &File) -> std::io::Result<bool> {
    let deadline = Instant::now() + Duration::from_millis(500);
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(true),
            Err(TryLockError::Error(e)) => return Err(e),
            Err(TryLockError::WouldBlock) if Instant::now() >= deadline => return Ok(false),
            Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(20)),
        }
    }
}
