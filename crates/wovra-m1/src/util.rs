//! Small shared helpers: digests, clocks, identifiers and private directories.

use crate::error::{ErrorCode, M1Error, Result, fail};
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use std::{
    env,
    fs::{self, File, TryLockError},
    io,
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// NTFS `FILE_ATTRIBUTE_REPARSE_POINT` bit (`0x0400`), covering symlinks and directory junctions.
pub const WINDOWS_FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// Returns `true` when Windows file attributes indicate a reparse point (symlink or junction).
pub fn is_windows_reparse_point_attr(attrs: u32) -> bool {
    attrs & WINDOWS_FILE_ATTRIBUTE_REPARSE_POINT != 0
}

/// Cross-platform user home directory (`HOME` on Unix, `USERPROFILE` or `HOMEDRIVE`+`HOMEPATH` on Windows).
pub fn user_home_dir() -> Option<PathBuf> {
    if let Some(h) = env::var_os("HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(h));
    }
    if let Some(h) = env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(h));
    }
    match (env::var_os("HOMEDRIVE"), env::var_os("HOMEPATH")) {
        (Some(d), Some(p)) if !d.is_empty() && !p.is_empty() => {
            let mut full = d;
            full.push(p);
            Some(PathBuf::from(full))
        }
        _ => None,
    }
}

/// Parses the current user's SID from `whoami /user /fo csv /nh` output (e.g. `"HOST\\user","S-1-5-21-..."`).
pub fn parse_whoami_user_sid(csv: &str) -> Option<String> {
    let line = csv.lines().find(|l| !l.trim().is_empty())?.trim();
    let sid = line.rsplit(',').next()?.trim().trim_matches('"').trim();
    if sid.starts_with("S-1-")
        && sid.len() >= 8
        && sid.bytes().all(|b| b.is_ascii_digit() || b == b'S' || b == b'-')
    {
        Some(sid.to_owned())
    } else {
        None
    }
}

/// Parses and strictly validates a Windows SDDL string returned by
/// `(Get-Acl -LiteralPath ...).GetSecurityDescriptorSddlForm('Owner,Access')` (P1-8):
/// - Owner `O:<sid>` MUST equal `expected_sid`.
/// - DACL `D:<flags>(...)` MUST have protected inheritance (`P` flag) and ZERO inherited (`ID`) ACEs.
/// - EVERY explicit ACE in the DACL MUST belong exclusively to `expected_sid` — any leftover
///   explicit grant to `Users` (`BU`), `Everyone` (`WD`), `Authenticated Users` (`AU`),
///   `Administrators` (`BA`), or another user SID fails closed with `ERR_UNSAFE_DIR_ACL`!
pub fn verify_windows_sddl_owner_and_acl(sddl: &str, expected_sid: &str) -> std::result::Result<(), String> {
    let trimmed = sddl.trim();
    if trimmed.is_empty() {
        return Err("ERR_UNSAFE_DIR_ACL: empty Windows security descriptor".into());
    }
    let Some(after_o) = trimmed.strip_prefix("O:") else {
        return Err(format!("ERR_UNSAFE_DIR_ACL: security descriptor missing Owner (O:): {trimmed}"));
    };
    let d_pos = after_o
        .find("D:")
        .ok_or_else(|| format!("ERR_UNSAFE_DIR_ACL: security descriptor missing DACL (D:): {trimmed}"))?;
    let owner_part = &after_o[..d_pos];
    // Owner stops at optional Group (`G:`) or directly at `D:`.
    let owner_sid = owner_part.split("G:").next().unwrap_or("").trim();
    if owner_sid != expected_sid {
        return Err(format!(
            "ERR_UNSAFE_DIR_ACL: directory owner SID {owner_sid:?} does not match current user SID {expected_sid:?}"
        ));
    }

    let after_d = &after_o[d_pos + 2..];
    // Trim optional SACL (`S:...`) if present after the DACL.
    let dacl_section = after_d.split("S:").next().unwrap_or(after_d).trim();
    let Some(first_ace) = dacl_section.find('(') else {
        return Err("ERR_UNSAFE_DIR_ACL: DACL contains no explicit ACEs".into());
    };
    let dacl_flags = &dacl_section[..first_ace];
    if !dacl_flags.contains('P') {
        return Err(format!(
            "ERR_UNSAFE_DIR_ACL: DACL inheritance is not protected (missing P flag in {dacl_flags:?})"
        ));
    }

    let aces_str = &dacl_section[first_ace..];
    let mut rest = aces_str;
    let mut own_allow_aces = 0usize;
    while !rest.is_empty() {
        let Some(after_open) = rest.strip_prefix('(') else {
            return Err(format!("ERR_UNSAFE_DIR_ACL: malformed ACE sequence {rest:?}"));
        };
        let Some(close) = after_open.find(')') else {
            return Err(format!("ERR_UNSAFE_DIR_ACL: unterminated ACE {rest:?}"));
        };
        let ace = &after_open[..close];
        rest = &after_open[close + 1..];
        let fields: Vec<&str> = ace.split(';').collect();
        if fields.len() != 6 {
            return Err(format!("ERR_UNSAFE_DIR_ACL: unexpected ACE field count in ({ace})"));
        }
        let (ace_type, ace_flags, _rights, trustee) = (fields[0], fields[1], fields[2], fields[5]);
        if ace_flags.contains("ID") {
            return Err(format!(
                "ERR_UNSAFE_DIR_ACL: inherited ACE still present in DACL: ({ace})"
            ));
        }
        if ace_type != "A" {
            return Err(format!(
                "ERR_UNSAFE_DIR_ACL: non-Allow ACE present in private DACL: ({ace})"
            ));
        }
        if trustee != expected_sid {
            return Err(format!(
                "ERR_UNSAFE_DIR_ACL: unexpected explicit principal {trustee:?} in private DACL (expected only {expected_sid:?})"
            ));
        }
        own_allow_aces += 1;
    }
    if own_allow_aces == 0 {
        return Err("ERR_UNSAFE_DIR_ACL: current user SID has no Allow ACE in DACL".into());
    }
    Ok(())
}

/// Restricts a Windows file or directory ACL via `icacls` by disabling inheritance (`/inheritance:r`)
/// and granting full control exclusively to the current user's SID, THEN reads back and verifies
/// the final Owner SID and complete DACL via SDDL (`Get-Acl`) so no pre-existing explicit ACE
/// for another principal can ever survive! Fail-closed on any error (P1-8).
#[cfg(windows)]
pub fn tighten_windows_acl(path: &Path, is_dir: bool) -> io::Result<()> {
    use std::process::{Command, Stdio};
    let who = Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .stdin(Stdio::null())
        .output()?;
    if !who.status.success() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("whoami /user failed with status {:?}", who.status.code()),
        ));
    }
    let sid = parse_whoami_user_sid(&String::from_utf8_lossy(&who.stdout)).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "cannot parse current Windows user SID from whoami output",
        )
    })?;
    let grant = if is_dir {
        format!("*{sid}:(OI)(CI)F")
    } else {
        format!("*{sid}:F")
    };
    let out = Command::new("icacls")
        .arg(path)
        .args(["/inheritance:r", "/grant:r", &grant])
        .stdin(Stdio::null())
        .output()?;
    if !out.status.success() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "icacls failed for {}: {}",
                path.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        ));
    }
    // P1-8: Independently read back final Owner + complete DACL as locale-independent SDDL and
    // verify zero extraneous explicit ACEs and exact current-user ownership!
    let sddl_out = Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "(Get-Acl -LiteralPath $env:WOVRA_ACL_PATH).GetSecurityDescriptorSddlForm('Owner,Access')",
        ])
        .env("WOVRA_ACL_PATH", path)
        .stdin(Stdio::null())
        .output()?;
    if !sddl_out.status.success() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "ERR_UNSAFE_DIR_ACL: failed to inspect final ACL for {}: {}",
                path.display(),
                String::from_utf8_lossy(&sddl_out.stderr).trim()
            ),
        ));
    }
    let sddl = String::from_utf8_lossy(&sddl_out.stdout);
    verify_windows_sddl_owner_and_acl(&sddl, &sid).map_err(|msg| {
        io::Error::new(io::ErrorKind::PermissionDenied, format!("{msg} ({})", path.display()))
    })
}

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

/// Returns the real OS `(volume/device_id, file_index/inode)` identity of `path` without
/// following symlinks or NTFS reparse points. Fail-closed on unsupported filesystems (NEVER
/// fabricates `(0, 0)`!) (P0-2).
#[cfg(unix)]
pub(crate) fn path_dev_ino(path: &Path) -> io::Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::symlink_metadata(path)?;
    Ok((meta.dev(), meta.ino()))
}

#[cfg(windows)]
pub(crate) fn path_dev_ino(path: &Path) -> io::Result<(u64, u64)> {
    use std::os::windows::fs::OpenOptionsExt;
    // FILE_FLAG_BACKUP_SEMANTICS (open dirs too) | FILE_FLAG_OPEN_REPARSE_POINT (never follow links/junctions).
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_SHARE_ALL: u32 = 0x0000_0007;
    let handle = File::options()
        .read(true)
        .access_mode(0)
        .share_mode(FILE_SHARE_ALL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let info = winapi_util::file::information(&handle)?;
    let dev = info.volume_serial_number();
    let ino = info.file_index();
    if dev == 0 && ino == 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "ERR_FILE_ID_UNAVAILABLE: filesystem did not report a valid Windows file identity for {}",
                path.display()
            ),
        ));
    }
    Ok((dev, ino))
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn path_dev_ino(path: &Path) -> io::Result<(u64, u64)> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        format!("ERR_FILE_ID_UNAVAILABLE: cannot verify file identity for {}", path.display()),
    ))
}

/// Exclusively creates one directory readable only by the current user.
/// On Windows, immediately restricts its ACL via `icacls` (fail-closed: removes the directory
/// if ACL tightening fails).
pub fn create_private_dir(path: &Path) -> io::Result<()> {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)?;
    #[cfg(windows)]
    {
        if let Err(e) = tighten_windows_acl(path, true) {
            let _ = fs::remove_dir(path);
            return Err(e);
        }
    }
    Ok(())
}

/// Creates `path` as a private directory, or checks that an existing one is already private.
/// Permissions of an existing directory are never changed on Unix; on Windows, inheritance is
/// stripped and ACLs are enforced for the current user SID (fail-closed) and reparse points
/// are refused.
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
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if is_windows_reparse_point_attr(meta.file_attributes()) {
            return fail(
                ErrorCode::StateDirUnsafe,
                format!("{} is a Windows reparse point / junction", path.display()),
            );
        }
        tighten_windows_acl(path, true).map_err(|e| {
            M1Error::new(ErrorCode::StateDirUnsafe, format!("{}: {e}", path.display()))
        })?;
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

/// Opens and exclusively locks a single-instance lock file (100% safe std Rust).
/// On Windows uses `share_mode(0)` so a second process cannot open the lock file at all.
pub fn lock_exclusive_path(path: &Path) -> io::Result<Option<File>> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let deadline = Instant::now() + Duration::from_millis(500);
        loop {
            match File::options()
                .create(true)
                .truncate(false)
                .write(true)
                .share_mode(0)
                .open(path)
            {
                Ok(f) => return Ok(Some(f)),
                Err(e) if e.raw_os_error() == Some(32) || e.kind() == io::ErrorKind::PermissionDenied => {
                    if Instant::now() >= deadline {
                        return Ok(None);
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => return Err(e),
            }
        }
    }
    #[cfg(not(windows))]
    {
        let f = File::options().create(true).truncate(false).write(true).open(path)?;
        if lock_exclusive(&f)? {
            Ok(Some(f))
        } else {
            Ok(None)
        }
    }
}

#[cfg(test)]
mod windows_helper_tests {
    use super::*;

    #[test]
    fn parses_whoami_sid_and_rejects_malformed() {
        assert_eq!(
            parse_whoami_user_sid("\"COLUMBULA\\asecond\",\"S-1-5-21-3623811015-3361044348-30300820-1013\"\r\n"),
            Some("S-1-5-21-3623811015-3361044348-30300820-1013".into())
        );
        assert_eq!(parse_whoami_user_sid(""), None);
        assert_eq!(parse_whoami_user_sid("\"HOST\\u\",\"not-a-sid\""), None);
        assert_eq!(parse_whoami_user_sid("\"HOST\\u\",\"S-1-5-21;calc.exe\""), None);
    }

    #[test]
    fn reparse_point_attribute_bit_matches_ntfs_flag() {
        assert!(!is_windows_reparse_point_attr(0x0010)); // FILE_ATTRIBUTE_DIRECTORY
        assert!(!is_windows_reparse_point_attr(0x0020)); // FILE_ATTRIBUTE_ARCHIVE
        assert!(is_windows_reparse_point_attr(0x0400));  // FILE_ATTRIBUTE_REPARSE_POINT
        assert!(is_windows_reparse_point_attr(0x0410));  // DIRECTORY | REPARSE_POINT (junction/symlink)
    }

    #[test]
    fn windows_sddl_acl_verifier_allows_exclusive_owner_and_rejects_extra_aces_and_wrong_owner() {
        let me = "S-1-5-21-3623811015-3361044348-30300820-1013";
        // Exclusive protected DACL owned by current user -> PASS
        let ok_dir = format!("O:{me}G:S-1-5-21-3623811015-3361044348-30300820-513D:P(A;OICI;FA;;;{me})");
        assert!(verify_windows_sddl_owner_and_acl(&ok_dir, me).is_ok());
        let ok_file = format!("O:{me}D:P(A;;FA;;;{me})");
        assert!(verify_windows_sddl_owner_and_acl(&ok_file, me).is_ok());

        // Pre-existing extra explicit ACE for BUILTIN\Users (BU), Everyone (WD), Authenticated Users (AU),
        // or another user SID -> MUST FAIL with ERR_UNSAFE_DIR_ACL!
        for bad in [
            format!("O:{me}D:P(A;OICI;FA;;;{me})(A;OICI;FR;;;BU)"),
            format!("O:{me}D:P(A;OICI;FA;;;{me})(A;OICI;FR;;;WD)"),
            format!("O:{me}D:P(A;OICI;FA;;;{me})(A;OICI;FR;;;AU)"),
            format!("O:{me}D:P(A;OICI;FA;;;{me})(A;OICI;FA;;;S-1-5-21-3623811015-3361044348-30300820-1099)"),
            // Wrong owner SID
            format!("O:S-1-5-21-3623811015-3361044348-30300820-9999D:P(A;OICI;FA;;;{me})"),
            // Unprotected inheritance (missing P flag)
            format!("O:{me}D:AI(A;OICI;FA;;;{me})"),
            // Inherited ACE (ID flag)
            format!("O:{me}D:P(A;OICIID;FA;;;{me})"),
            // Empty / malformed
            String::new(),
        ] {
            let err = verify_windows_sddl_owner_and_acl(&bad, me).unwrap_err();
            assert!(err.contains("ERR_UNSAFE_DIR_ACL"), "expected ERR_UNSAFE_DIR_ACL for {bad:?}, got {err}");
        }
    }
}
