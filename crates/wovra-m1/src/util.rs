//! Small shared helpers: digests, clocks, identifiers and private directories.

use crate::error::{ErrorCode, M1Error, Result, fail};
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use std::{
    env,
    ffi::OsString,
    fs::{self, File, TryLockError},
    io,
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// NTFS `FILE_ATTRIBUTE_REPARSE_POINT` bit (`0x0400`), covering symlinks and directory junctions.
pub const WINDOWS_FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// Windows `CreateProcessW` flag (`0x0800_0000`) that launches a console-subsystem child process
/// without allocating or flashing a visible terminal window.
pub const WINDOWS_CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Windows `CreateProcessW` flag (`0x0000_0200`) that starts a child in its own process group so
/// `taskkill /F /T /PID` terminates the child and its entire descendant tree cleanly.
pub const WINDOWS_CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

/// Configures a `std::process::Command` with `CREATE_NO_WINDOW` on Windows so background helper
/// processes never pop up visible terminal windows when spawned from a detached/GUI daemon.
/// No-op on non-Windows platforms.
pub fn hide_windows_console(cmd: &mut std::process::Command) -> &mut std::process::Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(WINDOWS_CREATE_NO_WINDOW);
    }
    cmd
}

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

/// Canonical Windows SID for `BUILTIN\Administrators` (`BA`).
pub const WINDOWS_BUILTIN_ADMINISTRATORS_SID: &str = "S-1-5-32-544";

/// Returns `true` when `sid` is a valid canonical numeric Windows SID (`S-1-...`).
/// Short SDDL aliases such as `LA`, `BA`, `BU`, `WD`, or `AU` are NEVER accepted.
pub fn is_valid_canonical_windows_sid(sid: &str) -> bool {
    sid.starts_with("S-1-")
        && sid.len() >= 7
        && sid.bytes().all(|b| b.is_ascii_digit() || b == b'S' || b == b'-')
}

/// Parses the current user's SID from `whoami /user /fo csv /nh` output (e.g. `"HOST\\user","S-1-5-21-..."`).
pub fn parse_whoami_user_sid(csv: &str) -> Option<String> {
    let line = csv.lines().find(|l| !l.trim().is_empty())?.trim();
    let sid = line.rsplit(',').next()?.trim().trim_matches('"').trim();
    if is_valid_canonical_windows_sid(sid) { Some(sid.to_owned()) } else { None }
}

/// Extracts the full canonical Owner SID (`OWNER=S-1-...`) from a structured Windows ACL report
/// emitted by PowerShell `Get-Acl`.
pub fn parse_windows_acl_owner_sid(report: &str) -> Option<&str> {
    for line in report.lines() {
        let trimmed = line.trim();
        if let Some(sid) = trimmed.strip_prefix("OWNER=") {
            let sid = sid.trim();
            if is_valid_canonical_windows_sid(sid) {
                return Some(sid);
            }
            return None;
        }
    }
    None
}

/// Strictly validates a structured Windows ACL report emitted by PowerShell `Get-Acl -LiteralPath`
/// (with `Owner` and every access rule translated to `[System.Security.Principal.SecurityIdentifier]`):
/// - `OWNER=<sid>` MUST be a full canonical SID string equal to `expected_sid` (exact full-SID equality;
///   NO `-500` / `LA` suffix shortcut, so distinct domain/machine SIDs sharing RID `-500` never match).
/// - `PROTECTED=true` (`AreAccessRulesProtected`) MUST hold.
/// - EVERY `ACE=<sid>|<AccessControlType>|<IsInherited>` MUST have:
///   - full canonical `sid == expected_sid` (no `BUILTIN\Users`, `Everyone`, `Authenticated Users`,
///     `BUILTIN\Administrators`, or other user/domain SIDs);
///   - `AccessControlType == "Allow"`;
///   - `IsInherited == "false"`.
/// - At least one matching explicit Allow ACE for `expected_sid` MUST be present.
///
/// Any malformed/unrecognized/missing line fails closed with `ERR_UNSAFE_DIR_ACL`!
pub fn verify_windows_owner_only_acl(report: &str, expected_sid: &str) -> std::result::Result<(), String> {
    if !is_valid_canonical_windows_sid(expected_sid) {
        return Err(format!(
            "ERR_UNSAFE_DIR_ACL: expected SID {expected_sid:?} is not a canonical Windows SID"
        ));
    }
    let trimmed = report.trim();
    if trimmed.is_empty() {
        return Err("ERR_UNSAFE_DIR_ACL: empty Windows ACL report".into());
    }

    let mut owner_sid: Option<&str> = None;
    let mut protected: Option<bool> = None;
    let mut own_allow_aces = 0usize;

    for raw_line in trimmed.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(val) = line.strip_prefix("OWNER=") {
            if owner_sid.is_some() {
                return Err("ERR_UNSAFE_DIR_ACL: duplicate OWNER line in Windows ACL report".into());
            }
            let val = val.trim();
            if !is_valid_canonical_windows_sid(val) {
                return Err(format!(
                    "ERR_UNSAFE_DIR_ACL: owner principal {val:?} is not a canonical Windows SID"
                ));
            }
            owner_sid = Some(val);
        } else if let Some(val) = line.strip_prefix("PROTECTED=") {
            if protected.is_some() {
                return Err("ERR_UNSAFE_DIR_ACL: duplicate PROTECTED line in Windows ACL report".into());
            }
            match val.trim() {
                "true" | "True" => protected = Some(true),
                "false" | "False" => protected = Some(false),
                other => {
                    return Err(format!(
                        "ERR_UNSAFE_DIR_ACL: invalid PROTECTED flag {other:?} in Windows ACL report"
                    ));
                }
            }
        } else if let Some(val) = line.strip_prefix("ACE=") {
            let parts: Vec<&str> = val.split('|').collect();
            if parts.len() != 3 {
                return Err(format!("ERR_UNSAFE_DIR_ACL: malformed ACE entry {line:?}"));
            }
            let (trustee_sid, ace_type, inherited) = (parts[0].trim(), parts[1].trim(), parts[2].trim());
            if !is_valid_canonical_windows_sid(trustee_sid) {
                return Err(format!(
                    "ERR_UNSAFE_DIR_ACL: ACE principal {trustee_sid:?} is not a canonical Windows SID"
                ));
            }
            match inherited {
                "false" | "False" => {}
                "true" | "True" => {
                    return Err(format!("ERR_UNSAFE_DIR_ACL: inherited ACE still present in DACL: {line}"));
                }
                other => {
                    return Err(format!(
                        "ERR_UNSAFE_DIR_ACL: invalid ACE IsInherited value {other:?} in {line}"
                    ));
                }
            }
            if ace_type != "Allow" {
                return Err(format!(
                    "ERR_UNSAFE_DIR_ACL: non-Allow ACE ({ace_type:?}) present in private DACL: {line}"
                ));
            }
            if trustee_sid != expected_sid {
                return Err(format!(
                    "ERR_UNSAFE_DIR_ACL: unexpected explicit principal {trustee_sid:?} in private DACL (expected only {expected_sid:?})"
                ));
            }
            own_allow_aces += 1;
        } else {
            return Err(format!("ERR_UNSAFE_DIR_ACL: unrecognized line in Windows ACL report: {line:?}"));
        }
    }

    let owner = owner_sid.ok_or_else(|| "ERR_UNSAFE_DIR_ACL: Windows ACL report missing OWNER".to_owned())?;
    if owner != expected_sid {
        return Err(format!(
            "ERR_UNSAFE_DIR_ACL: owner SID {owner:?} does not match current user SID {expected_sid:?}"
        ));
    }
    if protected != Some(true) {
        return Err(
            "ERR_UNSAFE_DIR_ACL: DACL inheritance is not protected (AreAccessRulesProtected != true)".into(),
        );
    }
    if own_allow_aces == 0 {
        return Err("ERR_UNSAFE_DIR_ACL: current user SID has no Allow ACE in DACL".into());
    }
    Ok(())
}

/// From here on Windows needs the verbatim form for some operations, such as making a directory.
const LONG_WINDOWS_PATH: usize = 248;

/// `C:\…` for `\\?\C:\…`, if both certainly name the same: Windows takes a verbatim path as it is
/// and rewrites any other. It drops dots and spaces at the end of a name, resolves `.` and `..`,
/// takes some names for devices, and may refuse long paths.
fn without_verbatim_prefix(raw: &str) -> Option<&str> {
    let path = raw.strip_prefix(r"\\?\")?;
    let b = path.as_bytes();
    if b.len() < 3 || !b[0].is_ascii_alphabetic() || &b[1..3] != br":\" {
        return None;
    }
    let names = &path[3..];
    let plain = names.is_empty() || names.split('\\').all(is_plain_windows_name);
    (plain && path.encode_utf16().count() < LONG_WINDOWS_PATH).then_some(path)
}

fn is_plain_windows_name(name: &str) -> bool {
    let odd = |c: char| c.is_control() || matches!(c, '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|');
    // Also with an extension, and with spaces before that.
    let stem = name.split('.').next().unwrap_or_default().trim_end_matches(' ').to_uppercase();
    let port = stem.strip_prefix("COM").or_else(|| stem.strip_prefix("LPT")).unwrap_or_default();
    let device = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
        || port.chars().count() == 1 && port.contains(|c: char| c.is_ascii_digit() || "¹²³".contains(c));
    !name.is_empty() && !name.ends_with(['.', ' ']) && !name.contains(odd) && !device
}

/// Strips the Windows verbatim drive prefix `\\?\` where that certainly changes nothing, returning
/// `C:\...` so that Windows tools (`icacls`, .NET `Directory::GetAccessControl` /
/// `File::GetAccessControl`, Git) accept paths produced by `fs::canonicalize`. Leaves everything
/// else untouched: UNC paths (`\\?\UNC\...`), relative paths, Unix paths, and names that Windows
/// would take for others.
pub fn normalize_windows_drive_path(path: &Path) -> PathBuf {
    // A name that is no Unicode stays as it is; it could only be replaced by another one.
    path.to_str().and_then(without_verbatim_prefix).map_or_else(|| path.to_path_buf(), PathBuf::from)
}

/// The names of `path` below `dir`: none if both are the same, `None` if it is not in there.
/// Paths with a drive are compared as what they are without rewriting, so that it makes no
/// difference whether one of them has to keep its verbatim prefix. Both must be canonical.
pub fn names_below(path: &Path, dir: &Path) -> Option<Vec<OsString>> {
    fn on_drive(path: &Path) -> Option<Vec<&str>> {
        let raw = path.to_str()?;
        let path = raw.strip_prefix(r"\\?\").unwrap_or(raw);
        let b = path.as_bytes();
        let is_drive = b.len() >= 3 && b[0].is_ascii_alphabetic() && &b[1..3] == br":\";
        // In a verbatim path only this one separates.
        is_drive.then(|| path.split('\\').filter(|n| !n.is_empty()).collect())
    }
    match (on_drive(path), on_drive(dir)) {
        (Some(path), Some(dir)) => {
            let is_in = path.len() >= dir.len()
                && path[0].eq_ignore_ascii_case(dir[0])
                && path[1..dir.len()] == dir[1..];
            is_in.then(|| path[dir.len()..].iter().map(OsString::from).collect())
        }
        _ => Some(path.strip_prefix(dir).ok()?.iter().map(OsString::from).collect()),
    }
}

/// [`fs::canonicalize`] in the spelling that other programs, Git above all, accept on Windows and
/// that is stored and compared: without the verbatim prefix of a drive, if that is still the same
/// directory or file.
pub fn canonical_path(path: impl AsRef<Path>) -> io::Result<PathBuf> {
    let real = fs::canonicalize(path)?;
    let plain = normalize_windows_drive_path(&real);
    Ok(if is_respelled(&real, &plain) { plain } else { real })
}

/// Whether `now` is the present spelling of `old`: the same if there is no other, or else what
/// [`normalize_windows_drive_path`] makes of it and in fact the same directory or file. `false`
/// if that cannot be found out. So it is for a path that [`canonical_path`] had to leave as it
/// is for that reason, even if both are alike.
pub fn is_respelled(old: &Path, now: &Path) -> bool {
    let id = |p: &Path| path_dev_ino(p).ok();
    normalize_windows_drive_path(old) == now && (old == now || id(old).is_some_and(|i| id(now) == Some(i)))
}

/// Both spellings `path` may have been stored in, the one of now first. The same one twice if
/// there is no other. Only for finding everything that may be meant, never as a proof.
pub fn path_spellings(path: &Path) -> [String; 2] {
    let now = normalize_windows_drive_path(path).display().to_string();
    let verbatim = format!(r"\\?\{now}");
    let old = if without_verbatim_prefix(&verbatim).is_some() { verbatim } else { now.clone() };
    [now, old]
}

/// Built-in .NET BCL PowerShell script that hardens a Windows directory or file DACL exclusively
/// to the exact current user full SID:
/// 1. Reads ONLY `AccessControlSections::Access` (DACL) so `SetAccessControl` works for both
///    elevated admins and unprivileged standard users without `SeRestorePrivilege`.
/// 2. Disables inheritance and removes all inherited ACEs (`SetAccessRuleProtection($true, $false)`).
/// 3. Dynamically purges EVERY explicit ACE for EVERY principal (e.g., `S-1-5-18` SYSTEM,
///    `S-1-5-32-544` Administrators, `S-1-5-32-545` Users, `S-1-1-0` Everyone, or any other SID).
/// 4. Grants ONLY `FullControl` `Allow` to the exact current user full `SecurityIdentifier`.
///
/// Uses ZERO `Get-Acl`/`Set-Acl`/`New-Object` cmdlets (pure .NET BCL + language operators).
pub const WINDOWS_ACL_HARDEN_PS_SCRIPT: &str = concat!(
    "$ErrorActionPreference = 'Stop'; ",
    "$p = $env:WOVRA_ACL_PATH; ",
    "$sidStr = $env:WOVRA_ACL_SID; ",
    "$isDir = ($env:WOVRA_ACL_IS_DIR -eq '1'); ",
    "$sidType = [System.Security.Principal.SecurityIdentifier]; ",
    "$sid = [System.Security.Principal.SecurityIdentifier]::new($sidStr); ",
    "$sec = [System.Security.AccessControl.AccessControlSections]::Access; ",
    "if ($isDir) { ",
    "  if (-not [System.IO.Directory]::Exists($p)) { throw \"Directory not found: $p\" }; ",
    "  $acl = [System.IO.Directory]::GetAccessControl($p, $sec); ",
    "} else { ",
    "  if (-not [System.IO.File]::Exists($p)) { throw \"File not found: $p\" }; ",
    "  $acl = [System.IO.File]::GetAccessControl($p, $sec); ",
    "}; ",
    "$acl.SetAccessRuleProtection($true, $false); ",
    "foreach ($rule in @($acl.GetAccessRules($true, $true, $sidType))) { ",
    "  $acl.PurgeAccessRules($rule.IdentityReference); ",
    "}; ",
    "$rights = [System.Security.AccessControl.FileSystemRights]::FullControl; ",
    "$prop = [System.Security.AccessControl.PropagationFlags]::None; ",
    "$allow = [System.Security.AccessControl.AccessControlType]::Allow; ",
    "if ($isDir) { ",
    "  $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit; ",
    "  $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($sid, $rights, $inherit, $prop, $allow)); ",
    "  [System.IO.Directory]::SetAccessControl($p, $acl); ",
    "} else { ",
    "  $inherit = [System.Security.AccessControl.InheritanceFlags]::None; ",
    "  $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($sid, $rights, $inherit, $prop, $allow)); ",
    "  [System.IO.File]::SetAccessControl($p, $acl); ",
    "}"
);

/// Built-in .NET BCL PowerShell inspection script (ZERO `Get-Acl` / ZERO
/// `Microsoft.PowerShell.Security` module autoload dependency; works even when `pwsh` 7 sets an
/// incompatible `PSModulePath` or in minimal environments).
pub const WINDOWS_ACL_INSPECT_PS_SCRIPT: &str = concat!(
    "$ErrorActionPreference = 'Stop'; ",
    "$p = $env:WOVRA_ACL_PATH; ",
    "$isDir = ($env:WOVRA_ACL_IS_DIR -eq '1'); ",
    "if ($isDir) { ",
    "  if (-not [System.IO.Directory]::Exists($p)) { throw \"Directory not found: $p\" }; ",
    "  $acl = [System.IO.Directory]::GetAccessControl($p); ",
    "} else { ",
    "  if (-not [System.IO.File]::Exists($p)) { throw \"File not found: $p\" }; ",
    "  $acl = [System.IO.File]::GetAccessControl($p); ",
    "}; ",
    "$sidType = [System.Security.Principal.SecurityIdentifier]; ",
    "$owner = $acl.GetOwner($sidType).Value; ",
    "$prot = if ($acl.AreAccessRulesProtected) { 'true' } else { 'false' }; ",
    "[System.Console]::WriteLine(\"OWNER=$owner\"); ",
    "[System.Console]::WriteLine(\"PROTECTED=$prot\"); ",
    "foreach ($rule in $acl.GetAccessRules($true, $true, $sidType)) { ",
    "  $rsid = $rule.IdentityReference.Translate($sidType).Value; ",
    "  $rtype = $rule.AccessControlType.ToString(); ",
    "  $rinh = if ($rule.IsInherited) { 'true' } else { 'false' }; ",
    "  [System.Console]::WriteLine(\"ACE=$rsid|$rtype|$rinh\"); ",
    "}"
);

#[cfg(windows)]
fn windows_system_exe(rel_under_system32: &str, fallback: &str) -> PathBuf {
    if let Some(root) = env::var_os("SystemRoot").or_else(|| env::var_os("WINDIR")) {
        let candidate = PathBuf::from(root).join("System32").join(rel_under_system32);
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from(fallback)
}

#[cfg(windows)]
fn current_windows_user_sid() -> io::Result<&'static str> {
    use std::process::{Command, Stdio};
    use std::sync::OnceLock;
    static CURRENT_SID: OnceLock<String> = OnceLock::new();
    if let Some(sid) = CURRENT_SID.get() {
        return Ok(sid.as_str());
    }
    let whoami_exe = windows_system_exe("whoami.exe", "whoami.exe");
    let mut cmd = Command::new(&whoami_exe);
    hide_windows_console(&mut cmd);
    let who = cmd.args(["/user", "/fo", "csv", "/nh"]).stdin(Stdio::null()).output()?;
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
    let _ = CURRENT_SID.set(sid);
    Ok(CURRENT_SID.get().expect("current user SID initialized above").as_str())
}

#[cfg(windows)]
fn read_windows_acl_report(path: &Path, is_dir: bool) -> io::Result<String> {
    use std::process::{Command, Stdio};
    let norm = normalize_windows_drive_path(path);
    let ps_exe = windows_system_exe(r"WindowsPowerShell\v1.0\powershell.exe", "powershell.exe");
    let mut cmd = Command::new(&ps_exe);
    hide_windows_console(&mut cmd);
    let out = cmd
        .args(["-NoProfile", "-NonInteractive", "-Command", WINDOWS_ACL_INSPECT_PS_SCRIPT])
        .env_remove("PSModulePath")
        .env("WOVRA_ACL_PATH", &norm)
        .env("WOVRA_ACL_IS_DIR", if is_dir { "1" } else { "0" })
        .stdin(Stdio::null())
        .output()?;
    if !out.status.success() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "ERR_UNSAFE_DIR_ACL: failed to inspect ACL for {}: {}",
                norm.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Hardens a Windows file or directory ACL exclusively to the current user's full SID:
/// 1. Verifies current Owner is either the current user SID or `BUILTIN\Administrators`
///    (`S-1-5-32-544`, Windows default when an elevated admin creates a path); fails closed
///    immediately if owned by another user! When Owner is `S-1-5-32-544`, normalizes Owner to
///    the exact current user SID via `icacls /setowner`.
/// 2. Uses pure .NET `Directory/File::GetAccessControl`, `SetAccessRuleProtection($true, $false)`,
///    and dynamic `PurgeAccessRules` (clearing ALL inherited and explicit ACEs for unrelated
///    principals such as `S-1-5-18` SYSTEM, `Administrators`, `Users`, `Everyone`), then adds a
///    single `FullControl` `Allow` rule for the current user SID via `SetAccessControl`.
/// 3. Independently reads back and strictly validates the final Owner SID and complete DACL via
///    `verify_windows_owner_only_acl` (fail-closed on any error).
#[cfg(windows)]
pub fn tighten_windows_acl(path: &Path, is_dir: bool) -> io::Result<()> {
    use std::process::{Command, Stdio};
    let norm = normalize_windows_drive_path(path);
    let sid = current_windows_user_sid()?;
    // Inspect current Owner + DACL first: if already strictly owner-only and protected, skip
    // redundant icacls/PowerShell hardening invocations.
    let initial_report = read_windows_acl_report(&norm, is_dir)?;
    if verify_windows_owner_only_acl(&initial_report, sid).is_ok() {
        return Ok(());
    }
    let icacls_exe = windows_system_exe("icacls.exe", "icacls.exe");
    let ps_exe = windows_system_exe(r"WindowsPowerShell\v1.0\powershell.exe", "powershell.exe");
    // Normalize `BUILTIN\Administrators` (`S-1-5-32-544`) to exact current user SID, and fail
    // closed immediately if owned by any other user SID!
    let initial_owner = parse_windows_acl_owner_sid(&initial_report);
    if initial_owner == Some(WINDOWS_BUILTIN_ADMINISTRATORS_SID) {
        let owner_arg = format!("*{sid}");
        let mut set_owner_cmd = Command::new(&icacls_exe);
        hide_windows_console(&mut set_owner_cmd);
        let set_owner =
            set_owner_cmd.arg(&norm).args(["/setowner", &owner_arg]).stdin(Stdio::null()).output()?;
        if !set_owner.status.success() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "icacls /setowner failed for {}: {}",
                    norm.display(),
                    String::from_utf8_lossy(&set_owner.stderr).trim()
                ),
            ));
        }
    } else if initial_owner != Some(sid) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "ERR_UNSAFE_DIR_ACL: refusing to alter ACL on {} owned by {:?} (expected {sid:?})",
                norm.display(),
                initial_owner
            ),
        ));
    }
    // Atomically disable inheritance, dynamically purge ALL explicit ACEs for unrelated principals
    // (including S-1-5-18 SYSTEM / S-1-5-32-544 Administrators / etc.), and grant FullControl ONLY to `sid`.
    let mut harden_cmd = Command::new(&ps_exe);
    hide_windows_console(&mut harden_cmd);
    let harden = harden_cmd
        .args(["-NoProfile", "-NonInteractive", "-Command", WINDOWS_ACL_HARDEN_PS_SCRIPT])
        .env_remove("PSModulePath")
        .env("WOVRA_ACL_PATH", &norm)
        .env("WOVRA_ACL_SID", sid)
        .env("WOVRA_ACL_IS_DIR", if is_dir { "1" } else { "0" })
        .stdin(Stdio::null())
        .output()?;
    if !harden.status.success() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "ERR_UNSAFE_DIR_ACL: failed to harden ACL for {}: {}",
                norm.display(),
                String::from_utf8_lossy(&harden.stderr).trim()
            ),
        ));
    }
    // Independently read back final canonical Owner SID + complete DACL and require exact full-SID equality!
    let report = read_windows_acl_report(&norm, is_dir)?;
    verify_windows_owner_only_acl(&report, sid)
        .map_err(|msg| io::Error::new(io::ErrorKind::PermissionDenied, format!("{msg} ({})", norm.display())))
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
    #[cfg_attr(not(windows), allow(unused_variables))]
    let created = match create_private_dir(path) {
        Ok(()) => true,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => false,
        Err(e) => return Err(e.into()),
    };
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_dir() {
        return fail(ErrorCode::StateDirUnsafe, format!("{} is not a real directory", path.display()));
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
        // `create_private_dir` already tightened and verified the ACL when it created the directory.
        if !created {
            tighten_windows_acl(path, true)
                .map_err(|e| M1Error::new(ErrorCode::StateDirUnsafe, format!("{}: {e}", path.display())))?;
        }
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
        create_private_dir(&probe)
            .map_err(|e| M1Error::new(ErrorCode::StateDirUnsafe, format!("{}: {e}", path.display())))?;
        use std::os::unix::fs::MetadataExt;
        let owner = fs::symlink_metadata(&probe)?.uid();
        fs::remove_dir(&probe)?;
        if owner != meta.uid() {
            return fail(ErrorCode::StateDirUnsafe, format!("{} belongs to another user", path.display()));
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
            match File::options().create(true).truncate(false).write(true).share_mode(0).open(path) {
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
        if lock_exclusive(&f)? { Ok(Some(f)) } else { Ok(None) }
    }
}

#[cfg(test)]
mod windows_helper_tests {
    use super::*;

    #[test]
    fn windows_creation_flags_match_win32_constants() {
        assert_eq!(WINDOWS_CREATE_NO_WINDOW, 0x0800_0000);
        assert_eq!(WINDOWS_CREATE_NEW_PROCESS_GROUP, 0x0000_0200);
        assert_eq!(WINDOWS_CREATE_NO_WINDOW | WINDOWS_CREATE_NEW_PROCESS_GROUP, 0x0800_0200);
        let mut cmd = std::process::Command::new("git");
        let _ = hide_windows_console(&mut cmd);
    }

    #[test]
    fn parses_whoami_sid_and_rejects_malformed() {
        assert_eq!(
            parse_whoami_user_sid(
                "\"COLUMBULA\\asecond\",\"S-1-5-21-3623811015-3361044348-30300820-1013\"\r\n"
            ),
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
        assert!(is_windows_reparse_point_attr(0x0400)); // FILE_ATTRIBUTE_REPARSE_POINT
        assert!(is_windows_reparse_point_attr(0x0410)); // DIRECTORY | REPARSE_POINT (junction/symlink)
    }

    #[cfg(windows)]
    #[test]
    fn a_directory_is_the_same_in_both_spellings_and_another_is_not() {
        let tmp = tempfile::tempdir().unwrap();
        let real = fs::canonicalize(tmp.path()).unwrap();
        let plain = canonical_path(tmp.path()).unwrap();
        assert!(real.to_str().unwrap().starts_with(r"\\?\") && !plain.to_str().unwrap().starts_with(r"\\"));
        assert!(is_respelled(&real, &plain) && !is_respelled(&plain, &real));
        // Without its prefix, Windows would take the one for the other.
        fs::create_dir(real.join("foo")).unwrap();
        fs::create_dir(real.join("foo.")).unwrap();
        assert_eq!(canonical_path(real.join("foo.")).unwrap(), real.join("foo."));
        assert_eq!(canonical_path(real.join("foo")).unwrap(), plain.join("foo"));
        assert!(!is_respelled(&real.join("foo."), &plain.join("foo")));
        fs::remove_dir(real.join("foo.")).unwrap();
    }

    #[test]
    fn what_is_in_a_directory_does_not_depend_on_the_prefix() {
        let long = "x".repeat(260);
        let below = |path: &str, dir: &str| {
            let names = names_below(Path::new(path), Path::new(dir))?;
            Some(names.iter().map(|n| n.to_str().unwrap()).collect::<Vec<_>>().join("|"))
        };
        for dir in [r"C:\vault", r"\\?\C:\vault", r"c:\vault"] {
            for (path, names) in [
                (format!(r"\\?\C:\vault\{long}"), Some(long.as_str())),
                (r"\\?\C:\vault\sub.\a".into(), Some("sub.|a")),
                (r"C:\vault\sub".into(), Some("sub")),
                (r"\\?\C:\vault".into(), Some("")),
                // These are others, whatever Windows would make of them without the prefix.
                (r"\\?\C:\vault.\sub".into(), None),
                (r"\\?\C:\vault2\sub".into(), None),
                (r"\\?\D:\vault\sub".into(), None),
                (r"C:\".into(), None),
                (r"\\?\UNC\C:\vault\sub".into(), None),
            ] {
                assert_eq!(below(&path, dir).as_deref(), names, "{path} in {dir}");
            }
        }
        assert_eq!(below(r"\\?\C:\a.\b", r"C:\").as_deref(), Some("a.|b"));
        assert_eq!(below("/a/b/c", "/a").as_deref(), Some("b|c"));
        assert_eq!(below("/ab", "/a"), None);
    }

    #[test]
    fn normalizes_windows_extended_drive_prefix_and_uses_dotnet_acl_without_get_acl_module() {
        assert_eq!(
            normalize_windows_drive_path(Path::new(r"\\?\C:\Users\runneradmin\AppData\Local\Temp\state")),
            PathBuf::from(r"C:\Users\runneradmin\AppData\Local\Temp\state")
        );
        assert_eq!(
            normalize_windows_drive_path(Path::new(r"\\?\d:\work\repo")),
            PathBuf::from(r"d:\work\repo")
        );
        // UNC extended paths, normal Windows paths, drive-relative paths, and Unix paths stay untouched.
        for unchanged in
            [r"\\?\UNC\server\share\dir", r"\\?\C:relative", r"C:\Users\dev\state", "/tmp/wovra-state"]
        {
            assert_eq!(
                normalize_windows_drive_path(Path::new(unchanged)),
                PathBuf::from(unchanged),
                "path {unchanged:?} must not be altered"
            );
        }

        for changed_by_windows in [
            r"\\?\C:\foo.",
            r"\\?\C:\foo ",
            r"\\?\C:\foo.\sub",
            r"\\?\C:\a \sub",
            r"\\?\C:\a\.\b",
            r"\\?\C:\a\..\b",
            r"\\?\C:\a\...",
            r"\\?\C:\a\\b",
            r"\\?\C:\a\",
            r"\\?\C:\a/b",
            r"\\?\C:\a:stream",
            r"\\?\C:\con",
            r"\\?\C:\NUL\sub",
            r"\\?\C:\a\aux.txt",
            r"\\?\C:\a\Prn .tar.gz",
            r"\\?\C:\com1",
            r"\\?\C:\LPT9.log",
            r"\\?\C:\COM²",
            r"\\?\C:\CONOUT$",
        ] {
            let path = Path::new(changed_by_windows);
            assert_eq!(normalize_windows_drive_path(path), path);
            assert_eq!(path_spellings(path), [changed_by_windows, changed_by_windows]);
        }
        for harmless in [r"C:\", r"C:\.git", r"C:\a.b\ c", r"C:\console\com\com10\lpt", r"C:\nul1\工作"] {
            let verbatim = format!(r"\\?\{harmless}");
            assert_eq!(normalize_windows_drive_path(Path::new(&verbatim)), Path::new(harmless));
            for path in [harmless, &verbatim] {
                assert_eq!(path_spellings(Path::new(path)), [harmless, &verbatim]);
            }
        }
        let long = |n: usize| format!(r"\\?\C:\{}", "长".repeat(n));
        assert_eq!(normalize_windows_drive_path(Path::new(&long(244))).to_str().unwrap(), &long(244)[4..]);
        assert_eq!(normalize_windows_drive_path(Path::new(&long(245))), Path::new(&long(245)));
        assert_eq!(path_spellings(Path::new("/tmp/a")), ["/tmp/a", "/tmp/a"]);

        // The spelling alone proves nothing: neither of these exists here.
        assert!(!is_respelled(Path::new(r"\\?\C:\no\such"), Path::new(r"C:\no\such")));
        // It could be spelled in another way. That it is not means that this was not proven.
        assert!(!is_respelled(Path::new(r"\\?\C:\no\such"), Path::new(r"\\?\C:\no\such")));
        for only in [r"C:\no\such", r"\\?\C:\no\such.", r"\\?\UNC\server\share", "/no/such"] {
            assert!(is_respelled(Path::new(only), Path::new(only)), "{only}");
        }
        let tmp = tempfile::tempdir().unwrap();
        assert!(!is_respelled(tmp.path(), &tmp.path().join("..")));

        // Scripts MUST use built-in .NET Directory/File::{Get,Set}AccessControl, dynamically purge
        // all unrelated explicit ACEs, and NEVER depend on Get-Acl / Set-Acl / Microsoft.PowerShell.Security!
        for script in [WINDOWS_ACL_INSPECT_PS_SCRIPT, WINDOWS_ACL_HARDEN_PS_SCRIPT] {
            assert!(
                !script.contains("Get-Acl") && !script.contains("Set-Acl"),
                "ACL script must not call Get-Acl or Set-Acl: {script}"
            );
            assert!(
                !script.contains("Microsoft.PowerShell.Security"),
                "ACL script must not depend on Microsoft.PowerShell.Security: {script}"
            );
            assert!(script.contains("[System.IO.Directory]::GetAccessControl"));
            assert!(script.contains("[System.IO.File]::GetAccessControl"));
            assert!(script.contains("[System.Security.Principal.SecurityIdentifier]"));
        }
        assert!(WINDOWS_ACL_HARDEN_PS_SCRIPT.contains("SetAccessRuleProtection($true, $false)"));
        assert!(WINDOWS_ACL_HARDEN_PS_SCRIPT.contains("PurgeAccessRules("));
        assert!(WINDOWS_ACL_HARDEN_PS_SCRIPT.contains("[System.IO.Directory]::SetAccessControl"));
        assert!(WINDOWS_ACL_HARDEN_PS_SCRIPT.contains("[System.IO.File]::SetAccessControl"));
        assert!(
            !WINDOWS_ACL_HARDEN_PS_SCRIPT.contains("S-1-5-18"),
            "must purge dynamically without hardcoding allow/deny SIDs"
        );
    }

    #[test]
    fn windows_owner_only_acl_verifier_requires_exact_full_sid_and_rejects_domain_rid500_collision_and_extra_aces()
     {
        let me = "S-1-5-21-3623811015-3361044348-30300820-1013";
        // Exclusive protected DACL owned by exact full current user SID -> PASS
        let ok_report = format!("OWNER={me}\r\nPROTECTED=true\r\nACE={me}|Allow|false\r\n");
        assert!(verify_windows_owner_only_acl(&ok_report, me).is_ok());
        assert_eq!(parse_windows_acl_owner_sid(&ok_report), Some(me));

        // Distinct domain/machine prefixes sharing RID -500 MUST NEVER match!
        let local_admin = "S-1-5-21-111-222-333-500";
        let domain_admin = "S-1-5-21-999-888-777-500";
        let local_admin_report =
            format!("OWNER={local_admin}\nPROTECTED=true\nACE={local_admin}|Allow|false\n");
        assert!(verify_windows_owner_only_acl(&local_admin_report, local_admin).is_ok());
        let err_diff_domain = verify_windows_owner_only_acl(&local_admin_report, domain_admin).unwrap_err();
        assert!(err_diff_domain.contains("ERR_UNSAFE_DIR_ACL"), "got {err_diff_domain}");
        let err_diff_domain_ace = verify_windows_owner_only_acl(
            &format!("OWNER={domain_admin}\nPROTECTED=true\nACE={local_admin}|Allow|false\n"),
            domain_admin,
        )
        .unwrap_err();
        assert!(err_diff_domain_ace.contains("ERR_UNSAFE_DIR_ACL"), "got {err_diff_domain_ace}");

        // Owner extraction identifies `BUILTIN\Administrators` (`S-1-5-32-544`) for `/setowner` normalization,
        // while `verify_windows_owner_only_acl` strictly rejects `S-1-5-32-544` as final owner!
        let ba_report =
            format!("OWNER={WINDOWS_BUILTIN_ADMINISTRATORS_SID}\nPROTECTED=true\nACE={me}|Allow|false\n");
        assert_eq!(parse_windows_acl_owner_sid(&ba_report), Some(WINDOWS_BUILTIN_ADMINISTRATORS_SID));
        assert!(verify_windows_owner_only_acl(&ba_report, me).is_err());

        // Short aliases (`LA`, `BA`), extra explicit ACEs (`Users` S-1-5-32-545, `Everyone` S-1-1-0,
        // `Authenticated Users` S-1-5-11, `Administrators` S-1-5-32-544, other user SID), Deny ACE,
        // inherited ACE, unprotected DACL, or malformed lines -> MUST FAIL with ERR_UNSAFE_DIR_ACL!
        for bad in [
            "OWNER=LA\nPROTECTED=true\nACE=LA|Allow|false\n".to_string(),
            format!("OWNER={me}\nPROTECTED=true\nACE=LA|Allow|false\n"),
            format!("OWNER={me}\nPROTECTED=true\nACE={me}|Allow|false\nACE=S-1-5-32-545|Allow|false\n"),
            format!("OWNER={me}\nPROTECTED=true\nACE={me}|Allow|false\nACE=S-1-1-0|Allow|false\n"),
            format!("OWNER={me}\nPROTECTED=true\nACE={me}|Allow|false\nACE=S-1-5-11|Allow|false\n"),
            format!(
                "OWNER={me}\nPROTECTED=true\nACE={me}|Allow|false\nACE={WINDOWS_BUILTIN_ADMINISTRATORS_SID}|Allow|false\n"
            ),
            format!(
                "OWNER={me}\nPROTECTED=true\nACE={me}|Allow|false\nACE=S-1-5-21-3623811015-3361044348-30300820-1099|Allow|false\n"
            ),
            // Wrong owner SID
            format!(
                "OWNER=S-1-5-21-3623811015-3361044348-30300820-9999\nPROTECTED=true\nACE={me}|Allow|false\n"
            ),
            // Deny ACE
            format!("OWNER={me}\nPROTECTED=true\nACE={me}|Deny|false\n"),
            // Unprotected inheritance
            format!("OWNER={me}\nPROTECTED=false\nACE={me}|Allow|false\n"),
            // Inherited ACE
            format!("OWNER={me}\nPROTECTED=true\nACE={me}|Allow|true\n"),
            // Missing ACE
            format!("OWNER={me}\nPROTECTED=true\n"),
            // Garbage / unparseable line
            format!("OWNER={me}\nPROTECTED=true\nACE={me}|Allow|false\nEXTRA=1\n"),
            String::new(),
        ] {
            let err = verify_windows_owner_only_acl(&bad, me).unwrap_err();
            assert!(err.contains("ERR_UNSAFE_DIR_ACL"), "expected ERR_UNSAFE_DIR_ACL for {bad:?}, got {err}");
        }
    }
}
