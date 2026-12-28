//! Controlled file access for Workers and desktop tools (ADR §5.5).
//!
//! [`RelPath`] turns any requested path into validated components plus a comparison key that
//! folds case and invisible characters, so `.ENV`, `.e\u{200d}nv` and `.env` are one name.
//! [`WorkspaceGuard`] holds separate read and write allowlists and performs the I/O itself:
//! it never hands out a path that someone could swap between the check and the use.
//!
//! The root is opened once and held as a directory handle. Every later step, down to the
//! temporary file, the final rename and the cleanup after a failure, starts from that handle
//! and moves one component at a time without following links. The path the root was opened
//! by is only used for display and for noticing that something else now lives there.

use crate::{
    dirfd::{Dir, FileKind, FileStat, stat_file},
    error::{ErrorCode, M1Error, Result, fail},
    fault,
    util::{clip, is_windows_reserved},
};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

const DENIED_SEGMENTS: &[&str] = &[
    ".git",
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".docker",
    ".codex",
    ".tokenvane-signing",
    "docker.sock",
    "orbstack.sock",
];
const DENIED_FILENAMES: &[&str] =
    &[".env", ".netrc", ".git-credentials", ".pypirc", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"];
const DENIED_EXTENSIONS: &[&str] = &["pem", "key", "p12", "p8", "pfx", "mobileprovision", "keystore", "jks"];

const TEMP_SUFFIX: &str = ".wovra-tmp";
/// Directory with the project's own check commands. Workers may read but never change it.
pub const PROJECT_CONFIG_DIR: &str = ".wovra";
/// Deeper trees are refused; the walk keeps one handle open per level.
const MAX_TREE_DEPTH: usize = 64;

/// Case- and invisibility-insensitive comparison key of one component.
///
/// Upper-then-lower mapping also folds characters such as `ſ` and the Kelvin sign that a
/// case-insensitive APFS or NTFS volume treats as ASCII letters.
fn fold(component: &str) -> String {
    component
        .chars()
        .filter(|c| !matches!(*c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'))
        .collect::<String>()
        .to_lowercase()
        .to_uppercase()
        .to_lowercase()
}

/// Characters whose Unicode normalisation cannot change. Anything else might be spelled in
/// two ways, so overlap checks treat such components as matching everything.
fn normalisation_stable(component: &str) -> bool {
    component.chars().all(|c| {
        c.is_ascii()
            || matches!(c, '\u{4e00}'..='\u{9fff}' | '\u{3400}'..='\u{4dbf}' | '\u{3001}'..='\u{3003}')
    })
}

/// A validated path relative to a workspace root. The root itself has no components.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelPath {
    components: Vec<String>,
    keys: Vec<String>,
}

impl RelPath {
    /// Applies the union of Unix and Windows rules on every platform, so a path accepted on a
    /// Mac can never mean something else when the same task runs on Windows.
    pub fn parse(raw: &str) -> Result<Self> {
        let deny = |why: &str| fail(ErrorCode::PathDenied, format!("path {:?} {why}", clip(raw, 160)));
        if raw.is_empty() {
            return deny("is empty");
        }
        if raw.starts_with('/') || raw.starts_with('~') {
            return deny("is not relative to the workspace");
        }
        if raw.contains('\\') {
            return deny("uses a backslash or UNC form");
        }
        if raw.contains(':') {
            return deny("contains a drive letter or stream name");
        }
        if raw.chars().any(char::is_control) {
            return deny("contains a control character");
        }
        let mut components = Vec::new();
        for part in raw.split('/') {
            match part {
                "" | "." => continue,
                ".." => return deny("leaves the workspace"),
                _ => {}
            }
            if part.ends_with('.') || part.ends_with(' ') || part.starts_with(' ') {
                return deny("has a component Windows would rename");
            }
            if is_windows_reserved(part) {
                return deny("names a Windows device");
            }
            let bytes = part.as_bytes();
            if bytes.windows(2).any(|w| w[0] == b'~' && w[1].is_ascii_digit()) && part.len() <= 12 {
                return deny("looks like a Windows short name");
            }
            components.push(part.to_owned());
        }
        let keys = components.iter().map(|c| fold(c)).collect();
        Ok(Self { components, keys })
    }

    /// Parses one allowlist entry. Globs are refused rather than silently matched literally.
    pub fn parse_pattern(raw: &str) -> Result<Self> {
        let raw = raw.trim();
        let bad =
            |why: String| fail(ErrorCode::PatternInvalid, format!("allowed path {:?} {why}", clip(raw, 160)));
        if raw.contains(['*', '?']) {
            return bad("uses a wildcard; list directories or files instead".into());
        }
        let path = match Self::parse(raw) {
            Ok(p) => p,
            Err(e) => return bad(format!("is invalid: {}", e.message())),
        };
        if let Some(why) = path.sensitive() {
            return bad(why);
        }
        Ok(path)
    }

    pub fn is_root(&self) -> bool {
        self.components.is_empty()
    }

    pub fn display(&self) -> String {
        if self.is_root() { ".".into() } else { self.components.join("/") }
    }

    /// Folded form used to detect names that collide on case-insensitive volumes.
    pub fn key(&self) -> String {
        self.keys.join("/")
    }

    pub fn is_within(&self, prefix: &RelPath) -> bool {
        self.keys.starts_with(&prefix.keys)
    }

    /// True when either path may contain the other. Errs towards `true`.
    pub fn overlaps(&self, other: &RelPath) -> bool {
        self.keys
            .iter()
            .zip(&other.keys)
            .all(|(a, b)| a == b || !normalisation_stable(a) || !normalisation_stable(b))
    }

    /// Why this path names credentials, repository internals or a container socket, if it does.
    pub fn sensitive(&self) -> Option<String> {
        if let Some(seg) = self.keys.iter().find(|k| DENIED_SEGMENTS.contains(&k.as_str())) {
            return Some(format!("contains protected segment {seg:?}"));
        }
        // Every component is checked, so a directory called `.env.d` is protected as well.
        for key in &self.keys {
            if DENIED_FILENAMES.contains(&key.as_str()) || key.starts_with(".env.") {
                return Some(format!("names credential file {key:?}"));
            }
            if let Some((_, ext)) = key.rsplit_once('.')
                && DENIED_EXTENSIONS.contains(&ext)
            {
                return Some(format!("has secret or certificate extension .{ext}"));
            }
        }
        None
    }
}

/// Whether two `allowed_paths` lists could touch the same file (ADR §5.5).
pub fn paths_overlap(a: &[RelPath], b: &[RelPath]) -> bool {
    a.iter().any(|x| b.iter().any(|y| x.overlaps(y)))
}

pub fn parse_patterns(raw: &[String]) -> Result<Vec<RelPath>> {
    raw.iter().map(|p| RelPath::parse_pattern(p)).collect()
}

#[derive(Debug, Clone)]
pub struct DirEntryInfo {
    pub name: String,
    pub path: RelPath,
    /// Links and special files are shown, never opened.
    pub kind: FileKind,
    pub len: u64,
}

#[derive(Debug)]
struct Root {
    dir: Arc<Dir>,
    path: PathBuf,
    id: (u64, u64),
}

#[derive(Debug, Clone)]
pub struct WorkspaceGuard {
    root: Arc<Root>,
    read: Vec<RelPath>,
    write: Vec<RelPath>,
}

impl WorkspaceGuard {
    /// Opens and pins `root`. `allowed_read` and `allowed_write` are independent and both deny
    /// when empty. Use `"."` to allow the whole workspace.
    pub fn new(root: impl AsRef<Path>, allowed_read: &[String], allowed_write: &[String]) -> Result<Self> {
        let unavailable =
            |e: io::Error| M1Error::new(ErrorCode::PathDenied, format!("workspace root is unavailable: {e}"));
        let path = fs::canonicalize(root.as_ref()).map_err(unavailable)?;
        let dir = Dir::open(&path).map_err(unavailable)?;
        let id = dir.stat().map_err(unavailable)?.id();
        let guard = Self {
            root: Arc::new(Root { dir: Arc::new(dir), path, id }),
            read: parse_patterns(allowed_read)?,
            write: parse_patterns(allowed_write)?,
        };
        guard.verify_root()?;
        Ok(guard)
    }

    pub fn read_only(root: impl AsRef<Path>) -> Result<Self> {
        Self::new(root, &[".".into()], &[])
    }

    /// Where the root was when it was opened.
    pub fn root(&self) -> &Path {
        &self.root.path
    }

    /// `(device, inode)` of the held root.
    pub fn root_id(&self) -> (u64, u64) {
        self.root.id
    }

    /// Fails if the root's path now names something else. Access through the handle would
    /// still reach the original directory, but the user would be shown the wrong place.
    pub fn verify_root(&self) -> Result<()> {
        let same = fs::symlink_metadata(&self.root.path).is_ok_and(|m| m.is_dir())
            && crate::util::path_dev_ino(&self.root.path).is_ok_and(|id| id == self.root.id);
        if same {
            return Ok(());
        }
        fail(
            ErrorCode::WorkspaceBindingMismatch,
            "the workspace directory was moved or replaced since it was opened",
        )
    }

    /// Accepts a relative path, or an absolute one that lexically starts with the root
    /// (supporting both Unix `/...` and Windows drive-letter `C:\...` / `\\?\C:\...` roots).
    pub fn parse(&self, requested: &str) -> Result<RelPath> {
        if requested.starts_with('/')
            && let Ok(rest) = Path::new(requested).strip_prefix(&self.root.path)
        {
            let rest = rest.to_str().unwrap_or_default();
            return RelPath::parse(if rest.is_empty() { "." } else { rest });
        }
        #[cfg(windows)]
        if let Some(rel) = normalize_windows_subpath(&self.root.path.to_string_lossy(), requested) {
            return RelPath::parse(&rel);
        }
        RelPath::parse(requested)
    }

    pub fn check_read(&self, requested: &str) -> Result<RelPath> {
        let path = self.parse(requested)?;
        self.deny_sensitive(&path)?;
        if !self.read.iter().any(|p| path.is_within(p)) {
            return fail(
                ErrorCode::PathDenied,
                format!("reading {:?} is outside allowed_read_paths", path.display()),
            );
        }
        Ok(path)
    }

    pub fn check_write(&self, requested: &str) -> Result<RelPath> {
        let path = self.parse(requested)?;
        self.deny_sensitive(&path)?;
        if path.keys.first().is_some_and(|k| k == PROJECT_CONFIG_DIR) {
            return fail(ErrorCode::WriteDenied, "the project's check commands cannot be changed by a task");
        }
        if path.is_root() || !self.write.iter().any(|p| path.is_within(p)) {
            return fail(
                ErrorCode::WriteDenied,
                format!("writing {:?} is outside allowed_write_paths", path.display()),
            );
        }
        Ok(path)
    }

    fn deny_sensitive(&self, path: &RelPath) -> Result<()> {
        match path.sensitive() {
            Some(why) => fail(ErrorCode::PathDenied, format!("path {:?} {why}", path.display())),
            None => Ok(()),
        }
    }

    /// Handle of the directory holding the last component of `path`, and that component.
    fn parent<'a>(&self, path: &'a RelPath, create: bool) -> Result<(Arc<Dir>, &'a str)> {
        let Some((name, above)) = path.components.split_last() else {
            return fail(ErrorCode::InvalidArgument, "the workspace root is not a file");
        };
        let mut dir = Arc::clone(&self.root.dir);
        for c in above {
            if create {
                match dir.make_dir(c) {
                    Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e.into()),
                    _ => {}
                }
            }
            dir = Arc::new(open_child(&dir, c, path)?);
        }
        Ok((dir, name))
    }

    fn directory(&self, path: &RelPath) -> Result<Arc<Dir>> {
        if path.is_root() {
            return Ok(Arc::clone(&self.root.dir));
        }
        let (parent, name) = self.parent(path, false)?;
        Ok(Arc::new(open_child(&parent, name, path)?))
    }

    /// Opens a regular, singly linked file inside the read allowlist.
    pub fn open_read(&self, requested: &str) -> Result<File> {
        let path = self.check_read(requested)?;
        if path.is_root() {
            return fail(ErrorCode::SpecialFileDenied, "\".\" is not a regular file");
        }
        let (dir, name) = self.parent(&path, false)?;
        // Looked at before opening, because opening a device can already have an effect.
        let seen = entry_stat(&dir, name, &path)?;
        reject_special(&seen, &path)?;
        let file = dir.open_file(name).map_err(|e| denied(&path, &e))?;
        let opened = stat_file(&file)?;
        reject_special(&opened, &path)?;
        if opened.id() != seen.id() {
            return fail(ErrorCode::LinkDenied, format!("{:?} changed while being opened", path.display()));
        }
        Ok(file)
    }

    pub fn read(&self, requested: &str, max: u64) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.open_read(requested)?.take(max).read_to_end(&mut out)?;
        Ok(out)
    }

    pub fn read_to_string(&self, requested: &str) -> Result<String> {
        let mut out = String::new();
        self.open_read(requested)?.read_to_string(&mut out)?;
        Ok(out)
    }

    /// Creates or atomically replaces a file inside the write allowlist.
    pub fn write_string(&self, requested: &str, content: &str) -> Result<()> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let path = self.check_write(requested)?;
        let (dir, name) = self.parent(&path, true)?;
        let id = dir.stat()?.id();
        let old_mode = match dir.lstat(name) {
            Ok(meta) => {
                reject_special(&meta, &path)?;
                Some(meta.mode)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        let temp = format!(".{}-{}{TEMP_SUFFIX}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed));
        let result = (|| {
            let written = {
                let mut file = dir.create_file(&temp)?;
                file.write_all(content.as_bytes())?;
                if let Some(mode) = old_mode {
                    set_mode(&file, mode)?;
                }
                file.sync_all()?;
                stat_file(&file)?.id()
                // `file` handle is explicitly closed BEFORE `dir.rename` so Windows `share_mode(0)`
                // never blocks atomic replacement (P0-1)!
            };
            // The handle already keeps the write in the approved directory. Looking the path up
            // again only tells whether that directory is still where the caller thinks it is.
            let in_place = || -> Result<bool> { Ok(self.parent(&path, false)?.0.stat()?.id() == id) };
            if !in_place()? {
                return fail(
                    ErrorCode::LinkDenied,
                    format!("{:?} changed while being written", path.display()),
                );
            }
            fault::hit("sandbox.before_rename", &path.display())?;
            dir.rename(&temp, name)?;
            if dir.lstat(name)?.id() != written || !in_place()? {
                return fail(
                    ErrorCode::LinkDenied,
                    format!("{:?} was swapped during replacement", path.display()),
                );
            }
            Ok(())
        })();
        if result.is_err() {
            // Already gone if the rename went through.
            let _ = dir.unlink(&temp);
            return result;
        }
        dir.sync()?;
        Ok(())
    }

    /// Metadata of an entry that is a directory or an allowed regular file.
    pub fn stat(&self, requested: &str) -> Result<(RelPath, FileStat)> {
        let path = self.check_read(requested)?;
        if path.is_root() {
            let meta = self.root.dir.stat()?;
            return Ok((path, meta));
        }
        let (dir, name) = self.parent(&path, false)?;
        let meta = entry_stat(&dir, name, &path)?;
        if !meta.is_dir() {
            reject_special(&meta, &path)?;
        }
        Ok((path, meta))
    }

    /// Lists one directory, leaving out protected names and anything outside the allowlist.
    pub fn list_dir(&self, requested: &str) -> Result<Vec<DirEntryInfo>> {
        let (path, meta) = self.stat(requested)?;
        if !meta.is_dir() {
            return fail(ErrorCode::InvalidArgument, format!("{:?} is not a directory", path.display()));
        }
        let dir = self.directory(&path)?;
        let mut out = Vec::new();
        for name in dir.names()? {
            let Ok(name) = String::from_utf8(name) else { continue };
            let child = if path.is_root() { name.clone() } else { format!("{}/{name}", path.display()) };
            let Ok(child) = self.check_read(&child) else { continue };
            let meta = match dir.lstat(&name) {
                Ok(m) => m,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            out.push(DirEntryInfo { name, path: child, kind: meta.kind, len: meta.len });
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// State of each listed file, `None` where it does not exist. A link, a second hard link or
    /// a special file is refused exactly as [`WorkspaceGuard::open_read`] would refuse it.
    pub(crate) fn inspect(&self, files: &[String]) -> Result<Vec<Option<FileStat>>> {
        let mut last: Option<(Vec<String>, Option<Arc<Dir>>)> = None;
        let mut out = Vec::with_capacity(files.len());
        for file in files {
            let path = self.check_read(file)?;
            let Some((name, above)) = path.components.split_last() else { continue };
            // Listings are sorted, so neighbours usually share their directory.
            if last.as_ref().is_none_or(|(dir, _)| dir != above) {
                let dir = match self.parent(&path, false) {
                    Ok((dir, _)) => Some(dir),
                    // A parent that is gone or became a file means the tracked file was removed.
                    Err(e) if e.code() == ErrorCode::PathDenied => None,
                    Err(e) => return Err(e),
                };
                last = Some((above.to_vec(), dir));
            }
            let dir = last.as_ref().and_then(|(_, d)| d.as_ref());
            out.push(match dir.map(|d| d.lstat(name)) {
                None => None,
                Some(Err(e)) if e.kind() == io::ErrorKind::NotFound => None,
                Some(Err(e)) => return Err(denied(&path, &e)),
                // Replaced by a directory: Git reports a deletion and reads nothing.
                Some(Ok(meta)) if meta.is_dir() => None,
                Some(Ok(meta)) => {
                    reject_special(&meta, &path)?;
                    Some(meta)
                }
            });
        }
        Ok(out)
    }

    /// Walks the whole tree and refuses links, special files, undecodable or protected names.
    /// Returns every regular file as a relative path.
    pub fn audit_tree(&self) -> Result<Vec<String>> {
        let mut files = Vec::new();
        self.audit_dir(&self.root.dir, "", 0, &mut files)?;
        files.sort();
        Ok(files)
    }

    fn audit_dir(&self, dir: &Dir, prefix: &str, depth: usize, files: &mut Vec<String>) -> Result<()> {
        if depth > MAX_TREE_DEPTH {
            return fail(ErrorCode::PathDenied, format!("{prefix:?} is nested too deeply"));
        }
        for name in dir.names()? {
            let name = match String::from_utf8(name) {
                Ok(n) => n,
                Err(e) => {
                    let shown = String::from_utf8_lossy(e.as_bytes()).into_owned();
                    return fail(ErrorCode::PathDenied, format!("undecodable file name {shown:?}"));
                }
            };
            let rel = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
            let path = RelPath::parse(&rel)?;
            self.deny_sensitive(&path)?;
            let meta = entry_stat(dir, &name, &path)?;
            if meta.is_dir() {
                self.audit_dir(&open_child(dir, &name, &path)?, &rel, depth + 1, files)?;
            } else {
                reject_special(&meta, &path)?;
                files.push(rel);
            }
        }
        Ok(())
    }
}

fn denied(path: &RelPath, e: &io::Error) -> M1Error {
    M1Error::new(ErrorCode::PathDenied, format!("cannot access {:?}: {e}", path.display()))
}

fn entry_stat(dir: &Dir, name: &str, path: &RelPath) -> Result<FileStat> {
    dir.lstat(name).map_err(|e| denied(path, &e))
}

/// Opens one directory level without following links and says why if that is refused.
fn open_child(dir: &Dir, name: &str, path: &RelPath) -> Result<Dir> {
    dir.child(name).or_else(|e| match dir.lstat(name).map(|m| m.kind) {
        Ok(FileKind::Symlink) => {
            fail(ErrorCode::LinkDenied, format!("{:?} passes through a symbolic link", path.display()))
        }
        Ok(FileKind::File | FileKind::Other) => {
            fail(ErrorCode::PathDenied, format!("{:?} passes through a non-directory", path.display()))
        }
        _ => Err(denied(path, &e)),
    })
}

/// Only a regular file with exactly one name passes. The metadata never follows links, so a
/// dangling symlink is seen as a link instead of a missing file.
fn reject_special(meta: &FileStat, path: &RelPath) -> Result<()> {
    match meta.kind {
        FileKind::Symlink => fail(ErrorCode::LinkDenied, format!("{:?} is a symbolic link", path.display())),
        FileKind::File if meta.links > 1 => {
            fail(ErrorCode::LinkDenied, format!("{:?} has {} hard links", path.display(), meta.links))
        }
        FileKind::File => Ok(()),
        _ => fail(ErrorCode::SpecialFileDenied, format!("{:?} is not a regular file", path.display())),
    }
}

#[cfg(unix)]
fn set_mode(file: &File, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn set_mode(_: &File, _: u32) -> io::Result<()> {
    Ok(())
}

/// Normalizes a Windows absolute path that strictly resides inside `root` into a forward-slash
/// relative path suitable for [`RelPath::parse`]. Returns `None` for UNC network shares, cross-drive
/// paths, paths outside `root`, or paths containing `:` after the drive prefix (NTFS ADS!).
pub fn normalize_windows_subpath(root: &str, requested: &str) -> Option<String> {
    fn strip_verbatim(s: &str) -> &str {
        s.strip_prefix(r"\\?\").unwrap_or(s)
    }
    let root_norm = strip_verbatim(root).replace('\\', "/");
    let req_norm = strip_verbatim(requested).replace('\\', "/");
    // Must be a drive-letter absolute path (`X:/...`), never a UNC share (`//server/share`).
    let is_drive_abs = |s: &str| -> bool {
        let b = s.as_bytes();
        b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'/'
    };
    if !is_drive_abs(&root_norm) || !is_drive_abs(&req_norm) {
        return None;
    }
    // Reject NTFS alternate data streams (any second `:` after the drive letter).
    if req_norm[2..].contains(':') {
        return None;
    }
    let root_trimmed = root_norm.trim_end_matches('/');
    let root_fold = root_trimmed.to_ascii_lowercase();
    let req_fold = req_norm.to_ascii_lowercase();
    if req_fold == root_fold || req_fold == format!("{root_fold}/") {
        return Some(".".into());
    }
    let prefix = format!("{root_fold}/");
    if !req_fold.starts_with(&prefix) {
        return None;
    }
    let rel = &req_norm[root_trimmed.len() + 1..];
    Some(if rel.is_empty() { ".".into() } else { rel.to_owned() })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn denied(raw: &str) -> ErrorCode {
        match RelPath::parse(raw) {
            Err(e) => e.code(),
            Ok(p) => panic!("{raw:?} accepted as {p:?}"),
        }
    }

    #[test]
    fn windows_and_unix_escapes_are_rejected_on_every_platform() {
        for raw in [
            "",
            "/etc/passwd",
            "~/x",
            "../x",
            "a/../../x",
            "a/..",
            "C:\\Windows",
            "C:/Windows",
            "c:x",
            "\\\\server\\share\\x",
            "\\\\?\\C:\\x",
            "//./pipe/x\\y",
            "a\\b",
            "file.txt:stream",
            "file.txt::$DATA",
            "CON",
            "con.txt",
            "a/NUL",
            "aux.tar.gz",
            "COM1",
            "lpt9.log",
            "COM¹",
            "CONIN$",
            "a/trailing.",
            "a/trailing ",
            "GIT~1",
            "PROGRA~1/x",
            "a\0b",
            "a\nb",
        ] {
            assert_eq!(denied(raw), ErrorCode::PathDenied, "{raw:?}");
        }
        for ok in ["src/lib.rs", "./a//b/", "文档/说明.md", "com10.txt", "console/x", "[id].tsx", "a~b"] {
            RelPath::parse(ok).unwrap();
        }
        assert_eq!(RelPath::parse("./a//b/").unwrap().display(), "a/b");
    }

    #[test]
    fn windows_subpath_normalizer_accepts_root_children_and_blocks_escapes_unc_and_ads() {
        let root = r"\\?\C:\Users\Dev\Repo";
        // Case-insensitive match inside root (normalizes backslashes -> forward slashes for RelPath)
        assert_eq!(
            normalize_windows_subpath(root, r"c:\users\dev\repo\src\main.rs").as_deref(),
            Some("src/main.rs")
        );
        assert_eq!(normalize_windows_subpath(root, r"\\?\C:\Users\Dev\Repo").as_deref(), Some("."));
        // Cross-drive, sibling prefix confusion, UNC shares, and NTFS ADS must all return None
        for bad in [
            r"D:\Users\Dev\Repo\src\main.rs",
            r"C:\Users\Dev\Repo2\src\main.rs",
            r"\\server\share\src\main.rs",
            r"\\?\UNC\server\share\a.txt",
            r"C:\Users\Dev\Repo\file.txt:hidden_stream",
            r"C:\Users\Dev\Repo\file.txt::$DATA",
        ] {
            assert_eq!(normalize_windows_subpath(root, bad), None, "must reject {bad:?}");
        }
        // Traversal or Windows reserved device names inside the normalized path are still rejected by RelPath::parse
        let traversed = normalize_windows_subpath(root, r"C:\Users\Dev\Repo\..\secret.txt").unwrap();
        assert_eq!(denied(&traversed), ErrorCode::PathDenied);
        let reserved = normalize_windows_subpath(root, r"C:\Users\Dev\Repo\sub\NUL.txt").unwrap();
        assert_eq!(denied(&reserved), ErrorCode::PathDenied);
    }

    #[test]
    fn sensitive_names_match_through_case_and_unicode_aliases() {
        for raw in [
            ".env",
            ".ENV",
            ".env.local",
            ".Env.Production",
            "a/.git",
            ".GIT/config",
            "sub/.git/hooks/x",
            "x.PEM",
            "certs/a.Key",
            ".SSH/id",
            ".\u{17f}\u{17f}h/id",
            "a.\u{212a}ey",
            ".e\u{200d}nv",
            ".g\u{200c}it/config",
            ".aws/credentials",
            "id_rsa",
            ".netrc",
        ] {
            assert!(RelPath::parse(raw).unwrap().sensitive().is_some(), "{raw:?}");
        }
        for raw in ["env", "environment.ts", ".gitignore", ".github/x.yml", "keys.rs", "monkey", "a.key.rs"] {
            assert!(RelPath::parse(raw).unwrap().sensitive().is_none(), "{raw:?}");
        }
    }

    #[test]
    fn overlap_uses_normalised_keys() {
        let p = |s: &str| vec![RelPath::parse_pattern(s).unwrap()];
        assert!(paths_overlap(&p("src"), &p("./SRC//lib.rs")));
        assert!(paths_overlap(&p("."), &p("x")));
        assert!(!paths_overlap(&p("src/a"), &p("src/ab")));
        assert!(!paths_overlap(&p("文档"), &p("代码")));
        // The same word in composed and decomposed form must not run concurrently.
        assert!(paths_overlap(&p("caf\u{e9}/a"), &p("cafe\u{301}/a")));
        for bad in ["*", "src/**", "../x", "/abs", "", ".git", "a/.env.local"] {
            assert_eq!(RelPath::parse_pattern(bad).unwrap_err().code(), ErrorCode::PatternInvalid, "{bad}");
        }
    }

    #[cfg(unix)]
    mod fs_attacks {
        use super::*;
        use std::os::unix::{fs::symlink, net::UnixListener};

        struct Fixture {
            _dir: tempfile::TempDir,
            ws: PathBuf,
            outside: PathBuf,
            guard: WorkspaceGuard,
        }

        fn fixture() -> Fixture {
            let dir = tempfile::tempdir().unwrap();
            let base = fs::canonicalize(dir.path()).unwrap();
            let (ws, outside) = (base.join("ws"), base.join("outside"));
            fs::create_dir_all(ws.join("src")).unwrap();
            fs::create_dir(&outside).unwrap();
            fs::write(outside.join("marker"), "MARKER").unwrap();
            let guard = WorkspaceGuard::new(&ws, &["src".into()], &["src".into()]).unwrap();
            Fixture { _dir: dir, ws, outside, guard }
        }

        fn code<T: std::fmt::Debug>(r: Result<T>) -> ErrorCode {
            r.unwrap_err().code()
        }

        #[test]
        fn dangling_and_live_symlinks_are_never_followed() {
            let f = fixture();
            let created = f.outside.join("created-through-link");
            symlink(&created, f.ws.join("src/dangling")).unwrap();
            assert_eq!(code(f.guard.write_string("src/dangling", "x")), ErrorCode::LinkDenied);
            assert!(!created.exists());

            symlink(f.outside.join("marker"), f.ws.join("src/live")).unwrap();
            assert_eq!(code(f.guard.read_to_string("src/live")), ErrorCode::LinkDenied);
            assert_eq!(code(f.guard.write_string("src/live", "x")), ErrorCode::LinkDenied);

            symlink(&f.outside, f.ws.join("src/dir")).unwrap();
            assert_eq!(code(f.guard.read_to_string("src/dir/marker")), ErrorCode::LinkDenied);
            assert_eq!(code(f.guard.write_string("src/dir/new", "x")), ErrorCode::LinkDenied);
            assert_eq!(code(f.guard.audit_tree()), ErrorCode::LinkDenied);
            assert_eq!(fs::read_dir(&f.outside).unwrap().count(), 1);
        }

        #[test]
        fn hard_links_and_special_files_are_rejected() {
            let f = fixture();
            fs::hard_link(f.outside.join("marker"), f.ws.join("src/hard")).unwrap();
            assert_eq!(code(f.guard.read_to_string("src/hard")), ErrorCode::LinkDenied);
            assert_eq!(code(f.guard.write_string("src/hard", "x")), ErrorCode::LinkDenied);
            assert_eq!(fs::read_to_string(f.outside.join("marker")).unwrap(), "MARKER");
            fs::remove_file(f.ws.join("src/hard")).unwrap();

            let status = std::process::Command::new("mkfifo").arg(f.ws.join("src/fifo")).status().unwrap();
            assert!(status.success());
            assert_eq!(code(f.guard.read_to_string("src/fifo")), ErrorCode::SpecialFileDenied);
            fs::remove_file(f.ws.join("src/fifo")).unwrap();

            // A short path keeps the socket name under the platform limit.
            let short = tempfile::Builder::new().prefix("w").tempdir_in("/tmp").unwrap();
            let _sock = UnixListener::bind(short.path().join("s")).unwrap();
            let guard = WorkspaceGuard::new(short.path(), &[".".into()], &[".".into()]).unwrap();
            assert_eq!(code(guard.read_to_string("s")), ErrorCode::SpecialFileDenied);
            assert_eq!(code(guard.write_string("s", "x")), ErrorCode::SpecialFileDenied);
        }

        #[test]
        fn read_and_write_allowlists_are_separate_and_deny_by_default() {
            let f = fixture();
            fs::write(f.ws.join("README.md"), "r").unwrap();
            fs::write(f.ws.join("src/a.txt"), "a").unwrap();
            assert_eq!(code(f.guard.read_to_string("README.md")), ErrorCode::PathDenied);
            assert_eq!(code(f.guard.write_string("README.md", "x")), ErrorCode::WriteDenied);
            f.guard.write_string("src/new/deep.txt", "ok").unwrap();
            assert_eq!(f.guard.read_to_string("src/new/deep.txt").unwrap(), "ok");
            assert!(f.guard.audit_tree().unwrap().iter().all(|p| !p.contains(TEMP_SUFFIX)));

            let read_only = WorkspaceGuard::read_only(&f.ws).unwrap();
            assert_eq!(read_only.read_to_string("README.md").unwrap(), "r");
            assert_eq!(code(read_only.write_string("src/a.txt", "x")), ErrorCode::WriteDenied);
            let nothing = WorkspaceGuard::new(&f.ws, &[], &[]).unwrap();
            assert_eq!(code(nothing.read_to_string("README.md")), ErrorCode::PathDenied);

            let all = WorkspaceGuard::new(&f.ws, &[".".into()], &[".".into()]).unwrap();
            for name in [".env", ".ENV.local", ".Git/config", "src/k.PEM"] {
                assert_eq!(code(all.write_string(name, "x")), ErrorCode::PathDenied, "{name}");
            }
            assert_eq!(code(all.read_to_string("/etc/passwd")), ErrorCode::PathDenied);
        }

        #[test]
        fn a_replaced_root_is_noticed_and_never_reopened() {
            let f = fixture();
            fs::write(f.ws.join("src/a.txt"), "INSIDE").unwrap();
            fs::create_dir(f.outside.join("src")).unwrap();
            fs::write(f.outside.join("src/a.txt"), "OUTSIDE").unwrap();
            f.guard.verify_root().unwrap();
            let moved = f.ws.with_file_name("moved");
            fs::rename(&f.ws, &moved).unwrap();
            symlink(&f.outside, &f.ws).unwrap();
            assert_eq!(code(f.guard.verify_root()), ErrorCode::WorkspaceBindingMismatch);
            // Even a caller that skipped the check only reaches the directory it was given.
            assert_eq!(f.guard.read_to_string("src/a.txt").unwrap(), "INSIDE");
            f.guard.write_string("src/a.txt", "NEW").unwrap();
            assert_eq!(fs::read_to_string(moved.join("src/a.txt")).unwrap(), "NEW");
            assert_eq!(fs::read_to_string(f.outside.join("src/a.txt")).unwrap(), "OUTSIDE");
        }

        /// The directory is swapped for a link at the last possible moment: after every check
        /// and before the rename. Once more with a rename that fails.
        #[test]
        fn a_directory_swapped_right_before_the_rename_receives_nothing() {
            for fails in [false, true] {
                let f = fixture();
                fs::create_dir(f.ws.join("src/swap")).unwrap();
                fs::write(f.outside.join("t.txt"), "OUTSIDE").unwrap();
                let (dir, parked, outside) = (f.ws.join("src/swap"), f.ws.join("parked"), f.outside.clone());
                let name = if fails { "src/swap/fail.txt" } else { "src/swap/t.txt" };
                let _fault = fault::Fault::set("sandbox.before_rename", name, move || {
                    fs::rename(&dir, &parked).unwrap();
                    symlink(&outside, &dir).unwrap();
                    if fails { fail(ErrorCode::Io, "simulated") } else { Ok(()) }
                });
                let expected = if fails { ErrorCode::Io } else { ErrorCode::LinkDenied };
                assert_eq!(code(f.guard.write_string(name, "data")), expected);
                let mut outside: Vec<_> =
                    fs::read_dir(&f.outside).unwrap().map(|e| e.unwrap().file_name()).collect();
                outside.sort();
                assert_eq!(outside, ["marker", "t.txt"]);
                assert_eq!(fs::read_to_string(f.outside.join("t.txt")).unwrap(), "OUTSIDE");
                // The temporary file is removed from the directory it was really created in.
                let left: Vec<_> =
                    fs::read_dir(f.ws.join("parked")).unwrap().map(|e| e.unwrap().file_name()).collect();
                assert_eq!(left.iter().filter(|n| n.to_string_lossy().ends_with(TEMP_SUFFIX)).count(), 0);
                assert_eq!(left.len(), usize::from(!fails));
            }
        }

        #[test]
        fn tasks_cannot_change_the_projects_check_commands() {
            let f = fixture();
            let all = WorkspaceGuard::new(&f.ws, &[".".into()], &[".".into()]).unwrap();
            for name in [".wovra/verify.json", ".WOVRA/x"] {
                assert_eq!(code(all.write_string(name, "{}")), ErrorCode::WriteDenied, "{name}");
            }
        }

        /// A second thread keeps replacing `src/dir` by a symlink to `outside` and back.
        #[test]
        fn concurrent_parent_swap_never_reaches_outside() {
            use std::sync::atomic::AtomicBool;
            let f = fixture();
            fs::create_dir(f.ws.join("src/dir")).unwrap();
            fs::write(f.ws.join("src/dir/marker"), "INSIDE").unwrap();
            let stop = AtomicBool::new(false);
            std::thread::scope(|s| {
                s.spawn(|| {
                    let (dir, parked) = (f.ws.join("src/dir"), f.ws.join("src/parked"));
                    while !stop.load(Ordering::Relaxed) {
                        fs::rename(&dir, &parked).unwrap();
                        if symlink(&f.outside, &dir).is_ok() {
                            fs::remove_file(&dir).unwrap();
                        }
                        // The writer may have created the missing directory in the meantime.
                        while fs::rename(&parked, &dir).is_err() {
                            let _ = fs::remove_dir_all(&dir);
                        }
                    }
                });
                for i in 0..400 {
                    if let Ok(text) = f.guard.read_to_string("src/dir/marker") {
                        assert_eq!(text, "INSIDE");
                    }
                    let _ = f.guard.write_string(&format!("src/dir/w{}", i % 7), "data");
                }
                stop.store(true, Ordering::Relaxed);
            });
            let names: Vec<_> = fs::read_dir(&f.outside).unwrap().map(|e| e.unwrap().file_name()).collect();
            assert_eq!(names, ["marker"], "a write escaped the workspace");
            assert_eq!(fs::read_to_string(f.outside.join("marker")).unwrap(), "MARKER");
        }
    }

    #[test]
    fn atomic_write_create_overwrite_and_failed_rename_preserves_original() {
        let dir = tempfile::tempdir().unwrap();
        let ws = fs::canonicalize(dir.path()).unwrap();
        fs::create_dir_all(ws.join("src")).unwrap();
        let guard = WorkspaceGuard::new(&ws, &["src".into()], &["src".into()]).unwrap();

        // 1. Fresh creation
        guard.write_string("src/doc.txt", "version-1").unwrap();
        assert_eq!(guard.read_to_string("src/doc.txt").unwrap(), "version-1");

        // 2. Atomic overwrite (closes temp handle before rename; never deletes dst first)
        guard.write_string("src/doc.txt", "version-2").unwrap();
        assert_eq!(guard.read_to_string("src/doc.txt").unwrap(), "version-2");

        // 3. Failure right before rename leaves the original file 100% intact and cleans up temp
        {
            let _fault = fault::Fault::set("sandbox.before_rename", "src/doc.txt", || {
                fail(ErrorCode::Io, "simulated rename failure")
            });
            let err = guard.write_string("src/doc.txt", "version-3-aborted").unwrap_err();
            assert_eq!(err.code(), ErrorCode::Io);
        }
        assert_eq!(guard.read_to_string("src/doc.txt").unwrap(), "version-2");
        let left: Vec<_> = fs::read_dir(ws.join("src")).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(left.iter().filter(|n| n.to_string_lossy().ends_with(TEMP_SUFFIX)).count(), 0);
    }

    #[test]
    fn dir_rename_new_is_exclusive_and_file_identity_is_real() {
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let dir = Dir::open(&root).unwrap();

        {
            let mut f = dir.create_file("existing.txt").unwrap();
            f.write_all(b"ORIGINAL").unwrap();
            f.sync_all().unwrap();
        }
        {
            let mut f = dir.create_file("candidate.tmp").unwrap();
            f.write_all(b"NEW-CONTENT").unwrap();
            f.sync_all().unwrap();
        }

        // Exclusive rename must refuse to clobber an existing file and preserve ORIGINAL intact.
        let err = dir.rename_new("candidate.tmp", "existing.txt").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read_to_string(root.join("existing.txt")).unwrap(), "ORIGINAL");

        // Exclusive rename onto a fresh target succeeds.
        dir.rename_new("candidate.tmp", "published.txt").unwrap();
        assert_eq!(fs::read_to_string(root.join("published.txt")).unwrap(), "NEW-CONTENT");

        // Real volume/file identity & link count (never fake `(0, 0)`).
        let id_existing = crate::util::path_dev_ino(&root.join("existing.txt")).unwrap();
        let id_published = crate::util::path_dev_ino(&root.join("published.txt")).unwrap();
        assert_ne!(id_existing, (0, 0));
        assert_ne!(id_published, (0, 0));
        assert_ne!(id_existing, id_published);
        assert_eq!(id_existing, crate::util::path_dev_ino(&root.join("existing.txt")).unwrap());
        let st = dir.lstat("existing.txt").unwrap();
        assert_eq!(st.id(), id_existing);
        assert_eq!(st.links, 1);
    }
}
