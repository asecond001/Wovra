//! Git without a worktree, without the configuration of the repository it works for, and
//! without a way to change that repository.

use super::{baseline::object_format, git_safe};
use crate::{Result, RunnerError};
use std::{
    collections::BTreeMap,
    fs,
    io::Write as _,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

/// Commits made here carry this time, so that equal content gives equal ids.
const FIXED_DATE: &str = "1700000000 +0000";
const FIXED_NAME: &str = "Wovra Runner";
const FIXED_EMAIL: &str = "runner@wovra.local";

/// [`git_safe`], and deaf to the environment and to attributes. Looks for the repository only
/// in `cwd` itself: a directory without one must not lead to whatever repository is above it.
pub(super) fn git_plumbing(cwd: &Path) -> Command {
    let null_dev = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let mut cmd = git_safe(cwd);
    for var in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_NAMESPACE",
        "GIT_CONFIG",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_PARAMETERS",
        "GIT_EXTERNAL_DIFF",
        "GIT_DIFF_OPTS",
        "GIT_ATTR_SOURCE",
        "GIT_REPLACE_REF_BASE",
        "GIT_SHALLOW_FILE",
        "GIT_DEFAULT_HASH",
        "GIT_TRACE",
    ] {
        cmd.env_remove(var);
    }
    if let Some(parent) = cwd.parent() {
        cmd.env("GIT_CEILING_DIRECTORIES", parent);
    }
    cmd.env("GIT_ATTR_NOSYSTEM", "1")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_LITERAL_PATHSPECS", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("LC_ALL", "C")
        .env("GIT_AUTHOR_NAME", FIXED_NAME)
        .env("GIT_AUTHOR_EMAIL", FIXED_EMAIL)
        .env("GIT_AUTHOR_DATE", FIXED_DATE)
        .env("GIT_COMMITTER_NAME", FIXED_NAME)
        .env("GIT_COMMITTER_EMAIL", FIXED_EMAIL)
        .env("GIT_COMMITTER_DATE", FIXED_DATE);
    // Filters and merge drivers can only be switched off by name. That none runs is due to the
    // scratch repository having no configuration and to never checking anything out.
    for setting in [
        "core.autocrlf=false",
        "core.symlinks=false",
        "core.protectHFS=true",
        "core.protectNTFS=true",
        "filter.*.clean=",
        "filter.*.smudge=",
        "submodule.recurse=false",
        "init.defaultBranch=main",
        "merge.renames=true",
        "merge.directoryRenames=conflict",
        "pack.threads=1",
        "gc.auto=0",
        &format!("core.attributesFile={null_dev}"),
    ] {
        cmd.args(["-c", setting]);
    }
    cmd
}

fn output(mut cmd: Command, stdin: &[u8]) -> Result<Output> {
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    let pipe = child.stdin.take();
    Ok(std::thread::scope(|s| {
        s.spawn(move || {
            // If Git stops reading early, its exit code says why.
            pipe.map(|mut p| p.write_all(stdin))
        });
        child.wait_with_output()
    })?)
}

fn failed(what: &str, out: &Output) -> RunnerError {
    RunnerError::Git(format!("{what}: {}", String::from_utf8_lossy(&out.stderr).trim()))
}

pub(super) fn run_git_bytes(cmd: Command, stdin: &[u8], what: &str) -> Result<Vec<u8>> {
    let out = output(cmd, stdin)?;
    if out.status.success() { Ok(out.stdout) } else { Err(failed(what, &out)) }
}

pub(super) fn run_git(cmd: Command, stdin: &[u8], what: &str) -> Result<String> {
    Ok(String::from_utf8_lossy(&run_git_bytes(cmd, stdin, what)?).trim().to_owned())
}

/// For commands whose exit code 1 is an answer.
pub(super) fn status_git(cmd: Command, what: &str) -> Result<(i32, String)> {
    let out = output(cmd, b"")?;
    match out.status.code() {
        Some(code @ (0 | 1)) => Ok((code, String::from_utf8_lossy(&out.stdout).into_owned())),
        _ => Err(failed(what, &out)),
    }
}

pub(super) fn git_version() -> Result<String> {
    let mut cmd = Command::new("git");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.arg("--version");
    run_git(cmd, b"", "git --version")
}

/// Mode, type and object id of every file, by path.
pub(super) type TreeListing = BTreeMap<Vec<u8>, String>;

/// Result of importing a Git bundle into a [`ScratchRepo`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum BundleImportOutcome {
    Imported,
    MissingPrerequisites(Vec<String>),
}

/// Resolves the absolute common `.git` directory of `repo`.
pub(super) fn git_common_dir(repo: &Path) -> Result<PathBuf> {
    let mut cmd = git_plumbing(repo);
    cmd.args(["rev-parse", "--path-format=absolute", "--git-common-dir"]);
    let raw = run_git(cmd, b"", "find git directory")?;
    if raw.contains('\n') || raw.starts_with('"') {
        return Err(RunnerError::Git(format!("unsupported repository path {raw:?}")));
    }
    Ok(PathBuf::from(raw))
}

fn is_git_oid_token(s: &str) -> bool {
    matches!(s.len(), 40 | 64) && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Extracts prerequisite commit OIDs (`-<oid> ...`) from a Git v2/v3 bundle header.
pub(super) fn parse_bundle_prerequisite_oids(bytes: &[u8]) -> Vec<String> {
    let header_limit = bytes.len().min(256 * 1024);
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < header_limit {
        let rel_end = bytes[pos..header_limit].iter().position(|&b| b == b'\n');
        let line_end = match rel_end {
            Some(off) => pos + off,
            None => header_limit,
        };
        let mut line = &bytes[pos..line_end];
        if line.ends_with(b"\r") {
            line = &line[..line.len() - 1];
        }
        if line.is_empty() {
            break;
        }
        if let Some(rest) = line.strip_prefix(b"-")
            && let Ok(text) = std::str::from_utf8(rest)
            && let Some(tok) = text.split_whitespace().next()
        {
            let lower = tok.to_ascii_lowercase();
            if is_git_oid_token(&lower) && !out.contains(&lower) {
                out.push(lower);
            }
        }
        pos = line_end + 1;
    }
    out
}

/// Maps Git's missing-prerequisite bundle error text to the missing commit OIDs.
fn parse_missing_prereqs_from_stderr(stderr: &str) -> Option<Vec<String>> {
    let lower = stderr.to_ascii_lowercase();
    if !lower.contains("lacks these prerequisite")
        && !lower.contains("missing prerequisite")
        && !lower.contains("prerequisite commits")
    {
        return None;
    }
    let mut oids = Vec::new();
    for token in stderr.split_whitespace() {
        let cleaned = token.trim_matches(|c: char| !c.is_ascii_hexdigit()).to_ascii_lowercase();
        if is_git_oid_token(&cleaned) && !oids.contains(&cleaned) {
            oids.push(cleaned);
        }
    }
    if oids.is_empty() {
        oids.push("bundle_prerequisite_missing".into());
    }
    Some(oids)
}

/// A private bare repository. New objects, refs and the index stay in here and go away with it.
pub(super) struct ScratchRepo {
    tmp: tempfile::TempDir,
    dir: PathBuf,
    format: String,
}

impl ScratchRepo {
    /// Creates a completely empty bare repository with ZERO alternates.
    pub fn empty(format: &str) -> Result<Self> {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path().join("scratch.git");
        fs::create_dir(&dir)?;
        let mut cmd = git_plumbing(&dir);
        cmd.args(["init", "--quiet", "--bare", "--template=", &format!("--object-format={format}")]);
        run_git(cmd, b"", "create scratch repository")?;
        Ok(Self { tmp, dir, format: format.to_owned() })
    }

    /// Creates a private bare repository borrowing objects read-only from `repo`.
    pub fn borrowing(repo: &Path) -> Result<Self> {
        let format = object_format(repo)?;
        let common = git_common_dir(repo)?;
        let objects = format!("{}/objects", common.display());
        if objects.contains('\n') || objects.starts_with('"') {
            return Err(RunnerError::Git(format!("unsupported repository path {objects:?}")));
        }
        let scratch = Self::empty(&format)?;
        fs::create_dir_all(scratch.dir.join("objects/info"))?;
        fs::write(scratch.dir.join("objects/info/alternates"), format!("{objects}\n"))?;
        Ok(scratch)
    }

    pub fn object_format(&self) -> &str {
        &self.format
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.tmp.path().join(name)
    }

    pub fn git(&self) -> Command {
        let mut cmd = git_plumbing(&self.dir);
        cmd.env("GIT_DIR", &self.dir).env("GIT_INDEX_FILE", self.path("private.index"));
        cmd
    }

    fn set_ref(&self, name: &str, oid: &str) -> Result<()> {
        let mut cmd = self.git();
        cmd.args(["update-ref", "--no-deref", name, oid]);
        run_git(cmd, b"", "set scratch ref").map(drop)
    }

    /// Keeps `oid` reachable in here. Older Gits want this for the prerequisites of a bundle.
    pub fn pin(&self, oid: &str) -> Result<()> {
        self.set_ref(&format!("refs/wovra/{oid}"), oid)
    }

    /// Imports a Git bundle after checking its prerequisite commits first. Missing prerequisites
    /// return [`BundleImportOutcome::MissingPrerequisites`] instead of an opaque Git error.
    pub fn import_bundle_checked(&self, bytes: &[u8]) -> Result<BundleImportOutcome> {
        let prereqs = parse_bundle_prerequisite_oids(bytes);
        if !prereqs.is_empty() {
            let refs: Vec<&String> = prereqs.iter().collect();
            let missing = self.missing_objects(&refs)?;
            if !missing.is_empty() {
                return Ok(BundleImportOutcome::MissingPrerequisites(missing));
            }
        }
        let file = self.path("import.bundle");
        fs::write(&file, bytes)?;
        let mut cmd = self.git();
        cmd.args(["bundle", "unbundle"]).arg(&file);
        let out = output(cmd, b"")?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if let Some(missing) = parse_missing_prereqs_from_stderr(&stderr) {
                return Ok(BundleImportOutcome::MissingPrerequisites(missing));
            }
            return Err(failed("import bundle", &out));
        }
        let heads = String::from_utf8_lossy(&out.stdout);
        heads.lines().filter_map(|l| l.split(' ').next()).try_for_each(|oid| self.pin(oid))?;
        Ok(BundleImportOutcome::Imported)
    }

    /// `commit` in a bundle as `HEAD`, without what `known` already contains.
    pub fn bundle(&self, commit: &str, known: &[String]) -> Result<Vec<u8>> {
        self.set_ref("HEAD", commit)?;
        let file = self.path("export.bundle");
        let mut cmd = self.git();
        cmd.args(["bundle", "create", "--quiet"]).arg(&file).args(["HEAD", "--not"]).args(known);
        run_git(cmd, b"", "create bundle")?;
        Ok(fs::read(&file)?)
    }

    pub fn missing_objects(&self, oids: &[&String]) -> Result<Vec<String>> {
        let list: String = oids.iter().map(|o| format!("{o}\n")).collect();
        let mut cmd = self.git();
        cmd.args(["cat-file", "--batch-check=%(objectname)"]);
        let out = run_git(cmd, list.as_bytes(), "look up objects")?;
        Ok(out.lines().filter_map(|l| l.strip_suffix(" missing")).map(str::to_owned).collect())
    }

    /// Objects that `tips` need and that are not here, not looking at or below `root`.
    pub fn missing_below(&self, tips: &[String], root: &str) -> Result<Vec<String>> {
        let mut cmd = self.git();
        cmd.args(["rev-list", "--objects", "--no-object-names", "--missing=print"]);
        cmd.args(tips).args(["--not", root]);
        let out = run_git(cmd, b"", "check that history is complete")?;
        Ok(out.lines().filter_map(|l| l.strip_prefix('?')).map(str::to_owned).collect())
    }

    pub fn is_ancestor(&self, a: &str, b: &str) -> Result<bool> {
        let mut cmd = self.git();
        cmd.args(["merge-base", "--is-ancestor", a, b]);
        Ok(status_git(cmd, "merge-base --is-ancestor")?.0 == 0)
    }

    pub fn tree_of(&self, commit: &str) -> Result<String> {
        let mut cmd = self.git();
        cmd.args(["rev-parse", "--verify", &format!("{commit}^{{commit}}^{{tree}}")]);
        run_git(cmd, b"", "resolve commit")
    }

    pub fn commit_tree(&self, tree: &str, parents: &[String], message: &str) -> Result<String> {
        let mut cmd = self.git();
        cmd.args(["commit-tree", tree]);
        for p in parents {
            cmd.args(["-p", p]);
        }
        run_git(cmd, message.as_bytes(), "commit-tree")
    }

    pub fn write_blob(&self, data: &[u8]) -> Result<String> {
        let mut cmd = self.git();
        cmd.args(["hash-object", "-w", "--no-filters", "--stdin"]);
        run_git(cmd, data, "write blob")
    }

    pub fn list_tree(&self, tree: &str) -> Result<TreeListing> {
        let mut cmd = self.git();
        cmd.args(["ls-tree", "-r", "-z", "--full-tree", tree]);
        let out = run_git_bytes(cmd, b"", "ls-tree")?;
        out.split(|b| *b == 0)
            .filter(|l| !l.is_empty())
            .map(|line| {
                let tab = line.iter().position(|b| *b == b'\t');
                let tab = tab.ok_or_else(|| RunnerError::Git("unexpected ls-tree output".into()))?;
                Ok((line[tab + 1..].to_vec(), String::from_utf8_lossy(&line[..tab]).into_owned()))
            })
            .collect()
    }
}
