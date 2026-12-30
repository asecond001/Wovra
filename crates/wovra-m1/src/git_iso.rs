//! Hardened Git plumbing for isolated workers and the single integrator (ADR §5.5, §6.4).
//!
//! - Every invocation starts from an empty environment, ignores system and user configuration
//!   and disables hooks, fsmonitor, replacement refs and content filters.
//! - A graph owns a private bare repository holding only the frozen base commit (`--depth 1`).
//!   Its history is never exposed: workers see plain files, without any `.git`.
//! - Candidates are real commits built with index plumbing on the *full* base tree, so files
//!   withheld from a worker (credentials, links) survive unchanged.
//! - Merges are computed by `git merge-tree` without a checkout. They reach the user's
//!   repository as loose objects followed by the creation of one new reference below
//!   `refs/heads/wovra/`, both written through one held handle of its Git directory. Git
//!   itself is never told to write there by path, so a repository put at the same path in
//!   between cannot receive anything. No existing branch is ever moved: Git offers no way to exclude a
//!   concurrent `git checkout` in another worktree, so nothing here relies on looking first.
//! - "It does not exist" and "it could not be read" are different answers everywhere a
//!   decision depends on them.

use crate::{
    dirfd::{self, Dir, FileKind},
    error::{ErrorCode, M1Error, Result, fail},
    fault,
    isolation::{self, minimal_path},
    objects::{Batch, Kind, Object},
    process::OWNER_CONFIG,
    sandbox::{RelPath, WorkspaceGuard},
    supervisor::{self, Hooks, Limits},
    util::{clip, create_private_dir, normalize_windows_drive_path, path_dev_ino, sha256_hex, validate_id},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fs::{self, File},
    io::{BufWriter, ErrorKind, Read, Write},
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

const MIB: usize = 1024 * 1024;
const GIT_LIMITS: Limits = Limits::new(Duration::from_secs(300), 64 * MIB, MIB);
const PACK_LIMITS: Limits = Limits::new(Duration::from_secs(300), 1024 * MIB, MIB);
/// Objects read back at once. Bounds the time of one Git process and the copies on disk.
const CHECK_BATCH: usize = 1000;
/// Diffs beyond this are not served completely, so they cannot be reviewed or approved.
pub const MAX_DIFF_BYTES: u64 = 64 * MIB as u64;
/// Tracked links left out of one query; each one costs an argument.
const MAX_WITHHELD_LINKS: usize = 1000;
/// All branches this engine creates live below this prefix.
pub const MANAGED_PREFIX: &str = "wovra/";

/// In a private repository this outranks every `.gitattributes` in the worker's tree, so
/// content is stored byte for byte.
const NEUTRAL_ATTRIBUTES: &str = "* -text -eol -ident -filter !working-tree-encoding !diff !merge\n";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IntegrationOutcome {
    /// The candidate was published on its own new branch, which is what the user asked for.
    Merged {
        new_head: String,
        merged_nodes: Vec<String>,
    },
    /// The candidate was published on its own new branch, but the user asked for an existing
    /// one. That branch was not touched; taking the candidate over is up to the user.
    HandOffRequired {
        candidate_sha: String,
        published_ref: String,
        target_branch: String,
    },
    VerifiedCandidate {
        candidate_sha: String,
        merged_nodes: Vec<String>,
    },
    /// The candidate was built, but no combo test exists. It can never be approved.
    Unverified {
        candidate_sha: String,
        merged_nodes: Vec<String>,
    },
    TextConflict {
        node_id: String,
        conflicting_files: Vec<String>,
        message: String,
    },
    SemanticConflict {
        command: String,
        exit_code: i32,
    },
    BaseMoved {
        expected: String,
        actual: String,
    },
    /// A worktree already sits on the name of the new branch.
    TargetCheckedOut {
        branch: String,
        worktree: String,
    },
    NothingToMerge,
}

/// One changed path between a baseline and a worker's result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeChange {
    pub path: String,
    /// `None` when the path was removed.
    pub new: Option<(String, String)>,
}

/// One node result to integrate: `candidate` applied on top of `baseline`.
#[derive(Debug, Clone)]
pub struct CandidateRef {
    pub node_id: String,
    pub baseline: String,
    pub candidate: String,
}

pub enum Composition {
    Clean(String),
    Conflict { node_id: String, files: Vec<String>, message: String },
}

/// `path` as Git is told it. On Windows it takes a verbatim one for the name of a server.
fn git_path(path: &Path) -> String {
    normalize_windows_drive_path(path).display().to_string()
}

/// A Git command context with fixed hardening.
#[derive(Debug, Clone)]
pub struct Git {
    cwd: PathBuf,
    env: Vec<(String, String)>,
    /// Extra configuration, passed through the environment so keys may contain any character.
    config: Vec<(String, String)>,
    /// `(root, git dir, common dir)`: run read-only inside the operating-system sandbox.
    confined: Option<(PathBuf, PathBuf, PathBuf)>,
}

impl Git {
    fn new(cwd: &Path) -> Self {
        let ceiling = git_path(cwd.parent().unwrap_or(cwd));
        Self {
            cwd: cwd.to_path_buf(),
            env: vec![
                ("GIT_CEILING_DIRECTORIES".into(), ceiling),
                ("GIT_LITERAL_PATHSPECS".into(), "1".into()),
            ],
            config: vec![],
            confined: None,
        }
    }

    fn with_env(&self, key: &str, value: impl AsRef<Path>) -> Self {
        let mut git = self.clone();
        git.env.push((key.into(), git_path(value.as_ref())));
        git
    }

    fn command(&self, args: &[&str]) -> Result<Command> {
        let null_dev = if cfg!(windows) { "NUL" } else { "/dev/null" };
        let mut cmd = match &self.confined {
            Some((root, git_dir, common)) => isolation::git_query(root, git_dir, common)?,
            None => Command::new(isolation::git_program()?),
        };
        cmd.arg("-c")
            .arg(format!("{OWNER_CONFIG}{}", self.cwd.display()))
            .args([
                "--no-pager",
                "--no-replace-objects",
                "-c",
                &format!("core.hooksPath={null_dev}"),
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.untrackedCache=false",
                "-c",
                &format!("core.attributesFile={null_dev}"),
                "-c",
                &format!("core.excludesFile={null_dev}"),
                "-c",
                "core.autocrlf=false",
                "-c",
                "core.quotePath=false",
                "-c",
                "core.precomposeUnicode=false",
                "-c",
                "protocol.allow=never",
                "-c",
                "protocol.file.allow=always",
                "-c",
                "submodule.recurse=false",
                "-c",
                "log.showSignature=false",
                "-c",
                "log.mailmap=false",
                "-c",
                "commit.gpgSign=false",
                "-c",
                "gc.auto=0",
                "-c",
                "maintenance.auto=false",
                "-c",
                "maintenance.autoDetach=false",
            ])
            .args(args)
            .current_dir(&self.cwd)
            .env_clear()
            .env("PATH", minimal_path())
            .env("LC_ALL", "C")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", null_dev)
            .env("GIT_ATTR_NOSYSTEM", "1")
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_AUTHOR_NAME", "Wovra Worker")
            .env("GIT_AUTHOR_EMAIL", "worker@wovra.local")
            .env("GIT_COMMITTER_NAME", "Wovra")
            .env("GIT_COMMITTER_EMAIL", "integrator@wovra.local");
        #[cfg(windows)]
        {
            if let Some(sr) = std::env::var_os("SystemRoot") {
                cmd.env("SystemRoot", sr);
            }
            if let Some(cs) = std::env::var_os("ComSpec") {
                cmd.env("ComSpec", cs);
            }
            let tmp = std::env::temp_dir();
            cmd.env("USERPROFILE", &self.cwd).env("TEMP", &tmp).env("TMP", &tmp);
        }
        #[cfg(not(windows))]
        {
            cmd.env("HOME", "/var/empty").env("GIT_ASKPASS", "/usr/bin/false");
        }
        for (k, v) in &self.env {
            cmd.env(k, v);
        }
        if !self.config.is_empty() {
            cmd.env("GIT_CONFIG_COUNT", self.config.len().to_string());
            for (i, (k, v)) in self.config.iter().enumerate() {
                cmd.env(format!("GIT_CONFIG_KEY_{i}"), k).env(format!("GIT_CONFIG_VALUE_{i}"), v);
            }
        }
        Ok(cmd)
    }

    fn raw(&self, args: &[&str], stdin: Option<Vec<u8>>, limits: Limits) -> Result<supervisor::Supervised> {
        supervisor::run(self.command(args)?, limits, Hooks { stdin, ..Hooks::default() })
    }

    fn try_run(&self, args: &[&str], stdin: Option<Vec<u8>>) -> Result<supervisor::Supervised> {
        self.raw(args, stdin, GIT_LIMITS)?.completed(&format!("git {}", args[0]))
    }

    /// Reads `wanted` and hashes all of it again. Returns each object with its references.
    fn read_back<'a>(&self, wanted: &'a [Object]) -> Result<Vec<(&'a str, Vec<Object>)>> {
        if wanted.is_empty() {
            return Ok(vec![]);
        }
        let names: String = wanted.iter().map(|o| format!("{}\n", o.oid)).collect();
        let mut batch = Batch::new(wanted);
        let mut feed = |bytes: &[u8]| batch.feed(bytes);
        let hooks = Hooks {
            stdin: Some(names.into_bytes()),
            on_stdout: Some(&mut feed),
            stream_only: true,
            ..Hooks::default()
        };
        let out = supervisor::run(self.command(&["cat-file", "--batch", "--buffer"])?, GIT_LIMITS, hooks)?;
        let out = out.completed("git cat-file")?;
        let found = batch.finish();
        match found {
            Ok(found) if out.exit_code == Some(0) => Ok(found),
            found => {
                let what = found.err().unwrap_or_else(|| "an object cannot be read".into());
                let stderr = String::from_utf8_lossy(&out.stderr);
                fail(ErrorCode::Git, format!("{what} ({})", clip(stderr.trim(), 300)))
            }
        }
    }

    fn bytes(&self, args: &[&str], stdin: Option<Vec<u8>>) -> Result<Vec<u8>> {
        let out = self.try_run(args, stdin)?;
        if out.exit_code != Some(0) {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let why = if out.exit_code.is_none() { "ended by a signal" } else { stderr.trim() };
            return fail(ErrorCode::Git, format!("git {} failed: {}", args[0], clip(why, 600)));
        }
        Ok(out.stdout)
    }

    fn text(&self, args: &[&str]) -> Result<String> {
        Ok(String::from_utf8_lossy(&self.bytes(args, None)?).trim_end_matches('\n').to_owned())
    }

    /// Neutralises every content filter the repository's own configuration defines, so
    /// `status` and `diff` cannot start a program chosen by the repository.
    fn disarm_filters(mut self) -> Result<Self> {
        let out = self.try_run(&["config", "-z", "--name-only", "--get-regexp", r"^filter\."], None)?;
        for key in split_nul(&out.stdout)? {
            let value = if key.ends_with(".required") { "false" } else { "" };
            self.config.push((key, value.into()));
        }
        Ok(self)
    }
}

fn split_nul(bytes: &[u8]) -> Result<Vec<String>> {
    bytes
        .split(|b| *b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| {
            String::from_utf8(s.to_vec())
                .map_err(|_| M1Error::new(ErrorCode::PathDenied, "repository contains an undecodable path"))
        })
        .collect()
}

pub fn is_oid(s: &str) -> bool {
    matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn check_oid(s: String) -> Result<String> {
    if is_oid(&s) { Ok(s) } else { fail(ErrorCode::Git, "git returned an unexpected object name") }
}

// ------------------------------------------------------------------ user's repository

/// Which repository a graph or workspace belongs to. A repository moved, cloned again or
/// swapped for another one at the same path does not match, even with the same commits.
///
/// Device numbers are recorded, but a change of the number alone is not a mismatch between
/// daemon runs: the system assigns them when a volume is mounted and may do so differently
/// after a reboot. While the daemon runs, the held root handle compares them strictly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoIdentity {
    /// Canonical worktree root.
    pub root: String,
    pub root_dev: u64,
    pub root_ino: u64,
    /// Canonical directory shared by all worktrees of the repository.
    pub common_dir: String,
    pub common_dev: u64,
    pub common_ino: u64,
    /// Oldest root commit reachable when the identity was taken; `None` without any commit.
    pub initial_commit: Option<String>,
}

impl RepoIdentity {
    /// Short form for display and comparison.
    pub fn id(&self) -> String {
        let place = serde_json::json!([
            self.root,
            self.root_ino,
            self.common_dir,
            self.common_ino,
            self.initial_commit
        ]);
        let initial = self.initial_commit.as_deref().map_or("empty", |c| clip(c, 12));
        format!("{initial}@{}", &sha256_hex(place.to_string().as_bytes())[..16])
    }

    pub(crate) fn same_place(&self, other: &Self) -> bool {
        (&self.root, self.root_ino, &self.common_dir, self.common_ino)
            == (&other.root, other.root_ino, &other.common_dir, other.common_ino)
    }
}

/// What is known about a branch. Failing to find out is an error, never one of these.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BranchState {
    Missing,
    At(String),
}

/// The user's repository. Only [`SourceRepo::publish`] writes to it.
#[derive(Debug, Clone)]
pub struct SourceRepo {
    git: Git,
    root: PathBuf,
    git_dir: PathBuf,
    identity: RepoIdentity,
}

impl SourceRepo {
    pub fn open(path: &Path) -> Result<Self> {
        let unavailable =
            |e: std::io::Error| M1Error::new(ErrorCode::Git, format!("repository is unavailable: {e}"));
        let root = fs::canonicalize(path).map_err(unavailable)?;
        // Git would otherwise look for a repository in the directories above.
        fs::symlink_metadata(root.join(".git")).map_err(unavailable)?;
        let git = Git::new(&root);
        let dirs =
            git.text(&["rev-parse", "--path-format=absolute", "--absolute-git-dir", "--git-common-dir"])?;
        let Some((git_dir, common)) = dirs.split_once('\n') else {
            return fail(ErrorCode::Git, "git did not name its directories");
        };
        let git_dir = fs::canonicalize(git_dir).map_err(unavailable)?;
        let common = fs::canonicalize(common).map_err(unavailable)?;
        let git = git.disarm_filters()?;
        let (root_dev, root_ino) = path_dev_ino(&root).map_err(unavailable)?;
        let (common_dev, common_ino) = path_dev_ino(&common).map_err(unavailable)?;
        let identity = RepoIdentity {
            root: root.display().to_string(),
            root_dev,
            root_ino,
            common_dir: common.display().to_string(),
            common_dev,
            common_ino,
            initial_commit: None,
        };
        Ok(Self { git, root, git_dir, identity })
    }

    /// Opens a repository for the first time and records its oldest commit as well.
    pub fn identify(path: &Path) -> Result<Self> {
        let mut repo = Self::open(path)?;
        let head = repo.git.try_run(&["rev-parse", "--verify", "--quiet", "HEAD^{commit}"], None)?;
        if head.exit_code == Some(0) {
            let roots = repo.git.text(&["rev-list", "--max-parents=0", "HEAD"])?;
            repo.identity.initial_commit = roots.lines().last().map(str::to_owned);
        }
        Ok(repo)
    }

    /// Opens the repository a graph or workspace was bound to and refuses any other.
    pub fn open_bound(path: &Path, bound: &RepoIdentity) -> Result<Self> {
        let mut repo = Self::open(path)?;
        repo.require(bound)?;
        repo.identity = bound.clone();
        Ok(repo)
    }

    fn require(&self, bound: &RepoIdentity) -> Result<()> {
        if !self.identity.same_place(bound) {
            return fail(
                ErrorCode::RepoIdentityMismatch,
                format!("{} is no longer the repository this was created for", self.root.display()),
            );
        }
        let Some(first) = &bound.initial_commit else { return Ok(()) };
        if self.git.try_run(&["cat-file", "-e", &format!("{first}^{{commit}}")], None)?.exit_code != Some(0) {
            return fail(
                ErrorCode::RepoIdentityMismatch,
                format!(
                    "{} does not contain the commit {} it was bound to",
                    self.root.display(),
                    clip(first, 12)
                ),
            );
        }
        Ok(())
    }

    /// Whether the path still leads to this repository. An answer read from Git counts only if
    /// this holds before and after.
    pub fn verify(&self) -> Result<()> {
        Self::open(&self.root)?.require(&self.identity)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn identity(&self) -> &RepoIdentity {
        &self.identity
    }

    pub fn head(&self) -> Result<String> {
        check_oid(self.git.text(&["rev-parse", "--verify", "--quiet", "HEAD^{commit}"])?)
    }

    pub fn validate_branch(&self, branch: &str) -> Result<()> {
        let ok = !branch.starts_with('-')
            && !branch.contains("@{")
            && !branch.eq_ignore_ascii_case("HEAD")
            && self.git.try_run(&["check-ref-format", &format!("refs/heads/{branch}")], None)?.exit_code
                == Some(0);
        if !ok {
            return fail(
                ErrorCode::TargetBranchInvalid,
                format!("{:?} is not a branch name", clip(branch, 120)),
            );
        }
        let symbolic =
            self.git.try_run(&["symbolic-ref", "--quiet", &format!("refs/heads/{branch}")], None)?;
        if symbolic.exit_code == Some(0) {
            return fail(ErrorCode::TargetBranchInvalid, format!("{branch:?} is an alias of another branch"));
        }
        Ok(())
    }

    fn indeterminate<T>(what: &str, out: &supervisor::Supervised) -> Result<T> {
        let stderr = String::from_utf8_lossy(&out.stderr);
        fail(
            ErrorCode::MergeIndeterminate,
            format!(
                "{what} cannot be determined (git exited with {:?}: {})",
                out.exit_code,
                clip(stderr.trim(), 300)
            ),
        )
    }

    /// Needs Git 2.43 for `show-ref --exists`; an older one is reported as indeterminate.
    pub fn branch(&self, branch: &str) -> Result<BranchState> {
        let name = format!("refs/heads/{branch}");
        let exists = self.git.try_run(&["show-ref", "--exists", &name], None)?;
        match exists.exit_code {
            Some(0) => {}
            Some(2) => return Ok(BranchState::Missing),
            _ => return Self::indeterminate(&format!("whether {name} exists"), &exists),
        }
        let sha = self.git.try_run(&["rev-parse", "--verify", "--quiet", &name], None)?;
        let oid = String::from_utf8_lossy(&sha.stdout).trim().to_owned();
        if sha.exit_code != Some(0) || !is_oid(&oid) {
            return Self::indeterminate(&format!("the value of {name}"), &sha);
        }
        let kind = self.git.try_run(&["cat-file", "-t", &oid], None)?;
        if kind.exit_code != Some(0) || kind.stdout != b"commit\n" {
            return Self::indeterminate(&format!("the commit {oid} that {name} points to"), &kind);
        }
        Ok(BranchState::At(oid))
    }

    /// `false` only if Git proved it by reading the whole history in question.
    pub fn is_ancestor(&self, old: &str, new: &str) -> Result<bool> {
        let out = self.git.try_run(&["merge-base", "--is-ancestor", old, new], None)?;
        match out.exit_code {
            Some(0) => return Ok(true),
            Some(1) if out.stderr.is_empty() => return Ok(false),
            _ => {}
        }
        // `old` may never have been imported. If the history of `new` is readable from end to
        // end and `old` does not exist, `old` is not part of it.
        let known = self.git.try_run(&["cat-file", "-e", old], None)?.exit_code == Some(0);
        if !known && self.git.try_run(&["rev-list", "--count", new], None)?.exit_code == Some(0) {
            return Ok(false);
        }
        Self::indeterminate(&format!("whether {new} contains {old}"), &out)
    }

    /// The worktree whose `HEAD` names `branch`, if any. A hint for a clearer message only;
    /// safety comes from never moving a branch that exists.
    fn checked_out(&self, branch: &str) -> Result<Option<String>> {
        let listing = self.git.bytes(&["worktree", "list", "--porcelain", "-z"], None)?;
        let wanted = format!("branch refs/heads/{branch}");
        let mut worktree = String::new();
        for line in split_nul(&listing)? {
            if let Some(path) = line.strip_prefix("worktree ") {
                worktree = path.to_owned();
            } else if line == wanted {
                return Ok(Some(worktree));
            }
        }
        Ok(None)
    }

    /// Whether the name of the new branch is free. A worktree may sit on it before it exists.
    pub fn publish_blocked(&self, branch: &str) -> Result<Option<IntegrationOutcome>> {
        Ok(self
            .checked_out(branch)?
            .map(|worktree| IntegrationOutcome::TargetCheckedOut { branch: branch.into(), worktree }))
    }

    /// Holds the directory all writes of a publication go to and makes sure that it is the
    /// bound repository's.
    fn pin(&self) -> Result<Dir> {
        let dir = Dir::open(Path::new(&self.identity.common_dir))?;
        self.verify_pinned(&dir)?;
        Ok(dir)
    }

    /// Whether the path still leads to the bound repository and to the directory held.
    fn verify_pinned(&self, dir: &Dir) -> Result<()> {
        self.verify()?;
        let (held, there) = (dir.stat()?.id(), path_dev_ino(Path::new(&self.identity.common_dir))?);
        if held != there || held.1 != self.identity.common_ino {
            return fail(
                ErrorCode::RepoIdentityMismatch,
                "the repository was replaced while publishing to it",
            );
        }
        Ok(())
    }

    /// Reads `wanted` from the repository whose Git directory is held and hashes it again.
    ///
    /// Loose files are read through the handle and decompressed in `scratch`. Only for what
    /// is packed or borrowed from another object store Git is asked by path, so the caller
    /// has to compare path and handle afterwards.
    fn read_held(
        &self,
        objects: &Dir,
        wanted: &[Object],
        scratch: &Path,
    ) -> Result<Vec<(String, Vec<Object>)>> {
        let mut found = Vec::new();
        for part in wanted.chunks(CHECK_BATCH) {
            let format = if part[0].oid.len() == 64 { "sha256" } else { "sha1" };
            let dir = scratch.join(tempname(Path::new("")));
            create_private_dir(&dir)?;
            let copies = Git::new(&dir).with_env("GIT_DIR", &dir);
            copies.text(&["init", "--quiet", "--bare", "--template=", "--object-format", format, "."])?;
            let (mut loose, mut stored) = (Vec::new(), Vec::new());
            for o in part {
                if !is_oid(&o.oid) {
                    return fail(ErrorCode::Git, "an object refers to something that is no object name");
                }
                let (fan, name) = o.oid.split_at(2);
                let mut file = match objects.child(fan).and_then(|d| d.open_file(name)) {
                    Ok(f) => f,
                    Err(e) if e.kind() == ErrorKind::NotFound => {
                        stored.push(o.clone());
                        continue;
                    }
                    Err(e) => return fail(ErrorCode::Git, format!("object {} cannot be opened: {e}", o.oid)),
                };
                if dirfd::stat_file(&file)?.kind != FileKind::File {
                    return fail(ErrorCode::Git, format!("object {} is not a file", o.oid));
                }
                let to = dir.join("objects").join(fan);
                fs::create_dir_all(&to)?;
                std::io::copy(&mut file, &mut File::create(to.join(name))?)?;
                loose.push(o.clone());
            }
            for (git, list) in [(&copies, &loose), (&self.git, &stored)] {
                found.extend(git.read_back(list)?.into_iter().map(|(o, links)| (o.to_owned(), links)));
            }
            crate::workdir::remove_tree(&dir)?;
        }
        Ok(found)
    }

    /// Succeeds only if everything a checkout of `candidate` needs is in this repository, can
    /// be read and has the content its name stands for: the commit, its parents down to
    /// `base`, and all their trees and files. The history of `base` is the user's own and not
    /// read again.
    pub fn verify_complete(&self, base: &str, candidate: &str, scratch: &Path) -> Result<()> {
        self.verify_held(&self.pin()?, base, candidate, scratch)
    }

    fn verify_held(&self, held: &Dir, base: &str, candidate: &str, scratch: &Path) -> Result<()> {
        let objects = held.child("objects")?;
        let mut seen = HashSet::new();
        let mut open = vec![Object::new(candidate, Kind::Commit)];
        while !open.is_empty() {
            let found = self.read_held(&objects, &open, scratch)?;
            let links = found.into_iter().filter(|(oid, _)| oid != base).flat_map(|(_, links)| links);
            open = links.filter(|o| seen.insert(o.clone())).collect();
        }
        self.verify_pinned(held)
    }

    /// Imports the candidate's objects, then creates `branch`, which must be below
    /// [`MANAGED_PREFIX`] and must not exist. The branch is only created once all of the
    /// candidate was read back intact. The caller reads the branch afterwards to learn what
    /// really happened. `scratch` is an empty directory for temporary files.
    pub fn publish(
        &self,
        graph: &GraphRepo,
        branch: &str,
        base: &str,
        candidate: &str,
        scratch: &Path,
    ) -> Result<()> {
        let name = branch.strip_prefix(MANAGED_PREFIX).filter(|n| validate_id("branch", n).is_ok());
        let Some(name) = name else {
            return fail(
                ErrorCode::TargetBranchInvalid,
                format!("{branch:?} is not a branch this engine may write"),
            );
        };
        let held = self.pin()?;
        let staged = graph.stage_objects(base, candidate)?;
        fault::hit("publish.packed", candidate)?;
        self.verify_pinned(&held)?;
        let new = Dir::open(&staged)?;
        // Before anything is written: what already carries one of the names has to be it.
        self.read_held(&held.child("objects")?, &already_there(&new, &held)?, scratch)?;
        self.verify_pinned(&held)?;
        import_objects(&new, &held)?;
        // Anything left of it goes with the graph's own directory.
        let _ = crate::workdir::remove_tree(&staged);
        fault::hit("publish.imported", candidate)?;
        // The import may have taken a while; the path must still mean the approved repository.
        // If it changes after this, the branch still appears in the approved one only.
        self.verify_pinned(&held)?;
        self.verify_held(&held, base, candidate, scratch)?;
        create_branch(&held, name, candidate)?;
        fault::hit("publish.created", candidate)
    }
}

fn is_hex(name: &str) -> bool {
    name.bytes().all(|b| b.is_ascii_hexdigit())
}

/// `(directory, names)` of the loose objects in an object store.
fn loose_objects(store: &Dir) -> Result<Vec<(String, Vec<String>)>> {
    let mut out = Vec::new();
    for fan in text_names(store)?.into_iter().filter(|n| n.len() == 2 && is_hex(n)) {
        let names = text_names(&store.child(&fan)?)?.into_iter().filter(|n| is_hex(n)).collect();
        out.push((fan, names));
    }
    Ok(out)
}

/// The staged objects whose names are taken in the repository.
fn already_there(staged: &Dir, git_dir: &Dir) -> Result<Vec<Object>> {
    let objects = git_dir.child("objects")?;
    let mut out = Vec::new();
    for (fan, names) in loose_objects(staged)? {
        let dir = match objects.child(&fan) {
            Ok(d) => d,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        for name in names {
            match dir.lstat(&name) {
                Ok(_) => out.push(Object { oid: format!("{fan}{name}"), kind: None }),
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
    }
    Ok(out)
}

/// Copies the loose objects that are not there yet into the repository whose Git directory is
/// `git_dir`. They were checked by Git when it unpacked them, and appear under their names
/// only when they are complete. Existing files are never replaced. That says nothing about
/// what is in them; the caller reads everything back before relying on it.
fn import_objects(staged: &Dir, git_dir: &Dir) -> Result<()> {
    let objects = git_dir.child("objects")?;
    let mode = objects.stat()?.mode;
    for (fan, names) in &loose_objects(staged)? {
        let from = staged.child(fan)?;
        let to = match objects.make_dir(fan) {
            Ok(()) => {
                let new = objects.child(fan)?;
                // As shared repositories expect it.
                new.set_mode(mode)?;
                new
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => objects.child(fan)?,
            Err(e) => return Err(e.into()),
        };
        for name in names {
            match to.lstat(name) {
                Ok(there) if there.kind == FileKind::File => continue,
                Ok(_) => return fail(ErrorCode::Git, format!("object {fan}{name} is not a file")),
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
            // Git removes files of this name if a crash leaves one behind.
            let temp = format!("tmp_obj_{}", tempname(Path::new("")).display());
            let done = (|| -> std::io::Result<()> {
                {
                    let mut out = to.create_file_with(&temp, 0o444)?;
                    std::io::copy(&mut from.open_file(name)?, &mut out)?;
                    dirfd::flush_file(&out)?;
                    // Close `out` BEFORE `rename_new` so Windows exclusive write handles succeed (P0-1)!
                }
                to.rename_new(&temp, name)
            })();
            if let Err(e) = done {
                let _ = to.unlink(&temp);
                // Written by somebody else at the same moment.
                if e.kind() != ErrorKind::AlreadyExists {
                    return Err(e.into());
                }
            }
        }
        to.sync()?;
    }
    Ok(objects.sync()?)
}

fn text_names(dir: &Dir) -> Result<Vec<String>> {
    Ok(dir.names()?.into_iter().filter_map(|n| String::from_utf8(n).ok()).collect())
}

/// Creates `refs/heads/wovra/<name>` in one step, following Git's own locking, and never
/// touches a reference that exists in any form.
fn create_branch(git_dir: &Dir, name: &str, commit: &str) -> Result<()> {
    let taken = || {
        M1Error::new(
            ErrorCode::Git,
            format!("branch {MANAGED_PREFIX}{name} already exists or is being created"),
        )
    };
    let unusable = |e: std::io::Error| match e.kind() {
        ErrorKind::NotADirectory => M1Error::new(
            ErrorCode::Git,
            "the repository does not keep its branches as files; publishing is not possible",
        ),
        _ => e.into(),
    };
    let heads = git_dir.child("refs").and_then(|r| r.child("heads")).map_err(unusable)?;
    let own = MANAGED_PREFIX.trim_end_matches('/');
    match heads.make_dir(own) {
        Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(e.into()),
        _ => {}
    }
    let dir = heads.child(own).map_err(unusable)?;

    let lock = format!("{name}.lock");
    let file = dir
        .create_file(&lock)
        .map_err(|e| if e.kind() == ErrorKind::AlreadyExists { taken() } else { e.into() })?;
    let created = (|| {
        let mut file = file;
        // While the lock is held, no Git process creates, packs or deletes this reference.
        match dir.lstat(name) {
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
            Ok(_) => return Err(taken()),
        }
        if packed_conflict(git_dir, &format!("refs/heads/{MANAGED_PREFIX}{name}"))? {
            return Err(taken());
        }
        file.write_all(format!("{commit}\n").as_bytes())?;
        file.sync_all()?;
        // Explicitly close our own lock file handle BEFORE `rename_new` on Windows (P0-1)!
        drop(file);
        dir.rename_new(&lock, name)
            .map_err(|e| if e.kind() == ErrorKind::AlreadyExists { taken() } else { e.into() })
    })();
    if created.is_err() {
        let _ = dir.unlink(&lock);
        return created;
    }
    dir.sync()?;
    Ok(heads.sync()?)
}

/// Whether `packed-refs` holds `wanted`, something below it, or a branch in place of one of its
/// directories. Compared without case, because loose names may be as well.
fn packed_conflict(git_dir: &Dir, wanted: &str) -> Result<bool> {
    let mut text = Vec::new();
    match git_dir.open_file("packed-refs") {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
        Ok(mut f) => f.read_to_end(&mut text)?,
    };
    let wanted = format!("{}/", wanted.to_ascii_lowercase());
    Ok(String::from_utf8_lossy(&text).lines().filter_map(|l| l.split_once(' ')).any(|(_, name)| {
        let name = format!("{}/", name.to_ascii_lowercase());
        name.starts_with(&wanted) || wanted.starts_with(&name)
    }))
}

pub fn zero_oid(like: &str) -> String {
    "0".repeat(like.len().max(40))
}

/// Creates a small repository for the bundled demos.
pub(crate) fn init_demo_repository(dir: &Path, files: &[(&str, &str)]) -> Result<()> {
    let git = Git::new(dir);
    git.text(&["init", "--quiet", "--template=", "-b", "main"])?;
    for (name, content) in files {
        fs::write(dir.join(name), content)?;
    }
    git.text(&["add", "-A"])?;
    git.text(&["commit", "--quiet", "-m", "initial demo repo"])?;
    Ok(())
}

pub fn head_commit(repo: &Path) -> Result<String> {
    SourceRepo::open(repo)?.head()
}

// ------------------------------------------------------------------- private graph repository

/// Which files of a commit were written to a worker's directory.
#[derive(Debug)]
pub struct Snapshot {
    pub files: usize,
    /// Tracked paths withheld: credentials, links, submodules, or outside the read allowlist.
    pub omitted: BTreeSet<String>,
}

#[derive(Debug, Clone)]
pub struct GraphRepo {
    git: Git,
    dir: PathBuf,
}

impl GraphRepo {
    /// Creates the private repository in an empty registered directory.
    pub fn create(dir: &Path, source: &SourceRepo, base: &str) -> Result<Self> {
        let format = source.git.text(&["rev-parse", "--show-object-format"])?;
        Git::new(dir).text(&["init", "--quiet", "--bare", "--template=", "--object-format", &format, "."])?;
        fs::create_dir_all(dir.join("info"))?;
        fs::write(dir.join("info/attributes"), NEUTRAL_ATTRIBUTES)?;
        let repo = Self::open(dir);
        repo.git.bytes(
            &[
                "fetch",
                "--quiet",
                "--no-tags",
                "--no-write-fetch-head",
                "--depth=1",
                &git_path(&source.root),
                base,
            ],
            None,
        )?;
        // The path was read a second time by the fetch.
        SourceRepo::open(&source.root)?.require(&source.identity)?;
        repo.git.bytes(&["update-ref", "refs/wovra/base", base], None)?;
        Ok(repo)
    }

    pub fn open(dir: &Path) -> Self {
        Self { git: Git::new(dir).with_env("GIT_DIR", dir), dir: dir.to_path_buf() }
    }

    /// Everything `candidate` adds to `base`, as loose objects in a private directory. Git has
    /// checked and compressed them, so that they only need to be copied.
    fn stage_objects(&self, base: &str, candidate: &str) -> Result<PathBuf> {
        let spec = format!("{candidate}\n^{base}\n").into_bytes();
        let pack = self.git.raw(&["pack-objects", "--revs", "--stdout", "-q"], Some(spec), PACK_LIMITS)?;
        let pack = pack.completed("git pack-objects")?;
        if pack.exit_code != Some(0) {
            return fail(ErrorCode::Git, "cannot pack the approved candidate");
        }
        let staged = self.dir.join("wovra-publish");
        if staged.exists() {
            crate::workdir::remove_tree(&staged)?;
        }
        create_private_dir(&staged)?;
        self.git
            .with_env("GIT_OBJECT_DIRECTORY", &staged)
            .bytes(&["unpack-objects", "-q"], Some(pack.stdout))?;
        Ok(staged)
    }

    pub(crate) fn exists(&self) -> bool {
        self.dir.is_dir()
    }

    /// Fails if Git could not even be asked.
    pub fn has_commit(&self, sha: &str) -> Result<bool> {
        Ok(is_oid(sha)
            && self.git.try_run(&["cat-file", "-e", &format!("{sha}^{{tree}}")], None)?.exit_code == Some(0))
    }

    pub fn tree_of(&self, commit: &str) -> Result<String> {
        check_oid(self.git.text(&["rev-parse", "--verify", &format!("{commit}^{{tree}}")])?)
    }

    pub fn commit_count(&self) -> Result<usize> {
        self.git
            .text(&["rev-list", "--all", "--count"])?
            .parse()
            .map_err(|_| M1Error::new(ErrorCode::Git, "bad count"))
    }

    fn list_tree(&self, commit: &str) -> Result<Vec<(String, String, String)>> {
        let raw = self.git.bytes(&["ls-tree", "-r", "-z", "--full-tree", commit], None)?;
        let mut out = Vec::new();
        for entry in raw.split(|b| *b == 0).filter(|e| !e.is_empty()) {
            // Undecodable names are withheld like links, never guessed at.
            let Ok(entry) = std::str::from_utf8(entry) else { continue };
            let (meta, path) = entry.split_once('\t').unwrap_or((entry, ""));
            let mut fields = meta.split(' ');
            if let (Some(mode), Some(_), Some(oid)) = (fields.next(), fields.next(), fields.next()) {
                out.push((mode.to_owned(), oid.to_owned(), path.to_owned()));
            }
        }
        Ok(out)
    }

    /// Writes the permitted regular files of `commit` into the empty directory `dest`.
    /// `git_dir` receives a standalone index and baseline commit kept outside `dest`.
    pub fn materialize(
        &self,
        commit: &str,
        dest: &Path,
        git_dir: &Path,
        read: &[RelPath],
    ) -> Result<(Worktree, Snapshot)> {
        let mut index = Vec::new();
        let mut omitted = BTreeSet::new();
        let mut files = 0;
        for (mode, oid, path) in self.list_tree(commit)? {
            let allowed = matches!(mode.as_str(), "100644" | "100755")
                && RelPath::parse(&path)
                    .is_ok_and(|p| p.sensitive().is_none() && read.iter().any(|r| p.is_within(r)));
            if allowed {
                files += 1;
                index.extend_from_slice(format!("{mode} {oid}\t{path}\0").as_bytes());
            } else {
                omitted.insert(path);
            }
        }
        let format = if commit.len() == 64 { "sha256" } else { "sha1" };
        Git::new(git_dir.parent().unwrap_or(git_dir)).text(&[
            "init",
            "--quiet",
            "--bare",
            "--template=",
            "--object-format",
            format,
            &git_path(git_dir),
        ])?;
        fs::create_dir_all(git_dir.join("info"))?;
        fs::write(git_dir.join("info/attributes"), NEUTRAL_ATTRIBUTES)?;
        // New blobs go straight into the graph repository's object store.
        let git = Git::new(dest)
            .with_env("GIT_DIR", git_dir)
            .with_env("GIT_WORK_TREE", dest)
            .with_env("GIT_OBJECT_DIRECTORY", self.dir.join("objects"));
        git.bytes(&["update-index", "-z", "--index-info"], Some(index))?;
        let tree = git.text(&["write-tree"])?;
        let baseline = check_oid(git.text(&["commit-tree", "-m", "wovra: worker baseline", &tree])?)?;
        git.bytes(&["update-ref", "--no-deref", "HEAD", &baseline], None)?;
        git.bytes(&["checkout-index", "--all", "--index", "--quiet"], None)?;
        Ok((Worktree { git, dir: dest.to_path_buf(), baseline }, Snapshot { files, omitted }))
    }

    /// Commits `changes` on top of the full tree of `parent`.
    pub fn commit_changes(
        &self,
        parent: &str,
        changes: &[TreeChange],
        message: &str,
        scratch: &Path,
    ) -> Result<String> {
        let git = self.git.with_env("GIT_INDEX_FILE", scratch.join("candidate-index"));
        git.bytes(&["read-tree", parent], None)?;
        let zero = zero_oid(parent);
        let mut input = Vec::new();
        for c in changes {
            let (mode, oid) = c.new.clone().unwrap_or_else(|| ("0".into(), zero.clone()));
            input.extend_from_slice(format!("{mode} {oid}\t{}\0", c.path).as_bytes());
        }
        git.bytes(&["update-index", "-z", "--index-info"], Some(input))?;
        let tree = git.text(&["write-tree"])?;
        let commit = self.commit_tree(&tree, parent, message)?;
        // The commit must contain exactly the reviewed changes, no more and no less.
        let mut want: Vec<_> = changes.to_vec();
        want.sort_by(|a, b| a.path.cmp(&b.path));
        let mut got = parse_raw_diff(&self.git.bytes(
            &["diff-tree", "-r", "--raw", "-z", "--no-renames", "--no-abbrev", parent, &commit],
            None,
        )?)?;
        got.sort_by(|a, b| a.path.cmp(&b.path));
        if want != got {
            return fail(ErrorCode::Git, "candidate commit does not match the reviewed changes");
        }
        Ok(commit)
    }

    fn commit_tree(&self, tree: &str, parent: &str, message: &str) -> Result<String> {
        let mut args = vec!["commit-tree", "-p", parent];
        args.extend(["-m", message, tree]);
        check_oid(self.git.text(&args)?)
    }

    pub fn pin(&self, name: &str, commit: &str) -> Result<()> {
        self.git.bytes(&["update-ref", &format!("refs/wovra/{name}"), commit], None)?;
        Ok(())
    }

    pub fn pinned(&self, name: &str) -> Result<Option<String>> {
        let out =
            self.git.try_run(&["rev-parse", "--verify", "--quiet", &format!("refs/wovra/{name}")], None)?;
        Ok((out.exit_code == Some(0)).then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned()))
    }

    /// Exports `base..candidate` as a raw byte-lossless Git bundle at `dest`.
    pub fn write_bundle(&self, base: &str, candidate: &str, dest: &Path) -> Result<()> {
        self.pin("export", candidate)?;
        let _ = fs::remove_file(dest);
        let not_base = format!("^{base}");
        self.git.bytes(&["bundle", "create", &git_path(dest), "refs/wovra/export", &not_base], None)?;
        Ok(())
    }

    /// Applies each candidate's own change onto `base`, in the given (topological) order.
    pub fn compose(&self, base: &str, candidates: &[CandidateRef]) -> Result<Composition> {
        let mut acc = base.to_owned();
        for c in candidates {
            for sha in [&c.baseline, &c.candidate] {
                if !self.has_commit(sha)? {
                    return fail(
                        ErrorCode::UpstreamUnavailable,
                        format!("committed result of node {} is missing", c.node_id),
                    );
                }
            }
            if c.baseline == acc {
                // Built directly on this state: keep the worker's own commit.
                acc.clone_from(&c.candidate);
                continue;
            }
            let out = self.git.try_run(
                &[
                    "merge-tree",
                    "--write-tree",
                    "-z",
                    "--name-only",
                    &format!("--merge-base={}", c.baseline),
                    &acc,
                    &c.candidate,
                ],
                None,
            )?;
            let text = String::from_utf8_lossy(&out.stdout).into_owned();
            let mut fields = text.split('\0');
            let tree = fields.next().unwrap_or("").to_owned();
            match out.exit_code {
                Some(0) => {
                    acc = self.commit_tree(
                        &check_oid(tree)?,
                        &acc,
                        &format!("wovra({}): integrate candidate", c.node_id),
                    )?;
                }
                Some(1) => {
                    let files: Vec<String> =
                        fields.by_ref().take_while(|f| !f.is_empty()).map(str::to_owned).collect();
                    let message = files.join(", ");
                    return Ok(Composition::Conflict {
                        node_id: c.node_id.clone(),
                        files,
                        message: format!("overlapping edits in {message}"),
                    });
                }
                _ => {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    return fail(ErrorCode::Git, format!("merge-tree failed: {}", clip(stderr.trim(), 400)));
                }
            }
        }
        Ok(Composition::Clean(acc))
    }

    /// The full unified diff between two commits, as a file. Both ends are immutable, so the
    /// file is written once and any number of readers can page through it. It is valid UTF-8:
    /// other bytes are written out as `<E9>`, so a reader can neither miss nor mistake them.
    pub fn diff_file(&self, from: &str, to: &str) -> Result<PathBuf> {
        if !is_oid(from) || !is_oid(to) {
            return fail(ErrorCode::InvalidArgument, "a diff needs two commits");
        }
        let dir = self.dir.join("wovra-diffs");
        let path = dir.join(format!("{from}-{to}.diff"));
        if path.is_file() {
            return Ok(path);
        }
        fs::create_dir_all(&dir)?;
        // Two readers may arrive together; each writes its own files and either may win.
        let (raw, text) = (tempname(&dir), tempname(&dir));
        let output = format!("--output={}", git_path(&raw));
        let result = (|| {
            let args =
                ["diff", "--no-ext-diff", "--no-textconv", "--no-color", "--no-renames", &output, from, to];
            self.git.bytes(&args, None)?;
            let mut out = BufWriter::new(File::create(&text)?);
            escape_non_utf8(&mut File::open(&raw)?, &mut out)?;
            out.into_inner().map_err(|e| e.into_error())?.sync_all()?;
            Ok(fs::rename(&text, &path)?)
        })();
        for temp in [&raw, &text] {
            let _ = fs::remove_file(temp);
        }
        result.map(|()| path)
    }

    /// The commit a pinned attempt produced and the commit it was built on.
    pub fn attempt(&self, attempt: &str) -> Result<Option<(String, String)>> {
        let Some(commit) = self.pinned(&format!("attempts/{attempt}"))? else { return Ok(None) };
        let parent = check_oid(self.git.text(&["rev-parse", "--verify", &format!("{commit}^")])?)?;
        Ok(Some((parent, commit)))
    }
}

fn escape_non_utf8(from: &mut impl Read, to: &mut impl Write) -> std::io::Result<()> {
    let (mut buf, mut held) = (vec![0u8; 64 * 1024], 0);
    loop {
        let n = from.read(&mut buf[held..])?;
        let mut rest = &buf[..held + n];
        while !rest.is_empty() {
            match std::str::from_utf8(rest) {
                Ok(s) => {
                    to.write_all(s.as_bytes())?;
                    rest = &[];
                }
                Err(e) => {
                    let (good, bad) = rest.split_at(e.valid_up_to());
                    to.write_all(good)?;
                    rest = bad;
                    // `None`: a character may continue in the next piece, unless there is none.
                    let len = match e.error_len() {
                        Some(len) => len,
                        None if n == 0 => bad.len(),
                        None => break,
                    };
                    for b in &bad[..len] {
                        write!(to, "<{b:02X}>")?;
                    }
                    rest = &bad[len..];
                }
            }
        }
        if n == 0 {
            return Ok(());
        }
        let start = held + n - rest.len();
        held = rest.len();
        buf.copy_within(start..start + held, 0);
    }
}

fn tempname(dir: &Path) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    dir.join(format!("{}-{}.tmp", std::process::id(), SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)))
}

// --------------------------------------------------------------------- worker directory

/// A worker's plain directory plus the index and baseline the host keeps elsewhere.
#[derive(Debug)]
pub struct Worktree {
    git: Git,
    dir: PathBuf,
    pub baseline: String,
}

impl Worktree {
    /// Checks everything the worker left behind and returns the permitted changes.
    ///
    /// Runs before any verification command. Additions, edits, deletions and both sides of a
    /// rename must be inside the write allowlist; so must untracked and ignored files.
    pub fn review(&self, allowed_write: &[String], omitted: &BTreeSet<String>) -> Result<Vec<TreeChange>> {
        let guard = WorkspaceGuard::new(&self.dir, &[".".into()], allowed_write)?;
        let on_disk = guard.audit_tree()?;
        let mut names: BTreeMap<String, &str> = BTreeMap::new();
        for path in &on_disk {
            if let Some(other) = names.insert(RelPath::parse(path)?.key(), path) {
                return fail(ErrorCode::PathDenied, format!("{path:?} and {other:?} differ only in case"));
            }
        }

        let status = self.git.bytes(
            &[
                "status",
                "--porcelain=v1",
                "-z",
                "--untracked-files=all",
                "--ignored=matching",
                "--no-renames",
            ],
            None,
        )?;
        for entry in split_nul(&status)? {
            if entry.len() < 4 || !entry.is_char_boundary(3) {
                return fail(ErrorCode::Git, "unexpected git status output");
            }
            guard.check_write(entry[3..].trim_end_matches('/'))?;
        }

        self.git.bytes(&["add", "--all", "--", "."], None)?;
        let raw = self.git.bytes(
            &[
                "diff",
                "--cached",
                "--raw",
                "-z",
                "--no-renames",
                "--no-abbrev",
                "--no-ext-diff",
                &self.baseline,
            ],
            None,
        )?;
        let changes = parse_raw_diff(&raw)?;
        let hidden: BTreeSet<String> =
            omitted.iter().filter_map(|p| RelPath::parse(p).ok()).map(|p| p.key()).collect();
        for c in &changes {
            let path = guard.check_write(&c.path)?;
            if let Some((mode, _)) = &c.new {
                if !matches!(mode.as_str(), "100644" | "100755") {
                    return fail(ErrorCode::SpecialFileDenied, format!("{:?} has file mode {mode}", c.path));
                }
                if hidden.contains(&path.key()) {
                    return fail(
                        ErrorCode::PathDenied,
                        format!("{:?} already exists upstream but was withheld from this worker", c.path),
                    );
                }
            }
        }
        Ok(changes)
    }
}

/// Parses `:<old mode> <new mode> <old oid> <new oid> <status>\0<path>\0`.
fn parse_raw_diff(raw: &[u8]) -> Result<Vec<TreeChange>> {
    let fields = split_nul(raw)?;
    let mut out = Vec::new();
    for pair in fields.chunks(2) {
        let bad = || M1Error::new(ErrorCode::Git, "unexpected raw diff output");
        let [meta, path] = pair else { return Err(bad()) };
        let meta: Vec<&str> = meta.strip_prefix(':').ok_or_else(bad)?.split(' ').collect();
        let [_, new_mode, _, new_oid, status] = meta[..] else { return Err(bad()) };
        let new = match status {
            "D" => None,
            "A" | "M" | "T" => Some((new_mode.to_owned(), new_oid.to_owned())),
            _ => return Err(bad()),
        };
        out.push(TreeChange { path: path.clone(), new });
    }
    Ok(out)
}

// ------------------------------------------------------------------------ terminal

/// Runs one validated, read-only Git command in the user's workspace.
///
/// Git opens the files itself, so three things keep it to what the guard would allow:
/// - every tracked file in question is inspected through the guard's handles first, and one
///   that `cat` would refuse makes the whole command fail with the same code,
/// - the command runs in a sandbox that can read only the repository and write nothing, and
/// - afterwards the root, the repository and all inspected files must be unchanged, link
///   counts and change times included; otherwise the output is thrown away.
///
/// Returns the output and how many tracked symbolic links were left out.
pub(crate) fn query_workspace(
    guard: &WorkspaceGuard,
    bound: &RepoIdentity,
    args: &[String],
    mut specs: Vec<String>,
    reads_files: bool,
    limits: Limits,
) -> Result<(supervisor::Supervised, usize)> {
    let open = || SourceRepo::open_bound(guard.root(), bound);
    let repo = open()?;
    let mut git = repo.git.clone();
    git.confined = Some((repo.root.clone(), repo.git_dir.clone(), PathBuf::from(&repo.identity.common_dir)));
    // Callers bring their own exclusion pathspecs.
    git.env.push(("GIT_LITERAL_PATHSPECS".into(), "0".into()));

    let (mut files, mut links) = (Vec::new(), 0);
    if reads_files {
        let mut listing = vec!["ls-files", "-s", "-z", "--"];
        listing.extend(specs.iter().map(String::as_str));
        let mut withheld = Vec::new();
        for entry in split_nul(&git.bytes(&listing, None)?)? {
            let Some((meta, path)) = entry.split_once('\t') else { continue };
            match &meta[..meta.len().min(6)] {
                "120000" => withheld.push(format!(":(exclude,literal){path}")),
                "160000" => {}
                _ => files.push(path.to_owned()),
            }
        }
        links = withheld.len();
        if links > MAX_WITHHELD_LINKS {
            return fail(
                ErrorCode::LinkDenied,
                format!("{links} tracked symbolic links; name the paths you need"),
            );
        }
        specs.extend(withheld);
        files.dedup();
    }
    let before = guard.inspect(&files)?;
    fault::hit("git.after_check", &guard.root().display().to_string())?;
    let mut argv: Vec<&str> = args.iter().map(String::as_str).collect();
    argv.push("--");
    argv.extend(specs.iter().map(String::as_str));
    let out = git.raw(&argv, None, limits)?;
    guard.verify_root()?;
    if open()?.identity != repo.identity {
        return fail(ErrorCode::RepoIdentityMismatch, "the repository was replaced while it was being read");
    }
    if guard.inspect(&files)? != before {
        return fail(ErrorCode::LinkDenied, "workspace files changed while Git was reading them; try again");
    }
    Ok((out, links))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// With the paths as the system names them, which on Windows are verbatim.
    #[test]
    fn git_fetches_from_and_writes_a_diff_to_the_paths_it_is_told() {
        let tmp = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(tmp.path()).unwrap();
        let (user, graph) = (base.join("user"), base.join("graph"));
        for dir in [&user, &graph] {
            fs::create_dir(dir).unwrap();
        }
        let git = |args: &[&str]| {
            let who = ["-c", "user.name=t", "-c", "user.email=t@example.com"];
            let out = Command::new("git").args(who).args(args).current_dir(&user).output().unwrap();
            assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
            String::from_utf8(out.stdout).unwrap().trim().to_owned()
        };
        git(&["init", "-q", "-b", "main"]);
        git(&["commit", "-q", "--allow-empty", "-m", "one"]);
        let from = git(&["rev-parse", "HEAD"]);
        fs::write(user.join("a.txt"), "hello\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "two"]);
        let to = git(&["rev-parse", "HEAD"]);

        let source = SourceRepo::open(&user).unwrap();
        let repo = GraphRepo::create(&graph, &source, &to).unwrap();
        // Only the newer commit was fetched.
        repo.git.bytes(&["fetch", "--quiet", "--no-tags", &git_path(source.root()), &from], None).unwrap();
        let diff = fs::read_to_string(repo.diff_file(&from, &to).unwrap()).unwrap();
        assert!(diff.contains("+++ b/a.txt") && diff.contains("+hello"), "{diff}");
    }

    #[test]
    fn a_diff_is_made_readable_without_hiding_any_byte() {
        /// Hands out one byte less than asked for, so characters are cut at every position.
        struct Slow<'a>(&'a [u8], usize);
        impl Read for Slow<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let n = self.1.min(self.0.len()).min(buf.len());
                buf[..n].copy_from_slice(&self.0[..n]);
                self.0 = &self.0[n..];
                Ok(n)
            }
        }
        let raw = [b"+caf\xE9 \xFF\xFE ".as_slice(), "中文🙂".as_bytes(), b"\n-\xE4\xB8"].concat();
        for step in 1..8 {
            let mut out = Vec::new();
            escape_non_utf8(&mut Slow(&raw, step), &mut out).unwrap();
            assert_eq!(String::from_utf8(out).unwrap(), "+caf<E9> <FF><FE> 中文🙂\n-<E4><B8>", "{step}");
        }
    }
}
