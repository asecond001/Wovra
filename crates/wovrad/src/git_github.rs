//! Git Worktree management, Git actions, and GitHub (`gh` CLI) workflows (`v2.git.*`, `v2.github.*`).
//!
//! Security & process-safety invariants:
//! - Never executes shell strings (`sh -c`). Every invocation uses `Command::new("git" | "gh")`
//!   with explicit argument arrays, non-interactive env vars (`GIT_TERMINAL_PROMPT=0`,
//!   `GH_PROMPT_DISABLED=1`, `GCM_INTERACTIVE=never`), process-group isolation
//!   (`crate::cli::own_group`), wall-clock timeouts, and bounded stdout/stderr caps.
//! - Refuses `paired-remote` mode and archived projects.
//! - Validates `session_id` belongs to `project_id` on every session-scoped call.
//! - Validates branch names via strict character rules + `git check-ref-format --branch`.
//! - Canonicalizes and verifies every `worktree_path` against `git worktree list --porcelain`
//!   of the project's repository before binding or removing.
//! - Protects main worktrees, locked worktrees, team-owned worktrees (`v2_team_worktrees`),
//!   dirty/unknown-status worktrees (unless `force`), and sessions with active turns.
//! - Never overwrites existing local branches (never uses `git worktree add -B`).
//! - Stores managed chat worktrees outside the repository tree under `<chat_worktree_root>/<project_id>/`.

use crate::{
    EventBus,
    cli::{kill_group, own_group},
    role::DaemonRoleMode,
    v2_rpc::parse_args,
    v2_store::{
        NewSessionInput, PatchField, ProjectRecord, SessionRecord, UpdateSessionInput, V2Store,
        inspect_git_snapshot,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    fs,
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
use wovra_m1::{
    ErrorCode, M1Error,
    util::{canonical_path, ensure_private_dir},
};

const LOCAL_GIT_TIMEOUT: Duration = Duration::from_secs(15);
const NETWORK_GIT_TIMEOUT: Duration = Duration::from_secs(45);
const GH_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_STDOUT_BYTES: usize = 2 * 1024 * 1024;
const MAX_STDERR_BYTES: usize = 64 * 1024;
const MAX_COMMIT_MSG_BYTES: usize = 64 * 1024;
const MAX_PR_TITLE_BYTES: usize = 512;
const MAX_PR_BODY_BYTES: usize = 256 * 1024;
const MAX_STAGE_PATHS: usize = 500;

/// Context supplied by [`crate::v2_rpc::V2Manager`] to execute `v2.git.*` and `v2.github.*` RPCs.
pub struct GitGithubCtx<'a> {
    pub store: &'a V2Store,
    pub events: &'a EventBus,
    pub chat_worktree_root: &'a Path,
    pub role_mode: DaemonRoleMode,
    pub on_session_worktree_moved: &'a dyn Fn(&str) -> Result<(), M1Error>,
}

/// Dispatches all `v2.git.*` and `v2.github.*` RPC methods.
pub fn call(ctx: &GitGithubCtx<'_>, method: &str, params: &str) -> Result<Value, M1Error> {
    ctx.role_mode.check_local_home(method)?;
    match method {
        "v2.git.worktree.list" => worktree_list(ctx, parse_args(params)?),
        "v2.git.worktree.create" => worktree_create(ctx, parse_args(params)?),
        "v2.git.worktree.create_session" => worktree_create_session(ctx, parse_args(params)?),
        "v2.git.worktree.remove" => worktree_remove(ctx, parse_args(params)?),
        "v2.git.worktree.bind_session" => worktree_bind_session(ctx, parse_args(params)?),
        "v2.git.branches" => git_branches(ctx, parse_args(params)?),
        "v2.git.checkout" => git_checkout(ctx, parse_args(params)?),
        "v2.git.commit" => git_commit(ctx, parse_args(params)?),
        "v2.git.push" => git_push(ctx, parse_args(params)?),
        "v2.git.pull" => git_pull(ctx, parse_args(params)?),
        "v2.github.status" => github_status(ctx, parse_args(params)?),
        "v2.github.pr.list" => github_pr_list(ctx, parse_args(params)?),
        "v2.github.pr.get" => github_pr_get(ctx, parse_args(params)?),
        "v2.github.pr.create" => github_pr_create(ctx, parse_args(params)?),
        "v2.github.pr.merge" => github_pr_merge(ctx, parse_args(params)?),
        "v2.github.pr.checkout" => github_pr_checkout(ctx, parse_args(params)?),
        "v2.github.issue.list" => github_issue_list(ctx, parse_args(params)?),
        "v2.github.checks" => github_checks(ctx, parse_args(params)?),
        other => Err(M1Error::new(ErrorCode::NotFound, format!("unknown git/github method {other:?}"))),
    }
}

// --------------------------------------------------------------------------- Bounded Subprocess Runner

#[derive(Debug)]
struct CmdResult {
    success: bool,
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

#[derive(Debug)]
enum CmdError {
    NotFound(String),
    Spawn(String),
    Timeout(Duration),
    OutputLimit(usize),
    Io(String),
}

impl CmdError {
    fn into_m1(self, label: &str) -> M1Error {
        match self {
            Self::NotFound(e) => M1Error::new(ErrorCode::NotFound, format!("{label} not found: {e}")),
            Self::Spawn(e) => M1Error::new(ErrorCode::Io, format!("{label} failed to start: {e}")),
            Self::Timeout(d) => M1Error::new(
                ErrorCode::ProcessTimeout,
                format!("{label} timed out after {}s", d.as_secs()),
            ),
            Self::OutputLimit(limit) => {
                M1Error::new(ErrorCode::Io, format!("{label} output exceeded {limit} bytes"))
            }
            Self::Io(e) => M1Error::new(ErrorCode::Io, format!("{label} IO error: {e}")),
        }
    }
}

enum PipeMsg {
    Chunk(Vec<u8>),
    Eof,
    Err(String),
}

fn run_cmd(program: &str, dir: &Path, args: &[&str], timeout: Duration) -> Result<CmdResult, CmdError> {
    run_cmd_with_stdin(program, dir, args, None, timeout)
}

fn run_cmd_with_stdin(
    program: &str,
    dir: &Path,
    args: &[&str],
    stdin_payload: Option<&[u8]>,
    timeout: Duration,
) -> Result<CmdResult, CmdError> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .current_dir(dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GH_PROMPT_DISABLED", "1")
        .env("GCM_INTERACTIVE", "never")
        .stdin(if stdin_payload.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = own_group(&mut cmd).spawn().map_err(|e| {
        if e.kind() == ErrorKind::NotFound {
            CmdError::NotFound(e.to_string())
        } else {
            CmdError::Spawn(e.to_string())
        }
    });
    let mut child = child?;

    if let Some(payload) = stdin_payload {
        let Some(mut stdin) = child.stdin.take() else {
            kill_group(&mut child);
            return Err(CmdError::Spawn("missing stdin pipe".into()));
        };
        let bytes = payload.to_vec();
        thread::spawn(move || {
            let _ = stdin.write_all(&bytes);
            let _ = stdin.flush();
        });
    }

    let (mut stdout, mut stderr) = match (child.stdout.take(), child.stderr.take()) {
        (Some(o), Some(e)) => (o, e),
        _ => {
            kill_group(&mut child);
            return Err(CmdError::Spawn("missing stdout/stderr pipe".into()));
        }
    };

    let (stderr_tx, stderr_rx) = mpsc::sync_channel::<Result<Vec<u8>, String>>(1);
    thread::spawn(move || {
        let mut buf = Vec::new();
        let mut scratch = [0u8; 4096];
        let res = loop {
            match stderr.read(&mut scratch) {
                Ok(0) => break Ok(buf),
                Ok(n) => {
                    if buf.len() < MAX_STDERR_BYTES {
                        let take = (MAX_STDERR_BYTES - buf.len()).min(n);
                        buf.extend_from_slice(&scratch[..take]);
                    }
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => break Err(e.to_string()),
            }
        };
        let _ = stderr_tx.send(res);
    });

    let (stdout_tx, stdout_rx) = mpsc::sync_channel::<PipeMsg>(8);
    thread::spawn(move || {
        let mut scratch = [0u8; 8192];
        loop {
            match stdout.read(&mut scratch) {
                Ok(0) => {
                    let _ = stdout_tx.send(PipeMsg::Eof);
                    break;
                }
                Ok(n) => {
                    if stdout_tx.send(PipeMsg::Chunk(scratch[..n].to_vec())).is_err() {
                        break;
                    }
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => {
                    let _ = stdout_tx.send(PipeMsg::Err(e.to_string()));
                    break;
                }
            }
        }
    });

    let deadline = Instant::now() + timeout;
    let mut out_bytes = Vec::new();
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            drop(stdout_rx);
            drop(stderr_rx);
            kill_group(&mut child);
            return Err(CmdError::Timeout(timeout));
        }
        match stdout_rx.recv_timeout(rem) {
            Ok(PipeMsg::Chunk(chunk)) => {
                if out_bytes.len().saturating_add(chunk.len()) > MAX_STDOUT_BYTES {
                    drop(stdout_rx);
                    drop(stderr_rx);
                    kill_group(&mut child);
                    return Err(CmdError::OutputLimit(MAX_STDOUT_BYTES));
                }
                out_bytes.extend_from_slice(&chunk);
            }
            Ok(PipeMsg::Eof) => break,
            Ok(PipeMsg::Err(e)) => {
                drop(stdout_rx);
                drop(stderr_rx);
                kill_group(&mut child);
                return Err(CmdError::Io(e));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                drop(stdout_rx);
                drop(stderr_rx);
                kill_group(&mut child);
                return Err(CmdError::Timeout(timeout));
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                drop(stderr_rx);
                kill_group(&mut child);
                return Err(CmdError::Io("stdout reader closed prematurely".into()));
            }
        }
    }

    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    drop(stderr_rx);
                    kill_group(&mut child);
                    return Err(CmdError::Timeout(timeout));
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                drop(stderr_rx);
                kill_group(&mut child);
                return Err(CmdError::Io(e.to_string()));
            }
        }
    };

    let err_bytes = match stderr_rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(Ok(b)) => b,
        Ok(Err(e)) => {
            kill_group(&mut child);
            return Err(CmdError::Io(e));
        }
        Err(_) => {
            kill_group(&mut child);
            return Err(CmdError::Timeout(timeout));
        }
    };

    Ok(CmdResult {
        success: status.success(),
        code: status.code(),
        stdout: String::from_utf8_lossy(&out_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&err_bytes).into_owned(),
    })
}

fn run_git(dir: &Path, args: &[&str], timeout: Duration) -> Result<String, M1Error> {
    let res = run_cmd("git", dir, args, timeout).map_err(|e| e.into_m1("git"))?;
    if !res.success {
        let msg = if !res.stderr.trim().is_empty() {
            res.stderr.trim().to_owned()
        } else if !res.stdout.trim().is_empty() {
            res.stdout.trim().to_owned()
        } else {
            format!("git {} exited with {:?}", args.first().copied().unwrap_or(""), res.code)
        };
        return Err(M1Error::new(ErrorCode::InvalidArgument, msg));
    }
    Ok(res.stdout)
}

fn run_gh_with_stdin(
    dir: &Path,
    args: &[&str],
    stdin_payload: Option<&[u8]>,
    timeout: Duration,
) -> Result<String, M1Error> {
    let res = run_cmd_with_stdin("gh", dir, args, stdin_payload, timeout).map_err(|e| match e {
        CmdError::NotFound(_) => {
            M1Error::new(ErrorCode::NotFound, "ERR_GH_NOT_INSTALLED: GitHub CLI (gh) is not installed")
        }
        other => other.into_m1("gh"),
    })?;
    if !res.success {
        let msg = if !res.stderr.trim().is_empty() {
            res.stderr.trim().to_owned()
        } else if !res.stdout.trim().is_empty() {
            res.stdout.trim().to_owned()
        } else {
            format!("gh {} exited with {:?}", args.first().copied().unwrap_or(""), res.code)
        };
        return Err(M1Error::new(ErrorCode::InvalidArgument, msg));
    }
    Ok(res.stdout)
}

fn run_gh(dir: &Path, args: &[&str], timeout: Duration) -> Result<String, M1Error> {
    run_gh_with_stdin(dir, args, None, timeout)
}

// --------------------------------------------------------------------------- Validation Helpers

fn has_control_char(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

/// Strictly validates a Git branch name locally and via `git check-ref-format --branch`.
pub(crate) fn validate_branch_name(repo_dir: &Path, raw: &str) -> Result<String, M1Error> {
    let name = raw.trim();
    if name.is_empty() || name != raw || name.len() > 200 {
        return Err(M1Error::new(ErrorCode::InvalidArgument, "ERR_INVALID_BRANCH: branch name is invalid"));
    }
    if name.starts_with('-')
        || name.starts_with('/')
        || name.ends_with('/')
        || name.ends_with('.')
        || name.ends_with(".lock")
        || name == "HEAD"
        || name == "@"
        || name.contains("..")
        || name.contains("//")
        || name.contains("@{")
        || name.contains('\\')
        || name.contains(' ')
        || name.contains('~')
        || name.contains('^')
        || name.contains(':')
        || name.contains('?')
        || name.contains('*')
        || name.contains('[')
        || has_control_char(name)
    {
        return Err(M1Error::new(
            ErrorCode::InvalidArgument,
            format!("ERR_INVALID_BRANCH: invalid branch name {raw:?}"),
        ));
    }
    let res = run_cmd("git", repo_dir, &["check-ref-format", "--branch", name], LOCAL_GIT_TIMEOUT)
        .map_err(|e| e.into_m1("git check-ref-format"))?;
    if !res.success {
        return Err(M1Error::new(
            ErrorCode::InvalidArgument,
            format!("ERR_INVALID_BRANCH: git rejected branch name {raw:?}"),
        ));
    }
    Ok(name.to_owned())
}

/// Validates a ref/commit target (branch, remote ref, tag, or SHA) without allowing leading `-`.
pub(crate) fn validate_ref_name(raw: &str, field: &str) -> Result<String, M1Error> {
    let name = raw.trim();
    if name.is_empty()
        || name != raw
        || name.len() > 256
        || name.starts_with('-')
        || name.contains("..")
        || name.contains("@{")
        || name.contains('\\')
        || name.contains(' ')
        || name.contains('\t')
        || has_control_char(name)
    {
        return Err(M1Error::new(
            ErrorCode::InvalidArgument,
            format!("ERR_INVALID_REF: invalid {field} {raw:?}"),
        ));
    }
    Ok(name.to_owned())
}

fn validate_remote_name(raw: &str) -> Result<String, M1Error> {
    let name = raw.trim();
    if name.is_empty()
        || name != raw
        || name.len() > 128
        || name.starts_with('-')
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(M1Error::new(
            ErrorCode::InvalidArgument,
            format!("ERR_INVALID_REMOTE: invalid remote name {raw:?}"),
        ));
    }
    Ok(name.to_owned())
}

fn validate_commit_sha_40(raw: &str, field: &str) -> Result<String, M1Error> {
    let s = raw.trim();
    if s.len() != 40 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(M1Error::new(
            ErrorCode::InvalidArgument,
            format!("ERR_INVALID_SHA: {field} must be a 40-character hex commit SHA"),
        ));
    }
    Ok(s.to_ascii_lowercase())
}

pub(crate) fn validate_relative_path(raw: &str) -> Result<String, M1Error> {
    if raw.is_empty()
        || raw.len() > 1024
        || raw.starts_with('/')
        || raw.starts_with('~')
        || raw.starts_with('-')
        || raw.starts_with(':')
        || raw.contains('\\')
        || has_control_char(raw)
    {
        return Err(M1Error::new(
            ErrorCode::InvalidArgument,
            format!("ERR_INVALID_PATH: path {raw:?} must be a safe repository-relative path"),
        ));
    }
    for seg in raw.trim_end_matches('/').split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.eq_ignore_ascii_case(".git") {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                format!("ERR_INVALID_PATH: path {raw:?} contains disallowed segment"),
            ));
        }
    }
    Ok(raw.to_owned())
}

fn slugify_branch(branch: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for ch in branch.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
        if out.len() >= 40 {
            break;
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() { "wt".to_owned() } else { trimmed.to_owned() }
}

fn random_hex_4() -> String {
    match wovra_net::pki::random_bytes(4) {
        Ok(b) => wovra_protocol::hex(&b),
        Err(_) => format!(
            "{:08x}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(1)
        ),
    }
}

fn open_active_project(ctx: &GitGithubCtx<'_>, project_id: &str) -> Result<ProjectRecord, M1Error> {
    let project = ctx.store.get_project(project_id)?;
    if project.archived {
        return Err(M1Error::new(
            ErrorCode::PolicyDenied,
            format!("ERR_PROJECT_ARCHIVED: project {project_id:?} is archived"),
        ));
    }
    Ok(project)
}

fn resolve_work_dir(
    ctx: &GitGithubCtx<'_>,
    project: &ProjectRecord,
    session_id: Option<&str>,
) -> Result<(PathBuf, Option<SessionRecord>), M1Error> {
    let Some(sid) = session_id else {
        return Ok((PathBuf::from(&project.repo_path), None));
    };
    let session = ctx.store.get_session(sid)?;
    if session.project_id != project.project_id {
        return Err(M1Error::new(
            ErrorCode::InvalidArgument,
            format!(
                "ERR_SESSION_PROJECT_MISMATCH: session {sid:?} does not belong to project {:?}",
                project.project_id
            ),
        ));
    }
    let dir = session.work_dir(project);
    Ok((dir, Some(session)))
}

fn ensure_no_active_turn(ctx: &GitGithubCtx<'_>, session_id: &str) -> Result<(), M1Error> {
    if ctx.store.has_active_turn_for_session(session_id)? {
        return Err(M1Error::new(
            ErrorCode::VersionConflict,
            format!("ERR_SESSION_TURN_ACTIVE: session {session_id:?} has an active turn"),
        ));
    }
    Ok(())
}

fn ensure_no_active_turn_in_dir(
    ctx: &GitGithubCtx<'_>,
    project: &ProjectRecord,
    target_canon: &Path,
) -> Result<(), M1Error> {
    let sessions = ctx.store.list_sessions(Some(&project.project_id), true)?;
    for s in sessions {
        let dir = s.work_dir(project);
        let canon = canonical_path(&dir).unwrap_or(dir);
        if canon == target_canon {
            ensure_no_active_turn(ctx, &s.session_id)?;
        }
    }
    Ok(())
}

fn ensure_git_repo(dir: &Path) -> Result<PathBuf, M1Error> {
    let out = run_git(dir, &["rev-parse", "--show-toplevel"], LOCAL_GIT_TIMEOUT)?;
    let root = out.trim();
    if root.is_empty() {
        return Err(M1Error::new(
            ErrorCode::InvalidArgument,
            "ERR_NOT_GIT_REPO: directory is not a Git repository",
        ));
    }
    Ok(canonical_path(Path::new(root))?)
}

fn current_branch_in(dir: &Path) -> Option<String> {
    if let Ok(out) = run_git(dir, &["symbolic-ref", "--short", "HEAD"], LOCAL_GIT_TIMEOUT) {
        let b = out.trim();
        if !b.is_empty() {
            return Some(b.to_owned());
        }
    }
    run_git(dir, &["rev-parse", "--abbrev-ref", "HEAD"], LOCAL_GIT_TIMEOUT)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && s != "HEAD")
}

fn ref_exists(repo_dir: &Path, full_ref: &str) -> Result<bool, M1Error> {
    let res = run_cmd("git", repo_dir, &["show-ref", "--verify", "--quiet", full_ref], LOCAL_GIT_TIMEOUT)
        .map_err(|e| e.into_m1("git show-ref"))?;
    Ok(res.success)
}

/// Allocates a branch name guaranteed not to exist in `refs/heads/` and not checked out in any worktree.
fn allocate_unique_branch(
    repo_dir: &Path,
    candidates: &[String],
    checked_out: &HashSet<String>,
    fallback_prefix: &str,
) -> Result<String, M1Error> {
    for raw in candidates {
        if let Ok(valid) = validate_branch_name(repo_dir, raw)
            && !checked_out.contains(&valid)
            && !ref_exists(repo_dir, &format!("refs/heads/{valid}"))?
        {
            return Ok(valid);
        }
    }
    for _ in 0..16 {
        let candidate = format!("{fallback_prefix}-{}", random_hex_4());
        let valid = validate_branch_name(repo_dir, &candidate)?;
        if !checked_out.contains(&valid) && !ref_exists(repo_dir, &format!("refs/heads/{valid}"))? {
            return Ok(valid);
        }
    }
    Err(M1Error::new(
        ErrorCode::Internal,
        "ERR_BRANCH_ALLOC_FAILED: could not allocate a unique local branch name",
    ))
}

fn dirty_count_in(dir: &Path) -> Result<usize, String> {
    let res = run_cmd("git", dir, &["status", "--porcelain=v1", "-uall"], LOCAL_GIT_TIMEOUT)
        .map_err(|e| e.into_m1("git status").message().to_owned())?;
    if !res.success {
        return Err(if !res.stderr.trim().is_empty() {
            res.stderr.trim().to_owned()
        } else {
            format!("git status exited with {:?}", res.code)
        });
    }
    Ok(res.stdout.lines().filter(|l| !l.trim().is_empty()).count())
}

/// RAII cleanup for a temporary fetched ref (`refs/wovra/tmp-pr-...`).
struct TempRefGuard<'a> {
    repo_dir: &'a Path,
    ref_name: String,
}

impl Drop for TempRefGuard<'_> {
    fn drop(&mut self) {
        let _ = run_cmd("git", self.repo_dir, &["update-ref", "-d", &self.ref_name], LOCAL_GIT_TIMEOUT);
    }
}

// --------------------------------------------------------------------------- Porcelain Worktree Parser

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorktreeEntry {
    pub path: String,
    pub head_sha: Option<String>,
    pub branch: Option<String>,
    pub detached: bool,
    pub bare: bool,
    pub locked: bool,
    pub prunable: bool,
    pub is_main: bool,
    pub is_managed: bool,
    pub is_team: bool,
    pub dirty: bool,
    pub dirty_count: usize,
    pub dirty_unknown: bool,
    pub linked_session_ids: Vec<String>,
}

#[derive(Debug, Clone)]
struct RawWorktree {
    path: PathBuf,
    head_sha: Option<String>,
    branch: Option<String>,
    detached: bool,
    bare: bool,
    locked: bool,
    lock_reason: Option<String>,
    prunable: bool,
}

fn parse_worktree_porcelain(raw: &str) -> Vec<RawWorktree> {
    let mut entries = Vec::new();
    let mut cur: Option<RawWorktree> = None;

    for line in raw.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            if let Some(entry) = cur.take() {
                entries.push(entry);
            }
            continue;
        }
        if let Some(p) = line.strip_prefix("worktree ") {
            if let Some(entry) = cur.take() {
                entries.push(entry);
            }
            cur = Some(RawWorktree {
                path: PathBuf::from(p),
                head_sha: None,
                branch: None,
                detached: false,
                bare: false,
                locked: false,
                lock_reason: None,
                prunable: false,
            });
        } else if let Some(entry) = cur.as_mut() {
            if let Some(sha) = line.strip_prefix("HEAD ") {
                let s = sha.trim();
                if !s.is_empty() && !s.chars().all(|c| c == '0') {
                    entry.head_sha = Some(s.to_owned());
                }
            } else if let Some(b) = line.strip_prefix("branch ") {
                let b = b.trim();
                entry.branch = Some(b.strip_prefix("refs/heads/").unwrap_or(b).to_owned());
            } else if line == "detached" {
                entry.detached = true;
            } else if line == "bare" {
                entry.bare = true;
            } else if line == "locked" {
                entry.locked = true;
            } else if let Some(reason) = line.strip_prefix("locked ") {
                entry.locked = true;
                let trimmed = reason.trim();
                if !trimmed.is_empty() {
                    entry.lock_reason = Some(trimmed.to_owned());
                }
            } else if line == "prunable" || line.starts_with("prunable ") {
                entry.prunable = true;
            }
        }
    }
    if let Some(entry) = cur.take() {
        entries.push(entry);
    }
    entries
}

fn list_project_worktrees(
    ctx: &GitGithubCtx<'_>,
    project: &ProjectRecord,
    compute_dirty: bool,
) -> Result<Vec<WorktreeEntry>, M1Error> {
    let repo_dir = Path::new(&project.repo_path);
    let main_root = ensure_git_repo(repo_dir)?;
    let raw_out = run_git(&main_root, &["worktree", "list", "--porcelain"], LOCAL_GIT_TIMEOUT)?;
    let raw_entries = parse_worktree_porcelain(&raw_out);

    let managed_prefix = ctx.chat_worktree_root.join(&project.project_id);
    let managed_canon = canonical_path(&managed_prefix).unwrap_or(managed_prefix);

    let sessions = ctx.store.list_sessions(Some(&project.project_id), false)?;
    let mut linked_by_path: HashMap<PathBuf, Vec<String>> = HashMap::new();
    let mut main_sessions: Vec<String> = Vec::new();
    for s in sessions {
        match &s.worktree_path {
            Some(wp) => {
                let canon = canonical_path(Path::new(wp)).unwrap_or_else(|_| PathBuf::from(wp));
                linked_by_path.entry(canon).or_default().push(s.session_id);
            }
            None => main_sessions.push(s.session_id),
        }
    }

    let mut out = Vec::with_capacity(raw_entries.len());
    for (idx, item) in raw_entries.into_iter().enumerate() {
        let canon = canonical_path(&item.path).unwrap_or_else(|_| item.path.clone());
        let is_main = idx == 0 || canon == main_root;
        let is_managed = canon.starts_with(&managed_canon);
        let is_team = ctx.store.is_team_worktree(&canon)?;
        let (dirty_count, dirty_unknown) = if !compute_dirty || item.bare {
            (0, false)
        } else if !canon.exists() {
            (0, true)
        } else {
            match dirty_count_in(&canon) {
                Ok(n) => (n, false),
                Err(_) => (0, true),
            }
        };
        let mut linked = linked_by_path.remove(&canon).unwrap_or_default();
        if is_main {
            linked.extend(main_sessions.iter().cloned());
        }
        out.push(WorktreeEntry {
            path: canon.display().to_string(),
            head_sha: item.head_sha,
            branch: item.branch,
            detached: item.detached,
            bare: item.bare,
            locked: item.locked,
            prunable: item.prunable,
            is_main,
            is_managed,
            is_team,
            dirty: dirty_count > 0,
            dirty_count,
            dirty_unknown,
            linked_session_ids: linked,
        });
    }
    Ok(out)
}

fn find_registered_worktree(
    ctx: &GitGithubCtx<'_>,
    project: &ProjectRecord,
    raw_path: &str,
) -> Result<(PathBuf, WorktreeEntry), M1Error> {
    let target = canonical_path(Path::new(raw_path)).map_err(|_| {
        M1Error::new(
            ErrorCode::InvalidArgument,
            format!("ERR_WORKTREE_NOT_FOUND: worktree path {raw_path:?} does not exist"),
        )
    })?;
    let list = list_project_worktrees(ctx, project, true)?;
    for entry in list {
        let entry_path = canonical_path(Path::new(&entry.path)).unwrap_or_else(|_| PathBuf::from(&entry.path));
        if entry_path == target {
            return Ok((target, entry));
        }
    }
    Err(M1Error::new(
        ErrorCode::PolicyDenied,
        format!(
            "ERR_WORKTREE_NOT_OWNED: path {} is not a registered worktree of project {:?}",
            target.display(),
            project.project_id
        ),
    ))
}

fn update_session_worktree(
    ctx: &GitGithubCtx<'_>,
    session_id: &str,
    worktree_path: PatchField<String>,
    branch_name: PatchField<String>,
) -> Result<SessionRecord, M1Error> {
    let moved = worktree_path != PatchField::Missing;
    let sess = ctx.store.update_session(
        session_id,
        UpdateSessionInput { worktree_path, branch_name, ..Default::default() },
    )?;
    if moved {
        (ctx.on_session_worktree_moved)(&sess.session_id)?;
    }
    ctx.events.emit(
        "session.changed",
        json!({
            "action": "updated",
            "project_id": sess.project_id,
            "session_id": sess.session_id,
        }),
    );
    Ok(sess)
}

// --------------------------------------------------------------------------- v2.git.* Handlers

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorktreeListArgs {
    project_id: String,
}

fn worktree_list(ctx: &GitGithubCtx<'_>, a: WorktreeListArgs) -> Result<Value, M1Error> {
    let project = open_active_project(ctx, &a.project_id)?;
    let worktrees = list_project_worktrees(ctx, &project, true)?;
    Ok(json!({
        "project_id": project.project_id,
        "worktrees": worktrees,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorktreeCreateArgs {
    project_id: String,
    branch_name: String,
    #[serde(default)]
    base_ref: Option<String>,
    #[serde(default = "default_true")]
    create_branch: bool,
    #[serde(default)]
    session_id: Option<String>,
}

fn default_true() -> bool {
    true
}

fn worktree_create(ctx: &GitGithubCtx<'_>, a: WorktreeCreateArgs) -> Result<Value, M1Error> {
    let project = open_active_project(ctx, &a.project_id)?;
    // Validate session ownership and idle state before mutating git.
    if let Some(sid) = a.session_id.as_deref() {
        let (_, _) = resolve_work_dir(ctx, &project, Some(sid))?;
        ensure_no_active_turn(ctx, sid)?;
    }
    let repo_dir = ensure_git_repo(Path::new(&project.repo_path))?;
    let branch = validate_branch_name(&repo_dir, &a.branch_name)?;
    let base_ref = match a.base_ref.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            let r = validate_ref_name(raw, "base_ref")?;
            let verify_arg = format!("{r}^{{commit}}");
            run_git(&repo_dir, &["rev-parse", "--verify", &verify_arg], LOCAL_GIT_TIMEOUT)?;
            Some(r)
        }
        _ => None,
    };

    if a.create_branch && ref_exists(&repo_dir, &format!("refs/heads/{branch}"))? {
        return Err(M1Error::new(
            ErrorCode::InvalidArgument,
            format!("ERR_BRANCH_EXISTS: local branch {branch:?} already exists"),
        ));
    }

    let project_wt_root = ctx.chat_worktree_root.join(&project.project_id);
    ensure_private_dir(&project_wt_root)?;
    let slug = slugify_branch(&branch);
    let mut target_dir = project_wt_root.join(format!("{slug}-{}", random_hex_4()));
    let mut tries = 0;
    while target_dir.exists() && tries < 8 {
        target_dir = project_wt_root.join(format!("{slug}-{}", random_hex_4()));
        tries += 1;
    }
    let target_str = target_dir.to_string_lossy().into_owned();

    if a.create_branch {
        let mut args: Vec<&str> = vec!["worktree", "add", "-b", &branch, "--", &target_str];
        if let Some(base) = base_ref.as_deref() {
            args.push(base);
        }
        run_git(&repo_dir, &args, LOCAL_GIT_TIMEOUT)?;
    } else {
        run_git(&repo_dir, &["worktree", "add", "--", &target_str, &branch], LOCAL_GIT_TIMEOUT)?;
    }

    let canon = canonical_path(&target_dir)?;
    let canon_str = canon.display().to_string();

    let updated_session = if let Some(sid) = a.session_id.as_deref() {
        Some(update_session_worktree(
            ctx,
            sid,
            PatchField::Value(canon_str.clone()),
            PatchField::Value(branch.clone()),
        )?)
    } else {
        None
    };

    let git = inspect_git_snapshot(&canon);
    let worktree = list_project_worktrees(ctx, &project, true)?
        .into_iter()
        .find(|w| w.path == canon_str)
        .unwrap_or(WorktreeEntry {
            path: canon_str.clone(),
            head_sha: git.head_sha.clone(),
            branch: Some(branch.clone()),
            detached: false,
            bare: false,
            locked: false,
            prunable: false,
            is_main: false,
            is_managed: true,
            is_team: false,
            dirty: false,
            dirty_count: 0,
            dirty_unknown: false,
            linked_session_ids: updated_session
                .as_ref()
                .map(|s| vec![s.session_id.clone()])
                .unwrap_or_default(),
        });

    ctx.events.emit(
        "git.changed",
        json!({
            "project_id": project.project_id,
            "action": "worktree_created",
            "worktree_path": canon_str,
            "branch": branch,
        }),
    );

    Ok(json!({
        "project_id": project.project_id,
        "worktree": worktree,
        "session": updated_session,
        "git": git,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorktreeCreateSessionArgs {
    project_id: String,
    branch_name: String,
    #[serde(default)]
    base_ref: Option<String>,
    #[serde(default)]
    title: Option<String>,
}

/// Ownership-safe compensating rollback for a managed worktree and newly-created branch when an
/// intermediate step of `v2.git.worktree.create_session` fails.
///
/// Never force-deletes a worktree containing concurrent user changes or referenced by another
/// session/team, and deletes `refs/heads/<branch>` strictly via Git's atomic compare-and-delete
/// (`git update-ref -d <ref> <expected_base_sha>`) so concurrently committed work is never lost.
/// Returns a list of any cleanup warnings so rollback failures are never silently swallowed.
#[allow(clippy::too_many_arguments)]
fn rollback_created_worktree(
    ctx: &GitGithubCtx<'_>,
    project_id: &str,
    repo_dir: &Path,
    target_dir: &Path,
    branch: &str,
    expected_base_sha: &str,
    claim_token: &str,
    project_wt_root: &Path,
    partial_add_failure: bool,
) -> Vec<String> {
    let mut warnings = Vec::new();
    let target_str = target_dir.to_string_lossy().into_owned();

    // 1. Verify positive per-invocation ownership evidence from `git worktree list --porcelain`:
    //    `target_dir` MUST carry our unique lock reason `claim_token` written by THIS invocation's
    //    `git worktree add --lock --reason <claim_token>`. A competing creator's worktree at the
    //    same path/branch will not carry `claim_token` and will never be touched.
    let target_canon = if target_dir.exists() {
        canonical_path(target_dir).unwrap_or_else(|_| target_dir.to_path_buf())
    } else {
        target_dir.to_path_buf()
    };
    let mut target_registered_in_git = false;
    let mut invocation_owns_worktree = false;
    let mut worktree_owns_branch = false;
    let mut other_worktree_uses_branch = false;
    match run_git(repo_dir, &["worktree", "list", "--porcelain"], LOCAL_GIT_TIMEOUT) {
        Ok(raw_wt) => {
            for entry in parse_worktree_porcelain(&raw_wt) {
                let entry_canon = canonical_path(&entry.path).unwrap_or(entry.path);
                let is_target = target_dir.exists() && entry_canon == target_canon;
                if is_target {
                    target_registered_in_git = true;
                    if entry.locked && entry.lock_reason.as_deref() == Some(claim_token) {
                        invocation_owns_worktree = true;
                        if entry.branch.as_deref() == Some(branch) {
                            worktree_owns_branch = true;
                        }
                    }
                } else if entry.branch.as_deref() == Some(branch) {
                    other_worktree_uses_branch = true;
                }
            }
        }
        Err(e) => {
            warnings.push(format!("worktree ownership verification failed: {e}"));
        }
    }

    let mut allow_worktree_cleanup = true;
    if target_dir.parent() != Some(project_wt_root) {
        warnings.push("refused worktree rollback: target outside managed root".to_owned());
        allow_worktree_cleanup = false;
    }
    if allow_worktree_cleanup {
        if let Ok(meta) = fs::symlink_metadata(target_dir) {
            if meta.file_type().is_symlink() {
                warnings.push("refused worktree rollback: target is a symlink".to_owned());
                allow_worktree_cleanup = false;
            }
        }
    }
    if allow_worktree_cleanup && target_dir.exists() {
        match ctx.store.is_team_worktree(&target_canon) {
            Ok(true) => {
                warnings.push("refused worktree rollback: target is team-owned".to_owned());
                allow_worktree_cleanup = false;
            }
            Err(e) => {
                warnings.push(format!("refused worktree rollback: team check failed: {e}"));
                allow_worktree_cleanup = false;
            }
            Ok(false) => {}
        }
        if allow_worktree_cleanup {
            match ctx.store.list_sessions(Some(project_id), true) {
                Ok(sessions) => {
                    let has_linked = sessions.iter().any(|s| {
                        s.worktree_path.as_deref().is_some_and(|wp| {
                            canonical_path(Path::new(wp)).unwrap_or_else(|_| PathBuf::from(wp))
                                == target_canon
                        })
                    });
                    if has_linked {
                        warnings.push("refused worktree rollback: worktree is linked to a session".to_owned());
                        allow_worktree_cleanup = false;
                    }
                }
                Err(e) => {
                    warnings.push(format!("refused worktree rollback: session lookup failed: {e}"));
                    allow_worktree_cleanup = false;
                }
            }
        }
    }

    // 2. Remove worktree ONLY when this invocation positively owns it via `claim_token`
    //    (unlocking our invocation lock first, then removing WITHOUT `--force` so concurrent
    //    untracked/modified files are never destroyed). Never touch a competing registered worktree.
    let mut worktree_removed = false;
    if allow_worktree_cleanup && target_dir.exists() {
        if invocation_owns_worktree {
            if let Err(unlock_err) = run_git(repo_dir, &["worktree", "unlock", "--", &target_str], LOCAL_GIT_TIMEOUT) {
                warnings.push(format!("worktree unlock failed during rollback: {unlock_err}"));
            } else {
                match run_git(repo_dir, &["worktree", "remove", "--", &target_str], LOCAL_GIT_TIMEOUT) {
                    Ok(_) => {
                        worktree_removed = true;
                    }
                    Err(rm_err) => {
                        warnings.push(format!("worktree cleanup skipped/failed (preserving files): {rm_err}"));
                    }
                }
            }
        } else if !target_registered_in_git && partial_add_failure && !target_dir.join(".git").exists() {
            if let Err(dir_err) = fs::remove_dir(target_dir) {
                warnings.push(format!("unregistered directory cleanup failed: {dir_err}"));
            }
        } else if !partial_add_failure {
            warnings.push("refused worktree rollback: missing invocation ownership lock".to_owned());
        }
    }

    if let Err(e) = run_git(repo_dir, &["worktree", "prune"], LOCAL_GIT_TIMEOUT) {
        warnings.push(format!("git worktree prune failed: {e}"));
    }

    // 3. Delete `refs/heads/<branch>` ONLY when we have positive ownership evidence that:
    //    - our `target_dir` was registered on `refs/heads/<branch>` (`worktree_owns_branch`),
    //    - our `target_dir` was actually removed (`worktree_removed`, never deleting a branch of a retained worktree),
    //    - no other worktree checks out `refs/heads/<branch>`, AND
    //    - Git's atomic compare-and-delete confirms tip is still `expected_base_sha`.
    if worktree_owns_branch {
        if !worktree_removed {
            warnings.push(format!(
                "branch rollback skipped for {branch:?}: preserving branch checked out by retained worktree"
            ));
        } else if other_worktree_uses_branch {
            warnings.push(format!(
                "branch rollback skipped for {branch:?}: branch is checked out by another worktree"
            ));
        } else {
            let full_ref = format!("refs/heads/{branch}");
            match ref_exists(repo_dir, &full_ref) {
                Ok(true) => {
                    if let Err(e) = run_git(
                        repo_dir,
                        &["update-ref", "-d", &full_ref, expected_base_sha],
                        LOCAL_GIT_TIMEOUT,
                    ) {
                        warnings.push(format!("branch rollback skipped/failed for {branch:?}: {e}"));
                    }
                }
                Ok(false) => {}
                Err(e) => warnings.push(format!("branch existence check failed during rollback: {e}")),
            }
        }
    }

    let _ = fs::remove_dir(project_wt_root);
    warnings
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WorktreeCreateSessionFailPoint {
    None,
    #[cfg(test)]
    BeforeWorktreeAdd,
    #[cfg(test)]
    AfterWorktreeCreate,
    #[cfg(test)]
    AfterSessionCreate,
    #[cfg(test)]
    AfterBindListWorktrees,
}

fn worktree_create_session(ctx: &GitGithubCtx<'_>, a: WorktreeCreateSessionArgs) -> Result<Value, M1Error> {
    worktree_create_session_inner(ctx, a, WorktreeCreateSessionFailPoint::None, None)
}

fn worktree_create_session_inner(
    ctx: &GitGithubCtx<'_>,
    a: WorktreeCreateSessionArgs,
    fail_point: WorktreeCreateSessionFailPoint,
    #[allow(unused_variables)]
    on_before_fail_hook: Option<&dyn Fn(&Path, &str, Option<&SessionRecord>)>,
) -> Result<Value, M1Error> {
    let _ = fail_point;
    let project = open_active_project(ctx, &a.project_id)?;
    let repo_dir = ensure_git_repo(Path::new(&project.repo_path))?;
    let branch = validate_branch_name(&repo_dir, &a.branch_name)?;
    let base_ref = match a.base_ref.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(validate_ref_name(raw, "base_ref")?),
        _ => None,
    };
    let base_spec = match base_ref.as_deref() {
        Some(r) => format!("{r}^{{commit}}"),
        None => "HEAD^{commit}".to_owned(),
    };
    let expected_base_sha = run_git(&repo_dir, &["rev-parse", "--verify", &base_spec], LOCAL_GIT_TIMEOUT)?
        .trim()
        .to_owned();

    if ref_exists(&repo_dir, &format!("refs/heads/{branch}"))? {
        return Err(M1Error::new(
            ErrorCode::InvalidArgument,
            format!("ERR_BRANCH_EXISTS: local branch {branch:?} already exists"),
        ));
    }

    let project_wt_root = ctx.chat_worktree_root.join(&project.project_id);
    ensure_private_dir(&project_wt_root)?;
    let slug = slugify_branch(&branch);
    let mut target_dir = project_wt_root.join(format!("{slug}-{}", random_hex_4()));
    let mut tries = 0;
    while target_dir.exists() && tries < 8 {
        target_dir = project_wt_root.join(format!("{slug}-{}", random_hex_4()));
        tries += 1;
    }
    if target_dir.exists() {
        return Err(M1Error::new(
            ErrorCode::Io,
            "ERR_WORKTREE_PATH_COLLISION: could not allocate a fresh worktree directory",
        ));
    }
    let target_str = target_dir.to_string_lossy().into_owned();

    #[cfg(test)]
    if fail_point == WorktreeCreateSessionFailPoint::BeforeWorktreeAdd {
        if let Some(hook) = on_before_fail_hook {
            hook(&target_dir, &branch, None);
        }
    }

    let claim_token = format!("wovra-create-{}-{}-{}", random_hex_4(), random_hex_4(), random_hex_4());
    let args: [&str; 10] = [
        "worktree",
        "add",
        "--lock",
        "--reason",
        &claim_token,
        "-b",
        &branch,
        "--",
        &target_str,
        &expected_base_sha,
    ];
    if let Err(add_err) = run_git(&repo_dir, &args, LOCAL_GIT_TIMEOUT) {
        let warnings = rollback_created_worktree(
            ctx,
            &project.project_id,
            &repo_dir,
            &target_dir,
            &branch,
            &expected_base_sha,
            &claim_token,
            &project_wt_root,
            true,
        );
        return if warnings.is_empty() {
            Err(add_err)
        } else {
            Err(M1Error::new(
                add_err.code(),
                format!("{} (rollback incomplete: {})", add_err.message(), warnings.join("; ")),
            ))
        };
    }

    let mut rollback_warnings: Vec<String> = Vec::new();
    let finish = |rollback_warnings: &mut Vec<String>| -> Result<(PathBuf, SessionRecord), M1Error> {
        #[cfg(test)]
        if fail_point == WorktreeCreateSessionFailPoint::AfterWorktreeCreate {
            if let Some(hook) = on_before_fail_hook {
                hook(&target_dir, &branch, None);
            }
            return Err(M1Error::new(ErrorCode::Internal, "injected failure after worktree create"));
        }
        let canon = canonical_path(&target_dir)?;
        let canon_str = canon.display().to_string();
        let session_title = a
            .title
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| branch.clone());
        let created = ctx.store.create_session(NewSessionInput {
            session_id: None,
            project_id: project.project_id.clone(),
            title: Some(session_title),
            harness: None,
            model: None,
            effort: None,
            branch_name: Some(branch.clone()),
            imported_from: None,
            external_session_id: None,
        })?;

        let bind_res: Result<SessionRecord, M1Error> = (|| {
            #[cfg(test)]
            if fail_point == WorktreeCreateSessionFailPoint::AfterSessionCreate {
                if let Some(hook) = on_before_fail_hook {
                    hook(&canon, &branch, Some(&created));
                }
                return Err(M1Error::new(ErrorCode::Internal, "injected failure after session create"));
            }
            ctx.store.update_session(
                &created.session_id,
                UpdateSessionInput {
                    title: None,
                    status: None,
                    branch_name: PatchField::Value(branch.clone()),
                    worktree_path: PatchField::Value(canon_str),
                    archived: None,
                    expected_version: Some(created.version),
                    touch_turn: false,
                },
            )
        })();

        match bind_res {
            Ok(bound) => Ok((canon, bound)),
            Err(err) => {
                match ctx.store.delete_session_if_unmodified(&created.session_id, created.version) {
                    Ok(true) => {}
                    Ok(false) => rollback_warnings.push(format!(
                        "session {:?} was concurrently modified; skipped destructive delete",
                        created.session_id
                    )),
                    Err(del_err) => rollback_warnings.push(format!(
                        "failed to roll back session {:?}: {del_err}",
                        created.session_id
                    )),
                }
                Err(err)
            }
        }
    };

    let (canon, bound_session) = match finish(&mut rollback_warnings) {
        Ok(pair) => pair,
        Err(err) => {
            rollback_warnings.extend(rollback_created_worktree(
                ctx,
                &project.project_id,
                &repo_dir,
                &target_dir,
                &branch,
                &expected_base_sha,
                &claim_token,
                &project_wt_root,
                false,
            ));
            return if rollback_warnings.is_empty() {
                Err(err)
            } else {
                Err(M1Error::new(
                    err.code(),
                    format!("{} (rollback incomplete: {})", err.message(), rollback_warnings.join("; ")),
                ))
            };
        }
    };

    // Release the temporary creation lock now that the worktree and session are committed and bound.
    let _ = run_git(&repo_dir, &["worktree", "unlock", "--", &target_str], LOCAL_GIT_TIMEOUT);

    let canon_str = canon.display().to_string();
    let git = inspect_git_snapshot(&canon);
    let listed = {
        #[cfg(test)]
        {
            if fail_point == WorktreeCreateSessionFailPoint::AfterBindListWorktrees {
                Err(M1Error::new(ErrorCode::Internal, "injected worktree list failure after bind"))
            } else {
                list_project_worktrees(ctx, &project, true)
            }
        }
        #[cfg(not(test))]
        {
            list_project_worktrees(ctx, &project, true)
        }
    };
    let worktree = listed
        .ok()
        .and_then(|list| list.into_iter().find(|w| w.path == canon_str))
        .unwrap_or(WorktreeEntry {
            path: canon_str.clone(),
            head_sha: git.head_sha.clone(),
            branch: Some(branch.clone()),
            detached: false,
            bare: false,
            locked: false,
            prunable: false,
            is_main: false,
            is_managed: true,
            is_team: false,
            dirty: false,
            dirty_count: 0,
            dirty_unknown: false,
            linked_session_ids: vec![bound_session.session_id.clone()],
        });

    ctx.events.emit(
        "session.changed",
        json!({
            "action": "created",
            "project_id": bound_session.project_id,
            "session_id": bound_session.session_id,
        }),
    );
    ctx.events.emit(
        "git.changed",
        json!({
            "project_id": project.project_id,
            "action": "worktree_created",
            "worktree_path": canon_str,
            "branch": branch,
        }),
    );

    Ok(json!({
        "project_id": project.project_id,
        "worktree": worktree,
        "session": bound_session,
        "git": git,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorktreeRemoveArgs {
    project_id: String,
    worktree_path: String,
    #[serde(default)]
    force: bool,
    #[serde(default)]
    delete_branch: bool,
}

fn worktree_remove(ctx: &GitGithubCtx<'_>, a: WorktreeRemoveArgs) -> Result<Value, M1Error> {
    let project = open_active_project(ctx, &a.project_id)?;
    let repo_dir = ensure_git_repo(Path::new(&project.repo_path))?;
    let (target_canon, entry) = find_registered_worktree(ctx, &project, &a.worktree_path)?;

    if entry.is_main {
        return Err(M1Error::new(
            ErrorCode::PolicyDenied,
            "ERR_WORKTREE_MAIN_FORBIDDEN: cannot remove the main project worktree",
        ));
    }
    if entry.is_team || ctx.store.is_team_worktree(&target_canon)? {
        return Err(M1Error::new(
            ErrorCode::PolicyDenied,
            "ERR_WORKTREE_TEAM_OWNED: worktree is owned by an active or recorded team worker and cannot be removed here",
        ));
    }
    if entry.locked {
        return Err(M1Error::new(
            ErrorCode::PolicyDenied,
            "ERR_WORKTREE_LOCKED: worktree is locked and cannot be removed",
        ));
    }
    if entry.dirty_unknown && !a.force {
        return Err(M1Error::new(
            ErrorCode::PolicyDenied,
            "ERR_WORKTREE_DIRTY_UNKNOWN: could not inspect worktree status; pass force=true to remove",
        ));
    }
    if entry.dirty_count > 0 && !a.force {
        return Err(M1Error::new(
            ErrorCode::PolicyDenied,
            format!(
                "ERR_WORKTREE_DIRTY: worktree has {} uncommitted changes; pass force=true to remove",
                entry.dirty_count
            ),
        ));
    }

    // Collect linked sessions and refuse removal if ANY linked session has an active turn (even when force=true).
    let all_sessions = ctx.store.list_sessions(Some(&project.project_id), true)?;
    let mut linked_sessions = Vec::new();
    for s in all_sessions {
        if let Some(wp) = &s.worktree_path {
            let s_canon = canonical_path(Path::new(wp)).unwrap_or_else(|_| PathBuf::from(wp));
            if s_canon == target_canon {
                ensure_no_active_turn(ctx, &s.session_id)?;
                linked_sessions.push(s);
            }
        }
    }

    // Execute `git worktree remove` FIRST so failures never leave sessions detached!
    let target_str = target_canon.to_string_lossy().into_owned();
    let mut remove_args: Vec<&str> = vec!["worktree", "remove"];
    if a.force {
        remove_args.push("--force");
    }
    remove_args.push("--");
    remove_args.push(&target_str);
    run_git(&repo_dir, &remove_args, LOCAL_GIT_TIMEOUT)?;

    // Only after git succeeded, unbind linked sessions and renew waiting handoffs.
    let main_branch = current_branch_in(&repo_dir);
    let mut unbound_session_ids = Vec::with_capacity(linked_sessions.len());
    for s in linked_sessions {
        let branch_patch = match &main_branch {
            Some(b) => PatchField::Value(b.clone()),
            None => PatchField::Null,
        };
        update_session_worktree(ctx, &s.session_id, PatchField::Null, branch_patch)?;
        unbound_session_ids.push(s.session_id);
    }

    let mut branch_deleted = false;
    let mut branch_delete_error: Option<String> = None;
    if a.delete_branch
        && let Some(branch) = entry.branch.as_deref()
        && validate_branch_name(&repo_dir, branch).is_ok()
    {
        let flag = if a.force { "-D" } else { "-d" };
        match run_git(&repo_dir, &["branch", flag, "--", branch], LOCAL_GIT_TIMEOUT) {
            Ok(_) => branch_deleted = true,
            Err(e) => branch_delete_error = Some(e.message().to_owned()),
        }
    }

    // Clean up empty managed project directory quietly if it became empty.
    if let Some(parent) = target_canon.parent()
        && parent.starts_with(ctx.chat_worktree_root)
    {
        let _ = fs::remove_dir(parent);
    }

    ctx.events.emit(
        "git.changed",
        json!({
            "project_id": project.project_id,
            "action": "worktree_removed",
            "worktree_path": target_str,
        }),
    );

    Ok(json!({
        "project_id": project.project_id,
        "removed": true,
        "worktree_path": target_str,
        "unbound_session_ids": unbound_session_ids,
        "branch_deleted": branch_deleted,
        "branch_delete_error": branch_delete_error,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorktreeBindSessionArgs {
    session_id: String,
    #[serde(default)]
    worktree_path: Option<String>,
}

fn worktree_bind_session(ctx: &GitGithubCtx<'_>, a: WorktreeBindSessionArgs) -> Result<Value, M1Error> {
    let (session, project) = ctx.store.session_and_project(&a.session_id)?;
    if project.archived {
        return Err(M1Error::new(
            ErrorCode::PolicyDenied,
            format!("ERR_PROJECT_ARCHIVED: project {:?} is archived", project.project_id),
        ));
    }
    ensure_no_active_turn(ctx, &session.session_id)?;
    let repo_dir = ensure_git_repo(Path::new(&project.repo_path))?;

    let (target_dir, wt_patch, branch_patch) = match a.worktree_path.as_deref() {
        Some(raw) => {
            let (canon, entry) = find_registered_worktree(ctx, &project, raw)?;
            if entry.is_team || ctx.store.is_team_worktree(&canon)? {
                return Err(M1Error::new(
                    ErrorCode::PolicyDenied,
                    "ERR_WORKTREE_TEAM_OWNED: cannot bind a conversation to a team-owned worktree",
                ));
            }
            let branch = entry.branch.or_else(|| current_branch_in(&canon));
            let b_patch = match branch {
                Some(b) => PatchField::Value(b),
                None => PatchField::Null,
            };
            if entry.is_main {
                (repo_dir, PatchField::Null, b_patch)
            } else {
                let s = canon.display().to_string();
                (canon, PatchField::Value(s), b_patch)
            }
        }
        None => {
            let b_patch = match current_branch_in(&repo_dir) {
                Some(b) => PatchField::Value(b),
                None => PatchField::Null,
            };
            (repo_dir, PatchField::Null, b_patch)
        }
    };

    let updated = update_session_worktree(ctx, &session.session_id, wt_patch, branch_patch)?;
    let git = inspect_git_snapshot(&target_dir);

    ctx.events.emit(
        "git.changed",
        json!({
            "project_id": project.project_id,
            "session_id": updated.session_id,
            "action": "worktree_bound",
            "worktree_path": updated.worktree_path,
        }),
    );

    Ok(json!({
        "session": updated,
        "work_dir": target_dir.display().to_string(),
        "git": git,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BranchesArgs {
    project_id: String,
    #[serde(default)]
    session_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BranchInfo {
    pub name: String,
    pub is_remote: bool,
    pub is_current: bool,
    pub upstream: Option<String>,
    pub ahead: usize,
    pub behind: usize,
    pub worktree_path: Option<String>,
}

fn parse_upstream_track(track: &str) -> (usize, usize) {
    let inner = track.trim().trim_start_matches('[').trim_end_matches(']');
    let mut ahead = 0usize;
    let mut behind = 0usize;
    for part in inner.split(',') {
        let part = part.trim();
        if let Some(n) = part.strip_prefix("ahead ") {
            ahead = n.trim().parse().unwrap_or(0);
        } else if let Some(n) = part.strip_prefix("behind ") {
            behind = n.trim().parse().unwrap_or(0);
        }
    }
    (ahead, behind)
}

fn git_branches(ctx: &GitGithubCtx<'_>, a: BranchesArgs) -> Result<Value, M1Error> {
    let project = open_active_project(ctx, &a.project_id)?;
    let (work_dir, _) = resolve_work_dir(ctx, &project, a.session_id.as_deref())?;
    let canon_dir = ensure_git_repo(&work_dir)?;

    let worktrees = list_project_worktrees(ctx, &project, false).unwrap_or_default();
    let mut wt_by_branch: HashMap<String, String> = HashMap::new();
    for wt in worktrees {
        if let Some(b) = wt.branch {
            wt_by_branch.entry(b).or_insert(wt.path);
        }
    }

    let current = current_branch_in(&canon_dir);
    let out = run_git(
        &canon_dir,
        &[
            "for-each-ref",
            "--sort=-committerdate",
            "--format=%(refname)\t%(refname:short)\t%(HEAD)\t%(upstream:short)\t%(upstream:track)",
            "refs/heads",
            "refs/remotes",
        ],
        LOCAL_GIT_TIMEOUT,
    )?;

    let mut branches = Vec::new();
    let mut seen_local = HashSet::new();
    for line in out.lines() {
        let mut parts = line.splitn(5, '\t');
        let refname = parts.next().unwrap_or("");
        let short = parts.next().unwrap_or("");
        let head_mark = parts.next().unwrap_or("");
        let upstream = parts.next().unwrap_or("").trim();
        let track = parts.next().unwrap_or("").trim();
        if refname.is_empty() || short.is_empty() {
            continue;
        }
        let is_remote = refname.starts_with("refs/remotes/");
        if is_remote && (short.ends_with("/HEAD") || !short.contains('/')) {
            continue;
        }
        if !is_remote {
            seen_local.insert(short.to_owned());
        }
        let is_current = !is_remote && (head_mark == "*" || current.as_deref() == Some(short));
        let (ahead, behind) = parse_upstream_track(track);
        let worktree_path = if !is_remote { wt_by_branch.get(short).cloned() } else { None };
        branches.push(BranchInfo {
            name: short.to_owned(),
            is_remote,
            is_current,
            upstream: if upstream.is_empty() { None } else { Some(upstream.to_owned()) },
            ahead,
            behind,
            worktree_path,
        });
    }

    // Handle unborn HEAD (brand new git init repo with zero commits)
    if let Some(cur) = &current
        && !seen_local.contains(cur)
    {
        branches.insert(
            0,
            BranchInfo {
                name: cur.clone(),
                is_remote: false,
                is_current: true,
                upstream: None,
                ahead: 0,
                behind: 0,
                worktree_path: Some(canon_dir.display().to_string()),
            },
        );
    }

    Ok(json!({
        "project_id": project.project_id,
        "work_dir": canon_dir.display().to_string(),
        "current": current,
        "branches": branches,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckoutArgs {
    project_id: String,
    #[serde(default)]
    session_id: Option<String>,
    branch: String,
    #[serde(default)]
    create: bool,
    #[serde(default)]
    base_ref: Option<String>,
}

fn git_checkout(ctx: &GitGithubCtx<'_>, a: CheckoutArgs) -> Result<Value, M1Error> {
    let project = open_active_project(ctx, &a.project_id)?;
    let (work_dir, session) = resolve_work_dir(ctx, &project, a.session_id.as_deref())?;
    let canon_dir = ensure_git_repo(&work_dir)?;

    if let Some(sess) = &session {
        ensure_no_active_turn(ctx, &sess.session_id)?;
    }
    ensure_no_active_turn_in_dir(ctx, &project, &canon_dir)?;

    if a.create {
        let branch = validate_branch_name(&canon_dir, &a.branch)?;
        let base_owned = match a.base_ref.as_deref() {
            Some(raw) if !raw.trim().is_empty() => {
                let r = validate_ref_name(raw, "base_ref")?;
                let verify = format!("{r}^{{commit}}");
                run_git(&canon_dir, &["rev-parse", "--verify", &verify], LOCAL_GIT_TIMEOUT)?;
                Some(r)
            }
            _ => None,
        };
        let mut args: Vec<&str> = vec!["switch", "-c", &branch];
        if let Some(base) = base_owned.as_deref() {
            args.push(base);
        }
        run_git(&canon_dir, &args, LOCAL_GIT_TIMEOUT)?;
    } else {
        let target = validate_ref_name(&a.branch, "branch")?;
        let is_local_ref = ref_exists(&canon_dir, &format!("refs/heads/{target}"))?;
        let is_remote_ref = !is_local_ref && ref_exists(&canon_dir, &format!("refs/remotes/{target}"))?;

        if is_local_ref {
            run_git(&canon_dir, &["switch", &target], LOCAL_GIT_TIMEOUT)?;
        } else if is_remote_ref {
            run_git(&canon_dir, &["switch", "--track", &target], LOCAL_GIT_TIMEOUT)?;
        } else {
            return Err(M1Error::new(
                ErrorCode::NotFound,
                format!("ERR_BRANCH_NOT_FOUND: branch {target:?} does not exist"),
            ));
        }
    }

    let active_branch = current_branch_in(&canon_dir);
    if let Some(sess) = session {
        let b_patch = match &active_branch {
            Some(b) => PatchField::Value(b.clone()),
            None => PatchField::Null,
        };
        ctx.store.update_session(
            &sess.session_id,
            UpdateSessionInput { branch_name: b_patch, ..Default::default() },
        )?;
        ctx.events.emit(
            "session.changed",
            json!({
                "action": "updated",
                "project_id": project.project_id,
                "session_id": sess.session_id,
            }),
        );
    }

    let git = inspect_git_snapshot(&canon_dir);
    ctx.events.emit(
        "git.changed",
        json!({
            "project_id": project.project_id,
            "work_dir": canon_dir.display().to_string(),
            "action": "checkout",
            "branch": active_branch,
        }),
    );

    Ok(json!({
        "project_id": project.project_id,
        "work_dir": canon_dir.display().to_string(),
        "branch": active_branch,
        "git": git,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CommitArgs {
    project_id: String,
    #[serde(default)]
    session_id: Option<String>,
    message: String,
    #[serde(default)]
    stage_all: bool,
    #[serde(default)]
    paths: Option<Vec<String>>,
}

fn git_commit(ctx: &GitGithubCtx<'_>, a: CommitArgs) -> Result<Value, M1Error> {
    let project = open_active_project(ctx, &a.project_id)?;
    let (work_dir, _) = resolve_work_dir(ctx, &project, a.session_id.as_deref())?;
    let canon_dir = ensure_git_repo(&work_dir)?;

    let message = a.message.trim();
    if message.is_empty() {
        return Err(M1Error::new(
            ErrorCode::InvalidArgument,
            "ERR_COMMIT_MESSAGE_EMPTY: commit message cannot be empty",
        ));
    }
    if message.len() > MAX_COMMIT_MSG_BYTES || message.contains('\0') {
        return Err(M1Error::new(
            ErrorCode::InvalidArgument,
            "ERR_COMMIT_MESSAGE_INVALID: commit message is invalid or too large",
        ));
    }

    if a.stage_all {
        run_git(&canon_dir, &["add", "-A"], LOCAL_GIT_TIMEOUT)?;
        run_git(&canon_dir, &["commit", "-m", message], LOCAL_GIT_TIMEOUT)?;
    } else if let Some(paths) = a.paths.as_ref()
        && !paths.is_empty()
    {
        if paths.len() > MAX_STAGE_PATHS {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                format!("paths exceeds maximum of {MAX_STAGE_PATHS}"),
            ));
        }
        let mut checked = Vec::with_capacity(paths.len());
        for p in paths {
            checked.push(validate_relative_path(p)?);
        }
        // Use `--literal-pathspecs` and `commit --only -- <paths...>` so globs/magic pathspecs
        // never expand and unrelated previously staged files stay untouched.
        let mut add_args: Vec<&str> = Vec::with_capacity(checked.len() + 3);
        add_args.push("--literal-pathspecs");
        add_args.push("add");
        add_args.push("--");
        for p in &checked {
            add_args.push(p.as_str());
        }
        run_git(&canon_dir, &add_args, LOCAL_GIT_TIMEOUT)?;

        let mut commit_args: Vec<&str> = Vec::with_capacity(checked.len() + 6);
        commit_args.extend(["--literal-pathspecs", "commit", "--only", "-m", message, "--"]);
        for p in &checked {
            commit_args.push(p.as_str());
        }
        run_git(&canon_dir, &commit_args, LOCAL_GIT_TIMEOUT)?;
    } else {
        run_git(&canon_dir, &["commit", "-m", message], LOCAL_GIT_TIMEOUT)?;
    }

    let commit_sha = run_git(&canon_dir, &["rev-parse", "HEAD"], LOCAL_GIT_TIMEOUT)?.trim().to_owned();
    let branch = current_branch_in(&canon_dir);
    let git = inspect_git_snapshot(&canon_dir);

    ctx.events.emit(
        "git.changed",
        json!({
            "project_id": project.project_id,
            "work_dir": canon_dir.display().to_string(),
            "action": "commit",
            "commit_sha": commit_sha,
            "branch": branch,
        }),
    );

    Ok(json!({
        "project_id": project.project_id,
        "work_dir": canon_dir.display().to_string(),
        "commit_sha": commit_sha,
        "branch": branch,
        "git": git,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PushArgs {
    project_id: String,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    remote: Option<String>,
    #[serde(default)]
    set_upstream: bool,
}

fn has_upstream(dir: &Path) -> bool {
    run_cmd(
        "git",
        dir,
        &["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"],
        LOCAL_GIT_TIMEOUT,
    )
    .map(|r| r.success && !r.stdout.trim().is_empty())
    .unwrap_or(false)
}

/// Safely pushes only the validated current local branch with explicit full refspec.
fn push_current_branch(
    canon_dir: &Path,
    remote_opt: Option<&str>,
    set_upstream: bool,
) -> Result<(String, String, String), M1Error> {
    let raw_branch = current_branch_in(canon_dir).ok_or_else(|| {
        M1Error::new(ErrorCode::InvalidArgument, "ERR_DETACHED_HEAD: cannot push a detached HEAD")
    })?;
    let branch = validate_branch_name(canon_dir, &raw_branch)?;

    // Reject unborn HEAD (repo with zero commits).
    run_git(canon_dir, &["rev-parse", "--verify", "HEAD^{commit}"], LOCAL_GIT_TIMEOUT).map_err(|_| {
        M1Error::new(ErrorCode::InvalidArgument, "ERR_UNBORN_HEAD: cannot push before initial commit")
    })?;

    let remote = match remote_opt {
        Some(r) if !r.trim().is_empty() => validate_remote_name(r)?,
        _ => {
            let cfg_key = format!("branch.{branch}.remote");
            run_git(canon_dir, &["config", "--get", &cfg_key], LOCAL_GIT_TIMEOUT)
                .ok()
                .and_then(|s| validate_remote_name(s.trim()).ok())
                .unwrap_or_else(|| "origin".to_owned())
        }
    };

    let upstream_exists = has_upstream(canon_dir);
    let refspec = format!("refs/heads/{branch}:refs/heads/{branch}");
    let mut args: Vec<&str> = vec!["push", "--no-follow-tags"];
    if set_upstream || !upstream_exists {
        args.push("-u");
    }
    args.extend(["--", &remote, &refspec]);

    let output = run_git(canon_dir, &args, NETWORK_GIT_TIMEOUT)?;
    Ok((remote, branch, output))
}

fn git_push(ctx: &GitGithubCtx<'_>, a: PushArgs) -> Result<Value, M1Error> {
    let project = open_active_project(ctx, &a.project_id)?;
    let (work_dir, _) = resolve_work_dir(ctx, &project, a.session_id.as_deref())?;
    let canon_dir = ensure_git_repo(&work_dir)?;

    let (remote, branch, output) =
        push_current_branch(&canon_dir, a.remote.as_deref(), a.set_upstream)?;
    let git = inspect_git_snapshot(&canon_dir);

    ctx.events.emit(
        "git.changed",
        json!({
            "project_id": project.project_id,
            "work_dir": canon_dir.display().to_string(),
            "action": "push",
            "branch": branch,
        }),
    );

    Ok(json!({
        "ok": true,
        "project_id": project.project_id,
        "work_dir": canon_dir.display().to_string(),
        "remote": remote,
        "branch": branch,
        "output": output.trim(),
        "git": git,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PullArgs {
    project_id: String,
    #[serde(default)]
    session_id: Option<String>,
}

fn git_pull(ctx: &GitGithubCtx<'_>, a: PullArgs) -> Result<Value, M1Error> {
    let project = open_active_project(ctx, &a.project_id)?;
    let (work_dir, _) = resolve_work_dir(ctx, &project, a.session_id.as_deref())?;
    let canon_dir = ensure_git_repo(&work_dir)?;

    let output = run_git(&canon_dir, &["pull", "--ff-only"], NETWORK_GIT_TIMEOUT)?;
    let git = inspect_git_snapshot(&canon_dir);

    ctx.events.emit(
        "git.changed",
        json!({
            "project_id": project.project_id,
            "work_dir": canon_dir.display().to_string(),
            "action": "pull",
        }),
    );

    Ok(json!({
        "ok": true,
        "project_id": project.project_id,
        "work_dir": canon_dir.display().to_string(),
        "output": output.trim(),
        "git": git,
    }))
}

// --------------------------------------------------------------------------- GitHub Helpers & Parsers

/// Extracts `owner/repo` from HTTPS or SSH GitHub remote URLs.
pub(crate) fn parse_github_repo_slug(remote_url: &str) -> Option<String> {
    let raw = remote_url.trim();
    let rest = if let Some(r) = raw.strip_prefix("https://github.com/") {
        r
    } else if let Some(r) = raw.strip_prefix("http://github.com/") {
        r
    } else if let Some(r) = raw.strip_prefix("git@github.com:") {
        r
    } else if let Some(r) = raw.strip_prefix("ssh://git@github.com/") {
        r
    } else {
        return None;
    };
    let clean = rest.trim_end_matches('/').trim_end_matches(".git");
    let mut segs = clean.split('/');
    let owner = segs.next()?;
    let repo = segs.next()?;
    if owner.is_empty() || repo.is_empty() || segs.next().is_some() {
        return None;
    }
    let valid_part = |s: &str| {
        s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    if valid_part(owner) && valid_part(repo) {
        Some(format!("{owner}/{repo}"))
    } else {
        None
    }
}

/// Returns `(remote_name, owner/repo)` for the first GitHub remote (`origin`, then `upstream`).
fn detect_github_remote(dir: &Path) -> Option<(String, String)> {
    for remote in ["origin", "upstream"] {
        if let Ok(url) = run_git(dir, &["config", "--get", &format!("remote.{remote}.url")], LOCAL_GIT_TIMEOUT)
            && let Some(slug) = parse_github_repo_slug(&url)
        {
            return Some((remote.to_owned(), slug));
        }
    }
    None
}

fn detect_github_repo_slug(dir: &Path) -> Option<String> {
    detect_github_remote(dir).map(|(_, slug)| slug)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ChecksSummary {
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    pub pending: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CheckRunItem {
    pub name: String,
    pub status: String,
    pub conclusion: Option<String>,
    pub details_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PullRequestSummary {
    pub number: u64,
    pub title: String,
    pub url: String,
    pub state: String,
    pub is_draft: bool,
    pub base_ref: String,
    pub head_ref: String,
    pub head_sha: Option<String>,
    pub mergeable: String,
    pub review_decision: Option<String>,
    pub author: Option<String>,
    pub updated_at: Option<String>,
    pub checks_summary: ChecksSummary,
}

pub(crate) fn parse_checks_from_rollup(rollup: Option<&Value>) -> (ChecksSummary, Vec<CheckRunItem>) {
    let mut summary = ChecksSummary::default();
    let mut items = Vec::new();
    let Some(arr) = rollup.and_then(Value::as_array) else {
        return (summary, items);
    };

    for entry in arr {
        let name = entry
            .get("name")
            .or_else(|| entry.get("context"))
            .and_then(Value::as_str)
            .unwrap_or("check")
            .to_owned();
        let details_url = entry
            .get("detailsUrl")
            .or_else(|| entry.get("targetUrl"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let (status, conclusion) = if let Some(st) = entry.get("status").and_then(Value::as_str) {
            let conc = entry
                .get("conclusion")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_ascii_uppercase());
            (st.to_ascii_uppercase(), conc)
        } else if let Some(state) = entry.get("state").and_then(Value::as_str) {
            let up = state.to_ascii_uppercase();
            match up.as_str() {
                "SUCCESS" => ("COMPLETED".to_owned(), Some("SUCCESS".to_owned())),
                "FAILURE" | "ERROR" => ("COMPLETED".to_owned(), Some("FAILURE".to_owned())),
                _ => ("IN_PROGRESS".to_owned(), None),
            }
        } else {
            ("PENDING".to_owned(), None)
        };

        summary.total += 1;
        match (status.as_str(), conclusion.as_deref()) {
            ("COMPLETED", Some("SUCCESS" | "NEUTRAL" | "SKIPPED")) => summary.passed += 1,
            (
                "COMPLETED",
                Some("FAILURE" | "TIMED_OUT" | "CANCELLED" | "ACTION_REQUIRED" | "STARTUP_FAILURE" | "STALE"),
            ) => summary.failed += 1,
            _ => summary.pending += 1,
        }

        items.push(CheckRunItem { name, status, conclusion, details_url });
    }

    (summary, items)
}

pub(crate) fn parse_pr_summary(v: &Value) -> Option<PullRequestSummary> {
    let number = v.get("number")?.as_u64()?;
    let title = v.get("title").and_then(Value::as_str).unwrap_or("").to_owned();
    let url = v.get("url").and_then(Value::as_str).unwrap_or("").to_owned();
    let state = v.get("state").and_then(Value::as_str).unwrap_or("OPEN").to_owned();
    let is_draft = v.get("isDraft").and_then(Value::as_bool).unwrap_or(false);
    let base_ref = v.get("baseRefName").and_then(Value::as_str).unwrap_or("").to_owned();
    let head_ref = v.get("headRefName").and_then(Value::as_str).unwrap_or("").to_owned();
    let head_sha = v
        .get("headRefOid")
        .and_then(Value::as_str)
        .and_then(|s| validate_commit_sha_40(s, "headRefOid").ok());
    let mergeable = v.get("mergeable").and_then(Value::as_str).unwrap_or("UNKNOWN").to_owned();
    let review_decision = v
        .get("reviewDecision")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let author = v
        .get("author")
        .and_then(|a| a.get("login"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let updated_at = v.get("updatedAt").and_then(Value::as_str).map(str::to_owned);
    let (checks_summary, _) = parse_checks_from_rollup(v.get("statusCheckRollup"));

    Some(PullRequestSummary {
        number,
        title,
        url,
        state,
        is_draft,
        base_ref,
        head_ref,
        head_sha,
        mergeable,
        review_decision,
        author,
        updated_at,
        checks_summary,
    })
}

pub(crate) fn parse_pr_list_json(raw: &str) -> Result<Vec<PullRequestSummary>, M1Error> {
    let val: Value = serde_json::from_str(raw)
        .map_err(|e| M1Error::new(ErrorCode::Internal, format!("failed to parse gh pr list JSON: {e}")))?;
    let arr = val
        .as_array()
        .ok_or_else(|| M1Error::new(ErrorCode::Internal, "gh pr list did not return a JSON array"))?;
    Ok(arr.iter().filter_map(parse_pr_summary).collect())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IssueSummary {
    pub number: u64,
    pub title: String,
    pub url: String,
    pub state: String,
    pub author: Option<String>,
    pub labels: Vec<String>,
    pub updated_at: Option<String>,
}

pub(crate) fn parse_issue_list_json(raw: &str) -> Result<Vec<IssueSummary>, M1Error> {
    let val: Value = serde_json::from_str(raw)
        .map_err(|e| M1Error::new(ErrorCode::Internal, format!("failed to parse gh issue list JSON: {e}")))?;
    let arr = val
        .as_array()
        .ok_or_else(|| M1Error::new(ErrorCode::Internal, "gh issue list did not return a JSON array"))?;
    let mut out = Vec::new();
    for v in arr {
        let Some(number) = v.get("number").and_then(Value::as_u64) else { continue };
        let title = v.get("title").and_then(Value::as_str).unwrap_or("").to_owned();
        let url = v.get("url").and_then(Value::as_str).unwrap_or("").to_owned();
        let state = v.get("state").and_then(Value::as_str).unwrap_or("OPEN").to_owned();
        let author = v
            .get("author")
            .and_then(|a| a.get("login"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let labels = v
            .get("labels")
            .and_then(Value::as_array)
            .map(|ls| {
                ls.iter()
                    .filter_map(|l| l.get("name").and_then(Value::as_str).map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        let updated_at = v.get("updatedAt").and_then(Value::as_str).map(str::to_owned);
        out.push(IssueSummary { number, title, url, state, author, labels, updated_at });
    }
    Ok(out)
}

const PR_SUMMARY_FIELDS: &str =
    "number,title,url,state,isDraft,baseRefName,headRefName,headRefOid,mergeable,reviewDecision,statusCheckRollup,author,updatedAt";
const PR_DETAIL_FIELDS: &str =
    "number,title,body,url,state,isDraft,baseRefName,headRefName,headRefOid,mergeable,reviewDecision,statusCheckRollup,author,updatedAt,additions,deletions,changedFiles,files,reviews";

fn probe_gh_with_bin(gh_bin: &str, dir: &Path) -> (bool, bool, Option<String>) {
    match run_cmd(gh_bin, dir, &["--version"], Duration::from_secs(5)) {
        Ok(res) if res.success => {}
        Ok(res) => {
            return (
                false,
                false,
                Some(if res.stderr.trim().is_empty() {
                    "gh --version failed".to_owned()
                } else {
                    res.stderr.trim().to_owned()
                }),
            );
        }
        Err(CmdError::NotFound(_)) => return (false, false, None),
        Err(e) => return (false, false, Some(e.into_m1("gh").message().to_owned())),
    }

    match run_cmd(gh_bin, dir, &["auth", "status", "--hostname", "github.com"], Duration::from_secs(10)) {
        Ok(res) if res.success => (true, true, None),
        Ok(res) => {
            let detail = if !res.stderr.trim().is_empty() {
                res.stderr.trim().to_owned()
            } else {
                res.stdout.trim().to_owned()
            };
            (true, false, if detail.is_empty() { None } else { Some(detail) })
        }
        Err(e) => (true, false, Some(e.into_m1("gh auth status").message().to_owned())),
    }
}

fn append_repo_flag<'a>(args: &mut Vec<&'a str>, repo_slug: Option<&'a str>) {
    if let Some(slug) = repo_slug {
        args.push("-R");
        args.push(slug);
    }
}

// --------------------------------------------------------------------------- v2.github.* Handlers

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GithubStatusArgs {
    project_id: String,
    #[serde(default)]
    session_id: Option<String>,
}

fn github_status(ctx: &GitGithubCtx<'_>, a: GithubStatusArgs) -> Result<Value, M1Error> {
    let project = open_active_project(ctx, &a.project_id)?;
    let (work_dir, _) = resolve_work_dir(ctx, &project, a.session_id.as_deref())?;
    let Ok(canon_dir) = ensure_git_repo(&work_dir) else {
        return Ok(json!({
            "project_id": project.project_id,
            "gh_installed": false,
            "gh_authenticated": false,
            "repo_slug": null,
            "current_branch": null,
            "current_pr": null,
            "error": null,
        }));
    };

    let repo_slug = detect_github_repo_slug(&canon_dir);
    let current_branch = current_branch_in(&canon_dir);
    let (gh_installed, gh_authenticated, mut error) = probe_gh_with_bin("gh", &canon_dir);

    let mut current_pr: Option<PullRequestSummary> = None;
    if gh_installed
        && gh_authenticated
        && let Some(slug) = repo_slug.as_deref()
        && let Some(branch) = current_branch.as_deref()
    {
        let mut args = vec!["pr", "view", branch, "--json", PR_SUMMARY_FIELDS];
        append_repo_flag(&mut args, Some(slug));
        match run_cmd("gh", &canon_dir, &args, GH_TIMEOUT) {
            Ok(res) if res.success => {
                if let Ok(val) = serde_json::from_str::<Value>(&res.stdout) {
                    current_pr = parse_pr_summary(&val);
                }
            }
            Ok(res) => {
                let lower = res.stderr.to_ascii_lowercase();
                if !lower.contains("no pull requests found")
                    && !lower.contains("not found")
                    && !res.stderr.trim().is_empty()
                {
                    error = Some(res.stderr.trim().to_owned());
                }
            }
            Err(e) => {
                error = Some(e.into_m1("gh pr view").message().to_owned());
            }
        }
    }

    Ok(json!({
        "project_id": project.project_id,
        "gh_installed": gh_installed,
        "gh_authenticated": gh_authenticated,
        "repo_slug": repo_slug,
        "current_branch": current_branch,
        "current_pr": current_pr,
        "error": error,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GithubPrListArgs {
    project_id: String,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

fn github_pr_list(ctx: &GitGithubCtx<'_>, a: GithubPrListArgs) -> Result<Value, M1Error> {
    let project = open_active_project(ctx, &a.project_id)?;
    let repo_dir = ensure_git_repo(Path::new(&project.repo_path))?;
    let state = match a.state.as_deref().unwrap_or("open") {
        s @ ("open" | "closed" | "merged" | "all") => s,
        other => {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                format!("invalid PR state {other:?}; expected open, closed, merged, or all"),
            ));
        }
    };
    let limit = a.limit.unwrap_or(30).clamp(1, 100);
    let limit_str = limit.to_string();
    let repo_slug = detect_github_repo_slug(&repo_dir);

    let mut args = vec!["pr", "list", "--state", state, "--limit", &limit_str, "--json", PR_SUMMARY_FIELDS];
    append_repo_flag(&mut args, repo_slug.as_deref());
    let raw = run_gh(&repo_dir, &args, GH_TIMEOUT)?;
    let prs = parse_pr_list_json(&raw)?;

    Ok(json!({
        "project_id": project.project_id,
        "repo_slug": repo_slug,
        "prs": prs,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GithubPrGetArgs {
    project_id: String,
    number: u64,
}

fn github_pr_get(ctx: &GitGithubCtx<'_>, a: GithubPrGetArgs) -> Result<Value, M1Error> {
    if a.number == 0 {
        return Err(M1Error::new(ErrorCode::InvalidArgument, "PR number must be >= 1"));
    }
    let project = open_active_project(ctx, &a.project_id)?;
    let repo_dir = ensure_git_repo(Path::new(&project.repo_path))?;
    let repo_slug = detect_github_repo_slug(&repo_dir);
    let num_str = a.number.to_string();

    let mut args = vec!["pr", "view", &num_str, "--json", PR_DETAIL_FIELDS];
    append_repo_flag(&mut args, repo_slug.as_deref());
    let raw = run_gh(&repo_dir, &args, GH_TIMEOUT)?;
    let val: Value = serde_json::from_str(&raw)
        .map_err(|e| M1Error::new(ErrorCode::Internal, format!("failed to parse gh pr view JSON: {e}")))?;

    let summary = parse_pr_summary(&val)
        .ok_or_else(|| M1Error::new(ErrorCode::Internal, "gh pr view missing PR number"))?;
    let (_, checks) = parse_checks_from_rollup(val.get("statusCheckRollup"));
    let body = val.get("body").and_then(Value::as_str).unwrap_or("").to_owned();
    let additions = val.get("additions").and_then(Value::as_u64).unwrap_or(0);
    let deletions = val.get("deletions").and_then(Value::as_u64).unwrap_or(0);
    let changed_files = val.get("changedFiles").and_then(Value::as_u64).unwrap_or(0);
    let files: Vec<Value> = val
        .get("files")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|f| {
                    let path = f.get("path").and_then(Value::as_str)?;
                    Some(json!({
                        "path": path,
                        "additions": f.get("additions").and_then(Value::as_u64).unwrap_or(0),
                        "deletions": f.get("deletions").and_then(Value::as_u64).unwrap_or(0),
                    }))
                })
                .collect()
        })
        .unwrap_or_default();
    let reviews: Vec<Value> = val
        .get("reviews")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|r| {
                    json!({
                        "author": r.get("author").and_then(|a| a.get("login")).and_then(Value::as_str),
                        "state": r.get("state").and_then(Value::as_str).unwrap_or(""),
                        "body": r.get("body").and_then(Value::as_str).unwrap_or(""),
                        "submitted_at": r.get("submittedAt").and_then(Value::as_str),
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    Ok(json!({
        "pr": {
            "number": summary.number,
            "title": summary.title,
            "body": body,
            "url": summary.url,
            "state": summary.state,
            "is_draft": summary.is_draft,
            "base_ref": summary.base_ref,
            "head_ref": summary.head_ref,
            "head_sha": summary.head_sha,
            "mergeable": summary.mergeable,
            "review_decision": summary.review_decision,
            "author": summary.author,
            "updated_at": summary.updated_at,
            "additions": additions,
            "deletions": deletions,
            "changed_files": changed_files,
            "checks_summary": summary.checks_summary,
            "checks": checks,
            "files": files,
            "reviews": reviews,
        }
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GithubPrCreateArgs {
    project_id: String,
    #[serde(default)]
    session_id: Option<String>,
    title: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    base: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    push_first: bool,
}

fn github_pr_create(ctx: &GitGithubCtx<'_>, a: GithubPrCreateArgs) -> Result<Value, M1Error> {
    let project = open_active_project(ctx, &a.project_id)?;
    let (work_dir, _) = resolve_work_dir(ctx, &project, a.session_id.as_deref())?;
    let canon_dir = ensure_git_repo(&work_dir)?;

    let title = a.title.trim();
    if title.is_empty() || title.len() > MAX_PR_TITLE_BYTES || title.contains('\0') {
        return Err(M1Error::new(ErrorCode::InvalidArgument, "ERR_PR_TITLE_INVALID: PR title is required"));
    }
    if a.body.len() > MAX_PR_BODY_BYTES || a.body.contains('\0') {
        return Err(M1Error::new(ErrorCode::InvalidArgument, "ERR_PR_BODY_INVALID: PR body is invalid"));
    }
    let base = match a.base.as_deref() {
        Some(b) if !b.trim().is_empty() => Some(validate_branch_name(&canon_dir, b)?),
        _ => None,
    };

    let gh_remote = detect_github_remote(&canon_dir);
    let repo_slug = gh_remote.as_ref().map(|(_, s)| s.clone());

    if a.push_first {
        let preferred_remote = gh_remote.as_ref().map(|(r, _)| r.as_str());
        let _ = push_current_branch(&canon_dir, preferred_remote, false)?;
    }

    // Pass body via `--body-file -` on stdin so large bodies never exceed OS ARG_MAX.
    let title_flag = format!("--title={title}");
    let mut args: Vec<&str> = vec!["pr", "create", &title_flag, "--body-file", "-"];
    let base_flag = base.as_deref().map(|b| format!("--base={b}"));
    if let Some(ref bf) = base_flag {
        args.push(bf);
    }
    if a.draft {
        args.push("--draft");
    }
    append_repo_flag(&mut args, repo_slug.as_deref());

    let out = run_gh_with_stdin(&canon_dir, &args, Some(a.body.as_bytes()), GH_TIMEOUT)?;
    let url = out
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| l.starts_with("https://"))
        .unwrap_or(out.trim())
        .to_owned();

    let pr = if !url.is_empty() {
        let mut view_args = vec!["pr", "view", &url, "--json", PR_SUMMARY_FIELDS];
        append_repo_flag(&mut view_args, repo_slug.as_deref());
        run_gh(&canon_dir, &view_args, GH_TIMEOUT)
            .ok()
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
            .and_then(|v| parse_pr_summary(&v))
    } else {
        None
    };

    ctx.events.emit(
        "git.changed",
        json!({
            "project_id": project.project_id,
            "action": "pr_created",
            "url": url,
        }),
    );

    Ok(json!({
        "url": url,
        "pr": pr,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GithubPrMergeArgs {
    project_id: String,
    number: u64,
    method: String,
    #[serde(default)]
    delete_branch: bool,
    head_sha: String,
}

fn github_pr_merge(ctx: &GitGithubCtx<'_>, a: GithubPrMergeArgs) -> Result<Value, M1Error> {
    if a.number == 0 {
        return Err(M1Error::new(ErrorCode::InvalidArgument, "PR number must be >= 1"));
    }
    let method_flag = match a.method.as_str() {
        "merge" => "--merge",
        "squash" => "--squash",
        "rebase" => "--rebase",
        other => {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                format!("invalid merge method {other:?}; expected merge, squash, or rebase"),
            ));
        }
    };
    let head_sha = validate_commit_sha_40(&a.head_sha, "head_sha")?;

    let project = open_active_project(ctx, &a.project_id)?;
    let repo_dir = ensure_git_repo(Path::new(&project.repo_path))?;
    let repo_slug = detect_github_repo_slug(&repo_dir);
    let num_str = a.number.to_string();

    let mut args: Vec<&str> = vec!["pr", "merge", &num_str, method_flag];
    if a.delete_branch {
        args.push("--delete-branch");
    }
    args.push("--match-head-commit");
    args.push(&head_sha);
    append_repo_flag(&mut args, repo_slug.as_deref());

    let out = run_gh(&repo_dir, &args, GH_TIMEOUT)?;

    ctx.events.emit(
        "git.changed",
        json!({
            "project_id": project.project_id,
            "action": "pr_merged",
            "number": a.number,
            "method": a.method,
        }),
    );

    Ok(json!({
        "merged": true,
        "number": a.number,
        "method": a.method,
        "output": out.trim(),
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GithubPrCheckoutArgs {
    project_id: String,
    number: u64,
    #[serde(default = "default_true")]
    as_worktree: bool,
    #[serde(default)]
    session_id: Option<String>,
}

fn github_pr_checkout(ctx: &GitGithubCtx<'_>, a: GithubPrCheckoutArgs) -> Result<Value, M1Error> {
    if a.number == 0 {
        return Err(M1Error::new(ErrorCode::InvalidArgument, "PR number must be >= 1"));
    }
    let project = open_active_project(ctx, &a.project_id)?;
    let (work_dir, session) = resolve_work_dir(ctx, &project, a.session_id.as_deref())?;
    let repo_dir = ensure_git_repo(Path::new(&project.repo_path))?;
    let num_str = a.number.to_string();

    if let Some(sess) = &session {
        ensure_no_active_turn(ctx, &sess.session_id)?;
    }

    let gh_remote = detect_github_remote(&repo_dir);
    let repo_slug = gh_remote.as_ref().map(|(_, s)| s.clone());

    if !a.as_worktree {
        let canon_dir = ensure_git_repo(&work_dir)?;
        ensure_no_active_turn_in_dir(ctx, &project, &canon_dir)?;
        let mut args = vec!["pr", "checkout", &num_str];
        append_repo_flag(&mut args, repo_slug.as_deref());
        run_gh(&canon_dir, &args, NETWORK_GIT_TIMEOUT)?;
        let branch = current_branch_in(&canon_dir);
        let updated = if let Some(sess) = session {
            let b_patch = match &branch {
                Some(b) => PatchField::Value(b.clone()),
                None => PatchField::Null,
            };
            Some(update_session_worktree(ctx, &sess.session_id, PatchField::Missing, b_patch)?)
        } else {
            None
        };
        let git = inspect_git_snapshot(&canon_dir);
        ctx.events.emit(
            "git.changed",
            json!({
                "project_id": project.project_id,
                "action": "pr_checkout",
                "number": a.number,
                "branch": branch,
            }),
        );
        return Ok(json!({
            "pr_number": a.number,
            "branch": branch,
            "worktree_path": updated.as_ref().and_then(|s| s.worktree_path.clone()),
            "session": updated,
            "git": git,
        }));
    }

    // Resolve GitHub remote name (origin/upstream) and fetch into an isolated temporary ref (never FETCH_HEAD).
    let remote_name = gh_remote.as_ref().map(|(r, _)| r.as_str()).unwrap_or("origin");
    let mut view_args = vec!["pr", "view", &num_str, "--json", "headRefName,headRefOid,title"];
    append_repo_flag(&mut view_args, repo_slug.as_deref());
    let pr_meta = run_gh(&repo_dir, &view_args, GH_TIMEOUT)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok());
    let head_hint = pr_meta
        .as_ref()
        .and_then(|v| v.get("headRefName").and_then(Value::as_str).map(str::to_owned));
    let expected_oid = pr_meta
        .as_ref()
        .and_then(|v| v.get("headRefOid").and_then(Value::as_str))
        .and_then(|s| validate_commit_sha_40(s, "headRefOid").ok());

    let tmp_ref = format!("refs/wovra/tmp-pr-{}-{}", a.number, random_hex_4());
    let _guard = TempRefGuard { repo_dir: &repo_dir, ref_name: tmp_ref.clone() };
    let refspec = format!("refs/pull/{}/head:{tmp_ref}", a.number);
    run_git(
        &repo_dir,
        &["fetch", "--no-tags", "--no-write-fetch-head", "--", remote_name, &refspec],
        NETWORK_GIT_TIMEOUT,
    )?;

    let verify_arg = format!("{tmp_ref}^{{commit}}");
    let fetched_sha = run_git(&repo_dir, &["rev-parse", "--verify", &verify_arg], LOCAL_GIT_TIMEOUT)?
        .trim()
        .to_ascii_lowercase();
    if let Some(exp) = expected_oid.as_deref()
        && fetched_sha != exp
    {
        return Err(M1Error::new(
            ErrorCode::VersionConflict,
            format!("ERR_PR_HEAD_MISMATCH: fetched PR #{} commit {fetched_sha} did not match GitHub headRefOid {exp}", a.number),
        ));
    }

    let existing_wts = list_project_worktrees(ctx, &project, false)?;
    let checked_out_branches: HashSet<String> =
        existing_wts.iter().filter_map(|w| w.branch.clone()).collect();

    let mut candidates = Vec::new();
    if let Some(h) = head_hint {
        candidates.push(h);
    }
    candidates.push(format!("pr/{}", a.number));
    let local_branch = allocate_unique_branch(
        &repo_dir,
        &candidates,
        &checked_out_branches,
        &format!("pr/{}", a.number),
    )?;

    let project_wt_root = ctx.chat_worktree_root.join(&project.project_id);
    ensure_private_dir(&project_wt_root)?;
    let target_dir = project_wt_root.join(format!("pr-{}-{}", a.number, random_hex_4()));
    let target_str = target_dir.to_string_lossy().into_owned();

    // NEVER use `-B`: create brand-new unique local branch with `-b` from verified SHA.
    run_git(
        &repo_dir,
        &["worktree", "add", "-b", &local_branch, "--", &target_str, &fetched_sha],
        LOCAL_GIT_TIMEOUT,
    )?;

    let canon = canonical_path(&target_dir)?;
    let canon_str = canon.display().to_string();
    let updated = if let Some(sess) = session {
        Some(update_session_worktree(
            ctx,
            &sess.session_id,
            PatchField::Value(canon_str.clone()),
            PatchField::Value(local_branch.clone()),
        )?)
    } else {
        None
    };

    let git = inspect_git_snapshot(&canon);
    ctx.events.emit(
        "git.changed",
        json!({
            "project_id": project.project_id,
            "action": "pr_checkout_worktree",
            "number": a.number,
            "branch": local_branch,
            "worktree_path": canon_str,
        }),
    );

    Ok(json!({
        "pr_number": a.number,
        "branch": local_branch,
        "worktree_path": canon_str,
        "session": updated,
        "git": git,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GithubIssueListArgs {
    project_id: String,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

fn github_issue_list(ctx: &GitGithubCtx<'_>, a: GithubIssueListArgs) -> Result<Value, M1Error> {
    let project = open_active_project(ctx, &a.project_id)?;
    let repo_dir = ensure_git_repo(Path::new(&project.repo_path))?;
    let state = match a.state.as_deref().unwrap_or("open") {
        s @ ("open" | "closed" | "all") => s,
        other => {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                format!("invalid issue state {other:?}; expected open, closed, or all"),
            ));
        }
    };
    let limit = a.limit.unwrap_or(30).clamp(1, 100);
    let limit_str = limit.to_string();
    let repo_slug = detect_github_repo_slug(&repo_dir);

    let mut args = vec![
        "issue",
        "list",
        "--state",
        state,
        "--limit",
        &limit_str,
        "--json",
        "number,title,url,state,author,labels,updatedAt",
    ];
    append_repo_flag(&mut args, repo_slug.as_deref());
    let raw = run_gh(&repo_dir, &args, GH_TIMEOUT)?;
    let issues = parse_issue_list_json(&raw)?;

    Ok(json!({
        "project_id": project.project_id,
        "repo_slug": repo_slug,
        "issues": issues,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GithubChecksArgs {
    project_id: String,
    #[serde(default)]
    pr_number: Option<u64>,
    #[serde(default)]
    session_id: Option<String>,
}

fn github_checks(ctx: &GitGithubCtx<'_>, a: GithubChecksArgs) -> Result<Value, M1Error> {
    let project = open_active_project(ctx, &a.project_id)?;
    let (work_dir, _) = resolve_work_dir(ctx, &project, a.session_id.as_deref())?;
    let canon_dir = ensure_git_repo(&work_dir)?;
    let repo_slug = detect_github_repo_slug(&canon_dir);

    let num_owned = a.pr_number.map(|n| n.to_string());
    let branch_owned = if num_owned.is_none() { current_branch_in(&canon_dir) } else { None };
    let mut args: Vec<&str> = vec!["pr", "view"];
    if let Some(ref num) = num_owned {
        if a.pr_number == Some(0) {
            return Err(M1Error::new(ErrorCode::InvalidArgument, "pr_number must be >= 1"));
        }
        args.push(num);
    } else if let Some(ref branch) = branch_owned {
        args.push(branch);
    }
    args.extend(["--json", "number,url,statusCheckRollup"]);
    append_repo_flag(&mut args, repo_slug.as_deref());

    let raw = run_gh(&canon_dir, &args, GH_TIMEOUT)?;
    let val: Value = serde_json::from_str(&raw)
        .map_err(|e| M1Error::new(ErrorCode::Internal, format!("failed to parse gh checks JSON: {e}")))?;
    let pr_number = val.get("number").and_then(Value::as_u64);
    let url = val.get("url").and_then(Value::as_str).map(str::to_owned);
    let (summary, checks) = parse_checks_from_rollup(val.get("statusCheckRollup"));

    Ok(json!({
        "pr_number": pr_number,
        "url": url,
        "summary": summary,
        "checks": checks,
    }))
}

// --------------------------------------------------------------------------- Unit & Integration Tests

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v2_store::{NewProjectInput, NewSessionInput};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use wovra_proxy::WorkspaceSensitivity;

    fn git_ok(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "Wovra Test")
            .env("GIT_AUTHOR_EMAIL", "test@wovra.local")
            .env("GIT_COMMITTER_NAME", "Wovra Test")
            .env("GIT_COMMITTER_EMAIL", "test@wovra.local")
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    fn init_repo(dir: &Path) {
        git_ok(dir, &["init", "-b", "main"]);
        git_ok(dir, &["config", "user.name", "Wovra Test"]);
        git_ok(dir, &["config", "user.email", "test@wovra.local"]);
        fs::write(dir.join("README.md"), "# Wovra\n").unwrap();
        git_ok(dir, &["add", "README.md"]);
        git_ok(dir, &["commit", "-m", "initial commit"]);
    }

    struct Harness {
        _tmp: tempfile::TempDir,
        repo_dir: PathBuf,
        chat_wt_root: PathBuf,
        store: V2Store,
        events: EventBus,
        project_id: String,
        session_id: String,
    }

    impl Harness {
        fn new() -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let repo_dir = tmp.path().join("repo");
            fs::create_dir_all(&repo_dir).unwrap();
            init_repo(&repo_dir);
            let chat_wt_root = tmp.path().join("chat-worktrees");
            let store = V2Store::open(&tmp.path().join("v2-state"), None).unwrap();
            let project = store
                .add_project(NewProjectInput {
                    name: Some("Demo".into()),
                    repo_path: repo_dir.clone(),
                    sensitivity: WorkspaceSensitivity::Standard,
                    subscription_mode: None,
                    default_harness: None,
                    default_model: None,
                    default_effort: None,
                })
                .unwrap();
            let session = store
                .create_session(NewSessionInput {
                    session_id: None,
                    project_id: project.project_id.clone(),
                    title: Some("Chat 1".into()),
                    harness: None,
                    model: None,
                    effort: None,
                    branch_name: None,
                    imported_from: None,
                    external_session_id: None,
                })
                .unwrap();
            Self {
                _tmp: tmp,
                repo_dir,
                chat_wt_root,
                store,
                events: EventBus::new(),
                project_id: project.project_id,
                session_id: session.session_id,
            }
        }

        fn call(&self, method: &str, params: Value) -> Result<Value, M1Error> {
            let moved_calls = AtomicUsize::new(0);
            let cb = |_sid: &str| {
                moved_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            };
            let ctx = GitGithubCtx {
                store: &self.store,
                events: &self.events,
                chat_worktree_root: &self.chat_wt_root,
                role_mode: DaemonRoleMode::EmbeddedHome,
                on_session_worktree_moved: &cb,
            };
            call(&ctx, method, &params.to_string())
        }
    }

    #[test]
    fn worktree_lifecycle_create_bind_dirty_refusal_force_remove() {
        let h = Harness::new();

        // 1. Initial list shows main worktree only.
        let list0 = h.call("v2.git.worktree.list", json!({ "project_id": h.project_id })).unwrap();
        let wts0 = list0["worktrees"].as_array().unwrap();
        assert_eq!(wts0.len(), 1);
        assert_eq!(wts0[0]["is_main"], true);
        assert_eq!(wts0[0]["branch"], "main");
        assert_eq!(wts0[0]["dirty"], false);
        assert_eq!(wts0[0]["dirty_unknown"], false);

        // 2. Create a managed worktree bound to session_id; main repo stays clean.
        let created = h
            .call(
                "v2.git.worktree.create",
                json!({
                    "project_id": h.project_id,
                    "branch_name": "feat/worktree-ui",
                    "create_branch": true,
                    "session_id": h.session_id,
                }),
            )
            .unwrap();
        let wt_path = created["worktree"]["path"].as_str().unwrap().to_owned();
        assert!(Path::new(&wt_path).starts_with(canonical_path(&h.chat_wt_root).unwrap()));
        assert_eq!(created["session"]["worktree_path"], wt_path);
        assert_eq!(created["session"]["branch_name"], "feat/worktree-ui");
        assert_eq!(dirty_count_in(&h.repo_dir).unwrap(), 0, "main repo must not be dirtied");

        // Creating another worktree with create_branch=true on an existing branch is refused!
        let dup_err = h
            .call(
                "v2.git.worktree.create",
                json!({
                    "project_id": h.project_id,
                    "branch_name": "feat/worktree-ui",
                    "create_branch": true,
                }),
            )
            .unwrap_err();
        assert!(dup_err.message().contains("ERR_BRANCH_EXISTS"));

        // 3. Make worktree dirty and verify non-force remove fails with ERR_WORKTREE_DIRTY.
        fs::write(Path::new(&wt_path).join("scratch.txt"), "dirty\n").unwrap();
        let dirty_err = h
            .call(
                "v2.git.worktree.remove",
                json!({
                    "project_id": h.project_id,
                    "worktree_path": wt_path,
                    "force": false,
                }),
            )
            .unwrap_err();
        assert!(dirty_err.message().contains("ERR_WORKTREE_DIRTY"));
        // Session remains bound after refused removal.
        assert_eq!(h.store.get_session(&h.session_id).unwrap().worktree_path.as_deref(), Some(wt_path.as_str()));

        // 4. Refuses to remove main worktree even with force=true.
        let main_path = wts0[0]["path"].as_str().unwrap();
        let main_err = h
            .call(
                "v2.git.worktree.remove",
                json!({
                    "project_id": h.project_id,
                    "worktree_path": main_path,
                    "force": true,
                }),
            )
            .unwrap_err();
        assert!(main_err.message().contains("ERR_WORKTREE_MAIN_FORBIDDEN"));

        // 5. Force remove succeeds, unbinds session, and deletes branch.
        let removed = h
            .call(
                "v2.git.worktree.remove",
                json!({
                    "project_id": h.project_id,
                    "worktree_path": wt_path,
                    "force": true,
                    "delete_branch": true,
                }),
            )
            .unwrap();
        assert_eq!(removed["removed"], true);
        assert_eq!(removed["branch_deleted"], true);
        assert_eq!(removed["unbound_session_ids"], json!([h.session_id]));
        let sess_after = h.store.get_session(&h.session_id).unwrap();
        assert_eq!(sess_after.worktree_path, None);
        assert!(!Path::new(&wt_path).exists());
    }

    #[test]
    fn existing_local_branch_never_overwritten_by_pr_checkout() {
        let h = Harness::new();

        // Set up a bare origin remote with a `refs/pull/42/head` commit.
        let bare = h._tmp.path().join("origin.git");
        fs::create_dir_all(&bare).unwrap();
        git_ok(&bare, &["init", "--bare"]);
        git_ok(&h.repo_dir, &["remote", "add", "origin", &bare.display().to_string()]);
        git_ok(&h.repo_dir, &["push", "-u", "origin", "main"]);

        // Create a distinct commit for PR #42 and push it to `refs/pull/42/head` on origin.
        git_ok(&h.repo_dir, &["switch", "-c", "pr-source-tmp"]);
        fs::write(h.repo_dir.join("pr42.txt"), "from pr 42\n").unwrap();
        git_ok(&h.repo_dir, &["add", "pr42.txt"]);
        git_ok(&h.repo_dir, &["commit", "-m", "pr 42 commit"]);
        let pr42_sha = git_ok(&h.repo_dir, &["rev-parse", "HEAD"]);
        git_ok(&h.repo_dir, &["push", "origin", "HEAD:refs/pull/42/head"]);
        git_ok(&h.repo_dir, &["switch", "main"]);
        git_ok(&h.repo_dir, &["branch", "-D", "pr-source-tmp"]);

        // Create a pre-existing local branch `pr/42` with precious user commits!
        git_ok(&h.repo_dir, &["switch", "-c", "pr/42"]);
        fs::write(h.repo_dir.join("precious.txt"), "keep me\n").unwrap();
        git_ok(&h.repo_dir, &["add", "precious.txt"]);
        git_ok(&h.repo_dir, &["commit", "-m", "precious local work"]);
        let precious_sha = git_ok(&h.repo_dir, &["rev-parse", "HEAD"]);
        git_ok(&h.repo_dir, &["switch", "main"]);

        // Checkout PR #42 as a worktree. Must NOT overwrite local `pr/42`!
        let res = h
            .call(
                "v2.github.pr.checkout",
                json!({
                    "project_id": h.project_id,
                    "number": 42,
                    "as_worktree": true,
                    "session_id": h.session_id,
                }),
            )
            .unwrap();
        let allocated_branch = res["branch"].as_str().unwrap();
        assert_ne!(allocated_branch, "pr/42", "must allocate a distinct non-existing branch");
        assert!(allocated_branch.starts_with("pr/42-"));

        // Local `pr/42` still points to the untouched precious commit!
        let pr42_local_after = git_ok(&h.repo_dir, &["rev-parse", "refs/heads/pr/42"]);
        assert_eq!(pr42_local_after, precious_sha);

        // New worktree is at the fetched PR #42 commit, and temporary ref was cleaned up!
        let wt_path = res["worktree_path"].as_str().unwrap();
        assert_eq!(git_ok(Path::new(wt_path), &["rev-parse", "HEAD"]), pr42_sha);
        let tmp_refs = git_ok(&h.repo_dir, &["for-each-ref", "refs/wovra/"]);
        assert!(tmp_refs.is_empty(), "temporary PR fetch ref must be cleaned up: {tmp_refs}");
    }

    #[test]
    fn protects_team_worktrees_locked_worktrees_and_active_turns() {
        let h = Harness::new();

        // 1. Create a worktree and register it as a team worktree in `v2_team_worktrees`.
        let wt_team_res = h
            .call(
                "v2.git.worktree.create",
                json!({
                    "project_id": h.project_id,
                    "branch_name": "team/worker-1",
                }),
            )
            .unwrap();
        let team_wt = wt_team_res["worktree"]["path"].as_str().unwrap().to_owned();
        h.store
            .register_team_worktree(&h.project_id, "team-1", "worker-1", Path::new(&team_wt))
            .unwrap();

        // Both remove (even force=true) and bind_session MUST be rejected with ERR_WORKTREE_TEAM_OWNED!
        let rm_team_err = h
            .call(
                "v2.git.worktree.remove",
                json!({
                    "project_id": h.project_id,
                    "worktree_path": team_wt,
                    "force": true,
                }),
            )
            .unwrap_err();
        assert_eq!(rm_team_err.code(), ErrorCode::PolicyDenied);
        assert!(rm_team_err.message().contains("ERR_WORKTREE_TEAM_OWNED"));

        let bind_team_err = h
            .call(
                "v2.git.worktree.bind_session",
                json!({
                    "session_id": h.session_id,
                    "worktree_path": team_wt,
                }),
            )
            .unwrap_err();
        assert_eq!(bind_team_err.code(), ErrorCode::PolicyDenied);
        assert!(bind_team_err.message().contains("ERR_WORKTREE_TEAM_OWNED"));

        // 2. Create a normal chat worktree, bind session, and lock it in git.
        let wt_chat_res = h
            .call(
                "v2.git.worktree.create",
                json!({
                    "project_id": h.project_id,
                    "branch_name": "feat/locked-check",
                    "session_id": h.session_id,
                }),
            )
            .unwrap();
        let chat_wt = wt_chat_res["worktree"]["path"].as_str().unwrap().to_owned();
        git_ok(&h.repo_dir, &["worktree", "lock", &chat_wt]);

        // Removing locked worktree is refused AND session stays bound!
        let locked_err = h
            .call(
                "v2.git.worktree.remove",
                json!({
                    "project_id": h.project_id,
                    "worktree_path": chat_wt,
                    "force": true,
                }),
            )
            .unwrap_err();
        assert!(locked_err.message().contains("ERR_WORKTREE_LOCKED"));
        assert_eq!(
            h.store.get_session(&h.session_id).unwrap().worktree_path.as_deref(),
            Some(chat_wt.as_str())
        );

        git_ok(&h.repo_dir, &["worktree", "unlock", &chat_wt]);

        // 3. Mark session as `running` (active turn) -> remove (even force), bind, and checkout MUST fail!
        h.store
            .update_session(
                &h.session_id,
                UpdateSessionInput { status: Some("running".into()), ..Default::default() },
            )
            .unwrap();

        let active_rm = h
            .call(
                "v2.git.worktree.remove",
                json!({
                    "project_id": h.project_id,
                    "worktree_path": chat_wt,
                    "force": true,
                }),
            )
            .unwrap_err();
        assert_eq!(active_rm.code(), ErrorCode::VersionConflict);
        assert!(active_rm.message().contains("ERR_SESSION_TURN_ACTIVE"));

        let active_bind = h
            .call(
                "v2.git.worktree.bind_session",
                json!({ "session_id": h.session_id, "worktree_path": null }),
            )
            .unwrap_err();
        assert!(active_bind.message().contains("ERR_SESSION_TURN_ACTIVE"));

        let active_co = h
            .call(
                "v2.git.checkout",
                json!({
                    "project_id": h.project_id,
                    "session_id": h.session_id,
                    "branch": "main",
                }),
            )
            .unwrap_err();
        assert!(active_co.message().contains("ERR_SESSION_TURN_ACTIVE"));
    }

    #[test]
    fn literal_pathspec_commit_and_safe_git_switch_reject_file_paths() {
        let h = Harness::new();

        // 1. Modify tracked file README.md and try `v2.git.checkout` with "README.md" (a file, not a branch).
        // Must fail with ERR_BRANCH_NOT_FOUND and MUST NOT revert README.md!
        fs::write(h.repo_dir.join("README.md"), "# Modified local edit\n").unwrap();
        let file_co_err = h
            .call(
                "v2.git.checkout",
                json!({
                    "project_id": h.project_id,
                    "branch": "README.md",
                    "create": false,
                }),
            )
            .unwrap_err();
        assert_eq!(file_co_err.code(), ErrorCode::NotFound);
        assert!(file_co_err.message().contains("ERR_BRANCH_NOT_FOUND"));
        assert_eq!(fs::read_to_string(h.repo_dir.join("README.md")).unwrap(), "# Modified local edit\n");

        // 2. Literal pathspec commit: stage `other.txt` beforehand, then commit ONLY `target.txt`.
        // Also ensure `*` glob is NOT expanded to match files!
        fs::write(h.repo_dir.join("other.txt"), "staged unrelated\n").unwrap();
        fs::write(h.repo_dir.join("target.txt"), "only this\n").unwrap();
        git_ok(&h.repo_dir, &["add", "other.txt"]);

        let glob_err = h
            .call(
                "v2.git.commit",
                json!({
                    "project_id": h.project_id,
                    "message": "glob attempt",
                    "paths": ["*.txt"],
                }),
            )
            .unwrap_err();
        assert!(glob_err.message().contains("did not match") || glob_err.code() == ErrorCode::InvalidArgument);

        let committed = h
            .call(
                "v2.git.commit",
                json!({
                    "project_id": h.project_id,
                    "message": "only target",
                    "paths": ["target.txt"],
                }),
            )
            .unwrap();
        let sha = committed["commit_sha"].as_str().unwrap();
        let files_in_commit = git_ok(&h.repo_dir, &["show", "--pretty=", "--name-only", sha]);
        assert_eq!(files_in_commit.trim(), "target.txt", "commit --only must not include unrelated staged other.txt");
    }

    #[test]
    fn bind_session_and_reject_foreign_path_escape() {
        let h = Harness::new();
        let foreign = h._tmp.path().join("other-repo");
        fs::create_dir_all(&foreign).unwrap();
        init_repo(&foreign);

        let err = h
            .call(
                "v2.git.worktree.bind_session",
                json!({
                    "session_id": h.session_id,
                    "worktree_path": foreign.display().to_string(),
                }),
            )
            .unwrap_err();
        assert!(err.message().contains("ERR_WORKTREE_NOT_OWNED"));

        let err = h
            .call(
                "v2.git.worktree.remove",
                json!({
                    "project_id": h.project_id,
                    "worktree_path": foreign.display().to_string(),
                    "force": true,
                }),
            )
            .unwrap_err();
        assert!(err.message().contains("ERR_WORKTREE_NOT_OWNED"));

        let created = h
            .call(
                "v2.git.worktree.create",
                json!({
                    "project_id": h.project_id,
                    "branch_name": "fix/bind-check",
                }),
            )
            .unwrap();
        let wt_path = created["worktree"]["path"].as_str().unwrap().to_owned();

        let bound = h
            .call(
                "v2.git.worktree.bind_session",
                json!({ "session_id": h.session_id, "worktree_path": wt_path }),
            )
            .unwrap();
        assert_eq!(bound["session"]["worktree_path"], wt_path);
        assert_eq!(bound["session"]["branch_name"], "fix/bind-check");

        let unbound = h
            .call(
                "v2.git.worktree.bind_session",
                json!({ "session_id": h.session_id, "worktree_path": null }),
            )
            .unwrap();
        assert_eq!(unbound["session"]["worktree_path"], Value::Null);
        assert_eq!(unbound["session"]["branch_name"], "main");
    }

    #[test]
    fn checkout_branches_commit_and_validation_guards() {
        let h = Harness::new();

        for bad in ["-evil", "foo..bar", "a b", "bad.lock", "HEAD", "bad\nline"] {
            let err = h
                .call(
                    "v2.git.checkout",
                    json!({
                        "project_id": h.project_id,
                        "branch": bad,
                        "create": true,
                    }),
                )
                .unwrap_err();
            assert!(err.message().contains("ERR_INVALID_BRANCH"), "branch {bad:?} got: {}", err.message());
        }

        let co = h
            .call(
                "v2.git.checkout",
                json!({
                    "project_id": h.project_id,
                    "session_id": h.session_id,
                    "branch": "feat/commit-flow",
                    "create": true,
                }),
            )
            .unwrap();
        assert_eq!(co["branch"], "feat/commit-flow");
        assert_eq!(h.store.get_session(&h.session_id).unwrap().branch_name.as_deref(), Some("feat/commit-flow"));

        let br = h
            .call("v2.git.branches", json!({ "project_id": h.project_id, "session_id": h.session_id }))
            .unwrap();
        assert_eq!(br["current"], "feat/commit-flow");
        let names: Vec<&str> = br["branches"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|b| b["name"].as_str())
            .collect();
        assert!(names.contains(&"main"));
        assert!(names.contains(&"feat/commit-flow"));

        fs::write(h.repo_dir.join("hello.txt"), "world\n").unwrap();
        assert!(
            h.call(
                "v2.git.commit",
                json!({ "project_id": h.project_id, "message": "   ", "stage_all": true })
            )
            .is_err()
        );
        assert!(
            h.call(
                "v2.git.commit",
                json!({ "project_id": h.project_id, "message": "escape", "paths": ["../escape"] })
            )
            .is_err()
        );

        let committed = h
            .call(
                "v2.git.commit",
                json!({
                    "project_id": h.project_id,
                    "session_id": h.session_id,
                    "message": "add hello",
                    "paths": ["hello.txt"],
                }),
            )
            .unwrap();
        assert_eq!(committed["branch"], "feat/commit-flow");
        assert_eq!(committed["commit_sha"].as_str().unwrap().len(), 40);
        assert_eq!(dirty_count_in(&h.repo_dir).unwrap(), 0);
    }

    #[test]
    fn refuses_paired_remote_and_session_project_mismatch() {
        let h = Harness::new();
        let cb = |_: &str| Ok(());
        let paired_ctx = GitGithubCtx {
            store: &h.store,
            events: &h.events,
            chat_worktree_root: &h.chat_wt_root,
            role_mode: DaemonRoleMode::PairedRemoteReplica,
            on_session_worktree_moved: &cb,
        };
        let err = call(
            &paired_ctx,
            "v2.git.worktree.list",
            &json!({ "project_id": h.project_id }).to_string(),
        )
        .unwrap_err();
        assert!(err.message().contains("ERR_ROLE_MODE_FORBIDDEN"));

        let repo2 = h._tmp.path().join("repo2");
        fs::create_dir_all(&repo2).unwrap();
        init_repo(&repo2);
        let p2 = h
            .store
            .add_project(NewProjectInput {
                name: Some("Other".into()),
                repo_path: repo2,
                sensitivity: WorkspaceSensitivity::Standard,
                subscription_mode: None,
                default_harness: None,
                default_model: None,
                default_effort: None,
            })
            .unwrap();
        let err = h
            .call(
                "v2.git.branches",
                json!({ "project_id": p2.project_id, "session_id": h.session_id }),
            )
            .unwrap_err();
        assert!(err.message().contains("ERR_SESSION_PROJECT_MISMATCH"));
    }

    #[test]
    fn github_slug_and_json_parsers_and_missing_gh_graceful_status() {
        assert_eq!(
            parse_github_repo_slug("https://github.com/asecond001/Wovra.git").as_deref(),
            Some("asecond001/Wovra")
        );
        assert_eq!(
            parse_github_repo_slug("git@github.com:asecond001/Wovra.git").as_deref(),
            Some("asecond001/Wovra")
        );
        assert_eq!(
            parse_github_repo_slug("ssh://git@github.com/octo/repo").as_deref(),
            Some("octo/repo")
        );
        assert_eq!(parse_github_repo_slug("https://gitlab.com/octo/repo.git"), None);

        let sha = "a".repeat(40);
        let prs_json = format!(
            r#"[
            {{
                "number": 42,
                "title": "Add worktrees",
                "url": "https://github.com/asecond001/Wovra/pull/42",
                "state": "OPEN",
                "isDraft": false,
                "baseRefName": "main",
                "headRefName": "feat/worktrees",
                "headRefOid": "{sha}",
                "mergeable": "MERGEABLE",
                "reviewDecision": "APPROVED",
                "author": {{ "login": "alice" }},
                "updatedAt": "2027-01-01T00:00:00Z",
                "statusCheckRollup": [
                    {{ "name": "rust-test", "status": "COMPLETED", "conclusion": "SUCCESS", "detailsUrl": "https://github.com/a/b/runs/1" }},
                    {{ "name": "lint", "status": "COMPLETED", "conclusion": "FAILURE", "detailsUrl": "https://github.com/a/b/runs/2" }},
                    {{ "context": "deploy", "state": "PENDING", "targetUrl": "https://github.com/a/b/runs/3" }}
                ]
            }}
        ]"#
        );
        let prs = parse_pr_list_json(&prs_json).unwrap();
        assert_eq!(prs.len(), 1);
        assert_eq!(prs[0].number, 42);
        assert_eq!(prs[0].head_sha.as_deref(), Some(sha.as_str()));
        assert_eq!(prs[0].checks_summary, ChecksSummary { total: 3, passed: 1, failed: 1, pending: 1 });
        assert_eq!(prs[0].review_decision.as_deref(), Some("APPROVED"));

        let issues_json = r#"[
            {
                "number": 7,
                "title": "Support PR checkout",
                "url": "https://github.com/asecond001/Wovra/issues/7",
                "state": "OPEN",
                "author": { "login": "bob" },
                "labels": [{ "name": "enhancement" }],
                "updatedAt": "2027-01-01T00:00:00Z"
            }
        ]"#;
        let issues = parse_issue_list_json(issues_json).unwrap();
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].number, 7);
        assert_eq!(issues[0].labels, vec!["enhancement".to_owned()]);

        let tmp = tempfile::tempdir().unwrap();
        let (installed, authed, err) = probe_gh_with_bin("__nonexistent_gh_binary_wovra__", tmp.path());
        assert!(!installed);
        assert!(!authed);
        assert!(err.is_none());

        let h = Harness::new();
        let st = h.call("v2.github.status", json!({ "project_id": h.project_id })).unwrap();
        assert_eq!(st["repo_slug"], Value::Null);
        assert_eq!(st["current_pr"], Value::Null);
    }

    #[test]
    fn dirty_unknown_fails_closed_on_non_force_remove() {
        let h = Harness::new();
        let created = h
            .call(
                "v2.git.worktree.create",
                json!({
                    "project_id": h.project_id,
                    "branch_name": "feat/corrupt-status",
                }),
            )
            .unwrap();
        let wt_path = created["worktree"]["path"].as_str().unwrap().to_owned();

        // Corrupt `.git` pointer inside worktree so `git status` fails inside that worktree!
        let git_file = Path::new(&wt_path).join(".git");
        let original_git_file = fs::read_to_string(&git_file).unwrap();
        fs::write(&git_file, "gitdir: /nonexistent/wovra-broken-gitdir\n").unwrap();

        let listed = h.call("v2.git.worktree.list", json!({ "project_id": h.project_id })).unwrap();
        let entry = listed["worktrees"]
            .as_array()
            .unwrap()
            .iter()
            .find(|w| w["path"] == wt_path)
            .unwrap();
        assert_eq!(entry["dirty_unknown"], true);

        let err = h
            .call(
                "v2.git.worktree.remove",
                json!({
                    "project_id": h.project_id,
                    "worktree_path": wt_path,
                    "force": false,
                }),
            )
            .unwrap_err();
        assert!(err.message().contains("ERR_WORKTREE_DIRTY_UNKNOWN"));

        // Restore .git file so cleanup is clean.
        fs::write(&git_file, original_git_file).unwrap();
    }

    #[test]
    fn push_and_pull_against_local_bare_remote() {
        let h = Harness::new();
        let bare = h._tmp.path().join("origin.git");
        fs::create_dir_all(&bare).unwrap();
        git_ok(&bare, &["init", "--bare"]);
        git_ok(&h.repo_dir, &["remote", "add", "origin", &bare.display().to_string()]);
        // Enable push.followTags and create a local annotated tag to verify --no-follow-tags prevents tag leak.
        git_ok(&h.repo_dir, &["config", "push.followTags", "true"]);
        git_ok(&h.repo_dir, &["tag", "-a", "v0.0.1-local", "-m", "local annotated tag"]);

        let pushed = h
            .call(
                "v2.git.push",
                json!({
                    "project_id": h.project_id,
                    "session_id": h.session_id,
                    "remote": "origin",
                    "set_upstream": true,
                }),
            )
            .unwrap();
        assert_eq!(pushed["ok"], true);
        assert_eq!(pushed["branch"], "main");
        let remote_tags = git_ok(&bare, &["tag", "-l"]);
        assert!(remote_tags.is_empty(), "push must not publish local tags when push.followTags=true");

        let pulled = h
            .call(
                "v2.git.pull",
                json!({
                    "project_id": h.project_id,
                    "session_id": h.session_id,
                }),
            )
            .unwrap();
        assert_eq!(pulled["ok"], true);

        // PR merge must reject missing or malformed head_sha at backend boundary.
        let missing_sha = h
            .call(
                "v2.github.pr.merge",
                json!({
                    "project_id": h.project_id,
                    "number": 1,
                    "method": "squash",
                }),
            )
            .unwrap_err();
        assert_eq!(missing_sha.code(), ErrorCode::InvalidArgument);
    }

    #[test]
    fn worktree_create_session_is_atomic_and_rolls_back_on_intermediate_failures() {
        let h = Harness::new();
        let initial_sessions = h.store.list_sessions(Some(&h.project_id), true).unwrap().len();
        let on_moved = |_: &str| Ok(());
        let ctx = GitGithubCtx {
            store: &h.store,
            events: &h.events,
            chat_worktree_root: &h.chat_wt_root,
            role_mode: DaemonRoleMode::EmbeddedHome,
            on_session_worktree_moved: &on_moved,
        };

        // 1. Failure after git worktree add (before session creation) must roll back worktree & branch.
        let err1 = worktree_create_session_inner(
            &ctx,
            WorktreeCreateSessionArgs {
                project_id: h.project_id.clone(),
                branch_name: "feat/rollback-step1".into(),
                base_ref: None,
                title: Some("Rollback 1".into()),
            },
            WorktreeCreateSessionFailPoint::AfterWorktreeCreate,
            None,
        )
        .unwrap_err();
        assert!(err1.message().contains("injected failure after worktree create"));
        assert!(!err1.message().contains("rollback incomplete"));
        assert_eq!(h.store.list_sessions(Some(&h.project_id), true).unwrap().len(), initial_sessions);
        assert!(
            !ref_exists(&h.repo_dir, "refs/heads/feat/rollback-step1").unwrap(),
            "branch must be deleted on step 1 rollback"
        );
        let list1 = h.call("v2.git.worktree.list", json!({ "project_id": h.project_id })).unwrap();
        assert_eq!(list1["worktrees"].as_array().unwrap().len(), 1, "no orphan worktree after step 1 rollback");

        // 2. Failure after session creation (during binding) must delete session AND roll back worktree & branch.
        let err2 = worktree_create_session_inner(
            &ctx,
            WorktreeCreateSessionArgs {
                project_id: h.project_id.clone(),
                branch_name: "feat/rollback-step2".into(),
                base_ref: None,
                title: Some("Rollback 2".into()),
            },
            WorktreeCreateSessionFailPoint::AfterSessionCreate,
            None,
        )
        .unwrap_err();
        assert!(err2.message().contains("injected failure after session create"));
        assert!(!err2.message().contains("rollback incomplete"));
        assert_eq!(
            h.store.list_sessions(Some(&h.project_id), true).unwrap().len(),
            initial_sessions,
            "created session must be deleted on step 2 rollback"
        );
        assert!(
            !ref_exists(&h.repo_dir, "refs/heads/feat/rollback-step2").unwrap(),
            "branch must be deleted on step 2 rollback"
        );
        let list2 = h.call("v2.git.worktree.list", json!({ "project_id": h.project_id })).unwrap();
        assert_eq!(list2["worktrees"].as_array().unwrap().len(), 1, "no orphan worktree after step 2 rollback");

        // 3. Partial git worktree add failure (failing post-checkout hook) must still roll back worktree & branch.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let hook_path = h.repo_dir.join(".git/hooks/post-checkout");
            fs::write(&hook_path, "#!/bin/sh\nexit 1\n").unwrap();
            fs::set_permissions(&hook_path, fs::Permissions::from_mode(0o755)).unwrap();

            let hook_err = h
                .call(
                    "v2.git.worktree.create_session",
                    json!({
                        "project_id": h.project_id,
                        "branch_name": "feat/partial-hook-fail",
                        "title": "Hook Fail",
                    }),
                )
                .unwrap_err();
            let _ = fs::remove_file(&hook_path);
            assert!(!hook_err.message().contains("rollback incomplete"), "unexpected rollback warning: {hook_err}");
            assert!(
                !ref_exists(&h.repo_dir, "refs/heads/feat/partial-hook-fail").unwrap(),
                "branch created before hook failure must be rolled back"
            );
            let list_hook = h.call("v2.git.worktree.list", json!({ "project_id": h.project_id })).unwrap();
            assert_eq!(list_hook["worktrees"].as_array().unwrap().len(), 1, "partial worktree must be rolled back");
            assert_eq!(h.store.list_sessions(Some(&h.project_id), true).unwrap().len(), initial_sessions);
        }

        // 4. Ownership-safe rollback MUST NOT destroy concurrently modified session, advanced branch, or dirty worktree,
        //    and MUST surface rollback warnings instead of silently ignoring them.
        let modified_sid = std::cell::RefCell::new(String::new());
        let hook = |wt_dir: &Path, branch: &str, created_sess: Option<&SessionRecord>| {
            let created_sess = created_sess.unwrap();
            *modified_sid.borrow_mut() = created_sess.session_id.clone();
            // Concurrently modify session (bumps version).
            h.store
                .update_session(
                    &created_sess.session_id,
                    UpdateSessionInput {
                        title: Some("Concurrently Edited".into()),
                        status: None,
                        branch_name: PatchField::Missing,
                        worktree_path: PatchField::Missing,
                        archived: None,
                        expected_version: Some(created_sess.version),
                        touch_turn: false,
                    },
                )
                .unwrap();
            // Concurrently commit on the branch and leave an untracked user file in the worktree.
            fs::write(wt_dir.join("user-commit.txt"), "important\n").unwrap();
            git_ok(wt_dir, &["add", "user-commit.txt"]);
            git_ok(wt_dir, &["commit", "-m", "concurrent user commit"]);
            fs::write(wt_dir.join("untracked-draft.txt"), "keep me\n").unwrap();
            assert_eq!(branch, "feat/concurrent-owned");
        };
        let err_conc = worktree_create_session_inner(
            &ctx,
            WorktreeCreateSessionArgs {
                project_id: h.project_id.clone(),
                branch_name: "feat/concurrent-owned".into(),
                base_ref: None,
                title: Some("Concurrent".into()),
            },
            WorktreeCreateSessionFailPoint::AfterSessionCreate,
            Some(&hook),
        )
        .unwrap_err();
        assert!(
            err_conc.message().contains("rollback incomplete"),
            "cleanup refusals/failures must be surfaced, got: {err_conc}"
        );
        // Modified session MUST still exist!
        let preserved_sess = h.store.get_session(&modified_sid.borrow()).unwrap();
        assert_eq!(preserved_sess.title, "Concurrently Edited");
        // Advanced branch MUST still exist!
        assert!(
            ref_exists(&h.repo_dir, "refs/heads/feat/concurrent-owned").unwrap(),
            "branch with concurrent commit must be preserved"
        );
        // Dirty worktree MUST still exist!
        let list_conc = h.call("v2.git.worktree.list", json!({ "project_id": h.project_id })).unwrap();
        assert_eq!(list_conc["worktrees"].as_array().unwrap().len(), 2, "dirty worktree must be preserved");

        // 4b. Preserved dirty worktree whose branch SHA is UNCHANGED must STILL keep its branch!
        let dirty_same_sha_hook = |wt_dir: &Path, _branch: &str, _sess: Option<&SessionRecord>| {
            fs::write(wt_dir.join("untracked-same-sha.txt"), "keep branch too\n").unwrap();
        };
        let err_same_sha = worktree_create_session_inner(
            &ctx,
            WorktreeCreateSessionArgs {
                project_id: h.project_id.clone(),
                branch_name: "feat/retained-wt-same-sha".into(),
                base_ref: None,
                title: Some("Retained Same SHA".into()),
            },
            WorktreeCreateSessionFailPoint::AfterWorktreeCreate,
            Some(&dirty_same_sha_hook),
        )
        .unwrap_err();
        assert!(
            err_same_sha.message().contains("preserving branch checked out by retained worktree"),
            "must report skipped branch deletion for retained worktree, got: {err_same_sha}"
        );
        assert!(
            ref_exists(&h.repo_dir, "refs/heads/feat/retained-wt-same-sha").unwrap(),
            "branch checked out by a retained worktree MUST NOT be deleted even when SHA is unchanged"
        );

        // 4c. Concurrent same-SHA branch created between pre-check and `git worktree add` MUST NOT be deleted!
        let head_sha = git_ok(&h.repo_dir, &["rev-parse", "HEAD"]).trim().to_owned();
        let race_branch_hook = |_wt_dir: &Path, branch: &str, _sess: Option<&SessionRecord>| {
            git_ok(&h.repo_dir, &["branch", branch, &head_sha]);
        };
        let err_race = worktree_create_session_inner(
            &ctx,
            WorktreeCreateSessionArgs {
                project_id: h.project_id.clone(),
                branch_name: "feat/concurrent-same-sha-race".into(),
                base_ref: None,
                title: Some("Concurrent Same SHA Race".into()),
            },
            WorktreeCreateSessionFailPoint::BeforeWorktreeAdd,
            Some(&race_branch_hook),
        )
        .unwrap_err();
        assert!(!err_race.message().contains("rollback incomplete"), "unexpected warning: {err_race}");
        assert!(
            ref_exists(&h.repo_dir, "refs/heads/feat/concurrent-same-sha-race").unwrap(),
            "concurrently created same-SHA branch MUST NOT be deleted when git worktree add fails"
        );
        assert_eq!(
            git_ok(&h.repo_dir, &["rev-parse", "refs/heads/feat/concurrent-same-sha-race"]).trim(),
            head_sha
        );

        // 4d. Competing creator registers a CLEAN worktree at the exact SAME target_dir & branch
        //     before our `git worktree add --lock --reason <claim_token>` runs: rollback MUST NOT
        //     remove the competing creator's worktree OR delete its branch!
        let competing_wt_dir = std::cell::RefCell::new(PathBuf::new());
        let competing_wt_hook = |wt_dir: &Path, branch: &str, _sess: Option<&SessionRecord>| {
            *competing_wt_dir.borrow_mut() = wt_dir.to_path_buf();
            git_ok(
                &h.repo_dir,
                &["worktree", "add", "-b", branch, "--", &wt_dir.display().to_string(), &head_sha],
            );
        };
        let err_competing = worktree_create_session_inner(
            &ctx,
            WorktreeCreateSessionArgs {
                project_id: h.project_id.clone(),
                branch_name: "feat/competing-same-path-and-branch".into(),
                base_ref: None,
                title: Some("Competing Creator".into()),
            },
            WorktreeCreateSessionFailPoint::BeforeWorktreeAdd,
            Some(&competing_wt_hook),
        )
        .unwrap_err();
        assert!(
            !err_competing.message().contains("rollback incomplete"),
            "unexpected warning on competing creator race: {err_competing}"
        );
        assert!(
            competing_wt_dir.borrow().exists(),
            "competing creator's clean worktree at the same path MUST survive rollback"
        );
        assert!(
            ref_exists(&h.repo_dir, "refs/heads/feat/competing-same-path-and-branch").unwrap(),
            "competing creator's branch at unchanged SHA MUST survive rollback"
        );
        assert_eq!(
            git_ok(&h.repo_dir, &["rev-parse", "refs/heads/feat/competing-same-path-and-branch"]).trim(),
            head_sha
        );

        // 5. Post-binding worktree listing failure MUST NOT fail committed creation or suppress events.
        let mut rx = h.events.subscribe();
        let after_bind_ok = worktree_create_session_inner(
            &ctx,
            WorktreeCreateSessionArgs {
                project_id: h.project_id.clone(),
                branch_name: "feat/post-bind-list-err".into(),
                base_ref: None,
                title: Some("Post Bind Fallback".into()),
            },
            WorktreeCreateSessionFailPoint::AfterBindListWorktrees,
            None,
        )
        .unwrap();
        assert_eq!(after_bind_ok["session"]["title"], "Post Bind Fallback");
        assert_eq!(after_bind_ok["worktree"]["branch"], "feat/post-bind-list-err");
        assert_eq!(after_bind_ok["session"]["worktree_path"], after_bind_ok["worktree"]["path"]);
        let mut seen_events = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            seen_events.push(ev.kind);
        }
        assert!(seen_events.iter().any(|e| e == "session.changed"), "session.changed must be emitted");
        assert!(seen_events.iter().any(|e| e == "git.changed"), "git.changed must be emitted");

        // 6. Happy path creates and binds both atomically.
        let created = h
            .call(
                "v2.git.worktree.create_session",
                json!({
                    "project_id": h.project_id,
                    "branch_name": "feat/atomic-ok",
                    "title": "Atomic Chat",
                }),
            )
            .unwrap();
        let wt_path = created["worktree"]["path"].as_str().unwrap();
        assert_eq!(created["session"]["title"], "Atomic Chat");
        assert_eq!(created["session"]["branch_name"], "feat/atomic-ok");
        assert_eq!(created["session"]["worktree_path"], wt_path);
    }
}
