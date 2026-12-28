//! M3 Code Handoff & Artifact Manifest (ADR §6.4, P0-3, P0-6, P1-10, P1-11):
//! - Fully isolated Git environment (`GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`,
//!   hooks/filters/fsmonitor disabled) with explicit allowed-path staging (no `git add -A` when scoped!).
//! - Zero mutation to sender `HEAD`, staging index, or worktree; temp ref cleaned only after verifier ack.
//! - Sandboxed independent verification (no raw host `/bin/sh -c` on unverified platforms!).
//! - Safe CAS branch publishing (`safe_cas_publish_bundle`): ZERO `git reset --hard`, never mutates a
//!   checked-out branch or discards user uncommitted edits!
//! - Restricted-permission path snapshot validating EVERY intermediate path component against escaping
//!   symlinks, verifying symlink target digests, and failing closed on unsupported platforms.
//! - Resumable 1 MiB chunked mTLS HTTPS upload/download querying server offset before resuming!

mod baseline;
mod candidate;
mod plumbing;
mod reconcile;

pub use baseline::{
    BaselineManifest, BaselineSource, ComposeOutcome, ComposedBaseline, GitObjectFormat,
    MultiMergeBasePolicy, UpstreamArtifact, compose_baseline_deterministic,
};
pub use candidate::{
    BuildCandidateOutcome, BuildCandidateSpec, CandidateBuild, CandidateSource, IntegrationDiff,
    MAX_INTEGRATION_DIFF_BYTES, build_candidate_readonly,
};
pub use reconcile::{
    DurablePublishReceipt, DurablePublisherLock, PUBLISH_LOCKS_SUBDIR, PublishBinding,
    PublishReconcileOutcome, PublisherRecord, read_durable_publish_receipts,
    reconcile_publish_after_disconnect,
};

use crate::{
    Result, RunnerError,
    isolation::{FreezeGate, PlatformIsolation, run_sandboxed_command, run_sandboxed_command_async},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write as _,
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};
use tokio::sync::watch;
use wovra_net::{
    NetError, PairedIdentity, fetch_object_chunked_with_meta, pki::random_bytes, query_upload_status_mtls,
    upload_object_chunked_from, upload_object_chunked_from_cancellable,
};
use wovra_protocol::{hex, sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HandoffKind {
    GitBundle,
    RestrictedSnapshot,
}

/// Authoritative artifact manifest carried via content-addressed object digest in `Complete.manifest` (ADR §6.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactManifest {
    pub task_id: String,
    pub attempt_id: String,
    pub baseline_commit: String,
    pub result_commit_or_patch: String,
    pub toolchain: String,
    pub test_cmd: String,
    pub test_exit_code: i32,
    pub log_object: String,
    pub bundle_or_patch_object: String,
    #[serde(default)]
    pub omitted_items: Vec<String>,
    pub handoff_kind: HandoffKind,
}

/// Active Git bundle handoff holding the sender's temporary handoff ref until verifier confirmation.
#[derive(Debug, Clone)]
pub struct GitHandoffSession {
    pub sender_repo: PathBuf,
    pub temp_ref: String,
    pub baseline_commit: String,
    pub result_commit: String,
    pub bundle_bytes: Vec<u8>,
}

impl GitHandoffSession {
    /// Recycles the temporary ref in the sender repository ONLY after the verifier confirms receipt/verification.
    pub fn cleanup_after_verifier_ack(&self) -> Result<()> {
        let out = git_safe(&self.sender_repo).args(["update-ref", "-d", &self.temp_ref]).output()?;
        if !out.status.success() {
            return Err(RunnerError::Git(format!(
                "failed to delete temp ref {}: {}",
                self.temp_ref,
                String::from_utf8_lossy(&out.stderr)
            )));
        }
        Ok(())
    }

    /// Returns true if the temporary ref currently exists in `sender_repo`.
    pub fn temp_ref_exists(&self) -> bool {
        git_safe(&self.sender_repo)
            .args(["show-ref", "--verify", "--quiet", &self.temp_ref])
            .status()
            .is_ok_and(|s| s.success())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleVerificationResult {
    pub passed: bool,
    pub exit_code: i32,
    pub result_commit: String,
    pub log_bytes: Vec<u8>,
}

/// Builds a `git` Command with system/global config, untrusted hooks, smudge/clean filters,
/// fsmonitor, and gpgsign completely isolated/disabled (P1-11).
pub fn git_safe(cwd: &Path) -> Command {
    let null_dev = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let mut cmd = Command::new("git");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.current_dir(cwd)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", null_dev)
        .env("GIT_TERMINAL_PROMPT", "0")
        .args([
            "-c",
            &format!("core.hooksPath={null_dev}"),
            "-c",
            "filter.lfs.smudge=",
            "-c",
            "filter.lfs.clean=",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "user.name=Wovra Runner",
            "-c",
            "user.email=runner@wovra.local",
        ]);
    cmd
}

fn git_output_ok(mut cmd: Command, ctx: &str) -> Result<String> {
    let out = cmd.output()?;
    if !out.status.success() {
        return Err(RunnerError::Git(format!("{ctx}: {}", String::from_utf8_lossy(&out.stderr).trim())));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

fn sanitize_ref_slug(s: &str) -> String {
    let mut out: String = s
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') { c } else { '_' })
        .collect();
    if out.is_empty() {
        out.push_str("attempt");
    }
    out
}

/// Builds a commit and incremental Git bundle from `iso_dir` using a BRAND-NEW private
/// `GIT_INDEX_FILE` initialized from `baseline_commit` (P1-11):
/// - Completely ignores anything an executor/tool may have pre-staged into `.git/index`!
/// - When `allowed_paths` is provided, stages ONLY those paths — capturing additions,
///   modifications, AND deletions (`update-index --force-remove`) while strictly rejecting
///   excluded or out-of-scope paths!
fn commit_and_bundle_with_private_index(
    tmp_root: &Path,
    iso_dir: &Path,
    sender_repo: &Path,
    baseline_commit: &str,
    attempt_id: &str,
    commit_message: &str,
    allowed_paths: Option<&[String]>,
) -> Result<GitHandoffSession> {
    let private_index = tmp_root.join("private.gitindex");
    let bundle_path = tmp_root.join("handoff.bundle");

    // 1. Initialize private index strictly from `baseline_commit` (ignoring `.git/index`!).
    let mut rt_cmd = git_safe(iso_dir);
    rt_cmd.env("GIT_INDEX_FILE", &private_index).args(["read-tree", baseline_commit]);
    git_output_ok(rt_cmd, "git read-tree into private index")?;

    let allowed_set: Option<BTreeSet<String>> = if let Some(paths) = allowed_paths
        && !paths.is_empty()
    {
        let mut set = BTreeSet::new();
        for raw in paths {
            let norm = normalize_relative_path(raw)
                .map_err(|e| RunnerError::Git(format!("unsafe allowed path {raw:?}: {e}")))?;
            if let Some(why) = is_excluded_path(&norm) {
                return Err(RunnerError::Git(format!(
                    "disallowed secret/ignored path in allowed_paths: {norm} ({why})"
                )));
            }
            set.insert(norm);
        }
        Some(set)
    } else {
        None
    };

    // 2. Sync ONLY allowed paths (or all non-excluded worktree diffs when unscoped) into
    //    `private_index`, properly handling additions, modifications, AND deletions!
    let target_paths: Vec<String> = if let Some(ref set) = allowed_set {
        set.iter().cloned().collect()
    } else {
        let mut changed = BTreeSet::new();
        let diff_out = git_safe(iso_dir)
            .env("GIT_INDEX_FILE", &private_index)
            .args(["diff-files", "--name-only", "-z"])
            .output()?;
        if !diff_out.status.success() {
            return Err(RunnerError::Git(format!(
                "git diff-files failed: {}",
                String::from_utf8_lossy(&diff_out.stderr).trim()
            )));
        }
        for raw in diff_out.stdout.split(|&b| b == 0) {
            if raw.is_empty() {
                continue;
            }
            if let Ok(s) = std::str::from_utf8(raw)
                && let Ok(norm) = normalize_relative_path(s)
                && is_excluded_path(&norm).is_none()
            {
                changed.insert(norm);
            }
        }
        let untracked_out = git_safe(iso_dir)
            .env("GIT_INDEX_FILE", &private_index)
            .args(["ls-files", "--others", "--exclude-standard", "-z"])
            .output()?;
        if !untracked_out.status.success() {
            return Err(RunnerError::Git(format!(
                "git ls-files --others failed: {}",
                String::from_utf8_lossy(&untracked_out.stderr).trim()
            )));
        }
        for raw in untracked_out.stdout.split(|&b| b == 0) {
            if raw.is_empty() {
                continue;
            }
            if let Ok(s) = std::str::from_utf8(raw)
                && let Ok(norm) = normalize_relative_path(s)
                && is_excluded_path(&norm).is_none()
            {
                changed.insert(norm);
            }
        }
        changed.into_iter().collect()
    };

    for rel in &target_paths {
        let full = iso_dir.join(rel);
        if fs::symlink_metadata(&full).is_ok() {
            let mut upd = git_safe(iso_dir);
            upd.env("GIT_INDEX_FILE", &private_index).args(["update-index", "--add", "--", rel]);
            git_output_ok(upd, "git update-index --add into private index")?;
        } else {
            // Capture deletions within `allowed_paths` / worktree cleanly!
            let mut rm = git_safe(iso_dir);
            rm.env("GIT_INDEX_FILE", &private_index).args(["update-index", "--force-remove", "--", rel]);
            git_output_ok(rm, "git update-index --force-remove into private index")?;
        }
    }

    // 3. Verify private index diff against `baseline_commit` WITH `--no-renames -z` (P1-6):
    //    cross-scope renames MUST split into old-path delete + new-path add so out-of-scope
    //    source paths are NEVER masked by rename detection!
    let cached_out = git_safe(iso_dir)
        .env("GIT_INDEX_FILE", &private_index)
        .args(["diff", "--cached", "--no-renames", "--name-only", "-z", baseline_commit])
        .output()?;
    if !cached_out.status.success() {
        return Err(RunnerError::Git(format!(
            "git diff --cached verification failed: {}",
            String::from_utf8_lossy(&cached_out.stderr).trim()
        )));
    }
    for raw in cached_out.stdout.split(|&b| b == 0) {
        if raw.is_empty() {
            continue;
        }
        let s = std::str::from_utf8(raw)
            .map_err(|_| RunnerError::Git("non-utf8 staged path in private index".into()))?;
        let norm = normalize_relative_path(s)
            .map_err(|e| RunnerError::Git(format!("unsafe path in private index {s:?}: {e}")))?;
        if let Some(why) = is_excluded_path(&norm) {
            return Err(RunnerError::Git(format!("excluded path {norm} detected in private index ({why})")));
        }
        if let Some(ref set) = allowed_set
            && !set.contains(&norm)
        {
            return Err(RunnerError::Git(format!("out-of-scope path {norm} detected in private index")));
        }
    }

    // 4. Write tree from private index & commit directly onto `baseline_commit` (`commit-tree`).
    let mut wt_cmd = git_safe(iso_dir);
    wt_cmd.env("GIT_INDEX_FILE", &private_index).arg("write-tree");
    let tree_sha = git_output_ok(wt_cmd, "git write-tree from private index")?;

    let mut ct_cmd = git_safe(iso_dir);
    ct_cmd.args(["commit-tree", &tree_sha, "-p", baseline_commit, "-m", commit_message]);
    let result_commit = git_output_ok(ct_cmd, "git commit-tree")?;

    let mut head_cmd = git_safe(iso_dir);
    head_cmd.args(["update-ref", "--no-deref", "HEAD", &result_commit]);
    git_output_ok(head_cmd, "point isolated HEAD to result commit")?;

    // 5. Create incremental Git bundle `baseline_commit..HEAD`.
    let range = format!("{baseline_commit}..HEAD");
    let mut bundle_cmd = git_safe(iso_dir);
    bundle_cmd.args(["bundle", "create"]).arg(&bundle_path).arg(&range);
    git_output_ok(bundle_cmd, "git bundle create")?;
    let bundle_bytes = fs::read(&bundle_path)?;

    // 6. Pin the resulting commit in sender_repo's ODB under a dedicated temporary ref
    //    WITHOUT touching sender_repo's HEAD, staging index, or working directory!
    let temp_ref = format!("refs/wovra/handoff/{}", sanitize_ref_slug(attempt_id));
    let refspec = format!("HEAD:{temp_ref}");
    let mut fetch_cmd = git_safe(sender_repo);
    fetch_cmd.args(["fetch", "--no-tags", "--quiet"]).arg(iso_dir).arg(&refspec);
    git_output_ok(fetch_cmd, "pin temp handoff ref")?;

    Ok(GitHandoffSession {
        sender_repo: sender_repo.to_path_buf(),
        temp_ref,
        baseline_commit: baseline_commit.to_owned(),
        result_commit,
        bundle_bytes,
    })
}

/// Generates an incremental Git bundle from `baseline_commit` inside a completely isolated clone,
/// building the commit strictly via a fresh private `GIT_INDEX_FILE` (`P1-11`).
/// Sender `HEAD`, staging index, and working tree have ZERO mutations.
pub fn create_git_bundle_from_worktree_scoped<F>(
    sender_repo: &Path,
    baseline_commit: &str,
    attempt_id: &str,
    commit_message: &str,
    allowed_paths: Option<&[String]>,
    edit_fn: F,
) -> Result<GitHandoffSession>
where
    F: FnOnce(&Path) -> std::io::Result<()>,
{
    let tmp = tempfile::tempdir()?;
    let iso_dir = tmp.path().join("iso-work");

    let mut clone_cmd = git_safe(tmp.path());
    clone_cmd.args(["clone", "--no-hardlinks", "--local"]).arg(sender_repo).arg(&iso_dir);
    git_output_ok(clone_cmd, "isolated clone")?;

    let mut co_cmd = git_safe(&iso_dir);
    co_cmd.args(["checkout", "--detach", baseline_commit]);
    git_output_ok(co_cmd, "checkout baseline")?;

    edit_fn(&iso_dir)?;

    commit_and_bundle_with_private_index(
        tmp.path(),
        &iso_dir,
        sender_repo,
        baseline_commit,
        attempt_id,
        commit_message,
        allowed_paths,
    )
}

/// Async version of [`create_git_bundle_from_worktree_scoped`] for async sandboxed executors that
/// must supervise `cancel_rx` and `stop_deadline_rx` while executing inside the isolated clone (P0-4, P1-11).
pub async fn create_git_bundle_from_worktree_scoped_async<F, Fut>(
    sender_repo: &Path,
    baseline_commit: &str,
    attempt_id: &str,
    commit_message: &str,
    allowed_paths: Option<&[String]>,
    edit_fn: F,
) -> Result<GitHandoffSession>
where
    F: FnOnce(PathBuf) -> Fut,
    Fut: std::future::Future<Output = Result<()>>,
{
    let tmp = tempfile::tempdir()?;
    let iso_dir = tmp.path().join("iso-work");

    let mut clone_cmd = git_safe(tmp.path());
    clone_cmd.args(["clone", "--no-hardlinks", "--local"]).arg(sender_repo).arg(&iso_dir);
    git_output_ok(clone_cmd, "isolated clone")?;

    let mut co_cmd = git_safe(&iso_dir);
    co_cmd.args(["checkout", "--detach", baseline_commit]);
    git_output_ok(co_cmd, "checkout baseline")?;

    edit_fn(iso_dir.clone()).await?;

    commit_and_bundle_with_private_index(
        tmp.path(),
        &iso_dir,
        sender_repo,
        baseline_commit,
        attempt_id,
        commit_message,
        allowed_paths,
    )
}

/// Convenience wrapper for unscoped Git bundle creation (still excludes secrets and isolates git config).
pub fn create_git_bundle_from_worktree<F>(
    sender_repo: &Path,
    baseline_commit: &str,
    attempt_id: &str,
    commit_message: &str,
    edit_fn: F,
) -> Result<GitHandoffSession>
where
    F: FnOnce(&Path) -> std::io::Result<()>,
{
    create_git_bundle_from_worktree_scoped(
        sender_repo,
        baseline_commit,
        attempt_id,
        commit_message,
        None,
        edit_fn,
    )
}

/// Parses a controlled verification command (no arbitrary shell metacharacters like `;`, `|`, `&&`,
/// `$(`, backticks, or redirections) into `(program, args)` so manifest-supplied `test_cmd` can
/// NEVER inject arbitrary host shell commands (P0-3).
fn parse_controlled_verify_cmd(cmd: &str) -> Result<(String, Vec<String>)> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return Err(RunnerError::Invalid("empty verification command".into()));
    }
    for forbidden in [";", "&&", "||", "|", "`", "$(", ">", "<", "\n", "\r"] {
        if trimmed.contains(forbidden) {
            return Err(RunnerError::Invalid(format!(
                "verification command contains forbidden shell operator {forbidden:?}"
            )));
        }
    }
    let parts: Vec<String> = trimmed.split_whitespace().map(str::to_owned).collect();
    let Some((prog, rest)) = parts.split_first() else {
        return Err(RunnerError::Invalid("empty verification command".into()));
    };
    let allowed_prog = matches!(
        prog.as_str(),
        "sh" | "/bin/sh"
            | "cargo"
            | "git"
            | "grep"
            | "test"
            | "python3"
            | "pytest"
            | "node"
            | "npm"
            | "true"
            | "false"
    ) || prog.starts_with("./");
    if !allowed_prog {
        return Err(RunnerError::Invalid(format!(
            "verification program {prog:?} is not in the controlled verification allowlist"
        )));
    }
    // If invoking `sh`, forbid `-c` inline shell scripts from untrusted manifest strings; only allow a repo script path!
    if matches!(prog.as_str(), "sh" | "/bin/sh") && rest.iter().any(|a| a == "-c") {
        return Err(RunnerError::Invalid(
            "inline 'sh -c' is forbidden in controlled verification; pass a script path like 'sh check.sh'"
                .into(),
        ));
    }
    Ok((prog.clone(), rest.to_vec()))
}

/// Returns `true` iff `s` is a full immutable Git commit OID (40-char SHA-1 or 64-char SHA-256 hex)
/// and NOT a mutable symbolic ref like `main`, `HEAD`, or a short prefix (P0-1).
pub fn is_immutable_git_oid(s: &str) -> bool {
    let t = s.trim();
    (t.len() == 40 || t.len() == 64) && t.bytes().all(|b| b.is_ascii_hexdigit())
}

fn require_immutable_git_oid(s: &str, label: &str) -> Result<String> {
    let lc = s.trim().to_ascii_lowercase();
    if (lc.len() == 40 || lc.len() == 64) && lc.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        Ok(lc)
    } else {
        Err(RunnerError::CasConflict(format!(
            "{label} '{s}' must be a full immutable 40/64-char hex commit OID (symbolic refs like main/HEAD are forbidden)"
        )))
    }
}

fn prepare_and_check_git_bundle_in_dir(
    baseline_repo: &Path,
    baseline_commit: &str,
    bundle_bytes: &[u8],
    expected_allowed_paths: &[String],
    verify_dir: &Path,
) -> Result<(PathBuf, String, Option<String>)> {
    // P0-1: Verifier strictly requires a full immutable commit OID (refuses symbolic refs like `main`/`HEAD`).
    let expected_base_full = require_immutable_git_oid(baseline_commit, "baseline_commit")?;
    // Keep bundle staging OUTSIDE `verify_dir` so the claimed nonce workdir holds ONLY the
    // verified repository checkout (Round-2 P0 #2)!
    let stage_tmp = tempfile::tempdir()?;
    let bundle_path = stage_tmp.path().join("incoming.bundle");
    fs::write(&bundle_path, bundle_bytes)?;

    let mut clone_cmd = git_safe(stage_tmp.path());
    clone_cmd.args(["clone", "--no-hardlinks", "--local"]).arg(baseline_repo).arg(verify_dir);
    git_output_ok(clone_cmd, "verifier isolated clone")?;

    let mut co_base = git_safe(verify_dir);
    co_base.args(["checkout", "--detach", &expected_base_full]);
    git_output_ok(co_base, "verifier checkout baseline")?;

    let mut verify_cmd = git_safe(verify_dir);
    verify_cmd.args(["bundle", "verify"]).arg(&bundle_path);
    git_output_ok(verify_cmd, "git bundle verify")?;

    let mut fetch_cmd = git_safe(verify_dir);
    fetch_cmd.args(["fetch", "--no-tags"]).arg(&bundle_path).arg("HEAD");
    git_output_ok(fetch_cmd, "git fetch bundle HEAD")?;

    let mut co_head = git_safe(verify_dir);
    co_head.args(["checkout", "--detach", "FETCH_HEAD"]);
    git_output_ok(co_head, "checkout FETCH_HEAD")?;

    let mut rev_cmd = git_safe(verify_dir);
    rev_cmd.args(["rev-parse", "HEAD"]);
    let result_commit = git_output_ok(rev_cmd, "rev-parse verified HEAD")?;

    // P0-1 & P0-6: Verify actual parent commit strictly equals immutable `expected_base_full` OID!
    let mut parents_cmd = git_safe(verify_dir);
    parents_cmd.args(["rev-list", "--parents", "-n", "1", "HEAD"]);
    let parents_line = git_output_ok(parents_cmd, "rev-list parents")?;
    let parent_shas: Vec<&str> = parents_line.split_whitespace().skip(1).collect();
    if parent_shas.len() != 1 || parent_shas[0] != expected_base_full {
        return Ok((
            verify_dir.to_path_buf(),
            result_commit,
            Some(format!(
                "candidate commit parent {:?} does not match frozen baseline_commit {}",
                parent_shas, expected_base_full
            )),
        ));
    }

    // P0-6 & P1-6: Enforce `expected_allowed_paths` WITH `--no-renames -z` BEFORE running any
    // verification command so cross-scope renames never hide unauthorized source-path deletions!
    if !expected_allowed_paths.is_empty() {
        let mut allowed_norm = BTreeSet::new();
        for raw in expected_allowed_paths {
            if let Ok(norm) = normalize_relative_path(raw) {
                allowed_norm.insert(norm);
            }
        }
        let diff_out = git_safe(verify_dir)
            .args(["diff", "--no-renames", "--name-only", "-z", &expected_base_full, "HEAD"])
            .output()?;
        if !diff_out.status.success() {
            return Err(RunnerError::Git(format!(
                "git diff allowed_paths check failed: {}",
                String::from_utf8_lossy(&diff_out.stderr).trim()
            )));
        }
        for raw in diff_out.stdout.split(|&b| b == 0) {
            if raw.is_empty() {
                continue;
            }
            let s = String::from_utf8_lossy(raw);
            let norm = normalize_relative_path(&s).unwrap_or_else(|_| s.into_owned());
            if !allowed_norm.contains(&norm) {
                return Ok((
                    verify_dir.to_path_buf(),
                    result_commit,
                    Some(format!("bundle modifies out-of-scope path '{norm}' outside frozen allowed_paths")),
                ));
            }
        }
    }

    Ok((verify_dir.to_path_buf(), result_commit, None))
}

fn prepare_and_check_git_bundle_for_verify(
    baseline_repo: &Path,
    baseline_commit: &str,
    bundle_bytes: &[u8],
    expected_allowed_paths: &[String],
) -> Result<(tempfile::TempDir, PathBuf, String, Option<String>)> {
    let tmp = tempfile::tempdir()?;
    let verify_repo = tmp.path().join("verify-repo");
    let (verify_dir, result_commit, violation) = prepare_and_check_git_bundle_in_dir(
        baseline_repo,
        baseline_commit,
        bundle_bytes,
        expected_allowed_paths,
        &verify_repo,
    )?;
    Ok((tmp, verify_dir, result_commit, violation))
}

fn ensure_claimed_empty_workdir(claimed_work_dir: &Path) -> Result<PathBuf> {
    let meta = fs::metadata(claimed_work_dir).map_err(|e| {
        RunnerError::Invalid(format!(
            "claimed verification workdir {} does not exist: {e}",
            claimed_work_dir.display()
        ))
    })?;
    if !meta.is_dir() {
        return Err(RunnerError::Invalid(format!(
            "claimed verification workdir {} is not a directory",
            claimed_work_dir.display()
        )));
    }
    if fs::read_dir(claimed_work_dir)?.next().is_some() {
        return Err(RunnerError::Invalid(format!(
            "claimed verification workdir {} must be empty before verification",
            claimed_work_dir.display()
        )));
    }
    Ok(fs::canonicalize(claimed_work_dir)?)
}

fn collect_output_logs(output: &std::process::Output) -> Vec<u8> {
    let mut log_bytes = Vec::new();
    log_bytes.extend_from_slice(&output.stdout);
    if !output.stderr.is_empty() {
        if !log_bytes.is_empty() && !log_bytes.ends_with(b"\n") {
            log_bytes.push(b'\n');
        }
        log_bytes.extend_from_slice(&output.stderr);
    }
    log_bytes
}

/// Independent Verifier workflow (P0-3, P0-6): clones `baseline_repo` cleanly, verifies exact
/// single parent `== baseline_commit`, enforces `expected_allowed_paths` BEFORE running `test_cmd`,
/// and executes `test_cmd` inside the verified OS sandbox (`run_sandboxed_command`).
pub fn verify_git_bundle_in_isolated_repo_checked(
    baseline_repo: &Path,
    baseline_commit: &str,
    bundle_bytes: &[u8],
    test_cmd: &str,
    expected_allowed_paths: &[String],
    isolation: &PlatformIsolation,
) -> Result<BundleVerificationResult> {
    isolation.ensure_arbitrary_cli_allowed()?;
    let (prog, prog_args) = parse_controlled_verify_cmd(test_cmd)?;

    let (_tmp, verify_dir, result_commit, violation) = prepare_and_check_git_bundle_for_verify(
        baseline_repo,
        baseline_commit,
        bundle_bytes,
        expected_allowed_paths,
    )?;
    if let Some(msg) = violation {
        return Ok(BundleVerificationResult {
            passed: false,
            exit_code: 1,
            result_commit,
            log_bytes: format!("verification rejected: {msg}\n").into_bytes(),
        });
    }

    let arg_refs: Vec<&str> = prog_args.iter().map(String::as_str).collect();
    let output = run_sandboxed_command(&verify_dir, &prog, &arg_refs, isolation)?;
    Ok(BundleVerificationResult {
        passed: output.status.success(),
        exit_code: output.status.code().unwrap_or(-1),
        result_commit,
        log_bytes: collect_output_logs(&output),
    })
}

/// Async cancellable version of [`verify_git_bundle_in_isolated_repo_checked`] supervising
/// `cancel_rx` & `stop_deadline_rx` over the self-check/verification process group (P0-3, P0-6).
#[allow(clippy::too_many_arguments)]
pub async fn verify_git_bundle_in_isolated_repo_async(
    baseline_repo: &Path,
    baseline_commit: &str,
    bundle_bytes: &[u8],
    test_cmd: &str,
    expected_allowed_paths: &[String],
    isolation: &PlatformIsolation,
    cancel_rx: watch::Receiver<bool>,
    stop_deadline_rx: watch::Receiver<Option<Instant>>,
) -> Result<BundleVerificationResult> {
    isolation.ensure_arbitrary_cli_allowed()?;
    let (prog, prog_args) = parse_controlled_verify_cmd(test_cmd)?;

    let (baseline_repo, baseline_commit, bundle_bytes, expected_allowed_paths) = (
        baseline_repo.to_path_buf(),
        baseline_commit.to_owned(),
        bundle_bytes.to_vec(),
        expected_allowed_paths.to_vec(),
    );
    let (_tmp, verify_dir, result_commit, violation) = tokio::task::spawn_blocking(move || {
        prepare_and_check_git_bundle_for_verify(
            &baseline_repo,
            &baseline_commit,
            &bundle_bytes,
            &expected_allowed_paths,
        )
    })
    .await
    .map_err(|e| RunnerError::Invalid(format!("verifier git prep task failed: {e}")))??;
    if let Some(msg) = violation {
        return Ok(BundleVerificationResult {
            passed: false,
            exit_code: 1,
            result_commit,
            log_bytes: format!("verification rejected: {msg}\n").into_bytes(),
        });
    }

    let arg_refs: Vec<&str> = prog_args.iter().map(String::as_str).collect();
    let cancel_check = cancel_rx.clone();
    let deadline_check = stop_deadline_rx.clone();
    let output =
        run_sandboxed_command_async(&verify_dir, &prog, &arg_refs, isolation, cancel_rx, stop_deadline_rx)
            .await?;
    ensure_verify_result_before_deadline(&cancel_check, &deadline_check)?;
    Ok(BundleVerificationResult {
        passed: output.status.success(),
        exit_code: output.status.code().unwrap_or(-1),
        result_commit,
        log_bytes: collect_output_logs(&output),
    })
}

/// Rechecks cancel & absolute deadline strictly BEFORE returning any `BundleVerificationResult`
/// (Round-3 P0: never return `passed = true` when completion is observed at or after deadline).
fn ensure_verify_result_before_deadline(
    cancel_rx: &watch::Receiver<bool>,
    stop_deadline_rx: &watch::Receiver<Option<Instant>>,
) -> Result<()> {
    if *cancel_rx.borrow() {
        return Err(RunnerError::Indeterminate(
            "verification cancelled before result could be accepted".into(),
        ));
    }
    if stop_deadline_rx.borrow().is_some_and(|dl| Instant::now() >= dl) {
        return Err(RunnerError::Indeterminate("verification completed at or after stop_deadline".into()));
    }
    Ok(())
}

/// Async cancellable Git bundle verification executing strictly INSIDE a claimed, empty
/// workspace directory tagged with `verifier_workdir_nonce` (ADR-002 §1.6 #2, P0 #2).
#[allow(clippy::too_many_arguments)]
pub async fn verify_git_bundle_in_workdir_async(
    baseline_repo: &Path,
    baseline_commit: &str,
    bundle_bytes: &[u8],
    test_cmd: &str,
    expected_allowed_paths: &[String],
    claimed_work_dir: &Path,
    isolation: &PlatformIsolation,
    cancel_rx: watch::Receiver<bool>,
    stop_deadline_rx: watch::Receiver<Option<Instant>>,
) -> Result<BundleVerificationResult> {
    isolation.ensure_arbitrary_cli_allowed()?;
    let (prog, prog_args) = parse_controlled_verify_cmd(test_cmd)?;
    let claimed = ensure_claimed_empty_workdir(claimed_work_dir)?;

    let (baseline_repo, baseline_commit, bundle_bytes, expected_allowed_paths) = (
        baseline_repo.to_path_buf(),
        baseline_commit.to_owned(),
        bundle_bytes.to_vec(),
        expected_allowed_paths.to_vec(),
    );
    let (verify_dir, result_commit, violation) = tokio::task::spawn_blocking(move || {
        prepare_and_check_git_bundle_in_dir(
            &baseline_repo,
            &baseline_commit,
            &bundle_bytes,
            &expected_allowed_paths,
            &claimed,
        )
    })
    .await
    .map_err(|e| RunnerError::Invalid(format!("verifier git prep task failed: {e}")))??;
    if let Some(msg) = violation {
        return Ok(BundleVerificationResult {
            passed: false,
            exit_code: 1,
            result_commit,
            log_bytes: format!("verification rejected: {msg}\n").into_bytes(),
        });
    }

    let arg_refs: Vec<&str> = prog_args.iter().map(String::as_str).collect();
    let cancel_check = cancel_rx.clone();
    let deadline_check = stop_deadline_rx.clone();
    let output =
        run_sandboxed_command_async(&verify_dir, &prog, &arg_refs, isolation, cancel_rx, stop_deadline_rx)
            .await?;
    ensure_verify_result_before_deadline(&cancel_check, &deadline_check)?;
    Ok(BundleVerificationResult {
        passed: output.status.success(),
        exit_code: output.status.code().unwrap_or(-1),
        result_commit,
        log_bytes: collect_output_logs(&output),
    })
}

/// Convenience wrapper for unscoped Git bundle verification (still enforces exact parent commit!).
pub fn verify_git_bundle_in_isolated_repo(
    baseline_repo: &Path,
    baseline_commit: &str,
    bundle_bytes: &[u8],
    test_cmd: &str,
    isolation: &PlatformIsolation,
) -> Result<BundleVerificationResult> {
    verify_git_bundle_in_isolated_repo_checked(
        baseline_repo,
        baseline_commit,
        bundle_bytes,
        test_cmd,
        &[],
        isolation,
    )
}

fn check_snapshot_paths_within_allowed(
    included: &[String],
    deleted: &[String],
    expected_allowed_paths: &[String],
) -> Option<String> {
    if expected_allowed_paths.is_empty() {
        return None;
    }
    let mut allowed_norm = BTreeSet::new();
    for raw in expected_allowed_paths {
        if let Ok(norm) = normalize_relative_path(raw) {
            allowed_norm.insert(norm);
        }
    }
    for path in included {
        if !allowed_norm.contains(path) {
            return Some(format!(
                "restricted snapshot contains out-of-scope path '{path}' outside frozen allowed_paths"
            ));
        }
    }
    for path in deleted {
        if !allowed_norm.contains(path) {
            return Some(format!(
                "restricted snapshot declares out-of-scope deleted_path '{path}' outside frozen allowed_paths"
            ));
        }
    }
    None
}

/// Independent Verifier workflow for `history_access == false` restricted snapshots (P0-4, P0-6, P1-11):
/// extracts verified `snapshot_bytes`, enforces `expected_allowed_paths` on BOTH `included_paths` and
/// `deleted_paths` BEFORE running `test_cmd`, and executes controlled `test_cmd` inside the verified OS sandbox.
pub fn verify_restricted_snapshot_in_isolated_dir_checked(
    snapshot_bytes: &[u8],
    test_cmd: &str,
    expected_allowed_paths: &[String],
    isolation: &PlatformIsolation,
) -> Result<BundleVerificationResult> {
    isolation.ensure_arbitrary_cli_allowed()?;
    let (prog, prog_args) = parse_controlled_verify_cmd(test_cmd)?;

    let tmp = tempfile::tempdir()?;
    let verify_dir = tmp.path().join("verify-snapshot");
    let extracted = extract_restricted_snapshot_full(snapshot_bytes, &verify_dir)?;
    let snap_digest = hex(&sha256(snapshot_bytes));
    if let Some(msg) = check_snapshot_paths_within_allowed(
        &extracted.included_paths,
        &extracted.deleted_paths,
        expected_allowed_paths,
    ) {
        return Ok(BundleVerificationResult {
            passed: false,
            exit_code: 1,
            result_commit: snap_digest,
            log_bytes: format!("verification rejected: {msg}\n").into_bytes(),
        });
    }

    let arg_refs: Vec<&str> = prog_args.iter().map(String::as_str).collect();
    let output = run_sandboxed_command(&verify_dir, &prog, &arg_refs, isolation)?;
    Ok(BundleVerificationResult {
        passed: output.status.success(),
        exit_code: output.status.code().unwrap_or(-1),
        result_commit: snap_digest,
        log_bytes: collect_output_logs(&output),
    })
}

/// Async cancellable version of [`verify_restricted_snapshot_in_isolated_dir_checked`] (P0-3, P0-4, P0-6).
pub async fn verify_restricted_snapshot_in_isolated_dir_async(
    snapshot_bytes: &[u8],
    test_cmd: &str,
    expected_allowed_paths: &[String],
    isolation: &PlatformIsolation,
    cancel_rx: watch::Receiver<bool>,
    stop_deadline_rx: watch::Receiver<Option<Instant>>,
) -> Result<BundleVerificationResult> {
    isolation.ensure_arbitrary_cli_allowed()?;
    let (prog, prog_args) = parse_controlled_verify_cmd(test_cmd)?;

    let tmp = tempfile::tempdir()?;
    let verify_dir = tmp.path().join("verify-snapshot");
    let extracted = extract_restricted_snapshot_full(snapshot_bytes, &verify_dir)?;
    let snap_digest = hex(&sha256(snapshot_bytes));
    if let Some(msg) = check_snapshot_paths_within_allowed(
        &extracted.included_paths,
        &extracted.deleted_paths,
        expected_allowed_paths,
    ) {
        return Ok(BundleVerificationResult {
            passed: false,
            exit_code: 1,
            result_commit: snap_digest,
            log_bytes: format!("verification rejected: {msg}\n").into_bytes(),
        });
    }

    let arg_refs: Vec<&str> = prog_args.iter().map(String::as_str).collect();
    let cancel_check = cancel_rx.clone();
    let deadline_check = stop_deadline_rx.clone();
    let output =
        run_sandboxed_command_async(&verify_dir, &prog, &arg_refs, isolation, cancel_rx, stop_deadline_rx)
            .await?;
    ensure_verify_result_before_deadline(&cancel_check, &deadline_check)?;
    Ok(BundleVerificationResult {
        passed: output.status.success(),
        exit_code: output.status.code().unwrap_or(-1),
        result_commit: snap_digest,
        log_bytes: collect_output_logs(&output),
    })
}

/// Async cancellable restricted snapshot verification executing strictly INSIDE a claimed,
/// empty workspace directory tagged with `verifier_workdir_nonce` (ADR-002 §1.6 #2, P0 #2).
#[allow(clippy::too_many_arguments)]
pub async fn verify_restricted_snapshot_in_workdir_async(
    snapshot_bytes: &[u8],
    test_cmd: &str,
    expected_allowed_paths: &[String],
    claimed_work_dir: &Path,
    isolation: &PlatformIsolation,
    cancel_rx: watch::Receiver<bool>,
    stop_deadline_rx: watch::Receiver<Option<Instant>>,
) -> Result<BundleVerificationResult> {
    isolation.ensure_arbitrary_cli_allowed()?;
    let (prog, prog_args) = parse_controlled_verify_cmd(test_cmd)?;
    let claimed = ensure_claimed_empty_workdir(claimed_work_dir)?;

    let extracted = extract_restricted_snapshot_full(snapshot_bytes, &claimed)?;
    let snap_digest = hex(&sha256(snapshot_bytes));
    if let Some(msg) = check_snapshot_paths_within_allowed(
        &extracted.included_paths,
        &extracted.deleted_paths,
        expected_allowed_paths,
    ) {
        return Ok(BundleVerificationResult {
            passed: false,
            exit_code: 1,
            result_commit: snap_digest,
            log_bytes: format!("verification rejected: {msg}\n").into_bytes(),
        });
    }

    let arg_refs: Vec<&str> = prog_args.iter().map(String::as_str).collect();
    let cancel_check = cancel_rx.clone();
    let deadline_check = stop_deadline_rx.clone();
    let output =
        run_sandboxed_command_async(&claimed, &prog, &arg_refs, isolation, cancel_rx, stop_deadline_rx)
            .await?;
    ensure_verify_result_before_deadline(&cancel_check, &deadline_check)?;
    Ok(BundleVerificationResult {
        passed: output.status.success(),
        exit_code: output.status.code().unwrap_or(-1),
        result_commit: snap_digest,
        log_bytes: collect_output_logs(&output),
    })
}

/// Convenience wrapper for unscoped restricted snapshot verification.
pub fn verify_restricted_snapshot_in_isolated_dir(
    snapshot_bytes: &[u8],
    test_cmd: &str,
    isolation: &PlatformIsolation,
) -> Result<BundleVerificationResult> {
    verify_restricted_snapshot_in_isolated_dir_checked(snapshot_bytes, test_cmd, &[], isolation)
}

/// Constructs a restricted snapshot strictly from an immutable Git `baseline_commit` inside an
/// isolated detached checkout — NEVER reads the mutable current working tree of `repo_dir` (P0-6)!
pub fn create_restricted_snapshot_from_git_commit(
    repo_dir: &Path,
    baseline_commit: &str,
    allowed_paths: &[String],
) -> Result<RestrictedSnapshotBundle> {
    let tmp = tempfile::tempdir()?;
    let iso_dir = tmp.path().join("baseline-checkout");
    let mut clone_cmd = git_safe(tmp.path());
    clone_cmd.args(["clone", "--no-hardlinks", "--local"]).arg(repo_dir).arg(&iso_dir);
    git_output_ok(clone_cmd, "isolated clone for restricted snapshot baseline")?;

    let mut co_cmd = git_safe(&iso_dir);
    co_cmd.args(["checkout", "--detach", baseline_commit]);
    git_output_ok(co_cmd, "checkout frozen baseline commit for restricted snapshot")?;

    create_restricted_snapshot(&iso_dir, allowed_paths)
}

/// Safe desktop CAS publisher for verified `HandoffKind::RestrictedSnapshot` artifacts (P0-3, P0-4, P1-9):
/// 1. Enforces **4-way frozen baseline equality**:
///    `frozen_baseline_commit == manifest_baseline_commit == expected_target_head == refs/heads/<target_branch>`
///    so a snapshot verified on commit `A` can NEVER be replayed onto a moved branch head `B`!
/// 2. Requires explicit non-empty `allowed_paths`, verifies `sha256(snapshot_bytes) == expected_snapshot_sha256`,
///    and checks BOTH `included_paths` AND `deleted_paths` against `allowed_paths`.
/// 3. Rebuilds a deterministic Git commit atop `expected_target_head` inside an isolated clone using
///    a fresh private `GIT_INDEX_FILE` touching ONLY `included_paths` (add/update) and explicit
///    `deleted_paths` (remove) — NEVER deleting `omitted_items` (such as dangling symlinks)!
/// 4. Fetches into a unique private `refs/wovra-staging/<random>` and executes ONE single atomic
///    `git update-ref --stdin` transaction (`verify` + `create`/`update`) — ZERO `git reset --hard`!
#[allow(clippy::too_many_arguments)]
pub fn safe_cas_publish_restricted_snapshot(
    target_repo: &Path,
    target_branch: &str,
    publish_branch: &str,
    expected_target_head: &str,
    frozen_baseline_commit: &str,
    manifest_baseline_commit: &str,
    expected_snapshot_sha256: &str,
    allowed_paths: &[String],
    commit_message: &str,
    snapshot_bytes: &[u8],
) -> Result<String> {
    // P0-1 & P0-3: Require explicit non-empty `allowed_paths` AND full immutable 40/64-char hex
    // commit OIDs (NEVER call `git rev-parse` on symbolic refs like `main`/`HEAD` during publish!),
    // then enforce 4-way exact equality against `refs/heads/<target_branch>`!
    if allowed_paths.is_empty() {
        return Err(RunnerError::CasConflict(
            "refusing to publish restricted snapshot without frozen non-empty allowed_paths".into(),
        ));
    }
    let frozen_full = require_immutable_git_oid(frozen_baseline_commit, "frozen_baseline_commit")?;
    let manifest_full = require_immutable_git_oid(manifest_baseline_commit, "manifest_baseline_commit")?;
    let expected_full = require_immutable_git_oid(expected_target_head, "expected_target_head")?;
    if frozen_full != manifest_full {
        return Err(RunnerError::CasConflict(format!(
            "restricted snapshot manifest baseline {manifest_full} does not match frozen task baseline {frozen_full}"
        )));
    }
    if frozen_full != expected_full {
        return Err(RunnerError::CasConflict(format!(
            "restricted snapshot was verified on frozen baseline {frozen_full}, refusing to replay onto different expected_target_head {expected_full}; re-verify on the new target head first"
        )));
    }
    let (target_ref, publish_ref) =
        validate_distinct_review_branch_name(target_repo, target_branch, publish_branch)?;

    let actual_snap_sha = hex(&sha256(snapshot_bytes));
    if actual_snap_sha != expected_snapshot_sha256.to_ascii_lowercase() {
        return Err(RunnerError::CasConflict(format!(
            "restricted snapshot sha256 {actual_snap_sha} does not match approved digest {expected_snapshot_sha256}"
        )));
    }
    let tmp = tempfile::tempdir()?;
    let snap_dir = tmp.path().join("snap-extract");
    let extracted = extract_restricted_snapshot_full(snapshot_bytes, &snap_dir)?;
    if let Some(msg) = check_snapshot_paths_within_allowed(
        &extracted.included_paths,
        &extracted.deleted_paths,
        allowed_paths,
    ) {
        return Err(RunnerError::CasConflict(msg));
    }

    // Acquire canonical per-ref exclusive publisher lock BEFORE any target-branch or HEAD ref
    // reads so all ref reads and the atomic update-ref transaction share literal lock ordering!
    let _lock = DurablePublisherLock::acquire(target_repo, &publish_ref)?;
    let target_ref_full = {
        let mut c = git_safe(target_repo);
        c.args(["rev-parse", "--verify", &format!("{target_ref}^{{commit}}")]);
        git_output_ok(c, "resolve target branch head")
            .map_err(|e| RunnerError::CasConflict(e.to_string()))?
            .to_ascii_lowercase()
    };
    if target_ref_full != expected_full {
        return Err(RunnerError::CasConflict(format!(
            "target branch {target_ref} is at {target_ref_full}, expected frozen baseline {expected_full}"
        )));
    }

    // P0-4: Touch ONLY declared `included_paths` (add/update) and `deleted_paths` (explicit delete)!
    // Any omitted item (e.g., dangling symlink in `omitted_items`) is NOT in `mutated_paths` and
    // stays 100% untouched from `expected_full` via `git read-tree`!
    let mut mutated_set: BTreeSet<String> = BTreeSet::new();
    for p in &extracted.included_paths {
        mutated_set.insert(p.clone());
    }
    for p in &extracted.deleted_paths {
        mutated_set.insert(p.clone());
    }
    let mutated_paths: Vec<String> = mutated_set.into_iter().collect();
    let included_list = extracted.included_paths.clone();
    let deleted_list = extracted.deleted_paths.clone();

    let handoff = create_git_bundle_from_worktree_scoped(
        target_repo,
        &expected_full,
        "restricted-merge",
        commit_message,
        Some(&mutated_paths),
        |iso_dir| {
            for norm in &included_list {
                let src = snap_dir.join(norm);
                let dst = iso_dir.join(norm);
                if let Some(parent) = dst.parent() {
                    fs::create_dir_all(parent)?;
                }
                match fs::remove_file(&dst) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
                let meta = fs::symlink_metadata(&src)?;
                if meta.file_type().is_symlink() {
                    #[cfg(unix)]
                    {
                        let target = fs::read_link(&src)?;
                        std::os::unix::fs::symlink(target, &dst)?;
                    }
                } else {
                    fs::copy(&src, &dst)?;
                    #[cfg(unix)]
                    {
                        fs::set_permissions(&dst, meta.permissions())?;
                    }
                }
            }
            // P0-2: Strictly check every explicit deletion result — NEVER swallow I/O errors!
            for norm in &deleted_list {
                let dst = iso_dir.join(norm);
                match fs::remove_file(&dst) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
            }
            Ok(())
        },
    )?;
    let _ = handoff.cleanup_after_verifier_ack();

    execute_atomic_cas_create_locked(
        target_repo,
        &target_ref,
        &publish_ref,
        publish_branch,
        &expected_full,
        &handoff.result_commit,
        &handoff.bundle_bytes,
    )
}

struct StagingRefGuard {
    repo: PathBuf,
    ref_name: String,
}

impl Drop for StagingRefGuard {
    fn drop(&mut self) {
        let _ = git_safe(&self.repo).args(["update-ref", "-d", &self.ref_name]).output();
    }
}

/// Pre-built candidate bundle produced by [`build_candidate_readonly`] prior to approval.
#[derive(Debug, Clone, Copy)]
pub struct CandidateBundle<'a> {
    pub candidate_sha: &'a str,
    pub bundle_bytes: &'a [u8],
    pub bundle_sha256: &'a str,
}

/// Validates branch names and syntax WITHOUT reading any Git refs (all ref/HEAD reads happen
/// strictly inside [`DurablePublisherLock`]!).
fn validate_distinct_review_branch_name(
    target_repo: &Path,
    target_branch: &str,
    publish_branch: &str,
) -> Result<(String, String)> {
    let target_ref = format!("refs/heads/{target_branch}");
    let publish_ref = format!("refs/heads/{publish_branch}");
    if publish_ref == target_ref {
        return Err(RunnerError::CasConflict(format!(
            "refusing to publish directly onto target branch {target_branch}; publish_ref MUST be a distinct refs/heads/wovra/<id> review branch"
        )));
    }
    if !publish_branch.starts_with("wovra/") || publish_branch.len() <= "wovra/".len() {
        return Err(RunnerError::CasConflict(format!(
            "publish_branch {publish_branch:?} must be under wovra/<distinct_id>"
        )));
    }
    let valid_ref = git_safe(target_repo)
        .args(["check-ref-format", "--branch", publish_branch])
        .output()?
        .status
        .success();
    if !valid_ref {
        return Err(RunnerError::CasConflict(format!("invalid publish_branch name {publish_branch:?}")));
    }
    Ok((target_ref, publish_ref))
}

fn ensure_publish_ref_not_checked_out_locked(
    target_repo: &Path,
    publish_branch: &str,
    publish_ref: &str,
) -> Result<()> {
    // Check whether `publish_ref` is currently checked out as HEAD: NEVER touch a checked-out branch!
    let head_sym = git_output_ok(
        {
            let mut c = git_safe(target_repo);
            c.args(["symbolic-ref", "-q", "HEAD"]);
            c
        },
        "read HEAD symbolic-ref",
    )
    .ok();
    if head_sym.as_deref() == Some(publish_ref) {
        return Err(RunnerError::CasConflict(format!(
            "refusing to overwrite checked-out branch {publish_branch}; publish to a dedicated review branch (e.g. wovra/m3-<task>) to protect user worktree"
        )));
    }
    Ok(())
}

fn execute_atomic_cas_create_locked(
    target_repo: &Path,
    target_ref: &str,
    publish_ref: &str,
    publish_branch: &str,
    expected_target_head: &str,
    expected_candidate_sha: &str,
    bundle_bytes: &[u8],
) -> Result<String> {
    ensure_publish_ref_not_checked_out_locked(target_repo, publish_branch, publish_ref)?;
    let tmp = tempfile::tempdir()?;
    let bundle_path = tmp.path().join("merge.bundle");
    fs::write(&bundle_path, bundle_bytes)?;

    let mut verify_cmd = git_safe(target_repo);
    verify_cmd.args(["bundle", "verify"]).arg(&bundle_path);
    git_output_ok(verify_cmd, "verify merge bundle")?;

    // P0-6: Fetch into a per-call private staging ref (NEVER shared FETCH_HEAD!).
    let rand_id = random_bytes(12).map(|b| hex(&b)).unwrap_or_else(|_| format!("{}", std::process::id()));
    let staging_ref = format!("refs/wovra-staging/{rand_id}");
    let _staging_guard = StagingRefGuard { repo: target_repo.to_path_buf(), ref_name: staging_ref.clone() };
    let fetch_spec = format!("HEAD:{staging_ref}");
    let mut fetch_cmd = git_safe(target_repo);
    fetch_cmd.args(["fetch", "--no-tags", "--quiet"]).arg(&bundle_path).arg(&fetch_spec);
    git_output_ok(fetch_cmd, "fetch merge bundle into private staging ref")?;

    let mut rev_cmd = git_safe(target_repo);
    rev_cmd.args(["rev-parse", &staging_ref]);
    let new_commit = git_output_ok(rev_cmd, "resolve private staging ref")?;

    // P0-3 & P0-6: Strictly verify fetched commit equals the approved candidate_sha!
    if new_commit != expected_candidate_sha {
        return Err(RunnerError::CasConflict(format!(
            "bundle commit {new_commit} does not match approved candidate_sha {expected_candidate_sha}"
        )));
    }

    // Verify fast-forward ancestry from expected_target_head -> new_commit.
    let is_anc = git_safe(target_repo)
        .args(["merge-base", "--is-ancestor", expected_target_head, &new_commit])
        .status()?
        .success();
    if !is_anc {
        return Err(RunnerError::CasConflict(format!(
            "bundle commit {new_commit} is not a descendant of expected head {expected_target_head}"
        )));
    }

    // P0-3 & P0-6: Single atomic `git update-ref --stdin` transaction permitting ONLY
    // `verify <target_ref> <expected_target_head>` + `create <publish_ref> <new_commit>`.
    // NEVER updates `target_ref` directly!
    let tx_script = format!(
        "start\nverify {target_ref} {expected_target_head}\ncreate {publish_ref} {new_commit}\nprepare\ncommit\n"
    );
    let mut child = git_safe(target_repo)
        .args(["update-ref", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(tx_script.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(RunnerError::CasConflict(format!(
            "atomic git update-ref transaction failed on {publish_ref}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }

    Ok(new_commit)
}

/// Strict ADR-002 §1.6 #3 pre-approved candidate CAS publisher:
/// - Accepts ONLY a frozen pre-built [`CandidateBundle`] and `expected_candidate_sha` (NEVER
///   rebuilds commits at publish time or substitutes its own freshly built SHA!).
/// - Rejects missing/mismatched `expected_candidate_sha`, bundle digest mismatch, or any
///   `publish_branch` that is not a distinct `wovra/<id>` review branch.
/// - Serializes the entire intent -> `git update-ref --stdin` (`verify` + `create` + `prepare` ->
///   `commit`) -> committed receipt flow under [`DurablePublisherLock`].
pub fn publish_preapproved_candidate_cas(
    target_repo: &Path,
    target_branch: &str,
    publish_branch: &str,
    expected_target_head: &str,
    expected_candidate_sha: &str,
    candidate_bundle: CandidateBundle<'_>,
    binding: PublishBinding<'_>,
) -> Result<DurablePublishReceipt> {
    binding.validate()?;
    let expected_target_head = require_immutable_git_oid(expected_target_head, "expected_target_head")?;
    let expected_candidate_sha = require_immutable_git_oid(expected_candidate_sha, "expected_candidate_sha")?;
    let bundle_candidate_sha =
        require_immutable_git_oid(candidate_bundle.candidate_sha, "candidate_bundle.candidate_sha")?;
    if bundle_candidate_sha != expected_candidate_sha {
        return Err(RunnerError::CasConflict(format!(
            "pre-built candidate_sha {bundle_candidate_sha} does not match approved expected_candidate_sha {expected_candidate_sha}"
        )));
    }
    let actual_bundle_sha = hex(&sha256(candidate_bundle.bundle_bytes));
    if actual_bundle_sha != candidate_bundle.bundle_sha256.to_ascii_lowercase() {
        return Err(RunnerError::CasConflict(format!(
            "candidate bundle sha256 {actual_bundle_sha} does not match approved digest {}",
            candidate_bundle.bundle_sha256
        )));
    }
    let (target_ref, publish_ref) =
        validate_distinct_review_branch_name(target_repo, target_branch, publish_branch)?;

    // Acquire canonical per-ref exclusive publisher lock BEFORE any HEAD/ref reads, intent writes,
    // or Git mutations!
    let lock = DurablePublisherLock::acquire(target_repo, &publish_ref)?;
    ensure_publish_ref_not_checked_out_locked(target_repo, publish_branch, &publish_ref)?;
    let mut receipt = DurablePublishReceipt {
        effect_id: binding.effect_id.to_owned(),
        send_gen: binding.send_gen,
        binding_digest: binding.binding_digest.to_owned(),
        publisher_device_id: binding.publisher_device_id.to_owned(),
        target_branch: target_branch.to_owned(),
        expected_target_sha: expected_target_head.clone(),
        publish_ref: publish_ref.clone(),
        candidate_sha: expected_candidate_sha.clone(),
        committed: false,
    };
    lock.write_receipt(&receipt)?;

    let committed_sha = execute_atomic_cas_create_locked(
        target_repo,
        &target_ref,
        &publish_ref,
        publish_branch,
        &expected_target_head,
        &expected_candidate_sha,
        candidate_bundle.bundle_bytes,
    )?;
    debug_assert_eq!(committed_sha, expected_candidate_sha);

    receipt.committed = true;
    lock.write_receipt(&receipt)?;
    Ok(receipt)
}

/// Safe desktop CAS branch publisher using ONE atomic `git update-ref --stdin` transaction (P0-3, P0-6):
/// - **NEVER runs `git reset --hard`** and **NEVER touches `FETCH_HEAD`, `target_branch`, or user's checked-out tree**!
/// - Hard-forbids `publish_branch == target_branch` and requires a distinct `wovra/<id>` review branch.
/// - Serializes the transaction under [`DurablePublisherLock`] so reconciliation cannot race `prepare -> commit`.
/// - Fetches bundle into a call-unique private ref `refs/wovra-staging/<random>` (cleaned on drop)
///   and verifies its commit SHA EXACTLY equals `expected_candidate_sha`!
/// - Runs ONE single atomic `git update-ref --stdin` transaction (`start` -> `verify` -> `create`
///   -> `prepare` -> `commit`).
pub fn safe_cas_publish_bundle(
    target_repo: &Path,
    target_branch: &str,
    publish_branch: &str,
    expected_target_head: &str,
    expected_candidate_sha: &str,
    bundle_bytes: &[u8],
) -> Result<String> {
    let expected_target_head = require_immutable_git_oid(expected_target_head, "expected_target_head")?;
    let expected_candidate_sha = require_immutable_git_oid(expected_candidate_sha, "expected_candidate_sha")?;
    let (target_ref, publish_ref) =
        validate_distinct_review_branch_name(target_repo, target_branch, publish_branch)?;
    let _lock = DurablePublisherLock::acquire(target_repo, &publish_ref)?;
    execute_atomic_cas_create_locked(
        target_repo,
        &target_ref,
        &publish_ref,
        publish_branch,
        &expected_target_head,
        &expected_candidate_sha,
        bundle_bytes,
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RestrictedSnapshotEntry {
    path: String,
    kind: String, // "file" | "symlink"
    executable: bool,
    content_b64: Option<String>,
    symlink_target: Option<String>,
    sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RestrictedSnapshotPayload {
    version: u32,
    entries: Vec<RestrictedSnapshotEntry>,
    /// Explicit paths that existed in the delivered restricted baseline and were genuinely
    /// deleted by the task (strictly separate from `omitted_items`!) (P0-4).
    #[serde(default)]
    deleted_paths: Vec<String>,
    omitted_items: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestrictedSnapshotBundle {
    pub bytes: Vec<u8>,
    pub sha256: String,
    pub included_paths: Vec<String>,
    pub deleted_paths: Vec<String>,
    pub omitted_items: Vec<String>,
}

/// Full extracted metadata of a verified restricted snapshot (P0-4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedRestrictedSnapshot {
    pub included_paths: Vec<String>,
    pub deleted_paths: Vec<String>,
    pub omitted_items: Vec<String>,
}

fn is_excluded_path(rel: &str) -> Option<&'static str> {
    let lower = rel.to_ascii_lowercase();
    for seg in lower.split('/') {
        if seg == ".git" {
            return Some("excluded:.git");
        }
        if seg == "target" {
            return Some("excluded:target");
        }
        if seg == "node_modules" {
            return Some("excluded:node_modules");
        }
        if seg == ".ds_store" {
            return Some("excluded:.DS_Store");
        }
        if seg == ".env" || seg.starts_with(".env.") {
            return Some("excluded:secret_env");
        }
        if seg.ends_with(".pem")
            || seg.ends_with(".key")
            || seg.ends_with(".p12")
            || seg == "id_rsa"
            || seg == "id_ed25519"
        {
            return Some("excluded:secret_key");
        }
    }
    None
}

fn normalize_relative_path(raw: &str) -> std::result::Result<String, &'static str> {
    let p = Path::new(raw);
    let mut parts = Vec::new();
    for comp in p.components() {
        match comp {
            Component::Normal(os) => {
                let s = os.to_str().ok_or("non_utf8_path")?;
                parts.push(s);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err("path_traversal_rejected");
            }
        }
    }
    if parts.is_empty() {
        return Err("empty_path");
    }
    Ok(parts.join("/"))
}

enum IntermediateCheck {
    Ok,
    Missing,
    Rejected(&'static str),
    IoError(std::io::Error),
}

/// Checks EVERY intermediate prefix component from `root_dir` down to `rel` for symlinks so an
/// intermediate directory symlink escaping `root_dir` can NEVER smuggle outside files (P0-2, P1-11).
/// Strictly distinguishes `io::ErrorKind::NotFound` (`Missing`) from `PermissionDenied` or other
/// I/O errors (`IoError`), which MUST abort snapshot packing instead of falsely marking deletions!
fn check_intermediate_components(root_dir: &Path, canonical_root: &Path, rel: &str) -> IntermediateCheck {
    let segs: Vec<&str> = rel.split('/').collect();
    let mut cur = root_dir.to_path_buf();
    // Inspect all parent components strictly before the leaf.
    for seg in &segs[..segs.len().saturating_sub(1)] {
        cur.push(seg);
        let meta = match fs::symlink_metadata(&cur) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return IntermediateCheck::Missing;
            }
            Err(e) => return IntermediateCheck::IoError(e),
        };
        if meta.file_type().is_symlink() {
            let resolved = match fs::canonicalize(&cur) {
                Ok(p) => p,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return IntermediateCheck::Rejected("dangling_intermediate_symlink");
                }
                Err(e) => return IntermediateCheck::IoError(e),
            };
            if !resolved.starts_with(canonical_root) {
                return IntermediateCheck::Rejected("escaping_intermediate_symlink_rejected");
            }
            return IntermediateCheck::Rejected("intermediate_symlink_rejected");
        }
    }
    IntermediateCheck::Ok
}

/// Packs ONLY `allowed_paths` under `root_dir` into a deterministic restricted snapshot (P0-4, P1-11).
/// Missing paths are recorded as `omitted_items` (NOT deletions); use
/// [`create_restricted_snapshot_with_baseline`] to explicitly record task deletions of delivered
/// baseline entries without ever conflating them with omitted items (like dangling symlinks)!
pub fn create_restricted_snapshot(
    root_dir: &Path,
    allowed_paths: &[String],
) -> Result<RestrictedSnapshotBundle> {
    create_restricted_snapshot_with_baseline(root_dir, allowed_paths, None)
}

/// Packs ONLY `allowed_paths` under `root_dir` into a deterministic restricted snapshot, recording
/// explicit `deleted_paths` ONLY for paths in `baseline_delivered_paths` that were genuinely deleted
/// by the task (strictly separate from `omitted_items` such as dangling symlinks or unreadable items) (P0-4):
/// - Excludes `.env`, private keys, `.git`, `target`, `node_modules` (recording in `omitted_items`).
/// - Checks EVERY intermediate path component + leaf for escaping symlinks.
/// - Preserves Unix executable permission bit (`0o755` vs `0o644`).
/// - Rejects case-insensitive path collisions (`Foo.rs` vs `foo.rs`).
pub fn create_restricted_snapshot_with_baseline(
    root_dir: &Path,
    allowed_paths: &[String],
    baseline_delivered_paths: Option<&BTreeSet<String>>,
) -> Result<RestrictedSnapshotBundle> {
    let canonical_root = fs::canonicalize(root_dir)?;
    let mut entries = Vec::new();
    let mut included_paths = Vec::new();
    let mut deleted_paths = Vec::new();
    let mut omitted_items = Vec::new();
    let mut lower_seen: BTreeMap<String, String> = BTreeMap::new();
    let mut sorted_allowed: BTreeSet<String> = BTreeSet::new();

    for raw in allowed_paths {
        match normalize_relative_path(raw) {
            Ok(norm) => {
                sorted_allowed.insert(norm);
            }
            Err(why) => {
                omitted_items.push(format!("{raw} ({why})"));
            }
        }
    }

    for rel in sorted_allowed {
        if let Some(why) = is_excluded_path(&rel) {
            omitted_items.push(format!("{rel} ({why})"));
            continue;
        }
        let lower_key = rel.to_ascii_lowercase();
        if let Some(existing) = lower_seen.get(&lower_key) {
            return Err(RunnerError::Snapshot(format!(
                "case-insensitive path collision between '{existing}' and '{rel}'"
            )));
        }

        // P0-2 & P1-11: Reject ANY escaping/intermediate symlink; ONLY genuine `ErrorKind::NotFound`
        // may be recorded in `deleted_paths`! PermissionDenied / other I/O errors MUST abort packing!
        match check_intermediate_components(root_dir, &canonical_root, &rel) {
            IntermediateCheck::Ok => {}
            IntermediateCheck::Missing => {
                if baseline_delivered_paths.is_some_and(|b| b.contains(&rel)) {
                    lower_seen.insert(lower_key, rel.clone());
                    deleted_paths.push(rel);
                } else {
                    omitted_items.push(format!("{rel} (missing)"));
                }
                continue;
            }
            IntermediateCheck::Rejected(why) => {
                omitted_items.push(format!("{rel} ({why})"));
                continue;
            }
            IntermediateCheck::IoError(e) => {
                return Err(RunnerError::Io(e));
            }
        }

        let full_path = root_dir.join(&rel);
        let meta = match fs::symlink_metadata(&full_path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if baseline_delivered_paths.is_some_and(|b| b.contains(&rel)) {
                    lower_seen.insert(lower_key, rel.clone());
                    deleted_paths.push(rel);
                } else {
                    omitted_items.push(format!("{rel} (missing)"));
                }
                continue;
            }
            Err(e) => {
                return Err(RunnerError::Io(e));
            }
        };

        if meta.file_type().is_symlink() {
            let target = fs::read_link(&full_path)?;
            if target.is_absolute() {
                omitted_items.push(format!("{rel} (absolute_symlink_rejected)"));
                continue;
            }
            let resolved = match fs::canonicalize(&full_path) {
                Ok(p) => p,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    omitted_items.push(format!("{rel} (dangling_symlink_rejected)"));
                    continue;
                }
                Err(e) => return Err(RunnerError::Io(e)),
            };
            if !resolved.starts_with(&canonical_root) {
                omitted_items.push(format!("{rel} (escaping_symlink_rejected)"));
                continue;
            }
            if let Ok(rel_resolved) = resolved.strip_prefix(&canonical_root)
                && let Some(rel_s) = rel_resolved.to_str()
                && is_excluded_path(rel_s).is_some()
            {
                omitted_items.push(format!("{rel} (symlink_to_excluded_target_rejected)"));
                continue;
            }
            let target_str = target.to_string_lossy().into_owned();
            let digest = hex(&sha256(target_str.as_bytes()));
            lower_seen.insert(lower_key, rel.clone());
            included_paths.push(rel.clone());
            entries.push(RestrictedSnapshotEntry {
                path: rel,
                kind: "symlink".into(),
                executable: false,
                content_b64: None,
                symlink_target: Some(target_str),
                sha256: digest,
            });
        } else if meta.is_file() {
            // Double-check resolved canonical path stays inside `canonical_root`.
            let resolved = fs::canonicalize(&full_path)?;
            if !resolved.starts_with(&canonical_root) {
                omitted_items.push(format!("{rel} (resolved_path_escape_rejected)"));
                continue;
            }
            let bytes = fs::read(&full_path)?;
            #[cfg(unix)]
            let executable = {
                use std::os::unix::fs::PermissionsExt;
                (meta.permissions().mode() & 0o111) != 0
            };
            #[cfg(not(unix))]
            let executable = false;
            let digest = hex(&sha256(&bytes));
            lower_seen.insert(lower_key, rel.clone());
            included_paths.push(rel.clone());
            entries.push(RestrictedSnapshotEntry {
                path: rel,
                kind: "file".into(),
                executable,
                content_b64: Some(B64.encode(&bytes)),
                symlink_target: None,
                sha256: digest,
            });
        } else {
            omitted_items.push(format!("{rel} (unsupported_file_type)"));
        }
    }

    let payload = RestrictedSnapshotPayload {
        version: 1,
        entries,
        deleted_paths: deleted_paths.clone(),
        omitted_items: omitted_items.clone(),
    };
    let bytes = serde_json::to_vec(&payload)?;
    let digest = hex(&sha256(&bytes));
    Ok(RestrictedSnapshotBundle { bytes, sha256: digest, included_paths, deleted_paths, omitted_items })
}

/// Extracts a verified restricted snapshot into `dest_dir`, returning included paths.
pub fn extract_restricted_snapshot(snapshot_bytes: &[u8], dest_dir: &Path) -> Result<Vec<String>> {
    Ok(extract_restricted_snapshot_full(snapshot_bytes, dest_dir)?.included_paths)
}

enum SnapshotContent {
    File { data: Vec<u8>, executable: bool },
    Symlink { target: String },
}

struct SnapshotFile {
    path: String,
    content: SnapshotContent,
}

/// A restricted snapshot whose paths and digests have been checked.
struct DecodedSnapshot {
    files: Vec<SnapshotFile>,
    deleted_paths: Vec<String>,
    omitted_items: Vec<String>,
}

/// Validates every entry path, digest (for BOTH files AND symlink targets!), `deleted_paths`,
/// symlink containment and case collision (P0-4, P1-11).
fn decode_restricted_snapshot(snapshot_bytes: &[u8]) -> Result<DecodedSnapshot> {
    let payload: RestrictedSnapshotPayload = serde_json::from_slice(snapshot_bytes)?;
    if payload.version != 1 {
        return Err(RunnerError::Snapshot(format!(
            "unsupported restricted snapshot version {}",
            payload.version
        )));
    }
    let mut lower_seen = BTreeSet::new();
    let mut files = Vec::new();
    for entry in payload.entries {
        let rel = normalize_relative_path(&entry.path)
            .map_err(|e| RunnerError::Snapshot(format!("unsafe path {}: {e}", entry.path)))?;
        if is_excluded_path(&rel).is_some() {
            return Err(RunnerError::Snapshot(format!("snapshot contains excluded path {rel}")));
        }
        let lower = rel.to_ascii_lowercase();
        if !lower_seen.insert(lower) {
            return Err(RunnerError::Snapshot(format!("case-insensitive path collision on extract: {rel}")));
        }
        let content = match entry.kind.as_str() {
            "file" => {
                let raw_b64 = entry
                    .content_b64
                    .ok_or_else(|| RunnerError::Snapshot(format!("missing content for {rel}")))?;
                let data = B64
                    .decode(raw_b64)
                    .map_err(|e| RunnerError::Snapshot(format!("bad base64 for {rel}: {e}")))?;
                let actual = hex(&sha256(&data));
                if actual != entry.sha256 {
                    return Err(RunnerError::Snapshot(format!("sha256 mismatch extracting {rel}")));
                }
                SnapshotContent::File { data, executable: entry.executable }
            }
            "symlink" => {
                let link_target = entry
                    .symlink_target
                    .ok_or_else(|| RunnerError::Snapshot(format!("missing symlink target for {rel}")))?;
                // P1-11: Verify symlink target digest!
                let actual = hex(&sha256(link_target.as_bytes()));
                if actual != entry.sha256 {
                    return Err(RunnerError::Snapshot(format!("symlink target sha256 mismatch for {rel}")));
                }
                if Path::new(&link_target).is_absolute() || link_target.split('/').any(|s| s == "..") {
                    return Err(RunnerError::Snapshot(format!(
                        "unsafe symlink target {link_target:?} for {rel}"
                    )));
                }
                SnapshotContent::Symlink { target: link_target }
            }
            other => {
                return Err(RunnerError::Snapshot(format!("unsupported snapshot entry kind {other:?}")));
            }
        };
        files.push(SnapshotFile { path: rel, content });
    }
    let mut deleted_paths = Vec::new();
    for raw_del in payload.deleted_paths {
        let rel = normalize_relative_path(&raw_del)
            .map_err(|e| RunnerError::Snapshot(format!("unsafe deleted_path {raw_del}: {e}")))?;
        if is_excluded_path(&rel).is_some() {
            return Err(RunnerError::Snapshot(format!(
                "snapshot deleted_paths contains excluded path {rel}"
            )));
        }
        let lower = rel.to_ascii_lowercase();
        if !lower_seen.insert(lower) {
            return Err(RunnerError::Snapshot(format!(
                "snapshot deleted_path collides with included or duplicate path: {rel}"
            )));
        }
        deleted_paths.push(rel);
    }
    Ok(DecodedSnapshot { files, deleted_paths, omitted_items: payload.omitted_items })
}

/// Extracts a verified restricted snapshot into `dest_dir`. Nothing is written unless all of it
/// is valid; symlinks fail where the platform does not support them (P0-4, P1-11).
pub fn extract_restricted_snapshot_full(
    snapshot_bytes: &[u8],
    dest_dir: &Path,
) -> Result<ExtractedRestrictedSnapshot> {
    let snapshot = decode_restricted_snapshot(snapshot_bytes)?;
    fs::create_dir_all(dest_dir)?;
    let mut extracted = Vec::new();
    for SnapshotFile { path: rel, content } in snapshot.files {
        let target_path = dest_dir.join(&rel);
        if let Some(parent) = target_path.parent() {
            fs::create_dir_all(parent)?;
        }
        match content {
            #[cfg_attr(not(unix), allow(unused_variables))]
            SnapshotContent::File { data, executable } => {
                fs::write(&target_path, &data)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = if executable { 0o755 } else { 0o644 };
                    fs::set_permissions(&target_path, fs::Permissions::from_mode(mode))?;
                }
            }
            #[cfg(unix)]
            SnapshotContent::Symlink { target } => std::os::unix::fs::symlink(&target, &target_path)?,
            #[cfg(not(unix))]
            SnapshotContent::Symlink { .. } => {
                return Err(RunnerError::Snapshot(format!(
                    "symlinks are unsupported on this platform; refusing to silently skip {rel}"
                )));
            }
        }
        extracted.push(rel);
    }
    Ok(ExtractedRestrictedSnapshot {
        included_paths: extracted,
        deleted_paths: snapshot.deleted_paths,
        omitted_items: snapshot.omitted_items,
    })
}

fn resume_offset_for_incomplete(received_through: usize, total_len: usize) -> usize {
    if total_len == 0 {
        0
    } else if received_through >= total_len {
        // P1-2: Home reported `complete == false` even though staged bytes reached EOF
        // (e.g., previous commit/publish failed). Never skip PUTs — rewind to the final
        // chunk start so Home explicitly re-runs commit + registration!
        ((total_len - 1) / wovra_net::OBJECT_CHUNK_BYTES) * wovra_net::OBJECT_CHUNK_BYTES
    } else {
        received_through
    }
}

/// Uploads artifact bytes (Git bundle, restricted snapshot, or verification log) to Home's
/// 1 MiB resumable chunked mTLS HTTPS object store, querying Home's exact server-confirmed
/// offset before resuming so interrupted transfers never restart from byte 0 (P1-10).
pub async fn upload_artifact_bytes(identity: &PairedIdentity, session: &str, bytes: &[u8]) -> Result<String> {
    let digest = hex(&sha256(bytes));
    let start_offset = match query_upload_status_mtls(identity, &digest, session).await {
        Ok(st) if st.complete => return Ok(digest),
        Ok(st) => resume_offset_for_incomplete(st.received_through, bytes.len()),
        _ => 0,
    };
    let uploaded = upload_object_chunked_from(identity, bytes, Some(session), start_offset).await?;
    Ok(uploaded)
}

pub(crate) async fn wait_or_cancel<T, Fut>(
    fut: Fut,
    cancel_rx: &watch::Receiver<bool>,
    stop_deadline_rx: &watch::Receiver<Option<Instant>>,
    msg: &str,
) -> Result<T>
where
    Fut: std::future::Future<Output = T>,
{
    if *cancel_rx.borrow() {
        return Err(RunnerError::Cancelled(msg.to_owned()));
    }
    if let Some(dl) = *stop_deadline_rx.borrow()
        && Instant::now() >= dl
    {
        return Err(RunnerError::Cancelled(msg.to_owned()));
    }
    let mut c_rx = cancel_rx.clone();
    let mut d_rx = stop_deadline_rx.clone();
    tokio::pin!(fut);
    loop {
        let maybe_dl = *d_rx.borrow();
        let sleep_dl = async move {
            match maybe_dl {
                Some(dl) => tokio::time::sleep_until(tokio::time::Instant::from_std(dl)).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            biased;
            res = &mut fut => return Ok(res),
            changed = c_rx.changed() => {
                if changed.is_err() || *c_rx.borrow() {
                    return Err(RunnerError::Cancelled(msg.to_owned()));
                }
            }
            _ = sleep_dl => {
                return Err(RunnerError::Cancelled(msg.to_owned()));
            }
            dl_changed = d_rx.changed() => {
                if dl_changed.is_err() {
                    std::future::pending::<()>().await;
                }
            }
        }
    }
}

/// Persists `bytes` into `pending_dir` BEFORE starting a 1 MiB chunked upload, then retries
/// transient mid-upload network drops with exponential backoff while querying Home's
/// `GET /v1/objects/<sha256>/upload-status` and supervising `cancel_rx`, `stop_deadline_rx`, AND
/// the live [`FreezeGate`] across BOTH offset probes AND EVERY 1 MiB chunk PUT (P0-3, P1-10,
/// Round-2 P1 #6 — NEVER creates a fresh disconnected default gate!).
#[allow(clippy::too_many_arguments)]
pub async fn upload_artifact_with_resume_retry(
    identity: &PairedIdentity,
    session: &str,
    bytes: &[u8],
    pending_dir: &Path,
    label: &str,
    cancel_rx: &watch::Receiver<bool>,
    stop_deadline_rx: &watch::Receiver<Option<Instant>>,
    freeze: &FreezeGate,
) -> Result<String> {
    upload_artifact_with_resume_retry_with_freeze(
        identity,
        session,
        bytes,
        pending_dir,
        label,
        cancel_rx,
        stop_deadline_rx,
        freeze,
    )
    .await
}

/// [`upload_artifact_with_resume_retry`] wired directly to a [`FreezeGate`] (ADR-002 §3.1, P1 #8):
/// closing the clock-jump gate IMMEDIATELY cancels any in-flight status probe or 1 MiB chunk PUT,
/// preserves the `.pending` file on disk, and resumes from the server-confirmed offset only after
/// full-lease revalidation releases `freeze` (or aborts if `cancel_rx` / `stop_deadline_rx` fires).
#[allow(clippy::too_many_arguments)]
pub async fn upload_artifact_with_resume_retry_with_freeze(
    identity: &PairedIdentity,
    session: &str,
    bytes: &[u8],
    pending_dir: &Path,
    label: &str,
    cancel_rx: &watch::Receiver<bool>,
    stop_deadline_rx: &watch::Receiver<Option<Instant>>,
    freeze: &FreezeGate,
) -> Result<String> {
    fs::create_dir_all(pending_dir)?;
    let digest = hex(&sha256(bytes));
    let pending_path = pending_dir.join(format!("{}-{}.pending", sanitize_ref_slug(label), digest));
    let tmp_path = pending_path.with_extension("pending.tmp");
    fs::write(&tmp_path, bytes)?;
    fs::rename(&tmp_path, &pending_path)?;

    let mut backoff_ms = 80u64;
    loop {
        if freeze.is_frozen() {
            wait_or_cancel(
                freeze.wait_released(),
                cancel_rx,
                stop_deadline_rx,
                "upload halted while frozen and aborted by cancel/stop-line (pending artifact preserved on disk)",
            )
            .await?;
        }

        // Derive a per-attempt cancel watch that trips immediately on EITHER cancel_rx OR freeze!
        let (eff_cancel_tx, eff_cancel_rx) = watch::channel(*cancel_rx.borrow() || freeze.is_frozen());
        let mut c_watch = cancel_rx.clone();
        let mut f_watch = freeze.subscribe();
        let bridge = tokio::spawn(async move {
            loop {
                if *c_watch.borrow() || *f_watch.borrow() {
                    let _ = eff_cancel_tx.send(true);
                    break;
                }
                tokio::select! {
                    r = c_watch.changed() => {
                        if r.is_err() || *c_watch.borrow() {
                            let _ = eff_cancel_tx.send(true);
                            break;
                        }
                    }
                    r = f_watch.changed() => {
                        if r.is_err() || *f_watch.borrow() {
                            let _ = eff_cancel_tx.send(true);
                            break;
                        }
                    }
                }
            }
        });

        let status_res = wait_or_cancel(
            query_upload_status_mtls(identity, &digest, session),
            &eff_cancel_rx,
            stop_deadline_rx,
            "upload status probe aborted by cancel/freeze/stop-line (pending artifact preserved on disk)",
        )
        .await;

        let status_res = match status_res {
            Ok(r) => r,
            Err(RunnerError::Cancelled(_))
                if freeze.is_frozen()
                    && !*cancel_rx.borrow()
                    && !stop_deadline_rx.borrow().is_some_and(|dl| Instant::now() >= dl) =>
            {
                bridge.abort();
                continue;
            }
            Err(e) => {
                bridge.abort();
                return Err(e);
            }
        };

        let start_offset = match status_res {
            Ok(st) if st.complete => {
                bridge.abort();
                let _ = fs::remove_file(&pending_path);
                return Ok(digest);
            }
            Ok(st) => resume_offset_for_incomplete(st.received_through, bytes.len()),
            Err(NetError::Network(_) | NetError::Io(_)) => {
                let wait_res = wait_or_cancel(
                    tokio::time::sleep(Duration::from_millis(backoff_ms)),
                    &eff_cancel_rx,
                    stop_deadline_rx,
                    "upload retry backoff aborted by cancel/stop-line",
                )
                .await;
                bridge.abort();
                if let Err(RunnerError::Cancelled(_)) = wait_res
                    && freeze.is_frozen()
                    && !*cancel_rx.borrow()
                    && !stop_deadline_rx.borrow().is_some_and(|dl| Instant::now() >= dl)
                {
                    continue;
                }
                wait_res?;
                backoff_ms = (backoff_ms * 2).min(500);
                continue;
            }
            Err(e) => {
                bridge.abort();
                return Err(RunnerError::Net(e));
            }
        };

        let upload_res = upload_object_chunked_from_cancellable(
            identity,
            bytes,
            Some(session),
            start_offset,
            &eff_cancel_rx,
            stop_deadline_rx,
        )
        .await;
        bridge.abort();

        match upload_res {
            Ok(uploaded) => {
                let _ = fs::remove_file(&pending_path);
                return Ok(uploaded);
            }
            Err(NetError::Invalid(m))
                if (m.contains("cancelled") || m.contains("stop-line"))
                    && freeze.is_frozen()
                    && !*cancel_rx.borrow()
                    && !stop_deadline_rx.borrow().is_some_and(|dl| Instant::now() >= dl) =>
            {
                continue;
            }
            Err(NetError::Network(_) | NetError::Io(_)) => {
                let wait_res = wait_or_cancel(
                    tokio::time::sleep(Duration::from_millis(backoff_ms)),
                    cancel_rx,
                    stop_deadline_rx,
                    "upload chunk retry aborted by cancel/stop-line",
                )
                .await;
                wait_res?;
                backoff_ms = (backoff_ms * 2).min(500);
                continue;
            }
            Err(NetError::Invalid(m)) if m.contains("cancelled") || m.contains("stop-line") => {
                return Err(RunnerError::Cancelled(m));
            }
            Err(e) => return Err(RunnerError::Net(e)),
        }
    }
}

/// Downloads artifact bytes from Home's 1 MiB resumable chunked mTLS HTTPS object store
/// with `HEAD` verification, per-chunk SHA-256, and full SHA-256 verification.
pub async fn download_artifact_bytes(
    identity: &PairedIdentity,
    session: &str,
    digest: &str,
    staging_dir: &Path,
) -> Result<Vec<u8>> {
    let fetched = fetch_object_chunked_with_meta(identity, digest, Some(session), Some(staging_dir)).await?;
    Ok(fetched.bytes)
}

/// Downloads artifact bytes retrying transient network/HTTP-503 errors up to `max_attempts` times
/// so verifier transfer glitches don't fail immediately (P1-8).
pub async fn download_artifact_with_retry(
    identity: &PairedIdentity,
    session: &str,
    digest: &str,
    staging_dir: &Path,
    max_attempts: usize,
) -> Result<Vec<u8>> {
    let attempts = max_attempts.max(1);
    let mut backoff_ms = 60u64;
    for attempt in 1..=attempts {
        match download_artifact_bytes(identity, session, digest, staging_dir).await {
            Ok(bytes) => return Ok(bytes),
            Err(RunnerError::Net(NetError::Network(_) | NetError::Io(_))) if attempt < attempts => {
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                backoff_ms = (backoff_ms * 2).min(400);
            }
            Err(e) => return Err(e),
        }
    }
    Err(RunnerError::Net(NetError::Network("artifact download retries exhausted".into())))
}
