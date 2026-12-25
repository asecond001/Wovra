//! Isolated Git worker clones and single-integrator merge/discard/semantic-conflict
//! verification (ADR §5.5 & §6.4).
//!
//! Invariants:
//! - Workers execute in isolated clones, never touching the user's working tree or HEAD.
//! - Each worker's committed diff is verified against its `WorkspaceGuard` allowlist.
//! - The single integrator merges candidates onto a temporary branch from `base_commit`,
//!   runs `combo_test_cmd` to catch cross-worker semantic conflicts, and only advances
//!   the target branch after CAS check (`HEAD == base_commit`) + explicit approval.

use crate::{
    codex::run_worktree_command,
    error::{M1Error, Result},
    sandbox::WorkspaceGuard,
};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerCommit {
    pub node_id: String,
    pub worktree_path: String,
    pub commit_sha: String,
    pub changed_files: Vec<String>,
    pub diff: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IntegrationOutcome {
    Merged {
        new_head: String,
        merged_nodes: Vec<String>,
        combined_diff: String,
        test_output: String,
    },
    VerifiedCandidate {
        candidate_commit: String,
        merged_nodes: Vec<String>,
        combined_diff: String,
        test_output: String,
    },
    TextConflict {
        node_id: String,
        conflicting_files: Vec<String>,
        message: String,
    },
    SemanticConflict {
        command: String,
        exit_code: i32,
        output: String,
        combined_diff: String,
    },
    BaseMoved {
        expected: String,
        actual: String,
    },
    NothingToMerge,
}

fn git(cwd: &Path, args: &[&str]) -> Result<String> {
    let out = Command::new("git")
        .args(args)
        .current_dir(cwd)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .map_err(|e| M1Error::Git(format!("failed to spawn git {args:?}: {e}")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        return Err(M1Error::Git(format!(
            "git {} failed (exit {:?}): {}{}",
            args.join(" "),
            out.status.code(),
            stderr.trim(),
            if stdout.trim().is_empty() {
                String::new()
            } else {
                format!(" | {}", stdout.trim())
            }
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

pub fn head_commit(repo: &Path) -> Result<String> {
    Ok(git(repo, &["rev-parse", "HEAD"])?.trim().to_owned())
}

pub fn current_branch(repo: &Path) -> Result<String> {
    Ok(git(repo, &["rev-parse", "--abbrev-ref", "HEAD"])?.trim().to_owned())
}

/// Creates a completely isolated clone at `dest_dir` checked out at `base_commit`.
pub fn create_isolated_clone(
    source_repo: &Path,
    base_commit: &str,
    dest_dir: &Path,
) -> Result<PathBuf> {
    if dest_dir.exists() {
        fs::remove_dir_all(dest_dir)?;
    }
    if let Some(parent) = dest_dir.parent() {
        fs::create_dir_all(parent)?;
    }
    let src = source_repo.display().to_string();
    let dst = dest_dir.display().to_string();
    let out = Command::new("git")
        .args(["clone", "--no-hardlinks", "--quiet", &src, &dst])
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .map_err(|e| M1Error::Git(format!("git clone failed: {e}")))?;
    if !out.status.success() {
        return Err(M1Error::Git(format!(
            "git clone {} -> {} failed: {}",
            src,
            dst,
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    git(dest_dir, &["checkout", "--quiet", "--detach", base_commit])?;
    git(dest_dir, &["config", "user.name", "Wovra Worker"])?;
    git(dest_dir, &["config", "user.email", "worker@wovra.local"])?;
    Ok(dest_dir.to_path_buf())
}

/// Validates modified files against `guard`, commits inside the isolated clone,
/// and returns the commit SHA + unified diff.
pub fn commit_worker_changes(
    worktree: &Path,
    guard: &WorkspaceGuard,
    node_id: &str,
    summary: &str,
) -> Result<Option<WorkerCommit>> {
    git(worktree, &["add", "-A"])?;
    let status = git(worktree, &["status", "--porcelain"])?;
    if status.trim().is_empty() {
        return Ok(None);
    }

    let names_raw = git(worktree, &["diff", "--cached", "--name-only"])?;
    let changed_files: Vec<String> =
        names_raw.lines().map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned).collect();

    // Post-execution sandbox audit: verify every touched file respects allowed_paths!
    for f in &changed_files {
        guard.resolve_write(f)?;
    }

    let diff = git(worktree, &["diff", "--cached"])?;
    let msg = format!("wovra({node_id}): {summary}");
    git(worktree, &["commit", "--quiet", "-m", &msg])?;
    let sha = head_commit(worktree)?;

    Ok(Some(WorkerCommit {
        node_id: node_id.to_owned(),
        worktree_path: worktree.display().to_string(),
        commit_sha: sha,
        changed_files,
        diff,
    }))
}

/// Single Integrator: cherry-picks worker candidates sequentially onto an isolated
/// integration clone at `base_commit`, detects textual conflicts, runs `combo_test_cmd`
/// to detect cross-worker semantic conflicts, and optionally advances `target_branch`
/// only after CAS verification (`HEAD == base_commit`).
pub fn integrate_candidates(
    source_repo: &Path,
    integration_dir: &Path,
    base_commit: &str,
    target_branch: &str,
    candidates: &[WorkerCommit],
    combo_test_cmd: Option<&str>,
    approve_merge: bool,
) -> Result<IntegrationOutcome> {
    if candidates.is_empty() {
        return Ok(IntegrationOutcome::NothingToMerge);
    }

    create_isolated_clone(source_repo, base_commit, integration_dir)?;
    git(integration_dir, &["checkout", "--quiet", "-b", "wovra-integrate"])?;

    let mut merged_nodes = Vec::new();
    for cand in candidates {
        git(integration_dir, &["fetch", "--quiet", &cand.worktree_path, &cand.commit_sha])?;
        let cp = Command::new("git")
            .args(["cherry-pick", "--no-edit", "FETCH_HEAD"])
            .current_dir(integration_dir)
            .env("GIT_TERMINAL_PROMPT", "0")
            .output()
            .map_err(|e| M1Error::Git(format!("git cherry-pick spawn failed: {e}")))?;

        if !cp.status.success() {
            let conflict_files = git(integration_dir, &["diff", "--name-only", "--diff-filter=U"])
                .unwrap_or_default()
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            let _ = git(integration_dir, &["cherry-pick", "--abort"]);
            return Ok(IntegrationOutcome::TextConflict {
                node_id: cand.node_id.clone(),
                conflicting_files: conflict_files,
                message: String::from_utf8_lossy(&cp.stderr).trim().to_owned(),
            });
        }
        merged_nodes.push(cand.node_id.clone());
    }

    let combined_diff = git(integration_dir, &["diff", base_commit, "HEAD"])?;

    let mut test_output = String::new();
    if let Some(cmd) = combo_test_cmd.map(str::trim).filter(|c| !c.is_empty()) {
        let res = run_worktree_command(integration_dir, cmd)?;
        test_output = format!("{}{}", res.stdout, res.stderr);
        if res.exit_code != 0 {
            return Ok(IntegrationOutcome::SemanticConflict {
                command: cmd.to_owned(),
                exit_code: res.exit_code,
                output: test_output,
                combined_diff,
            });
        }
    }

    let candidate_commit = head_commit(integration_dir)?;
    if !approve_merge {
        return Ok(IntegrationOutcome::VerifiedCandidate {
            candidate_commit,
            merged_nodes,
            combined_diff,
            test_output,
        });
    }

    // Compare-And-Swap guard: target branch must still be at `base_commit`.
    let current_head = head_commit(source_repo)?;
    if current_head != base_commit {
        return Ok(IntegrationOutcome::BaseMoved {
            expected: base_commit.to_owned(),
            actual: current_head,
        });
    }

    let integ_path = integration_dir.display().to_string();
    git(source_repo, &["fetch", "--quiet", &integ_path, "wovra-integrate"])?;
    git(source_repo, &["checkout", "--quiet", target_branch])?;
    git(source_repo, &["merge", "--ff-only", "--quiet", "FETCH_HEAD"])?;
    let new_head = head_commit(source_repo)?;

    Ok(IntegrationOutcome::Merged {
        new_head,
        merged_nodes,
        combined_diff,
        test_output,
    })
}
