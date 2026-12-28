//! The `BuildCandidate` job (ADR-002 §1.5 #3): turns results into the one complete commit that
//! is then tested, shown, approved and published. It runs before anybody approved anything, so
//! it must not change the target repository.

use super::{SnapshotContent, SnapshotFile};
use super::{
    baseline::{ComposeOutcome, MultiMergeBasePolicy, merge_parents},
    check_snapshot_paths_within_allowed, decode_restricted_snapshot, is_excluded_path,
    normalize_relative_path,
    plumbing::{
        BundleImportOutcome, ScratchRepo, TreeListing, git_plumbing, git_version, run_git, status_git,
    },
    require_immutable_git_oid,
};
use crate::{Result, RunnerError};
use std::{
    collections::BTreeSet,
    fs::File,
    io::Read as _,
    path::Path,
    process::{Command, Stdio},
};
use wovra_protocol::{hex, sha256};

/// A diff nobody can read completely cannot be approved.
pub const MAX_INTEGRATION_DIFF_BYTES: usize = 64 * 1024 * 1024;

const GITLINK_MODE: &str = "160000 ";

#[derive(Debug, Clone, Copy)]
pub enum CandidateSource<'a> {
    /// The result of a task that did not see the history. `baseline_commit` is what it was given.
    RestrictedSnapshot { snapshot_bytes: &'a [u8], snapshot_sha256: &'a str, baseline_commit: &'a str },
    /// The results of several nodes, in `(depth, node_id)` order. The bundles bring the commits
    /// the target repository does not have, each after those it builds on.
    GraphIntegration {
        ordered_parents: &'a [String],
        upstream_bundles: &'a [&'a [u8]],
        merge_policy: &'a MultiMergeBasePolicy,
    },
}

#[derive(Debug, Clone, Copy)]
pub struct BuildCandidateSpec<'a> {
    /// The frozen tip of the target branch.
    pub expected_target_sha: &'a str,
    /// Every path the candidate may add, change or delete.
    pub allowed_paths: &'a [String],
    pub commit_message: &'a str,
    pub source: CandidateSource<'a>,
}

/// The complete difference between target and candidate. There is no incomplete one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrationDiff {
    pub base_commit: String,
    pub candidate_commit: String,
    pub changed_paths: Vec<String>,
    pub sha256: String,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateBuild {
    pub candidate_sha: String,
    pub tree_sha: String,
    /// The candidate on top of the target commit, as `safe_cas_publish_bundle` takes it.
    pub bundle_bytes: Vec<u8>,
    pub bundle_sha256: String,
    pub diff: IntegrationDiff,
    pub git_version: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildCandidateOutcome {
    Built(Box<CandidateBuild>),
    /// The parents cannot be merged; never [`ComposeOutcome::Composed`].
    NotComposed(ComposeOutcome),
}

/// Builds the candidate without changing anything in `target_repo`; that its refs are the same
/// afterwards is checked. If somebody else moves one meanwhile, this fails and can be repeated.
pub fn build_candidate_readonly(
    target_repo: &Path,
    spec: &BuildCandidateSpec<'_>,
) -> Result<BuildCandidateOutcome> {
    build_with_limit(target_repo, spec, MAX_INTEGRATION_DIFF_BYTES)
}

fn build_with_limit(
    target_repo: &Path,
    spec: &BuildCandidateSpec<'_>,
    max_diff: usize,
) -> Result<BuildCandidateOutcome> {
    let before = refs_of(target_repo)?;
    let result = build(target_repo, spec, max_diff);
    if refs_of(target_repo)? != before {
        return Err(RunnerError::CasConflict(
            "refs of the target repository changed while the candidate was built".into(),
        ));
    }
    result
}

/// All refs including `HEAD`, as text to compare.
fn refs_of(repo: &Path) -> Result<String> {
    let mut cmd = git_plumbing(repo);
    cmd.args(["for-each-ref", "--format=%(refname) %(objectname) %(symref)"]);
    let refs = run_git(cmd, b"", "list refs")?;
    let mut cmd = git_plumbing(repo);
    cmd.args(["symbolic-ref", "-q", "HEAD"]);
    let symbolic = status_git(cmd, "read HEAD")?.1;
    let mut cmd = git_plumbing(repo);
    cmd.args(["rev-parse", "-q", "--verify", "HEAD"]);
    let head = status_git(cmd, "resolve HEAD")?.1;
    Ok(format!("{refs}\n{symbolic}\n{head}"))
}

fn build(
    target_repo: &Path,
    spec: &BuildCandidateSpec<'_>,
    max_diff: usize,
) -> Result<BuildCandidateOutcome> {
    let target = require_immutable_git_oid(spec.expected_target_sha, "expected_target_sha")?;
    let allowed = write_set(spec.allowed_paths)?;
    let scratch = ScratchRepo::borrowing(target_repo)?;

    let (commit, tree) = match spec.source {
        CandidateSource::RestrictedSnapshot { snapshot_bytes, snapshot_sha256, baseline_commit } => {
            if require_immutable_git_oid(baseline_commit, "baseline_commit")? != target {
                return Err(RunnerError::CasConflict(format!(
                    "the snapshot was made on {baseline_commit}, not on the target {target}"
                )));
            }
            if hex(&sha256(snapshot_bytes)) != snapshot_sha256.to_ascii_lowercase() {
                return Err(RunnerError::Snapshot("snapshot does not have the expected sha256".into()));
            }
            scratch.pin(&target)?;
            let tree = apply_snapshot(&scratch, &target, snapshot_bytes, spec.allowed_paths)?;
            (scratch.commit_tree(&tree, std::slice::from_ref(&target), spec.commit_message)?, tree)
        }
        CandidateSource::GraphIntegration { ordered_parents, upstream_bundles, merge_policy } => {
            let mut parents = vec![target.clone()];
            for p in ordered_parents {
                let p = require_immutable_git_oid(p, "ordered_parents")?;
                if !parents.contains(&p) {
                    parents.push(p);
                }
            }
            if parents.len() == 1 {
                return Err(RunnerError::Invalid("there is no result to integrate".into()));
            }
            // P1 #6: Import bundles with prerequisite checking BEFORE resolving trees or merging,
            // mapping missing prerequisite commits deterministically to PausedMissingPrerequisites
            // in both empty and populated repositories.
            for bundle in upstream_bundles {
                if let BundleImportOutcome::MissingPrerequisites(missing) =
                    scratch.import_bundle_checked(bundle)?
                {
                    let outcome = ComposeOutcome::PausedMissingPrerequisites { missing };
                    return Ok(BuildCandidateOutcome::NotComposed(outcome));
                }
            }
            let mut missing = scratch.missing_objects(&parents.iter().collect::<Vec<_>>())?;
            if missing.is_empty() {
                missing = scratch.missing_below(&parents, &target)?;
            }
            if !missing.is_empty() {
                let outcome = ComposeOutcome::PausedMissingPrerequisites { missing };
                return Ok(BuildCandidateOutcome::NotComposed(outcome));
            }
            scratch.pin(&target)?;
            match merge_parents(&scratch, &parents, merge_policy, spec.commit_message)? {
                ComposeOutcome::Composed(c) => (c.commit, c.tree),
                other => return Ok(BuildCandidateOutcome::NotComposed(other)),
            }
        }
    };

    let base = scratch.list_tree(&scratch.tree_of(&target)?)?;

    let changed_paths = changed_within(&base, &scratch.list_tree(&tree)?, &allowed)?;
    let bytes = complete_diff(&scratch, &target, &commit, &tree, max_diff)?;
    let bundle_bytes = scratch.bundle(&commit, std::slice::from_ref(&target))?;
    Ok(BuildCandidateOutcome::Built(Box::new(CandidateBuild {
        tree_sha: tree,
        bundle_sha256: hex(&sha256(&bundle_bytes)),
        bundle_bytes,
        diff: IntegrationDiff {
            base_commit: target,
            candidate_commit: commit.clone(),
            changed_paths,
            sha256: hex(&sha256(&bytes)),
            bytes,
        },
        candidate_sha: commit,
        git_version: git_version()?,
    })))
}

fn write_set(paths: &[String]) -> Result<BTreeSet<String>> {
    if paths.is_empty() {
        return Err(RunnerError::CasConflict("a candidate needs a non-empty write set".into()));
    }
    paths
        .iter()
        .map(|raw| {
            let path = normalize_relative_path(raw)
                .map_err(|why| RunnerError::CasConflict(format!("write set path {raw:?}: {why}")))?;
            match is_excluded_path(&path) {
                Some(why) => Err(RunnerError::CasConflict(format!("write set path {raw:?}: {why}"))),
                None => Ok(path),
            }
        })
        .collect()
}

/// The target's tree with what the snapshot names added, replaced or removed.
fn apply_snapshot(
    scratch: &ScratchRepo,
    target: &str,
    snapshot_bytes: &[u8],
    allowed_paths: &[String],
) -> Result<String> {
    let snapshot = decode_restricted_snapshot(snapshot_bytes)?;
    let included: Vec<String> = snapshot.files.iter().map(|f| f.path.clone()).collect();
    if let Some(why) = check_snapshot_paths_within_allowed(&included, &snapshot.deleted_paths, allowed_paths)
    {
        return Err(RunnerError::CasConflict(why));
    }
    let mut cmd = scratch.git();
    cmd.args(["read-tree", target]);
    run_git(cmd, b"", "read target tree")?;

    let zero = "0".repeat(target.len());
    let mut index_info = vec![];
    for path in &snapshot.deleted_paths {
        index_info.extend(format!("0 {zero}\t{path}\0").into_bytes());
    }
    for SnapshotFile { path, content } in &snapshot.files {
        let (mode, blob) = match content {
            SnapshotContent::File { data, executable: true } => ("100755", scratch.write_blob(data)?),
            SnapshotContent::File { data, executable: false } => ("100644", scratch.write_blob(data)?),
            SnapshotContent::Symlink { target } => ("120000", scratch.write_blob(target.as_bytes())?),
        };
        index_info.extend(format!("{mode} {blob}\t{path}\0").into_bytes());
    }
    // Without --replace, a file where the target has a directory (or the other way round) is an
    // error and does not silently remove what is there.
    let mut cmd = scratch.git();
    cmd.args(["update-index", "-z", "--index-info"]);
    run_git(cmd, &index_info, "apply snapshot")?;
    let mut cmd = scratch.git();
    cmd.arg("write-tree");
    let tree = run_git(cmd, b"", "write candidate tree")?;

    let listing = scratch.list_tree(&tree)?;
    for path in &snapshot.deleted_paths {
        let below = format!("{path}/").into_bytes();
        if listing.contains_key(path.as_bytes()) || listing.keys().any(|k| k.starts_with(&below)) {
            return Err(RunnerError::Snapshot(format!("{path:?} could not be deleted as a file")));
        }
    }
    if let Some(path) = included.iter().find(|p| !listing.contains_key(p.as_bytes())) {
        return Err(RunnerError::Snapshot(format!("{path:?} did not make it into the candidate")));
    }
    Ok(tree)
}

/// The paths that differ, all of which have to be in the write set.
fn changed_within(
    base: &TreeListing,
    candidate: &TreeListing,
    allowed: &BTreeSet<String>,
) -> Result<Vec<String>> {
    let all: BTreeSet<&Vec<u8>> = base.keys().chain(candidate.keys()).collect();
    let mut changed = vec![];
    for path in all.into_iter().filter(|p| base.get(*p) != candidate.get(*p)) {
        let name = String::from_utf8_lossy(path).into_owned();
        // A name that is not UTF-8 is never equal to one that is.
        if name.as_bytes() != &path[..] || !allowed.contains(&name) {
            return Err(RunnerError::CasConflict(format!(
                "candidate changes {name:?} outside the write set"
            )));
        }
        if [base, candidate].iter().any(|t| t.get(path).is_some_and(|e| e.starts_with(GITLINK_MODE))) {
            return Err(RunnerError::CasConflict(format!("candidate changes the submodule {name:?}")));
        }
        changed.push(name);
    }
    Ok(changed)
}

/// The diff, after making sure that applying it to the target gives exactly the candidate.
fn complete_diff(
    scratch: &ScratchRepo,
    target: &str,
    commit: &str,
    tree: &str,
    max: usize,
) -> Result<Vec<u8>> {
    let mut cmd = scratch.git();
    cmd.args(["diff-tree", "-r", "-p", "--binary", "--full-index", "--no-renames", "--no-ext-diff"]);
    cmd.args(["--no-textconv", "--no-color", "--diff-algorithm=myers", "--unified=3"]);
    cmd.args(["--src-prefix=a/", "--dst-prefix=b/", target, commit]);
    let diff = read_capped(cmd, &scratch.path("diff.err"), max)?;
    if diff.is_empty() {
        return if scratch.tree_of(target)? == tree {
            Ok(diff)
        } else {
            Err(RunnerError::Git("the candidate differs from the target, but the diff is empty".into()))
        };
    }
    let index = scratch.path("diff-check.index");
    let with_index = |args: &[&str]| {
        let mut cmd = scratch.git();
        cmd.env("GIT_INDEX_FILE", &index).args(args);
        cmd
    };
    run_git(with_index(&["read-tree", target]), b"", "read target tree")?;
    let apply = with_index(&["apply", "--cached", "--binary", "--whitespace=nowarn", "-"]);
    run_git(apply, &diff, "the diff is incomplete")?;
    if run_git(with_index(&["write-tree"]), b"", "write tree")? != tree {
        return Err(RunnerError::Git("the diff does not lead to the candidate".into()));
    }
    Ok(diff)
}

fn read_capped(mut cmd: Command, stderr: &Path, max: usize) -> Result<Vec<u8>> {
    let mut child = cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(File::create(stderr)?).spawn()?;
    let mut bytes = vec![];
    let read = match child.stdout.take() {
        Some(out) => out.take(max as u64 + 1).read_to_end(&mut bytes),
        None => Ok(0),
    };
    if read.is_err() || bytes.len() > max {
        let _ = child.kill();
        let _ = child.wait();
        read?;
        return Err(RunnerError::Git(format!("ERR_DIFF_INCOMPLETE: the diff exceeds {max} bytes")));
    }
    if !child.wait()?.success() {
        let why = std::fs::read_to_string(stderr).unwrap_or_default();
        return Err(RunnerError::Git(format!("diff-tree: {}", why.trim())));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handoff::{create_restricted_snapshot, git_safe};

    #[test]
    fn a_diff_over_the_limit_is_refused_and_one_at_the_limit_is_not() {
        let repo = tempfile::tempdir().unwrap();
        let git = |args: &[&str]| {
            let out = git_safe(repo.path()).args(args).output().unwrap();
            assert!(out.status.success(), "{args:?}");
            String::from_utf8(out.stdout).unwrap().trim().to_owned()
        };
        git(&["init", "-q", "-b", "main"]);
        git(&["commit", "-q", "--allow-empty", "-m", "root"]);
        let head = git(&["rev-parse", "HEAD"]);
        let work = tempfile::tempdir().unwrap();
        std::fs::write(work.path().join("a.txt"), "line\n".repeat(500)).unwrap();
        let paths = ["a.txt".to_owned()];
        let snap = create_restricted_snapshot(work.path(), &paths).unwrap();
        let spec = BuildCandidateSpec {
            expected_target_sha: &head,
            allowed_paths: &paths,
            commit_message: "m",
            source: CandidateSource::RestrictedSnapshot {
                snapshot_bytes: &snap.bytes,
                snapshot_sha256: &snap.sha256,
                baseline_commit: &head,
            },
        };
        let BuildCandidateOutcome::Built(full) = build_candidate_readonly(repo.path(), &spec).unwrap() else {
            panic!("not built")
        };
        let size = full.diff.bytes.len();
        assert!(build_with_limit(repo.path(), &spec, size).is_ok());
        let e = build_with_limit(repo.path(), &spec, size - 1).unwrap_err().to_string();
        assert!(e.contains("ERR_DIFF_INCOMPLETE"), "{e}");
    }
}
