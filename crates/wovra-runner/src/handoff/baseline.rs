//! `BaselineManifest` and deterministic composition of several parents (ADR-002 §1.5 #1, #2).

use super::plumbing::{BundleImportOutcome, ScratchRepo, git_plumbing, git_version, run_git, status_git};
use crate::{Result, RunnerError};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, path::Path};
use wovra_protocol::{hex, sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitObjectFormat {
    Sha1,
    Sha256,
}

impl GitObjectFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
        }
    }

    fn is_oid(self, s: &str) -> bool {
        let len = match self {
            Self::Sha1 => 40,
            Self::Sha256 => 64,
        };
        is_lower_hex(s, len)
    }
}

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Where the objects below the composed baseline come from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum BaselineSource {
    /// A bundle from Home's object store. `verify_digest` is
    /// [`BaselineManifest::root_bundle_verify_digest`]: it ties the bundle to this repository.
    RootBundle { sha256: String, verify_digest: String },
    /// A repository this machine already has.
    PreprovisionedLocalRepo { repo_id: String, trusted_root_oid: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamArtifact {
    pub node_id: String,
    pub sha256: String,
}

/// Everything needed to compose the same baseline again, also starting from an empty repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineManifest {
    pub repo_id: String,
    pub git_object_format: GitObjectFormat,
    pub trusted_root_oid: String,
    pub source: BaselineSource,
    pub prerequisite_oids: Vec<String>,
    /// In `(depth, node_id)` order. The composed commit has exactly these parents.
    pub ordered_parents: Vec<String>,
    /// The merge bases that were found when the manifest was frozen. Empty: not looked at yet.
    pub unique_ancestors: Vec<String>,
    pub upstream_artifacts: Vec<UpstreamArtifact>,
}

impl BaselineManifest {
    /// Reads a manifest that has to have this SHA-256.
    pub fn from_bytes_verified(bytes: &[u8], expected_sha256: &str) -> Result<Self> {
        let actual = hex(&sha256(bytes));
        if actual != expected_sha256 {
            return Err(RunnerError::Invalid(format!(
                "baseline manifest has sha256 {actual}, expected {expected_sha256}"
            )));
        }
        let manifest: Self = serde_json::from_slice(bytes)?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// The bytes to store, and their SHA-256.
    pub fn to_bytes(&self) -> Result<(Vec<u8>, String)> {
        self.validate()?;
        let bytes = serde_json::to_vec(self)?;
        let digest = hex(&sha256(&bytes));
        Ok((bytes, digest))
    }

    pub fn root_bundle_verify_digest(
        repo_id: &str,
        format: GitObjectFormat,
        trusted_root_oid: &str,
        bundle_sha256: &str,
    ) -> String {
        let mut data = b"wovra/root-bundle/v1".to_vec();
        for part in [repo_id, format.as_str(), trusted_root_oid, bundle_sha256] {
            data.extend((part.len() as u64).to_be_bytes());
            data.extend(part.as_bytes());
        }
        hex(&sha256(&data))
    }

    pub fn validate(&self) -> Result<()> {
        let bad = |why: String| Err(RunnerError::Invalid(format!("baseline manifest: {why}")));
        if self.repo_id.trim().is_empty() {
            return bad("repo_id is empty".into());
        }
        if self.ordered_parents.is_empty() {
            return bad("ordered_parents is empty".into());
        }
        for (name, list) in [
            ("trusted_root_oid", std::slice::from_ref(&self.trusted_root_oid)),
            ("prerequisite_oids", &self.prerequisite_oids),
            ("ordered_parents", &self.ordered_parents),
            ("unique_ancestors", &self.unique_ancestors),
        ] {
            if let Some(oid) = list.iter().find(|o| !self.git_object_format.is_oid(o)) {
                return bad(format!("{name}: {oid:?} is not a {} oid", self.git_object_format.as_str()));
            }
            if list.iter().collect::<BTreeSet<_>>().len() != list.len() {
                return bad(format!("{name} has duplicates"));
            }
        }
        let mut nodes = BTreeSet::new();
        for a in &self.upstream_artifacts {
            if a.node_id.is_empty() || !nodes.insert(&a.node_id) || !is_lower_hex(&a.sha256, 64) {
                return bad(format!("upstream_artifacts: bad or repeated entry {:?}", a.node_id));
            }
        }
        match &self.source {
            BaselineSource::RootBundle { sha256, verify_digest } => {
                let expected = Self::root_bundle_verify_digest(
                    &self.repo_id,
                    self.git_object_format,
                    &self.trusted_root_oid,
                    sha256,
                );
                if !is_lower_hex(sha256, 64) || *verify_digest != expected {
                    return bad("the root bundle was not issued for this repository".into());
                }
            }
            BaselineSource::PreprovisionedLocalRepo { repo_id, trusted_root_oid } => {
                if *repo_id != self.repo_id || *trusted_root_oid != self.trusted_root_oid {
                    return bad("the local repository is another one than the manifest's".into());
                }
            }
        }
        Ok(())
    }
}

/// What to do when two parents have several best common ancestors.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum MultiMergeBasePolicy {
    #[default]
    FailClosed,
    /// Merge the ancestors first, as Git does. Its result may differ between versions, so this
    /// names the one it is pinned to, as printed by `git --version`.
    DeterministicRecursive { git_version: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComposedBaseline {
    pub commit: String,
    pub tree: String,
    pub merge_bases: Vec<String>,
    pub git_version: String,
    /// The composed commit without its parents. `None` if a single parent is used as it is.
    pub bundle_bytes: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ComposeOutcome {
    Composed(ComposedBaseline),
    PausedMissingPrerequisites { missing: Vec<String> },
    PausedMultipleMergeBases { bases: Vec<String> },
    MergeConflict { conflicting_paths: Vec<String> },
}

/// Composes `manifest.ordered_parents` into one commit, the same one wherever this runs.
///
/// `repo_dir` is only read: everything is written to a private repository that is thrown away,
/// and the result is returned as a bundle. `local_repo_id` is what this machine knows `repo_dir`
/// as. `root_bundle` has to be given if the manifest names one.
pub fn compose_baseline_deterministic(
    repo_dir: &Path,
    local_repo_id: &str,
    manifest: &BaselineManifest,
    root_bundle: Option<&[u8]>,
    policy: &MultiMergeBasePolicy,
) -> Result<ComposeOutcome> {
    manifest.validate()?;
    if local_repo_id != manifest.repo_id {
        return Err(RunnerError::Invalid(format!(
            "repository {local_repo_id:?} is not the manifest's {:?}",
            manifest.repo_id
        )));
    }
    let scratch = match &manifest.source {
        BaselineSource::RootBundle { sha256: expected, .. } => {
            let repo_fmt = object_format(repo_dir)?;
            if repo_fmt != manifest.git_object_format.as_str() {
                return Err(RunnerError::Invalid(format!(
                    "repository uses {repo_fmt} objects, the manifest {}",
                    manifest.git_object_format.as_str()
                )));
            }
            let Some(bytes) = root_bundle else {
                return Ok(ComposeOutcome::PausedMissingPrerequisites {
                    missing: vec![format!("root_bundle:{expected}")],
                });
            };
            if hex(&sha256(bytes)) != *expected {
                return Err(RunnerError::Invalid("root bundle does not have the manifest's sha256".into()));
            }
            // P1 #6: RootBundle composes inside a completely empty isolated scratch repo with
            // ZERO alternates so arbitrary unauthorized local repo objects can never be borrowed.
            let scratch = ScratchRepo::empty(manifest.git_object_format.as_str())?;
            if let BundleImportOutcome::MissingPrerequisites(missing) =
                scratch.import_bundle_checked(bytes)?
            {
                return Ok(ComposeOutcome::PausedMissingPrerequisites { missing });
            }
            scratch
        }
        BaselineSource::PreprovisionedLocalRepo { .. } => {
            let scratch = ScratchRepo::borrowing(repo_dir)?;
            if scratch.object_format() != manifest.git_object_format.as_str() {
                return Err(RunnerError::Invalid(format!(
                    "repository uses {} objects, the manifest {}",
                    scratch.object_format(),
                    manifest.git_object_format.as_str()
                )));
            }
            scratch
        }
    };

    let needed: Vec<&String> = std::iter::once(&manifest.trusted_root_oid)
        .chain(&manifest.prerequisite_oids)
        .chain(&manifest.unique_ancestors)
        .chain(&manifest.ordered_parents)
        .collect();
    let missing = scratch.missing_objects(&needed)?;
    if !missing.is_empty() {
        return Ok(ComposeOutcome::PausedMissingPrerequisites { missing });
    }
    let missing = scratch.missing_below(&manifest.ordered_parents, &manifest.trusted_root_oid)?;
    if !missing.is_empty() {
        return Ok(ComposeOutcome::PausedMissingPrerequisites { missing });
    }
    for parent in &manifest.ordered_parents {
        if !scratch.is_ancestor(&manifest.trusted_root_oid, parent)? {
            return Err(RunnerError::Invalid(format!("{parent} does not descend from the trusted root")));
        }
    }
    let outcome = merge_parents(&scratch, &manifest.ordered_parents, policy, "wovra: composed baseline")?;
    if let ComposeOutcome::Composed(c) = &outcome
        && !manifest.unique_ancestors.is_empty()
        && c.merge_bases.iter().collect::<BTreeSet<_>>() != manifest.unique_ancestors.iter().collect()
    {
        return Err(RunnerError::Invalid(format!(
            "merge bases {:?} are not the frozen ones {:?}",
            c.merge_bases, manifest.unique_ancestors
        )));
    }
    Ok(outcome)
}

/// Merges `parents` in order. All of them have to be complete in `scratch`.
pub(super) fn merge_parents(
    scratch: &ScratchRepo,
    parents: &[String],
    policy: &MultiMergeBasePolicy,
    message: &str,
) -> Result<ComposeOutcome> {
    let version = git_version()?;
    let recursive = match policy {
        MultiMergeBasePolicy::FailClosed => false,
        MultiMergeBasePolicy::DeterministicRecursive { git_version } if *git_version == version => true,
        MultiMergeBasePolicy::DeterministicRecursive { git_version } => {
            return Err(RunnerError::Invalid(format!(
                "recursive merges are pinned to {git_version:?}, but this is {version:?}"
            )));
        }
    };
    let Some((first, rest)) = parents.split_first() else {
        return Err(RunnerError::Invalid("nothing to merge".into()));
    };
    let mut commit = first.clone();
    let mut tree = scratch.tree_of(first)?;
    let mut merge_bases: Vec<String> = vec![];
    for (i, next) in rest.iter().enumerate() {
        let merged = &parents[..=i];
        // The bases between `next` and a merge of all before it.
        let mut cmd = scratch.git();
        cmd.args(["merge-base", "--all", next]).args(merged);
        let bases: Vec<String> = match status_git(cmd, "merge-base --all")? {
            (0, out) => out.lines().map(str::to_owned).collect(),
            _ => vec![],
        };
        if bases.is_empty() {
            return Err(RunnerError::Invalid(format!("{next} has no history in common with {merged:?}")));
        }
        if bases.len() > 1 && !recursive {
            return Ok(ComposeOutcome::PausedMultipleMergeBases { bases });
        }
        let mut cmd = scratch.git();
        cmd.args(["merge-tree", "--write-tree", "-z", "--name-only", "--no-messages"]);
        if let [base] = &bases[..] {
            cmd.arg(format!("--merge-base={base}"));
        }
        cmd.args([&commit, next]);
        let (code, out) = status_git(cmd, "merge-tree")?;
        let mut fields = out.split('\0').filter(|f| !f.is_empty());
        let merged_tree = fields.next().unwrap_or_default().to_owned();
        if code != 0 {
            let paths: BTreeSet<String> = fields.map(str::to_owned).collect();
            return Ok(ComposeOutcome::MergeConflict { conflicting_paths: paths.into_iter().collect() });
        }
        for base in bases {
            if !merge_bases.contains(&base) {
                merge_bases.push(base);
            }
        }
        tree = merged_tree;
        commit = scratch.commit_tree(&tree, &parents[..=i + 1], message)?;
    }
    let bundle_bytes = if rest.is_empty() { None } else { Some(scratch.bundle(&commit, parents)?) };
    Ok(ComposeOutcome::Composed(ComposedBaseline {
        commit,
        tree,
        merge_bases,
        git_version: version,
        bundle_bytes,
    }))
}

/// Object format of a repository, `sha1` or `sha256`.
pub(super) fn object_format(repo: &Path) -> Result<String> {
    let mut cmd = git_plumbing(repo);
    cmd.args(["rev-parse", "--show-object-format"]);
    run_git(cmd, b"", "read object format")
}
