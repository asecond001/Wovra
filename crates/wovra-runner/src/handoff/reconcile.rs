//! What became of a publish whose answer was lost (ADR-002 §1.6 #3).

use super::{
    is_immutable_git_oid,
    plumbing::{git_plumbing, run_git},
};
use crate::{Result, RunnerError};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// What the publisher wrote down. The intent is durable before Git is touched, so a publish
/// without any record never began.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DurablePublishReceipt {
    pub target_branch: String,
    pub expected_target_sha: String,
    pub publish_ref: String,
    pub candidate_sha: String,
    /// `false`: only the intent. `true`: Git reported success.
    pub committed: bool,
}

/// The publisher's record as far as it could be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublisherRecord<'a> {
    Unreadable,
    /// The ledger was read and has nothing about this publish.
    Absent,
    Found(&'a DurablePublishReceipt),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublishReconcileOutcome {
    /// It is published. Where the target branch is by now does not matter.
    AlreadyPublishedDone,
    /// Certainly not published, and the target branch is elsewhere (`None`: gone).
    TargetDriftedNeedsReapproval { current_target: Option<String> },
    /// Certainly not published, and the target is where it was. The approval was consumed all
    /// the same, so publishing needs a new one.
    ConfirmedNotPublished,
    /// Cannot tell. Somebody has to look; never try again automatically.
    FrozenUnknown { reason: String },
}

/// Finds out what happened, strictly in this order: was it published, and only if certainly
/// not, did the target move. Reads only.
pub fn reconcile_publish_after_disconnect(
    repo_dir: &Path,
    target_branch: &str,
    expected_target_sha: &str,
    publish_ref: &str,
    expected_candidate_sha: &str,
    durable_receipt: PublisherRecord<'_>,
) -> PublishReconcileOutcome {
    let ask = Publish {
        repo_dir,
        target_ref: format!("refs/heads/{target_branch}"),
        expected_target_sha,
        publish_ref,
        expected_candidate_sha,
    };
    ask.reconcile(target_branch, durable_receipt)
        .unwrap_or_else(|e| PublishReconcileOutcome::FrozenUnknown { reason: e.to_string() })
}

struct Publish<'a> {
    repo_dir: &'a Path,
    target_ref: String,
    expected_target_sha: &'a str,
    publish_ref: &'a str,
    expected_candidate_sha: &'a str,
}

impl Publish<'_> {
    /// Every error means that it is not known.
    fn reconcile(&self, target_branch: &str, record: PublisherRecord<'_>) -> Result<PublishReconcileOutcome> {
        let unknown = |why: &str| Err(RunnerError::CasConflict(why.into()));
        if !self.publish_ref.starts_with("refs/heads/wovra/") || self.publish_ref == self.target_ref {
            return unknown("publish_ref is not a review branch of its own");
        }
        if ![self.expected_target_sha, self.expected_candidate_sha].into_iter().all(is_immutable_git_oid) {
            return unknown("the expected commits are not complete object ids");
        }
        let receipt = match record {
            PublisherRecord::Unreadable => return unknown("the publisher's record cannot be read"),
            PublisherRecord::Absent => None,
            PublisherRecord::Found(r) => Some(r),
        };
        if let Some(r) = receipt
            && (r.target_branch != target_branch
                || r.expected_target_sha != self.expected_target_sha
                || r.publish_ref != self.publish_ref
                || r.candidate_sha != self.expected_candidate_sha)
        {
            return unknown("the publisher's record is about another publish");
        }
        // Another repository, or a damaged one, would seem to say "not published".
        self.require_history(self.expected_target_sha, None)?;

        if let Some(at) = self.read_ref(self.publish_ref)? {
            if at != self.expected_candidate_sha {
                return unknown("publish_ref exists, but at another commit");
            }
            if receipt.is_none() {
                return unknown("publish_ref is at the candidate, but the publisher has no record of it");
            }
            self.require_history(&at, Some(self.expected_target_sha))?;
            return Ok(PublishReconcileOutcome::AlreadyPublishedDone);
        }
        if receipt.is_some_and(|r| r.committed) {
            return unknown("the publisher recorded success, but publish_ref does not exist");
        }
        let current_target = self.read_ref(&self.target_ref)?;
        // A publish that was still under way would be visible by now or refused by Git.
        if self.read_ref(self.publish_ref)?.is_some() {
            return unknown("publish_ref appeared during the check");
        }
        Ok(if current_target.as_deref() == Some(self.expected_target_sha) {
            PublishReconcileOutcome::ConfirmedNotPublished
        } else {
            PublishReconcileOutcome::TargetDriftedNeedsReapproval { current_target }
        })
    }

    /// Where a branch is. `None` only if it certainly does not exist.
    fn read_ref(&self, name: &str) -> Result<Option<String>> {
        let mut cmd = git_plumbing(self.repo_dir);
        cmd.args(["for-each-ref", "--format=%(refname) %(objectname) %(symref)", name]);
        let out = cmd.output()?;
        // Git skips a broken ref with no more than a warning.
        if !out.status.success() || !out.stderr.is_empty() {
            let why = String::from_utf8_lossy(&out.stderr).trim().to_owned();
            return Err(RunnerError::Git(format!("cannot read {name}: {why}")));
        }
        let out = String::from_utf8_lossy(&out.stdout).into_owned();
        // The pattern also matches everything below `name/`.
        let line = out.lines().find_map(|l| l.strip_prefix(name)?.strip_prefix(' '));
        match line.map(|l| l.split_once(' ').unwrap_or((l, ""))) {
            None => Ok(None),
            Some((oid, "")) => Ok(Some(oid.to_owned())),
            Some(_) => Err(RunnerError::Git(format!("{name} is a symbolic ref"))),
        }
    }

    /// Fails unless `commit` is here, with everything it adds to `known` if that is given.
    fn require_history(&self, commit: &str, known: Option<&str>) -> Result<()> {
        let mut cmd = git_plumbing(self.repo_dir);
        match known {
            None => cmd.args(["cat-file", "-e", &format!("{commit}^{{commit}}")]),
            Some(known) => cmd.args(["rev-list", "--objects", "--quiet", commit, "--not", known]),
        };
        run_git(cmd, b"", &format!("{commit} is not completely in this repository")).map(drop)
    }
}
