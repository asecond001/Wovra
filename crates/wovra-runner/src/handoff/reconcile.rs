//! What became of a publish whose answer was lost (ADR-002 §1.6 #3), serialized with
//! an atomically opened/created exclusive advisory lockfile per canonical `publish_ref`
//! under `<git_common_dir>/wovra-publish-locks/<key>.lock` on BOTH publish AND reconcile paths.

use super::{
    is_immutable_git_oid,
    plumbing::{git_common_dir, git_plumbing, run_git},
};
use crate::{Result, RunnerError};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions, TryLockError},
    io::Write as _,
    path::{Path, PathBuf},
};
use wovra_protocol::{hex, sha256};

/// Subdirectory inside the repository's common `.git` directory storing canonical per-ref
/// exclusive publisher lock files and durable intent/receipt files.
pub const PUBLISH_LOCKS_SUBDIR: &str = "wovra-publish-locks";

/// Immutable authorization binding for a single publish attempt (ADR-002 §1.6 #3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublishBinding<'a> {
    pub effect_id: &'a str,
    pub send_gen: u64,
    pub binding_digest: &'a str,
    pub publisher_device_id: &'a str,
}

impl PublishBinding<'_> {
    pub fn validate(&self) -> Result<()> {
        if self.effect_id.trim().is_empty() {
            return Err(RunnerError::CasConflict("publish binding effect_id must not be empty".into()));
        }
        if self.send_gen == 0 {
            return Err(RunnerError::CasConflict("publish binding send_gen must be >= 1".into()));
        }
        if !is_lower_sha256(self.binding_digest) {
            return Err(RunnerError::CasConflict(
                "publish binding_digest must be a 64-char lowercase hex sha256".into(),
            ));
        }
        if self.publisher_device_id.trim().is_empty() {
            return Err(RunnerError::CasConflict("publish publisher_device_id must not be empty".into()));
        }
        Ok(())
    }
}

/// What the publisher wrote down durably under exclusive lock.
///
/// The intent (`committed = false`) is persisted before Git is touched, and updated to
/// `committed = true` only after `git update-ref --stdin` commits cleanly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DurablePublishReceipt {
    pub effect_id: String,
    pub send_gen: u64,
    pub binding_digest: String,
    pub publisher_device_id: String,
    pub target_branch: String,
    pub expected_target_sha: String,
    pub publish_ref: String,
    pub candidate_sha: String,
    /// `false`: unsettled in-flight intent. `true`: Git reported commit success.
    pub committed: bool,
}

impl DurablePublishReceipt {
    pub fn validate_binding(&self) -> Result<()> {
        PublishBinding {
            effect_id: &self.effect_id,
            send_gen: self.send_gen,
            binding_digest: &self.binding_digest,
            publisher_device_id: &self.publisher_device_id,
        }
        .validate()?;
        if !is_immutable_git_oid(&self.expected_target_sha) || !is_immutable_git_oid(&self.candidate_sha) {
            return Err(RunnerError::CasConflict(
                "durable publish receipt contains non-OID commit references".into(),
            ));
        }
        if !self.publish_ref.starts_with("refs/heads/wovra/")
            || self.publish_ref.len() <= "refs/heads/wovra/".len()
            || self.publish_ref == format!("refs/heads/{}", self.target_branch)
        {
            return Err(RunnerError::CasConflict(
                "durable publish receipt publish_ref is not a distinct wovra/ review branch".into(),
            ));
        }
        Ok(())
    }
}

fn is_lower_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn lock_filename_for_ref(publish_ref: &str) -> String {
    let mut data = b"wovra/publish-lock/v1".to_vec();
    data.extend((publish_ref.len() as u64).to_be_bytes());
    data.extend(publish_ref.as_bytes());
    format!("{}.lock", hex(&sha256(&data)))
}

fn receipt_filename(effect_id: &str, send_gen: u64, publish_ref: &str) -> String {
    let mut data = b"wovra/publish-receipt/v1".to_vec();
    for part in [effect_id, &send_gen.to_string(), publish_ref] {
        data.extend((part.len() as u64).to_be_bytes());
        data.extend(part.as_bytes());
    }
    format!("{}.receipt.json", hex(&sha256(&data)))
}

/// Exclusive advisory file lock under `<git_common_dir>/wovra-publish-locks/<key>.lock`
/// serializing publish transactions (`prepare` -> `commit`) and post-disconnect reconciliation.
pub struct DurablePublisherLock {
    lock_file: File,
    locks_dir: PathBuf,
    lock_path: PathBuf,
}

pub(crate) enum TryLockStatus {
    Contended,
    Acquired(DurablePublisherLock),
}

impl DurablePublisherLock {
    /// Atomically creates/opens the canonical lock file for `publish_ref` and blocks until
    /// exclusive lock ownership is acquired.
    pub fn acquire(repo_dir: &Path, publish_ref: &str) -> Result<Self> {
        let common = git_common_dir(repo_dir)?;
        let (locks_dir, lock_path, lock_file) = open_canonical_lock_file(&common, publish_ref)?;
        lock_file.lock()?;
        Ok(Self { lock_file, locks_dir, lock_path })
    }

    /// Atomically creates/opens the SAME canonical lock file for `publish_ref` and attempts
    /// non-blocking exclusive flock BEFORE any receipt or ref scan (P0 #3).
    ///
    /// NEVER skips locking when the lock file did not exist yet — even the very first publisher
    /// paused at `prepare` is serialized deterministically with reconciliation!
    pub(crate) fn try_acquire(common_dir: &Path, publish_ref: &str) -> Result<TryLockStatus> {
        let (locks_dir, lock_path, lock_file) = open_canonical_lock_file(common_dir, publish_ref)?;
        match lock_file.try_lock() {
            Ok(()) => Ok(TryLockStatus::Acquired(Self { lock_file, locks_dir, lock_path })),
            Err(TryLockError::WouldBlock) => Ok(TryLockStatus::Contended),
            Err(TryLockError::Error(e)) => Err(RunnerError::Io(e)),
        }
    }

    /// Atomically persists a durable publish intent (`committed = false`) or committed receipt
    /// (`committed = true`) with file `sync_all`, atomic rename, and Unix parent-directory sync.
    pub fn write_receipt(&self, receipt: &DurablePublishReceipt) -> Result<PathBuf> {
        receipt.validate_binding()?;
        let final_path =
            self.locks_dir.join(receipt_filename(&receipt.effect_id, receipt.send_gen, &receipt.publish_ref));
        let tmp_path = final_path.with_extension("json.tmp");
        let bytes = serde_json::to_vec_pretty(receipt)?;
        {
            let mut f = OpenOptions::new().create(true).write(true).truncate(true).open(&tmp_path)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
        }
        fs::rename(&tmp_path, &final_path)?;
        #[cfg(unix)]
        {
            let dir_file = File::open(&self.locks_dir)?;
            dir_file.sync_all()?;
        }
        Ok(final_path)
    }

    /// Path of the durable lock directory `<git_common_dir>/wovra-publish-locks`.
    pub fn locks_dir(&self) -> &Path {
        &self.locks_dir
    }

    /// Canonical lockfile path `<git_common_dir>/wovra-publish-locks/<key>.lock`.
    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }
}

impl Drop for DurablePublisherLock {
    fn drop(&mut self) {
        let _ = self.lock_file.unlock();
    }
}

fn open_canonical_lock_file(common_dir: &Path, publish_ref: &str) -> Result<(PathBuf, PathBuf, File)> {
    let locks_dir = common_dir.join(PUBLISH_LOCKS_SUBDIR);
    fs::create_dir_all(&locks_dir)?;
    let lock_path = locks_dir.join(lock_filename_for_ref(publish_ref));
    let lock_file =
        OpenOptions::new().create(true).read(true).write(true).truncate(false).open(&lock_path)?;
    Ok((locks_dir, lock_path, lock_file))
}

/// Reads all durable receipts stored in `<git_common_dir>/wovra-publish-locks/` for `publish_ref`.
/// Fails closed if any receipt file is unreadable or corrupt.
pub fn read_durable_publish_receipts(
    repo_dir: &Path,
    publish_ref: &str,
) -> Result<Vec<DurablePublishReceipt>> {
    let common = git_common_dir(repo_dir)?;
    read_receipts_in_dir(&common.join(PUBLISH_LOCKS_SUBDIR), publish_ref)
}

fn read_receipts_in_dir(locks_dir: &Path, publish_ref: &str) -> Result<Vec<DurablePublishReceipt>> {
    if !locks_dir.exists() {
        return Ok(Vec::new());
    }
    let mut found = Vec::new();
    for entry in fs::read_dir(locks_dir)? {
        let path = entry?.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.ends_with(".receipt.json.tmp") {
            return Err(RunnerError::CasConflict(format!(
                "incomplete temporary durable publish receipt {name:?} present"
            )));
        }
        if !name.ends_with(".receipt.json") {
            continue;
        }
        let bytes = fs::read(&path)?;
        let receipt: DurablePublishReceipt = serde_json::from_slice(&bytes)?;
        receipt.validate_binding()?;
        if receipt.publish_ref == publish_ref {
            found.push(receipt);
        }
    }
    Ok(found)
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
    /// Cannot tell (active publisher lock, active Git ref lock, unsettled durable intent, or
    /// unreadable state). Somebody has to look; never try again automatically.
    FrozenUnknown { reason: String },
}

/// Finds out what happened, strictly serialized via atomic creation/locking of the canonical
/// per-ref publisher lockfile BEFORE any receipt or ref scan, then strictly in order:
/// active lock / ref-lock check -> was it published -> unsettled intent check -> only if
/// certainly never started, did the target move.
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
        if !self.publish_ref.starts_with("refs/heads/wovra/")
            || self.publish_ref.len() <= "refs/heads/wovra/".len()
            || self.publish_ref == self.target_ref
        {
            return unknown("publish_ref is not a review branch of its own");
        }
        if ![self.expected_target_sha, self.expected_candidate_sha].into_iter().all(is_immutable_git_oid) {
            return unknown("the expected commits are not complete object ids");
        }
        let receipt = match record {
            PublisherRecord::Unreadable => return unknown("the publisher's record cannot be read"),
            PublisherRecord::Absent => None,
            PublisherRecord::Found(r) => {
                r.validate_binding()?;
                Some(r)
            }
        };
        if let Some(r) = receipt
            && (r.target_branch != target_branch
                || r.expected_target_sha != self.expected_target_sha
                || r.publish_ref != self.publish_ref
                || r.candidate_sha != self.expected_candidate_sha)
        {
            return unknown("the publisher's record is about another publish");
        }

        // Resolve common `.git` directory and atomically open/create + try-lock the canonical
        // per-ref lockfile BEFORE any receipt or ref scan (P0 #3).
        let common_dir = git_common_dir(self.repo_dir)?;
        let _lock_guard = match DurablePublisherLock::try_acquire(&common_dir, self.publish_ref)? {
            TryLockStatus::Acquired(guard) => guard,
            TryLockStatus::Contended => {
                return unknown("active publisher lock is held; publish transaction in flight");
            }
        };

        // Any active Git ref lockfile (for instance, `git update-ref --stdin` paused at `prepare`)
        // proves a transaction is still in flight -> MUST return FrozenUnknown!
        for lock_rel in [
            format!("{}.lock", self.publish_ref),
            format!("{}.lock", self.target_ref),
            "packed-refs.lock".to_owned(),
        ] {
            if common_dir.join(&lock_rel).exists() {
                return unknown(&format!("active git ref lock {lock_rel:?} present; transaction in flight"));
            }
        }

        // Inspect any durable on-disk receipts in `.git/wovra-publish-locks/`.
        let disk_receipts = read_receipts_in_dir(&common_dir.join(PUBLISH_LOCKS_SUBDIR), self.publish_ref)?;
        let disk_unsettled = disk_receipts.iter().any(|r| !r.committed);

        // Another repository, or a damaged one, would seem to say "not published".
        self.require_history(self.expected_target_sha, None)?;

        // Step 1: Check `publish_ref` FIRST — idempotent convergence even if `target_branch` moved.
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

        // `publish_ref` does not exist. Any durable record — committed OR unsettled in-flight
        // intent (caller-supplied or on-disk) — MUST freeze as Unknown, NEVER ConfirmedNotPublished!
        if receipt.is_some_and(|r| r.committed) {
            return unknown("the publisher recorded success, but publish_ref does not exist");
        }
        if receipt.is_some_and(|r| !r.committed) || disk_unsettled {
            return unknown(
                "unsettled in-flight durable publish intent exists; refusing to assume not published",
            );
        }
        if disk_receipts.iter().any(|r| r.committed) {
            return unknown("on-disk durable receipt recorded commit, but publish_ref does not exist");
        }

        // Step 2: Confirmed no publish intent or lock exists; now check whether target drifted.
        let current_target = self.read_ref(&self.target_ref)?;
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
