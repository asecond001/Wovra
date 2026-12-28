//! Internal verification jobs: one table for the four kinds, exact assignment identity, leases
//! on the monotonic clock of one Home run, and stop records that outlive it.
//!
//! Three rules hold everywhere:
//! - `now_mono < expires_at_mono` is decided in the write transaction that acts on it. At the
//!   deadline itself the assignment is over, and the same transaction seals it.
//! - An assignment that ends without proof that its processes stopped keeps its record, its
//!   runner slot and its path locks. Only a release by that verifier or a person frees them.
//! - A release never moves a task or a graph on, and it never hands the job out again. Those
//!   are separate calls.

use crate::{
    Fault, HomeDb, ObjectKind, ObjectStore, Result, StoreError,
    home::{persist, register_object, verify_run_gen},
    util::{canonical_json, framed_digest, immediate, is_object_digest, random_id},
};
use rusqlite::{Connection, OptionalExtension, Row, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use wovra_core::{
    Now,
    home::{Change, Decision, HomeState, HostBinding, Input, Role},
};
use wovra_protocol::{
    hex, sha256, unhex,
    v1::{self, GraphStatusProto, HomeMode, TaskState},
};

macro_rules! names {
    ($t:ident { $($v:ident = $s:literal),* $(,)? }) => {
        impl $t {
            pub const ALL: &'static [Self] = &[$(Self::$v),*];
            pub fn as_str(self) -> &'static str { match self { $(Self::$v => $s),* } }
            pub fn parse(s: &str) -> Option<Self> { match s { $($s => Some(Self::$v),)* _ => None } }
        }
    };
}
pub(crate) use names;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationJobKind {
    NodeVerify,
    ComposeBaseline,
    BuildCandidate,
    IntegrateGraph,
}
names!(VerificationJobKind {
    NodeVerify = "node_verify",
    ComposeBaseline = "compose_baseline",
    BuildCandidate = "build_candidate",
    IntegrateGraph = "integrate_graph",
});

impl VerificationJobKind {
    /// What a job of this kind may upload, and how large each may be.
    fn uploads(self) -> &'static [(ObjectKind, u64)] {
        const LOG: (ObjectKind, u64) = (ObjectKind::VerifyLog, 64 << 20);
        match self {
            Self::NodeVerify | Self::IntegrateGraph => &[LOG],
            Self::ComposeBaseline => {
                &[(ObjectKind::ComposedBundle, 1 << 30), (ObjectKind::ConflictManifest, 8 << 20)]
            }
            Self::BuildCandidate => {
                &[(ObjectKind::CandidateBundle, 1 << 30), (ObjectKind::IntegrationDiff, 256 << 20), LOG]
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationJobState {
    Queued,
    Assigned,
    Claimed,
    Reported,
    StopPending,
    Released,
    Settled,
}
names!(VerificationJobState {
    Queued = "queued",
    Assigned = "assigned",
    Claimed = "claimed",
    Reported = "reported",
    StopPending = "stop_pending",
    Released = "released",
    Settled = "settled",
});

/// How far a result can be trusted. Ordered, and combined with `min`: nothing raises it.
///
/// The stored numbers grow with trust because the database compares them. The wire enum counts
/// the other way round, so always convert with [`Self::to_wire`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum VerificationTrust {
    SelfVerifiedSingleHost,
    IndependentVerified,
}

impl VerificationTrust {
    pub fn to_wire(self) -> v1::VerificationTrust {
        match self {
            Self::SelfVerifiedSingleHost => v1::VerificationTrust::SelfVerifiedSingleHost,
            Self::IndependentVerified => v1::VerificationTrust::IndependentVerified,
        }
    }
    pub(crate) fn stored(self) -> i64 {
        match self {
            Self::SelfVerifiedSingleHost => 1,
            Self::IndependentVerified => 2,
        }
    }
    /// Anything unknown counts as the weaker one.
    pub(crate) fn from_stored(v: i64) -> Self {
        if v == 2 { Self::IndependentVerified } else { Self::SelfVerifiedSingleHost }
    }
}

/// What a runner says about the processes of an assignment when it gives it back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseEvidence {
    NeverStarted,
    Stopped,
    Indeterminate,
}
names!(ReleaseEvidence {
    NeverStarted = "never_started",
    Stopped = "stopped",
    Indeterminate = "indeterminate",
});

/// Everything an assignment is bound to. Each frame repeats all of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationJobIdentity {
    pub home_id: String,
    pub home_epoch: u64,
    pub job_id: String,
    pub job_gen: u64,
    pub assignment_id: String,
    pub job_kind: VerificationJobKind,
    pub graph_id: Option<String>,
    pub graph_version: Option<u64>,
    pub node_id: Option<String>,
    pub task_publish_key: Option<String>,
    pub task_id: Option<String>,
    pub attempt_id: Option<String>,
    pub task_rev: Option<u64>,
    pub manifest_digest: Option<String>,
    pub integration_gen: Option<u64>,
    pub verifier_device_id: String,
    pub policy_generation: u64,
    pub input_digest: String,
}

/// A job to be done. `input` is the contract's input object of that kind.
#[derive(Debug, Clone)]
pub struct NewVerificationJob {
    pub job_id: String,
    pub job_kind: VerificationJobKind,
    pub graph_id: Option<String>,
    pub graph_version: Option<u64>,
    pub node_id: Option<String>,
    pub task_publish_key: Option<String>,
    pub task_id: Option<String>,
    pub attempt_id: Option<String>,
    pub task_rev: Option<u64>,
    pub manifest_digest: Option<String>,
    pub integration_gen: Option<u64>,
    pub input: Value,
    pub repo_id: String,
    /// Empty locks the whole repository.
    pub allowed_paths: Vec<String>,
    /// Every device that executed something this job checks.
    pub upstream_devices: Vec<String>,
}

/// A job as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationJob {
    pub job_id: String,
    pub job_kind: VerificationJobKind,
    pub job_gen: u64,
    pub state: VerificationJobState,
    pub graph_id: Option<String>,
    pub graph_version: Option<u64>,
    pub node_id: Option<String>,
    pub task_publish_key: Option<String>,
    pub task_id: Option<String>,
    pub attempt_id: Option<String>,
    pub task_rev: Option<u64>,
    pub manifest_digest: Option<String>,
    pub integration_gen: Option<u64>,
    pub input_digest: String,
    pub input_object: String,
    pub policy_generation: u64,
    pub assignment_id: Option<String>,
    pub verifier_device_id: Option<String>,
    pub home_epoch: Option<u64>,
    pub expires_at_mono: Option<u64>,
    pub workdir_nonce: Option<String>,
}

/// A runner that is connected right now, as the host sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnlineVerifier {
    pub device_id: String,
    pub is_mac: bool,
    pub can_verify: bool,
    pub toolchain_ok: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifierEligibility {
    Independent,
    /// The only machine there is. Needs a grant on top.
    SelfVerifySingleHost,
    /// A device involved was never bound to a machine by an administrator.
    HostUnbound,
    /// Executed part of it, and an independent machine is online.
    SameHost,
    /// Every machine online took part. Wait for another one.
    NoIndependentVerifier,
}

#[derive(Debug, Clone)]
pub struct DispatchRequest {
    pub job_id: String,
    pub verifier_device_id: String,
    pub ttl_ms: u64,
    /// How many processes that runner takes at once.
    pub runner_slots: u32,
    pub online: Vec<OnlineVerifier>,
    /// Set by a trusted template when the job can run on a Mac only. Without it a machine never
    /// verifies its own work.
    pub mac_toolchain_digest: Option<String>,
}

/// What the runner states along with a claim or a report.
#[derive(Debug, Clone, Default)]
pub struct VerifierFacts {
    pub workdir_nonce: String,
    pub toolchain_digest: Option<String>,
    pub online: Vec<OnlineVerifier>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationJobLease {
    pub identity: VerificationJobIdentity,
    pub input_object: String,
    pub workdir_nonce: String,
    pub expires_at_mono: u64,
    /// The most that a result of this assignment can be worth.
    pub trust: VerificationTrust,
}

/// Frozen identity and verified device/host facts for an assigned job.
pub struct VerificationAssignmentView {
    pub identity: VerificationJobIdentity,
    pub session: String,
    pub input_object: String,
    pub allowed_paths: Vec<String>,
    pub workdir_nonce: String,
    pub verifier_host_id: String,
    pub binding_generation: u64,
    pub upstream_host_ids: BTreeSet<String>,
    pub upstream_execution_nonces: Vec<String>,
    pub first_upstream_device: Option<String>,
    pub self_verify_grant: Option<Value>,
}

/// Whom to tell that an assignment is over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CancelTarget {
    pub verifier_device_id: String,
    pub assignment_id: String,
    pub job_id: String,
    pub job_gen: u64,
}

/// Why a job request was refused. Apart from sealing a stale assignment, nothing changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobRefusal {
    /// Over for good. `cancel` is set if this very request found out.
    AssignmentStale {
        cancel: Option<CancelTarget>,
    },
    /// The frame contradicts the live assignment. That one is untouched.
    InvalidMessage(String),
    PermissionDenied(String),
    /// The same identity was used with other content.
    IdReused,
    StopUnproven,
    SelfVerifyForbidden(String),
    HomeReadOnly,
    NotQueued,
    NoIndependentVerifier,
    HostUnbound,
    SameHost,
    PathLock {
        holder: String,
    },
    RunnerSlot,
    /// The task or graph moved on.
    Superseded,
}

pub type JobResult<T> = std::result::Result<T, JobRefusal>;

/// Outcome of [`HomeDb::renew_verification_job`], in the terms of [`crate::VerifyRenewOutcome`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobRenewOutcome {
    Renewed { expires_at_mono: u64 },
    AssignmentStale { cancel: Option<CancelTarget> },
    InvalidRequest(JobRefusal),
}

#[derive(Debug, Clone)]
pub struct JobReport {
    pub exit_evidence: ReleaseEvidence,
    /// The contract's result object of that kind.
    pub result: Value,
    /// Hex of [`job_result_digest`].
    pub result_digest: String,
    pub facts: VerifierFacts,
}

/// The answer to a report. Only a first acceptance can carry a decision.
#[derive(Debug)]
pub struct ReportAck {
    pub result_digest: String,
    pub replayed: bool,
    /// False while the end of its processes is unproven.
    pub settled: bool,
    pub decision: Option<Decision>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseOutcome {
    /// Slot and locks are free. `settled` if a result had been accepted before.
    Freed {
        settled: bool,
    },
    /// Noted; everything stays occupied.
    StillUnproven,
    /// Freed earlier. Nothing changed.
    AlreadyFreed,
    Refused(JobRefusal),
}

/// An assignment that ended while nobody knew whether its processes had.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnprovenStop {
    pub assignment_id: String,
    pub job_id: String,
    pub job_gen: u64,
    pub verifier_device_id: String,
    pub cause: String,
    pub sealed_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerSlot {
    pub instance_id: String,
    pub runner_device_id: String,
    pub state: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathLock {
    pub holder_kind: String,
    pub holder_id: String,
    pub repo_id: String,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspacePolicy {
    pub policy_generation: u64,
    pub allow_single_host_self_verify: bool,
}

/// Which machine a device runs on. Only an administrator says so; the fingerprint can show that
/// two devices share a machine, never that they do not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceHost {
    pub device_id: String,
    pub host_id: String,
    pub host_fingerprint: String,
    pub binding_gen: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostChoice {
    /// The administrator confirmed that this is another physical machine.
    New {
        label: String,
        os_family: String,
    },
    Existing(String),
}

/// Fingerprint a runner reports about its machine. The machine's own id never leaves it.
pub fn host_fingerprint(workspace: &str, home_id: &str, os: &str, machine_uuid: &str) -> String {
    let mut buf = Vec::new();
    for part in ["wovra/host-id/v1", workspace, home_id, os, machine_uuid] {
        buf.extend_from_slice(&(part.len() as u32).to_be_bytes());
        buf.extend_from_slice(part.as_bytes());
    }
    format!("h1-{}", &hex(&sha256(&buf))[..40])
}

fn domain_digest(domain: &str, canonical: &str) -> [u8; 32] {
    sha256(&[domain.as_bytes(), b"\0", canonical.as_bytes()].concat())
}

pub(crate) fn input_digest(canonical: &str) -> [u8; 32] {
    domain_digest("wovra/job-input/v2", canonical)
}

/// `SHA256("wovra/job-result/v2\0" || canonical JSON)`.
pub fn job_result_digest(result: &Value) -> Result<[u8; 32]> {
    Ok(domain_digest("wovra/job-result/v2", &canonical_json(result)?))
}

// --------------------------------------------------------------------- storage

const COLUMNS: &str = "job_id, job_kind, job_gen, state, graph_id, graph_version, node_id, task_publish_key,
  task_id, attempt_id, task_rev, manifest_digest, integration_gen, input_digest, input_object, policy_generation,
  assignment_id, verifier_device_id, home_epoch, expires_at_mono, workdir_nonce";

fn job_row(r: &Row<'_>) -> rusqlite::Result<VerificationJob> {
    let bad = |i, what: String| {
        rusqlite::Error::FromSqlConversionFailure(i, rusqlite::types::Type::Text, what.into())
    };
    let num =
        |i: usize| -> rusqlite::Result<Option<u64>> { Ok(r.get::<_, Option<i64>>(i)?.map(|v| v as u64)) };
    let (kind, state): (String, String) = (r.get(1)?, r.get(3)?);
    Ok(VerificationJob {
        job_id: r.get(0)?,
        job_kind: VerificationJobKind::parse(&kind).ok_or_else(|| bad(1, format!("job kind {kind}")))?,
        job_gen: r.get::<_, i64>(2)? as u64,
        state: VerificationJobState::parse(&state).ok_or_else(|| bad(3, format!("job state {state}")))?,
        graph_id: r.get(4)?,
        graph_version: num(5)?,
        node_id: r.get(6)?,
        task_publish_key: r.get(7)?,
        task_id: r.get(8)?,
        attempt_id: r.get(9)?,
        task_rev: num(10)?,
        manifest_digest: r.get(11)?,
        integration_gen: num(12)?,
        input_digest: hex(&r.get::<_, Vec<u8>>(13)?),
        input_object: r.get(14)?,
        policy_generation: r.get::<_, i64>(15)? as u64,
        assignment_id: r.get(16)?,
        verifier_device_id: r.get(17)?,
        home_epoch: num(18)?,
        expires_at_mono: num(19)?,
        workdir_nonce: r.get(20)?,
    })
}

fn load_job(conn: &Connection, column: &str, value: &str) -> Result<Option<VerificationJob>> {
    let sql = format!("SELECT {COLUMNS} FROM verification_job WHERE {column} = ?1");
    Ok(conn.prepare_cached(&sql)?.query_row([value], job_row).optional()?)
}

fn jobs_where(conn: &Connection, filter: &str, args: impl rusqlite::Params) -> Result<Vec<VerificationJob>> {
    let mut st =
        conn.prepare(&format!("SELECT {COLUMNS} FROM verification_job WHERE {filter} ORDER BY job_id"))?;
    let rows = st.query_map(args, job_row)?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

fn set_state(tx: &Transaction<'_>, job_id: &str, state: VerificationJobState) -> Result<()> {
    tx.prepare_cached("UPDATE verification_job SET state = ?2 WHERE job_id = ?1")?
        .execute([job_id, state.as_str()])?;
    Ok(())
}

fn unproven_of_job(conn: &Connection, job_id: &str) -> Result<bool> {
    Ok(conn
        .prepare_cached(
            "SELECT 1 FROM verification_job_stop_pending WHERE job_id = ?1 AND resolved_at_ms IS NULL",
        )?
        .exists([job_id])?)
}

pub(crate) fn audit(
    tx: &Connection,
    now: Now,
    actor: &str,
    action: &str,
    target: &str,
    allowed: bool,
    reason: &str,
) -> Result<()> {
    tx.prepare_cached(
        "INSERT INTO audit (at_ms, actor, action, target, allowed, reason) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )?
    .execute(params![now.wall_ms as i64, actor, action, target, allowed, reason])?;
    Ok(())
}

pub(crate) fn commit(tx: Transaction<'_>, fault: Option<Fault>) -> Result<()> {
    if fault == Some(Fault::BeforeCommit) {
        return Err(StoreError::Crashed(Fault::BeforeCommit));
    }
    tx.commit()?;
    match fault {
        Some(f) => Err(StoreError::Crashed(f)),
        None => Ok(()),
    }
}

// ------------------------------------------------------------------ path locks

/// The part of an allowed path that names a directory or file for certain, in one spelling.
/// File systems here often ignore case, so locks do as well.
fn lock_path(path: &str) -> String {
    let mut out: Vec<String> = vec![];
    for part in path.split(['/', '\\']) {
        match part {
            "" | "." => {}
            p if p == ".." || p.contains(['*', '?', '[', '{']) => break,
            p => out.push(p.to_lowercase()),
        }
    }
    out.join("/")
}

pub(crate) fn put_locks(
    tx: &Connection,
    holder_kind: &str,
    holder_id: &str,
    repo_id: &str,
    paths: &[String],
) -> Result<()> {
    let mut paths: BTreeSet<String> = paths.iter().map(|p| lock_path(p)).collect();
    if paths.is_empty() {
        paths.insert(crate::home_schema::WHOLE_REPO.into());
    }
    let mut st = tx.prepare_cached(
        "INSERT OR IGNORE INTO path_lock (holder_kind, holder_id, repo_id, path) VALUES (?1, ?2, ?3, ?4)",
    )?;
    for p in paths {
        st.execute([holder_kind, holder_id, repo_id, &p])?;
    }
    Ok(())
}

fn covers(a: &str, b: &str) -> bool {
    a.is_empty() || a == b || b.strip_prefix(a).is_some_and(|rest| rest.starts_with('/'))
}

fn locks(conn: &Connection) -> Result<Vec<PathLock>> {
    let mut st = conn.prepare_cached(
        "SELECT holder_kind, holder_id, repo_id, path FROM path_lock ORDER BY holder_kind, holder_id, repo_id, path",
    )?;
    let rows = st.query_map([], |r| {
        Ok(PathLock { holder_kind: r.get(0)?, holder_id: r.get(1)?, repo_id: r.get(2)?, path: r.get(3)? })
    })?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// Who else holds one of these paths. What the job or its own task holds is no obstacle.
fn lock_conflict(
    conn: &Connection,
    job: &VerificationJob,
    repo_id: &str,
    paths: &[String],
) -> Result<Option<String>> {
    let any = crate::home_schema::ANY_REPO;
    let mut wanted: Vec<String> = paths.iter().map(|p| lock_path(p)).collect();
    if wanted.is_empty() {
        wanted.push(crate::home_schema::WHOLE_REPO.into());
    }
    Ok(locks(conn)?
        .into_iter()
        .filter(|l| match l.holder_kind.as_str() {
            "job" => l.holder_id != job.job_id,
            _ => job.task_id.as_ref() != Some(&l.holder_id),
        })
        .filter(|l| l.repo_id == repo_id || l.repo_id == any || repo_id == any)
        .find(|l| wanted.iter().any(|w| covers(&l.path, w) || covers(w, &l.path)))
        .map(|l| format!("{}:{}", l.holder_kind, l.holder_id)))
}

/// Slot and locks of an assignment that is proven over.
fn free(tx: &Transaction<'_>, assignment_id: &str, job_id: &str) -> Result<()> {
    tx.prepare_cached("DELETE FROM runner_slot WHERE instance_kind = 'job' AND instance_id = ?1")?
        .execute([assignment_id])?;
    // A job can have older assignments that are still unproven; they need the locks as well.
    if !unproven_of_job(tx, job_id)? {
        tx.prepare_cached("DELETE FROM path_lock WHERE holder_kind = 'job' AND holder_id = ?1")?
            .execute([job_id])?;
    }
    Ok(())
}

// ------------------------------------------------------------------- sealing

/// Ends an outstanding assignment without proof that it stopped.
fn seal(tx: &Transaction<'_>, job: &VerificationJob, cause: &str, now: Now) -> Result<Option<CancelTarget>> {
    let (Some(assignment), Some(verifier)) = (&job.assignment_id, &job.verifier_device_id) else {
        return Ok(None);
    };
    tx.prepare_cached(
        "INSERT OR IGNORE INTO verification_job_stop_pending
           (assignment_id, job_id, job_gen, verifier_device_id, home_epoch, cause, sealed_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    )?
    .execute(params![
        assignment,
        job.job_id,
        job.job_gen as i64,
        verifier,
        job.home_epoch.map(|v| v as i64),
        cause,
        now.wall_ms as i64
    ])?;
    set_state(tx, &job.job_id, VerificationJobState::StopPending)?;
    tx.prepare_cached(
        "UPDATE runner_slot SET state = 'stop_pending' WHERE instance_kind = 'job' AND instance_id = ?1",
    )?
    .execute([assignment])?;
    tx.prepare_cached(
        "UPDATE object_upload_slot SET state = 'revoked' WHERE holder_kind = 'job' AND holder_id = ?1 AND state <> 'bound'",
    )?
    .execute([assignment])?;
    tx.prepare_cached(
        "UPDATE self_verify_grant SET state = 'revoked' WHERE assignment_id = ?1 AND state IN ('issued', 'claimed')",
    )?
    .execute([assignment])?;
    Ok(Some(CancelTarget {
        verifier_device_id: verifier.clone(),
        assignment_id: assignment.clone(),
        job_id: job.job_id.clone(),
        job_gen: job.job_gen,
    }))
}

/// Keeps what an assignment of the previous interface occupies before its row forgets it.
pub(crate) fn seal_legacy(tx: &Transaction<'_>, task_id: &str, cause: &str, now_ms: u64) -> Result<()> {
    let row: Option<(Option<String>, String, i64)> = tx
        .prepare_cached(
            "SELECT assigned_verifier_device_id, assignment_id, epoch FROM m3_verification_assignment WHERE task_id = ?1",
        )?
        .query_row([task_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .optional()?;
    let Some((Some(verifier), assignment, epoch)) = row else { return Ok(()) };
    if verifier.is_empty() || assignment.is_empty() {
        return Ok(());
    }
    // Each has a job id of its own, so that one release never frees the locks of another.
    let job_id = format!("legacy-{assignment}");
    let new = tx
        .prepare_cached(
            "INSERT OR IGNORE INTO verification_job_stop_pending
               (assignment_id, job_id, job_gen, verifier_device_id, home_epoch, cause, sealed_at_ms)
             VALUES (?1, ?2, 1, ?3, ?4, ?5, ?6)",
        )?
        .execute(params![assignment, job_id, verifier, epoch, cause, now_ms as i64])?;
    if new == 0 {
        return Ok(());
    }
    tx.prepare_cached(
        "INSERT OR IGNORE INTO runner_slot (instance_kind, instance_id, runner_device_id, state, since_ms)
         VALUES ('job', ?1, ?2, 'stop_pending', ?3)",
    )?
    .execute(params![assignment, verifier, now_ms as i64])?;
    put_locks(tx, "job", &job_id, crate::home_schema::ANY_REPO, &[])
}

/// The task no longer waits for a verdict. Whoever works on one has to stop and prove it.
pub(crate) fn left_verifying(tx: &Transaction<'_>, task_id: &str, cause: &str, now: Now) -> Result<()> {
    seal_legacy(tx, task_id, cause, now.wall_ms)?;
    tx.execute("DELETE FROM m3_verification_assignment WHERE task_id = ?1", [task_id])?;
    for job in jobs_where(
        tx,
        "task_id = ?1 AND job_kind = 'node_verify' AND state IN ('queued', 'assigned', 'claimed')",
        [task_id],
    )? {
        if job.state == VerificationJobState::Queued {
            set_state(tx, &job.job_id, VerificationJobState::Released)?;
        } else {
            seal(tx, &job, cause, now)?;
        }
    }
    Ok(())
}

/// After a restart or a restore no clock and no connection of the previous run counts.
pub(crate) fn seal_previous_run(tx: &Transaction<'_>, cause: &str, now: Now) -> Result<()> {
    for job in jobs_where(tx, "state IN ('assigned', 'claimed')", [])? {
        seal(tx, &job, cause, now)?;
    }
    let tasks: Vec<String> = tx
        .prepare_cached("SELECT task_id FROM m3_verification_assignment WHERE assignment_id <> ''")?
        .query_map([], |r| r.get(0))?
        .collect::<std::result::Result<_, _>>()?;
    for task in tasks {
        seal_legacy(tx, &task, cause, now.wall_ms)?;
        clear_legacy(tx, &task)?;
    }
    tx.execute("DELETE FROM feed_snapshot", [])?;
    Ok(())
}

pub(crate) fn clear_legacy(tx: &Transaction<'_>, task_id: &str) -> Result<()> {
    tx.prepare_cached(
        "UPDATE m3_verification_assignment
         SET assigned_verifier_device_id = NULL, assignment_id = '', dispatched_at_ms = 0 WHERE task_id = ?1",
    )?
    .execute([task_id])?;
    Ok(())
}

// --------------------------------------------------------------- authorisation

fn session_of(conn: &Connection, state: &HomeState, job: &VerificationJob) -> Result<Option<String>> {
    if let Some(task) = job.task_id.as_ref().and_then(|t| state.tasks.get(t)) {
        return Ok(Some(task.session.clone()));
    }
    let Some(graph) = &job.graph_id else { return Ok(None) };
    Ok(conn
        .prepare_cached("SELECT session FROM task_graph WHERE graph_id = ?1")?
        .query_row([graph], |r| r.get(0))
        .optional()?)
}

/// Paired, not revoked, may execute, and may see the session. An unknown session is no session.
fn device_may_execute(state: &HomeState, device: &str, session: Option<&str>) -> bool {
    state.devices.get(device).is_some_and(|d| {
        !d.revoked && d.roles.contains(&Role::Execute) && session.is_some_and(|s| d.access.covers(s))
    })
}

/// Whether what the job is about is still what the workspace waits for.
fn subject_is_current(conn: &Connection, state: &HomeState, job: &VerificationJob) -> Result<bool> {
    if let (Some(graph), Some(version)) = (&job.graph_id, job.graph_version) {
        let row: Option<(i64, i64, Option<i64>)> = conn
            .prepare_cached(
                "SELECT graph_version, state, integration_gen FROM task_graph WHERE graph_id = ?1",
            )?
            .query_row([graph], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional()?;
        let over = [
            GraphStatusProto::CancelRequested,
            GraphStatusProto::Cancelled,
            GraphStatusProto::Failed,
            GraphStatusProto::Published,
        ];
        if !row.is_some_and(|(v, s, igen)| {
            let gen_ok = match job.job_kind {
                VerificationJobKind::BuildCandidate | VerificationJobKind::IntegrateGraph => {
                    igen.map(|g| g as u64) == job.integration_gen
                }
                VerificationJobKind::NodeVerify | VerificationJobKind::ComposeBaseline => true,
            };
            v as u64 == version && !over.iter().any(|o| *o as i64 == s) && gen_ok
        }) {
            return Ok(false);
        }
    }
    if let Some(key) = &job.task_publish_key {
        let row: Option<(String, Option<i64>)> = conn
            .prepare_cached("SELECT task_id, integration_gen FROM task_publish WHERE task_publish_key = ?1")?
            .query_row([key], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        let same = |(task, generation): (String, Option<i64>)| {
            Some(task) == job.task_id && generation.map(|g| g as u64) == job.integration_gen
        };
        if !row.is_some_and(same) {
            return Ok(false);
        }
    }
    if job.job_kind == VerificationJobKind::NodeVerify {
        return Ok(job.task_id.as_ref().and_then(|t| state.tasks.get(t)).is_some_and(|t| {
            t.state == TaskState::Verifying
                && Some(t.rev) == job.task_rev
                && t.last_attempt == job.attempt_id
                && Some(manifest_digest(&t.manifest)) == job.manifest_digest
        }));
    }
    Ok(true)
}

/// Tasks name their manifest by digest, or, in the oldest ones, spell it out.
fn manifest_digest(manifest: &str) -> String {
    let lower = manifest.to_ascii_lowercase();
    if is_object_digest(&lower) { lower } else { hex(&sha256(manifest.as_bytes())) }
}

enum Authority {
    Granted(Box<VerificationJob>),
    Refused(JobRefusal),
    /// Found out just now that it is over; the caller commits the seal.
    Expired(Option<CancelTarget>),
}

/// The one check behind claim, renewal, first report, uploads and every read of an object.
fn check_job_authority(
    tx: &Transaction<'_>,
    state: &HomeState,
    id: &VerificationJobIdentity,
    device: &str,
    wanted: VerificationJobState,
    now: Now,
) -> Result<Authority> {
    let refuse = |r| Ok(Authority::Refused(r));
    let stale = || Ok(Authority::Refused(JobRefusal::AssignmentStale { cancel: None }));
    if id.assignment_id.is_empty() {
        return refuse(JobRefusal::InvalidMessage("no assignment id".into()));
    }
    if device != id.verifier_device_id {
        return refuse(JobRefusal::PermissionDenied("the frame names another device".into()));
    }
    let Some(ws) = state.workspace.as_ref() else { return refuse(JobRefusal::HomeReadOnly) };
    let Some(job) = load_job(tx, "assignment_id", &id.assignment_id)? else { return stale() };
    if job.verifier_device_id.as_deref() != Some(device) {
        return refuse(JobRefusal::PermissionDenied("assigned to another device".into()));
    }
    if !matches!(job.state, VerificationJobState::Assigned | VerificationJobState::Claimed) {
        return stale();
    }
    // From here on the assignment is live, so what ends it has to be recorded.
    if ws.mode != HomeMode::Active {
        return refuse(JobRefusal::HomeReadOnly);
    }
    let over = if job.home_epoch != Some(ws.epoch) {
        Some("home_restarted")
    } else if !device_may_execute(state, device, session_of(tx, state, &job)?.as_deref()) {
        Some("revoked")
    } else if job.policy_generation != ws.policy_generation {
        Some("policy_changed")
    } else if !subject_is_current(tx, state, &job)? {
        Some("superseded")
    } else if job.expires_at_mono.is_none_or(|at| now.mono_ms >= at) {
        Some("expired")
    } else {
        None
    };
    if let Some(cause) = over {
        return Ok(Authority::Expired(seal(tx, &job, cause, now)?));
    }
    if identity_of(&job, &ws.home_id) != *id {
        return refuse(JobRefusal::InvalidMessage("the identity differs from the live assignment".into()));
    }
    if job.state != wanted {
        return refuse(JobRefusal::InvalidMessage(format!("the job is {}", job.state.as_str())));
    }
    Ok(Authority::Granted(Box::new(job)))
}

fn identity_of(job: &VerificationJob, home_id: &str) -> VerificationJobIdentity {
    VerificationJobIdentity {
        home_id: home_id.to_owned(),
        home_epoch: job.home_epoch.unwrap_or_default(),
        job_id: job.job_id.clone(),
        job_gen: job.job_gen,
        assignment_id: job.assignment_id.clone().unwrap_or_default(),
        job_kind: job.job_kind,
        graph_id: job.graph_id.clone(),
        graph_version: job.graph_version,
        node_id: job.node_id.clone(),
        task_publish_key: job.task_publish_key.clone(),
        task_id: job.task_id.clone(),
        attempt_id: job.attempt_id.clone(),
        task_rev: job.task_rev,
        manifest_digest: job.manifest_digest.clone(),
        integration_gen: job.integration_gen,
        verifier_device_id: job.verifier_device_id.clone().unwrap_or_default(),
        policy_generation: job.policy_generation,
        input_digest: job.input_digest.clone(),
    }
}

// ----------------------------------------------------------- machines and trust

fn host_of(conn: &Connection, device: &str) -> Result<Option<(String, u64)>> {
    Ok(conn
        .prepare_cached("SELECT host_id, binding_gen FROM device_host WHERE device_id = ?1")?
        .query_row([device], |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u64)))
        .optional()?)
}

fn upstream_devices(conn: &Connection, job_id: &str) -> Result<Vec<String>> {
    let mut st = conn.prepare_cached(
        "SELECT device_id FROM verification_job_upstream WHERE job_id = ?1 ORDER BY device_id",
    )?;
    let rows = st.query_map([job_id], |r| r.get(0))?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// Machines of the upstream devices; `None` if one of them, or all, are unknown.
fn upstream_hosts(conn: &Connection, job_id: &str) -> Result<Option<BTreeSet<String>>> {
    let mut hosts = BTreeSet::new();
    for device in upstream_devices(conn, job_id)? {
        match host_of(conn, &device)? {
            Some((host, _)) => hosts.insert(host),
            None => return Ok(None),
        };
    }
    let frozen: Option<(String, String, u64)> = conn
        .query_row(
            "SELECT json_extract(a.body, '$.runner'), json_extract(a.body, '$.host_id'),
                json_extract(a.body, '$.host_binding_gen')
         FROM verification_job j JOIN attempt a ON a.id = j.attempt_id WHERE j.job_id = ?1",
            [job_id],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get::<_, Option<String>>(1)?.unwrap_or_default(),
                    row.get::<_, Option<i64>>(2)?.unwrap_or_default() as u64,
                ))
            },
        )
        .optional()?;
    if let Some((device, host, generation)) = frozen
        && !host.is_empty()
        && host_of(conn, &device)? != Some((host, generation))
    {
        return Ok(None);
    }
    Ok((!hosts.is_empty()).then_some(hosts))
}

pub(crate) fn load_host_bindings(conn: &Connection, state: &mut HomeState) -> Result<()> {
    let mut statement = conn.prepare_cached(
        "SELECT d.device_id, d.host_id, d.binding_gen, h.os_family FROM device_host d JOIN host h USING (host_id)",
    )?;
    let rows = statement.query_map([], |row| {
        Ok(HostBinding {
            device: row.get(0)?,
            host_id: row.get(1)?,
            binding_gen: row.get::<_, i64>(2)? as u64,
            is_mac: row.get::<_, String>(3)? == "macos",
            can_verify: false,
            history_access: false,
        })
    })?;
    for binding in rows {
        let binding = binding?;
        state.unified.hosts.insert(binding.device.clone(), binding);
    }
    Ok(())
}

fn eligibility(
    conn: &Connection,
    state: &HomeState,
    job: &VerificationJob,
    verifier: &str,
    online: &[OnlineVerifier],
) -> Result<VerifierEligibility> {
    let (Some((host, _)), Some(upstream)) = (host_of(conn, verifier)?, upstream_hosts(conn, &job.job_id)?)
    else {
        return Ok(VerifierEligibility::HostUnbound);
    };
    if !upstream.contains(&host) {
        return Ok(VerifierEligibility::Independent);
    }
    let session = session_of(conn, state, job)?;
    let (mut independent, mut macs) = (false, BTreeSet::new());
    for o in online {
        if !o.can_verify || !o.toolchain_ok || !device_may_execute(state, &o.device_id, session.as_deref()) {
            continue;
        }
        let Some((h, _)) = host_of(conn, &o.device_id)? else { continue };
        independent |= !upstream.contains(&h);
        if o.is_mac && state.unified.hosts.get(&o.device_id).is_some_and(|binding| binding.is_mac) {
            macs.insert(h);
        }
    }
    Ok(if independent {
        VerifierEligibility::SameHost
    } else if macs.len() == 1 && macs.contains(&host) {
        VerifierEligibility::SelfVerifySingleHost
    } else {
        VerifierEligibility::NoIndependentVerifier
    })
}

fn policy(conn: &Connection) -> Result<WorkspacePolicy> {
    let row = conn
        .prepare_cached(
            "SELECT policy_generation, allow_single_host_self_verify FROM workspace_policy WHERE id = 1",
        )?
        .query_row([], |r| {
            Ok(WorkspacePolicy {
                policy_generation: r.get::<_, i64>(0)? as u64,
                allow_single_host_self_verify: r.get(1)?,
            })
        })
        .optional()?;
    Ok(row.unwrap_or(WorkspacePolicy { policy_generation: 0, allow_single_host_self_verify: false }))
}

/// Attempts whose results the job builds on.
fn upstream_attempts(conn: &Connection, job: &VerificationJob) -> Result<Vec<String>> {
    if let Some(a) = job.attempt_id.as_ref().filter(|_| job.job_kind == VerificationJobKind::NodeVerify) {
        return Ok(vec![a.clone()]);
    }
    let mut st = conn.prepare_cached(
        "SELECT DISTINCT r.attempt_id FROM passed_receipt r WHERE r.job_kind = 'node_verify' AND r.attempt_id IS NOT NULL
           AND (r.task_id = ?1 OR r.task_id IN (SELECT coalesce(n.task_id, n.reused_from_task_id) FROM graph_node n
             WHERE n.graph_id = ?2 AND n.graph_version = ?3 AND n.is_current = 1))",
    )?;
    let rows =
        st.query_map(params![job.task_id, job.graph_id, job.graph_version.map(|v| v as i64)], |r| r.get(0))?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// The nonces of the directories those attempts ran in. `None` if one never echoed any: then
/// nothing shows that the verification will not look at the very same directory.
fn execution_nonces(conn: &Connection, job: &VerificationJob) -> Result<Option<Vec<String>>> {
    let attempts = upstream_attempts(conn, job)?;
    let mut out = vec![];
    for attempt in &attempts {
        let nonce: Option<String> = conn
            .prepare_cached(
                "SELECT nonce FROM workdir_nonce WHERE holder_kind = 'attempt' AND holder_id = ?1 AND echoed_at_ms IS NOT NULL",
            )?
            .query_row([attempt], |r| r.get(0))
            .optional()?;
        match nonce {
            Some(n) => out.push(n),
            None => return Ok(None),
        }
    }
    Ok((!out.is_empty()).then_some(out))
}

/// Everything single-host verification depends on, looked up again at each of its three gates.
fn recheck_grant(
    tx: &Transaction<'_>,
    state: &HomeState,
    job: &VerificationJob,
    facts: &VerifierFacts,
    from: &str,
    to: &str,
) -> Result<JobResult<VerificationTrust>> {
    let assignment = job.assignment_id.as_deref().unwrap_or_default();
    let verifier = job.verifier_device_id.as_deref().unwrap_or_default();
    type Grant = (String, Vec<u8>, String, i64, String, String, i64);
    let grant: Option<Grant> = tx
        .prepare_cached(
            "SELECT state, toolchain_digest, host_id, host_binding_gen, upstream_hosts_json, execution_nonces_json, policy_generation
             FROM self_verify_grant WHERE assignment_id = ?1 AND verifier_device_id = ?2 AND job_kind = ?3 AND verification_nonce = ?4",
        )?
        .query_row(params![assignment, verifier, job.job_kind.as_str(), facts.workdir_nonce], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?))
        })
        .optional()?;
    let kind = eligibility(tx, state, job, verifier, &facts.online)?;
    let Some((grant_state, toolchain, host, binding_gen, hosts, nonces, policy_gen)) = grant else {
        let any = tx.prepare_cached("SELECT 1 FROM self_verify_grant WHERE assignment_id = ?1")?;
        let mut any = any;
        return Ok(if kind == VerifierEligibility::Independent && !any.exists([assignment])? {
            Ok(VerificationTrust::IndependentVerified)
        } else {
            Err(JobRefusal::SelfVerifyForbidden("the machine is not independent and has no grant".into()))
        });
    };
    let p = policy(tx)?;
    let hosts_now = upstream_hosts(tx, &job.job_id)?;
    let problem = if !p.allow_single_host_self_verify {
        Some("the workspace does not allow it")
    } else if grant_state != from {
        Some("the grant was used or revoked")
    } else if facts.toolchain_digest.as_deref() != Some(hex(&toolchain).as_str()) {
        Some("the toolchain differs")
    } else if kind != VerifierEligibility::SelfVerifySingleHost {
        Some("another machine is online")
    } else if host_of(tx, verifier)? != Some((host, binding_gen as u64))
        || hosts_now.map(|h| serde_json::to_string(&h)).transpose()?.as_ref() != Some(&hosts)
    {
        Some("a machine was bound anew")
    } else if execution_nonces(tx, job)?.map(|n| serde_json::to_string(&n)).transpose()?.as_ref()
        != Some(&nonces)
    {
        Some("the execution directories differ")
    } else if state.workspace.as_ref().map(|w| w.policy_generation) != Some(policy_gen as u64) {
        Some("the policy changed")
    } else {
        None
    };
    if let Some(why) = problem {
        return Ok(Err(JobRefusal::SelfVerifyForbidden(why.into())));
    }
    tx.prepare_cached("UPDATE self_verify_grant SET state = ?2 WHERE assignment_id = ?1")?
        .execute([assignment, to])?;
    Ok(Ok(VerificationTrust::SelfVerifiedSingleHost))
}

/// What a receipt is worth today. Persisted monotonic downgrades (`verification_receipt_trust`)
/// are irreversible: once lowered to `SelfVerifiedSingleHost`, trust can never increase back even
/// if hosts are rebound away later.
fn receipt_trust(conn: &Connection, assignment_id: &str) -> Result<Option<VerificationTrust>> {
    let row: Option<(i64, Option<i64>, String, String)> = conn
        .prepare_cached(
            "SELECT r.trust, t.effective_trust, r.verifier_device_id, r.job_id
             FROM verification_job_receipt r
             LEFT JOIN verification_receipt_trust t ON t.assignment_id = r.assignment_id
             WHERE r.assignment_id = ?1",
        )?
        .query_row([assignment_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .optional()?;
    let Some((stored, effective, verifier, job_id)) = row else { return Ok(None) };
    let mut trust = VerificationTrust::from_stored(stored);
    if let Some(eff) = effective {
        trust = trust.min(VerificationTrust::from_stored(eff));
    }
    let independent = match (host_of(conn, &verifier)?, upstream_hosts(conn, &job_id)?) {
        (Some((host, _)), Some(upstream)) => !upstream.contains(&host),
        _ => false,
    };
    if !independent {
        trust = trust.min(VerificationTrust::SelfVerifiedSingleHost);
    }
    Ok(Some(trust))
}

/// Persists irreversible monotonic trust downgrades to `SelfVerifiedSingleHost` whenever a host
/// rebinding reveals host overlap with an upstream executor, and propagates that downgrade to all
/// derived downstream receipts, `graph_node.trust`, and `task_graph.trust`.
fn downgrade_receipts_after_host_rebind(tx: &Transaction<'_>, device_id: &str, now: Now) -> Result<()> {
    let candidates: Vec<(String, String, String)> = {
        let mut st = tx.prepare(
            "SELECT r.assignment_id, r.verifier_device_id, r.job_id
             FROM verification_job_receipt r
             WHERE r.verifier_device_id = ?1
                OR EXISTS (SELECT 1 FROM verification_job_upstream u WHERE u.job_id = r.job_id AND u.device_id = ?1)",
        )?;
        let rows = st.query_map([device_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        rows.collect::<std::result::Result<_, _>>()?
    };

    let mut downgraded_any = false;
    for (assignment_id, verifier, job_id) in candidates {
        let independent = match (host_of(tx, &verifier)?, upstream_hosts(tx, &job_id)?) {
            (Some((host, _)), Some(upstream)) => !upstream.contains(&host),
            _ => false,
        };
        if !independent {
            downgrade_one_receipt(tx, &assignment_id, "host_rebound_overlap", now)?;
            downgraded_any = true;
        }
    }

    if downgraded_any {
        propagate_trust_downgrades(tx, now)?;
    }
    Ok(())
}

fn downgrade_one_receipt(tx: &Transaction<'_>, assignment_id: &str, reason: &str, now: Now) -> Result<bool> {
    let self_trust = VerificationTrust::SelfVerifiedSingleHost.stored();
    let changed = tx.execute(
        "INSERT INTO verification_receipt_trust (assignment_id, effective_trust, downgraded_at_ms, downgrade_reason)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT (assignment_id) DO UPDATE SET
           effective_trust = min(verification_receipt_trust.effective_trust, excluded.effective_trust),
           downgraded_at_ms = COALESCE(verification_receipt_trust.downgraded_at_ms, excluded.downgraded_at_ms),
           downgrade_reason = CASE WHEN verification_receipt_trust.downgrade_reason = '' THEN excluded.downgrade_reason ELSE verification_receipt_trust.downgrade_reason END
         WHERE verification_receipt_trust.effective_trust > excluded.effective_trust",
        params![assignment_id, self_trust, now.wall_ms as i64, reason],
    )?;
    Ok(changed > 0)
}

/// Propagates any `effective_trust == SelfVerifiedSingleHost` receipt downgrade transitively to
/// downstream `build_candidate` / `integrate_graph` receipts, `graph_node.trust`, and `task_graph.trust`.
fn propagate_trust_downgrades(tx: &Transaction<'_>, now: Now) -> Result<()> {
    let self_trust = VerificationTrust::SelfVerifiedSingleHost.stored();
    loop {
        let mut changed = false;
        // 1. Downgrade graph_node.trust where the node's task has a downgraded node_verify receipt.
        changed |= tx.execute(
            "UPDATE graph_node SET trust = ?1
             WHERE trust > ?1
               AND EXISTS (
                 SELECT 1 FROM verification_job_receipt r
                 JOIN verification_receipt_trust t USING (assignment_id)
                 WHERE t.effective_trust <= ?1
                   AND r.task_id IN (graph_node.task_id, graph_node.reused_from_task_id)
               )",
            [self_trust],
        )? > 0;

        // 2. Downgrade task_graph.trust where any node or receipt for (graph_id, graph_version) is downgraded.
        changed |= tx.execute(
            "UPDATE task_graph SET trust = ?1
             WHERE trust > ?1
               AND (
                 EXISTS (
                   SELECT 1 FROM graph_node n
                   WHERE n.graph_id = task_graph.graph_id AND n.graph_version = task_graph.graph_version
                     AND n.is_current = 1 AND n.trust = ?1
                 )
                 OR EXISTS (
                   SELECT 1 FROM verification_job_receipt r
                   JOIN verification_receipt_trust t USING (assignment_id)
                   WHERE t.effective_trust <= ?1
                     AND r.graph_id = task_graph.graph_id AND r.graph_version = task_graph.graph_version
                 )
               )",
            [self_trust],
        )? > 0;

        // 3. Downgrade downstream receipts sharing (graph_id, graph_version) or task_publish_key/task_id
        //    with an already-downgraded upstream receipt or graph_node.
        let downstream: Vec<String> = {
            let mut st = tx.prepare(
                "SELECT r.assignment_id
                 FROM verification_job_receipt r
                 LEFT JOIN verification_receipt_trust t ON t.assignment_id = r.assignment_id
                 WHERE min(r.trust, coalesce(t.effective_trust, r.trust)) > ?1
                   AND (
                     (r.graph_id IS NOT NULL AND EXISTS (
                       SELECT 1 FROM task_graph g
                       WHERE g.graph_id = r.graph_id AND g.graph_version = r.graph_version AND g.trust = ?1
                     ))
                     OR (r.graph_id IS NOT NULL AND EXISTS (
                       SELECT 1 FROM verification_job_receipt u
                       JOIN verification_receipt_trust ut USING (assignment_id)
                       WHERE ut.effective_trust <= ?1
                         AND u.graph_id = r.graph_id AND u.graph_version = r.graph_version
                     ))
                     OR (r.task_publish_key IS NOT NULL AND EXISTS (
                       SELECT 1 FROM task_publish p
                       JOIN verification_job_receipt u ON u.task_id = p.task_id
                       JOIN verification_receipt_trust ut USING (assignment_id)
                       WHERE p.task_publish_key = r.task_publish_key AND ut.effective_trust <= ?1
                     ))
                     OR (r.task_id IS NOT NULL AND EXISTS (
                       SELECT 1 FROM verification_job_receipt u
                       JOIN verification_receipt_trust ut USING (assignment_id)
                       WHERE u.task_id = r.task_id AND ut.effective_trust <= ?1
                     ))
                   )",
            )?;
            let rows = st.query_map([self_trust], |r| r.get(0))?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        for assignment_id in downstream {
            if downgrade_one_receipt(tx, &assignment_id, "upstream_trust_downgraded", now)? {
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    Ok(())
}

/// The weakest link among everything the job builds on.
fn ancestor_trust(conn: &Connection, job: &VerificationJob) -> Result<VerificationTrust> {
    let mut trust = VerificationTrust::IndependentVerified;
    let mut st = conn.prepare_cached(
        "SELECT r.assignment_id FROM passed_receipt r WHERE r.job_id <> ?1 AND (
           (r.graph_id = ?2 AND r.graph_version = ?3)
           OR r.task_id IN (SELECT coalesce(n.task_id, n.reused_from_task_id) FROM graph_node n
             WHERE n.graph_id = ?2 AND n.graph_version = ?3 AND n.is_current = 1)
           OR (?4 IS NOT NULL AND r.task_id = ?5))",
    )?;
    let ids: Vec<String> = st
        .query_map(
            params![
                job.job_id,
                job.graph_id,
                job.graph_version.map(|v| v as i64),
                job.task_publish_key,
                job.task_id
            ],
            |r| r.get(0),
        )?
        .collect::<std::result::Result<_, _>>()?;
    for id in ids {
        trust = trust.min(receipt_trust(conn, &id)?.unwrap_or(VerificationTrust::SelfVerifiedSingleHost));
    }
    let weakest: Option<i64> = conn
        .prepare_cached(
            "SELECT min(trust) FROM graph_node WHERE graph_id = ?1 AND graph_version = ?2 AND is_current = 1 AND trust > 0",
        )?
        .query_row(params![job.graph_id, job.graph_version.map(|v| v as i64)], |r| r.get(0))?;
    Ok(weakest.map_or(trust, |t| trust.min(VerificationTrust::from_stored(t))))
}

// --------------------------------------------------------------------- results

struct Verdict {
    outcome: &'static str,
    /// `passed`, `composed` or `merge_conflict`: something others will build on.
    conclusive: bool,
    candidate_sha: Option<String>,
}

fn text<'a>(v: &'a Value, field: &str) -> Option<&'a str> {
    v.get(field).and_then(Value::as_str).filter(|s| !s.is_empty())
}

fn is_commit(s: &str) -> bool {
    matches!(s.len(), 40 | 64) && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn oid_len_for_format(object_format: &str) -> Option<usize> {
    match object_format {
        "sha1" => Some(40),
        "sha256" => Some(64),
        _ => None,
    }
}

fn is_commit_for_format(s: &str, object_format: &str) -> bool {
    oid_len_for_format(object_format) == Some(s.len())
        && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Resolves the frozen `git_object_format` (`"sha1"` or `"sha256"`) from the frozen job input,
/// referenced `baseline_manifest`, or `repo_binding` table, falling back to `expected_commit`'s
/// length when no explicit format was frozen — and strictly enforcing OID length consistency.
fn resolve_object_format(
    tx: &Transaction<'_>,
    objects: &ObjectStore,
    job: &VerificationJob,
    input: &Value,
    expected_commit: &str,
) -> Result<std::result::Result<&'static str, String>> {
    let mut explicit: Vec<&'static str> = vec![];
    let mut accept_fmt = |raw: &str| -> std::result::Result<(), String> {
        match raw {
            "sha1" => {
                explicit.push("sha1");
                Ok(())
            }
            "sha256" => {
                explicit.push("sha256");
                Ok(())
            }
            other => Err(format!("unsupported git_object_format '{other}'")),
        }
    };
    if let Some(raw) = text(input, "git_object_format").or(text(input, "object_format"))
        && let Err(e) = accept_fmt(raw)
    {
        return Ok(Err(e));
    }
    if let Some(bm_sha) = text(input, "baseline_manifest_sha256").filter(|s| is_object_digest(s))
        && let Ok(bm_bytes) = objects.get(bm_sha)
        && let Ok(bm) = serde_json::from_slice::<Value>(&bm_bytes)
        && let Some(raw) = text(&bm, "git_object_format").or(text(&bm, "object_format"))
        && let Err(e) = accept_fmt(raw)
    {
        return Ok(Err(e));
    }
    let scope_repo: Option<String> = tx
        .prepare_cached("SELECT repo_id FROM verification_job_scope WHERE job_id = ?1")?
        .query_row([&job.job_id], |r| r.get(0))
        .optional()?;
    if let Some(repo_id) = scope_repo {
        let bound_fmt: Option<String> = tx
            .prepare_cached("SELECT object_format FROM repo_binding WHERE repo_id = ?1 LIMIT 1")?
            .query_row([&repo_id], |r| r.get(0))
            .optional()?;
        if let Some(raw) = bound_fmt
            && let Err(e) = accept_fmt(&raw)
        {
            return Ok(Err(e));
        }
    }
    let fmt = if let Some(&first) = explicit.first() {
        if explicit.iter().any(|&f| f != first) {
            return Ok(Err("conflicting git_object_format across input, manifest, and repo_binding".into()));
        }
        first
    } else if expected_commit.len() == 64 {
        "sha256"
    } else if expected_commit.len() == 40 {
        "sha1"
    } else {
        return Ok(Err("commit OID length matches neither sha1 (40) nor sha256 (64)".into()));
    };
    if !is_commit_for_format(expected_commit, fmt) {
        return Ok(Err(format!(
            "commit OID '{}' length does not match frozen git_object_format '{}'",
            expected_commit, fmt
        )));
    }
    Ok(Ok(fmt))
}

/// Computes the canonical `test_digest` bound to `(candidate_sha, exit_code, sha256(verify_log))`.
/// Both `BuildCandidate` and `IntegrateGraph` recompute and verify this against the committed
/// `VerifyLog` bytes before recording a passing receipt.
pub fn compute_test_digest(candidate_sha: &str, exit_code: i64, log_bytes: &[u8]) -> [u8; 32] {
    framed_digest(
        "wovra/verify-test-digest/v1",
        &[candidate_sha.as_bytes(), &exit_code.to_be_bytes(), &sha256(log_bytes)],
    )
}

struct VerifiedCommit {
    tree_sha: String,
    parents: Vec<String>,
}

/// Parses a Git bundle header, verifies it carries a real Git PACK payload (`PACK` magic,
/// version 2/3, non-zero object count), and runs `git bundle verify` + `git bundle unbundle` +
/// `git fsck --full --strict --connectivity-only` + `git cat-file -p <commit>` in an isolated
/// temporary bare repository to prove complete object closure and extract the real `tree` and
/// ordered `parent` OIDs.
fn verify_git_bundle(
    bytes: &[u8],
    expected_commit: &str,
    object_format: &str,
    exact_single_head: bool,
    prereq_bundles: &[Vec<u8>],
) -> std::result::Result<VerifiedCommit, String> {
    if oid_len_for_format(object_format).is_none() {
        return Err(format!("unsupported git_object_format '{object_format}'"));
    }
    if !is_commit_for_format(expected_commit, object_format) {
        return Err(format!("expected commit OID length does not match git_object_format '{object_format}'"));
    }

    // 1. Parse header lines and locate the PACK payload after the blank line separator.
    let mut pos = 0usize;
    let mut first_line = true;
    let mut heads = vec![];
    let mut pack_offset = None;
    let mut advertised_format: Option<String> = None;
    while pos < bytes.len() {
        let rel_nl = bytes[pos..].iter().position(|b| *b == b'\n').ok_or("git bundle header truncated")?;
        let line = &bytes[pos..pos + rel_nl];
        pos += rel_nl + 1;
        if first_line {
            first_line = false;
            if !matches!(line, b"# v2 git bundle" | b"# v3 git bundle") {
                return Err("not a v2/v3 git bundle header".into());
            }
            continue;
        }
        if line.is_empty() {
            pack_offset = Some(pos);
            break;
        }
        if line.starts_with(b"@") {
            let cap = std::str::from_utf8(line).map_err(|_| "non-utf8 git bundle capability")?;
            if let Some(fmt) = cap.strip_prefix("@object-format=") {
                advertised_format = Some(fmt.to_owned());
            }
            continue;
        }
        if line.starts_with(b"-") {
            let prereq = std::str::from_utf8(&line[1..]).map_err(|_| "non-utf8 git bundle prereq")?;
            let oid = prereq.split(' ').next().unwrap_or("");
            if !is_commit_for_format(oid, object_format) {
                return Err(format!("prereq oid '{oid}' does not match git_object_format '{object_format}'"));
            }
            continue;
        }
        let s = std::str::from_utf8(line).map_err(|_| "non-utf8 git bundle head")?;
        let oid = s.split(' ').next().unwrap_or("");
        if !is_commit_for_format(oid, object_format) {
            return Err(format!(
                "invalid head oid '{oid}' for git_object_format '{object_format}' in git bundle"
            ));
        }
        heads.push(oid.to_owned());
    }
    let Some(pack_start) = pack_offset else {
        return Err("git bundle missing blank-line header terminator".into());
    };
    if let Some(adv) = advertised_format.as_deref()
        && adv != object_format
    {
        return Err(format!("git bundle advertised @object-format={adv} but expected '{object_format}'"));
    }
    if object_format == "sha256" && advertised_format.as_deref() != Some("sha256") {
        return Err("sha256 git bundle must advertise @object-format=sha256".into());
    }
    if exact_single_head {
        if heads != [expected_commit] {
            return Err("git bundle does not hold exactly the expected candidate head".into());
        }
    } else if !heads.iter().any(|h| h == expected_commit) {
        return Err("git bundle does not advertise the expected commit head".into());
    }

    // 2. Verify real Git PACK header exists (reject header-only stubs with no pack!).
    let pack = &bytes[pack_start..];
    if pack.len() < 32 || &pack[..4] != b"PACK" {
        return Err("git bundle has no valid PACK payload".into());
    }
    let pack_version = u32::from_be_bytes([pack[4], pack[5], pack[6], pack[7]]);
    let obj_count = u32::from_be_bytes([pack[8], pack[9], pack[10], pack[11]]);
    if !matches!(pack_version, 2 | 3) || obj_count == 0 {
        return Err(format!(
            "git bundle has invalid PACK version ({pack_version}) or zero objects ({obj_count})"
        ));
    }

    // 3. Verify pack integrity, full object closure, and commit tree/parents in an isolated temp bare repo
    //    initialized with the exact frozen `git_object_format` (`sha1` or `sha256`).
    let tmp = tempfile::tempdir().map_err(|e| format!("tempdir for git verify failed: {e}"))?;
    let repo_dir = tmp.path().join("repo.git");
    let empty_cfg = tmp.path().join("gitconfig");
    std::fs::write(&empty_cfg, b"").map_err(|e| format!("write gitconfig failed: {e}"))?;

    let git = |args: &[&str]| -> std::result::Result<String, String> {
        let mut cmd = std::process::Command::new("git");
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        let out = cmd
            .args(args)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", &empty_cfg)
            .env("GIT_TERMINAL_PROMPT", "0")
            .output()
            .map_err(|e| format!("failed to spawn git: {e}"))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(format!("git {} failed: {}", args.join(" "), stderr.trim()));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    };

    let repo_str = repo_dir.to_string_lossy().into_owned();
    let fmt_flag = format!("--object-format={object_format}");
    git(&["init", "--bare", "--quiet", &fmt_flag, &repo_str])?;

    for (idx, base_bytes) in prereq_bundles.iter().enumerate() {
        let base_path = tmp.path().join(format!("base-{idx}.bundle"));
        std::fs::write(&base_path, base_bytes).map_err(|e| format!("write base bundle failed: {e}"))?;
        let base_str = base_path.to_string_lossy().into_owned();
        let _ = git(&["--git-dir", &repo_str, "bundle", "unbundle", &base_str]);
    }

    let bundle_path = tmp.path().join("target.bundle");
    std::fs::write(&bundle_path, bytes).map_err(|e| format!("write bundle failed: {e}"))?;
    let bundle_str = bundle_path.to_string_lossy().into_owned();

    git(&["--git-dir", &repo_str, "bundle", "verify", &bundle_str])?;
    git(&["--git-dir", &repo_str, "bundle", "unbundle", &bundle_str])?;
    git(&["--git-dir", &repo_str, "fsck", "--full", "--strict", "--connectivity-only"])?;
    // Ensure every reachable object from expected_commit is actually present and readable.
    git(&["--git-dir", &repo_str, "rev-list", "--objects", expected_commit])?;

    let commit_raw = git(&["--git-dir", &repo_str, "cat-file", "-p", expected_commit])?;
    let mut tree_sha = None;
    let mut parents = vec![];
    for line in commit_raw.lines() {
        if line.is_empty() {
            break;
        }
        if let Some(t) = line.strip_prefix("tree ") {
            tree_sha = Some(t.trim().to_owned());
        } else if let Some(p) = line.strip_prefix("parent ") {
            let p_oid = p.trim();
            if !is_commit_for_format(p_oid, object_format) {
                return Err(format!(
                    "parent OID '{p_oid}' does not match git_object_format '{object_format}'"
                ));
            }
            parents.push(p_oid.to_owned());
        }
    }
    let Some(tree_sha) = tree_sha.filter(|s| is_commit_for_format(s, object_format)) else {
        return Err(format!("commit in git bundle has no valid {object_format} tree OID"));
    };
    Ok(VerifiedCommit { tree_sha, parents })
}

/// Loads any prerequisite root/baseline bundles named in `input` so incremental bundles can verify.
fn load_prereq_bundles(objects: &ObjectStore, input: &Value) -> Vec<Vec<u8>> {
    let mut out = vec![];
    if let Some(bm_sha) = text(input, "baseline_manifest_sha256").filter(|s| is_object_digest(s))
        && let Ok(bm_bytes) = objects.get(bm_sha)
        && let Ok(bm) = serde_json::from_slice::<Value>(&bm_bytes)
    {
        for field in ["root_bundle_sha256", "composed_bundle_sha256"] {
            if let Some(b_sha) = text(&bm, field).filter(|s| is_object_digest(s))
                && let Ok(b_bytes) = objects.get(b_sha)
            {
                out.push(b_bytes);
            }
        }
    }
    out
}

/// Checks a result against what its kind has to prove. Fields that do not belong to the kind
/// are refused as well, so that nobody relies on them.
fn check_result(
    tx: &Transaction<'_>,
    objects: &ObjectStore,
    job: &VerificationJob,
    result: &Value,
) -> Result<std::result::Result<Verdict, String>> {
    let Some(map) = result.as_object() else { return Ok(Err("the result is not an object".into())) };
    let allowed: &[&str] = match job.job_kind {
        VerificationJobKind::NodeVerify => &[
            "passed",
            "exit_code",
            "result_commit",
            "log_object_sha256",
            "tree_sha",
            "baseline_commit",
            "template_digest",
            "summary",
        ],
        VerificationJobKind::ComposeBaseline => &[
            "outcome",
            "composed_commit",
            "tree_sha",
            "composed_bundle_sha256",
            "conflict_manifest_sha256",
            "failure_code",
        ],
        VerificationJobKind::BuildCandidate => &[
            "candidate_sha",
            "tree_sha",
            "candidate_bundle_sha256",
            "diff_object_sha256",
            "diff_complete",
            "test_digest",
            "exit_code",
            "log_object_sha256",
            "passed",
            "summary",
        ],
        VerificationJobKind::IntegrateGraph => &[
            "candidate_sha",
            "passed",
            "exit_code",
            "test_digest",
            "log_object_sha256",
            "diff_object_sha256",
            "diff_complete",
            "summary",
        ],
    };
    if let Some(extra) = map.keys().find(|k| !allowed.contains(&k.as_str())) {
        return Ok(Err(format!("{extra} does not belong to a {} result", job.job_kind.as_str())));
    }
    // Only what this assignment uploaded itself, and only as what it was uploaded.
    let uploaded = |field: &str, kind: ObjectKind| -> Result<std::result::Result<String, String>> {
        let Some(sha) = text(result, field) else { return Ok(Err(format!("{field} is missing"))) };
        let known = tx
            .prepare_cached(
                "SELECT 1 FROM object_upload_slot WHERE holder_kind = 'job' AND holder_id = ?1 AND slot_kind = ?2
                   AND sha256 = ?3 AND state = 'committed'",
            )?
            .exists(params![job.assignment_id, kind.as_str(), sha])?;
        if !known {
            return Ok(Err(format!("{field} was not uploaded by this assignment as {}", kind.as_str())));
        }
        Ok(objects.verify_existing(sha).map(|_| sha.to_owned()).map_err(|e| format!("{field}: {e}")))
    };
    macro_rules! need {
        ($cond:expr, $why:expr) => {
            if !$cond {
                return Ok(Err($why.into()));
            }
        };
    }
    macro_rules! object {
        ($field:literal, $kind:ident) => {
            match uploaded($field, ObjectKind::$kind)? {
                Ok(sha) => sha,
                Err(why) => return Ok(Err(why)),
            }
        };
    }
    let absent = |fields: &[&str]| fields.iter().all(|f| result.get(f).is_none_or(Value::is_null));

    let verify_input_closure = || -> Result<std::result::Result<Value, String>> {
        let walk =
            crate::objects::walk([(job.input_object.clone(), ObjectKind::VerificationJobInput)], |d| {
                objects.fetch(d)
            })?;
        if !walk.missing.is_empty() || !walk.tampered.is_empty() || !walk.problems.is_empty() {
            return Ok(Err("frozen job input object closure is missing or damaged".into()));
        }
        let bytes = match objects.get(&job.input_object) {
            Ok(b) => b,
            Err(e) => return Ok(Err(format!("frozen input object unavailable: {e}"))),
        };
        let input: Value = match serde_json::from_slice(&bytes) {
            Ok(v) => v,
            Err(e) => return Ok(Err(format!("frozen input object unreadable: {e}"))),
        };
        Ok(Ok(input))
    };

    if job.job_kind == VerificationJobKind::ComposeBaseline {
        let (outcome, conclusive) = match text(result, "outcome") {
            Some("composed") => {
                let input = match verify_input_closure()? {
                    Ok(v) => v,
                    Err(why) => return Ok(Err(why)),
                };
                // Verify ordered_parents is present, non-empty, and every parent's artifact_manifest_sha256 is committed.
                let parents = input.get("ordered_parents").and_then(Value::as_array);
                need!(
                    parents.is_some_and(|p| !p.is_empty()),
                    "ordered_parents is missing or empty in frozen input"
                );
                let mut expected_parent_commits: Vec<String> = vec![];
                for parent in parents.unwrap() {
                    let Some(m_sha) =
                        text(parent, "artifact_manifest_sha256").filter(|s| is_object_digest(s))
                    else {
                        return Ok(
                            Err("ordered_parents entry missing valid artifact_manifest_sha256".into()),
                        );
                    };
                    let Ok(m_bytes) = objects.get(m_sha) else {
                        return Ok(Err(format!("ordered_parents artifact_manifest {m_sha} missing")));
                    };
                    let manifest_commit = serde_json::from_slice::<Value>(&m_bytes).ok().and_then(|mv| {
                        text(&mv, "result_commit_or_patch")
                            .or(text(&mv, "result_commit"))
                            .filter(|s| is_commit(s))
                            .map(str::to_owned)
                    });
                    let entry_commit = text(parent, "result_commit").or(text(parent, "commit"));
                    let resolved = match (entry_commit, manifest_commit) {
                        (Some(ec), Some(mc)) => {
                            if !is_commit(ec) || ec != mc {
                                return Ok(Err(
                                    "ordered_parents commit disagrees with artifact_manifest".into()
                                ));
                            }
                            mc
                        }
                        (Some(ec), None) => {
                            if !is_commit(ec) {
                                return Ok(Err("ordered_parents commit is invalid".into()));
                            }
                            ec.to_owned()
                        }
                        (None, Some(mc)) => mc,
                        (None, None) => {
                            return Ok(Err(
                                "ordered_parents entry and artifact_manifest lack a valid commit OID".into(),
                            ));
                        }
                    };
                    expected_parent_commits.push(resolved);
                }
                let Some(composed_commit) = text(result, "composed_commit").filter(|s| is_commit(s)) else {
                    return Ok(Err("composed_commit is not a commit".into()));
                };
                let obj_fmt = match resolve_object_format(tx, objects, job, &input, composed_commit)? {
                    Ok(fmt) => fmt,
                    Err(why) => return Ok(Err(why)),
                };
                let Some(expected_tree) =
                    text(result, "tree_sha").filter(|s| is_commit_for_format(s, obj_fmt))
                else {
                    return Ok(Err(format!("tree_sha is not a valid {obj_fmt} OID")));
                };
                if expected_parent_commits.iter().any(|p| !is_commit_for_format(p, obj_fmt)) {
                    return Ok(Err(format!(
                        "ordered_parents commit OID length does not match git_object_format '{obj_fmt}'"
                    )));
                }
                let bundle = object!("composed_bundle_sha256", ComposedBundle);
                let prereqs = load_prereq_bundles(objects, &input);
                let verified = match verify_git_bundle(
                    &objects.get(&bundle)?,
                    composed_commit,
                    obj_fmt,
                    false,
                    &prereqs,
                ) {
                    Ok(v) => v,
                    Err(why) => return Ok(Err(format!("composed_bundle invalid: {why}"))),
                };
                need!(
                    verified.tree_sha == expected_tree,
                    "composed_bundle commit tree_sha does not match reported tree_sha"
                );
                // Strictly require exact ordered parent equality (`actual_parents == ordered_parents`,
                // contracts §1517): never accept an extra unrequested baseline_commit parent!
                need!(
                    verified.parents == expected_parent_commits,
                    "composed_bundle commit parents do not match ordered_parents"
                );
                need!(
                    absent(&["conflict_manifest_sha256", "failure_code"]),
                    "composed, yet something failed"
                );
                ("composed", true)
            }
            Some("merge_conflict") => {
                object!("conflict_manifest_sha256", ConflictManifest);
                need!(
                    absent(&["composed_commit", "tree_sha", "composed_bundle_sha256", "failure_code"]),
                    "a conflict has no composition"
                );
                ("merge_conflict", true)
            }
            Some("failed") => {
                need!(text(result, "failure_code").is_some(), "failure_code is missing");
                need!(
                    absent(&[
                        "composed_commit",
                        "tree_sha",
                        "composed_bundle_sha256",
                        "conflict_manifest_sha256"
                    ]),
                    "a failure has no composition"
                );
                ("failed", false)
            }
            _ => return Ok(Err("outcome is missing or unknown".into())),
        };
        return Ok(Ok(Verdict { outcome, conclusive, candidate_sha: None }));
    }

    let Some(passed) = result.get("passed").and_then(Value::as_bool) else {
        return Ok(Err("passed is missing".into()));
    };
    let Some(exit_code) = result.get("exit_code").and_then(Value::as_i64) else {
        return Ok(Err("exit_code is missing".into()));
    };
    let log_sha = object!("log_object_sha256", VerifyLog);
    need!(!passed || exit_code == 0, "passed with a failing exit code");
    let mut candidate_sha = None;
    if passed {
        let input = match verify_input_closure()? {
            Ok(v) => v,
            Err(why) => return Ok(Err(why)),
        };
        match job.job_kind {
            VerificationJobKind::NodeVerify => {
                let digest = job.manifest_digest.as_deref().unwrap_or_default();
                need!(
                    text(&input, "artifact_manifest_sha256") == Some(digest),
                    "frozen input artifact_manifest_sha256 differs from job manifest_digest"
                );
                let manifest: Value = match objects.get(digest) {
                    Ok(bytes) => serde_json::from_slice(&bytes)?,
                    Err(_) => return Ok(Err("the manifest is not available".into())),
                };
                let frozen_baseline = text(&input, "baseline_commit").map(str::to_owned).or_else(|| {
                    let bm_sha = text(&input, "baseline_manifest_sha256")?;
                    let bm_bytes = objects.get(bm_sha).ok()?;
                    let bm_val: Value = serde_json::from_slice(&bm_bytes).ok()?;
                    text(&bm_val, "baseline_commit").map(str::to_owned)
                });
                let artifact = text(&manifest, "result_commit_or_patch").or(text(&manifest, "result_commit"));
                if text(&manifest, "handoff_kind") == Some("restricted_snapshot") {
                    need!(
                        input["history_access"].as_bool() == Some(false),
                        "job did not freeze a restricted snapshot"
                    );
                    let sha = text(&manifest, "bundle_or_patch_object").filter(|s| is_object_digest(s));
                    need!(
                        sha.is_some() && sha == artifact && sha == text(result, "result_commit"),
                        "restricted snapshot digest differs from the manifest"
                    );
                    need!(absent(&["tree_sha"]), "a restricted snapshot has no Git tree OID");
                    need!(
                        frozen_baseline.as_deref().is_some_and(is_commit)
                            && text(&manifest, "baseline_commit") == frozen_baseline.as_deref(),
                        "restricted snapshot differs from the frozen baseline"
                    );
                } else {
                    let commit = artifact.filter(|s| is_commit(s));
                    need!(
                        commit.is_some() && text(result, "result_commit") == commit,
                        "result_commit differs from the manifest"
                    );
                    let commit = commit.unwrap();
                    let obj_fmt = match resolve_object_format(tx, objects, job, &input, commit)? {
                        Ok(fmt) => fmt,
                        Err(why) => return Ok(Err(why)),
                    };
                    let Some(res_tree) =
                        text(result, "tree_sha").filter(|s| is_commit_for_format(s, obj_fmt))
                    else {
                        return Ok(Err(format!("tree_sha is missing or not a valid {obj_fmt} OID")));
                    };
                    if let Some(m_tree) = text(&manifest, "tree_sha") {
                        need!(res_tree == m_tree, "tree_sha differs from the manifest");
                    }
                    need!(
                        frozen_baseline.as_deref().is_some_and(|s| is_commit_for_format(s, obj_fmt)),
                        "frozen baseline_commit is missing or not a valid OID"
                    );
                }
                need!(
                    text(result, "baseline_commit") == frozen_baseline.as_deref(),
                    "baseline_commit differs from frozen baseline"
                );
                // Verify frozen template_digest.
                let frozen_template = text(&input, "template_digest")
                    .or(text(&input, "verify_template_digest"))
                    .filter(|s| is_object_digest(s));
                let Some(expected_template) = frozen_template else {
                    return Ok(Err("frozen template_digest is missing or invalid".into()));
                };
                need!(
                    text(result, "template_digest") == Some(expected_template),
                    "template_digest differs from frozen template"
                );
            }
            VerificationJobKind::BuildCandidate => {
                let Some(sha) = text(result, "candidate_sha").filter(|s| is_commit(s)) else {
                    return Ok(Err("candidate_sha is not a commit".into()));
                };
                let obj_fmt = match resolve_object_format(tx, objects, job, &input, sha)? {
                    Ok(fmt) => fmt,
                    Err(why) => return Ok(Err(why)),
                };
                let Some(expected_tree) =
                    text(result, "tree_sha").filter(|s| is_commit_for_format(s, obj_fmt))
                else {
                    return Ok(Err(format!("tree_sha is not a valid {obj_fmt} OID")));
                };
                need!(
                    result.get("diff_complete").and_then(Value::as_bool) == Some(true),
                    "diff_complete must be true for a passing candidate"
                );
                // Recompute and verify test_digest directly from committed VerifyLog bytes!
                let log_bytes = objects.get(&log_sha)?;
                let expected_test_digest = hex(&compute_test_digest(sha, exit_code, &log_bytes));
                need!(
                    text(result, "test_digest") == Some(expected_test_digest.as_str()),
                    "test_digest does not match recomputed digest over committed verify log"
                );
                let bundle = object!("candidate_bundle_sha256", CandidateBundle);
                object!("diff_object_sha256", IntegrationDiff);
                let prereqs = load_prereq_bundles(objects, &input);
                let verified = match verify_git_bundle(&objects.get(&bundle)?, sha, obj_fmt, true, &prereqs) {
                    Ok(v) => v,
                    Err(why) => return Ok(Err(format!("candidate_bundle invalid: {why}"))),
                };
                need!(
                    verified.tree_sha == expected_tree,
                    "candidate_bundle commit tree_sha does not match reported tree_sha"
                );
                candidate_sha = Some(sha.to_owned());
            }
            VerificationJobKind::IntegrateGraph => {
                let sha = text(result, "candidate_sha").filter(|s| is_commit(s));
                need!(
                    sha.is_some() && sha == text(&input, "candidate_sha"),
                    "candidate_sha is not the frozen candidate"
                );
                let sha = sha.unwrap();
                let obj_fmt = match resolve_object_format(tx, objects, job, &input, sha)? {
                    Ok(fmt) => fmt,
                    Err(why) => return Ok(Err(why)),
                };
                // Recompute and verify test_digest directly from committed VerifyLog bytes!
                let log_bytes = objects.get(&log_sha)?;
                let expected_test_digest = hex(&compute_test_digest(sha, exit_code, &log_bytes));
                need!(
                    text(result, "test_digest") == Some(expected_test_digest.as_str()),
                    "test_digest does not match recomputed digest over committed verify log"
                );
                need!(
                    result.get("diff_complete").and_then(Value::as_bool) == Some(true),
                    "diff_complete must be true for a passing integration"
                );
                // Verify candidate_bundle_sha256 from frozen input is a real valid git bundle with full object closure!
                let Some(bundle_sha) =
                    text(&input, "candidate_bundle_sha256").filter(|s| is_object_digest(s))
                else {
                    return Ok(Err("frozen input candidate_bundle_sha256 is missing".into()));
                };
                let prereqs = load_prereq_bundles(objects, &input);
                let verified =
                    match verify_git_bundle(&objects.get(bundle_sha)?, sha, obj_fmt, true, &prereqs) {
                        Ok(v) => v,
                        Err(why) => return Ok(Err(format!("frozen candidate_bundle invalid: {why}"))),
                    };
                if let Some(expected_tree) = text(&input, "tree_sha") {
                    need!(
                        is_commit_for_format(expected_tree, obj_fmt) && verified.tree_sha == expected_tree,
                        "frozen candidate_bundle tree_sha does not match frozen tree_sha"
                    );
                }
                // Strictly require frozen input diff_object_sha256 — never prefer a reported diff over frozen input!
                let Some(frozen_diff) = text(&input, "diff_object_sha256").filter(|s| is_object_digest(s))
                else {
                    return Ok(Err("frozen input diff_object_sha256 is missing".into()));
                };
                if let Some(reported_diff) = text(result, "diff_object_sha256") {
                    need!(
                        reported_diff == frozen_diff,
                        "reported diff_object_sha256 differs from frozen input diff_object_sha256"
                    );
                }
                if objects.verify_existing(frozen_diff).is_err() {
                    return Ok(Err("frozen diff_object_sha256 is missing or corrupt in ObjectStore".into()));
                }
                candidate_sha = Some(sha.to_owned());
            }
            VerificationJobKind::ComposeBaseline => {}
        }
    }
    Ok(Ok(Verdict { outcome: if passed { "passed" } else { "failed" }, conclusive: passed, candidate_sha }))
}

// ------------------------------------------------------------------------- API

/// Runs the authority check. A stale assignment is sealed and committed before returning.
macro_rules! authorised {
    ($self:ident, $tx:ident, $id:expr, $device:expr, $state:ident, $now:expr) => {
        match check_job_authority(&$tx, &$self.state, $id, $device, VerificationJobState::$state, $now)? {
            Authority::Granted(job) => *job,
            Authority::Refused(r) => return Ok(Err(r)),
            Authority::Expired(cancel) => {
                commit($tx, $self.fault)?;
                return Ok(Err(JobRefusal::AssignmentStale { cancel }));
            }
        }
    };
}

impl HomeDb {
    // ---- policy and machines

    /// The switches only an administrator of this Home can set. Files of a repository have no
    /// say: nothing here reads them.
    pub fn workspace_policy(&self) -> Result<WorkspacePolicy> {
        let mut p = policy(&self.conn)?;
        p.policy_generation =
            self.state.workspace.as_ref().map_or(p.policy_generation, |w| w.policy_generation);
        Ok(p)
    }

    /// Raises the policy generation, which ends every assignment and approval made before.
    fn bump_policy(tx: &Transaction<'_>, state: &HomeState, now: Now) -> Result<Change> {
        let mut ws = state
            .workspace
            .clone()
            .ok_or_else(|| StoreError::Corrupt("workspace is not initialised".into()))?;
        ws.policy_generation += 1;
        tx.execute(
            "INSERT INTO workspace_policy (id, policy_generation, body) VALUES (1, ?1, '{}')
             ON CONFLICT (id) DO UPDATE SET policy_generation = excluded.policy_generation",
            [ws.policy_generation as i64],
        )?;
        tx.execute(
            "UPDATE approval_v2 SET state = ?1 WHERE state IN (1, 2)",
            [v1::ApprovalState::Invalidated as i32],
        )?;
        let change = Change::Workspace(ws);
        persist(tx, &change, now)?;
        Ok(change)
    }

    pub fn set_allow_single_host_self_verify(&mut self, allow: bool, operator: &str, now: Now) -> Result<()> {
        if operator.trim().is_empty() {
            return Err(StoreError::Corrupt("a policy change needs a named operator".into()));
        }
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        if policy(&tx)?.allow_single_host_self_verify == allow {
            return Ok(());
        }
        let change = Self::bump_policy(&tx, &self.state, now)?;
        tx.execute("UPDATE workspace_policy SET allow_single_host_self_verify = ?1 WHERE id = 1", [allow])?;
        audit(&tx, now, operator, "set_single_host_self_verify", "workspace", true, &allow.to_string())?;
        commit(tx, self.fault)?;
        self.state.apply(&change);
        Ok(())
    }

    pub fn device_host(&self, device_id: &str) -> Result<Option<DeviceHost>> {
        Ok(self
            .conn
            .prepare_cached(
                "SELECT host_id, host_fingerprint, binding_gen FROM device_host WHERE device_id = ?1",
            )?
            .query_row([device_id], |r| {
                Ok(DeviceHost {
                    device_id: device_id.to_owned(),
                    host_id: r.get(0)?,
                    host_fingerprint: r.get(1)?,
                    binding_gen: r.get::<_, i64>(2)? as u64,
                })
            })
            .optional()?)
    }

    /// Records which machine a device runs on. Home issues the id. Devices with the same
    /// fingerprint share a machine, whatever the administrator chose.
    pub fn bind_device_host(
        &mut self,
        device_id: &str,
        fingerprint: &str,
        choice: &HostChoice,
        operator: &str,
        now: Now,
    ) -> Result<std::result::Result<DeviceHost, String>> {
        let hex40 = |s: &str| s.len() == 40 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if !fingerprint.strip_prefix("h1-").is_some_and(hex40) {
            return Ok(Err("the fingerprint is malformed".into()));
        }
        if operator.trim().is_empty() || !self.state.devices.contains_key(device_id) {
            return Ok(Err("needs a paired device and a named operator".into()));
        }
        let before = self.device_host(device_id)?;
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        let twin: Option<String> = tx
            .query_row(
                "SELECT host_id FROM device_host WHERE host_fingerprint = ?1 AND device_id <> ?2",
                [fingerprint, device_id],
                |r| r.get(0),
            )
            .optional()?;
        let host_id = match choice {
            HostChoice::Existing(id) => {
                if !tx.prepare_cached("SELECT 1 FROM host WHERE host_id = ?1")?.exists([id])? {
                    return Ok(Err("no such host".into()));
                }
                id.clone()
            }
            HostChoice::New { label, os_family } => {
                if twin.is_some() {
                    return Ok(Err("another device with this fingerprint is bound already".into()));
                }
                let id = random_id("h-")?;
                tx.execute(
                    "INSERT INTO host (host_id, label, os_family, confirmed_by, confirmed_at_ms) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![id, label, os_family, operator, now.wall_ms as i64],
                )?;
                id
            }
        };
        if twin.is_some_and(|t| t != host_id) {
            return Ok(Err("the fingerprint belongs to another host".into()));
        }
        if let Some(b) = &before
            && b.host_id == host_id
            && b.host_fingerprint == fingerprint
        {
            return Ok(Ok(b.clone()));
        }
        let binding_gen = before.map_or(1, |b| b.binding_gen + 1);
        tx.execute(
            "INSERT INTO device_host (device_id, host_id, host_fingerprint, binding_gen, bound_at_ms) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT (device_id) DO UPDATE SET host_id = excluded.host_id, host_fingerprint = excluded.host_fingerprint,
               binding_gen = excluded.binding_gen, bound_at_ms = excluded.bound_at_ms",
            params![device_id, host_id, fingerprint, binding_gen as i64, now.wall_ms as i64],
        )?;
        // Self-verification rests on who is where, so none of it survives a change.
        for job in jobs_where(
            &tx,
            "state IN ('assigned', 'claimed') AND assignment_id IN (SELECT assignment_id FROM self_verify_grant)",
            [],
        )? {
            seal(&tx, &job, "host_rebound", now)?;
        }
        tx.execute(
            "UPDATE self_verify_grant SET state = 'revoked' WHERE state IN ('issued', 'claimed')",
            [],
        )?;
        downgrade_receipts_after_host_rebind(&tx, device_id, now)?;
        let change = Self::bump_policy(&tx, &self.state, now)?;
        audit(&tx, now, operator, "bind_device_host", device_id, true, &host_id)?;
        commit(tx, self.fault)?;
        self.state.apply(&change);
        load_host_bindings(&self.conn, &mut self.state)?;
        Ok(Ok(DeviceHost {
            device_id: device_id.to_owned(),
            host_id,
            host_fingerprint: fingerprint.to_owned(),
            binding_gen,
        }))
    }

    /// Records the nonce of the directory an attempt ran in, once that attempt echoed it.
    pub fn record_execution_nonce(&mut self, attempt_id: &str, nonce: &str, now: Now) -> Result<()> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        tx.execute(
            "INSERT INTO workdir_nonce (nonce, holder_kind, holder_id, echoed_at_ms) VALUES (?1, 'attempt', ?2, ?3)",
            params![nonce, attempt_id, now.wall_ms as i64],
        )?;
        commit(tx, self.fault)
    }

    // ---- life of a job

    /// Queues a job. The same id with the same content is accepted again.
    pub fn create_verification_job(&mut self, new: &NewVerificationJob, now: Now) -> Result<JobResult<()>> {
        let invalid = |why: &str| Ok(Err(JobRefusal::InvalidMessage(why.into())));
        let mut upstream = new.upstream_devices.clone();
        upstream.sort();
        upstream.dedup();
        if new.job_id.is_empty() || new.repo_id.is_empty() || upstream.iter().any(String::is_empty) {
            return invalid("job, repository and upstream devices must be named");
        }
        let node = new.job_kind == VerificationJobKind::NodeVerify;
        let builds =
            matches!(new.job_kind, VerificationJobKind::BuildCandidate | VerificationJobKind::IntegrateGraph);
        let shape = new.graph_id.is_some() == new.graph_version.is_some()
            && builds == new.integration_gen.is_some()
            && match new.job_kind {
                VerificationJobKind::NodeVerify => {
                    new.task_id.is_some()
                        && new.attempt_id.is_some()
                        && new.task_rev.is_some()
                        && new.manifest_digest.is_some()
                        && new.task_publish_key.is_none()
                        && new.graph_id.is_some() == new.node_id.is_some()
                }
                VerificationJobKind::ComposeBaseline | VerificationJobKind::IntegrateGraph => {
                    new.graph_id.is_some() && new.task_publish_key.is_none()
                }
                VerificationJobKind::BuildCandidate => {
                    new.graph_id.is_some() != new.task_publish_key.is_some()
                        && (new.task_publish_key.is_none() || new.task_id.is_some())
                }
            };
        if !shape || !new.input.is_object() {
            return invalid("the identity does not fit the kind of job");
        }
        if let Some(problem) = crate::objects::child_refs(
            ObjectKind::VerificationJobInput,
            canonical_json(&new.input)?.as_bytes(),
        )
        .problems
        .first()
        {
            return invalid(problem);
        }
        let Some(ws) = self.state.workspace.as_ref() else { return Ok(Err(JobRefusal::HomeReadOnly)) };
        if ws.mode != HomeMode::Active {
            return Ok(Err(JobRefusal::HomeReadOnly));
        }
        let policy_generation = ws.policy_generation;
        let body = canonical_json(&new.input)?;
        let digest = input_digest(&body);
        let input_object = self.objects.put(body.as_bytes())?;
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        let job = VerificationJob {
            job_id: new.job_id.clone(),
            job_kind: new.job_kind,
            job_gen: 1,
            state: VerificationJobState::Queued,
            graph_id: new.graph_id.clone(),
            graph_version: new.graph_version,
            node_id: new.node_id.clone(),
            task_publish_key: new.task_publish_key.clone(),
            task_id: new.task_id.clone(),
            attempt_id: new.attempt_id.clone(),
            task_rev: new.task_rev,
            manifest_digest: new.manifest_digest.clone(),
            integration_gen: new.integration_gen,
            input_digest: hex(&digest),
            input_object,
            policy_generation,
            assignment_id: None,
            verifier_device_id: None,
            home_epoch: None,
            expires_at_mono: None,
            workdir_nonce: None,
        };
        if let Some(old) = load_job(&tx, "job_id", &new.job_id)? {
            let same = VerificationJob {
                job_gen: old.job_gen,
                state: old.state,
                policy_generation: old.policy_generation,
                assignment_id: old.assignment_id.clone(),
                verifier_device_id: old.verifier_device_id.clone(),
                home_epoch: old.home_epoch,
                expires_at_mono: old.expires_at_mono,
                workdir_nonce: old.workdir_nonce.clone(),
                ..job
            } == old
                && upstream_devices(&tx, &old.job_id)? == upstream;
            return Ok(if same { Ok(()) } else { Err(JobRefusal::IdReused) });
        }
        if !subject_is_current(&tx, &self.state, &job)? {
            return Ok(Err(JobRefusal::Superseded));
        }
        // One verdict per task revision: two open jobs could contradict each other.
        if node
            && !jobs_where(
                &tx,
                "task_id = ?1 AND task_rev = ?2 AND job_kind = 'node_verify' AND state NOT IN ('released', 'settled')",
                params![job.task_id, job.task_rev.map(|v| v as i64)],
            )?
            .is_empty()
        {
            return invalid("this revision of the task has an open job already");
        }
        register_object(&tx, &job.input_object, body.len() as u64, ObjectKind::VerificationJobInput)?;
        tx.execute(
            "INSERT INTO verification_job (job_id, job_kind, job_gen, state, graph_id, graph_version, node_id, task_publish_key,
               task_id, attempt_id, task_rev, manifest_digest, integration_gen, input_digest, input_object, policy_generation)
             VALUES (?1, ?2, 1, 'queued', ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                job.job_id,
                job.job_kind.as_str(),
                job.graph_id,
                job.graph_version.map(|v| v as i64),
                job.node_id,
                job.task_publish_key,
                job.task_id,
                job.attempt_id,
                job.task_rev.map(|v| v as i64),
                job.manifest_digest,
                job.integration_gen.map(|v| v as i64),
                &digest[..],
                job.input_object,
                policy_generation as i64
            ],
        )?;
        tx.execute(
            "INSERT INTO verification_job_scope (job_id, repo_id, allowed_paths_json) VALUES (?1, ?2, ?3)",
            params![job.job_id, new.repo_id, serde_json::to_string(&new.allowed_paths)?],
        )?;
        for device in &upstream {
            tx.execute("INSERT INTO verification_job_upstream VALUES (?1, ?2)", [&job.job_id, device])?;
        }
        audit(&tx, now, "home", "job_create", &job.job_id, true, job.job_kind.as_str())?;
        commit(tx, self.fault)?;
        Ok(Ok(()))
    }

    pub fn verification_assignment_identity(
        &self,
        assignment_id: &str,
    ) -> Result<Option<VerificationJobIdentity>> {
        Ok(load_job(&self.conn, "assignment_id", assignment_id)?
            .as_ref()
            .map(|job| identity_of(job, &self.state.ws().home_id)))
    }

    pub fn verification_assignment_view(
        &self,
        assignment_id: &str,
    ) -> Result<Option<VerificationAssignmentView>> {
        let Some(job) = load_job(&self.conn, "assignment_id", assignment_id)? else {
            return Ok(None);
        };
        let Some((session, workdir_nonce, verifier)) = session_of(&self.conn, &self.state, &job)?
            .zip(job.workdir_nonce.clone())
            .zip(job.verifier_device_id.as_deref())
            .map(|((s, w), v)| (s, w, v))
        else {
            return Ok(None);
        };
        let Some((verifier_host_id, binding_generation)) = host_of(&self.conn, verifier)? else {
            return Ok(None);
        };
        let Some(upstream_host_ids) = upstream_hosts(&self.conn, &job.job_id)? else {
            return Ok(None);
        };
        let paths: String = self.conn.query_row(
            "SELECT allowed_paths_json FROM verification_job_scope WHERE job_id = ?1",
            [&job.job_id],
            |row| row.get(0),
        )?;
        let grant: Option<(String, Vec<u8>)> = self.conn.query_row(
            "SELECT grant_id, toolchain_digest FROM self_verify_grant WHERE assignment_id = ?1 AND state IN ('issued', 'claimed')",
            [assignment_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        ).optional()?;
        let upstream_execution_nonces = execution_nonces(&self.conn, &job)?.unwrap_or_default();
        let self_verify_grant = grant.map(|(grant_id, toolchain)| {
            serde_json::json!({
                "grant_id": grant_id,
                "assignment_id": assignment_id,
                "job_kind": job.job_kind,
                "verifier_device_id": verifier,
                "host_id": verifier_host_id,
                "binding_generation": binding_generation,
                "policy_generation": job.policy_generation,
                "trusted_toolchain_digest": hex(&toolchain),
                "upstream_host_ids": upstream_host_ids,
                "upstream_execution_nonces": upstream_execution_nonces,
                "verifier_workdir_nonce": workdir_nonce,
            })
        });
        Ok(Some(VerificationAssignmentView {
            identity: identity_of(&job, &self.state.ws().home_id),
            session,
            input_object: job.input_object,
            allowed_paths: serde_json::from_str(&paths)?,
            workdir_nonce,
            verifier_host_id,
            binding_generation,
            upstream_host_ids,
            upstream_execution_nonces,
            first_upstream_device: upstream_devices(&self.conn, &job.job_id)?.into_iter().next(),
            self_verify_grant,
        }))
    }

    pub fn verification_job(&self, job_id: &str) -> Result<Option<VerificationJob>> {
        load_job(&self.conn, "job_id", job_id)
    }

    pub fn verification_jobs(&self, state: VerificationJobState) -> Result<Vec<VerificationJob>> {
        jobs_where(&self.conn, "state = ?1", [state.as_str()])
    }

    pub fn verifier_eligibility(
        &self,
        job_id: &str,
        verifier_device_id: &str,
        online: &[OnlineVerifier],
    ) -> Result<Option<VerifierEligibility>> {
        let Some(job) = self.verification_job(job_id)? else { return Ok(None) };
        eligibility(&self.conn, &self.state, &job, verifier_device_id, online).map(Some)
    }

    /// Processes a runner may be busy with: jobs, and attempts not proven to have stopped.
    fn occupied(conn: &Connection, state: &HomeState, device: &str) -> Result<u64> {
        let slots: i64 = conn
            .prepare_cached("SELECT count(*) FROM runner_slot WHERE runner_device_id = ?1")?
            .query_row([device], |r| r.get(0))?;
        let attempts: BTreeSet<&String> = state
            .tasks
            .values()
            .flat_map(|t| t.unproven.iter().chain(&t.active_attempt))
            .filter(|a| state.attempts.get(*a).is_some_and(|a| a.runner == device))
            .collect();
        Ok(slots as u64 + attempts.len() as u64)
    }

    pub fn runner_occupancy(&self, device_id: &str) -> Result<u64> {
        Self::occupied(&self.conn, &self.state, device_id)
    }

    /// Hands a queued job to a verifier. The only way to a new assignment, so every condition
    /// for starting work is checked here, in the transaction that starts it.
    pub fn dispatch_verification_job(
        &mut self,
        req: &DispatchRequest,
        now: Now,
    ) -> Result<JobResult<VerificationJobLease>> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        let Some(ws) = self.state.workspace.as_ref().filter(|w| w.mode == HomeMode::Active) else {
            return Ok(Err(JobRefusal::HomeReadOnly));
        };
        let Some(mut job) = load_job(&tx, "job_id", &req.job_id)? else {
            return Ok(Err(JobRefusal::InvalidMessage("no such job".into())));
        };
        if unproven_of_job(&tx, &job.job_id)? {
            return Ok(Err(JobRefusal::StopUnproven));
        }
        if job.state != VerificationJobState::Queued {
            return Ok(Err(JobRefusal::NotQueued));
        }
        if !subject_is_current(&tx, &self.state, &job)? {
            return Ok(Err(JobRefusal::Superseded));
        }
        if job.task_id.as_ref().and_then(|t| self.state.tasks.get(t)).is_some_and(|t| !t.unproven.is_empty())
        {
            return Ok(Err(JobRefusal::StopUnproven));
        }
        let device = req.verifier_device_id.as_str();
        if !device_may_execute(&self.state, device, session_of(&tx, &self.state, &job)?.as_deref()) {
            return Ok(Err(JobRefusal::PermissionDenied(
                "the device may not execute in this session".into(),
            )));
        }
        if !req.online.iter().any(|o| o.device_id == device && o.can_verify && o.toolchain_ok) {
            return Ok(Err(JobRefusal::PermissionDenied("the device cannot verify right now".into())));
        }
        let trust = match eligibility(&tx, &self.state, &job, device, &req.online)? {
            VerifierEligibility::Independent => VerificationTrust::IndependentVerified,
            VerifierEligibility::SelfVerifySingleHost => VerificationTrust::SelfVerifiedSingleHost,
            VerifierEligibility::HostUnbound => return Ok(Err(JobRefusal::HostUnbound)),
            VerifierEligibility::SameHost => return Ok(Err(JobRefusal::SameHost)),
            VerifierEligibility::NoIndependentVerifier => return Ok(Err(JobRefusal::NoIndependentVerifier)),
        };
        let (repo_id, paths): (String, String) = tx.query_row(
            "SELECT repo_id, allowed_paths_json FROM verification_job_scope WHERE job_id = ?1",
            [&job.job_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let paths: Vec<String> = serde_json::from_str(&paths)?;
        if let Some(holder) = lock_conflict(&tx, &job, &repo_id, &paths)? {
            return Ok(Err(JobRefusal::PathLock { holder }));
        }
        if Self::occupied(&tx, &self.state, device)? >= u64::from(req.runner_slots) {
            return Ok(Err(JobRefusal::RunnerSlot));
        }

        let (assignment, nonce) = (random_id("va-")?, random_id("wd-")?);
        let expires = now.mono_ms.saturating_add(req.ttl_ms.max(1)).min(i64::MAX as u64);
        tx.execute(
            "INSERT INTO workdir_nonce (nonce, holder_kind, holder_id) VALUES (?1, 'job', ?2)",
            [&nonce, &assignment],
        )?;
        if trust == VerificationTrust::SelfVerifiedSingleHost {
            let forbid = |why: &str| Ok(Err(JobRefusal::SelfVerifyForbidden(why.into())));
            if !policy(&tx)?.allow_single_host_self_verify {
                return forbid("the workspace does not allow it");
            }
            let Some(toolchain) =
                req.mac_toolchain_digest.as_deref().filter(|d| is_object_digest(d)).and_then(unhex)
            else {
                return forbid("the job does not need a Mac");
            };
            let Some(nonces) = execution_nonces(&tx, &job)? else {
                return forbid("the execution directories are unknown");
            };
            let Some((host, binding_gen)) = host_of(&tx, device)? else {
                return Ok(Err(JobRefusal::HostUnbound));
            };
            tx.execute(
                "INSERT INTO self_verify_grant (grant_id, assignment_id, job_kind, toolchain_digest, verifier_device_id, host_id,
                   host_binding_gen, upstream_hosts_json, execution_nonces_json, verification_nonce, policy_generation, state, issued_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 'issued', ?12)",
                params![
                    random_id("sg-")?,
                    assignment,
                    job.job_kind.as_str(),
                    toolchain,
                    device,
                    host,
                    binding_gen as i64,
                    serde_json::to_string(&upstream_hosts(&tx, &job.job_id)?)?,
                    serde_json::to_string(&nonces)?,
                    nonce,
                    ws.policy_generation as i64,
                    now.wall_ms as i64
                ],
            )?;
        }
        tx.execute(
            "UPDATE verification_job SET state = 'assigned', assignment_id = ?2, verifier_device_id = ?3, home_epoch = ?4,
               expires_at_mono = ?5, workdir_nonce = ?6, policy_generation = ?7 WHERE job_id = ?1",
            params![
                job.job_id,
                assignment,
                device,
                ws.epoch as i64,
                expires as i64,
                nonce,
                ws.policy_generation as i64
            ],
        )?;
        tx.execute(
            "INSERT INTO runner_slot (instance_kind, instance_id, runner_device_id, state, since_ms) VALUES ('job', ?1, ?2, 'active', ?3)",
            params![assignment, device, now.wall_ms as i64],
        )?;
        put_locks(&tx, "job", &job.job_id, &repo_id, &paths)?;
        for (kind, max_bytes) in job.job_kind.uploads() {
            tx.execute(
                "INSERT INTO object_upload_slot (slot_id, holder_kind, holder_id, slot_kind, max_bytes, home_epoch, expires_at_mono, state)
                 VALUES (?1, 'job', ?2, ?3, ?4, ?5, ?6, 'open')",
                params![
                    random_id("up-")?,
                    assignment,
                    kind.as_str(),
                    *max_bytes as i64,
                    ws.epoch as i64,
                    expires as i64
                ],
            )?;
        }
        job.assignment_id = Some(assignment);
        job.verifier_device_id = Some(device.to_owned());
        job.home_epoch = Some(ws.epoch);
        job.policy_generation = ws.policy_generation;
        let lease = VerificationJobLease {
            identity: identity_of(&job, &ws.home_id),
            input_object: job.input_object.clone(),
            workdir_nonce: nonce,
            expires_at_mono: expires,
            trust,
        };
        commit(tx, self.fault)?;
        Ok(Ok(lease))
    }

    /// Confirms that the runner may start. Until then it must not.
    pub fn claim_verification_job(
        &mut self,
        id: &VerificationJobIdentity,
        device: &str,
        facts: &VerifierFacts,
        now: Now,
    ) -> Result<JobResult<u64>> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        let job = authorised!(self, tx, id, device, Assigned, now);
        if job.workdir_nonce.as_deref() != Some(facts.workdir_nonce.as_str()) {
            return Ok(Err(JobRefusal::InvalidMessage(
                "the working directory is not the assigned one".into(),
            )));
        }
        if let Err(r) = recheck_grant(&tx, &self.state, &job, facts, "issued", "claimed")? {
            return Ok(Err(r));
        }
        set_state(&tx, &job.job_id, VerificationJobState::Claimed)?;
        tx.execute(
            "UPDATE workdir_nonce SET echoed_at_ms = ?2 WHERE nonce = ?1",
            params![facts.workdir_nonce, now.wall_ms as i64],
        )?;
        commit(tx, self.fault)?;
        Ok(Ok(job.expires_at_mono.unwrap_or_default()))
    }

    /// Extends a claimed assignment that has not expired. At the deadline itself it has: the
    /// renewal is refused as stale and the assignment sealed, so that no renewal can slip in
    /// between the deadline and the next tick.
    pub fn renew_verification_job(
        &mut self,
        id: &VerificationJobIdentity,
        device: &str,
        ttl_ms: u64,
        now: Now,
    ) -> Result<JobRenewOutcome> {
        Ok(match self.renew_job(id, device, ttl_ms, now)? {
            Ok(expires_at_mono) => JobRenewOutcome::Renewed { expires_at_mono },
            Err(JobRefusal::AssignmentStale { cancel }) => JobRenewOutcome::AssignmentStale { cancel },
            Err(other) => JobRenewOutcome::InvalidRequest(other),
        })
    }

    fn renew_job(
        &mut self,
        id: &VerificationJobIdentity,
        device: &str,
        ttl_ms: u64,
        now: Now,
    ) -> Result<JobResult<u64>> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        let job = authorised!(self, tx, id, device, Claimed, now);
        let expires = now
            .mono_ms
            .saturating_add(ttl_ms)
            .min(i64::MAX as u64)
            .max(job.expires_at_mono.unwrap_or_default());
        tx.execute(
            "UPDATE verification_job SET expires_at_mono = ?2 WHERE job_id = ?1",
            params![job.job_id, expires as i64],
        )?;
        tx.execute(
            "UPDATE object_upload_slot SET expires_at_mono = ?2 WHERE holder_kind = 'job' AND holder_id = ?1 AND state IN ('open', 'committed')",
            params![id.assignment_id, expires as i64],
        )?;
        commit(tx, self.fault)?;
        Ok(Ok(expires))
    }

    /// Whether the verifier may read this object now, and what it is. Asked for every part of
    /// every object. The answer does not tell a missing object from a forbidden one.
    pub fn authorize_job_object(
        &mut self,
        id: &VerificationJobIdentity,
        device: &str,
        object_sha256: &str,
        now: Now,
    ) -> Result<JobResult<ObjectKind>> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        let job = authorised!(self, tx, id, device, Claimed, now);
        let closure =
            crate::objects::closure_of(&self.objects, &job.input_object, ObjectKind::VerificationJobInput)?;
        Ok(closure
            .get(object_sha256)
            .copied()
            .ok_or_else(|| JobRefusal::PermissionDenied("not an object of this job".into())))
    }

    /// Stores something the assignment produced. Home computes the digest itself.
    pub fn commit_job_upload(
        &mut self,
        id: &VerificationJobIdentity,
        device: &str,
        kind: ObjectKind,
        bytes: &[u8],
        now: Now,
    ) -> Result<JobResult<String>> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        authorised!(self, tx, id, device, Claimed, now);
        let slot: Option<(String, i64, String, Option<String>)> = tx
            .prepare_cached(
                "SELECT slot_id, max_bytes, state, sha256 FROM object_upload_slot
                 WHERE holder_kind = 'job' AND holder_id = ?1 AND slot_kind = ?2 AND expires_at_mono > ?3",
            )?
            .query_row(params![id.assignment_id, kind.as_str(), now.mono_ms as i64], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .optional()?;
        let Some((slot_id, max_bytes, state, known)) = slot else {
            return Ok(Err(JobRefusal::PermissionDenied("the job has no such upload".into())));
        };
        if bytes.len() as u64 > max_bytes as u64 {
            return Ok(Err(JobRefusal::InvalidMessage("too large".into())));
        }
        let digest = hex(&sha256(bytes));
        match state.as_str() {
            "open" => {}
            "committed" if known.as_deref() == Some(digest.as_str()) => return Ok(Ok(digest)),
            _ => return Ok(Err(JobRefusal::IdReused)),
        }
        self.objects.put(bytes)?;
        register_object(&tx, &digest, bytes.len() as u64, kind)?;
        tx.execute(
            "UPDATE object_upload_slot SET state = 'committed', sha256 = ?2, received_bytes = ?3 WHERE slot_id = ?1",
            params![slot_id, digest, bytes.len() as i64],
        )?;
        commit(tx, self.fault)?;
        Ok(Ok(digest))
    }

    /// Accepts the first report of an assignment, or repeats the answer to one it accepted.
    ///
    /// The repetition is looked up first and changes nothing, whatever the frame says about the
    /// exit. A report that is late and was never accepted is refused together with the exit it
    /// claims; the runner has to release the assignment instead.
    pub fn report_verification_job(
        &mut self,
        id: &VerificationJobIdentity,
        device: &str,
        report: &JobReport,
        now: Now,
    ) -> Result<JobResult<ReportAck>> {
        let digest = hex(&job_result_digest(&report.result)?);
        if digest != report.result_digest {
            return Ok(Err(JobRefusal::InvalidMessage("result_digest does not cover the result".into())));
        }
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;

        let known: Option<(Vec<u8>, String, i64, String)> = tx
            .prepare_cached(
                "SELECT r.result_digest, r.verifier_device_id, r.job_gen, j.state FROM verification_job_receipt r
                 JOIN verification_job j USING (job_id) WHERE r.assignment_id = ?1",
            )?
            .query_row([&id.assignment_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .optional()?;
        if let Some((stored, verifier, job_gen, state)) = known {
            if verifier != device || self.state.devices.get(device).is_none_or(|d| d.revoked) {
                return Ok(Err(JobRefusal::PermissionDenied("reported by another device".into())));
            }
            if hex(&stored) != digest || job_gen as u64 != id.job_gen {
                return Ok(Err(JobRefusal::IdReused));
            }
            let settled = state == VerificationJobState::Settled.as_str();
            return Ok(Ok(ReportAck { result_digest: digest, replayed: true, settled, decision: None }));
        }

        let job = authorised!(self, tx, id, device, Claimed, now);
        if report.facts.workdir_nonce != job.workdir_nonce.clone().unwrap_or_default() {
            return Ok(Err(JobRefusal::InvalidMessage(
                "the working directory is not the assigned one".into(),
            )));
        }
        if report.exit_evidence == ReleaseEvidence::NeverStarted {
            return Ok(Err(JobRefusal::InvalidMessage("nothing that never started has a result".into())));
        }
        let verdict = match check_result(&tx, &self.objects, &job, &report.result)? {
            Ok(v) => v,
            Err(why) => return Ok(Err(JobRefusal::InvalidMessage(why))),
        };
        let stopped = report.exit_evidence == ReleaseEvidence::Stopped;
        if verdict.conclusive && !stopped {
            return Ok(Err(JobRefusal::StopUnproven));
        }
        let own_trust = match recheck_grant(&tx, &self.state, &job, &report.facts, "claimed", "consumed")? {
            Ok(t) => t,
            Err(r) => {
                // Better run it again elsewhere than count a weaker result as a full one.
                seal(&tx, &job, "self_verify_forbidden", now)?;
                commit(tx, self.fault)?;
                return Ok(Err(r));
            }
        };
        let trust = own_trust.min(ancestor_trust(&tx, &job)?);
        let (host, hosts) = match (host_of(&tx, device)?, upstream_hosts(&tx, &job.job_id)?) {
            (Some((h, _)), Some(u)) => (h, u),
            _ => return Ok(Err(JobRefusal::HostUnbound)),
        };

        let body = canonical_json(&report.result)?;
        let result_object = self.objects.put(body.as_bytes())?;
        register_object(&tx, &result_object, body.len() as u64, ObjectKind::VerificationJobResult)?;
        tx.execute(
            "INSERT INTO verification_job_receipt (assignment_id, job_id, job_gen, job_kind, outcome, exit_evidence, graph_id,
               graph_version, task_publish_key, task_id, attempt_id, manifest_digest, integration_gen, candidate_sha, verifier_device_id,
               home_epoch, verifier_host_id, upstream_hosts_json, result_digest, result_object, trust, committed_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22)",
            params![
                id.assignment_id,
                job.job_id,
                job.job_gen as i64,
                job.job_kind.as_str(),
                verdict.outcome,
                report.exit_evidence.as_str(),
                job.graph_id,
                job.graph_version.map(|v| v as i64),
                job.task_publish_key,
                job.task_id,
                job.attempt_id,
                job.manifest_digest,
                job.integration_gen.map(|v| v as i64),
                verdict.candidate_sha,
                device,
                job.home_epoch.map(|v| v as i64),
                host,
                serde_json::to_string(&hosts)?,
                unhex(&digest),
                result_object,
                trust.stored(),
                now.wall_ms as i64
            ],
        )?;
        tx.execute(
            "INSERT INTO verification_receipt_trust (assignment_id, effective_trust, downgraded_at_ms, downgrade_reason)
             VALUES (?1, ?2, NULL, '')",
            params![id.assignment_id, trust.stored()],
        )?;
        if trust == VerificationTrust::SelfVerifiedSingleHost {
            propagate_trust_downgrades(&tx, now)?;
        }
        tx.execute(
            "UPDATE object_upload_slot SET state = CASE WHEN instr(?2, sha256) > 0 THEN 'bound' ELSE 'revoked' END
             WHERE holder_kind = 'job' AND holder_id = ?1",
            [&id.assignment_id, &body],
        )?;
        set_state(&tx, &job.job_id, VerificationJobState::Reported)?;
        let mut decision = None;
        if stopped {
            free(&tx, &id.assignment_id, &job.job_id)?;
            set_state(&tx, &job.job_id, VerificationJobState::Settled)?;
            decision = apply_verdict(&tx, &self.state, &job, now)?;
        } else {
            seal(&tx, &job, "reported_without_exit", now)?;
        }
        commit(tx, self.fault)?;
        if let Some(d) = &decision {
            d.changes.iter().for_each(|c| self.state.apply(c));
        }
        Ok(Ok(ReportAck { result_digest: digest, replayed: false, settled: stopped, decision }))
    }

    /// Lets a settled verdict on a task take effect. Needed only if the exit was proven after
    /// the report; otherwise the report did it. Repeating it changes nothing.
    pub fn apply_settled_verification(&mut self, job_id: &str, now: Now) -> Result<Option<Decision>> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        let Some(job) = load_job(&tx, "job_id", job_id)?.filter(|j| j.state == VerificationJobState::Settled)
        else {
            return Ok(None);
        };
        if self.state.workspace.as_ref().is_none_or(|w| w.mode != HomeMode::Active)
            || !subject_is_current(&tx, &self.state, &job)?
        {
            return Ok(None);
        }
        let decision = apply_verdict(&tx, &self.state, &job, now)?;
        commit(tx, self.fault)?;
        if let Some(d) = &decision {
            d.changes.iter().for_each(|c| self.state.apply(c));
        }
        Ok(decision)
    }

    /// The runner gives an assignment back and says what became of its processes. Works for
    /// assignments that were closed long ago; that is what it is for. It frees the slot and the
    /// locks of exactly this assignment and touches neither tasks nor newer assignments.
    pub fn release_verification_job(
        &mut self,
        assignment_id: &str,
        job_gen: u64,
        device: &str,
        evidence: ReleaseEvidence,
        now: Now,
    ) -> Result<ReleaseOutcome> {
        self.release_verification_job_for_connection(assignment_id, job_gen, device, evidence, true, now)
    }

    /// A superseded connection can settle an already-recorded stop, but cannot create one.
    pub fn release_verification_job_for_connection(
        &mut self,
        assignment_id: &str,
        job_gen: u64,
        device: &str,
        evidence: ReleaseEvidence,
        owns_live_connection: bool,
        now: Now,
    ) -> Result<ReleaseOutcome> {
        let denied = |why: &str| Ok(ReleaseOutcome::Refused(JobRefusal::PermissionDenied(why.into())));
        if !self.state.devices.contains_key(device) {
            return denied("unknown device");
        }
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        let mut stop = load_stop(&tx, assignment_id)?;
        if stop.is_none() {
            // Given back while it was still running: closed first, so that it leaves a record.
            if let Some(job) = load_job(&tx, "assignment_id", assignment_id)?
                && matches!(job.state, VerificationJobState::Assigned | VerificationJobState::Claimed)
                && job.verifier_device_id.as_deref() == Some(device)
                && job.job_gen == job_gen
            {
                if !owns_live_connection {
                    return denied("a newer Runner connection owns the live verification assignment");
                }
                seal(&tx, &job, "released", now)?;
                stop = load_stop(&tx, assignment_id)?;
            }
        }
        let Some((stop, resolved)) = stop else {
            let settled = load_job(&tx, "assignment_id", assignment_id)?.is_some_and(|j| {
                j.state == VerificationJobState::Settled
                    && j.job_gen == job_gen
                    && j.verifier_device_id.as_deref() == Some(device)
            });
            return if settled { Ok(ReleaseOutcome::AlreadyFreed) } else { denied("no such assignment") };
        };
        if stop.verifier_device_id != device || stop.job_gen != job_gen {
            return denied("not this device's assignment");
        }
        if resolved {
            return Ok(ReleaseOutcome::AlreadyFreed);
        }
        // A claimed assignment was allowed to start, so it cannot prove that it did not.
        let claimed = tx
            .prepare_cached(
                "SELECT 1 FROM workdir_nonce WHERE holder_kind = 'job' AND holder_id = ?1 AND echoed_at_ms IS NOT NULL",
            )?
            .exists([assignment_id])?;
        if evidence == ReleaseEvidence::Indeterminate
            || (evidence == ReleaseEvidence::NeverStarted && claimed)
        {
            audit(&tx, now, device, "job_release", assignment_id, false, evidence.as_str())?;
            commit(tx, self.fault)?;
            return Ok(ReleaseOutcome::StillUnproven);
        }
        let settled = resolve_stop(&tx, &stop, evidence.as_str(), "release", now)?;
        audit(&tx, now, device, "job_release", assignment_id, true, evidence.as_str())?;
        commit(tx, self.fault)?;
        Ok(ReleaseOutcome::Freed { settled })
    }

    /// A person vouches that the runner can no longer act, because it cannot say so itself.
    pub fn isolate_unproven_stop(
        &mut self,
        assignment_id: &str,
        operator: &str,
        evidence: &str,
        now: Now,
    ) -> Result<ReleaseOutcome> {
        if operator.trim().is_empty() || evidence.trim().is_empty() {
            return Ok(ReleaseOutcome::Refused(JobRefusal::InvalidMessage(
                "needs an operator and evidence".into(),
            )));
        }
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        let Some((stop, resolved)) = load_stop(&tx, assignment_id)? else {
            return Ok(ReleaseOutcome::Refused(JobRefusal::InvalidMessage("no such record".into())));
        };
        if resolved {
            return Ok(ReleaseOutcome::AlreadyFreed);
        }
        let settled = resolve_stop(&tx, &stop, "operator_isolated", "operator", now)?;
        audit(&tx, now, operator, "job_isolate", assignment_id, true, evidence)?;
        commit(tx, self.fault)?;
        Ok(ReleaseOutcome::Freed { settled })
    }

    /// Queues a released job for another assignment, under the next generation.
    pub fn requeue_verification_job(&mut self, job_id: &str) -> Result<JobResult<u64>> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        let Some(job) = load_job(&tx, "job_id", job_id)? else {
            return Ok(Err(JobRefusal::InvalidMessage("no such job".into())));
        };
        if unproven_of_job(&tx, job_id)? {
            return Ok(Err(JobRefusal::StopUnproven));
        }
        if job.state != VerificationJobState::Released {
            return Ok(Err(JobRefusal::NotQueued));
        }
        if !subject_is_current(&tx, &self.state, &job)? {
            return Ok(Err(JobRefusal::Superseded));
        }
        tx.execute(
            "UPDATE verification_job SET state = 'queued', job_gen = job_gen + 1, assignment_id = NULL, verifier_device_id = NULL,
               home_epoch = NULL, expires_at_mono = NULL, workdir_nonce = NULL WHERE job_id = ?1",
            [job_id],
        )?;
        commit(tx, self.fault)?;
        Ok(Ok(job.job_gen + 1))
    }

    /// Advances `task_graph.integration_gen` at a fixed `graph_version` and seals all live
    /// `BuildCandidate` / `IntegrateGraph` assignments belonging to superseded `integration_gen`s.
    pub fn advance_graph_integration_gen(
        &mut self,
        graph_id: &str,
        expected_graph_version: u64,
        new_integration_gen: u64,
        now: Now,
    ) -> Result<Vec<CancelTarget>> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        let updated = tx.execute(
            "UPDATE task_graph
             SET integration_gen = ?3, rev = rev + 1
             WHERE graph_id = ?1 AND graph_version = ?2
               AND (?3 > coalesce(integration_gen, 0))",
            params![graph_id, expected_graph_version as i64, new_integration_gen as i64],
        )?;
        if updated == 0 {
            return Err(StoreError::Corrupt(format!(
                "cannot advance integration_gen for ({graph_id}, v{expected_graph_version}) to {new_integration_gen}"
            )));
        }
        let mut cancels = vec![];
        for job in jobs_where(
            &tx,
            "graph_id = ?1 AND graph_version = ?2 AND job_kind IN ('build_candidate', 'integrate_graph')
               AND state IN ('assigned', 'claimed') AND coalesce(integration_gen, 0) < ?3",
            params![graph_id, expected_graph_version as i64, new_integration_gen as i64],
        )? {
            if let Some(c) = seal(&tx, &job, "superseded_integration_gen", now)? {
                cancels.push(c);
            }
        }
        commit(tx, self.fault)?;
        Ok(cancels)
    }

    /// Withdraws a job, for example because its plan was replaced.
    pub fn cancel_verification_job(
        &mut self,
        job_id: &str,
        cause: &str,
        now: Now,
    ) -> Result<Option<CancelTarget>> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        let Some(job) = load_job(&tx, "job_id", job_id)? else { return Ok(None) };
        let target = match job.state {
            VerificationJobState::Queued => {
                set_state(&tx, job_id, VerificationJobState::Released)?;
                None
            }
            VerificationJobState::Assigned | VerificationJobState::Claimed => seal(&tx, &job, cause, now)?,
            _ => None,
        };
        commit(tx, self.fault)?;
        Ok(target)
    }

    /// Seals every assignment past its deadline, and those of verifiers in `gone`.
    pub fn expire_verification_jobs(
        &mut self,
        gone: &BTreeSet<String>,
        now: Now,
    ) -> Result<Vec<CancelTarget>> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        let mut out = vec![];
        for job in jobs_where(&tx, "state IN ('assigned', 'claimed')", [])? {
            let expired = job.expires_at_mono.is_none_or(|at| now.mono_ms >= at);
            let lost = job.verifier_device_id.as_ref().is_some_and(|d| gone.contains(d));
            if expired || lost {
                out.extend(seal(&tx, &job, if expired { "expired" } else { "disconnected" }, now)?);
            }
        }
        if !out.is_empty() {
            commit(tx, self.fault)?;
        }
        Ok(out)
    }

    // ---- what is still occupied

    pub fn unproven_stops(&self) -> Result<Vec<UnprovenStop>> {
        let mut st = self.conn.prepare_cached(
            "SELECT assignment_id, job_id, job_gen, verifier_device_id, cause, sealed_at_ms
             FROM verification_job_stop_pending WHERE resolved_at_ms IS NULL ORDER BY assignment_id",
        )?;
        let rows = st.query_map([], stop_row)?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn runner_slots(&self) -> Result<Vec<RunnerSlot>> {
        let mut st = self.conn.prepare_cached(
            "SELECT instance_id, runner_device_id, state FROM runner_slot ORDER BY instance_id",
        )?;
        let rows = st.query_map([], |r| {
            Ok(RunnerSlot { instance_id: r.get(0)?, runner_device_id: r.get(1)?, state: r.get(2)? })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn path_locks(&self) -> Result<Vec<PathLock>> {
        locks(&self.conn)
    }

    /// What an accepted report is worth, given which device runs on which machine today.
    pub fn verification_receipt_trust(&self, assignment_id: &str) -> Result<Option<VerificationTrust>> {
        receipt_trust(&self.conn, assignment_id)
    }

    /// `(source key, reason)` of everything the migration could not decide.
    pub fn migration_quarantine(&self) -> Result<Vec<(String, String)>> {
        let mut st = self.conn.prepare_cached(
            "SELECT source_key, reason FROM migration_quarantine WHERE resolution IS NULL ORDER BY source_key",
        )?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// A person states that nothing of a quarantined verification runs any more. Frees what it
    /// occupied. The task itself is then resolved like any other that waits for review.
    pub fn resolve_migration_quarantine(
        &mut self,
        task_id: &str,
        operator: &str,
        evidence: &str,
        now: Now,
    ) -> Result<bool> {
        if operator.trim().is_empty() || evidence.trim().is_empty() {
            return Err(StoreError::Corrupt("needs an operator and evidence".into()));
        }
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        let changed = tx.execute(
            "UPDATE migration_quarantine SET resolution = ?2, resolved_by = ?3, resolved_at_ms = ?4
             WHERE item_kind = 'm3_verification_assignment' AND source_key = ?1 AND resolution IS NULL",
            params![task_id, evidence, operator, now.wall_ms as i64],
        )?;
        if changed == 0 {
            return Ok(false);
        }
        tx.execute(
            "DELETE FROM runner_slot WHERE instance_kind = 'job' AND instance_id = 'quarantine:' || ?1",
            [task_id],
        )?;
        tx.execute("DELETE FROM path_lock WHERE holder_kind = 'task' AND holder_id = ?1", [task_id])?;
        audit(&tx, now, operator, "migration_resolve", task_id, true, evidence)?;
        commit(tx, self.fault)?;
        Ok(true)
    }
}

fn stop_row(r: &Row<'_>) -> rusqlite::Result<UnprovenStop> {
    Ok(UnprovenStop {
        assignment_id: r.get(0)?,
        job_id: r.get(1)?,
        job_gen: r.get::<_, i64>(2)? as u64,
        verifier_device_id: r.get(3)?,
        cause: r.get(4)?,
        sealed_at_ms: r.get::<_, i64>(5)? as u64,
    })
}

fn load_stop(tx: &Transaction<'_>, assignment_id: &str) -> Result<Option<(UnprovenStop, bool)>> {
    Ok(tx
        .prepare_cached(
            "SELECT assignment_id, job_id, job_gen, verifier_device_id, cause, sealed_at_ms, resolved_at_ms IS NOT NULL
             FROM verification_job_stop_pending WHERE assignment_id = ?1",
        )?
        .query_row([assignment_id], |r| Ok((stop_row(r)?, r.get(6)?)))
        .optional()?)
}

/// Proves an assignment over and frees what it held. True if it had an accepted report.
fn resolve_stop(
    tx: &Transaction<'_>,
    stop: &UnprovenStop,
    evidence: &str,
    via: &str,
    now: Now,
) -> Result<bool> {
    tx.execute(
        "UPDATE verification_job_stop_pending SET evidence = ?2, resolved_at_ms = ?3, resolved_via = ?4 WHERE assignment_id = ?1",
        params![stop.assignment_id, evidence, now.wall_ms as i64, via],
    )?;
    free(tx, &stop.assignment_id, &stop.job_id)?;
    let reported = tx
        .prepare_cached("SELECT 1 FROM verification_job_receipt WHERE assignment_id = ?1")?
        .exists([&stop.assignment_id])?;
    if let Some(job) = load_job(tx, "assignment_id", &stop.assignment_id)?
        && job.state == VerificationJobState::StopPending
    {
        let to = if reported { VerificationJobState::Settled } else { VerificationJobState::Released };
        set_state(tx, &job.job_id, to)?;
    }
    Ok(reported)
}

/// Moves the task by the verdict of its settled job. Other kinds have no task to move.
fn apply_verdict(
    tx: &Transaction<'_>,
    state: &HomeState,
    job: &VerificationJob,
    now: Now,
) -> Result<Option<Decision>> {
    let (VerificationJobKind::NodeVerify, Some(task), Some(rev)) = (job.job_kind, &job.task_id, job.task_rev)
    else {
        return Ok(None);
    };
    let outcome: String = tx
        .prepare_cached("SELECT outcome FROM verification_job_receipt WHERE assignment_id = ?1")?
        .query_row([&job.assignment_id], |r| r.get(0))?;
    let d = state.decide(&Input::Verified { task: task.clone(), rev, passed: outcome == "passed" }, now);
    if d.changes.is_empty() {
        return Ok(None);
    }
    for c in &d.changes {
        persist(tx, c, now)?;
    }
    let verification_status = if outcome != "passed" {
        "failed"
    } else if receipt_trust(tx, job.assignment_id.as_deref().unwrap_or_default())?
        == Some(VerificationTrust::IndependentVerified)
    {
        "verified"
    } else {
        // A legacy CAS path cannot publish a self-verified result.
        "self_verified_single_host"
    };
    tx.execute(
        "UPDATE m3_task_meta SET body = json_set(body, '$.verification_status', ?2, '$.verifier_runner', ?3)
         WHERE task_id = ?1",
        params![task, verification_status, job.verifier_device_id],
    )?;
    left_verifying(tx, task, "verified", now)?;
    Ok(Some(d))
}

/// Writes that the previous verification interface does through a shared handle.
pub(crate) fn legacy_write(db: &HomeDb, f: impl FnOnce(&Transaction<'_>) -> Result<()>) -> Result<()> {
    let tx = immediate(&db.conn)?;
    verify_run_gen(&tx, db.run_gen)?;
    f(&tx)?;
    tx.commit()?;
    Ok(())
}
