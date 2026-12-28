//! Standalone outbound Runner agent driving `wovra_store::RunnerDb` over mTLS 1.3 WSS `/v1/runner`
//! with:
//! - Real task input (`M3TaskPayload` downloaded from Home `/v1/objects/<Lease.input>`) (P0-1)
//! - Runner-side minimum isolation enforcement (P0-3)
//! - Real process-tree termination proof (never sends `Stopped` until executor truly exits) and
//!   honest `Probe::Unknown` (`Indeterminate`) recovery on restart (P0-4)
//! - Persistent `VerifyReport` retry queue cleared only on Home `VerifyReportAck` (P0-5, P1-10)
//! - Exponential-backoff auto-reconnect flushing unacked chunks & reports (P1-10)
//! - Refuses to verify the work of its own host without a [`SelfVerifyGrant`] (ADR-002 §1.6)
//! - Freezes after sleep or a clock anomaly until Home confirmed epoch and leases (ADR-002 §3.1)

mod self_verify;

pub use self_verify::{
    ERR_SELF_VERIFY_FORBIDDEN, FreshWorkdir, SelfVerifyGrant, VerificationJobClaim, VerificationJobClaimAck,
    VerifierSite, VerifierVerdict, VerifyLeaseHosts, build_verification_claim, check_verifier,
    validate_claim_ack, validate_claim_ack_for_pending, validate_verification_trust,
};

use crate::{
    Result, RunnerError,
    handoff::{
        ArtifactManifest, HandoffKind, download_artifact_bytes, git_safe,
        upload_artifact_with_resume_retry_with_freeze, wait_or_cancel,
    },
    isolation::{ClockJumpMonitor, ClockSample, FreezeGate, PlatformIsolation},
};
use futures_util::{SinkExt, StreamExt};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet, VecDeque},
    future::Future,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio_tungstenite::tungstenite::{Message as WsMessage, client::IntoClientRequest};
use wovra_core::{
    home::{CanonicalEffectRequest, EffectKind, EffectSubject},
    runner::{Finish, Probe, RunnerInput, RunnerOut, Stage},
};
use wovra_net::{
    M3TaskPayload, NetError, PairedIdentity, RUNNER_PROTO_SCHEMA_VERSION_V2, RunnerCapabilities,
    RunnerControlFrame, RunnerControlFrameV2, RunnerControlMessage, VerificationJobIdentity,
    VerificationJobKind, VerificationJobRelease, VerificationJobReleaseReason, VerificationJobRenew,
    VerificationJobReport, VerificationReportProof, VerificationTrustLevel, WritePolicySpec,
    decode_runner_control, validate_edit_paths,
};
use wovra_protocol::{
    DEFAULT_MAX_FRAME, FEATURE_EFFECT_V2, FEATURE_VERIFICATION_JOB_V2, PROTOCOL_VERSION,
    RUNNER_ENABLED_FEATURES, check_negotiated, decode, encode, envelope,
    v1::{self, envelope::Body},
};
use wovra_store::{Durability, RunnerDb};

pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send + 'static>>;

/// Context passed to a Runner's [`TaskExecutor`] after `Claimed` is durable in SQLite and acked by Home.
pub struct TaskExecutionContext {
    pub task_id: String,
    pub attempt_id: String,
    pub session: String,
    pub prompt: String,
    pub input_digest: String,
    pub base_commit: String,
    pub payload: Option<M3TaskPayload>,
    pub work_dir: PathBuf,
    pub identity: PairedIdentity,
    pub isolation: PlatformIsolation,
    /// Fires `true` immediately when conservative stop-line expires or Home sends `StopOrder`.
    pub cancel_rx: watch::Receiver<bool>,
    /// Live conservative stop-line deadline (`Instant`), updated on every `LeaseAck` / `Renew` ack (P0-4).
    pub stop_deadline_rx: watch::Receiver<Option<Instant>>,
    /// Streaming UTF-8 text chunks (aggregated at 50ms / 4 KiB boundaries before sending to Home).
    pub chunk_tx: mpsc::UnboundedSender<String>,
    /// Available when Home negotiates effect_v2. The executor supplies parameters and receives
    /// Home's terminal result without making the outbound request itself.
    pub external_effects: Option<TaskExternalEffects>,
}

pub struct TaskExternalEffects {
    attempt: String,
    events: mpsc::UnboundedSender<RunnerInternalEvent>,
    cancel: watch::Receiver<bool>,
    deadline: watch::Receiver<Option<Instant>>,
}

impl TaskExternalEffects {
    /// The caller assigns a durable origin and sequence so a repeated call keeps the same intent.
    pub async fn request(&self, request: CanonicalEffectRequest) -> Result<v1::EffectStatus> {
        let response = async {
            let (reply, outcome) = oneshot::channel();
            self.events
                .send(RunnerInternalEvent::ExternalEffect { attempt: self.attempt.clone(), request, reply })
                .map_err(|_| {
                    RunnerError::Net(NetError::Network("runner stopped before requesting the effect".into()))
                })?;
            outcome.await.map_err(|_| {
                RunnerError::Indeterminate(
                    "Home disconnected before the external effect outcome was received".into(),
                )
            })?
        };
        wait_or_cancel(
            response,
            &self.cancel,
            &self.deadline,
            "stopped while waiting for the external effect",
        )
        .await?
    }
}

struct EffectWaiter {
    attempt: String,
    reply: oneshot::Sender<Result<v1::EffectStatus>>,
}

#[derive(Debug, Clone)]
pub struct TaskExecutionOutput {
    pub manifest: ArtifactManifest,
    pub cost_units: u64,
}

/// Pluggable execution backend for a Runner.
pub trait TaskExecutor: Send + Sync + 'static {
    fn execute(&self, ctx: TaskExecutionContext) -> BoxFuture<Result<TaskExecutionOutput>>;
}

/// Context passed to an independent verifier Runner on `RunnerControlFrame::VerifyLease`.
#[derive(Debug, Clone)]
pub struct TaskVerificationContext {
    pub uses_job_objects: bool,
    pub task_id: String,
    pub attempt_id: String,
    pub rev: u64,
    pub assignment_id: String,
    pub session: String,
    pub executor_device_id: String,
    pub manifest_digest: String,
    pub manifest: ArtifactManifest,
    /// Home-derived frozen task constraints that the executor's manifest MUST match (P0-5).
    pub expected_baseline_commit: Option<String>,
    pub expected_verify_cmd: Option<String>,
    pub expected_allowed_paths: Vec<String>,
    pub expected_history_access: bool,
    /// What a pass will be worth at most, inherited from everything this builds on.
    pub verification_trust: VerificationTrustLevel,
    /// Claimed workdir nonce when executing under v2 / U4 verification (echoed in reports).
    pub verifier_workdir_nonce: Option<String>,
    /// Upstream execution nonces (all distinct from `verifier_workdir_nonce`).
    pub upstream_execution_nonces: Vec<String>,
    /// For a self-verification or v2 verification a fresh, empty directory tagged with `verifier_workdir_nonce`.
    pub work_dir: PathBuf,
    pub identity: PairedIdentity,
    pub isolation: PlatformIsolation,
    /// P1-3: Fires when Home cancels the task while `Verifying` (`VerifyCancel`) or Runner shuts down.
    pub cancel_rx: watch::Receiver<bool>,
}

#[derive(Debug, Clone)]
pub struct TaskVerificationOutput {
    pub passed: bool,
    pub exit_code: i32,
    pub log_object: Option<String>,
    pub result_commit_or_patch: String,
    pub summary: String,
}

/// Pluggable independent verification backend for a Runner.
pub trait TaskVerifier: Send + Sync + 'static {
    fn verify(&self, ctx: TaskVerificationContext) -> BoxFuture<Result<TaskVerificationOutput>>;
}

/// Default no-op verifier that declines verification unless configured with a real verifier.
pub struct DisabledVerifier;

impl TaskVerifier for DisabledVerifier {
    fn verify(&self, _ctx: TaskVerificationContext) -> BoxFuture<Result<TaskVerificationOutput>> {
        Box::pin(async {
            Ok(TaskVerificationOutput {
                passed: false,
                exit_code: 1,
                log_object: None,
                result_commit_or_patch: String::new(),
                summary: "verifier not configured on this runner".into(),
            })
        })
    }
}

pub struct RunnerConfig {
    pub device_id: String,
    /// The physical machine, as Home named it. All certificates on one machine share it.
    pub host_id: Option<String>,
    /// Current host-binding generation assigned by Home (must be > 0 for strict v2 / U4).
    pub binding_generation: u64,
    /// Frozen trusted toolchain digests registered on this Mac runner (for U4 grant validation).
    pub trusted_toolchain_digests: Vec<String>,
    /// Strictly `false` in production! Only legacy pre-M4 integration test fixtures may opt in
    /// explicitly via [`Self::allow_legacy_v1_verify_for_test`].
    allow_legacy_v1_verify: bool,
    pub identity: PairedIdentity,
    pub db_path: PathBuf,
    pub work_dir: PathBuf,
    pub capabilities: RunnerCapabilities,
    pub isolation: PlatformIsolation,
    pub heartbeat_interval: Duration,
    pub lease_renew_interval: Duration,
    pub tick_interval: Duration,
    pub executor: Arc<dyn TaskExecutor>,
    pub verifier: Arc<dyn TaskVerifier>,
}

impl RunnerConfig {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        device_id: impl Into<String>,
        identity: PairedIdentity,
        db_path: PathBuf,
        work_dir: PathBuf,
        capabilities: RunnerCapabilities,
        isolation: PlatformIsolation,
        executor: Arc<dyn TaskExecutor>,
        verifier: Arc<dyn TaskVerifier>,
    ) -> Self {
        Self {
            device_id: device_id.into(),
            host_id: None,
            binding_generation: 0,
            trusted_toolchain_digests: Vec::new(),
            allow_legacy_v1_verify: false,
            identity,
            db_path,
            work_dir,
            capabilities,
            isolation,
            heartbeat_interval: Duration::from_secs(10),
            lease_renew_interval: Duration::from_secs(10),
            tick_interval: Duration::from_millis(100),
            executor,
            verifier,
        }
    }

    /// Binds this runner to a Home-issued `host_id` & `binding_generation` and enforces strict
    /// fail-closed verification.
    pub fn with_host_binding(mut self, host_id: impl Into<String>, binding_generation: u64) -> Self {
        self.host_id = Some(host_id.into());
        self.binding_generation = binding_generation;
        self.allow_legacy_v1_verify = false;
        self
    }

    /// Explicitly asserts strict fail-closed v2 verification (already the production default).
    pub fn require_strict_v2_verification(mut self) -> Self {
        self.allow_legacy_v1_verify = false;
        self
    }

    /// Test-only opt-in for legacy pre-M4 test harnesses talking to hostless v1 Home.
    /// NEVER call this in production code (`wovra-cli`).
    #[doc(hidden)]
    pub fn allow_legacy_v1_verify_for_test(mut self) -> Self {
        self.allow_legacy_v1_verify = true;
        self
    }
}

#[derive(Debug, Clone, Default)]
struct LeaseMeta {
    input_digest: String,
    base_commit: String,
    checkpoint: String,
}

#[derive(Debug)]
enum ExecutionCompletion {
    Completed(Finish),
    Stopped,
    Indeterminate,
}

#[derive(Debug)]
enum RunnerInternalEvent {
    ExternalEffect {
        attempt: String,
        request: CanonicalEffectRequest,
        reply: oneshot::Sender<Result<v1::EffectStatus>>,
    },
    OutputChunk {
        attempt: String,
        text: String,
    },
    ExecutionFinished {
        attempt: String,
        completion: ExecutionCompletion,
    },
    VerificationFinished {
        task_id: String,
        attempt_id: String,
        assignment_id: String,
        report: Box<PendingVerifyReport>,
    },
    /// P1-8: Transient verifier transfer/infrastructure error — release assignment cleanly
    /// WITHOUT recording `passed = false` or failing the task!
    VerificationReleased {
        task_id: String,
        attempt_id: String,
        assignment_id: String,
        frame: Box<RunnerControlFrame>,
    },
    /// P1-3: Verification was cancelled by Home (`VerifyCancel`) — clean up local tracking only.
    VerificationCancelled {
        task_id: String,
        attempt_id: String,
        assignment_id: String,
    },
    /// P1-5: Periodic keepalive renewal while a long-running verification command executes.
    VerificationRenew {
        frame: Box<RunnerControlFrame>,
    },
}

/// A `verify_report` carrying explicit `VerificationTrustLevel` on EVERY report (Round-2 P0 #1).
#[derive(Debug, Clone, serde::Serialize)]
struct PendingVerifyReport {
    #[serde(skip)]
    native: Option<NativeVerification>,
    #[serde(flatten)]
    frame: RunnerControlFrame,
    verification_trust: VerificationTrustLevel,
    #[serde(skip_serializing_if = "Option::is_none")]
    verifier_workdir_nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    upstream_execution_nonces: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    grant_id: Option<String>,
}

#[derive(Debug, Clone)]
struct NativeVerification {
    job: VerificationJobIdentity,
    tree_sha: Option<String>,
    baseline_commit: Option<String>,
    template_digest: Option<String>,
    toolchain_digest: Option<String>,
}

fn job_v2_features() -> Vec<String> {
    vec![FEATURE_VERIFICATION_JOB_V2.to_owned()]
}

impl PendingVerifyReport {
    fn to_wire(&self) -> Result<String> {
        let Some(native) = &self.native else {
            return Ok(serde_json::to_string(self)?);
        };
        let RunnerControlFrame::VerifyReport {
            passed,
            exit_code,
            log_object,
            result_commit_or_patch,
            summary,
            ..
        } = &self.frame
        else {
            return Err(RunnerError::Invalid("not a verification result".into()));
        };
        let log = log_object
            .as_ref()
            .ok_or_else(|| RunnerError::Invalid("v2 verification needs a job log".into()))?;
        let nonce = self
            .verifier_workdir_nonce
            .as_ref()
            .ok_or_else(|| RunnerError::Invalid("v2 verification is missing its workdir nonce".into()))?;
        let mut result = serde_json::json!({
            "passed": passed,
            "exit_code": exit_code,
            "log_object_sha256": log,
            "summary": summary,
        });
        if *passed {
            result["result_commit"] = serde_json::json!(result_commit_or_patch);
            result["baseline_commit"] = serde_json::json!(native.baseline_commit);
            result["template_digest"] = serde_json::json!(native.template_digest);
            if let Some(tree) = &native.tree_sha {
                result["tree_sha"] = serde_json::json!(tree);
            }
        }
        let result_digest = wovra_protocol::hex(&wovra_store::job_result_digest(&result)?);
        Ok(serde_json::to_string(&RunnerControlFrameV2::VerificationJobReport(Box::new(
            VerificationJobReport {
                schema_version: RUNNER_PROTO_SCHEMA_VERSION_V2,
                required_capabilities: job_v2_features(),
                job: native.job.clone(),
                passed: *passed,
                exit_code: *exit_code,
                result_digest,
                log_object: log.clone(),
                result_kind: None,
                result_object: None,
                trust: self.verification_trust,
                summary: summary.clone(),
                proof: Some(VerificationReportProof {
                    result,
                    verifier_workdir_nonce: nonce.clone(),
                    trusted_toolchain_digest: native.toolchain_digest.clone(),
                    stopped: true,
                }),
            },
        )))?)
    }
}

fn verification_control_text(
    frame: &RunnerControlFrame,
    native_jobs: &BTreeMap<String, VerificationJobIdentity>,
) -> serde_json::Result<String> {
    let native = match frame {
        RunnerControlFrame::VerifyRenew { assignment_id, .. } => native_jobs.get(assignment_id).map(|job| {
            RunnerControlFrameV2::VerificationJobRenew(VerificationJobRenew {
                schema_version: RUNNER_PROTO_SCHEMA_VERSION_V2,
                required_capabilities: job_v2_features(),
                job: job.clone(),
            })
        }),
        RunnerControlFrame::VerifyRelease { assignment_id, reason, .. } => {
            native_jobs.get(assignment_id).map(|job| {
                RunnerControlFrameV2::VerificationJobRelease(VerificationJobRelease {
                    schema_version: RUNNER_PROTO_SCHEMA_VERSION_V2,
                    required_capabilities: job_v2_features(),
                    job: job.clone(),
                    reason: if reason.starts_with("never_started:") {
                        VerificationJobReleaseReason::NeverStarted
                    } else if reason.contains("indeterminate") {
                        VerificationJobReleaseReason::Indeterminate
                    } else {
                        VerificationJobReleaseReason::Stopped
                    },
                    detail: reason.clone(),
                })
            })
        }
        _ => None,
    };
    match native {
        Some(frame) => serde_json::to_string(&frame),
        None => serde_json::to_string(frame),
    }
}

/// Wire envelope for pre-execution `verification_job_claim` sent from Runner -> Home.
#[derive(Debug, Clone, serde::Serialize)]
struct ClaimWireFrame {
    r#type: &'static str,
    #[serde(flatten)]
    claim: VerificationJobClaim,
}

/// Wire envelope for Home -> Runner `verification_job_claim_ack`.
#[derive(Debug, Clone, serde::Deserialize)]
struct ClaimAckWireFrame {
    r#type: String,
    #[serde(flatten)]
    ack: VerificationJobClaimAck,
}

/// Wire envelope for Home -> Runner native v2 `verification_job_lease` (allows optional host/grant
/// and manifest metadata alongside the strict `VerificationJobLease` core fields).
#[derive(Debug, Clone, serde::Deserialize)]
struct V2VerificationJobLeaseWire {
    r#type: String,
    schema_version: u32,
    #[serde(default)]
    required_capabilities: Vec<String>,
    job: VerificationJobIdentity,
    session: String,
    #[serde(default)]
    #[allow(dead_code)]
    ttl_ms: u64,
    write_policy: WritePolicySpec,
    input_trust: VerificationTrustLevel,
    #[serde(default)]
    executor_device_id: String,
    #[serde(default)]
    manifest_json: Option<String>,
    #[serde(default)]
    expected_baseline_commit: Option<String>,
    #[serde(default)]
    expected_verify_cmd: Option<String>,
    #[serde(default)]
    expected_history_access: Option<bool>,
    #[serde(default)]
    result_tree_sha: Option<String>,
    #[serde(default)]
    template_digest: Option<String>,
}

/// Lease awaiting Home's [`VerificationJobClaimAck`] matching `claim` before workdir claim & launch.
struct PendingClaimedLease {
    native: Option<NativeVerification>,
    task_id: String,
    attempt_id: String,
    rev: u64,
    assignment_id: String,
    session: String,
    executor_device_id: String,
    manifest_digest: String,
    manifest_json: String,
    expected_baseline_commit: Option<String>,
    expected_verify_cmd: Option<String>,
    expected_allowed_paths: Vec<String>,
    expected_history_access: bool,
    job_kind: VerificationJobKind,
    hosts: VerifyLeaseHosts,
    verdict: VerifierVerdict,
    claim: VerificationJobClaim,
}

/// Watches the clocks for one runner and closes its gate, from whichever task looks first.
struct ClockGuard {
    monitor: Mutex<ClockJumpMonitor>,
    gate: FreezeGate,
    /// How far tests moved the wall clock.
    simulated_ms: AtomicU64,
}

impl ClockGuard {
    fn new(gate: FreezeGate) -> Self {
        Self {
            monitor: Mutex::new(ClockJumpMonitor::new(gate.clone())),
            gate,
            simulated_ms: AtomicU64::new(0),
        }
    }

    /// Looks at the clocks and returns how many anomalies there have been.
    fn check(&self) -> u64 {
        // Nothing in there can be left half done.
        let mut monitor = self.monitor.lock().unwrap_or_else(|e| e.into_inner());
        let mut now = ClockSample::now();
        now.wall += Duration::from_millis(self.simulated_ms.load(Ordering::SeqCst));
        monitor.observe_sample(now);
        monitor.generation()
    }

    fn confirm(&self, generation: u64) {
        self.monitor.lock().unwrap_or_else(|e| e.into_inner()).confirm_reverified(generation);
    }

    fn is_frozen(&self) -> bool {
        self.gate.is_frozen()
    }
}

/// Full lease identity that MUST match Home's post-sleep renewal before thawing (P1 #7).
#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingLeaseReverify {
    task: String,
    attempt: String,
    epoch: u64,
    fence: u64,
}

/// What still has to be confirmed by Home before a frozen runner goes on.
#[derive(Default)]
struct Reverification {
    /// The anomaly this is about.
    generation: u64,
    /// Only a lease confirmed later than this says anything.
    since_ms: u64,
    epoch_confirmed: bool,
    attempts: BTreeMap<String, PendingLeaseReverify>,
}

/// Leases that arrive while frozen wait here. Home repeats what does not fit.
const MAX_DEFERRED_LEASES: usize = 256;

fn live_attempts_for_reverify(db: &Mutex<RunnerDb>) -> BTreeMap<String, PendingLeaseReverify> {
    let Ok(g) = db.lock() else { return BTreeMap::new() };
    g.state()
        .runs
        .iter()
        .filter(|(_, r)| matches!(r.stage, Stage::Launching | Stage::Running))
        .map(|(id, r)| {
            (
                id.clone(),
                PendingLeaseReverify {
                    task: r.task.clone(),
                    attempt: r.attempt.clone(),
                    epoch: r.epoch,
                    fence: r.fence,
                },
            )
        })
        .collect()
}

/// Validates a frozen renewal `LeaseAck` (`phase == Renewed`, full `(task, attempt, epoch, fence)`
/// identity, `echo >= since_ms`, and `echo + ttl > now`) **BEFORE** mutating live `stop_line`,
/// commits a real durable SQLite checkpoint transaction FIRST (so `Fault::BeforeCommit` leaves
/// live `stop_line` untouched and fails thaw cleanly!), resamples monotonic time AFTER commit,
/// and ONLY THEN publishes the accepted live `stop_line` and clears pending freeze (Round-4 P1 #5).
///
/// Monotonic `stop_line` remains `#[serde(skip)]` in `wovra-core` and is never persisted across
/// restarts.
#[allow(clippy::too_many_arguments)]
fn persist_lease_ack_and_reverify(
    db: &mut RunnerDb,
    reverify: &mut Reverification,
    body: Body,
    ack_ref: &v1::LeaseRef,
    ack_echo: u64,
    ack_ttl_ms: u64,
    ack_phase: i32,
    now_before_ms: u64,
    sample_now_ms: impl FnOnce() -> u64,
    cancelled: bool,
) -> std::result::Result<(RunnerOut, bool), wovra_store::StoreError> {
    // 1. Validate phase, freshness, and full lease identity strictly BEFORE touching RunnerState
    //    or live `stop_line`! A wrong-fence ACK or a `Started` ACK MUST NEVER mutate `stop_line`.
    if cancelled
        || ack_phase != v1::LeasePhase::Renewed as i32
        || ack_echo < reverify.since_ms
        || ack_ttl_ms == 0
        || ack_echo.saturating_add(ack_ttl_ms) <= now_before_ms
    {
        return Ok((RunnerOut::default(), false));
    }
    let Some(expected) = reverify.attempts.get(&ack_ref.attempt) else {
        return Ok((RunnerOut::default(), false));
    };
    if ack_ref.task != expected.task
        || ack_ref.attempt != expected.attempt
        || ack_ref.epoch != expected.epoch
        || ack_ref.fence != expected.fence
    {
        return Ok((RunnerOut::default(), false));
    }
    let Some(run) = db.state().runs.get(&ack_ref.attempt) else {
        return Ok((RunnerOut::default(), false));
    };
    if run.stage != Stage::Running
        || run.evidence.is_some()
        || run.task != expected.task
        || run.epoch != expected.epoch
        || run.fence != expected.fence
    {
        return Ok((RunnerOut::default(), false));
    }

    // 2. Commit a real durable SQLite checkpoint transaction FIRST (before extending `stop_line`!)
    //    via no-op `RunnerInput::InputConsumed` with the existing `inputs_read` watermark.
    //    If `Fault::BeforeCommit` or disk error fires here, `stop_line` is completely untouched!
    let inputs_read = run.inputs_read;
    let barrier = db.step(
        RunnerInput::InputConsumed { attempt: ack_ref.attempt.clone(), through: inputs_read },
        now_before_ms,
    )?;
    if barrier.dirty.is_empty() {
        return Ok((RunnerOut::default(), false));
    }

    // 3. Resample monotonic time strictly AFTER durable SQLite commit succeeds!
    //    If the ACK expired during persistence, do NOT publish `stop_line` or clear pending freeze.
    let now_after_commit = sample_now_ms();
    if ack_echo.saturating_add(ack_ttl_ms) <= now_after_commit {
        return Ok((RunnerOut::default(), false));
    }

    // 4. Commit and post-commit freshness succeeded: now apply `LeaseAck` to publish the accepted
    //    live `stop_line` and remove the pending freeze entry.
    let out = db.step(RunnerInput::Message(body), now_after_commit)?;
    let Some(run_after) = db.state().runs.get(&ack_ref.attempt) else {
        return Ok((out, false));
    };
    let still_valid = run_after.stage == Stage::Running
        && run_after.evidence.is_none()
        && run_after.task == expected.task
        && run_after.epoch == expected.epoch
        && run_after.fence == expected.fence
        && run_after.stop_line_ms().is_some_and(|stop_ms| stop_ms > now_after_commit);
    if !still_valid {
        return Ok((out, false));
    }
    reverify.attempts.remove(&ack_ref.attempt);
    Ok((out, true))
}

/// Checks whether an incoming `LeaseAck`'s `(task, epoch, fence)` matches the live run in `db`
/// so a wrong-fence or wrong-epoch `LeaseAck` can never speculatively extend `stop_line`.
fn lease_ack_matches_live_run(db: &RunnerDb, ack_ref: &v1::LeaseRef) -> bool {
    let Some(run) = db.state().runs.get(&ack_ref.attempt) else {
        return false;
    };
    run.task == ack_ref.task && run.epoch == ack_ref.epoch && run.fence == ack_ref.fence
}

/// Whether this is the Home this runner works for, and not an older state of it.
fn is_trusted_home(db: &Mutex<RunnerDb>, home: &v1::HomeIdentity) -> bool {
    db.lock().is_ok_and(|g| {
        g.state().home.as_ref().is_some_and(|(id, epoch)| *id == home.home_id && *epoch <= home.epoch)
    })
}

/// While frozen, only what re-verifies a lease or proves an exit is sent. The rest is owed and
/// repeated by [`RunnerInput::Tick`].
fn may_send_frozen(body: &Body) -> bool {
    matches!(body, Body::Claimed(_) | Body::Started(_) | Body::Renew(_) | Body::AttemptReport(_))
}

/// Live handle to a running outbound [`RunnerAgent`].
pub struct RunnerHandle {
    device_id: String,
    shutdown_tx: watch::Sender<bool>,
    drop_ws_notify: Arc<Notify>,
    hold_reconnect: Arc<AtomicBool>,
    connected: Arc<AtomicBool>,
    reconnect_count: Arc<AtomicUsize>,
    claimed_count: Arc<AtomicUsize>,
    launched_count: Arc<AtomicUsize>,
    verified_count: Arc<AtomicUsize>,
    killed_count: Arc<AtomicUsize>,
    clock: Arc<ClockGuard>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl RunnerHandle {
    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::SeqCst)
    }

    pub fn reconnect_count(&self) -> usize {
        self.reconnect_count.load(Ordering::SeqCst)
    }

    pub fn claimed_attempt_count(&self) -> usize {
        self.claimed_count.load(Ordering::SeqCst)
    }

    pub fn launched_attempt_count(&self) -> usize {
        self.launched_count.load(Ordering::SeqCst)
    }

    pub fn verified_task_count(&self) -> usize {
        self.verified_count.load(Ordering::SeqCst)
    }

    pub fn killed_attempt_count(&self) -> usize {
        self.killed_count.load(Ordering::SeqCst)
    }

    /// Closed from a clock anomaly until Home confirmed epoch and leases. Whoever relays a
    /// stream for this runner has to hold it back meanwhile.
    pub fn freeze_gate(&self) -> FreezeGate {
        self.clock.gate.clone()
    }

    /// Test-only: lets the wall clock run ahead, as after the machine slept.
    pub fn simulate_sleep_for_test(&self, slept: Duration) {
        self.clock.simulated_ms.fetch_add(slept.as_millis() as u64, Ordering::SeqCst);
        self.clock.check();
    }

    /// Test-only: cuts the outbound WSS link and holds reconnection paused so conservative
    /// stop-line freeze behavior can be verified deterministically.
    pub fn simulate_disconnect_for_test(&self) {
        self.hold_reconnect.store(true, Ordering::SeqCst);
        self.drop_ws_notify.notify_one();
    }

    /// Test-only: cuts the outbound WSS link and lets exponential-backoff auto-reconnect recover (P1-10).
    pub fn simulate_transient_disconnect_for_test(&self) {
        self.hold_reconnect.store(false, Ordering::SeqCst);
        self.drop_ws_notify.notify_one();
    }

    /// Test-only: releases a held disconnect so the runner reconnects automatically.
    pub fn resume_reconnect_for_test(&self) {
        self.hold_reconnect.store(false, Ordering::SeqCst);
    }

    pub async fn stop(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(t) = self.task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(5), t).await;
        }
    }
}

impl Drop for RunnerHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Outbound Runner daemon connecting to Home over mandatory mTLS 1.3 `/v1/runner`.
pub struct RunnerAgent;

impl RunnerAgent {
    pub async fn start(mut cfg: RunnerConfig) -> Result<RunnerHandle> {
        // The caller may use the same probe result for several runners.
        let gate = FreezeGate::default();
        cfg.isolation.freeze = gate.clone();
        let clock = Arc::new(ClockGuard::new(gate));
        std::fs::create_dir_all(&cfg.work_dir)?;
        if let Some(parent) = cfg.db_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        // Open durable SQLite claim ledger and honestly probe any interrupted attempts on restart (P0-4):
        // - `Stage::Claimed`: `RunnerState::step(Restarted)` proves `NeverStarted` (nothing was launched).
        // - `Stage::Launching | Stage::Running`: without OS-level proof of process exit, report
        //   `Probe::Unknown` -> `ProcessEvidence::Indeterminate` so Home enters `Reconciling`
        //   (NEVER blindly claim `Probe::Gone`!).
        let mut db = RunnerDb::open(&cfg.db_path, &cfg.device_id, Durability::Full)?;
        let probes: BTreeMap<String, Probe> = db
            .state()
            .runs
            .iter()
            .filter(|(_, r)| matches!(r.stage, Stage::Launching | Stage::Running))
            .map(|(k, _)| (k.clone(), Probe::Unknown))
            .collect();
        let has_live_runs = db
            .state()
            .runs
            .values()
            .any(|r| matches!(r.stage, Stage::Claimed | Stage::Launching | Stage::Running));
        if has_live_runs {
            let _ = db.step(RunnerInput::Restarted { probes }, 0)?;
        }
        let db = Arc::new(Mutex::new(db));

        let (ws_stream, welcome_home, negotiated) =
            connect_runner_ws(&cfg.identity, cfg.host_id.is_some()).await?;
        let started_mono = Instant::now();
        {
            let mut guard = db.lock().map_err(|_| RunnerError::Invalid("runner db poisoned".into()))?;
            let now_ms = started_mono.elapsed().as_millis() as u64;
            let _ = guard.step(
                RunnerInput::TrustHome { home_id: welcome_home.home_id.clone(), epoch: welcome_home.epoch },
                now_ms,
            )?;
        }

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let drop_ws_notify = Arc::new(Notify::new());
        let hold_reconnect = Arc::new(AtomicBool::new(false));
        let connected = Arc::new(AtomicBool::new(true));
        let reconnect_count = Arc::new(AtomicUsize::new(0));
        let claimed_count = Arc::new(AtomicUsize::new(0));
        let launched_count = Arc::new(AtomicUsize::new(0));
        let verified_count = Arc::new(AtomicUsize::new(0));
        let killed_count = Arc::new(AtomicUsize::new(0));

        let device_id = cfg.device_id.clone();
        let drop_ws_clone = Arc::clone(&drop_ws_notify);
        let hold_rc_clone = Arc::clone(&hold_reconnect);
        let connected_clone = Arc::clone(&connected);
        let rc_count_clone = Arc::clone(&reconnect_count);
        let claimed_clone = Arc::clone(&claimed_count);
        let launched_clone = Arc::clone(&launched_count);
        let verified_clone = Arc::clone(&verified_count);
        let killed_clone = Arc::clone(&killed_count);

        let loop_clock = Arc::clone(&clock);
        let task = tokio::spawn(async move {
            // Apart from the main loop, which may be waiting for the network.
            let watch_clock = Arc::clone(&loop_clock);
            let watcher = tokio::spawn(async move {
                let mut every = tokio::time::interval(Duration::from_millis(500));
                every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    every.tick().await;
                    watch_clock.check();
                }
            });
            run_runner_loop(
                cfg,
                db,
                ws_stream,
                negotiated,
                started_mono,
                shutdown_rx,
                drop_ws_clone,
                hold_rc_clone,
                connected_clone,
                rc_count_clone,
                claimed_clone,
                launched_clone,
                verified_clone,
                killed_clone,
                loop_clock,
            )
            .await;
            watcher.abort();
        });

        Ok(RunnerHandle {
            device_id,
            shutdown_tx,
            drop_ws_notify,
            hold_reconnect,
            connected,
            reconnect_count,
            claimed_count,
            launched_count,
            verified_count,
            killed_count,
            clock,
            task: Some(task),
        })
    }
}

type RunnerWsStream =
    tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<wovra_net::Transport>>;

/// Connects and shakes hands. Also returns the features settled on for this connection.
async fn connect_runner_ws(
    identity: &PairedIdentity,
    bound_host: bool,
) -> Result<(RunnerWsStream, v1::HomeIdentity, BTreeSet<String>)> {
    let tls = wovra_net::client::connect_mtls_routed(identity, None).await?;

    let ws_url = format!("wss://{}/v1/runner", identity.sync_addr);
    let req =
        ws_url.into_client_request().map_err(|e| RunnerError::Invalid(format!("bad ws request: {e}")))?;
    let (mut ws, _resp) =
        tokio::time::timeout(Duration::from_secs(10), tokio_tungstenite::client_async(req, tls))
            .await
            .map_err(|_| RunnerError::Invalid("runner WS upgrade timed out".into()))?
            .map_err(|e| RunnerError::Invalid(format!("runner WS upgrade failed: {e}")))?;

    // Send Hello and await Welcome.
    let mut features: Vec<_> = RUNNER_ENABLED_FEATURES.iter().map(|s| (*s).to_owned()).collect();
    if bound_host {
        features.push(FEATURE_VERIFICATION_JOB_V2.to_owned());
    }
    let hello = Body::Hello(v1::Hello {
        versions: vec![PROTOCOL_VERSION],
        features,
        max_frame_bytes: DEFAULT_MAX_FRAME as u32,
        known_home: None,
        cursors: BTreeMap::new(),
    });
    let env = envelope(&identity.workspace, "r-hello".to_owned(), hello);
    let bytes = encode(&env).map_err(|e| RunnerError::Invalid(e.to_string()))?;
    ws.send(WsMessage::Binary(bytes.into()))
        .await
        .map_err(|e| RunnerError::Invalid(format!("send Hello failed: {e}")))?;

    let welcome = loop {
        let msg = tokio::time::timeout(Duration::from_secs(10), ws.next())
            .await
            .map_err(|_| RunnerError::Invalid("Welcome timeout".into()))?
            .ok_or_else(|| RunnerError::Invalid("WS closed before Welcome".into()))?
            .map_err(|e| RunnerError::Invalid(format!("WS read error: {e}")))?;
        if let WsMessage::Binary(b) = msg {
            let env = decode(&b, DEFAULT_MAX_FRAME)
                .map_err(|e| RunnerError::Invalid(format!("decode Welcome: {e}")))?;
            match env.body {
                Some(Body::Welcome(w)) => break w,
                Some(Body::Error(e)) => {
                    return Err(RunnerError::Invalid(format!("Home rejected runner Hello: {}", e.message)));
                }
                _ => continue,
            }
        }
    };
    let home = welcome.home.ok_or_else(|| RunnerError::Invalid("Welcome missing home identity".into()))?;
    Ok((ws, home, welcome.features.into_iter().collect()))
}

fn honest_caps(cfg: &RunnerConfig) -> RunnerCapabilities {
    let mut caps = cfg.capabilities.clone();
    // P0-3: Never advertise a higher isolation level than actually probed!
    caps.isolation_level = caps.isolation_level.min(cfg.isolation.isolation_level);
    caps.verified_platform = cfg.isolation.verified_platform;
    caps.arbitrary_cli_allowed = cfg.isolation.arbitrary_cli_allowed;
    caps
}

/// Bounded tombstone cache remembering `VerifyCancel` assignment keys that arrived before
/// (or out-of-order with) their `VerifyLease` so a late/reordered lease NEVER launches (R7 P1-3).
struct CancelledVerifyTombstones {
    order: VecDeque<(String, String, String)>,
    set: HashSet<(String, String, String)>,
    cap: usize,
}

impl CancelledVerifyTombstones {
    fn new(cap: usize) -> Self {
        Self { order: VecDeque::new(), set: HashSet::new(), cap: cap.max(16) }
    }

    fn insert(&mut self, key: (String, String, String)) {
        if key.2.is_empty() || self.set.contains(&key) {
            return;
        }
        while self.order.len() >= self.cap {
            if let Some(old) = self.order.pop_front() {
                self.set.remove(&old);
            }
        }
        self.set.insert(key.clone());
        self.order.push_back(key);
    }

    fn contains(&self, key: &(String, String, String)) -> bool {
        !key.2.is_empty() && self.set.contains(key)
    }
}

/// R7 P1-2: On any Runner WSS disconnect, immediately cancel all IN-FLIGHT verifications
/// (`verify_cancel_map`) so orphaned verifier processes never outlive the connection, while
/// strictly preserving already-completed unacked reports in `pending_verify_reports`!
fn on_ws_disconnected(
    ws_opt: &mut Option<RunnerWsStream>,
    connected: &Arc<AtomicBool>,
    next_reconnect_at: &mut Instant,
    reconnect_backoff_ms: u64,
    verify_cancel_map: &mut BTreeMap<(String, String, String), watch::Sender<bool>>,
) {
    *ws_opt = None;
    connected.store(false, Ordering::SeqCst);
    *next_reconnect_at = Instant::now() + Duration::from_millis(reconnect_backoff_ms);
    for (_, tx) in std::mem::take(verify_cancel_map) {
        let _ = tx.send(true);
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_runner_loop(
    cfg: RunnerConfig,
    db: Arc<Mutex<RunnerDb>>,
    initial_ws: RunnerWsStream,
    mut negotiated: BTreeSet<String>,
    started_mono: Instant,
    mut shutdown_rx: watch::Receiver<bool>,
    drop_ws_notify: Arc<Notify>,
    hold_reconnect: Arc<AtomicBool>,
    connected: Arc<AtomicBool>,
    reconnect_count: Arc<AtomicUsize>,
    claimed_count: Arc<AtomicUsize>,
    launched_count: Arc<AtomicUsize>,
    verified_count: Arc<AtomicUsize>,
    killed_count: Arc<AtomicUsize>,
    clock: Arc<ClockGuard>,
) {
    let mut reverify = Reverification::default();
    let mut deferred: VecDeque<WsMessage> = VecDeque::new();
    let mut policy_generation: u64 = 0;
    let mut binding_generation: u64 = cfg.binding_generation;
    let mut ws_opt: Option<RunnerWsStream> = Some(initial_ws);
    let mut msg_seq: u64 = 1;
    let (ev_tx, mut ev_rx) = mpsc::unbounded_channel::<RunnerInternalEvent>();
    let mut cancel_map: BTreeMap<String, watch::Sender<bool>> = BTreeMap::new();
    let mut deadline_map: BTreeMap<String, watch::Sender<Option<Instant>>> = BTreeMap::new();
    let mut lease_meta: BTreeMap<String, LeaseMeta> = BTreeMap::new();
    let mut launched_attempts: HashSet<String> = HashSet::new();
    let mut indeterminate_attempts: HashSet<String> = HashSet::new();
    let mut pending_indeterminate_reports: BTreeMap<String, Body> = BTreeMap::new();
    let mut chunk_seq_by_attempt: BTreeMap<String, u64> = BTreeMap::new();
    let mut effect_waiters = BTreeMap::<String, EffectWaiter>::new();
    // P1-4: Key pending reports AND active verification cancel channels by `(task_id, attempt_id, assignment_id)`!
    let mut native_jobs = BTreeMap::<String, VerificationJobIdentity>::new();
    let mut cancelled_native_jobs = BTreeSet::<(String, u64)>::new();
    let mut pending_verify_reports: BTreeMap<(String, String, String), PendingVerifyReport> = BTreeMap::new();
    let mut verify_cancel_map: BTreeMap<(String, String, String), watch::Sender<bool>> = BTreeMap::new();
    // P0 #2: Leases awaiting Home's `VerificationJobClaimAck` before workdir claim & launch.
    let mut pending_claim_acks: BTreeMap<String, PendingClaimedLease> = BTreeMap::new();
    // R7 P1-3: Bounded tombstone set for early-arriving `VerifyCancel` frames.
    let mut cancelled_verify_assignments = CancelledVerifyTombstones::new(2048);
    let mut reconnect_backoff_ms: u64 = 100;
    let mut next_reconnect_at = Instant::now();

    // Register honest Runner capabilities immediately on connect.
    if let Some(ws) = ws_opt.as_mut()
        && let Ok(txt) = serde_json::to_string(&RunnerControlFrame::RegisterCapabilities(honest_caps(&cfg)))
    {
        let _ = ws.send(WsMessage::Text(txt.into())).await;
    }

    let mut hb_interval = tokio::time::interval(cfg.heartbeat_interval.max(Duration::from_millis(50)));
    hb_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut tick_interval = tokio::time::interval(cfg.tick_interval.max(Duration::from_millis(25)));
    tick_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        if ws_opt.is_none() {
            effect_waiters.clear();
        }
        let generation = clock.check();
        if generation != reverify.generation {
            // The connection and all that was agreed on it are from before the anomaly. Without
            // it, in-flight verifications end and Home has to say again who it is.
            reverify = Reverification {
                generation,
                since_ms: started_mono.elapsed().as_millis() as u64,
                ..Default::default()
            };
            deferred.clear();
            pending_claim_acks.clear();
            on_ws_disconnected(
                &mut ws_opt,
                &connected,
                &mut next_reconnect_at,
                reconnect_backoff_ms,
                &mut verify_cancel_map,
            );
        }
        if clock.is_frozen() {
            reverify.epoch_confirmed &= ws_opt.is_some();
            // Told to stop, indeterminate, or gone: nothing to confirm any more.
            let live = live_attempts_for_reverify(&db);
            reverify.attempts.retain(|a, _| {
                live.contains_key(a)
                    && !indeterminate_attempts.contains(a)
                    && !cancel_map.get(a).is_some_and(|stop| *stop.borrow())
            });
            if reverify.epoch_confirmed && reverify.attempts.is_empty() {
                clock.confirm(reverify.generation);
            }
        }
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    for (_, tx) in std::mem::take(&mut cancel_map) {
                        let _ = tx.send(true);
                    }
                    for (_, tx) in std::mem::take(&mut verify_cancel_map) {
                        let _ = tx.send(true);
                    }
                    if let Some(mut ws) = ws_opt.take() {
                        let _ = ws.send(WsMessage::Close(None)).await;
                        let _ = ws.close(None).await;
                    }
                    connected.store(false, Ordering::SeqCst);
                    break;
                }
            }
            _ = drop_ws_notify.notified() => {
                if let Some(mut ws) = ws_opt.take() {
                    let _ = ws.close(None).await;
                }
                on_ws_disconnected(
                    &mut ws_opt,
                    &connected,
                    &mut next_reconnect_at,
                    reconnect_backoff_ms,
                    &mut verify_cancel_map,
                );
            }
            _ = hb_interval.tick() => {
                if let Some(ws) = ws_opt.as_mut()
                    && let Ok(txt) = serde_json::to_string(&RunnerControlFrame::RegisterCapabilities(honest_caps(&cfg)))
                    && ws.send(WsMessage::Text(txt.into())).await.is_err()
                {
                    on_ws_disconnected(
                        &mut ws_opt,
                        &connected,
                        &mut next_reconnect_at,
                        reconnect_backoff_ms,
                        &mut verify_cancel_map,
                    );
                }
            }
            _ = tick_interval.tick() => {
                // P1-10: Auto-reconnect with exponential backoff when disconnected (unless held by stop-line test).
                if ws_opt.is_none()
                    && !hold_reconnect.load(Ordering::SeqCst)
                    && Instant::now() >= next_reconnect_at
                {
                    match connect_runner_ws(&cfg.identity, cfg.host_id.is_some()).await {
                        Ok((_, home, _)) if clock.is_frozen() && !is_trusted_home(&db, &home) => {
                            reconnect_backoff_ms = (reconnect_backoff_ms * 2).min(2_000);
                            next_reconnect_at = Instant::now() + Duration::from_millis(reconnect_backoff_ms);
                        }
                        Ok((mut new_ws, welcome_home, features)) => {
                            negotiated = features;
                            let now_ms = started_mono.elapsed().as_millis() as u64;
                            let welcome_out = db.lock().ok().and_then(|mut g| {
                                g.step(
                                    RunnerInput::Message(Body::Welcome(v1::Welcome {
                                        version: PROTOCOL_VERSION,
                                        features: vec![],
                                        max_frame_bytes: DEFAULT_MAX_FRAME as u32,
                                        home: Some(welcome_home),
                                        mode: v1::HomeMode::Active as i32,
                                    })),
                                    now_ms,
                                )
                                .ok()
                            });
                            if let Ok(txt) = serde_json::to_string(&RunnerControlFrame::RegisterCapabilities(honest_caps(&cfg))) {
                                let _ = new_ws.send(WsMessage::Text(txt.into())).await;
                            }
                            // Re-flush all unacked VerifyReports upon reconnect (P1-10).
                            for frame in pending_verify_reports.values() {
                                if let Ok(txt) = frame.to_wire() {
                                    let _ = new_ws.send(WsMessage::Text(txt.into())).await;
                                }
                            }
                            ws_opt = Some(new_ws);
                            connected.store(true, Ordering::SeqCst);
                            reconnect_count.fetch_add(1, Ordering::SeqCst);
                            reconnect_backoff_ms = 100;
                            let mut welcome_out = welcome_out;
                            if clock.is_frozen() {
                                reverify.epoch_confirmed = true;
                                reverify.attempts = live_attempts_for_reverify(&db);
                                reverify.attempts.retain(|a, _| !indeterminate_attempts.contains(a));
                                // Ask now instead of when the next renewal is due.
                                if let Some(out) = welcome_out.as_mut() {
                                    for r in reverify.attempts.values() {
                                        out.send.push(Body::Renew(v1::Renew {
                                            r#ref: Some(v1::LeaseRef {
                                                task: r.task.clone(),
                                                attempt: r.attempt.clone(),
                                                epoch: r.epoch,
                                                fence: r.fence,
                                            }),
                                            echo: now_ms,
                                        }));
                                    }
                                }
                            }
                            // Re-flush any unacked Indeterminate AttemptReports on reconnect.
                            for body in pending_indeterminate_reports.values() {
                                if let Some(ws) = ws_opt.as_mut() {
                                    msg_seq += 1;
                                    let env = envelope(&cfg.identity.workspace, format!("r-{msg_seq}"), body.clone());
                                    if let Ok(bytes) = encode(&env) {
                                        let _ = ws.send(WsMessage::Binary(bytes.into())).await;
                                    }
                                }
                            }
                            if let Some(out) = welcome_out {
                                handle_runner_out(
                                    out,
                                    &cfg,
                                    &db,
                                    &mut ws_opt,
                                    &mut msg_seq,
                                    started_mono,
                                    &ev_tx,
                                    &mut cancel_map,
                                    &mut deadline_map,
                                    &lease_meta,
                                    &mut launched_attempts,
                                    &indeterminate_attempts,
                                    &launched_count,
                                    &killed_count,
                                    &connected,
                                    &negotiated,
                                ).await;
                            }
                        }
                        Err(_) => {
                            reconnect_backoff_ms = (reconnect_backoff_ms * 2).min(2_000);
                            next_reconnect_at = Instant::now() + Duration::from_millis(reconnect_backoff_ms);
                        }
                    }
                }

                // Re-send any unacked VerifyReports and Indeterminate AttemptReports periodically.
                if let Some(ws) = ws_opt.as_mut() {
                    let mut dropped = false;
                    for frame in pending_verify_reports.values() {
                        if let Ok(txt) = frame.to_wire()
                            && ws.send(WsMessage::Text(txt.into())).await.is_err()
                        {
                            dropped = true;
                            break;
                        }
                    }
                    if !dropped {
                        for body in pending_indeterminate_reports.values() {
                            msg_seq += 1;
                            let env = envelope(&cfg.identity.workspace, format!("r-{msg_seq}"), body.clone());
                            if let Ok(bytes) = encode(&env)
                                && ws.send(WsMessage::Binary(bytes.into())).await.is_err()
                            {
                                dropped = true;
                                break;
                            }
                        }
                    }
                    if dropped {
                        pending_claim_acks.clear();
                        on_ws_disconnected(
                            &mut ws_opt,
                            &connected,
                            &mut next_reconnect_at,
                            reconnect_backoff_ms,
                            &mut verify_cancel_map,
                        );
                    }
                }

                let now_ms = started_mono.elapsed().as_millis() as u64;
                let out_opt = db.lock().ok().and_then(|mut g| g.step(RunnerInput::Tick, now_ms).ok());
                sync_attempt_deadlines(&db, started_mono, &deadline_map);
                if let Some(out) = out_opt {
                    let was_connected = ws_opt.is_some();
                    handle_runner_out(
                        out,
                        &cfg,
                        &db,
                        &mut ws_opt,
                        &mut msg_seq,
                        started_mono,
                        &ev_tx,
                        &mut cancel_map,
                        &mut deadline_map,
                        &lease_meta,
                        &mut launched_attempts,
                        &indeterminate_attempts,
                        &launched_count,
                        &killed_count,
                        &connected,
                        &negotiated,
                    ).await;
                    if was_connected && ws_opt.is_none() {
                        on_ws_disconnected(
                            &mut ws_opt,
                            &connected,
                            &mut next_reconnect_at,
                            reconnect_backoff_ms,
                            &mut verify_cancel_map,
                        );
                    }
                }
            }
            Some(ev) = ev_rx.recv() => {
                let now_ms = started_mono.elapsed().as_millis() as u64;
                match ev {
                    RunnerInternalEvent::ExternalEffect { attempt, request, reply } => {
                        let prepared = prepare_external_effect(
                            &db, &attempt, request, now_ms, ws_opt.is_some(),
                            !clock.is_frozen() && negotiated.contains(FEATURE_EFFECT_V2),
                            &cancel_map,
                        );
                        let (action, body) = match prepared {
                            Ok(prepared) => prepared,
                            Err(error) => { let _ = reply.send(Err(error)); continue; }
                        };
                        effect_waiters.retain(|_, waiter| !waiter.reply.is_closed());
                        if effect_waiters.contains_key(&action) {
                            let _ = reply.send(Err(RunnerError::Invalid("external call is already outstanding".into())));
                            continue;
                        }
                        msg_seq += 1;
                        let env = envelope(&cfg.identity.workspace, format!("r-{msg_seq}"), body);
                        let bytes = match encode(&env) {
                            Ok(bytes) => bytes,
                            Err(error) => {
                                let _ = reply.send(Err(RunnerError::Invalid(error.to_string())));
                                continue;
                            }
                        };
                        if let Some(ws) = ws_opt.as_mut()
                            && ws.send(WsMessage::Binary(bytes.into())).await.is_ok()
                        {
                            effect_waiters.insert(action, EffectWaiter { attempt, reply });
                        } else {
                            let _ = reply.send(Err(RunnerError::Indeterminate("connection lost while sending the external request".into())));
                            on_ws_disconnected(&mut ws_opt, &connected, &mut next_reconnect_at, reconnect_backoff_ms, &mut verify_cancel_map);
                        }
                    }
                    RunnerInternalEvent::OutputChunk { attempt, text } => {
                        let cseq = chunk_seq_by_attempt.entry(attempt.clone()).or_insert(0);
                        *cseq += 1;
                        let block_id = format!("out-{attempt}-{}", *cseq);
                        let out_opt = db.lock().ok().and_then(|mut g| {
                            g.step(RunnerInput::Output { attempt, block_id, text }, now_ms).ok()
                        });
                        if let Some(out) = out_opt {
                            let was_connected = ws_opt.is_some();
                            handle_runner_out(
                                out,
                                &cfg,
                                &db,
                                &mut ws_opt,
                                &mut msg_seq,
                                started_mono,
                                &ev_tx,
                                &mut cancel_map,
                                &mut deadline_map,
                                &lease_meta,
                                &mut launched_attempts,
                                &indeterminate_attempts,
                                &launched_count,
                                &killed_count,
                                &connected,
                                &negotiated,
                            ).await;
                            if was_connected && ws_opt.is_none() {
                                on_ws_disconnected(
                                    &mut ws_opt,
                                    &connected,
                                    &mut next_reconnect_at,
                                    reconnect_backoff_ms,
                                    &mut verify_cancel_map,
                                );
                            }
                        }
                    }
                    RunnerInternalEvent::ExecutionFinished { attempt, completion } => {
                        effect_waiters.retain(|_, waiter| waiter.attempt != attempt);
                        // P0-4 & P0 #5: `RunnerInput::Exited` (which records `Stopped`) is ONLY
                        // fed when termination & stream cutoff are proven; unproven exits emit
                        // `ProcessEvidence::Indeterminate` directly and NEVER record `Stopped`!
                        cancel_map.remove(&attempt);
                        deadline_map.remove(&attempt);
                        match completion {
                            ExecutionCompletion::Indeterminate => {
                                indeterminate_attempts.insert(attempt.clone());
                                reverify.attempts.remove(&attempt);
                                let lease_ref = db.lock().ok().and_then(|g| {
                                    g.state().runs.get(&attempt).map(|r| v1::LeaseRef {
                                        task: r.task.clone(),
                                        attempt: r.attempt.clone(),
                                        epoch: r.epoch,
                                        fence: r.fence,
                                    })
                                });
                                let report_body = Body::AttemptReport(v1::AttemptReport {
                                    r#ref: lease_ref,
                                    evidence: v1::ProcessEvidence::Indeterminate as i32,
                                });
                                pending_indeterminate_reports.insert(attempt.clone(), report_body.clone());
                                if let Some(ws) = ws_opt.as_mut() {
                                    msg_seq += 1;
                                    let env =
                                        envelope(&cfg.identity.workspace, format!("r-{msg_seq}"), report_body);
                                    if let Ok(bytes) = encode(&env)
                                        && ws.send(WsMessage::Binary(bytes.into())).await.is_err()
                                    {
                                        pending_claim_acks.clear();
                                        on_ws_disconnected(
                                            &mut ws_opt,
                                            &connected,
                                            &mut next_reconnect_at,
                                            reconnect_backoff_ms,
                                            &mut verify_cancel_map,
                                        );
                                    }
                                }
                            }
                            ExecutionCompletion::Completed(finish) => {
                                let out_opt = db.lock().ok().and_then(|mut g| {
                                    g.step(RunnerInput::Exited { attempt, finish: Some(finish) }, now_ms).ok()
                                });
                                if let Some(out) = out_opt {
                                    let was_connected = ws_opt.is_some();
                                    handle_runner_out(
                                        out,
                                        &cfg,
                                        &db,
                                        &mut ws_opt,
                                        &mut msg_seq,
                                        started_mono,
                                        &ev_tx,
                                        &mut cancel_map,
                                        &mut deadline_map,
                                        &lease_meta,
                                        &mut launched_attempts,
                                        &indeterminate_attempts,
                                        &launched_count,
                                        &killed_count,
                                        &connected,
                                        &negotiated,
                                    )
                                    .await;
                                    if was_connected && ws_opt.is_none() {
                                        pending_claim_acks.clear();
                                        on_ws_disconnected(
                                            &mut ws_opt,
                                            &connected,
                                            &mut next_reconnect_at,
                                            reconnect_backoff_ms,
                                            &mut verify_cancel_map,
                                        );
                                    }
                                }
                            }
                            ExecutionCompletion::Stopped => {
                                let out_opt = db.lock().ok().and_then(|mut g| {
                                    g.step(RunnerInput::Exited { attempt, finish: None }, now_ms).ok()
                                });
                                if let Some(out) = out_opt {
                                    let was_connected = ws_opt.is_some();
                                    handle_runner_out(
                                        out,
                                        &cfg,
                                        &db,
                                        &mut ws_opt,
                                        &mut msg_seq,
                                        started_mono,
                                        &ev_tx,
                                        &mut cancel_map,
                                        &mut deadline_map,
                                        &lease_meta,
                                        &mut launched_attempts,
                                        &indeterminate_attempts,
                                        &launched_count,
                                        &killed_count,
                                        &connected,
                                        &negotiated,
                                    )
                                    .await;
                                    if was_connected && ws_opt.is_none() {
                                        pending_claim_acks.clear();
                                        on_ws_disconnected(
                                            &mut ws_opt,
                                            &connected,
                                            &mut next_reconnect_at,
                                            reconnect_backoff_ms,
                                            &mut verify_cancel_map,
                                        );
                                    }
                                }
                            }
                        }
                    }
                    RunnerInternalEvent::VerificationFinished {
                        task_id,
                        attempt_id,
                        assignment_id,
                        report,
                    } => {
                        verified_count.fetch_add(1, Ordering::SeqCst);
                        let key = (task_id, attempt_id, assignment_id);
                        verify_cancel_map.remove(&key);
                        let report = *report;
                        pending_verify_reports.insert(key, report.clone());
                        if let Some(ws) = ws_opt.as_mut()
                            && let Ok(txt) = report.to_wire()
                            && ws.send(WsMessage::Text(txt.into())).await.is_err()
                        {
                            on_ws_disconnected(
                                &mut ws_opt,
                                &connected,
                                &mut next_reconnect_at,
                                reconnect_backoff_ms,
                                &mut verify_cancel_map,
                            );
                        }
                    }
                    RunnerInternalEvent::VerificationReleased {
                        task_id,
                        attempt_id,
                        assignment_id,
                        frame,
                    } => {
                        verify_cancel_map.remove(&(task_id, attempt_id, assignment_id.clone()));
                        if let Some(ws) = ws_opt.as_mut()
                            && let Ok(txt) = verification_control_text(&frame, &native_jobs)
                            && ws.send(WsMessage::Text(txt.into())).await.is_err()
                        {
                            on_ws_disconnected(
                                &mut ws_opt,
                                &connected,
                                &mut next_reconnect_at,
                                reconnect_backoff_ms,
                                &mut verify_cancel_map,
                            );
                        }
                        native_jobs.remove(&assignment_id);
                    }
                    RunnerInternalEvent::VerificationCancelled {
                        task_id,
                        attempt_id,
                        assignment_id,
                    } => {
                        let key = (task_id, attempt_id, assignment_id);
                        verify_cancel_map.remove(&key);
                        pending_verify_reports.remove(&key);
                    }
                    RunnerInternalEvent::VerificationRenew { frame } => {
                        if let Some(ws) = ws_opt.as_mut()
                            && let Ok(txt) = verification_control_text(&frame, &native_jobs)
                            && ws.send(WsMessage::Text(txt.into())).await.is_err()
                        {
                            on_ws_disconnected(
                                &mut ws_opt,
                                &connected,
                                &mut next_reconnect_at,
                                reconnect_backoff_ms,
                                &mut verify_cancel_map,
                            );
                        }
                    }
                }
            }
            ws_item = async {
                if !clock.is_frozen()
                    && let Some(msg) = deferred.pop_front()
                {
                    return Some(Ok(msg));
                }
                match ws_opt.as_mut() {
                    Some(ws) => ws.next().await,
                    None => std::future::pending().await,
                }
            } => {
                let Some(msg_res) = ws_item else {
                    on_ws_disconnected(
                        &mut ws_opt,
                        &connected,
                        &mut next_reconnect_at,
                        reconnect_backoff_ms,
                        &mut verify_cancel_map,
                    );
                    continue;
                };
                let msg = match msg_res {
                    Ok(m) => m,
                    Err(_) => {
                        on_ws_disconnected(
                            &mut ws_opt,
                            &connected,
                            &mut next_reconnect_at,
                            reconnect_backoff_ms,
                            &mut verify_cancel_map,
                        );
                        continue;
                    }
                };
                // Woke up with this in the buffer: it is from before.
                if clock.check() != reverify.generation {
                    continue;
                }
                let now_ms = started_mono.elapsed().as_millis() as u64;
                match msg {
                    WsMessage::Close(_) => {
                        on_ws_disconnected(
                            &mut ws_opt,
                            &connected,
                            &mut next_reconnect_at,
                            reconnect_backoff_ms,
                            &mut verify_cancel_map,
                        );
                    }
                    WsMessage::Ping(p) => {
                        if let Some(ws) = ws_opt.as_mut() {
                            let _ = ws.send(WsMessage::Pong(p)).await;
                        }
                    }
                    WsMessage::Text(txt) => {
                        if let Ok(RunnerControlMessage::V2(frame)) = decode_runner_control(txt.as_str(), &negotiated) {
                            match *frame {
                                RunnerControlFrameV2::VerificationJobCancel(cancel) => {
                                    if cancelled_native_jobs.len() >= 2048 {
                                        cancelled_native_jobs.pop_first();
                                    }
                                    cancelled_native_jobs.insert((cancel.assignment_id.clone(), cancel.job_gen));
                                    pending_claim_acks.remove(&cancel.assignment_id);
                                    if let Some(job) = native_jobs.get(&cancel.assignment_id).filter(|job| job.job_gen == cancel.job_gen) {
                                        let key = (job.task_id.clone().unwrap_or_default(), job.attempt_id.clone().unwrap_or_default(), cancel.assignment_id);
                                        if let Some(stop) = verify_cancel_map.remove(&key) {
                                            let _ = stop.send(true);
                                        }
                                    }
                                    continue;
                                }
                                RunnerControlFrameV2::VerificationJobReportAck(ack) => {
                                    if let Some(job) = native_jobs.get(&ack.assignment_id).filter(|job| job.job_gen == ack.job_gen) {
                                        let key = (job.task_id.clone().unwrap_or_default(), job.attempt_id.clone().unwrap_or_default(), ack.assignment_id.clone());
                                        let matches = pending_verify_reports.get(&key).and_then(|report| report.to_wire().ok())
                                            .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
                                            .is_some_and(|wire| wire["result_digest"] == ack.result_digest);
                                        if matches {
                                            pending_verify_reports.remove(&key);
                                            native_jobs.remove(&ack.assignment_id);
                                        }
                                    }
                                    continue;
                                }
                                _ => {}
                            }
                        }
                        // Round-2 P0 #2: Handle Home's `verification_job_claim_ack` ONLY when a
                        // real matched pending claim exists in `pending_claim_acks`! Unsolicited
                        // ACKs without a matched pending claim are rejected/ignored.
                        if let Ok(claim_ack_frame) = serde_json::from_str::<ClaimAckWireFrame>(txt.as_str())
                            && claim_ack_frame.r#type == "verification_job_claim_ack"
                        {
                            let ack = claim_ack_frame.ack;
                            if let Some(pending) = pending_claim_acks.remove(&ack.assignment_id) {
                                let lease_key = (
                                    pending.task_id.clone(),
                                    pending.attempt_id.clone(),
                                    pending.assignment_id.clone(),
                                );
                                if cancelled_verify_assignments.contains(&lease_key) {
                                    continue;
                                }
                                let site = VerifierSite {
                                    device_id: &cfg.device_id,
                                    host_id: cfg.host_id.as_deref(),
                                    binding_generation,
                                    os: &cfg.isolation.os,
                                    trusted_toolchain_digests: &cfg.trusted_toolchain_digests,
                                    policy_generation,
                                    assignment_id: &pending.assignment_id,
                                    job_kind: pending.job_kind,
                                    executor_device_id: &pending.executor_device_id,
                                };
                                match validate_claim_ack_for_pending(
                                    &site,
                                    &pending.hosts,
                                    &pending.verdict,
                                    &pending.claim,
                                    &ack,
                                ) {
                                    Ok(()) => {
                                        policy_generation = policy_generation.max(ack.policy_generation);
                                        binding_generation = binding_generation.max(ack.binding_generation);
                                        launch_verified_lease(
                                            &cfg,
                                            &ev_tx,
                                            &mut verify_cancel_map,
                                            pending.task_id,
                                            pending.attempt_id,
                                            pending.rev,
                                            pending.assignment_id,
                                            pending.session,
                                            pending.executor_device_id,
                                            pending.manifest_digest,
                                            pending.manifest_json,
                                            pending.expected_baseline_commit,
                                            pending.expected_verify_cmd,
                                            pending.expected_allowed_paths,
                                            pending.expected_history_access,
                                            pending.verdict.trust,
                                            Some(ack.verifier_workdir_nonce),
                                            ack.upstream_execution_nonces,
                                            ack.grant_id,
                                            pending.native,
                                        );
                                    }
                                    Err(why) => {
                                        let frame = RunnerControlFrame::VerifyRelease {
                                            task_id: pending.task_id.clone(),
                                            attempt_id: pending.attempt_id.clone(),
                                            rev: pending.rev,
                                            assignment_id: pending.assignment_id.clone(),
                                            reason: format!("never_started: {why}"),
                                        };
                                        let _ = ev_tx.send(RunnerInternalEvent::VerificationReleased {
                                            task_id: pending.task_id,
                                            attempt_id: pending.attempt_id,
                                            assignment_id: pending.assignment_id,
                                            frame: Box::new(frame),
                                        });
                                    }
                                }
                            }
                            continue;
                        }
                        // Round-2 P0 #2: Native v2 `verification_job_lease`
                        // ALWAYS validates host bindings, sends `verification_job_claim`, and
                        // waits for a matched `verification_job_claim_ack` before launching!
                        if let Ok(v2_lease) =
                            serde_json::from_str::<V2VerificationJobLeaseWire>(txt.as_str())
                            && v2_lease.r#type == "verification_job_lease"
                        {
                            if clock.is_frozen() {
                                if deferred.len() < MAX_DEFERRED_LEASES {
                                    deferred.push_back(WsMessage::Text(txt));
                                }
                                continue;
                            }
                            let native = negotiated.contains(FEATURE_VERIFICATION_JOB_V2);
                            if native && cancelled_native_jobs.contains(&(v2_lease.job.assignment_id.clone(), v2_lease.job.job_gen)) {
                                continue;
                            }
                            if native {
                                native_jobs.insert(v2_lease.job.assignment_id.clone(), v2_lease.job.clone());
                            }
                            let task_id = v2_lease.job.task_id.clone().unwrap_or_default();
                            let attempt_id = v2_lease.job.attempt_id.clone().unwrap_or_default();
                            let rev = v2_lease.job.task_rev.unwrap_or(0);
                            let assignment_id = v2_lease.job.assignment_id.clone();
                            let lease_key = (task_id.clone(), attempt_id.clone(), assignment_id.clone());
                            if cancelled_verify_assignments.contains(&lease_key) {
                                continue;
                            }
                            if v2_lease.schema_version != RUNNER_PROTO_SCHEMA_VERSION_V2
                                || v2_lease.job.verifier_device_id != cfg.device_id
                                || v2_lease
                                    .required_capabilities
                                    .iter()
                                    .any(|c| !RUNNER_ENABLED_FEATURES.contains(&c.as_str())
                                        && !(c == FEATURE_VERIFICATION_JOB_V2 && native))
                                || v2_lease.job.job_kind != VerificationJobKind::NodeVerify
                            {
                                let frame = RunnerControlFrame::VerifyRelease {
                                    task_id: task_id.clone(),
                                    attempt_id: attempt_id.clone(),
                                    rev,
                                    assignment_id: assignment_id.clone(),
                                    reason: format!(
                                        "never_started: invalid v2 verification_job_lease header (schema={}, target={})",
                                        v2_lease.schema_version, v2_lease.job.verifier_device_id
                                    ),
                                };
                                let _ = ev_tx.send(RunnerInternalEvent::VerificationReleased {
                                    task_id,
                                    attempt_id,
                                    assignment_id,
                                    frame: Box::new(frame),
                                });
                                continue;
                            }
                            let mut hosts =
                                serde_json::from_str::<VerifyLeaseHosts>(txt.as_str()).unwrap_or_default();
                            hosts.schema_version = Some(v2_lease.schema_version);
                            hosts.policy_generation = Some(v2_lease.job.policy_generation);
                            hosts.input_trust = Some(v2_lease.input_trust);
                            let executor_device_id = v2_lease.executor_device_id;
                            let manifest_json =
                                v2_lease.manifest_json.unwrap_or_else(|| "{}".to_owned());
                            let expected_baseline_commit = v2_lease.expected_baseline_commit;
                            let expected_verify_cmd = v2_lease.expected_verify_cmd;
                            let expected_history_access =
                                v2_lease.expected_history_access.unwrap_or(true);
                            let expected_allowed_paths = match &v2_lease.write_policy {
                                WritePolicySpec::WriteSubset { allowed_paths, .. } => allowed_paths.clone(),
                                WritePolicySpec::ReadOnlySnapshot { allowed_read_paths } => {
                                    allowed_read_paths.clone()
                                }
                                WritePolicySpec::DenyAll {} => Vec::new(),
                            };
                            let site = VerifierSite {
                                device_id: &cfg.device_id,
                                host_id: cfg.host_id.as_deref(),
                                binding_generation,
                                os: &cfg.isolation.os,
                                trusted_toolchain_digests: &cfg.trusted_toolchain_digests,
                                policy_generation,
                                assignment_id: &assignment_id,
                                job_kind: v2_lease.job.job_kind,
                                executor_device_id: &executor_device_id,
                            };
                            let verdict = match validate_verification_trust(&site, &hosts) {
                                Ok(v) => v,
                                Err(why) => {
                                    let frame = RunnerControlFrame::VerifyRelease {
                                        task_id: task_id.clone(),
                                        attempt_id: attempt_id.clone(),
                                        rev,
                                        assignment_id: assignment_id.clone(),
                                        reason: format!("never_started: {why}"),
                                    };
                                    let _ = ev_tx.send(RunnerInternalEvent::VerificationReleased {
                                        task_id,
                                        attempt_id,
                                        assignment_id,
                                        frame: Box::new(frame),
                                    });
                                    continue;
                                }
                            };
                            let known = verify_cancel_map.contains_key(&lease_key)
                                || pending_verify_reports.contains_key(&lease_key)
                                || pending_claim_acks.contains_key(&assignment_id);
                            if known {
                                continue;
                            }
                            match build_verification_claim(&site, &hosts, &verdict) {
                                Ok(claim) => {
                                    let wire = ClaimWireFrame {
                                        r#type: "verification_job_claim",
                                        claim: claim.clone(),
                                    };
                                    if let Some(ws) = ws_opt.as_mut()
                                        && let Ok(claim_txt) = serde_json::to_string(&wire)
                                        && ws.send(WsMessage::Text(claim_txt.into())).await.is_ok()
                                    {
                                        pending_claim_acks.insert(
                                            assignment_id.clone(),
                                            PendingClaimedLease {
                                                native: native.then(|| NativeVerification {
                                                    job: v2_lease.job.clone(),
                                                    tree_sha: v2_lease.result_tree_sha,
                                                    baseline_commit: expected_baseline_commit.clone(),
                                                    template_digest: v2_lease.template_digest,
                                                    toolchain_digest: claim.trusted_toolchain_digest.clone(),
                                                }),
                                                task_id,
                                                attempt_id,
                                                rev,
                                                assignment_id,
                                                session: v2_lease.session,
                                                executor_device_id,
                                                manifest_digest: v2_lease
                                                    .job
                                                    .manifest_digest
                                                    .unwrap_or(v2_lease.job.input_digest),
                                                manifest_json,
                                                expected_baseline_commit,
                                                expected_verify_cmd,
                                                expected_allowed_paths,
                                                expected_history_access,
                                                job_kind: v2_lease.job.job_kind,
                                                hosts,
                                                verdict,
                                                claim,
                                            },
                                        );
                                    } else {
                                        pending_claim_acks.clear();
                                        on_ws_disconnected(
                                            &mut ws_opt,
                                            &connected,
                                            &mut next_reconnect_at,
                                            reconnect_backoff_ms,
                                            &mut verify_cancel_map,
                                        );
                                    }
                                }
                                Err(why) => {
                                    let frame = RunnerControlFrame::VerifyRelease {
                                        task_id: task_id.clone(),
                                        attempt_id: attempt_id.clone(),
                                        rev,
                                        assignment_id: assignment_id.clone(),
                                        reason: format!("never_started: {why}"),
                                    };
                                    let _ = ev_tx.send(RunnerInternalEvent::VerificationReleased {
                                        task_id,
                                        attempt_id,
                                        assignment_id,
                                        frame: Box::new(frame),
                                    });
                                }
                            }
                            continue;
                        }
                        match serde_json::from_str::<RunnerControlFrame>(txt.as_str()) {
                            Ok(RunnerControlFrame::VerifyReportAck {
                                task_id,
                                attempt_id,
                                assignment_id,
                                ..
                            }) => {
                                // P1-4: Only remove the EXACT `(task_id, attempt_id, assignment_id)` entry
                                // so a late ACK from an older assignment NEVER deletes a newer pending report!
                                pending_verify_reports.remove(&(task_id, attempt_id, assignment_id));
                            }
                            Ok(RunnerControlFrame::VerifyCancel {
                                task_id,
                                attempt_id,
                                assignment_id,
                                ..
                            }) => {
                                // R8 P1: Never wildcard-cancel or write wildcard tombstones on an
                                // empty `assignment_id` — ignore immediately!
                                if assignment_id.is_empty() {
                                    continue;
                                }
                                // P1-3: Record tombstone BEFORE checking active map so an early
                                // `VerifyCancel` arriving ahead of `VerifyLease` blocks launch!
                                pending_claim_acks.remove(&assignment_id);
                                let key = (task_id, attempt_id, assignment_id);
                                cancelled_verify_assignments.insert(key.clone());
                                if let Some(tx) = verify_cancel_map.remove(&key) {
                                    let _ = tx.send(true);
                                }
                                pending_verify_reports.remove(&key);
                            }
                            Ok(RunnerControlFrame::VerifyLease { .. }) if clock.is_frozen() => {
                                if deferred.len() < MAX_DEFERRED_LEASES {
                                    deferred.push_back(WsMessage::Text(txt));
                                }
                            }
                            Ok(RunnerControlFrame::VerifyLease {
                                task_id,
                                attempt_id,
                                rev,
                                assignment_id,
                                session,
                                executor_device_id,
                                manifest_digest,
                                manifest_json,
                                expected_baseline_commit,
                                expected_verify_cmd,
                                expected_allowed_paths,
                                expected_history_access,
                            }) => {
                                // R7 P1-3: Refuse to launch any VerifyLease whose assignment was
                                // already tombstoned by an earlier `VerifyCancel`!
                                let lease_key = (
                                    task_id.clone(),
                                    attempt_id.clone(),
                                    assignment_id.clone(),
                                );
                                if cancelled_verify_assignments.contains(&lease_key) {
                                    continue;
                                }
                                // Round-2 P0 #1: In production (`allow_legacy_v1_verify == false`),
                                // EVERY hostless/unbound VerifyLease is refused fail-closed!
                                // Only explicit test fixtures calling `allow_legacy_v1_verify_for_test`
                                // may enter the legacy v1 path when `host_id.is_none() && !says_hosts`.
                                let hosts_res = serde_json::from_str::<VerifyLeaseHosts>(txt.as_str());
                                let says_hosts = hosts_res.as_ref().is_ok_and(VerifyLeaseHosts::has_v2_or_host_fields);
                                let use_legacy_v1 = cfg.allow_legacy_v1_verify
                                    && cfg.host_id.is_none()
                                    && !says_hosts;
                                if use_legacy_v1 {
                                    if executor_device_id == cfg.device_id {
                                        let frame = RunnerControlFrame::VerifyRelease {
                                            task_id: task_id.clone(),
                                            attempt_id: attempt_id.clone(),
                                            rev,
                                            assignment_id: assignment_id.clone(),
                                            reason: format!(
                                                "never_started: {ERR_SELF_VERIFY_FORBIDDEN}: same device without grant"
                                            ),
                                        };
                                        let _ = ev_tx.send(RunnerInternalEvent::VerificationReleased {
                                            task_id,
                                            attempt_id,
                                            assignment_id,
                                            frame: Box::new(frame),
                                        });
                                        continue;
                                    }
                                    launch_verified_lease(
                                        &cfg,
                                        &ev_tx,
                                        &mut verify_cancel_map,
                                        task_id,
                                        attempt_id,
                                        rev,
                                        assignment_id,
                                        session,
                                        executor_device_id,
                                        manifest_digest,
                                        manifest_json,
                                        expected_baseline_commit,
                                        expected_verify_cmd,
                                        expected_allowed_paths,
                                        expected_history_access,
                                        VerificationTrustLevel::IndependentVerified,
                                        None,
                                        Vec::new(),
                                        None,
                                        None,
                                    );
                                    continue;
                                }

                                let hosts = match hosts_res {
                                    Ok(h) => h,
                                    Err(e) => {
                                        let frame = RunnerControlFrame::VerifyRelease {
                                            task_id: task_id.clone(),
                                            attempt_id: attempt_id.clone(),
                                            rev,
                                            assignment_id: assignment_id.clone(),
                                            reason: format!("never_started: {ERR_SELF_VERIFY_FORBIDDEN}: {e}"),
                                        };
                                        let _ = ev_tx.send(RunnerInternalEvent::VerificationReleased {
                                            task_id,
                                            attempt_id,
                                            assignment_id,
                                            frame: Box::new(frame),
                                        });
                                        continue;
                                    }
                                };
                                let site = VerifierSite {
                                    device_id: &cfg.device_id,
                                    host_id: cfg.host_id.as_deref(),
                                    binding_generation,
                                    os: &cfg.isolation.os,
                                    trusted_toolchain_digests: &cfg.trusted_toolchain_digests,
                                    policy_generation,
                                    assignment_id: &assignment_id,
                                    job_kind: VerificationJobKind::NodeVerify,
                                    executor_device_id: &executor_device_id,
                                };
                                let verdict = match validate_verification_trust(&site, &hosts) {
                                    Ok(v) => v,
                                    Err(why) => {
                                        let frame = RunnerControlFrame::VerifyRelease {
                                            task_id: task_id.clone(),
                                            attempt_id: attempt_id.clone(),
                                            rev,
                                            assignment_id: assignment_id.clone(),
                                            reason: format!("never_started: {why}"),
                                        };
                                        let _ = ev_tx.send(RunnerInternalEvent::VerificationReleased {
                                            task_id,
                                            attempt_id,
                                            assignment_id,
                                            frame: Box::new(frame),
                                        });
                                        continue;
                                    }
                                };
                                policy_generation = policy_generation.max(hosts.policy_generation.unwrap_or(0));
                                binding_generation = binding_generation.max(hosts.binding_generation.unwrap_or(0));

                                // A repeated lease must neither reuse a nonce nor duplicate a live job.
                                let known = verify_cancel_map.contains_key(&lease_key)
                                    || pending_verify_reports.contains_key(&lease_key)
                                    || pending_claim_acks.contains_key(&assignment_id);
                                if known && (verdict.grant.is_some() || hosts.requires_claim_ack(&verdict)) {
                                    continue;
                                }

                                // Round-2 P0 #2: NEVER accept an inline `claim_ack`; ALWAYS perform
                                // the matched `verification_job_claim` -> `verification_job_claim_ack`
                                // round-trip before claiming the workdir or launching!
                                if hosts.requires_claim_ack(&verdict) {
                                    match build_verification_claim(&site, &hosts, &verdict) {
                                        Ok(claim) => {
                                            let wire = ClaimWireFrame {
                                                r#type: "verification_job_claim",
                                                claim: claim.clone(),
                                            };
                                            if let Some(ws) = ws_opt.as_mut()
                                                && let Ok(claim_txt) = serde_json::to_string(&wire)
                                                && ws.send(WsMessage::Text(claim_txt.into())).await.is_ok()
                                            {
                                                pending_claim_acks.insert(
                                                    assignment_id.clone(),
                                                    PendingClaimedLease {
                                                        native: None,
                                                        task_id,
                                                        attempt_id,
                                                        rev,
                                                        assignment_id,
                                                        session,
                                                        executor_device_id,
                                                        manifest_digest,
                                                        manifest_json,
                                                        expected_baseline_commit,
                                                        expected_verify_cmd,
                                                        expected_allowed_paths,
                                                        expected_history_access,
                                                        job_kind: VerificationJobKind::NodeVerify,
                                                        hosts,
                                                        verdict,
                                                        claim,
                                                    },
                                                );
                                            } else {
                                                pending_claim_acks.clear();
                                                on_ws_disconnected(
                                                    &mut ws_opt,
                                                    &connected,
                                                    &mut next_reconnect_at,
                                                    reconnect_backoff_ms,
                                                    &mut verify_cancel_map,
                                                );
                                            }
                                        }
                                        Err(why) => {
                                            let frame = RunnerControlFrame::VerifyRelease {
                                                task_id: task_id.clone(),
                                                attempt_id: attempt_id.clone(),
                                                rev,
                                                assignment_id: assignment_id.clone(),
                                                reason: format!("never_started: {why}"),
                                            };
                                            let _ = ev_tx.send(RunnerInternalEvent::VerificationReleased {
                                                task_id,
                                                attempt_id,
                                                assignment_id,
                                                frame: Box::new(frame),
                                            });
                                        }
                                    }
                                    continue;
                                }

                                let grant_id = verdict.grant.as_ref().map(|g| g.grant_id.clone());
                                launch_verified_lease(
                                    &cfg,
                                    &ev_tx,
                                    &mut verify_cancel_map,
                                    task_id,
                                    attempt_id,
                                    rev,
                                    assignment_id,
                                    session,
                                    executor_device_id,
                                    manifest_digest,
                                    manifest_json,
                                    expected_baseline_commit,
                                    expected_verify_cmd,
                                    expected_allowed_paths,
                                    expected_history_access,
                                    verdict.trust,
                                    verdict.verifier_workdir_nonce,
                                    verdict.upstream_execution_nonces,
                                    grant_id,
                                    None,
                                );
                            }
                            _ => {}
                        }
                    }
                    WsMessage::Binary(b) => {
                        let Ok(env) = decode(&b, DEFAULT_MAX_FRAME) else { continue };
                        if check_negotiated(&negotiated, &env).is_err() {
                            continue;
                        }
                        let Some(body) = env.body else { continue };
                        match &body {
                            Body::EffectStatus(status) if effect_waiters.contains_key(&status.action_id) => {
                                if matches!(v1::EffectState::try_from(status.state),
                                    Ok(v1::EffectState::Done | v1::EffectState::Unknown | v1::EffectState::Denied | v1::EffectState::RejectedByRemote))
                                    && let Some(waiter) = effect_waiters.remove(&status.action_id)
                                {
                                    let _ = waiter.reply.send(Ok(status.clone()));
                                }
                                continue;
                            }
                            Body::Error(error) if let Some(waiter) = effect_waiters.remove(&error.ref_id) => {
                                let _ = waiter.reply.send(Err(RunnerError::Invalid(error.message.clone())));
                                continue;
                            }
                            _ => {}
                        }
                        // Clear any pending Indeterminate AttemptReport once Home acks it.
                        match &body {
                            Body::ReportAck(a) => {
                                pending_indeterminate_reports.remove(&a.attempt);
                                indeterminate_attempts.remove(&a.attempt);
                            }
                            Body::Error(e)
                                if e.code == v1::ErrorCode::NotFound as i32
                                    && pending_indeterminate_reports.remove(&e.ref_id).is_some() =>
                            {
                                indeterminate_attempts.remove(&e.ref_id);
                            }
                            _ => {}
                        }
                        if clock.is_frozen() && matches!(&body, Body::Lease(_)) {
                            if deferred.len() < MAX_DEFERRED_LEASES {
                                deferred.push_back(WsMessage::Binary(b));
                            }
                            continue;
                        }
                        // Capture LeaseAck fields BEFORE moving `body` into `db.step` so Round-4 P1 #5
                        // validates phase, full identity, freshness, and durable commit BEFORE mutating `stop_line`.
                        let lease_ack_info = if let Body::LeaseAck(ref a) = body {
                            a.r#ref.clone().map(|r| (r, a.echo, a.ttl_ms, a.phase))
                        } else {
                            None
                        };
                        if let Body::Lease(ref l) = body {
                            if let Some(ref r) = l.r#ref {
                                lease_meta.insert(
                                    r.attempt.clone(),
                                    LeaseMeta {
                                        input_digest: l.input.clone(),
                                        base_commit: l.base.clone(),
                                        checkpoint: l.checkpoint.clone(),
                                    },
                                );
                            }
                            let before_runs = db.lock().ok().map(|g| g.state().runs.len()).unwrap_or(0);
                            let out_opt = db.lock().ok().and_then(|mut g| {
                                g.step(RunnerInput::Message(body), now_ms).ok()
                            });
                            let after_runs = db.lock().ok().map(|g| g.state().runs.len()).unwrap_or(0);
                            if after_runs > before_runs {
                                claimed_count.fetch_add(after_runs - before_runs, Ordering::SeqCst);
                            }
                            if let Some(out) = out_opt
                                && let Some(ws) = ws_opt.as_mut()
                            {
                                for send_body in out.send {
                                    msg_seq += 1;
                                    let env = envelope(&cfg.identity.workspace, format!("r-{msg_seq}"), send_body);
                                    if let Ok(bytes) = encode(&env)
                                        && ws.send(WsMessage::Binary(bytes.into())).await.is_err()
                                    {
                                        pending_claim_acks.clear();
                                        on_ws_disconnected(
                                            &mut ws_opt,
                                            &connected,
                                            &mut next_reconnect_at,
                                            reconnect_backoff_ms,
                                            &mut verify_cancel_map,
                                        );
                                        break;
                                    }
                                }
                            }
                        } else {
                            let out_opt = db.lock().ok().and_then(|mut g| {
                                // Round-4 P1 #5: When frozen and handling a LeaseAck, validate
                                // `phase == Renewed`, full identity, freshness, and durable commit
                                // BEFORE mutating live `stop_line` or syncing deadlines!
                                if clock.is_frozen()
                                    && let Some((ref ack_ref, ack_echo, ack_ttl_ms, ack_phase)) =
                                        lease_ack_info
                                {
                                    let is_cancelled = cancel_map
                                        .get(&ack_ref.attempt)
                                        .is_some_and(|stop| *stop.borrow());
                                    persist_lease_ack_and_reverify(
                                        &mut g,
                                        &mut reverify,
                                        body,
                                        ack_ref,
                                        ack_echo,
                                        ack_ttl_ms,
                                        ack_phase,
                                        now_ms,
                                        || started_mono.elapsed().as_millis() as u64,
                                        is_cancelled,
                                    )
                                    .ok()
                                    .map(|(out, _)| out)
                                } else if let Some((ref ack_ref, _, _, _)) = lease_ack_info {
                                    if !lease_ack_matches_live_run(&g, ack_ref) {
                                        None
                                    } else {
                                        g.step(RunnerInput::Message(body), now_ms).ok()
                                    }
                                } else {
                                    g.step(RunnerInput::Message(body), now_ms).ok()
                                }
                            });
                            if let Some(out) = out_opt {
                                // Only sync deadlines AFTER a commit/step succeeded (NEVER sync
                                // speculative state on commit failure!).
                                sync_attempt_deadlines(&db, started_mono, &deadline_map);
                                let was_connected = ws_opt.is_some();
                                handle_runner_out(
                                    out,
                                    &cfg,
                                    &db,
                                    &mut ws_opt,
                                    &mut msg_seq,
                                    started_mono,
                                    &ev_tx,
                                    &mut cancel_map,
                                    &mut deadline_map,
                                    &lease_meta,
                                    &mut launched_attempts,
                                    &indeterminate_attempts,
                                    &launched_count,
                                    &killed_count,
                                    &connected,
                                    &negotiated,
                                ).await;
                                if was_connected && ws_opt.is_none() {
                                    pending_claim_acks.clear();
                                    on_ws_disconnected(
                                        &mut ws_opt,
                                        &connected,
                                        &mut next_reconnect_at,
                                        reconnect_backoff_ms,
                                        &mut verify_cancel_map,
                                    );
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

fn prepare_external_effect(
    db: &Mutex<RunnerDb>,
    attempt: &str,
    request: CanonicalEffectRequest,
    now_ms: u64,
    connected: bool,
    enabled: bool,
    cancel: &BTreeMap<String, watch::Sender<bool>>,
) -> Result<(String, Body)> {
    if !connected {
        return Err(NetError::Network("Home is disconnected".into()).into());
    }
    if !enabled {
        return Err(RunnerError::Invalid("external effects require an active effect_v2 session".into()));
    }
    if request.kind != EffectKind::ExternalRemote
        || request.origin_call_id.is_empty()
        || request.durable_call_seq == 0
        || request.canonical_payload.is_empty()
    {
        return Err(RunnerError::Invalid(
            "external effects require a canonical request and durable call identity".into(),
        ));
    }
    let db = db.lock().map_err(|_| RunnerError::Invalid("runner db poisoned".into()))?;
    let run = db
        .state()
        .runs
        .get(attempt)
        .filter(|run| {
            run.stage == Stage::Running
                && run.stop_line_ms().is_some_and(|deadline| now_ms < deadline)
                && cancel.get(attempt).is_some_and(|stop| !*stop.borrow())
        })
        .ok_or_else(|| RunnerError::Cancelled("the attempt cannot request an external effect".into()))?;
    let action_id = request.intent_key(&EffectSubject::Task(run.task.clone()));
    let digest = request.canonical_params_digest();
    let body = Body::EffectRequestV2(v1::EffectRequestV2 {
        r#ref: Some(v1::LeaseRef {
            task: run.task.clone(),
            attempt: run.attempt.clone(),
            epoch: run.epoch,
            fence: run.fence,
        }),
        action_id: action_id.clone(),
        kind: v1::EffectKindV2::ExternalRemote as i32,
        target: request.target,
        expected_old: request.expected_old,
        params_digest: digest.to_vec(),
        verification_trust: v1::VerificationTrust::SelfVerifiedSingleHost as i32,
        checkpoint: run.checkpoint.clone(),
        last_chunk: run.last_chunk,
        canonical_payload: request.canonical_payload,
        origin_call_id: request.origin_call_id,
        durable_call_seq: request.durable_call_seq,
    });
    Ok((action_id, body))
}

#[allow(clippy::too_many_arguments)]
fn launch_verified_lease(
    cfg: &RunnerConfig,
    ev_tx: &mpsc::UnboundedSender<RunnerInternalEvent>,
    verify_cancel_map: &mut BTreeMap<(String, String, String), watch::Sender<bool>>,
    task_id: String,
    attempt_id: String,
    rev: u64,
    assignment_id: String,
    session: String,
    executor_device_id: String,
    manifest_digest: String,
    manifest_json: String,
    expected_baseline_commit: Option<String>,
    expected_verify_cmd: Option<String>,
    expected_allowed_paths: Vec<String>,
    expected_history_access: bool,
    verification_trust: VerificationTrustLevel,
    verifier_workdir_nonce: Option<String>,
    upstream_execution_nonces: Vec<String>,
    grant_id: Option<String>,
    native: Option<NativeVerification>,
) {
    let fresh_dir = match verifier_workdir_nonce
        .as_deref()
        .map(|nonce| FreshWorkdir::claim_nonce(&cfg.work_dir, nonce))
        .transpose()
    {
        Ok(dir) => dir,
        Err(e) => {
            let frame = RunnerControlFrame::VerifyRelease {
                task_id: task_id.clone(),
                attempt_id: attempt_id.clone(),
                rev,
                assignment_id: assignment_id.clone(),
                reason: format!("never_started: {e}"),
            };
            let _ = ev_tx.send(RunnerInternalEvent::VerificationReleased {
                task_id,
                attempt_id,
                assignment_id,
                frame: Box::new(frame),
            });
            return;
        }
    };
    let report_nonce = verifier_workdir_nonce.clone();
    let report_upstream_nonces = upstream_execution_nonces.clone();
    let report_grant_id = grant_id;
    let uses_job_objects = native.is_some();
    let to_report = move |frame| {
        Box::new(PendingVerifyReport {
            native,
            frame,
            verification_trust,
            verifier_workdir_nonce: report_nonce,
            upstream_execution_nonces: report_upstream_nonces,
            grant_id: report_grant_id,
        })
    };
    let Ok(manifest) = serde_json::from_str::<ArtifactManifest>(&manifest_json) else {
        let frame = RunnerControlFrame::VerifyReport {
            task_id: task_id.clone(),
            attempt_id: attempt_id.clone(),
            rev,
            assignment_id: assignment_id.clone(),
            manifest_digest,
            result_commit_or_patch: String::new(),
            passed: false,
            exit_code: -1,
            log_object: None,
            summary: "invalid artifact manifest JSON".into(),
        };
        let _ = ev_tx.send(RunnerInternalEvent::VerificationFinished {
            task_id,
            attempt_id,
            assignment_id,
            report: to_report(frame),
        });
        return;
    };
    let (vcancel_tx, vcancel_rx) = watch::channel(false);
    verify_cancel_map.insert((task_id.clone(), attempt_id.clone(), assignment_id.clone()), vcancel_tx);
    let verifier = Arc::clone(&cfg.verifier);
    let ev_tx_v = ev_tx.clone();
    let renew_period = cfg.heartbeat_interval.max(Duration::from_millis(100)).min(Duration::from_secs(10));
    let vcancel_check = vcancel_rx.clone();
    let vctx = TaskVerificationContext {
        uses_job_objects,
        task_id: task_id.clone(),
        attempt_id: attempt_id.clone(),
        rev,
        assignment_id: assignment_id.clone(),
        session,
        executor_device_id,
        manifest_digest: manifest_digest.clone(),
        manifest,
        expected_baseline_commit,
        expected_verify_cmd,
        expected_allowed_paths,
        expected_history_access,
        verification_trust,
        verifier_workdir_nonce,
        upstream_execution_nonces,
        work_dir: fresh_dir.as_ref().map_or_else(|| cfg.work_dir.clone(), |d| d.path().to_owned()),
        identity: cfg.identity.clone(),
        isolation: cfg.isolation.clone(),
        cancel_rx: vcancel_rx,
    };
    let native_git_workdir = (uses_job_objects && vctx.manifest.handoff_kind == HandoffKind::GitBundle)
        .then(|| vctx.work_dir.clone());
    tokio::spawn(async move {
        // P1-3 & P1-5: Periodically renew the verification assignment bound strictly to
        // `(task_id, attempt_id, rev, assignment_id)` while verification executes;
        // stops IMMEDIATELY on VerifyCancel, completion, or timeout!
        let (renew_stop_tx, mut renew_stop_rx) = watch::channel(false);
        let mut renew_cancel_rx = vcancel_check.clone();
        let ev_tx_r = ev_tx_v.clone();
        let r_tid = task_id.clone();
        let r_aid = attempt_id.clone();
        let r_asg = assignment_id.clone();
        let renew_task = tokio::spawn(async move {
            let mut iv = tokio::time::interval(renew_period);
            iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            iv.tick().await;
            loop {
                tokio::select! {
                    _ = renew_stop_rx.changed() => break,
                    _ = renew_cancel_rx.changed() => {
                        if *renew_cancel_rx.borrow() {
                            break;
                        }
                    }
                    _ = iv.tick() => {
                        if *renew_cancel_rx.borrow() {
                            break;
                        }
                        let _ = ev_tx_r.send(RunnerInternalEvent::VerificationRenew {
                            frame: Box::new(RunnerControlFrame::VerifyRenew {
                                task_id: r_tid.clone(),
                                attempt_id: r_aid.clone(),
                                rev,
                                assignment_id: r_asg.clone(),
                            }),
                        });
                    }
                }
            }
        });
        // Without paths there is nothing to hold the result against.
        let verify_result = match validate_edit_paths(&vctx.expected_allowed_paths) {
            Ok(()) => verifier.verify(vctx).await,
            Err(e) => Ok(TaskVerificationOutput {
                passed: false,
                exit_code: 1,
                log_object: None,
                result_commit_or_patch: String::new(),
                summary: e,
            }),
        };
        let _ = renew_stop_tx.send(true);
        let _ = renew_task.await;
        let verified_tree = match (native_git_workdir, &verify_result) {
            (Some(dir), Ok(output)) if output.passed => {
                let name = format!("{}^{{tree}}", output.result_commit_or_patch);
                tokio::task::spawn_blocking(move || {
                    let output = git_safe(&dir).args(["rev-parse", &name]).output().ok()?;
                    output.status.success().then(|| String::from_utf8_lossy(&output.stdout).trim().to_owned())
                })
                .await
                .ok()
                .flatten()
            }
            _ => None,
        };
        drop(fresh_dir);
        // Round-2 P0 #4: Check `verify_result` even when cancelled! Unproven descendant exit or
        // stream cutoff MUST emit `VerifyRelease { reason: "indeterminate: ..." }` — NEVER hide
        // an `Indeterminate` result behind `VerificationCancelled` or map it to `Stopped`!
        if let Err(RunnerError::Indeterminate(why)) = verify_result {
            let frame = RunnerControlFrame::VerifyRelease {
                task_id: task_id.clone(),
                attempt_id: attempt_id.clone(),
                rev,
                assignment_id: assignment_id.clone(),
                reason: format!("indeterminate: {why}"),
            };
            let _ = ev_tx_v.send(RunnerInternalEvent::VerificationReleased {
                task_id,
                attempt_id,
                assignment_id,
                frame: Box::new(frame),
            });
            return;
        }
        if *vcancel_check.borrow() {
            match verify_result {
                Err(RunnerError::Cancelled(_)) => {
                    let _ = ev_tx_v.send(RunnerInternalEvent::VerificationCancelled {
                        task_id,
                        attempt_id,
                        assignment_id,
                    });
                }
                _ => {
                    let frame = RunnerControlFrame::VerifyRelease {
                        task_id: task_id.clone(),
                        attempt_id: attempt_id.clone(),
                        rev,
                        assignment_id: assignment_id.clone(),
                        reason: "indeterminate: verifier did not prove cancellation cutoff".into(),
                    };
                    let _ = ev_tx_v.send(RunnerInternalEvent::VerificationReleased {
                        task_id,
                        attempt_id,
                        assignment_id,
                        frame: Box::new(frame),
                    });
                }
            }
            return;
        }
        match verify_result {
            Ok(out) => {
                let frame = RunnerControlFrame::VerifyReport {
                    task_id: task_id.clone(),
                    attempt_id: attempt_id.clone(),
                    rev,
                    assignment_id: assignment_id.clone(),
                    manifest_digest,
                    result_commit_or_patch: out.result_commit_or_patch,
                    passed: out.passed,
                    exit_code: out.exit_code,
                    log_object: out.log_object,
                    summary: out.summary,
                };
                let mut report = to_report(frame);
                if let Some(native) = &mut report.native
                    && verified_tree.is_some()
                {
                    native.tree_sha = verified_tree;
                }
                let _ = ev_tx_v.send(RunnerInternalEvent::VerificationFinished {
                    task_id,
                    attempt_id,
                    assignment_id,
                    report,
                });
            }
            Err(RunnerError::Indeterminate(_)) => unreachable!("handled above"),
            // P1-4 & P1-8: Transient transfer/IO/cancel errors release the EXACT
            // `assignment_id` back to Home — NEVER submit `VerifyReport { passed: false }`!
            Err(e @ (RunnerError::Net(_) | RunnerError::Io(_) | RunnerError::Cancelled(_))) => {
                let frame = RunnerControlFrame::VerifyRelease {
                    task_id: task_id.clone(),
                    attempt_id: attempt_id.clone(),
                    rev,
                    assignment_id: assignment_id.clone(),
                    reason: format!("transient verifier transfer error: {e}"),
                };
                let _ = ev_tx_v.send(RunnerInternalEvent::VerificationReleased {
                    task_id,
                    attempt_id,
                    assignment_id,
                    frame: Box::new(frame),
                });
            }
            Err(e) => {
                let frame = RunnerControlFrame::VerifyReport {
                    task_id: task_id.clone(),
                    attempt_id: attempt_id.clone(),
                    rev,
                    assignment_id: assignment_id.clone(),
                    manifest_digest,
                    result_commit_or_patch: String::new(),
                    passed: false,
                    exit_code: -1,
                    log_object: None,
                    summary: format!("verification error: {e}"),
                };
                let _ = ev_tx_v.send(RunnerInternalEvent::VerificationFinished {
                    task_id,
                    attempt_id,
                    assignment_id,
                    report: to_report(frame),
                });
            }
        }
    });
}

fn sync_attempt_deadlines(
    db: &Arc<Mutex<RunnerDb>>,
    started_mono: Instant,
    deadline_map: &BTreeMap<String, watch::Sender<Option<Instant>>>,
) {
    let Ok(g) = db.lock() else { return };
    for (att, tx) in deadline_map {
        if let Some(run) = g.state().runs.get(att)
            && let Some(stop_ms) = run.stop_line_ms()
        {
            let target = started_mono + Duration::from_millis(stop_ms);
            if *tx.borrow() != Some(target) {
                let _ = tx.send(Some(target));
            }
        }
    }
}

/// Reads a frozen payload. Whoever executes it sees only a complete one with a bounded policy,
/// also if an older Home froze it. Errors fail the attempt; they are never read as "no payload".
fn decode_task_payload(input_digest: &str, bytes: &[u8]) -> Result<M3TaskPayload> {
    let payload: M3TaskPayload = serde_json::from_slice(bytes).map_err(|e| {
        RunnerError::Invalid(format!("corrupt or undecodable M3TaskPayload object {input_digest}: {e}"))
    })?;
    payload.normalized().map_err(RunnerError::Invalid)
}

/// Checks a payload against what this connection to Home has settled on. That this build could
/// do more does not count: Home may be one that does not know what it would be asking for.
fn check_required_capabilities(p: &M3TaskPayload, negotiated: &BTreeSet<String>) -> Result<()> {
    match p.required_capabilities.iter().find(|c| !negotiated.contains(*c)) {
        Some(c) => Err(RunnerError::Invalid(format!(
            "ERR_UNSUPPORTED_CAPABILITY: the task needs {c:?}, which this connection has not negotiated"
        ))),
        None => Ok(()),
    }
}

async fn download_and_decode_task_payload(
    identity: &PairedIdentity,
    session: &str,
    input_digest: &str,
    staging_dir: &Path,
    cancel_rx: &watch::Receiver<bool>,
    stop_deadline_rx: &watch::Receiver<Option<Instant>>,
    freeze: &FreezeGate,
) -> Result<M3TaskPayload> {
    if input_digest.len() != 64 || !input_digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(RunnerError::Invalid(format!("invalid Lease.input digest {input_digest:?}")));
    }
    let mut backoff_ms = 80u64;
    loop {
        if freeze.is_frozen() {
            wait_or_cancel(
                freeze.wait_released(),
                cancel_rx,
                stop_deadline_rx,
                "cancelled while frozen during frozen task payload download",
            )
            .await?;
        }
        if *cancel_rx.borrow() {
            return Err(RunnerError::Cancelled("cancelled while downloading frozen task payload".into()));
        }
        if let Some(dl) = *stop_deadline_rx.borrow()
            && Instant::now() >= dl
        {
            return Err(RunnerError::Cancelled(
                "stop-line expired while downloading frozen task payload".into(),
            ));
        }
        let mut f_rx = freeze.subscribe();
        let download_step = tokio::select! {
            biased;
            res = wait_or_cancel(
                download_artifact_bytes(identity, session, input_digest, staging_dir),
                cancel_rx,
                stop_deadline_rx,
                "cancelled while downloading frozen task payload",
            ) => Some(res),
            _ = f_rx.wait_for(|frozen| *frozen) => None,
        };
        let Some(step_res) = download_step else {
            continue;
        };
        match step_res? {
            Ok(bytes) => {
                return decode_task_payload(input_digest, &bytes);
            }
            Err(RunnerError::Net(NetError::Network(_) | NetError::Io(_))) => {
                wait_or_cancel(
                    tokio::time::sleep(Duration::from_millis(backoff_ms)),
                    cancel_rx,
                    stop_deadline_rx,
                    "cancelled during payload download retry backoff",
                )
                .await?;
                backoff_ms = (backoff_ms * 2).min(500);
            }
            Err(e) => return Err(e),
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_runner_out(
    out: RunnerOut,
    cfg: &RunnerConfig,
    db: &Arc<Mutex<RunnerDb>>,
    ws_opt: &mut Option<RunnerWsStream>,
    msg_seq: &mut u64,
    started_mono: Instant,
    ev_tx: &mpsc::UnboundedSender<RunnerInternalEvent>,
    cancel_map: &mut BTreeMap<String, watch::Sender<bool>>,
    deadline_map: &mut BTreeMap<String, watch::Sender<Option<Instant>>>,
    lease_meta: &BTreeMap<String, LeaseMeta>,
    launched_attempts: &mut HashSet<String>,
    indeterminate_attempts: &HashSet<String>,
    launched_count: &Arc<AtomicUsize>,
    killed_count: &Arc<AtomicUsize>,
    connected: &Arc<AtomicBool>,
    negotiated: &BTreeSet<String>,
) {
    // 1. Send outgoing protocol frames.
    if let Some(ws) = ws_opt.as_mut() {
        for body in out.send {
            if cfg.isolation.freeze.is_frozen() && !may_send_frozen(&body) {
                continue;
            }
            *msg_seq += 1;
            let env = envelope(&cfg.identity.workspace, format!("r-{}", *msg_seq), body);
            if let Ok(bytes) = encode(&env)
                && ws.send(WsMessage::Binary(bytes.into())).await.is_err()
            {
                *ws_opt = None;
                connected.store(false, Ordering::SeqCst);
                break;
            }
        }
    }

    // 2. Signal kill on any attempts whose conservative stop-line expired or received StopOrder.
    //    P0-4: NEVER prematurely call `RunnerInput::Exited` here while the executor is still alive!
    //    Only if no active task exists (e.g. attempt never spawned) do we mark Exited immediately.
    for att in out.kill {
        if indeterminate_attempts.contains(&att) {
            continue;
        }
        killed_count.fetch_add(1, Ordering::SeqCst);
        if let Some(tx) = cancel_map.get(&att) {
            let _ = tx.send(true);
            // Wait for the spawned executor task to actually terminate and send `ExecutionFinished`!
        } else {
            let now_ms = started_mono.elapsed().as_millis() as u64;
            let exit_send = db
                .lock()
                .ok()
                .and_then(|mut g| g.step(RunnerInput::Exited { attempt: att, finish: None }, now_ms).ok())
                .map(|o| o.send)
                .unwrap_or_default();
            if let Some(ws) = ws_opt.as_mut() {
                for body in exit_send {
                    *msg_seq += 1;
                    let env = envelope(&cfg.identity.workspace, format!("r-{}", *msg_seq), body);
                    if let Ok(bytes) = encode(&env)
                        && ws.send(WsMessage::Binary(bytes.into())).await.is_err()
                    {
                        *ws_opt = None;
                        connected.store(false, Ordering::SeqCst);
                        break;
                    }
                }
            }
        }
    }

    // 3. Launch each newly acknowledged attempt AT MOST ONCE.
    for att in out.launch {
        if !launched_attempts.insert(att.clone()) {
            continue;
        }
        launched_count.fetch_add(1, Ordering::SeqCst);
        let run_meta = db.lock().ok().and_then(|g| {
            g.state().runs.get(&att).map(|r| (r.task.clone(), r.session.clone(), r.stop_line_ms()))
        });
        let Some((task_id, session, initial_stop_at)) = run_meta else {
            continue;
        };

        // Mark Launched immediately so `RunnerState` sends `Body::Started` and starts renewing.
        let now_ms = started_mono.elapsed().as_millis() as u64;
        let launch_send = db
            .lock()
            .ok()
            .and_then(|mut g| g.step(RunnerInput::Launched { attempt: att.clone() }, now_ms).ok())
            .map(|o| o.send)
            .unwrap_or_default();
        if let Some(ws) = ws_opt.as_mut() {
            for body in launch_send {
                *msg_seq += 1;
                let env = envelope(&cfg.identity.workspace, format!("r-{}", *msg_seq), body);
                if let Ok(bytes) = encode(&env)
                    && ws.send(WsMessage::Binary(bytes.into())).await.is_err()
                {
                    *ws_opt = None;
                    connected.store(false, Ordering::SeqCst);
                    break;
                }
            }
        }

        let execution_directory = if negotiated.contains(FEATURE_VERIFICATION_JOB_V2)
            && let Ok(bytes) = wovra_net::pki::random_bytes(24)
        {
            let nonce = wovra_protocol::hex(&bytes);
            let directory = FreshWorkdir::claim_nonce(&cfg.work_dir, &nonce).ok();
            if directory.is_some()
                && let Some(ws) = ws_opt.as_mut()
            {
                let frame = serde_json::json!({
                    "type": "execution_directory",
                    "attempt_id": att,
                    "nonce": nonce,
                });
                if ws.send(WsMessage::Text(frame.to_string().into())).await.is_err() {
                    *ws_opt = None;
                    connected.store(false, Ordering::SeqCst);
                }
            }
            directory
        } else {
            None
        };

        let (cancel_tx, cancel_rx) = watch::channel(false);
        let initial_deadline = initial_stop_at.map(|ms| started_mono + Duration::from_millis(ms));
        let (deadline_tx, stop_deadline_rx) = watch::channel(initial_deadline);
        cancel_map.insert(att.clone(), cancel_tx.clone());
        deadline_map.insert(att.clone(), deadline_tx);

        // P0-4 & Round-2 P0 #4: Independent stop-line watchdog running OUTSIDE the WSS reconnect
        // loop, firing slightly inside the single original `stop_deadline` so executors watching
        // `cancel_rx` can terminate & cut off streams strictly BEFORE `stop_deadline`!
        let watchdog_cancel_tx = cancel_tx.clone();
        let mut watchdog_dl_rx = stop_deadline_rx.clone();
        let watchdog_killed = Arc::clone(killed_count);
        let watchdog_handle = tokio::spawn(async move {
            loop {
                let maybe_dl = *watchdog_dl_rx.borrow();
                let sleep_fut = async move {
                    match maybe_dl {
                        Some(dl) => {
                            let now = Instant::now();
                            let rem = dl.saturating_duration_since(now);
                            let fire_at = if rem > Duration::from_millis(400) {
                                dl.checked_sub(Duration::from_millis(250)).unwrap_or(now)
                            } else if !rem.is_zero() {
                                now + rem / 2
                            } else {
                                dl
                            };
                            tokio::time::sleep_until(tokio::time::Instant::from_std(fire_at)).await
                        }
                        None => std::future::pending::<()>().await,
                    }
                };
                tokio::select! {
                    biased;
                    _ = sleep_fut => {
                        if !*watchdog_cancel_tx.borrow() {
                            watchdog_killed.fetch_add(1, Ordering::SeqCst);
                            let _ = watchdog_cancel_tx.send(true);
                        }
                        break;
                    }
                    res = watchdog_dl_rx.changed() => {
                        if res.is_err() {
                            break;
                        }
                    }
                }
            }
        });

        // 50ms / 4 KiB UTF-8 chunk aggregator channel wired directly to `FreezeGate` (P1 #8):
        // when the clock-jump gate closes, forwarding HALTS immediately and resumes only after
        // full-lease revalidation releases the gate (or stops cleanly when cancelled).
        let (chunk_tx, mut chunk_rx) = mpsc::unbounded_channel::<String>();
        let ev_tx_chunk = ev_tx.clone();
        let att_for_chunk = att.clone();
        let mut agg_freeze_rx = cfg.isolation.freeze.subscribe();
        let mut agg_cancel_rx = cancel_rx.clone();
        let aggregator = tokio::spawn(async move {
            let mut buf = String::new();
            let mut flush_timer = tokio::time::interval(Duration::from_millis(50));
            flush_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                if *agg_freeze_rx.borrow_and_update() {
                    tokio::select! {
                        biased;
                        c = agg_cancel_rx.changed() => {
                            if c.is_err() || *agg_cancel_rx.borrow() {
                                break;
                            }
                        }
                        f = agg_freeze_rx.changed() => {
                            if f.is_err() {
                                break;
                            }
                        }
                    }
                    continue;
                }
                tokio::select! {
                    biased;
                    _ = agg_freeze_rx.changed() => {}
                    c = agg_cancel_rx.changed() => {
                        if c.is_err() || *agg_cancel_rx.borrow() {
                            break;
                        }
                    }
                    item = chunk_rx.recv() => match item {
                        Some(part) => {
                            buf.push_str(&part);
                            if buf.len() >= 4096 && !*agg_freeze_rx.borrow() {
                                let text = std::mem::take(&mut buf);
                                let _ = ev_tx_chunk.send(RunnerInternalEvent::OutputChunk {
                                    attempt: att_for_chunk.clone(),
                                    text,
                                });
                            }
                        }
                        None => {
                            if !buf.is_empty() && !*agg_freeze_rx.borrow() {
                                let text = std::mem::take(&mut buf);
                                let _ = ev_tx_chunk.send(RunnerInternalEvent::OutputChunk {
                                    attempt: att_for_chunk.clone(),
                                    text,
                                });
                            }
                            break;
                        }
                    },
                    _ = flush_timer.tick() => {
                        if !buf.is_empty() && !*agg_freeze_rx.borrow() {
                            let text = std::mem::take(&mut buf);
                            let _ = ev_tx_chunk.send(RunnerInternalEvent::OutputChunk {
                                attempt: att_for_chunk.clone(),
                                text,
                            });
                        }
                    }
                }
            }
        });

        let lmeta = lease_meta.get(&att).cloned().unwrap_or_default();
        let executor = Arc::clone(&cfg.executor);
        let ev_tx_done = ev_tx.clone();
        let upload_identity = cfg.identity.clone();
        let upload_session = session.clone();
        let work_dir = cfg.work_dir.clone();
        let isolation = cfg.isolation.clone();
        let runner_caps = honest_caps(cfg);
        let negotiated = negotiated.clone();
        tokio::spawn(async move {
            let work_dir =
                execution_directory.as_ref().map_or(work_dir, |directory| directory.path().to_path_buf());
            let thawed = async |what: &str| {
                wait_or_cancel(isolation.freeze.wait_released(), &cancel_rx, &stop_deadline_rx, what).await
            };
            // P0-1, P0-2, P0-3: Strictly fetch & decode frozen `M3TaskPayload` when `Lease.input`
            // is present — NEVER swallow download/decode errors into `None` and skip checks!
            let payload_res: Result<Option<M3TaskPayload>> = if !lmeta.input_digest.is_empty() {
                let staging = work_dir.join("input-staging");
                download_and_decode_task_payload(
                    &upload_identity,
                    &upload_session,
                    &lmeta.input_digest,
                    &staging,
                    &cancel_rx,
                    &stop_deadline_rx,
                    &isolation.freeze,
                )
                .await
                .map(Some)
            } else {
                Err(RunnerError::Invalid(
                    "ERR_TASK_PAYLOAD_REQUIRED: the lease names no payload, so nothing says what may be written"
                        .into(),
                ))
            };

            let payload_res = match payload_res {
                Ok(p) => thawed("cancelled while frozen, before launch").await.map(|()| p),
                Err(e) => Err(e),
            };
            let precheck_res: Result<Option<M3TaskPayload>> = payload_res.and_then(|opt_p| {
                if !runner_caps.can_execute {
                    return Err(RunnerError::Invalid(
                        "runner is verifier-only (can_execute = false); refusing execution lease".into(),
                    ));
                }
                if let Some(ref p) = opt_p {
                    check_required_capabilities(p, &negotiated)?;
                    isolation.ensure_meets(p.min_isolation_level)?;
                    if !p.engine.trim().is_empty()
                        && !runner_caps
                            .supported_engines
                            .iter()
                            .any(|e| e.eq_ignore_ascii_case(p.engine.trim()))
                    {
                        return Err(RunnerError::Invalid(format!(
                            "runner does not support requested engine '{}'",
                            p.engine
                        )));
                    }
                    if let Some(ref req_model) = p.required_model
                        && !runner_caps.supports_engine_model(&p.engine, req_model)
                    {
                        return Err(RunnerError::Invalid(format!(
                            "runner does not support requested model '{req_model}' for engine '{}'",
                            p.engine
                        )));
                    }
                }
                Ok(opt_p)
            });

            let (executor_started, res) = match precheck_res {
                Err(e) => {
                    drop(chunk_tx);
                    (false, Err(e))
                }
                Ok(payload) => {
                    let prompt = payload
                        .as_ref()
                        .map(|p| p.prompt.clone())
                        .unwrap_or_else(|| lmeta.checkpoint.clone());
                    let ctx = TaskExecutionContext {
                        task_id,
                        attempt_id: att.clone(),
                        session: upload_session.clone(),
                        prompt,
                        input_digest: lmeta.input_digest,
                        base_commit: lmeta.base_commit,
                        payload,
                        work_dir: work_dir.clone(),
                        identity: upload_identity.clone(),
                        isolation: isolation.clone(),
                        cancel_rx: cancel_rx.clone(),
                        stop_deadline_rx: stop_deadline_rx.clone(),
                        chunk_tx,
                        external_effects: negotiated.contains(FEATURE_EFFECT_V2).then(|| {
                            TaskExternalEffects {
                                attempt: att.clone(),
                                events: ev_tx_done.clone(),
                                cancel: cancel_rx.clone(),
                                deadline: stop_deadline_rx.clone(),
                            }
                        }),
                    };
                    (true, executor.execute(ctx).await)
                }
            };

            // Round-2 P0 #4: Bound stream cutoff strictly by the SAME original `stop_deadline`
            // (ZERO extra post-deadline 2s forwarding grace!).
            let orig_deadline = *stop_deadline_rx.borrow();
            let agg_budget = match orig_deadline {
                Some(dl) => dl.saturating_duration_since(Instant::now()),
                None => Duration::from_secs(2),
            };
            let stream_cutoff_ok = if orig_deadline.is_some_and(|dl| Instant::now() > dl) {
                aggregator.abort();
                false
            } else {
                tokio::time::timeout(agg_budget, aggregator).await.is_ok_and(|r| r.is_ok())
            };
            let deadline_overrun = stop_deadline_rx.borrow().is_some_and(|dl| Instant::now() > dl);

            let completion = if !executor_started {
                // Pre-launch rejection before any child process was ever spawned.
                ExecutionCompletion::Stopped
            } else if !stream_cutoff_ok || deadline_overrun {
                ExecutionCompletion::Indeterminate
            } else {
                match res {
                    Err(RunnerError::Indeterminate(_)) => ExecutionCompletion::Indeterminate,
                    Err(RunnerError::Cancelled(_)) => ExecutionCompletion::Stopped,
                    Ok(out) => {
                        let _ = thawed("cancelled while frozen, before upload").await;
                        // P0-4 & Round-2 P0 #4: Never upload artifacts after cancellation or stop-line expiry!
                        let expired = *cancel_rx.borrow()
                            || stop_deadline_rx.borrow().is_some_and(|dl| Instant::now() >= dl);
                        if expired {
                            ExecutionCompletion::Indeterminate
                        } else if let Ok(manifest_bytes) = serde_json::to_vec(&out.manifest) {
                            // P1-10 & P1 #8: Persist manifest in pending-uploads and wire FreezeGate
                            // directly into chunked upload so clock-jump freezes halt in-flight PUTs!
                            let pending_dir = work_dir.join("pending-uploads").join(
                                att.chars()
                                    .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                                    .collect::<String>(),
                            );
                            let up_res = upload_artifact_with_resume_retry_with_freeze(
                                &upload_identity,
                                &upload_session,
                                &manifest_bytes,
                                &pending_dir,
                                "manifest",
                                &cancel_rx,
                                &stop_deadline_rx,
                                &isolation.freeze,
                            )
                            .await;
                            let post_up_overrun =
                                stop_deadline_rx.borrow().is_some_and(|dl| Instant::now() > dl);
                            match up_res {
                                Ok(manifest_sha) if !post_up_overrun => {
                                    ExecutionCompletion::Completed(Finish::Complete {
                                        manifest: manifest_sha,
                                        cost_units: out.cost_units,
                                    })
                                }
                                Err(RunnerError::Cancelled(_)) if !post_up_overrun => {
                                    ExecutionCompletion::Stopped
                                }
                                _ => ExecutionCompletion::Indeterminate,
                            }
                        } else {
                            ExecutionCompletion::Indeterminate
                        }
                    }
                    // Ordinary non-Cancelled error AFTER executor started without proven cutoff:
                    // fail closed as `Indeterminate`, NEVER falsely claim `Stopped`!
                    Err(_) => ExecutionCompletion::Indeterminate,
                }
            };
            watchdog_handle.abort();
            let _ = ev_tx_done.send(RunnerInternalEvent::ExecutionFinished { attempt: att, completion });
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intake_goes_by_what_the_connection_negotiated() {
        let bytes =
            br#"{"task_id":"t1","session":"main","prompt":"p","engine":"codex","allowed_paths":["a"]}"#;
        let payload = decode_task_payload("d", bytes).unwrap();
        let set = |features: &[&str]| features.iter().map(|f| (*f).to_owned()).collect::<BTreeSet<_>>();
        assert!(check_required_capabilities(&payload, &set(RUNNER_ENABLED_FEATURES)).is_ok());
        // Compiled in, but not agreed on.
        for features in [&[][..], &["effects", "compacted-batch"]] {
            let e = check_required_capabilities(&payload, &set(features)).unwrap_err().to_string();
            assert!(e.contains("ERR_UNSUPPORTED_CAPABILITY") && e.contains("task_kind_v1"), "{e}");
        }
    }

    #[test]
    fn host_fields_travel_on_version_1_frames_and_older_builds_ignore_them() {
        let frame = RunnerControlFrame::VerifyLease {
            task_id: "t1".into(),
            attempt_id: "t1/a1".into(),
            rev: 1,
            assignment_id: "va-1".into(),
            session: "main".into(),
            executor_device_id: "mac-1".into(),
            manifest_digest: String::new(),
            manifest_json: "{}".into(),
            expected_baseline_commit: None,
            expected_verify_cmd: None,
            expected_allowed_paths: vec![],
            expected_history_access: true,
        };
        let mut lease = serde_json::to_value(&frame).unwrap();
        let read = |v: &serde_json::Value| serde_json::from_str::<VerifyLeaseHosts>(&v.to_string());
        assert_eq!(read(&lease).unwrap(), VerifyLeaseHosts::default());
        let grant = SelfVerifyGrant {
            grant_id: "g-1".into(),
            assignment_id: "va-1".into(),
            job_kind: VerificationJobKind::NodeVerify,
            verifier_device_id: "mac-1".into(),
            host_id: "h-1".into(),
            binding_generation: 2,
            trusted_toolchain_digest: "sha256:xcode-27.3".into(),
            policy_generation: 7,
            upstream_host_ids: vec!["h-1".into()],
            upstream_execution_nonces: vec!["executor-nonce-0001".into()],
            verifier_workdir_nonce: "verifier-nonce-0001".into(),
        };
        lease["upstream_host_ids"] = serde_json::json!(["h-1"]);
        lease["self_verify_grant"] = serde_json::to_value(&grant).unwrap();
        assert_eq!(read(&lease).unwrap().self_verify_grant, Some(grant));
        assert_eq!(serde_json::from_value::<RunnerControlFrame>(lease.clone()).unwrap(), frame);
        lease["self_verify_grant"]["unknown_limit"] = 1.into();
        assert!(read(&lease).is_err(), "a limit this build does not know must not be ignored");

        let plain = RunnerControlFrame::VerifyRenew {
            task_id: "t1".into(),
            attempt_id: "t1/a1".into(),
            rev: 1,
            assignment_id: "va-1".into(),
        };
        let mut report = PendingVerifyReport {
            native: None,
            frame: plain.clone(),
            verification_trust: VerificationTrustLevel::IndependentVerified,
            verifier_workdir_nonce: None,
            upstream_execution_nonces: vec![],
            grant_id: None,
        };
        let sent_ind = serde_json::to_value(&report).unwrap();
        assert_eq!(sent_ind["verification_trust"], "independent_verified");
        assert_eq!(serde_json::from_value::<RunnerControlFrame>(sent_ind).unwrap(), plain);
        report.verification_trust = VerificationTrustLevel::SelfVerifiedSingleHost;
        report.verifier_workdir_nonce = Some("verifier-nonce-0001".into());
        report.upstream_execution_nonces = vec!["executor-nonce-0001".into()];
        report.grant_id = Some("g-1".into());
        let sent = serde_json::to_value(&report).unwrap();
        assert_eq!(sent["verification_trust"], "self_verified_single_host");
        assert_eq!(sent["verifier_workdir_nonce"], "verifier-nonce-0001");
        assert_eq!(sent["upstream_execution_nonces"], serde_json::json!(["executor-nonce-0001"]));
        assert_eq!(serde_json::from_value::<RunnerControlFrame>(sent).unwrap(), plain);
    }

    #[test]
    fn clock_jump_thaw_requires_full_lease_identity_and_post_persist_acceptance() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("r.db");
        let mut db = RunnerDb::open(&db_path, "mac-1", Durability::Full).unwrap();
        let _ = db.step(RunnerInput::TrustHome { home_id: "home-1".into(), epoch: 2 }, 100).unwrap();
        let lease_ref = v1::LeaseRef { task: "t-1".into(), attempt: "t-1/a1".into(), epoch: 2, fence: 5 };
        let _ = db
            .step(
                RunnerInput::Message(Body::Lease(v1::Lease {
                    r#ref: Some(lease_ref.clone()),
                    home_id: "home-1".into(),
                    runner: "mac-1".into(),
                    session: "main".into(),
                    ttl_ms: 5_000,
                    ..Default::default()
                })),
                100,
            )
            .unwrap();
        let _ = db
            .step(
                RunnerInput::Message(Body::LeaseAck(v1::LeaseAck {
                    r#ref: Some(lease_ref.clone()),
                    echo: 100,
                    ttl_ms: 5_000,
                    phase: v1::LeasePhase::Claimed as i32,
                })),
                110,
            )
            .unwrap();
        let _ = db.step(RunnerInput::Launched { attempt: "t-1/a1".into() }, 120).unwrap();

        let make_reverify = || Reverification {
            generation: 1,
            since_ms: 500,
            epoch_confirmed: true,
            attempts: BTreeMap::from([(
                "t-1/a1".into(),
                PendingLeaseReverify { task: "t-1".into(), attempt: "t-1/a1".into(), epoch: 2, fence: 5 },
            )]),
        };
        let ack_body = |r: &v1::LeaseRef, echo: u64, ttl_ms: u64, phase: v1::LeasePhase| {
            Body::LeaseAck(v1::LeaseAck { r#ref: Some(r.clone()), echo, ttl_ms, phase: phase as i32 })
        };

        let mut reverify = make_reverify();
        assert_eq!(db.state().runs["t-1/a1"].stop_line_ms(), Some(5_100));

        // 1. Stale echo (< since_ms) MUST NOT thaw or mutate `stop_line`.
        assert!(
            !persist_lease_ack_and_reverify(
                &mut db,
                &mut reverify,
                ack_body(&lease_ref, 499, 5_000, v1::LeasePhase::Renewed),
                &lease_ref,
                499,
                5_000,
                v1::LeasePhase::Renewed as i32,
                600,
                || 600,
                false,
            )
            .unwrap()
            .1
        );
        assert_eq!(db.state().runs["t-1/a1"].stop_line_ms(), Some(5_100));

        // 2. Round-4 P1 #5(c): `Started` ACK alone MUST NOT thaw or extend `stop_line`!
        assert!(
            !persist_lease_ack_and_reverify(
                &mut db,
                &mut reverify,
                ack_body(&lease_ref, 620, 5_000, v1::LeasePhase::Started),
                &lease_ref,
                620,
                5_000,
                v1::LeasePhase::Started as i32,
                625,
                || 625,
                false,
            )
            .unwrap()
            .1,
            "LeasePhase::Started ACK must NOT thaw clock-jump freeze"
        );
        assert_eq!(reverify.attempts.len(), 1);
        assert_eq!(db.state().runs["t-1/a1"].stop_line_ms(), Some(5_100));

        // 3. Wrong task / epoch / fence — including Round-4 P1 #5(a) wrong-fence ACK (600, 45000) —
        //    MUST NOT thaw AND MUST NOT mutate live `stop_line` (stays 5100, NEVER 45600)!
        for (bad_ref, echo, ttl) in [
            (v1::LeaseRef { task: "t-other".into(), ..lease_ref.clone() }, 600, 5_000),
            (v1::LeaseRef { epoch: 1, ..lease_ref.clone() }, 600, 5_000),
            (v1::LeaseRef { fence: 4, ..lease_ref.clone() }, 600, 45_000),
        ] {
            assert!(
                !persist_lease_ack_and_reverify(
                    &mut db,
                    &mut reverify,
                    ack_body(&bad_ref, echo, ttl, v1::LeasePhase::Renewed),
                    &bad_ref,
                    echo,
                    ttl,
                    v1::LeasePhase::Renewed as i32,
                    610,
                    || 610,
                    false,
                )
                .unwrap()
                .1
            );
            assert_eq!(
                db.state().runs["t-1/a1"].stop_line_ms(),
                Some(5_100),
                "wrong-identity/wrong-fence ACK must NEVER extend live stop_line"
            );
        }
        // 4. Zero TTL, cancelled, or expired stop-line MUST NOT thaw or extend `stop_line`.
        assert!(
            !persist_lease_ack_and_reverify(
                &mut db,
                &mut reverify,
                ack_body(&lease_ref, 600, 0, v1::LeasePhase::Renewed),
                &lease_ref,
                600,
                0,
                v1::LeasePhase::Renewed as i32,
                600,
                || 600,
                false,
            )
            .unwrap()
            .1
        );
        assert!(
            !persist_lease_ack_and_reverify(
                &mut db,
                &mut reverify,
                ack_body(&lease_ref, 600, 5_000, v1::LeasePhase::Renewed),
                &lease_ref,
                600,
                5_000,
                v1::LeasePhase::Renewed as i32,
                600,
                || 600,
                true,
            )
            .unwrap()
            .1
        );
        assert!(
            !persist_lease_ack_and_reverify(
                &mut db,
                &mut reverify,
                ack_body(&lease_ref, 600, 5_000, v1::LeasePhase::Renewed),
                &lease_ref,
                600,
                5_000,
                v1::LeasePhase::Renewed as i32,
                20_000,
                || 20_000,
                false,
            )
            .unwrap()
            .1
        );
        // 4b. Round-2 P1 #5: Even while the older accumulated stop_line is 5100, a renewal ACK
        //     whose OWN `echo + ttl <= now` (echo=600, ttl=1, now=610) MUST NOT clear pending freeze!
        let (_, thawed_short) = persist_lease_ack_and_reverify(
            &mut db,
            &mut reverify,
            ack_body(&lease_ref, 600, 1, v1::LeasePhase::Renewed),
            &lease_ref,
            600,
            1,
            v1::LeasePhase::Renewed as i32,
            610,
            || 610,
            false,
        )
        .unwrap();
        assert_eq!(db.state().runs["t-1/a1"].stop_line_ms(), Some(5_100));
        assert!(
            !thawed_short,
            "renewal ACK with echo=600, ttl=1, now=610 must NOT thaw even under an older 5100 stop line"
        );
        assert_eq!(reverify.attempts.len(), 1);

        // 4c. Round-3 P1 #5(b): Renewal ACK unexpired before commit (`600 + 10 = 610 > 605`) that
        //     expires DURING durable persistence (`sample_now_ms() == 610`) MUST NOT thaw!
        let (_, thawed_expired_during_commit) = persist_lease_ack_and_reverify(
            &mut db,
            &mut reverify,
            ack_body(&lease_ref, 600, 10, v1::LeasePhase::Renewed),
            &lease_ref,
            600,
            10,
            v1::LeasePhase::Renewed as i32,
            605,
            || 610,
            false,
        )
        .unwrap();
        assert!(
            !thawed_expired_during_commit,
            "renewal ACK that expires while SQLite commit is in flight must NOT thaw"
        );
        assert_eq!(reverify.attempts.len(), 1);
        assert_eq!(db.state().runs["t-1/a1"].stop_line_ms(), Some(5_100));

        // 4d. Round-4 P1 #5(b): `Fault::BeforeCommit` on a running renew MUST fail the durable
        //     SQLite transaction, leave live `stop_line == 5100` UNCHANGED, and leave pending freeze!
        db.inject(wovra_store::Fault::BeforeCommit);
        let err = persist_lease_ack_and_reverify(
            &mut db,
            &mut reverify,
            ack_body(&lease_ref, 620, 5_000, v1::LeasePhase::Renewed),
            &lease_ref,
            620,
            5_000,
            v1::LeasePhase::Renewed as i32,
            625,
            || 626,
            false,
        )
        .unwrap_err();
        assert!(
            matches!(err, wovra_store::StoreError::Crashed(wovra_store::Fault::BeforeCommit)),
            "expected Fault::BeforeCommit on running renew checkpoint, got: {err:?}"
        );
        assert_eq!(reverify.attempts.len(), 1, "failed durable commit must NOT clear pending freeze");
        assert_eq!(
            db.state().runs["t-1/a1"].stop_line_ms(),
            Some(5_100),
            "Fault::BeforeCommit must leave live stop_line == 5100 unchanged"
        );

        // Reopen clean DB (without injected fault): monotonic stop_line MUST stay `None` across restart!
        drop(db);
        let mut db = RunnerDb::open(&db_path, "mac-1", Durability::Full).unwrap();
        assert!(
            db.state().runs["t-1/a1"].stop_line_ms().is_none(),
            "monotonic stop_line must remain invalid (None) across RunnerDb restart"
        );

        // 5. Round-4 P1 #5(a): Now apply valid `Renewed(620, 5000)` after durable SQLite commit ->
        //    thaws with `stop_line == 5620` (NOT `45600` from the earlier wrong-fence ACK)!
        let (_, thawed_ok) = persist_lease_ack_and_reverify(
            &mut db,
            &mut reverify,
            ack_body(&lease_ref, 620, 5_000, v1::LeasePhase::Renewed),
            &lease_ref,
            620,
            5_000,
            v1::LeasePhase::Renewed as i32,
            625,
            || 628,
            false,
        )
        .unwrap();
        assert!(thawed_ok);
        assert!(reverify.attempts.is_empty());
        assert_eq!(
            db.state().runs["t-1/a1"].stop_line_ms(),
            Some(5_620),
            "accepted Renewed(620, 5000) must publish stop_line == 5620, never 45600"
        );

        // Confirm once more on reopen that volatile monotonic stop_line was never persisted to disk.
        drop(db);
        let reopened = RunnerDb::open(&db_path, "mac-1", Durability::Full).unwrap();
        assert!(reopened.state().runs["t-1/a1"].stop_line_ms().is_none());
    }

    #[test]
    fn intake_refuses_a_payload_that_does_not_bound_the_edit() {
        let decode = |extra: serde_json::Value| {
            let mut v = serde_json::json!({
                "task_id": "t1", "session": "main", "prompt": "p", "engine": "codex",
            });
            v.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            decode_task_payload("d", &serde_json::to_vec(&v).unwrap()).map_err(|e| e.to_string())
        };
        // As frozen by a Home from before version 2.
        let legacy = decode(serde_json::json!({ "allowed_paths": ["a.txt"] })).unwrap();
        assert_eq!(legacy.write_paths(), ["a.txt"]);
        assert!(legacy.task_kind.is_some() && legacy.write_policy.is_some() && legacy.result_kind.is_some());
        for (extra, code) in [
            (serde_json::json!({}), "ERR_EMPTY_WRITE_SUBSET"),
            (serde_json::json!({ "allowed_paths": ["../a"] }), "ERR_UNSAFE_PATH"),
            (serde_json::json!({ "allowed_paths": ["a"], "task_kind": "code_edit" }), "ERR_"),
            (serde_json::json!({ "allowed_paths": ["a"], "unknown": 1 }), "undecodable"),
        ] {
            let e = decode(extra.clone()).unwrap_err();
            assert!(e.contains(code), "{extra}: {e}");
        }
    }
}
