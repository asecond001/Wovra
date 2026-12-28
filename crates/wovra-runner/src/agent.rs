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
    ERR_SELF_VERIFY_FORBIDDEN, FreshWorkdir, SelfVerifyGrant, VerifierSite, VerifierVerdict,
    VerifyLeaseHosts, check_verifier,
};

use crate::{
    Result, RunnerError,
    handoff::{ArtifactManifest, download_artifact_bytes, upload_artifact_with_resume_retry, wait_or_cancel},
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
use tokio::{
    net::TcpStream,
    sync::{Notify, mpsc, watch},
};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::{Message as WsMessage, client::IntoClientRequest};
use wovra_core::runner::{Finish, Probe, RunnerInput, RunnerOut, Stage};
use wovra_net::{
    M3TaskPayload, NetError, PairedIdentity, RunnerCapabilities, RunnerControlFrame, VerificationJobKind,
    VerificationTrustLevel,
    pki::{mtls_client_config, server_name_for_addr},
    validate_edit_paths,
};
use wovra_protocol::{
    DEFAULT_MAX_FRAME, PROTOCOL_VERSION, RUNNER_ENABLED_FEATURES, check_negotiated, decode, encode, envelope,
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
    /// For a self-verification a new, empty directory that is removed afterwards.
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
}

#[derive(Debug, Clone, Default)]
struct LeaseMeta {
    input_digest: String,
    base_commit: String,
    checkpoint: String,
}

#[derive(Debug)]
enum RunnerInternalEvent {
    OutputChunk {
        attempt: String,
        text: String,
    },
    ExecutionFinished {
        attempt: String,
        finish: Option<Finish>,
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

/// A `verify_report` with what an older Home does not read. Those fields are only there if the
/// lease said something about hosts.
#[derive(Debug, Clone, serde::Serialize)]
struct PendingVerifyReport {
    #[serde(flatten)]
    frame: RunnerControlFrame,
    #[serde(skip_serializing_if = "Option::is_none")]
    verification_trust: Option<VerificationTrustLevel>,
    #[serde(skip_serializing_if = "Option::is_none")]
    workdir_nonce: Option<String>,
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

/// What still has to be confirmed by Home before a frozen runner goes on.
#[derive(Default)]
struct Reverification {
    /// The anomaly this is about.
    generation: u64,
    /// Only a lease confirmed later than this says anything.
    since_ms: u64,
    epoch_confirmed: bool,
    attempts: BTreeSet<String>,
}

/// Leases that arrive while frozen wait here. Home repeats what does not fit.
const MAX_DEFERRED_LEASES: usize = 256;

fn live_attempts(db: &Mutex<RunnerDb>) -> BTreeSet<String> {
    let Ok(g) = db.lock() else { return BTreeSet::new() };
    let live = g.state().runs.iter().filter(|(_, r)| matches!(r.stage, Stage::Launching | Stage::Running));
    live.map(|(id, _)| id.clone()).collect()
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

        let (ws_stream, welcome_home, negotiated) = connect_runner_ws(&cfg.identity).await?;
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

type RunnerWsStream = tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>;

/// Connects and shakes hands. Also returns the features settled on for this connection.
async fn connect_runner_ws(
    identity: &PairedIdentity,
) -> Result<(RunnerWsStream, v1::HomeIdentity, BTreeSet<String>)> {
    let tls_cfg =
        mtls_client_config(&identity.home_cert_fp, &identity.client_cert_pem, &identity.client_key_pem)?;
    let connector = TlsConnector::from(tls_cfg);
    let tcp = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&identity.sync_addr))
        .await
        .map_err(|_| RunnerError::Invalid("runner TCP connect timed out".into()))??;
    let sni = server_name_for_addr(&identity.sync_addr)?;
    let tls = tokio::time::timeout(Duration::from_secs(10), connector.connect(sni, tcp))
        .await
        .map_err(|_| RunnerError::Invalid("runner mTLS handshake timed out".into()))?
        .map_err(|e| RunnerError::Invalid(format!("runner mTLS failed: {e}")))?;

    // Verify pinned Home TLS certificate SHA-256 fingerprint before sending any frame.
    {
        let (_, conn) = tls.get_ref();
        let peer_certs = conn
            .peer_certificates()
            .ok_or_else(|| RunnerError::Invalid("missing Home TLS certificate".into()))?;
        let leaf = peer_certs
            .first()
            .ok_or_else(|| RunnerError::Invalid("empty Home TLS certificate chain".into()))?;
        let actual_fp = wovra_net::cert_fingerprint_der(leaf.as_ref());
        if !wovra_net::pki::constant_time_eq(actual_fp.as_bytes(), identity.home_cert_fp.as_bytes()) {
            return Err(RunnerError::Invalid("Home TLS certificate fingerprint mismatch".into()));
        }
    }

    let ws_url = format!("wss://{}/v1/runner", identity.sync_addr);
    let req =
        ws_url.into_client_request().map_err(|e| RunnerError::Invalid(format!("bad ws request: {e}")))?;
    let (mut ws, _resp) =
        tokio::time::timeout(Duration::from_secs(10), tokio_tungstenite::client_async(req, tls))
            .await
            .map_err(|_| RunnerError::Invalid("runner WS upgrade timed out".into()))?
            .map_err(|e| RunnerError::Invalid(format!("runner WS upgrade failed: {e}")))?;

    // Send Hello and await Welcome.
    let hello = Body::Hello(v1::Hello {
        versions: vec![PROTOCOL_VERSION],
        features: RUNNER_ENABLED_FEATURES.iter().map(|s| (*s).to_owned()).collect(),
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
    let mut ws_opt: Option<RunnerWsStream> = Some(initial_ws);
    let mut msg_seq: u64 = 1;
    let (ev_tx, mut ev_rx) = mpsc::unbounded_channel::<RunnerInternalEvent>();
    let mut cancel_map: BTreeMap<String, watch::Sender<bool>> = BTreeMap::new();
    let mut deadline_map: BTreeMap<String, watch::Sender<Option<Instant>>> = BTreeMap::new();
    let mut lease_meta: BTreeMap<String, LeaseMeta> = BTreeMap::new();
    let mut launched_attempts: HashSet<String> = HashSet::new();
    let mut chunk_seq_by_attempt: BTreeMap<String, u64> = BTreeMap::new();
    // P1-4: Key pending reports AND active verification cancel channels by `(task_id, attempt_id, assignment_id)`!
    let mut pending_verify_reports: BTreeMap<(String, String, String), PendingVerifyReport> = BTreeMap::new();
    let mut verify_cancel_map: BTreeMap<(String, String, String), watch::Sender<bool>> = BTreeMap::new();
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
            // Told to stop, or gone: nothing to confirm any more.
            let live = live_attempts(&db);
            reverify
                .attempts
                .retain(|a| live.contains(a) && !cancel_map.get(a).is_some_and(|stop| *stop.borrow()));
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
                    match connect_runner_ws(&cfg.identity).await {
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
                                if let Ok(txt) = serde_json::to_string(frame) {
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
                                reverify.attempts = live_attempts(&db);
                                // Ask now instead of when the next renewal is due.
                                if let (Some(out), Ok(g)) = (welcome_out.as_mut(), db.lock()) {
                                    let runs = &g.state().runs;
                                    for r in reverify.attempts.iter().filter_map(|a| runs.get(a)) {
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

                // Re-send any unacked VerifyReports periodically while connected.
                if let Some(ws) = ws_opt.as_mut() {
                    for frame in pending_verify_reports.values() {
                        if let Ok(txt) = serde_json::to_string(frame)
                            && ws.send(WsMessage::Text(txt.into())).await.is_err()
                        {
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
                    RunnerInternalEvent::ExecutionFinished { attempt, finish } => {
                        // P0-4: `RunnerInput::Exited` is ONLY fed AFTER the executor process/task
                        // has genuinely exited! Never prematurely report `Stopped`!
                        cancel_map.remove(&attempt);
                        deadline_map.remove(&attempt);
                        let out_opt = db.lock().ok().and_then(|mut g| {
                            g.step(RunnerInput::Exited { attempt, finish }, now_ms).ok()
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
                            && let Ok(txt) = serde_json::to_string(&report)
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
                        verify_cancel_map.remove(&(task_id, attempt_id, assignment_id));
                        if let Some(ws) = ws_opt.as_mut()
                            && let Ok(txt) = serde_json::to_string(&*frame)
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
                            && let Ok(txt) = serde_json::to_string(&*frame)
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
                                // Independent verifier guard: never verify the work of this host
                                // without a grant, whichever certificate did it.
                                let hosts = serde_json::from_str::<VerifyLeaseHosts>(txt.as_str());
                                let says_hosts = hosts.as_ref().is_ok_and(|h| *h != Default::default());
                                let verdict = hosts.map_err(|e| e.to_string()).and_then(|hosts| {
                                    let site = VerifierSite {
                                        device_id: &cfg.device_id,
                                        host_id: cfg.host_id.as_deref(),
                                        os: &cfg.isolation.os,
                                        toolchains: &cfg.capabilities.toolchains,
                                        policy_generation,
                                        assignment_id: &assignment_id,
                                        job_kind: VerificationJobKind::NodeVerify,
                                        executor_device_id: &executor_device_id,
                                    };
                                    let verdict = check_verifier(&site, &hosts);
                                    policy_generation =
                                        policy_generation.max(hosts.policy_generation.unwrap_or(0));
                                    verdict
                                });
                                // A repeated lease must neither use up the nonce again nor give
                                // back what is already running.
                                let known = verify_cancel_map.contains_key(&lease_key)
                                    || pending_verify_reports.contains_key(&lease_key);
                                if known && !matches!(&verdict, Ok(v) if v.grant.is_none()) {
                                    continue;
                                }
                                let started = verdict.and_then(|v| {
                                    let dir = v
                                        .grant
                                        .as_ref()
                                        .map(|g| FreshWorkdir::claim(&cfg.work_dir, g))
                                        .transpose()
                                        .map_err(|e| e.to_string())?;
                                    Ok((v, dir))
                                });
                                let (verdict, fresh_dir) = match started {
                                    Ok(s) => s,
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
                                let verification_trust = verdict.trust;
                                let workdir_nonce = verdict.grant.map(|g| g.verifier_workdir_nonce);
                                let to_report = move |frame| {
                                    Box::new(PendingVerifyReport {
                                        frame,
                                        verification_trust: says_hosts.then_some(verification_trust),
                                        workdir_nonce,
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
                                    continue;
                                };
                                let (vcancel_tx, vcancel_rx) = watch::channel(false);
                                verify_cancel_map.insert(
                                    (task_id.clone(), attempt_id.clone(), assignment_id.clone()),
                                    vcancel_tx,
                                );
                                let verifier = Arc::clone(&cfg.verifier);
                                let ev_tx_v = ev_tx.clone();
                                let renew_period = cfg
                                    .heartbeat_interval
                                    .max(Duration::from_millis(100))
                                    .min(Duration::from_secs(10));
                                let vcancel_check = vcancel_rx.clone();
                                let vctx = TaskVerificationContext {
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
                                    work_dir: fresh_dir
                                        .as_ref()
                                        .map_or_else(|| cfg.work_dir.clone(), |d| d.path().to_owned()),
                                    identity: cfg.identity.clone(),
                                    isolation: cfg.isolation.clone(),
                                    cancel_rx: vcancel_rx,
                                };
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
                                    // P1-3: If cancelled via Home `VerifyCancel`, stop immediately without
                                    // emitting a spurious VerifyReport or VerifyRelease!
                                    if *vcancel_check.borrow() {
                                        let _ = ev_tx_v.send(RunnerInternalEvent::VerificationCancelled {
                                            task_id,
                                            attempt_id,
                                            assignment_id,
                                        });
                                        return;
                                    }
                                    drop(fresh_dir);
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
                                            let _ = ev_tx_v.send(RunnerInternalEvent::VerificationFinished {
                                                task_id,
                                                attempt_id,
                                                assignment_id,
                                                report: to_report(frame),
                                            });
                                        }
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
                            _ => {}
                        }
                    }
                    WsMessage::Binary(b) => {
                        let Ok(env) = decode(&b, DEFAULT_MAX_FRAME) else { continue };
                        if check_negotiated(&negotiated, &env).is_err() {
                            continue;
                        }
                        let Some(body) = env.body else { continue };
                        if clock.is_frozen() {
                            match &body {
                                Body::Lease(_) => {
                                    if deferred.len() < MAX_DEFERRED_LEASES {
                                        deferred.push_back(WsMessage::Binary(b));
                                    }
                                    continue;
                                }
                                Body::LeaseAck(a) if a.echo >= reverify.since_ms => {
                                    if let Some(r) = &a.r#ref {
                                        reverify.attempts.remove(&r.attempt);
                                    }
                                }
                                _ => {}
                            }
                        }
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
                                g.step(RunnerInput::Message(body), now_ms).ok()
                            });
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
                    }
                    _ => {}
                }
            }
        }
    }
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
) -> Result<M3TaskPayload> {
    if input_digest.len() != 64 || !input_digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(RunnerError::Invalid(format!("invalid Lease.input digest {input_digest:?}")));
    }
    let mut backoff_ms = 80u64;
    loop {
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
        match download_artifact_bytes(identity, session, input_digest, staging_dir).await {
            Ok(bytes) => {
                return decode_task_payload(input_digest, &bytes);
            }
            Err(RunnerError::Net(NetError::Network(_) | NetError::Io(_))) => {
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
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

        let (cancel_tx, cancel_rx) = watch::channel(false);
        let initial_deadline = initial_stop_at.map(|ms| started_mono + Duration::from_millis(ms));
        let (deadline_tx, stop_deadline_rx) = watch::channel(initial_deadline);
        cancel_map.insert(att.clone(), cancel_tx.clone());
        deadline_map.insert(att.clone(), deadline_tx);

        // P0-4: Independent stop-line watchdog task running OUTSIDE the WSS reconnect loop!
        // Even if the main WSS loop is blocked reconnecting, this watchdog fires `cancel_tx`
        // immediately at `stop_deadline` so the real child process group is killed on time!
        let watchdog_cancel_tx = cancel_tx.clone();
        let mut watchdog_dl_rx = stop_deadline_rx.clone();
        let watchdog_killed = Arc::clone(killed_count);
        let watchdog_handle = tokio::spawn(async move {
            loop {
                let maybe_dl = *watchdog_dl_rx.borrow();
                let sleep_fut = async move {
                    match maybe_dl {
                        Some(dl) => tokio::time::sleep_until(tokio::time::Instant::from_std(dl)).await,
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

        // 50ms / 4 KiB UTF-8 chunk aggregator channel.
        let (chunk_tx, mut chunk_rx) = mpsc::unbounded_channel::<String>();
        let ev_tx_chunk = ev_tx.clone();
        let att_for_chunk = att.clone();
        let aggregator = tokio::spawn(async move {
            let mut buf = String::new();
            let mut flush_timer = tokio::time::interval(Duration::from_millis(50));
            flush_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    item = chunk_rx.recv() => match item {
                        Some(part) => {
                            buf.push_str(&part);
                            if buf.len() >= 4096 {
                                let text = std::mem::take(&mut buf);
                                let _ = ev_tx_chunk.send(RunnerInternalEvent::OutputChunk {
                                    attempt: att_for_chunk.clone(),
                                    text,
                                });
                            }
                        }
                        None => {
                            if !buf.is_empty() {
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
                        if !buf.is_empty() {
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

            let res = match precheck_res {
                Err(e) => {
                    drop(chunk_tx);
                    Err(e)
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
                    };
                    executor.execute(ctx).await
                }
            };

            let _ = aggregator.await;
            let finish = match res {
                Ok(out) => {
                    let _ = thawed("cancelled while frozen, before upload").await;
                    // P0-4: Never upload artifacts after cancellation or stop-line expiry!
                    let expired = *cancel_rx.borrow()
                        || stop_deadline_rx.borrow().is_some_and(|dl| Instant::now() >= dl);
                    if expired {
                        None
                    } else if let Ok(manifest_bytes) = serde_json::to_vec(&out.manifest) {
                        // P1-10: Persist manifest in pending-uploads and retry transient drops
                        // querying server offset so a mid-upload drop never discards artifacts!
                        let pending_dir = work_dir.join("pending-uploads").join(
                            att.chars()
                                .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                                .collect::<String>(),
                        );
                        match upload_artifact_with_resume_retry(
                            &upload_identity,
                            &upload_session,
                            &manifest_bytes,
                            &pending_dir,
                            "manifest",
                            &cancel_rx,
                            &stop_deadline_rx,
                        )
                        .await
                        {
                            Ok(manifest_sha) => {
                                Some(Finish::Complete { manifest: manifest_sha, cost_units: out.cost_units })
                            }
                            Err(_) => None,
                        }
                    } else {
                        None
                    }
                }
                Err(_) => None,
            };
            watchdog_handle.abort();
            let _ = ev_tx_done.send(RunnerInternalEvent::ExecutionFinished { attempt: att, finish });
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
            assignment_id: "va-1".into(),
            job_kind: VerificationJobKind::NodeVerify,
            host_id: "h-1".into(),
            executor_workdir_nonce: "executor-nonce-0001".into(),
            verifier_workdir_nonce: "verifier-nonce-0001".into(),
            frozen_toolchain: "xcode-27.3".into(),
            policy_generation: 7,
            upstream_host_ids: vec!["h-1".into()],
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
        let mut report =
            PendingVerifyReport { frame: plain.clone(), verification_trust: None, workdir_nonce: None };
        assert_eq!(serde_json::to_value(&report).unwrap(), serde_json::to_value(&plain).unwrap());
        report.verification_trust = Some(VerificationTrustLevel::SelfVerifiedSingleHost);
        report.workdir_nonce = Some("verifier-nonce-0001".into());
        let sent = serde_json::to_value(&report).unwrap();
        assert_eq!(sent["verification_trust"], "self_verified_single_host");
        assert_eq!(serde_json::from_value::<RunnerControlFrame>(sent).unwrap(), plain);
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
