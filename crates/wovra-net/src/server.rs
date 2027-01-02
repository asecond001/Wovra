//! Home network server:
//! - Pairing port: Server-Auth TLS 1.3 (0-RTT disabled), rate-limited, ZERO business routes.
//! - Business port: Mandatory mTLS 1.3 (0-RTT disabled), serving:
//!     * WSS `/v1/sync` (`wovra.v1.Envelope` frames driving `HomeDb`)
//!     * WSS `/v1/runner` (`wovra.v1.Envelope` + JSON `RunnerControlFrame` for outbound `Execute` Runners)
//!     * HTTPS `/v1/objects/<sha256>` (1 MiB streaming `Range` reads & resumable chunked `PUT`, auth-first, session-scoped)
//!     * HTTPS `/v1/approvals` (authenticated approval list with display metadata & true session)
//!     * HTTPS `/v1/sessions` (authenticated directory of authorized sessions for this device)
//!     * HTTPS `/v1/home/declaration` & `/v1/home/observe` (CA-signed Home identity declarations & old-Home sealing)

use crate::{
    discovery::DiscoveryBeacon,
    effect_exec::ExternalEffectExecutor,
    error::{NetError, Result},
    http1::{
        MAX_OBJECT_BYTES, MAX_PAIRING_BODY_BYTES, OBJECT_CHUNK_BYTES, PrefixedStream,
        parse_content_range_span, read_body, read_request_head, write_head_response, write_json_response,
        write_json_response_with_headers, write_response,
    },
    pairing::{
        CreatedInvite, DEFAULT_INVITE_TTL_SECS, MAX_INVITE_TTL_SECS, MIN_INVITE_TTL_SECS, PairAckRequest,
        PairBeginRequest, PairBeginResponse, PairFinishRequest, PairFinishResponse, PairedIdentity,
        PairingEndpoints, PairingRelayEndpoint, PendingPairingSummary, QrPairingPayload, QrPayloadV2,
        RateLimitConfig, RateLimiter, compute_short_code, generate_invite_token, hash_invite_token,
        now_wall_ms, pop_ack_message, pop_begin_message, pop_finish_message,
    },
    pki::{
        HomePki, IsolationProof, SignedHomeDeclaration, SignedSealedReceipt, constant_time_eq,
        csr_public_key_raw, detect_lan_ipv4, ed25519_verify, extract_device_identity, random_bytes,
    },
    relay_transport::Transport,
    runner_job::{
        RUNNER_PROTO_SCHEMA_VERSION_V2, RunnerControlFrameV2, RunnerControlMessage, RunnerFrameError,
        VerificationJobCancel, VerificationJobClaim, VerificationJobClaimAck, VerificationJobIdentity,
        VerificationJobKind, VerificationJobLease, VerificationJobReleaseReason, VerificationJobReportAck,
        VerificationTrustLevel, WritePolicySpec, decode_runner_control,
    },
    runner_proto::{
        IsolationLevel, M3TaskPayload, M3TaskSubmitResult, M3TaskSubmitSpec, M3TaskView, NetworkMode,
        ProjectTaskDefaults, RunnerCapabilities, RunnerControlFrame, RunnerSummary, validate_edit_paths,
        validate_task_payload,
    },
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::Digest;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicI64, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, mpsc, watch},
    task::JoinSet,
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use tokio_tungstenite::tungstenite::Message as WsMessage;
use wovra_core::{
    Now,
    home::{
        Access, Action, CanonicalEffectRequest, Change, Decision, Device, EffectKind, Identity, Input,
        Limits, RemoteOutcome, Role, Workspace, can_read,
    },
};
use wovra_protocol::{
    DEFAULT_MAX_FRAME, FEATURE_COMPACTED_BATCH, FEATURE_EFFECT_V2, FEATURE_VERIFICATION_JOB_V2, Feed,
    check_negotiated, decode, encode, envelope, freeze_command, hex, sha256, thaw_command,
    v1::{self, ApprovalState, ErrorCode, HomeMode, TaskState, Verdict, command::Kind, envelope::Body},
};
use wovra_relay::RedactedTicket;
use wovra_store::{
    BackupCreateSummary, CachedApproval, CommitVerificationOutcome, CommitVerificationParams, DeviceHost,
    DispatchRequest, Durability, HomeDb, HostChoice, IsolationProofRecord, JobRenewOutcome, JobReport,
    M3TaskMeta, NewVerificationJob, ObjectKind, OnlineVerifier, ReleaseEvidence, ReleaseOutcome,
    RestoreOrigin, RestoreReconcile, RestoreReconciled, RestoreRefusal, RestoreResolution,
    SealSuccessorOutcome, VerificationAssignment, VerificationJobState, VerifierFacts, VerifyRenewOutcome,
    create_encrypted_backup,
};

pub const LOCAL_OPERATOR_DEVICE: &str = "home-local";
const LEGACY_RESTORE_DISABLED: &str = "ConfirmIsolation is gone. Record isolation proof, reconcile restored state, then activate the restored Home.";

#[path = "home_relay.rs"]
mod home_relay;

use home_relay::ConfiguredHomeRelay;
pub use home_relay::{RelayLinkState, RelayLinkStatus};

/// Explicit session access scope (empty `Only` NEVER escalates to `All`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum SessionAccessSpec {
    All,
    Only { sessions: Vec<String> },
}

/// Maximum request body size for `POST /v1/workbench/rpc` (2 MiB — accommodates 1 MiB base64 chunks).
pub const MAX_WORKBENCH_RPC_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Authenticated mTLS device context passed to [`WorkbenchRpcHandler`] on `POST /v1/workbench/rpc`.
#[derive(Debug, Clone)]
pub struct WorkbenchRpcContext {
    pub device_id: String,
    pub user: String,
    pub roles: BTreeSet<Role>,
    pub session_access: Access,
    pub workspace: String,
}

pub type WorkbenchRpcFuture =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<serde_json::Value>> + Send>>;

/// Callback bridged by `wovrad` into `HomeServer` to serve allowlisted `v2.*` workbench RPCs over mTLS.
#[derive(Clone)]
pub struct WorkbenchRpcHandler(
    Arc<dyn Fn(WorkbenchRpcContext, String, String) -> WorkbenchRpcFuture + Send + Sync>,
);

impl WorkbenchRpcHandler {
    pub fn new<F, Fut>(f: F) -> Self
    where
        F: Fn(WorkbenchRpcContext, String, String) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Result<serde_json::Value>> + Send + 'static,
    {
        Self(Arc::new(move |ctx, method, params| Box::pin(f(ctx, method, params))))
    }

    pub fn call(&self, ctx: WorkbenchRpcContext, method: String, params: String) -> WorkbenchRpcFuture {
        (self.0)(ctx, method, params)
    }
}

impl std::fmt::Debug for WorkbenchRpcHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WorkbenchRpcHandler(..)")
    }
}

impl SessionAccessSpec {
    pub fn into_access(self) -> Access {
        match self {
            SessionAccessSpec::All => Access::All,
            SessionAccessSpec::Only { sessions } => {
                Access::Only(sessions.into_iter().filter(|s| !s.is_empty()).collect())
            }
        }
    }

    pub fn from_access(access: &Access) -> Self {
        match access {
            Access::All => SessionAccessSpec::All,
            Access::Only(set) => SessionAccessSpec::Only { sessions: set.iter().cloned().collect() },
        }
    }
}

#[derive(Debug, Clone)]
pub struct HomeServerConfig {
    pub home_dir: PathBuf,
    pub workspace: String,
    pub home_id: String,
    pub bind_host: String,
    /// Optional host/IP advertised in QR codes (auto-detects LAN IP when `bind_host == "0.0.0.0"`).
    pub advertise_host: Option<String>,
    pub pairing_port: u16,
    pub sync_port: u16,
    /// When true and ports are 0, persists chosen ports in `<home_dir>/ports.json` across restarts.
    pub persist_ports: bool,
    pub extra_sans: Vec<String>,
    pub rate_limit: RateLimitConfig,
    pub discovery_enabled: bool,
    pub budget_total: u64,
    /// When `false` (always-on / VPS Home mode), Home refuses local task execution and strictly
    /// routes execution & verification to remote outbound Runners.
    pub execute_enabled: bool,
    /// Deployment network morphology (`LanDirect` vs `PublicDirectMtls`).
    pub network_mode: NetworkMode,
    /// Runner heartbeat liveness timeout (ADR §6.1 default: 30_000 ms).
    pub heartbeat_timeout_ms: u64,
    /// Runner attempt lease TTL (ADR §6.2 default: 45_000 ms).
    pub lease_ttl_ms: u64,
    /// Independent verifier timeout before automatic reassignment (default: 30_000 ms).
    pub verification_timeout_ms: u64,
    /// Background Home tick interval for lease expiry & dispatch (default: 250 ms).
    pub tick_interval_ms: u64,
    /// Project-level defaults frozen onto ordinary client `Submit` BEFORE core dispatch (P0-4).
    pub project_defaults: ProjectTaskDefaults,
    /// Shared update-draining flag (P0-2): when `true`, Home refuses new task submissions
    /// (local RPC, `/v1/admin/tasks/submit`, WSS `/v1/sync` `Submit`) and pauses dispatching
    /// new `Lease`s to queued tasks while keeping existing active attempts able to finish/stop.
    pub draining_for_update: Arc<std::sync::atomic::AtomicBool>,
    /// Home-owned HTTP executor. Configure TLS trust roots here for HTTPS effects.
    pub external_effect_executor: Arc<ExternalEffectExecutor>,
    /// Trusted Mac-only verification commands mapped to the verified toolchain digest.
    pub mac_only_verification: BTreeMap<String, String>,
    pub relay_url: Option<String>,
    pub relay_ca_pem: Option<String>,
    /// Optional authenticated workbench RPC handler for `POST /v1/workbench/rpc`.
    pub workbench_rpc_handler: Option<WorkbenchRpcHandler>,
}

impl HomeServerConfig {
    pub fn local(home_dir: impl Into<PathBuf>, workspace: impl Into<String>) -> Self {
        Self {
            home_dir: home_dir.into(),
            workspace: workspace.into(),
            home_id: "home-1".into(),
            bind_host: "127.0.0.1".into(),
            advertise_host: None,
            pairing_port: 0,
            sync_port: 0,
            persist_ports: false,
            extra_sans: vec![],
            rate_limit: RateLimitConfig::default(),
            discovery_enabled: false,
            budget_total: 1_000_000,
            execute_enabled: true,
            network_mode: NetworkMode::LanDirect,
            heartbeat_timeout_ms: 30_000,
            lease_ttl_ms: 45_000,
            verification_timeout_ms: 30_000,
            tick_interval_ms: 250,
            project_defaults: ProjectTaskDefaults::default(),
            draining_for_update: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            external_effect_executor: Arc::new(ExternalEffectExecutor::default()),
            mac_only_verification: BTreeMap::new(),
            relay_url: None,
            relay_ca_pem: None,
            workbench_rpc_handler: None,
        }
    }

    /// Always-on pure Home configuration (VPS / public fixed-IP direct mTLS 1.3):
    /// `execute_enabled = false`, `network_mode = PublicDirectMtls`, zero local execution.
    pub fn vps_home(
        home_dir: impl Into<PathBuf>,
        workspace: impl Into<String>,
        bind_host: impl Into<String>,
        advertise_host: impl Into<String>,
    ) -> Self {
        let mut cfg = Self::local(home_dir, workspace);
        cfg.bind_host = bind_host.into();
        cfg.advertise_host = Some(advertise_host.into());
        cfg.execute_enabled = false;
        cfg.network_mode = NetworkMode::PublicDirectMtls;
        cfg
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceSummary {
    pub device_id: String,
    pub user: String,
    pub roles: Vec<String>,
    pub all_sessions: bool,
    pub allowed_sessions: Vec<String>,
    pub session_access: SessionAccessSpec,
    pub revoked: bool,
    pub connected: bool,
    pub is_local_operator: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HomeStatus {
    pub running: bool,
    pub workspace: String,
    pub home_id: String,
    pub home_epoch: u64,
    pub home_mode: String,
    pub execute_enabled: bool,
    pub network_mode: NetworkMode,
    #[serde(default)]
    pub old_home_id: Option<String>,
    #[serde(default)]
    pub old_home_epoch: Option<u64>,
    #[serde(default)]
    pub restore_instance_id: Option<String>,
    pub policy_generation: u64,
    pub pairing_addr: String,
    pub sync_addr: String,
    pub home_cert_fp: String,
    pub discovery: DiscoveryBeacon,
    pub devices: Vec<DeviceSummary>,
    pub pending_pairings: Vec<PendingPairingSummary>,
    /// Only approvals currently in `pending` state.
    pub pending_approvals: Vec<CachedApproval>,
    /// Approvals already decided, consumed, or invalidated.
    pub decided_approvals: Vec<CachedApproval>,
}

/// Authoritative `Access::All -> Access::Only(kept)` narrowing record persisted on Home so
/// even offline-only sessions unknown to Home are accurately detected as revoked at `policy_gen`
/// without falsely wiping sessions that remained authorized in `kept_sessions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NarrowedFromAllEvent {
    pub policy_gen: u64,
    pub kept_sessions: Vec<String>,
}

/// Maximum JSON byte budget per paginated `GET /v1/sessions` response (strictly `<= 64 KiB`
/// and far below the 256 KiB HTTP body limit so large revocation histories never stall sync).
const MAX_DIRECTORY_PAGE_BYTES: usize = 48 * 1024;

/// Authoritative session directory page returned by [`HomeRuntime::authorized_sessions_for_page`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedSessionsReply {
    pub session_access: SessionAccessSpec,
    pub sessions: Vec<String>,
    pub all_sessions: bool,
    pub policy_generation: u64,
    pub snapshot_policy_gen: u64,
    pub session_heads: BTreeMap<String, FeedHead>,
    pub session_revoked_gens: BTreeMap<String, u64>,
    pub narrowed_from_all_events: Vec<NarrowedFromAllEvent>,
    pub next_cursor: Option<usize>,
    pub has_more: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedPorts {
    pairing_port: u16,
    sync_port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum PairingOutcome {
    Pending,
    Approved { device_id: String, client_cert_pem: String, home_cert_pem: String, sync_addr: String },
    Rejected(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PairingRecord {
    pairing_id: String,
    invite_id: String,
    device_name: String,
    client_pubkey_raw: Vec<u8>,
    csr_pem: String,
    short_code: String,
    created_at_ms: u64,
    expires_at_ms: u64,
    outcome: PairingOutcome,
    pickup_count: u32,
    #[serde(default)]
    receipt_ack: bool,
    #[serde(default)]
    acknowledged: bool,
    #[serde(default)]
    device_route_ticket: Option<String>,
}

/// High-priority control commands delivered on an unbounded control channel so
/// full data queues can NEVER drop revocation, session-narrowing, or shutdown signals.
enum ControlMsg {
    RevokeDevice(Vec<u8>),
    RevokeSession(Vec<u8>),
    Shutdown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedHead {
    pub generation: u64,
    pub seq: u64,
}

enum WsOut {
    Binary(Vec<u8>),
    Pong(Vec<u8>),
}

enum RunnerWsOut {
    Binary(Vec<u8>),
    Text(String),
    Pong(Vec<u8>),
}

struct HomeDispatch {
    replies: Vec<(String, Body)>,
    events: Vec<v1::Event>,
    actions: Vec<Action>,
    disconnects: Vec<String>,
    narrowed_sessions: Vec<(String, Vec<String>, u64)>,
}

impl HomeDispatch {
    fn with_replies(replies: Vec<(String, Body)>) -> Self {
        Self {
            replies,
            events: Vec::new(),
            actions: Vec::new(),
            disconnects: Vec::new(),
            narrowed_sessions: Vec::new(),
        }
    }
}

struct ActiveConn {
    conn_id: u64,
    device_id: String,
    tx: mpsc::Sender<WsOut>,
    ctrl_tx: mpsc::UnboundedSender<ControlMsg>,
    feeds: Arc<RwLock<BTreeSet<String>>>,
}

struct ActiveRunnerConn {
    conn_id: u64,
    device_id: String,
    tx: mpsc::Sender<RunnerWsOut>,
    ctrl_tx: mpsc::UnboundedSender<ControlMsg>,
    /// What this connection's own handshake settled on. `None` until Home has welcomed it.
    negotiated: Option<BTreeSet<String>>,
    /// Verification assignments handed out on this connection.
    verifying: BTreeSet<String>,
}

/// Says that a report has arrived, and waits for the word to go on.
type ReportGate = (tokio::sync::oneshot::Sender<()>, tokio::sync::oneshot::Receiver<()>);
type SyncCommandGate = (ReportGate, tokio::sync::oneshot::Sender<()>);

/// What a runner says about itself, as text with everything or as a short heartbeat.
enum RunnerReport {
    Registration(RunnerCapabilities),
    Heartbeat(v1::Heartbeat),
}

/// The runner connection a frame arrived on. Whatever answers the frame goes back on it.
struct RunnerOrigin<'a> {
    conn_id: u64,
    negotiated: &'a BTreeSet<String>,
    tx: &'a mpsc::Sender<RunnerWsOut>,
    ctrl_tx: &'a mpsc::UnboundedSender<ControlMsg>,
}

#[derive(Clone, Copy)]
enum MessageOrigin {
    Operator,
    Sync(u64),
    Runner(u64),
}

impl RunnerOrigin<'_> {
    fn reply(&self, frame: &impl Serialize) {
        if let Ok(text) = serde_json::to_string(frame) {
            let _ = self.tx.try_send(RunnerWsOut::Text(text));
        }
    }
}

#[derive(Debug, Clone)]
struct RunnerRegistration {
    /// The connection that registered. Only its own reports refresh this entry, and it goes
    /// when that connection ends, renegotiates or is replaced.
    owner_conn_id: u64,
    caps: RunnerCapabilities,
    last_hb_mono_ms: u64,
    last_hb_wall_ms: u64,
}

/// Shared state backing both listeners and local operator RPCs.
pub struct HomeRuntime {
    home_dir: PathBuf,
    workspace: String,
    execute_enabled: bool,
    network_mode: NetworkMode,
    heartbeat_timeout_ms: u64,
    verification_timeout_ms: u64,
    project_defaults: ProjectTaskDefaults,
    mac_only_verification: BTreeMap<String, String>,
    external_effect_executor: Arc<ExternalEffectExecutor>,
    configured_relay: Option<ConfiguredHomeRelay>,
    db: Mutex<HomeDb>,
    pki: Arc<HomePki>,
    pairing_addr: String,
    sync_addr: String,
    discovery: DiscoveryBeacon,
    started_mono: Instant,
    clock_offset_ms: AtomicI64,
    ws_delay_ms_for_test: AtomicU64,
    msg_seq: AtomicU64,
    conn_seq: AtomicU64,
    rate_limiter: Mutex<RateLimiter>,
    pairings: Mutex<BTreeMap<String, PairingRecord>>,
    conns: Mutex<Vec<ActiveConn>>,
    runner_conns: Mutex<Vec<ActiveRunnerConn>>,
    runner_caps: Mutex<BTreeMap<String, RunnerRegistration>>,
    /// Last known capabilities of runners that are gone, for [`Self::list_runners`] only.
    offline_runners: Mutex<BTreeMap<String, RunnerRegistration>>,
    /// The connection each runner last reported its capabilities on, by device. Work goes there
    /// and nowhere else, because only that connection is known to be able to take it.
    /// Changes only while `db` is locked, together with `runner_caps` and the liveness the
    /// scheduler goes by, so the three always speak of the same connection.
    /// Lock order: `db`, `runner_caps`, `offline_runners`, `runner_routes`, `runner_conns`.
    runner_routes: Mutex<BTreeMap<String, u64>>,
    runner_generations: Mutex<BTreeMap<String, u64>>,
    upload_locks: Mutex<BTreeMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Test-only switch to hold outgoing session-revocation WSS frames for out-of-order tests (R5 P1-1).
    hold_session_revokes_for_test: std::sync::atomic::AtomicBool,
    held_session_revokes_for_test: Mutex<Vec<(String, Vec<u8>)>>,
    /// Test-only switch to simulate transient HTTP 503 on `/v1/objects/*` while WSS stays alive (P1-8).
    object_http_unavailable_for_test: std::sync::atomic::AtomicBool,
    /// Test-only switch to simulate a transient I/O error reading/verifying recoverable `.stage` (P1-2).
    fail_stage_read_for_test: std::sync::atomic::AtomicBool,
    /// P1-3: Serializes `VerifyLease` (with DB re-check) and `VerifyCancel` enqueueing on Runner
    /// connections so a cancelled assignment can NEVER race a stale `VerifyLease` after `VerifyCancel`.
    verify_dispatch_lock: Mutex<()>,
    /// Test-only switch to pause `VerifyLease` enqueue right AFTER `db.assign_verifier` so tests
    /// can deterministically interleave `Cancel`/`VerifyCancel` without blocking Tokio threads (R7 P1-3).
    hold_verify_leases_for_test: std::sync::atomic::AtomicBool,
    held_verify_leases_for_test: Mutex<Vec<(String, RunnerControlFrame)>>,
    /// Test-only: holds up the next runner report between its arrival and its commit.
    runner_report_gate_for_test: Mutex<Option<ReportGate>>,
    sync_command_gate_for_test: Mutex<Option<SyncCommandGate>>,
    /// Shared update-draining flag blocking new submits & queued lease dispatch (P0-2).
    draining_for_update: Arc<std::sync::atomic::AtomicBool>,
    /// Optional authenticated workbench RPC bridge (`POST /v1/workbench/rpc`).
    workbench_rpc_handler: Option<WorkbenchRpcHandler>,
}

impl HomeRuntime {
    pub fn set_draining_for_update(&self, draining: bool) {
        self.draining_for_update.store(draining, Ordering::SeqCst);
    }

    pub fn is_draining_for_update(&self) -> bool {
        self.draining_for_update.load(Ordering::SeqCst)
    }

    /// Synchronizes with any in-flight DB / verification dispatch critical section after
    /// toggling `draining_for_update` so no concurrent submit or lease dispatch can commit
    /// unnoticed after preflight/shutdown starts scanning active tasks (P0-2).
    pub fn sync_draining_critical_section(&self) {
        let draining = self.is_draining_for_update();
        if let Ok(mut db) = self.db.lock() {
            db.set_dispatch_paused(draining);
        }
        let _v = self.verify_dispatch_lock.lock();
    }
    fn wall_ms(&self) -> u64 {
        let base = now_wall_ms() as i128;
        let offset = self.clock_offset_ms.load(Ordering::SeqCst) as i128;
        (base + offset).max(0) as u64
    }

    fn now(&self) -> Now {
        Now { mono_ms: self.started_mono.elapsed().as_millis() as u64, wall_ms: self.wall_ms() }
    }

    /// Test-only helper to advance or rewind Home's server clock deterministically.
    pub fn advance_clock_ms_for_test(&self, delta_ms: i64) {
        self.clock_offset_ms.fetch_add(delta_ms, Ordering::SeqCst);
    }

    /// Test-only helper to inject artificial processing delay (ms) on incoming WSS frames.
    pub fn set_ws_delay_ms_for_test(&self, delay_ms: u64) {
        self.ws_delay_ms_for_test.store(delay_ms, Ordering::SeqCst);
    }

    /// Returns the exact count of currently open business WSS connections.
    pub fn active_connection_count(&self) -> usize {
        self.conns.lock().map(|c| c.len()).unwrap_or(0)
    }

    /// Test-only: hold outgoing session-revocation WSS frames instead of delivering them immediately.
    pub fn hold_session_revoke_frames_for_test(&self, hold: bool) {
        self.hold_session_revokes_for_test.store(hold, Ordering::SeqCst);
    }

    /// Test-only: drain held `(device_id, raw_ws_frame)` pairs captured while holding was enabled.
    pub fn take_held_session_revoke_frames_for_test(&self) -> Vec<(String, Vec<u8>)> {
        self.held_session_revokes_for_test.lock().map(|mut v| std::mem::take(&mut *v)).unwrap_or_default()
    }

    /// Test-only: deliver a raw WSS frame to all live connections of `device_id` (e.g. delayed old frame).
    pub fn deliver_raw_frame_to_device_for_test(&self, device_id: &str, frame: Vec<u8>) {
        let Ok(conns) = self.conns.lock() else { return };
        for c in conns.iter().filter(|c| c.device_id == device_id) {
            let _ = c.ctrl_tx.send(ControlMsg::RevokeSession(frame.clone()));
        }
    }

    fn next_msg_id(&self) -> String {
        format!("h-{}", self.msg_seq.fetch_add(1, Ordering::Relaxed))
    }

    fn encode_body(&self, body: Body) -> Result<Vec<u8>> {
        let env = envelope(&self.workspace, self.next_msg_id(), body);
        encode(&env).map_err(|e| NetError::Invalid(format!("encode envelope: {e}")))
    }

    pub fn is_device_active(&self, device_id: &str) -> bool {
        let Ok(db) = self.db.lock() else { return false };
        db.state()
            .active_device(&Identity { workspace: self.workspace.clone(), device: device_id.to_owned() })
            .is_some()
    }

    pub fn home_cert_fp(&self) -> &str {
        self.pki.home_cert_fp()
    }

    pub fn pairing_addr(&self) -> &str {
        &self.pairing_addr
    }

    pub fn sync_addr(&self) -> &str {
        &self.sync_addr
    }

    pub fn pki(&self) -> &HomePki {
        &self.pki
    }

    pub fn writer_generation(&self) -> Option<u64> {
        self.db.lock().ok().and_then(|db| db.writer_generation())
    }

    /// Issues an mTLS client identity for the built-in local desktop operator (`home-local`),
    /// allowing `wovrad` to connect its replica to local Home over the real mTLS WSS sync pump.
    pub fn issue_local_operator_identity(&self) -> Result<PairedIdentity> {
        let (client_cert_pem, client_key_pem) =
            self.pki.issue_local_client_identity(LOCAL_OPERATOR_DEVICE)?;
        Ok(PairedIdentity {
            workspace: self.workspace.clone(),
            device_id: LOCAL_OPERATOR_DEVICE.to_owned(),
            home_cert_pem: self.pki.home_cert_pem().to_owned(),
            client_cert_pem,
            client_key_pem,
            sync_addr: self.sync_addr.clone(),
            home_cert_fp: self.pki.home_cert_fp().to_owned(),
            relay: None,
        })
    }

    /// Directly stores a verified object into Home's ObjectStore bound to `session`.
    pub fn put_object_for_session(&self, bytes: &[u8], session: &str) -> Result<(String, u64)> {
        let mut db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
        Ok(db.put_object_for_session(bytes, session)?)
    }

    /// Directly stores a verified object into Home's ObjectStore (bound to `"main"` by default).
    pub fn put_object(&self, bytes: &[u8]) -> Result<String> {
        let (digest, _) = self.put_object_for_session(bytes, "main")?;
        Ok(digest)
    }

    /// Creates a new single-use pairing invite with strict TTL bounds `[10, 120]` seconds.
    /// Rejects `ttl_secs > 120` or `< 10`. Only SHA-256(token) is stored in DB.
    pub fn create_invite(&self, ttl_secs: Option<u64>) -> Result<CreatedInvite> {
        let ttl = ttl_secs.unwrap_or(DEFAULT_INVITE_TTL_SECS);
        if !(MIN_INVITE_TTL_SECS..=MAX_INVITE_TTL_SECS).contains(&ttl) {
            return Err(NetError::Invalid(format!(
                "pairing invite ttl_secs must be in {MIN_INVITE_TTL_SECS}..={MAX_INVITE_TTL_SECS}, got {ttl}"
            )));
        }
        let invite_id = format!("inv-{}", hex(&random_bytes(8)?));
        let (token, token_hash) = generate_invite_token()?;
        let expires_at_ms = {
            let db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
            let now_ms = self.wall_ms();
            let expires = now_ms + ttl * 1000;
            db.create_pairing_invite(&invite_id, &token_hash, now_ms, expires)?;
            expires
        };
        let qr = QrPairingPayload {
            v: 1,
            workspace: self.workspace.clone(),
            pairing_addr: self.pairing_addr.clone(),
            sync_addr: self.sync_addr.clone(),
            home_cert_fp: self.pki.home_cert_fp().to_owned(),
            token,
            expires_at_ms,
        };
        Ok(CreatedInvite {
            invite_id,
            qr_payload: serde_json::to_string(&qr)?,
            expires_at_ms,
            home_cert_fp: self.pki.home_cert_fp().to_owned(),
            pairing_addr: self.pairing_addr.clone(),
            sync_addr: self.sync_addr.clone(),
        })
    }

    pub fn create_invite_v2(
        &self,
        ttl_secs: Option<u64>,
        relay: Option<(PairingRelayEndpoint, &RedactedTicket)>,
    ) -> Result<CreatedInvite> {
        let mut invite = self.create_invite(ttl_secs)?;
        let legacy: QrPairingPayload = serde_json::from_str(&invite.qr_payload)?;
        let (endpoint, pairing_route_ticket) = match relay {
            Some((endpoint, ticket)) => (Some(endpoint), Some(ticket.expose_secret().to_owned())),
            None => (None, None),
        };
        let qr = QrPayloadV2 {
            v: 2,
            workspace_id: legacy.workspace,
            endpoints: PairingEndpoints {
                pairing_addr: legacy.pairing_addr,
                sync_addr: legacy.sync_addr,
                relay: endpoint,
            },
            home_cert_fp: legacy.home_cert_fp,
            invite_token: legacy.token,
            expires_at_ms: legacy.expires_at_ms,
            pairing_route_ticket,
        };
        qr.validate(self.wall_ms())?;
        invite.qr_payload = serde_json::to_string(&qr)?;
        Ok(invite)
    }

    /// A v2 invite that also leads through the configured relay, once that knows the ticket.
    pub async fn create_configured_invite(&self, ttl_secs: Option<u64>) -> Result<CreatedInvite> {
        let Some(relay) = self.configured_relay.as_ref() else {
            return self.create_invite_v2(ttl_secs, None);
        };
        let ttl_secs = ttl_secs.unwrap_or(DEFAULT_INVITE_TTL_SECS);
        if !(MIN_INVITE_TTL_SECS..=MAX_INVITE_TTL_SECS).contains(&ttl_secs) {
            return Err(NetError::Invalid("pairing invite TTL is out of range".into()));
        }
        let (secret, record) = wovra_relay::TicketIssuer::issue_pairing_ticket(
            format!("pair-{}", hex(&random_bytes(16)?)),
            1,
            ttl_secs * 1_000,
            self.wall_ms(),
            4,
        )
        .map_err(|error| NetError::Invalid(error.to_string()))?;
        {
            let mut db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
            db.save_pairing_relay_ticket(&record.ticket_id, &serde_json::to_string(&record)?)?;
        }
        relay.sync().await?;
        self.create_invite_v2(Some(ttl_secs), Some((relay.route.clone(), &secret)))
    }

    /// Operator approves a pending pairing request after verifying the 6-digit SAS short code.
    /// Runs target-pending verification, invite consumption, `AddDevice`, approved pickup record,
    /// AND sibling-pending terminal rejection inside ONE `BEGIN IMMEDIATE` SQLite transaction.
    /// Empty `SessionAccessSpec::Only { sessions: [] }` strictly grants NO sessions (never escalates to `All`).
    pub fn approve_pairing(
        &self,
        pairing_id: &str,
        short_code: &str,
        device_id_opt: Option<&str>,
        roles: Vec<Role>,
        session_access: SessionAccessSpec,
    ) -> Result<DeviceSummary> {
        self.approve_pairing_with_route_ticket(
            pairing_id,
            short_code,
            device_id_opt,
            roles,
            session_access,
            None,
        )
    }

    pub fn approve_pairing_with_route_ticket(
        &self,
        pairing_id: &str,
        short_code: &str,
        device_id_opt: Option<&str>,
        roles: Vec<Role>,
        session_access: SessionAccessSpec,
        device_route_ticket: Option<&RedactedTicket>,
    ) -> Result<DeviceSummary> {
        let device_id = match device_id_opt.map(str::trim).filter(|s| !s.is_empty()) {
            Some(explicit) => explicit.to_owned(),
            None => format!("dev-{}", hex(&random_bytes(6)?)),
        };
        validate_device_id(&device_id)?;
        if device_id == LOCAL_OPERATOR_DEVICE {
            return Err(NetError::Invalid("device_id is reserved for local operator".into()));
        }

        let access = session_access.into_access();
        let role_set: BTreeSet<Role> = roles.into_iter().collect();
        if role_set.is_empty() {
            return Err(NetError::Invalid("at least one role must be granted".into()));
        }

        // Pre-validate CSR and issue certificate before acquiring DB lock (re-verified inside tx!).
        let (csr_pem_preview, supports_pickup, device_name, device_key) = {
            let db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
            let rows = db.load_pairing_sessions()?;
            let raw = rows
                .into_iter()
                .find(|(pid, _)| pid == pairing_id)
                .map(|(_, b)| b)
                .ok_or_else(|| NetError::NotFound(format!("pairing {pairing_id}")))?;
            let rec: PairingRecord = serde_json::from_str(&raw)?;
            if !matches!(rec.outcome, PairingOutcome::Pending) {
                return Err(NetError::PairingFailed("pairing request is no longer pending".into()));
            }
            if !constant_time_eq(rec.short_code.as_bytes(), short_code.trim().as_bytes()) {
                return Err(NetError::PairingFailed(
                    "short code mismatch — possible MITM or mistyped code".into(),
                ));
            }
            let key = URL_SAFE_NO_PAD.encode(&rec.client_pubkey_raw);
            (rec.csr_pem, rec.receipt_ack, rec.device_name, key)
        };
        let configured_ticket =
            if self.configured_relay.is_some() && supports_pickup && device_route_ticket.is_none() {
                Some(
                    wovra_relay::TicketIssuer::issue_device_ticket(
                        format!("device-{}", hex(&random_bytes(16)?)),
                        1,
                        None,
                        32,
                    )
                    .map_err(|error| NetError::Invalid(error.to_string()))?,
                )
            } else {
                None
            };
        let device_route_ticket =
            device_route_ticket.or(configured_ticket.as_ref().map(|(ticket, _)| ticket));
        let configured_record =
            configured_ticket.as_ref().map(|(_, record)| serde_json::to_string(record)).transpose()?;
        let relay_record = match (&configured_ticket, &configured_record, &self.configured_relay) {
            (Some((_, record)), Some(body), Some(relay)) => Some(wovra_store::RelayTicketRecord {
                ticket_id: &record.ticket_id,
                body,
                relay_url: &relay.route.relay_url,
            }),
            _ => None,
        };
        let client_cert_pem = self.pki.issue_client_cert_from_csr(&csr_pem_preview, &device_id)?;
        let home_cert_pem = self.pki.home_cert_pem().to_owned();
        let sync_addr = self.sync_addr.clone();
        let short_code_trimmed = short_code.trim().to_owned();
        let device =
            Device { id: device_id.clone(), user: "owner".into(), roles: role_set, access, revoked: false };

        // Single atomic BEGIN IMMEDIATE SQLite transaction: re-check target is STILL Pending,
        // re-check short code & expiry, consume invite conditionally, commit Input::AddDevice,
        // and atomically write Approved target + Rejected siblings from live DB rows!
        let updated_records = {
            let mut db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
            let now = self.now();
            let now_ms = now.wall_ms;
            let device_for_tx = device.clone();
            let res = db.approve_pairing_with_relay_tx(
                pairing_id,
                now,
                relay_record,
                Some((&device_name, &device_key)),
                |target_raw, all_rows| {
                    let target: PairingRecord = serde_json::from_str(target_raw)?;
                    if !matches!(target.outcome, PairingOutcome::Pending) {
                        return Err(wovra_store::StoreError::Corrupt(
                            "pairing request is no longer pending".into(),
                        ));
                    }
                    if now_ms >= target.expires_at_ms {
                        return Err(wovra_store::StoreError::Corrupt("pairing request expired".into()));
                    }
                    if !constant_time_eq(target.short_code.as_bytes(), short_code_trimmed.as_bytes()) {
                        return Err(wovra_store::StoreError::Corrupt(
                            "short code mismatch — possible MITM or mistyped code".into(),
                        ));
                    }
                    if target.csr_pem != csr_pem_preview {
                        return Err(wovra_store::StoreError::Corrupt(
                            "pairing CSR changed concurrently".into(),
                        ));
                    }
                    if device_route_ticket.is_some() && !target.receipt_ack {
                        return Err(wovra_store::StoreError::Corrupt(
                            "device route tickets require receipt ACK support".into(),
                        ));
                    }
                    let invite_id = target.invite_id.clone();
                    let mut updates = Vec::new();
                    let mut records = Vec::new();
                    for (pid, raw) in all_rows {
                        let Ok(mut rec) = serde_json::from_str::<PairingRecord>(raw) else {
                            continue;
                        };
                        if pid == pairing_id {
                            rec.outcome = PairingOutcome::Approved {
                                device_id: device_for_tx.id.clone(),
                                client_cert_pem: client_cert_pem.clone(),
                                home_cert_pem: home_cert_pem.clone(),
                                sync_addr: sync_addr.clone(),
                            };
                            rec.device_route_ticket =
                                device_route_ticket.map(|ticket| ticket.expose_secret().to_owned());
                            let body = serde_json::to_string(&rec)?;
                            updates.push((pid.clone(), body));
                            records.push(rec);
                        } else if rec.invite_id == invite_id && matches!(rec.outcome, PairingOutcome::Pending)
                        {
                            rec.outcome = PairingOutcome::Rejected("invite already consumed".into());
                            let body = serde_json::to_string(&rec)?;
                            updates.push((pid.clone(), body));
                            records.push(rec);
                        }
                    }
                    Ok((invite_id, device_for_tx, updates, records))
                },
            );
            res.map_err(|e| match e {
                wovra_store::StoreError::StaleWriter { .. } => NetError::Store(e),
                other => NetError::PairingFailed(other.to_string()),
            })?
        };

        // Only update in-memory mirror after the single SQLite transaction succeeded.
        {
            let mut pairings =
                self.pairings.lock().map_err(|_| NetError::Storage("pairings poisoned".into()))?;
            for rec in updated_records {
                pairings.insert(rec.pairing_id.clone(), rec);
            }
        }
        Ok(device_summary(&device, false))
    }

    pub fn reject_pairing(&self, pairing_id: &str) -> Result<()> {
        let updated = {
            let mut db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
            let now_ms = self.wall_ms();
            db.reject_pairing_tx(pairing_id, now_ms, |raw| {
                let mut rec: PairingRecord = serde_json::from_str(raw)?;
                if !matches!(rec.outcome, PairingOutcome::Pending) {
                    return Err(wovra_store::StoreError::Corrupt(
                        "pairing request is no longer pending".into(),
                    ));
                }
                if now_ms >= rec.expires_at_ms {
                    return Err(wovra_store::StoreError::Corrupt("pairing request expired".into()));
                }
                let invite_id = rec.invite_id.clone();
                rec.outcome = PairingOutcome::Rejected("rejected by operator".into());
                let body = serde_json::to_string(&rec)?;
                Ok((invite_id, body, rec))
            })
            .map_err(|e| match e {
                wovra_store::StoreError::StaleWriter { .. } => NetError::Store(e),
                other => NetError::PairingFailed(other.to_string()),
            })?
        };
        if let Ok(mut pairings) = self.pairings.lock() {
            pairings.insert(updated.pairing_id.clone(), updated);
        }
        Ok(())
    }

    /// Returns the actual current `workspace.home_id` of this running Home.
    pub fn home_id(&self) -> Result<String> {
        let db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
        Ok(db.state().ws().home_id.clone())
    }

    /// Revokes a device via Home state machine, bumps `policy_generation`, and immediately
    /// sends high-priority `Error(REVOKED)` + closes all active WSS connections of that device.
    /// Protects `home-local` from accidental self-lockout.
    pub fn revoke_device(&self, device_id: &str) -> Result<()> {
        if device_id == LOCAL_OPERATOR_DEVICE {
            return Err(NetError::PermissionDenied(
                "cannot revoke the built-in local operator device".into(),
            ));
        }
        let cmd_id = format!("revoke-{}", hex(&random_bytes(8)?));
        let frame =
            freeze_command(&cmd_id, Kind::RevokeDevice(v1::RevokeDevice { device: device_id.to_owned() }))
                .map_err(|e| NetError::Invalid(e.to_string()))?;
        let res = self.handle_operator_command(frame)?;
        match res {
            Body::Accepted(_) => Ok(()),
            Body::Error(e) => Err(error_from_proto(&e)),
            _ => Ok(()),
        }
    }

    /// Atomically verifies `expected_home_id`, `device_id`, and `expected_pubkey` inside the same
    /// `BEGIN IMMEDIATE` write transaction as the revocation decision. Returns `Ok(true)` if the
    /// matching device was revoked (or already revoked), `Ok(false)` if not paired, or an error
    /// naming `ERR_HOME_ID_MISMATCH` / `ERR_DEVICE_KEY_CONFLICT` with zero writes on mismatch.
    pub fn revoke_device_checked(
        &self,
        expected_home_id: &str,
        device_id: &str,
        expected_pubkey: Option<&str>,
    ) -> Result<bool> {
        if device_id == LOCAL_OPERATOR_DEVICE {
            return Err(NetError::PermissionDenied(
                "cannot revoke the built-in local operator device".into(),
            ));
        }
        let cmd_id = format!("revoke-{}", hex(&random_bytes(8)?));
        let frame =
            freeze_command(&cmd_id, Kind::RevokeDevice(v1::RevokeDevice { device: device_id.to_owned() }))
                .map_err(|e| NetError::Invalid(e.to_string()))?;
        let from = Identity { workspace: self.workspace.clone(), device: LOCAL_OPERATOR_DEVICE.to_owned() };
        let input = Input::Message { from, body: Body::Command(frame) };
        let outcome = {
            let mut db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
            db.handle_revoke_checked(
                wovra_store::RevokeTargetCheck { expected_home_id, device_id, expected_pubkey },
                &input,
                self.now(),
            )?
        };
        let d = match outcome {
            wovra_store::CheckedRevokeOutcome::Applied(d) => d,
            wovra_store::CheckedRevokeOutcome::AlreadyRevoked => return Ok(true),
            wovra_store::CheckedRevokeOutcome::NotPaired => return Ok(false),
            wovra_store::CheckedRevokeOutcome::HomeIdMismatch { .. } => {
                return Err(NetError::Invalid(
                    "ERR_HOME_ID_MISMATCH: revocation targets a different Home".into(),
                ));
            }
            wovra_store::CheckedRevokeOutcome::KeyConflict => {
                return Err(NetError::Invalid(
                    "ERR_DEVICE_KEY_CONFLICT: Home paired device key does not match revocation target".into(),
                ));
            }
        };
        let events: Vec<v1::Event> = d
            .changes
            .iter()
            .filter_map(|c| match c {
                Change::Event(ev) => Some(ev.clone()),
                _ => None,
            })
            .collect();
        let disconnects: Vec<String> = d
            .actions
            .iter()
            .filter_map(|a| match a {
                Action::Disconnect { device } => Some(device.clone()),
                _ => None,
            })
            .collect();
        self.broadcast_events(&events);
        self.disconnect_devices(&disconnects);
        let operator_reply =
            d.send.iter().find(|(to, _)| to == LOCAL_OPERATOR_DEVICE).map(|(_, b)| b.clone());
        match operator_reply {
            Some(Body::Error(e)) => Err(error_from_proto(&e)),
            _ => Ok(true),
        }
    }

    /// Updates a device's allowed sessions via Home state machine (bumping feed generations
    /// and `policy_generation`) and immediately sends high-priority session-revocation frames
    /// to live WSS connections for any removed sessions.
    pub fn set_device_sessions(&self, device_id: &str, session_access: SessionAccessSpec) -> Result<()> {
        let (all_sessions, sessions) = match session_access {
            SessionAccessSpec::All => (true, vec![]),
            SessionAccessSpec::Only { sessions } => (false, sessions),
        };
        let cmd_id = format!("sessions-{}", hex(&random_bytes(8)?));
        let frame = freeze_command(
            &cmd_id,
            Kind::SetSessionAccess(v1::SetSessionAccess {
                device: device_id.to_owned(),
                all_sessions,
                sessions,
            }),
        )
        .map_err(|e| NetError::Invalid(e.to_string()))?;
        let res = self.handle_operator_command(frame)?;
        match res {
            Body::Accepted(_) => Ok(()),
            Body::Error(e) => Err(error_from_proto(&e)),
            _ => Ok(()),
        }
    }

    /// Seeds a real pending approval in `HomeDb` (atomically invalidating any earlier undecided
    /// approval for the same `action_id` and broadcasting `ApprovalChanged` events).
    #[allow(clippy::too_many_arguments)]
    pub fn create_approval(
        &self,
        task_id: &str,
        session: &str,
        action_id: &str,
        title: &str,
        summary: &str,
        diff_preview: &str,
        ttl_secs: Option<u64>,
    ) -> Result<CachedApproval> {
        let ttl_ms = ttl_secs.unwrap_or(15 * 60).max(1) * 1000;
        let (approval, events) = {
            let mut db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
            let now = self.now();
            db.create_pending_approval(
                task_id,
                session,
                action_id,
                title,
                summary,
                diff_preview,
                ttl_ms,
                LOCAL_OPERATOR_DEVICE,
                now,
            )?
        };
        self.broadcast_events(&events);
        Ok(CachedApproval {
            approval_id: approval.id,
            task_id: approval.task,
            action_id: approval.action_id,
            session: session.to_owned(),
            title: title.to_owned(),
            summary: summary.to_owned(),
            diff_preview: diff_preview.to_owned(),
            params_digest_hex: hex(&approval.params_digest),
            policy_generation: approval.policy_generation,
            expires_at_ms: approval.expires_at_wall_ms,
            status: approval_state_str(approval.state).to_owned(),
            metadata_v2: None,
            decided_by: approval.decided_by,
        })
    }

    /// Desktop / local operator online approval decision — executes the EXACT same `Command::Decide`
    /// path through `HomeDb::handle` as remote mTLS devices (single-winner SQLite transaction!).
    pub fn decide_approval_as_operator(
        &self,
        approval_id: &str,
        action_id: &str,
        params_digest_hex: &str,
        policy_generation: u64,
        approve: bool,
    ) -> Result<CachedApproval> {
        let digest_bytes = decode_hex_32(params_digest_hex)?;
        let cmd_id = format!("op-decide-{}", hex(&random_bytes(8)?));
        let frame = freeze_command(
            &cmd_id,
            Kind::Decide(v1::Decide {
                approval: approval_id.to_owned(),
                action_id: action_id.to_owned(),
                params_digest: digest_bytes.to_vec(),
                policy_generation,
                verdict: if approve { Verdict::Approve as i32 } else { Verdict::Deny as i32 },
            }),
        )
        .map_err(|e| NetError::Invalid(e.to_string()))?;
        let res = self.handle_operator_command(frame)?;
        match res {
            Body::Accepted(_) => self
                .get_approval_view(approval_id)?
                .ok_or_else(|| NetError::NotFound(format!("approval {approval_id}"))),
            Body::Error(e) => Err(error_from_proto(&e)),
            other => Err(NetError::Invalid(format!("unexpected decide response: {other:?}"))),
        }
    }

    /// Appends a user or agent block via Home's state machine (helper for tests and local tools).
    pub fn submit_as_operator(&self, task_id: &str, session: &str, text: &str) -> Result<()> {
        let cmd_id = format!("op-sub-{}", hex(&random_bytes(8)?));
        let frame = freeze_command(
            &cmd_id,
            Kind::Submit(v1::Submit {
                task: task_id.to_owned(),
                session: session.to_owned(),
                text: text.to_owned(),
                budget_units: 1,
                ..Default::default()
            }),
        )
        .map_err(|e| NetError::Invalid(e.to_string()))?;
        match self.handle_operator_command(frame)? {
            Body::Accepted(_) => Ok(()),
            Body::Error(e) => Err(error_from_proto(&e)),
            _ => Ok(()),
        }
    }

    pub fn list_approvals_for(&self, who: &Identity) -> Result<Vec<CachedApproval>> {
        let db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
        let Some(dev) = db.state().active_device(who) else {
            return Err(NetError::DeviceRevoked("device is not authorised".into()));
        };
        if !dev.roles.contains(&Role::Read) {
            return Err(NetError::PermissionDenied("read role required".into()));
        }
        let mut out = Vec::new();
        for a in db.state().approvals.values() {
            let Some(session) = db.task_session(&a.task)? else {
                continue;
            };
            if dev.access.covers(&session) {
                out.push(build_approval_view(&db, a, session)?);
            }
        }
        for approval in db.list_effect_approvals()? {
            if effect_approval_session_known(&db, &approval)? && dev.access.covers(&approval.session) {
                out.push(approval);
            }
        }
        out.sort_by(|a, b| b.approval_id.cmp(&a.approval_id));
        Ok(out)
    }

    /// Lists the exact `SessionAccessSpec`, authorized session names, `policy_generation`,
    /// authoritative per-session `(generation, seq)` watermarks, and paginated authoritative
    /// revocation history (`last_revoked_gen > since_gen`) for `who` under a single consistent
    /// snapshot (`snapshot_policy_gen`), strictly bounded by `MAX_DIRECTORY_PAGE_BYTES` across
    /// BOTH `sessions` / `session_heads` AND individual `kept_sessions` chunks of `All -> Only`
    /// narrowing events (so even maximum 4096 × 64-byte session lists never exceed 64 KiB/page).
    pub fn authorized_sessions_for_page(
        &self,
        who: &Identity,
        since_gen: u64,
        cursor: usize,
        limit: usize,
    ) -> Result<AuthorizedSessionsReply> {
        let db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
        let Some(dev) = db.state().active_device(who) else {
            return Err(NetError::DeviceRevoked("device is not authorised".into()));
        };
        if !dev.roles.contains(&Role::Read) {
            return Err(NetError::PermissionDenied("read role required".into()));
        }
        let pg = db.state().ws().policy_generation;
        let all_sessions_mode = matches!(dev.access, Access::All);
        let all_authorized_sessions: Vec<String> = match &dev.access {
            Access::All => {
                let mut known = BTreeSet::new();
                known.insert("main".to_owned());
                for t in db.state().tasks.values() {
                    if !t.session.is_empty() {
                        known.insert(t.session.clone());
                    }
                }
                for name in db.state().feeds.keys() {
                    if let Ok(Feed::Session(s)) = name.parse::<Feed>() {
                        known.insert(s);
                    }
                }
                known.into_iter().collect()
            }
            Access::Only(allowed) => {
                // Empty Only set strictly returns an empty vector (never falls back to "main"!).
                let mut set = allowed.clone();
                set.retain(|s| !s.is_empty());
                set.into_iter().collect()
            }
        };

        let rev_rows = db.device_session_revocations_since(&who.device, since_gen)?;
        let narrow_rows = db.device_narrow_events_since(&who.device, since_gen)?;
        let sess_count = all_authorized_sessions.len();
        let rev_count = rev_rows.len();
        let narrow_total: usize = narrow_rows.iter().map(|(_, k)| k.len().max(1)).sum();
        let total = sess_count + rev_count + narrow_total;

        let max_items = limit.clamp(1, 2048);
        let mut used_bytes: usize = 320;
        let mut idx = cursor.min(total);
        let mut added = 0usize;

        let mut page_sessions = Vec::new();
        let mut page_heads = BTreeMap::new();
        let mut page_rev_gens = BTreeMap::new();
        let mut page_narrow_by_gen: BTreeMap<u64, Vec<String>> = BTreeMap::new();

        // Pre-position (ev_idx, kept_idx) if cursor starts inside Section 2 (narrow events).
        let (mut ev_idx, mut kept_idx) = if idx >= sess_count + rev_count {
            let mut rem = idx - sess_count - rev_count;
            let mut ei = 0usize;
            let mut ki = 0usize;
            while ei < narrow_rows.len() {
                let span = narrow_rows[ei].1.len().max(1);
                if rem < span {
                    ki = rem;
                    break;
                }
                rem -= span;
                ei += 1;
            }
            (ei, ki)
        } else {
            (0usize, 0usize)
        };

        let json_str_len = |s: &str| serde_json::to_string(s).map(|j| j.len()).unwrap_or(s.len() + 2);

        while idx < total && added < max_items {
            if idx < sess_count {
                let s = &all_authorized_sessions[idx];
                let feed_name = Feed::session(s).to_string();
                let head = db
                    .state()
                    .feeds
                    .get(&feed_name)
                    .map(|f| FeedHead { generation: f.generation, seq: f.seq })
                    .unwrap_or(FeedHead { generation: 1, seq: 0 });
                let slen = json_str_len(s);
                // Cost in `sessions` array (`"<s_json>",`) + `session_heads` object (`"<s_json>":{"generation":...,"seq":...},`).
                let item_bytes = (slen + 2) + (slen + 48);
                if added > 0 && used_bytes + item_bytes > MAX_DIRECTORY_PAGE_BYTES {
                    break;
                }
                page_sessions.push(s.clone());
                page_heads.insert(s.clone(), head);
                used_bytes += item_bytes;
            } else if idx < sess_count + rev_count {
                let (ref sess, gen_num) = rev_rows[idx - sess_count];
                let item_bytes = json_str_len(sess) + 24;
                if added > 0 && used_bytes + item_bytes > MAX_DIRECTORY_PAGE_BYTES {
                    break;
                }
                page_rev_gens.insert(sess.clone(), gen_num);
                used_bytes += item_bytes;
            } else {
                if ev_idx >= narrow_rows.len() {
                    break;
                }
                let (policy_gen, ref kept) = narrow_rows[ev_idx];
                if kept.is_empty() {
                    let item_bytes = 56;
                    if added > 0 && used_bytes + item_bytes > MAX_DIRECTORY_PAGE_BYTES {
                        break;
                    }
                    page_narrow_by_gen.entry(policy_gen).or_default();
                    used_bytes += item_bytes;
                    ev_idx += 1;
                    kept_idx = 0;
                } else {
                    let ks = &kept[kept_idx];
                    let wrapper = if page_narrow_by_gen.contains_key(&policy_gen) { 0 } else { 56 };
                    let item_bytes = wrapper + json_str_len(ks) + 2;
                    if added > 0 && used_bytes + item_bytes > MAX_DIRECTORY_PAGE_BYTES {
                        break;
                    }
                    page_narrow_by_gen.entry(policy_gen).or_default().push(ks.clone());
                    used_bytes += item_bytes;
                    kept_idx += 1;
                    if kept_idx >= kept.len() {
                        ev_idx += 1;
                        kept_idx = 0;
                    }
                }
            }
            added += 1;
            idx += 1;
        }

        let has_more = idx < total;
        let next_cursor = has_more.then_some(idx);
        let page_narrow_events = page_narrow_by_gen
            .into_iter()
            .map(|(policy_gen, kept_sessions)| NarrowedFromAllEvent { policy_gen, kept_sessions })
            .collect();
        let page_access = if all_sessions_mode {
            SessionAccessSpec::All
        } else {
            SessionAccessSpec::Only { sessions: page_sessions.clone() }
        };

        Ok(AuthorizedSessionsReply {
            session_access: page_access,
            sessions: page_sessions,
            all_sessions: all_sessions_mode,
            policy_generation: pg,
            snapshot_policy_gen: pg,
            session_heads: page_heads,
            session_revoked_gens: page_rev_gens,
            narrowed_from_all_events: page_narrow_events,
            next_cursor,
            has_more,
        })
    }

    /// Convenience wrapper returning the first directory page from `since_gen = 0`.
    pub fn authorized_sessions_for(&self, who: &Identity) -> Result<AuthorizedSessionsReply> {
        self.authorized_sessions_for_page(who, 0, 0, 1024)
    }

    pub fn get_approval_view(&self, approval_id: &str) -> Result<Option<CachedApproval>> {
        let db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
        if let Some(a) = db.state().approvals.get(approval_id) {
            let session = db
                .task_session(&a.task)?
                .ok_or_else(|| NetError::NotFound("approval session is unavailable".into()))?;
            return Ok(Some(build_approval_view(&db, a, session)?));
        }
        for approval in db.list_effect_approvals()? {
            if approval.approval_id == approval_id {
                return if effect_approval_session_known(&db, &approval)? {
                    Ok(Some(approval))
                } else {
                    Err(NetError::NotFound("approval session is unavailable".into()))
                };
            }
        }
        Ok(None)
    }

    pub fn connected_device_ids(&self) -> BTreeSet<String> {
        let mut set: BTreeSet<String> =
            self.conns.lock().map(|c| c.iter().map(|x| x.device_id.clone()).collect()).unwrap_or_default();
        if let Ok(rc) = self.runner_conns.lock() {
            set.extend(rc.iter().map(|x| x.device_id.clone()));
        }
        set
    }

    pub fn execute_enabled(&self) -> bool {
        self.execute_enabled
    }

    pub fn network_mode(&self) -> NetworkMode {
        self.network_mode
    }

    /// Guard for local execution paths: strictly rejects execution on pure Home (`execute_enabled = false`).
    pub fn require_local_execute_allowed(&self) -> Result<()> {
        if !self.execute_enabled {
            return Err(NetError::PermissionDenied(
                "local execution is disabled on this Home (execute_enabled = false); route work to an outbound Runner"
                    .into(),
            ));
        }
        Ok(())
    }

    pub fn home_mode(&self) -> Result<HomeMode> {
        let db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
        Ok(db.state().ws().mode)
    }

    /// Returns persisted restore origin `(old_home_id, old_home_epoch, old_home_sealed)` if this Home
    /// was restored from an encrypted backup (P0-8).
    pub fn restore_origin(&self) -> Result<Option<RestoreOrigin>> {
        let db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
        Ok(db.get_restore_origin()?)
    }

    /// Returns persisted isolation proof record (`home_isolation_proof`) after activation (P0-7).
    pub fn isolation_proof(&self) -> Result<Option<IsolationProofRecord>> {
        let db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
        Ok(db.get_isolation_proof()?)
    }

    /// Returns committed independent verification receipt `(passed, evidence_json)` (P0-5).
    pub fn verify_receipt(
        &self,
        task_id: &str,
        attempt_id: &str,
        verifier_device_id: &str,
    ) -> Result<Option<(bool, String)>> {
        let db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
        Ok(db.get_verify_receipt(task_id, attempt_id, verifier_device_id)?)
    }

    /// Stores an object with explicit [`ObjectKind`] for session-scoped testing/management (P1-9).
    pub fn put_object_with_kind(
        &self,
        bytes: &[u8],
        session: &str,
        kind: ObjectKind,
    ) -> Result<(String, u64)> {
        let mut db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
        Ok(db.put_object_with_kind(bytes, session, kind)?)
    }

    /// Reads the frozen [`M3TaskPayload`] stored in `task.input` for `task_id` (P1-9).
    pub fn get_task_payload(&self, task_id: &str) -> Result<Option<M3TaskPayload>> {
        let db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
        let Some(task) = db.state().tasks.get(task_id) else {
            return Ok(None);
        };
        if task.input.len() != 64 || !task.input.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(None);
        }
        let bytes = db.objects.get(&task.input)?;
        Ok(Some(serde_json::from_slice(&bytes)?))
    }

    /// Test-only switch to return HTTP 503 on `/v1/objects/*` while keeping WSS alive (P1-8).
    pub fn set_object_http_unavailable_for_test(&self, unavailable: bool) {
        self.object_http_unavailable_for_test.store(unavailable, Ordering::SeqCst);
    }

    /// Test-only switch to simulate a transient I/O error when verifying a recoverable `.stage` file (P1-2).
    pub fn set_fail_stage_read_for_test(&self, fail: bool) {
        self.fail_stage_read_for_test.store(fail, Ordering::SeqCst);
    }

    /// Reads the persisted verification assignment row for a task (used in audit/tests, P1-5).
    pub fn get_verification_assignment(&self, task_id: &str) -> Result<Option<VerificationAssignment>> {
        let db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
        Ok(db.get_verification_assignment(task_id)?)
    }

    fn is_immutable_git_oid(s: &str) -> bool {
        (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }

    /// Resolves a baseline ref/OID into a full lowercase immutable 40/64-char hex commit OID (P0-1):
    /// - If `explicit` is supplied and `repo_dir` exists: runs `git rev-parse --verify <ref>^{commit}`
    ///   to freeze the immutable OID at submit time;
    /// - If `explicit` is supplied and NO `repo_dir` exists: ONLY accepts a full immutable hex OID,
    ///   rejecting mutable symbolic refs like `main` or `HEAD`!
    /// - If `explicit` is absent: resolves `HEAD^{commit}` from `repo_dir` or validates
    ///   `default_baseline_commit` as a full immutable hex OID.
    fn resolve_immutable_baseline(&self, explicit: Option<&str>) -> Result<Option<String>> {
        let rev_parse_in_repo = |repo: &Path, rev: &str| -> Result<String> {
            let null_dev = if cfg!(windows) { "NUL" } else { "/dev/null" };
            let mut cmd = std::process::Command::new("git");
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                cmd.creation_flags(CREATE_NO_WINDOW);
            }
            let out = cmd
                .current_dir(repo)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", null_dev)
                .args(["rev-parse", "--verify", &format!("{rev}^{{commit}}")])
                .output()
                .map_err(|e| {
                    NetError::Invalid(format!("ERR_INVALID_BASELINE: git rev-parse failed for '{rev}': {e}"))
                })?;
            if !out.status.success() {
                return Err(NetError::Invalid(format!(
                    "ERR_INVALID_BASELINE: cannot resolve baseline '{rev}' to a commit OID: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                )));
            }
            let sha = String::from_utf8_lossy(&out.stdout).trim().to_ascii_lowercase();
            if !Self::is_immutable_git_oid(&sha) {
                return Err(NetError::Invalid(format!(
                    "ERR_INVALID_BASELINE: resolved baseline '{sha}' is not a full immutable commit OID"
                )));
            }
            Ok(sha)
        };

        if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
            if let Some(ref repo) = self.project_defaults.repo_dir {
                return Ok(Some(rev_parse_in_repo(repo, raw)?));
            }
            let lc = raw.to_ascii_lowercase();
            if Self::is_immutable_git_oid(&lc) {
                return Ok(Some(lc));
            }
            return Err(NetError::Invalid(format!(
                "ERR_INVALID_BASELINE: symbolic baseline ref '{raw}' rejected without a bound Home git repo; supply a full immutable 40/64-char hex commit OID"
            )));
        }

        if let Some(ref repo) = self.project_defaults.repo_dir {
            return match rev_parse_in_repo(repo, "HEAD") {
                Ok(oid) => Ok(Some(oid)),
                Err(_) => Ok(None),
            };
        }
        if let Some(ref raw) = self.project_defaults.default_baseline_commit {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let lc = trimmed.to_ascii_lowercase();
                if !Self::is_immutable_git_oid(&lc) {
                    return Err(NetError::Invalid(format!(
                        "ERR_INVALID_BASELINE: default_baseline_commit '{trimmed}' must be a full immutable hex commit OID"
                    )));
                }
                return Ok(Some(lc));
            }
        }
        Ok(None)
    }

    /// Pre-checks on a `RestoredReadOnly` Home that `home_restore_origin` matches `(old_home_id, old_home_epoch)`
    /// AND the full typed recursive object closure is 100% intact BEFORE sealing the old Home (P0-2).
    pub fn precheck_isolation(&self, old_home_id: &str, old_home_epoch: u64) -> Result<()> {
        let db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
        if db.state().ws().mode != HomeMode::RestoredReadOnly {
            return Err(NetError::VersionConflict {
                current_rev: db.state().ws().epoch,
                message: format!(
                    "Home is not in restored_read_only mode (current={})",
                    home_mode_str(db.state().ws().mode)
                ),
            });
        }
        let Some(origin) = db.get_restore_origin()? else {
            return Err(NetError::VersionConflict {
                current_rev: db.state().ws().epoch,
                message: "precheck failed: missing persisted home_restore_origin".into(),
            });
        };
        if origin.old_home_id != old_home_id || origin.old_home_epoch != old_home_epoch {
            return Err(NetError::VersionConflict {
                current_rev: origin.old_home_epoch,
                message: format!(
                    "precheck origin mismatch: expected old_home={} epoch={}",
                    origin.old_home_id, origin.old_home_epoch
                ),
            });
        }
        let missing = db.missing_objects()?;
        if !missing.is_empty() {
            return Err(NetError::VersionConflict {
                current_rev: origin.old_home_epoch,
                message: format!(
                    "precheck failed: {} referenced objects are missing or damaged",
                    missing.len()
                ),
            });
        }
        Ok(())
    }

    /// Reads an object bound to `session` from Home's verified ObjectStore (used by desktop `m3.task.merge`).
    pub fn read_object_for_session(&self, digest: &str, session: &str) -> Result<Vec<u8>> {
        let db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
        if db.object_session_generation(digest, session)?.is_none() {
            return Err(NetError::NotFound(format!("object {digest} is not bound to session {session}")));
        }
        Ok(db.objects.get(digest)?)
    }

    /// Issues a Workspace-CA-signed declaration of this Home's `(workspace, home_id, epoch, restore_instance_id)` (P0-2).
    pub fn issue_signed_home_declaration(&self) -> Result<SignedHomeDeclaration> {
        let (home_id, epoch, restore_instance_id) = {
            let db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
            let w = db.state().ws();
            let rid = db.get_restore_origin()?.map(|o| o.restore_instance_id).unwrap_or_default();
            (w.home_id.clone(), w.epoch, rid)
        };
        self.pki.sign_home_declaration(&home_id, epoch, &restore_instance_id)
    }

    /// Cryptographically verifies a peer's `SignedHomeDeclaration` using the Workspace CA and
    /// atomically seals this Home binding ONE unique successor restore instance in
    /// `home_sealed_successor` (P0-2, P0-7):
    /// - Re-observing the SAME successor restore instance (even after the successor restarted and
    ///   advanced its epoch!) idempotently returns the exact same `SignedSealedReceipt`;
    /// - A second different restored Home from the same backup (even with the SAME `home_id`!)
    ///   carries a different `restore_instance_id`, is REJECTED with `VersionConflict`, and NEVER
    ///   receives a sealed receipt!
    pub fn observe_signed_home_declaration(
        &self,
        decl: &SignedHomeDeclaration,
    ) -> Result<(HomeMode, Option<SignedSealedReceipt>)> {
        if decl.workspace != self.workspace {
            return Err(NetError::PermissionDenied("signed home declaration workspace mismatch".into()));
        }
        self.pki.verify_home_declaration(decl)?;
        let outcome = {
            let mut db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
            let now = self.now();
            let pki = Arc::clone(&self.pki);
            let succ_id = decl.home_id.clone();
            let succ_epoch = decl.epoch;
            let succ_restore_id = decl.restore_instance_id.clone();
            db.seal_for_successor_tx(
                &decl.home_id,
                decl.epoch,
                &decl.restore_instance_id,
                move |old_home_id, sealed_at_epoch| {
                    let receipt = pki
                        .sign_sealed_receipt(
                            old_home_id,
                            sealed_at_epoch,
                            &succ_id,
                            succ_epoch,
                            &succ_restore_id,
                        )
                        .map_err(|e| wovra_store::StoreError::Corrupt(e.to_string()))?;
                    Ok(serde_json::to_string(&receipt)?)
                },
                now,
            )?
        };
        match outcome {
            SealSuccessorOutcome::SealedNewly { decision, receipt_json } => {
                let events: Vec<v1::Event> = decision
                    .changes
                    .iter()
                    .filter_map(|c| match c {
                        Change::Event(ev) => Some(ev.clone()),
                        _ => None,
                    })
                    .collect();
                self.broadcast_events(&events);
                let receipt: SignedSealedReceipt = serde_json::from_str(&receipt_json)?;
                Ok((HomeMode::Sealed, Some(receipt)))
            }
            SealSuccessorOutcome::AlreadyBoundSameSuccessor { receipt_json } => {
                let receipt: SignedSealedReceipt = serde_json::from_str(&receipt_json)?;
                Ok((HomeMode::Sealed, Some(receipt)))
            }
            SealSuccessorOutcome::ConflictBoundOtherSuccessor {
                bound_home_id,
                bound_epoch,
                bound_restore_instance_id,
            } => Err(NetError::VersionConflict {
                current_rev: bound_epoch,
                message: format!(
                    "old Home is already permanently sealed for successor ({bound_home_id}, restore_instance_id={bound_restore_instance_id}, epoch={bound_epoch}); refusing receipt for ({}, restore_instance_id={}, epoch={})",
                    decl.home_id, decl.restore_instance_id, decl.epoch
                ),
            }),
            SealSuccessorOutcome::NotSealed { mode, decision } => {
                let events: Vec<v1::Event> = decision
                    .changes
                    .iter()
                    .filter_map(|c| match c {
                        Change::Event(ev) => Some(ev.clone()),
                        _ => None,
                    })
                    .collect();
                self.broadcast_events(&events);
                Ok((mode, None))
            }
        }
    }

    /// Records proof for this restore instance while keeping business operations read-only.
    pub fn record_isolation_proof(
        &self,
        restore_instance_id: &str,
        old_home_id: &str,
        old_home_epoch: u64,
        proof: &IsolationProof,
    ) -> Result<()> {
        let mut db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
        let ws = db.state().ws();
        let cur_epoch = ws.epoch;
        let now = self.now();
        let (proof_kind, proof_json, mark_old_sealed) = match proof {
            IsolationProof::SealedReceipt { receipt } => {
                self.pki.verify_sealed_receipt(receipt)?;
                if receipt.old_home_id != old_home_id
                    || receipt.sealed_at_epoch < old_home_epoch
                    || receipt.sealed_for_home_id != ws.home_id
                    || receipt.sealed_for_restore_instance_id != restore_instance_id
                    || receipt.sealed_for_epoch > cur_epoch
                {
                    return Err(NetError::PermissionDenied(
                        "sealed receipt does not bind this restore instance and its origin".into(),
                    ));
                }
                let mut body = serde_json::to_value(receipt)?;
                body["successor_restore_instance_id"] = json!(receipt.sealed_for_restore_instance_id);
                ("sealed_receipt", serde_json::to_string(&body)?, true)
            }
            IsolationProof::ExternalAttestation { operator_reason } => {
                let reason = operator_reason.trim();
                if reason.len() < 8 {
                    return Err(NetError::PermissionDenied(
                        "external attestation requires an auditable reason of at least 8 characters".into(),
                    ));
                }
                (
                    "external_attestation",
                    serde_json::to_string(&json!({
                        "operator_reason": reason,
                        "restore_instance_id": restore_instance_id,
                    }))?,
                    false,
                )
            }
        };
        let record = IsolationProofRecord {
            old_home_id: old_home_id.to_owned(),
            old_home_epoch,
            proof_kind: proof_kind.to_owned(),
            proof_json,
            confirmed_at_ms: now.wall_ms,
        };
        db.record_isolation_proof_tx(restore_instance_id, &record, mark_old_sealed, now)?
            .map_err(|refusal| restore_refusal(refusal, cur_epoch))
    }

    pub fn reconcile_restored_state(
        &self,
        restore_instance_id: &str,
        request: &RestoreReconcile,
    ) -> Result<RestoreReconciled> {
        let mut db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
        let epoch = db.state().ws().epoch;
        let result = db
            .reconcile_restored_state_tx(restore_instance_id, request, self.now())?
            .map_err(|refusal| restore_refusal(refusal, epoch))?;
        drop(db);
        self.pairings.lock().map_err(|_| NetError::Storage("pairings poisoned".into()))?.clear();
        self.disconnect_devices(&request.revoked_devices.iter().cloned().collect::<Vec<_>>());
        Ok(result)
    }

    pub fn record_restore_resolution(
        &self,
        restore_instance_id: &str,
        operator: &str,
        resolution: &RestoreResolution,
    ) -> Result<()> {
        let mut db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
        let epoch = db.state().ws().epoch;
        db.record_restore_resolution_tx(restore_instance_id, operator, resolution, self.now())?
            .map_err(|refusal| restore_refusal(refusal, epoch))
    }

    pub fn activate_restored_home(&self, restore_instance_id: &str, operator: &str) -> Result<HomeMode> {
        if operator.trim().is_empty() {
            return Err(NetError::Invalid("a named restore operator is required".into()));
        }
        let mut db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
        let epoch = db.state().ws().epoch;
        db.activate_restored_home_tx(restore_instance_id, operator, self.now())?
            .map_err(|refusal| restore_refusal(refusal, epoch))?;
        Ok(db.state().ws().mode)
    }

    /// Creates an online consistent encrypted backup of this Home DB + complete object closure.
    /// Passphrase is never logged or persisted.
    pub fn create_encrypted_backup(&self, out_path: &Path, passphrase: &str) -> Result<BackupCreateSummary> {
        let db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
        Ok(create_encrypted_backup(&db, out_path, passphrase)?)
    }

    /// Consumes the approved operation in SQLite before issuing its single outbound request.
    pub async fn execute_authorized_external(
        &self,
        action_id: &str,
        executor: &ExternalEffectExecutor,
    ) -> Result<RemoteOutcome> {
        let (request, send) = {
            let mut db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
            let canonical = db
                .external_request(action_id)?
                .ok_or_else(|| NetError::NotFound("no such ExternalRemote intent".into()))?;
            let request = executor.prepare(&canonical)?;
            let send = db.consume_external_send_tx(action_id, &canonical, self.now())?.ok_or_else(|| {
                NetError::VersionConflict {
                    current_rev: 0,
                    message: "no current authorization to send this external intent".into(),
                }
            })?;
            (request, send)
        };

        let outcome = if self.home_mode()? == HomeMode::Active {
            executor.send(request, &send.intent_key, send.send_gen).await
        } else {
            RemoteOutcome::NoResponse
        };
        let result = {
            let mut db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
            let updated = db.settle_external_send_tx(action_id, send.send_gen, &outcome)?;
            if !updated {
                return Err(NetError::VersionConflict {
                    current_rev: send.send_gen,
                    message: "external effect no longer has this send generation".into(),
                });
            }
            db.external_effect_recipient(action_id)?.zip(db.state().unified.effects.get(action_id).map(
                |effect| v1::EffectStatus {
                    action_id: action_id.to_owned(),
                    state: effect.state as i32,
                    receipt: effect.receipt.clone(),
                },
            ))
        };
        if let Some((runner, result)) = result {
            self.deliver(&runner, Body::EffectStatus(result));
        }
        Ok(outcome)
    }

    fn request_external_effect(
        &self,
        db: &mut HomeDb,
        who: &Identity,
        message: &v1::EffectRequestV2,
    ) -> Result<Body> {
        let fail = |code, why: &str| {
            Ok(Body::Error(wovra_core::home::Reject::new(code, why).into_error(&message.action_id)))
        };
        let Some(lease) = &message.r#ref else {
            return fail(ErrorCode::InvalidMessage, "an active task lease is required");
        };
        if message.kind != v1::EffectKindV2::ExternalRemote as i32 {
            return fail(ErrorCode::PermissionDenied, "a running task can request only ExternalRemote");
        }
        let request = CanonicalEffectRequest {
            kind: EffectKind::ExternalRemote,
            target: message.target.clone(),
            expected_old: message.expected_old.clone(),
            canonical_payload: message.canonical_payload.clone(),
            origin_call_id: message.origin_call_id.clone(),
            durable_call_seq: message.durable_call_seq,
        };
        if message.params_digest != request.canonical_params_digest()
            || request.origin_call_id.is_empty()
            || request.durable_call_seq == 0
        {
            return fail(ErrorCode::InvalidMessage, "a bound canonical external request is required");
        }
        if self.external_effect_executor.prepare(&request).is_err() {
            return fail(ErrorCode::InvalidMessage, "unsupported canonical HTTP request");
        }
        Ok(match db.request_external_effect_tx(who, lease, request, message.last_chunk, self.now())? {
            Ok(status) => Body::EffectStatus(status),
            Err(refusal) => Body::Error(refusal.into_error(&message.action_id)),
        })
    }

    /// Drives periodic lease expiration, heartbeat timeout, verification reassignment, and queued task dispatch.
    pub fn tick(&self) -> Result<()> {
        let now = self.now();
        let dispatch = {
            let mut db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
            let connected_runners = self.reachable_runners();
            db.set_dispatch_paused(self.is_draining_for_update());
            check_frozen_inputs(&mut db);
            let d = db.handle(&Input::Tick, now)?;
            // P0-5: Reset any pending verification whose assigned verifier disconnected or timed out!
            if let Ok(assignments) = db.list_verification_assignments() {
                for a in assignments {
                    if let Some(ref vid) = a.assigned_verifier_device_id {
                        let timed_out = a.dispatched_at_ms > 0
                            && now.mono_ms >= a.dispatched_at_ms.saturating_add(self.verification_timeout_ms);
                        let disconnected = !connected_runners.contains(vid);
                        if timed_out || disconnected {
                            let _ = db.reset_verifier_assignment(&a.task_id);
                        }
                    }
                }
            }
            let events: Vec<v1::Event> = d
                .changes
                .iter()
                .filter_map(|c| match c {
                    Change::Event(ev) => Some(ev.clone()),
                    _ => None,
                })
                .collect();
            let disconnects: Vec<String> = d
                .actions
                .iter()
                .filter_map(|a| match a {
                    Action::Disconnect { device } => Some(device.clone()),
                    _ => None,
                })
                .collect();
            HomeDispatch {
                replies: d.send,
                events,
                actions: d.actions,
                disconnects,
                narrowed_sessions: Vec::new(),
            }
        };
        self.apply_post_dispatch(dispatch);
        self.dispatch_pending_verifications();
        self.dispatch_pending_native_jobs();
        Ok(())
    }

    pub fn set_allow_single_host_self_verify(&self, allow: bool) -> Result<()> {
        let mut db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
        if db.state().ws().mode != HomeMode::Active {
            return Err(NetError::PermissionDenied(
                "self verification policy requires an active Home".into(),
            ));
        }
        db.set_allow_single_host_self_verify(allow, LOCAL_OPERATOR_DEVICE, self.now())?;
        Ok(())
    }

    /// The Home operator confirms which physical machine a paired Runner uses.
    pub fn bind_runner_host(
        &self,
        device_id: &str,
        fingerprint: &str,
        choice: &HostChoice,
    ) -> Result<DeviceHost> {
        let mut db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
        if db.state().ws().mode != HomeMode::Active
            || !db
                .state()
                .devices
                .get(device_id)
                .is_some_and(|device| !device.revoked && device.roles.contains(&Role::Execute))
        {
            return Err(NetError::PermissionDenied(
                "host binding requires an active Home and Execute device".into(),
            ));
        }
        db.bind_device_host(device_id, fingerprint, choice, LOCAL_OPERATOR_DEVICE, self.now())?
            .map_err(NetError::PermissionDenied)
    }

    /// Lists registered `Execute` Runners with live heartbeat freshness (`30s` timeout by default).
    pub fn list_runners(&self) -> Result<Vec<RunnerSummary>> {
        let now = self.now();
        let db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
        let regs = self.runner_caps.lock().map_err(|_| NetError::Storage("runner_caps poisoned".into()))?;
        let offline =
            self.offline_runners.lock().map_err(|_| NetError::Storage("offline_runners poisoned".into()))?;
        let mut out = Vec::new();
        for ((dev_id, reg), connected) in
            regs.iter().map(|r| (r, true)).chain(offline.iter().map(|r| (r, false)))
        {
            let active_dev = db
                .state()
                .devices
                .get(dev_id)
                .is_some_and(|d| !d.revoked && d.roles.contains(&Role::Execute));
            let hb_fresh = now.mono_ms < reg.last_hb_mono_ms.saturating_add(self.heartbeat_timeout_ms);
            out.push(RunnerSummary {
                device_id: dev_id.clone(),
                os: reg.caps.os.clone(),
                arch: reg.caps.arch.clone(),
                toolchains: reg.caps.toolchains.clone(),
                repo_baselines: reg.caps.repo_baselines.clone(),
                models: reg.caps.models.clone(),
                isolation_level: reg.caps.isolation_level,
                free_slots: reg.caps.free_slots,
                on_ac_power: reg.caps.on_ac_power,
                labels: reg.caps.labels.clone(),
                residency: reg.caps.residency.clone(),
                cost_tier: reg.caps.cost_tier,
                verified_platform: reg.caps.verified_platform,
                arbitrary_cli_allowed: reg.caps.arbitrary_cli_allowed,
                last_heartbeat_ms: reg.last_hb_wall_ms,
                healthy: reg.caps.healthy && active_dev,
                online: connected && active_dev && hb_fresh,
                can_execute: reg.caps.can_execute,
                can_verify: reg.caps.can_verify,
                supported_engines: reg.caps.supported_engines.clone(),
                engine_models: reg.caps.engine_models.clone(),
            });
        }
        Ok(out)
    }

    /// Deterministic ADR §6.1 Runner routing engine:
    /// Filters in strict order: `pinned_runner` -> project/session authorization -> data residency
    /// -> required model -> isolation level & `needs` labels -> liveness/capacity, then ranks by
    /// `(repo_cache_hit DESC, active_load ASC, cost_tier ASC, on_ac_power DESC, device_id ASC)`.
    /// Pinned offline runners or missing required models NEVER silently fall back!
    pub fn route_task_decision(&self, spec: &M3TaskSubmitSpec) -> Result<(Option<String>, String)> {
        let now = self.now();
        let db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
        let regs = self.runner_caps.lock().map_err(|_| NetError::Storage("runner_caps poisoned".into()))?;

        let mut load: BTreeMap<String, u32> = BTreeMap::new();
        for t in db.state().tasks.values() {
            if let Some(ref att_id) = t.active_attempt
                && let Some(att) = db.state().attempts.get(att_id)
            {
                *load.entry(att.runner.clone()).or_default() += 1;
            }
        }

        let check_runner =
            |dev_id: &str| -> std::result::Result<(bool, u32, u32, bool, &RunnerCapabilities), String> {
                let Some(dev) = db.state().devices.get(dev_id) else {
                    return Err("unknown runner device".into());
                };
                if dev.revoked || !dev.roles.contains(&Role::Execute) {
                    return Err("runner is revoked or lacks Execute role".into());
                }
                if !dev.access.covers(&spec.session) {
                    return Err(format!("runner is not authorized for session '{}'", spec.session));
                }
                let Some(reg) = regs.get(dev_id) else {
                    return Err("runner offline (no heartbeat received)".into());
                };
                let online = now.mono_ms < reg.last_hb_mono_ms.saturating_add(self.heartbeat_timeout_ms);
                if !online {
                    return Err("runner heartbeat timed out (>30s)".into());
                }
                if !reg.caps.healthy {
                    return Err("runner reported unhealthy".into());
                }
                if !reg.caps.can_execute {
                    return Err("runner is verifier-only (can_execute = false)".into());
                }
                if !spec.engine.trim().is_empty()
                    && !reg.caps.supported_engines.iter().any(|e| e.eq_ignore_ascii_case(spec.engine.trim()))
                {
                    return Err(format!(
                        "required engine '{}' not configured on runner (silent engine swap forbidden)",
                        spec.engine
                    ));
                }
                if let Some(ref req_res) = spec.residency
                    && reg.caps.residency.as_deref() != Some(req_res.as_str())
                {
                    return Err(format!("data residency mismatch (requires '{req_res}')"));
                }
                if let Some(ref req_model) = spec.required_model
                    && !reg.caps.supports_engine_model(&spec.engine, req_model)
                {
                    return Err(format!(
                        "required model '{req_model}' unavailable for engine '{}' (silent model/engine swap forbidden)",
                        spec.engine
                    ));
                }
                if let Some(min_iso) = spec.min_isolation_level
                    && reg.caps.isolation_level < min_iso
                {
                    return Err(format!(
                        "isolation level {} below required {}",
                        reg.caps.isolation_level.as_str(),
                        min_iso.as_str()
                    ));
                }
                let tags = reg.caps.capability_tags();
                for need in &spec.needs {
                    if !tags.iter().any(|t| t == need) {
                        return Err(format!("missing required capability '{need}'"));
                    }
                }
                let used = load.get(dev_id).copied().unwrap_or(0);
                if used >= reg.caps.free_slots {
                    return Err(format!("no free slots ({used}/{})", reg.caps.free_slots));
                }
                let cache_hit = spec
                    .repo_baseline
                    .as_deref()
                    .is_some_and(|b| reg.caps.repo_baselines.iter().any(|r| r == b));
                Ok((cache_hit, used, reg.caps.cost_tier, reg.caps.on_ac_power, &reg.caps))
            };

        if let Some(ref pinned) = spec.pinned_runner {
            return match check_runner(pinned) {
                Ok((cache_hit, used, cost_tier, on_ac, caps)) => Ok((
                    Some(pinned.clone()),
                    format!(
                        "pinned runner {pinned} matched (repo_cache_hit={cache_hit}, load={used}/{}, cost_tier={cost_tier}, on_ac_power={on_ac}, isolation={})",
                        caps.free_slots,
                        caps.isolation_level.as_str()
                    ),
                )),
                Err(why) => Ok((
                    None,
                    format!("waiting for pinned runner {pinned}: {why} (silent reroute forbidden)"),
                )),
            };
        }

        let mut candidates: Vec<(bool, u32, u32, bool, String, u32, &'static str)> = Vec::new();
        for dev_id in regs.keys() {
            if let Ok((cache_hit, used, cost_tier, on_ac, caps)) = check_runner(dev_id) {
                candidates.push((
                    cache_hit,
                    used,
                    cost_tier,
                    on_ac,
                    dev_id.clone(),
                    caps.free_slots,
                    caps.isolation_level.as_str(),
                ));
            }
        }
        candidates.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.2.cmp(&b.2))
                .then_with(|| b.3.cmp(&a.3))
                .then_with(|| a.4.cmp(&b.4))
        });

        if let Some((cache_hit, used, cost_tier, on_ac, winner, slots, iso)) = candidates.into_iter().next() {
            Ok((
                Some(winner.clone()),
                format!(
                    "routed to {winner} (repo_cache_hit={cache_hit}, load={used}/{slots}, cost_tier={cost_tier}, on_ac_power={on_ac}, isolation={iso})"
                ),
            ))
        } else {
            let mut detail = Vec::new();
            if let Some(ref m) = spec.required_model {
                detail.push(format!("model={m}"));
            }
            if let Some(ref r) = spec.residency {
                detail.push(format!("residency={r}"));
            }
            if let Some(iso) = spec.min_isolation_level {
                detail.push(format!("isolation>={}", iso.as_str()));
            }
            if !spec.needs.is_empty() {
                detail.push(format!("needs={:?}", spec.needs));
            }
            let suffix = if detail.is_empty() {
                "no online Execute runner with free slots".to_owned()
            } else {
                format!("no eligible online runner matching {}", detail.join(", "))
            };
            Ok((None, format!("waiting: {suffix}")))
        }
    }

    /// Submits an M3 task through Home's authoritative routing & state machine, persisting
    /// `routing_reason`, `engine`, and optional `verifier_runner` in `HomeDb`.
    /// P1-1: Merges the live project policy snapshot FIRST into effective constraints
    /// `(engine, model, min_isolation, baseline, verify_cmd, allowed_paths)`, THEN runs
    /// `route_task_decision(&effective_spec)`, generates `core_needs`, and freezes `M3TaskPayload`
    /// all from that exact same effective spec!
    pub fn submit_m3_task(&self, spec: M3TaskSubmitSpec) -> Result<M3TaskSubmitResult> {
        if self.is_draining_for_update() {
            return Err(NetError::Invalid(
                "ERR_DAEMON_DRAINING_FOR_UPDATE: Home is paused for pending update installation".into(),
            ));
        }
        // 1. P0-3 & P1-4: Read and validate live `.wovra/verify.json` + `.wovra/m3-policy.json`
        //    fresh from disk on every new submit (single consistent snapshot, fail-closed)!
        let live_policy = self.project_defaults.load_live_policy_snapshot().map_err(NetError::Invalid)?;

        // 2. P1-1: Compute ALL effective constraints BEFORE routing!
        let resolved_engine =
            if spec.engine.trim().is_empty() { live_policy.default_engine } else { spec.engine.clone() };
        let min_iso = spec.min_isolation_level.unwrap_or(live_policy.default_min_isolation);
        let resolved_baseline = self.resolve_immutable_baseline(spec.repo_baseline.as_deref())?;
        let resolved_verify_cmd =
            spec.verify_cmd.clone().filter(|s| !s.trim().is_empty()).or(live_policy.verify_cmd);
        if self.project_defaults.enforce_frozen_baseline_and_verify {
            if resolved_baseline.is_none() {
                return Err(NetError::Invalid(
                    "ERR_MISSING_BASELINE: cannot resolve frozen baseline_commit; bind a git workspace or pass repo_baseline".into(),
                ));
            }
            if resolved_verify_cmd.is_none() {
                return Err(NetError::Invalid(
                    "ERR_MISSING_VERIFY_CMD: cannot resolve frozen verify_cmd; configure .wovra/verify.json, Home --verify-cmd, or pass verify_cmd".into(),
                ));
            }
        }
        let resolved_allowed_paths = if spec.allowed_paths.is_empty() {
            live_policy.allowed_paths
        } else {
            spec.allowed_paths.clone()
        };
        validate_edit_paths(&resolved_allowed_paths).map_err(|e| NetError::Invalid(name_paths_hint(e)))?;

        // 3. P1-1: Run auto-routing using the EXACT merged effective constraints!
        let effective_spec = M3TaskSubmitSpec {
            engine: resolved_engine.clone(),
            min_isolation_level: Some(min_iso),
            repo_baseline: resolved_baseline.clone(),
            verify_cmd: resolved_verify_cmd.clone(),
            allowed_paths: resolved_allowed_paths.clone(),
            ..spec
        };
        let (assigned_runner, routing_reason) = self.route_task_decision(&effective_spec)?;
        let task_id = effective_spec.task_id.clone().filter(|s| !s.trim().is_empty()).unwrap_or_else(|| {
            let rand = random_bytes(6).unwrap_or_else(|_| vec![0; 6]);
            format!("t-{}", hex(&rand))
        });
        let cmd_id = format!("m3-sub-{}", hex(&random_bytes(8)?));

        let core_pin =
            effective_spec.pinned_runner.clone().or_else(|| assigned_runner.clone()).unwrap_or_default();

        let payload = M3TaskPayload {
            task_id: task_id.clone(),
            session: effective_spec.session.clone(),
            prompt: effective_spec.prompt.clone(),
            engine: resolved_engine.clone(),
            required_model: effective_spec.required_model.clone(),
            baseline_commit: resolved_baseline.clone(),
            min_isolation_level: min_iso,
            allowed_paths: resolved_allowed_paths,
            verify_cmd: resolved_verify_cmd,
            history_access: effective_spec.history_access,
            schema_version: None,
            required_capabilities: Vec::new(),
            task_kind: None,
            write_policy: None,
            result_kind: None,
        }
        .normalized()
        .map_err(NetError::Invalid)?;
        let mandatory = payload_needs(&payload);
        let mut core_needs = effective_spec.needs.clone();
        merge_needs(&mut core_needs, &mandatory);
        if let Some(ref r) = effective_spec.residency {
            core_needs.push(format!("residency:{r}"));
        }
        let payload_bytes = serde_json::to_vec(&payload)?;
        let input_digest = hex(&sha256(&payload_bytes));
        let base_commit = resolved_baseline.unwrap_or_default();

        let created_at_ms = self.wall_ms();
        let initial_meta = M3TaskMeta {
            task_id: task_id.clone(),
            engine: resolved_engine,
            assigned_runner: assigned_runner.clone(),
            verifier_runner: effective_spec.verifier_runner.clone(),
            routing_reason: routing_reason.clone(),
            artifact_manifest_json: None,
            verification_status: "pending".into(),
            created_at_ms,
        };

        let frame = freeze_command(
            &cmd_id,
            Kind::Submit(v1::Submit {
                task: task_id.clone(),
                session: effective_spec.session.clone(),
                text: effective_spec.prompt.clone(),
                input: input_digest,
                base: base_commit,
                needs: core_needs,
                pinned_runner: core_pin,
                budget_units: effective_spec.budget_units.max(1),
                retry_safe: effective_spec.retry_safe,
            }),
        )
        .map_err(|e| NetError::Invalid(e.to_string()))?;

        let from = Identity { workspace: self.workspace.clone(), device: LOCAL_OPERATOR_DEVICE.to_owned() };
        let spec = effective_spec;
        let dispatch = {
            let mut db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
            // P0-2: Re-check draining flag INSIDE the DB lock so an in-flight submit can never
            // commit after preflight/shutdown toggled draining + synchronized on the DB lock!
            if self.is_draining_for_update() {
                return Err(NetError::Invalid(
                    "ERR_DAEMON_DRAINING_FOR_UPDATE: Home is paused for pending update installation".into(),
                ));
            }
            db.set_dispatch_paused(false);
            clear_new_task(&mut db, &task_id, mandatory);
            let now = self.now();
            let d = db.handle_submit_tx(
                &Input::Message { from, body: Body::Command(frame) },
                Some((task_id.as_str(), spec.session.as_str(), payload_bytes.as_slice())),
                Some(&initial_meta),
                now,
            )?;
            let events: Vec<v1::Event> = d
                .changes
                .iter()
                .filter_map(|c| match c {
                    Change::Event(ev) => Some(ev.clone()),
                    _ => None,
                })
                .collect();
            let disconnects: Vec<String> = d
                .actions
                .iter()
                .filter_map(|a| match a {
                    Action::Disconnect { device } => Some(device.clone()),
                    _ => None,
                })
                .collect();
            HomeDispatch {
                replies: d.send,
                events,
                actions: d.actions,
                disconnects,
                narrowed_sessions: Vec::new(),
            }
        };
        let operator_reply = dispatch
            .replies
            .iter()
            .find(|(to, _)| to == LOCAL_OPERATOR_DEVICE)
            .map(|(_, b)| b.clone())
            .ok_or_else(|| NetError::Invalid("operator submit produced no reply".into()))?;
        self.apply_post_dispatch(dispatch);

        match operator_reply {
            Body::Accepted(_) => {
                let (state_str, actual_assigned) = {
                    let db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
                    if let Some(t) = db.state().tasks.get(&task_id) {
                        let runner = t
                            .active_attempt
                            .as_ref()
                            .and_then(|aid| db.state().attempts.get(aid))
                            .map(|a| a.runner.clone())
                            .or_else(|| assigned_runner.clone());
                        (task_state_str(t.state).to_owned(), runner)
                    } else {
                        ("queued".to_owned(), assigned_runner.clone())
                    }
                };
                if actual_assigned != assigned_runner
                    && let Ok(db) = self.db.lock()
                    && let Ok(Some(mut meta)) = db.get_m3_task_meta(&task_id)
                {
                    meta.assigned_runner = actual_assigned.clone();
                    let _ = db.put_m3_task_meta(&meta);
                }
                Ok(M3TaskSubmitResult {
                    task_id,
                    command_id: cmd_id,
                    state: state_str,
                    routing_reason,
                    assigned_runner: actual_assigned,
                })
            }
            Body::Error(e) => Err(error_from_proto(&e)),
            other => Err(NetError::Invalid(format!("unexpected submit_m3_task reply: {other:?}"))),
        }
    }

    /// Lists all Home tasks enriched with M3 routing, artifact manifest, and verification status.
    pub fn list_m3_tasks(&self, session: Option<&str>) -> Result<Vec<M3TaskView>> {
        let db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
        let metas: BTreeMap<String, M3TaskMeta> =
            db.list_m3_task_meta()?.into_iter().map(|m| (m.task_id.clone(), m)).collect();
        let mut out = Vec::new();
        for t in db.state().tasks.values() {
            if let Some(filter) = session
                && t.session != filter
            {
                continue;
            }
            let meta = metas.get(&t.id);
            let runner_from_attempt = t
                .active_attempt
                .as_ref()
                .or(t.last_attempt.as_ref())
                .and_then(|aid| db.state().attempts.get(aid))
                .map(|a| a.runner.clone());
            let manifest_raw = meta
                .and_then(|m| m.artifact_manifest_json.as_deref())
                .or_else(|| (!t.manifest.is_empty()).then_some(t.manifest.as_str()));
            let artifact_manifest =
                manifest_raw.and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok());
            let verification_status =
                meta.map(|m| m.verification_status.clone()).unwrap_or_else(|| match t.state {
                    TaskState::Verifying => "verifying".into(),
                    TaskState::Succeeded => "verified".into(),
                    TaskState::Failed => "failed".into(),
                    _ => "pending".into(),
                });
            out.push(M3TaskView {
                task_id: t.id.clone(),
                session: t.session.clone(),
                rev: t.rev,
                state: task_state_str(t.state).to_owned(),
                has_active_attempt: t.active_attempt.is_some(),
                engine: meta.map(|m| m.engine.clone()).unwrap_or_else(|| "codex".into()),
                assigned_runner: runner_from_attempt.or_else(|| meta.and_then(|m| m.assigned_runner.clone())),
                verifier_runner: meta.and_then(|m| m.verifier_runner.clone()),
                routing_reason: meta.map(|m| m.routing_reason.clone()).unwrap_or_else(|| t.reason.clone()),
                artifact_manifest,
                verification_status,
                created_at_ms: meta.map(|m| m.created_at_ms).unwrap_or(0),
            });
        }
        out.sort_by(|a, b| b.created_at_ms.cmp(&a.created_at_ms).then_with(|| b.task_id.cmp(&a.task_id)));
        Ok(out)
    }

    pub fn status(&self, running: bool) -> Result<HomeStatus> {
        let now_ms = self.wall_ms();
        let connected_ids = self.connected_device_ids();
        let (ws, devices, pending_approvals, decided_approvals, origin, restore_instance_id) = {
            let db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
            let ws = db.state().ws().clone();
            let origin = db.get_restore_origin().ok().flatten();
            let devices: Vec<DeviceSummary> = db
                .state()
                .devices
                .values()
                .map(|d| device_summary(d, connected_ids.contains(&d.id)))
                .collect();
            let mut pending = Vec::new();
            let mut decided = Vec::new();
            for a in db.state().approvals.values() {
                let Some(session) = db.task_session(&a.task)? else {
                    continue;
                };
                let view = build_approval_view(&db, a, session)?;
                if a.state == ApprovalState::Pending {
                    pending.push(view);
                } else {
                    decided.push(view);
                }
            }
            for approval in db.list_effect_approvals()? {
                if effect_approval_session_known(&db, &approval)? {
                    if approval.status == "pending" {
                        pending.push(approval);
                    } else {
                        decided.push(approval);
                    }
                }
            }
            pending.sort_by(|a, b| b.approval_id.cmp(&a.approval_id));
            decided.sort_by(|a, b| b.approval_id.cmp(&a.approval_id));
            (ws, devices, pending, decided, origin, db.restore_instance_id()?)
        };
        let pending_pairings = {
            let pairings = self.pairings.lock().map_err(|_| NetError::Storage("pairings poisoned".into()))?;
            pairings
                .values()
                .filter(|p| matches!(p.outcome, PairingOutcome::Pending) && now_ms < p.expires_at_ms)
                .map(|p| PendingPairingSummary {
                    pairing_id: p.pairing_id.clone(),
                    invite_id: p.invite_id.clone(),
                    device_name: p.device_name.clone(),
                    short_code: p.short_code.clone(),
                    created_at_ms: p.created_at_ms,
                    expires_at_ms: p.expires_at_ms,
                })
                .collect()
        };
        Ok(HomeStatus {
            running,
            workspace: ws.id,
            home_id: ws.home_id,
            home_epoch: ws.epoch,
            home_mode: home_mode_str(ws.mode).to_owned(),
            execute_enabled: self.execute_enabled,
            network_mode: self.network_mode,
            old_home_id: origin.as_ref().map(|o| o.old_home_id.clone()),
            old_home_epoch: origin.as_ref().map(|o| o.old_home_epoch),
            restore_instance_id,
            policy_generation: ws.policy_generation,
            pairing_addr: self.pairing_addr.clone(),
            sync_addr: self.sync_addr.clone(),
            home_cert_fp: self.pki.home_cert_fp().to_owned(),
            discovery: self.discovery.clone(),
            devices,
            pending_pairings,
            pending_approvals,
            decided_approvals,
        })
    }

    fn handle_operator_command(&self, frame: v1::CommandFrame) -> Result<Body> {
        let from = Identity { workspace: self.workspace.clone(), device: LOCAL_OPERATOR_DEVICE.to_owned() };
        let dispatch = self.process_home_message(&from, Body::Command(frame))?;
        let operator_reply =
            dispatch.replies.iter().find(|(to, _)| to == LOCAL_OPERATOR_DEVICE).map(|(_, b)| b.clone());
        self.apply_post_dispatch(dispatch);
        operator_reply.ok_or_else(|| NetError::Invalid("operator command produced no reply".into()))
    }

    fn apply_post_dispatch(&self, dispatch: HomeDispatch) {
        let HomeDispatch { replies, events, actions, disconnects, narrowed_sessions } = dispatch;
        self.broadcast_events(&events);
        self.notify_narrowed_sessions(&narrowed_sessions);
        self.disconnect_devices(&disconnects);
        for (target, body) in replies {
            self.deliver(&target, body);
        }
        self.record_verify_actions(&actions);
    }

    /// Sends a message that no frame of `device_id` asked for.
    fn deliver(&self, device_id: &str, body: Body) {
        if device_id == LOCAL_OPERATOR_DEVICE {
            return;
        }
        let leased = match &body {
            Body::Lease(l) => Some(l.r#ref.as_ref().map(|r| r.task.clone()).unwrap_or_default()),
            _ => None,
        };
        let Ok(bytes) = self.encode_body(body) else { return };
        if let Some(task) = leased {
            self.send_lease(device_id, &task, bytes);
        } else {
            self.send_data_to_device(device_id, bytes.clone());
            self.send_to_runner(device_id, RunnerWsOut::Binary(bytes));
        }
    }

    /// Hands a lease to the runner's connection, provided that very connection has settled on
    /// everything the payload relies on. Otherwise the unclaimed lease runs out and the task is
    /// queued again.
    fn send_lease(&self, device_id: &str, task: &str, bytes: Vec<u8>) {
        let Ok(db) = self.db.lock() else { return };
        let state = db.state();
        let (Some(t), Some(Ok(cleared))) =
            (state.tasks.get(task), state.clearances.as_ref().and_then(|all| all.get(task)))
        else {
            return;
        };
        self.with_runner_conn(device_id, |conn| {
            let has = |need: &String| match need.strip_prefix(FEATURE_TAG) {
                Some(feature) => conn.negotiated.as_ref().is_some_and(|n| n.contains(feature)),
                None => true, // compared with the capabilities it reported, when it was picked
            };
            if t.needs.iter().chain(cleared).all(has) {
                let _ = conn.tx.try_send(RunnerWsOut::Binary(bytes));
            }
        });
    }

    /// Runs `f` on the connection the runner takes work on, if there is one.
    fn with_runner_conn<T>(&self, device_id: &str, f: impl FnOnce(&mut ActiveRunnerConn) -> T) -> Option<T> {
        let route = *self.runner_routes.lock().ok()?.get(device_id)?;
        let mut conns = self.runner_conns.lock().ok()?;
        conns.iter_mut().find(|c| c.conn_id == route).map(f)
    }

    fn send_to_runner(&self, device_id: &str, msg: RunnerWsOut) {
        self.with_runner_conn(device_id, |c| {
            let _ = c.tx.try_send(msg);
        });
    }

    /// Runners that can be given work right now.
    fn reachable_runners(&self) -> BTreeSet<String> {
        let Ok(routes) = self.runner_routes.lock() else { return BTreeSet::new() };
        let Ok(conns) = self.runner_conns.lock() else { return BTreeSet::new() };
        let live = |id: &u64| conns.iter().any(|c| c.conn_id == *id);
        routes.iter().filter(|(_, id)| live(id)).map(|(device, _)| device.clone()).collect()
    }

    /// Takes in what a runner says about itself. The report makes its connection the one the
    /// runner takes work on, unless a newer one already is: then it is out of date and changes
    /// nothing. Deciding that, publishing the capabilities and handing out work on their account
    /// is one step under the `db` lock, so no other connection or tick can come in between.
    fn commit_runner_report(
        &self,
        identity: &Identity,
        conn_id: u64,
        negotiated: &BTreeSet<String>,
        report: RunnerReport,
    ) -> Result<HomeDispatch> {
        let device = &identity.device;
        let mut db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
        db.set_dispatch_paused(self.is_draining_for_update());
        let now = self.now();
        if self.runner_generation(device)?.is_some_and(|owner| owner > conn_id) {
            return Err(NetError::PermissionDenied(
                "a newer connection of this runner has taken over".into(),
            ));
        }
        // What will be published if the scheduler accepts the report. Nothing is until then.
        let (heartbeat, registration) = match report {
            RunnerReport::Registration(caps) => {
                // P0-2: Verifier-only runners (`can_execute == false`) advertise 0 execution slots
                // to `wovra-core` so ordinary untagged execution tasks are NEVER dispatched to them!
                let hb = v1::Heartbeat {
                    capabilities: with_feature_tags(negotiated, caps.capability_tags()),
                    slots: if caps.healthy && caps.can_execute { caps.free_slots } else { 0 },
                };
                (hb, Some(caps))
            }
            RunnerReport::Heartbeat(mut hb) => {
                hb.capabilities = with_feature_tags(negotiated, hb.capabilities);
                let regs =
                    self.runner_caps.lock().map_err(|_| NetError::Storage("runner_caps poisoned".into()))?;
                let mut caps =
                    regs.get(device).filter(|r| r.owner_conn_id == conn_id).map(|r| r.caps.clone());
                if let Some(caps) = &mut caps {
                    if caps.can_execute {
                        caps.free_slots = hb.slots;
                    }
                    if !caps.can_execute || !caps.healthy {
                        hb.slots = 0;
                    }
                }
                (hb, caps)
            }
        };
        let outcome =
            db.handle(&Input::Message { from: identity.clone(), body: Body::Heartbeat(heartbeat) }, now);
        let taken = |d: &Decision| {
            d.changes.iter().any(|c| matches!(c, Change::Liveness(id, Some(_)) if id == device))
        };
        if !outcome.as_ref().is_ok_and(taken) {
            // What this connection said before may no longer hold, and what it says now was not
            // recorded. Until a report succeeds it gets nothing.
            self.unroute_locked(&mut db, device, conn_id);
        }
        let d = outcome?;
        if taken(&d) {
            let mut regs =
                self.runner_caps.lock().map_err(|_| NetError::Storage("runner_caps poisoned".into()))?;
            regs.remove(device);
            if let Some(caps) = registration {
                let registration = RunnerRegistration {
                    owner_conn_id: conn_id,
                    caps,
                    last_hb_mono_ms: now.mono_ms,
                    last_hb_wall_ms: now.wall_ms,
                };
                regs.insert(device.clone(), registration);
            }
            if let Ok(mut offline) = self.offline_runners.lock() {
                offline.remove(device);
            }
            self.runner_routes
                .lock()
                .map_err(|_| NetError::Storage("runner_routes poisoned".into()))?
                .insert(device.clone(), conn_id);
            self.runner_generations
                .lock()
                .map_err(|_| NetError::Storage("runner generations poisoned".into()))?
                .insert(device.clone(), conn_id);
        }
        let events = d.changes.iter().filter_map(|c| match c {
            Change::Event(ev) => Some(ev.clone()),
            _ => None,
        });
        let disconnects = d.actions.iter().filter_map(|a| match a {
            Action::Disconnect { device } => Some(device.clone()),
            _ => None,
        });
        Ok(HomeDispatch {
            events: events.collect(),
            disconnects: disconnects.collect(),
            replies: d.send,
            actions: d.actions,
            narrowed_sessions: Vec::new(),
        })
    }

    /// Test-only: the next runner report waits before it is committed. The first channel tells
    /// that it has arrived, the second lets it go on.
    pub fn hold_next_runner_report_for_test(
        &self,
    ) -> (tokio::sync::oneshot::Receiver<()>, tokio::sync::oneshot::Sender<()>) {
        let (arrived_tx, arrived) = tokio::sync::oneshot::channel();
        let (go_on, go_on_rx) = tokio::sync::oneshot::channel();
        *self.runner_report_gate_for_test.lock().unwrap_or_else(|e| e.into_inner()) =
            Some((arrived_tx, go_on_rx));
        (arrived, go_on)
    }

    async fn pass_runner_report_gate(&self) {
        let gate = self.runner_report_gate_for_test.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some((arrived, go_on)) = gate {
            let _ = arrived.send(());
            let _ = go_on.await;
        }
    }

    /// Test-only: holds a received Sync command before it can acquire the dispatch lock.
    #[doc(hidden)]
    pub fn hold_next_sync_command_for_test(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
        tokio::sync::oneshot::Receiver<()>,
    ) {
        let (arrived_tx, arrived) = tokio::sync::oneshot::channel();
        let (go_on, resume) = tokio::sync::oneshot::channel();
        let (finished_tx, finished) = tokio::sync::oneshot::channel();
        *self.sync_command_gate_for_test.lock().unwrap_or_else(|error| error.into_inner()) =
            Some(((arrived_tx, resume), finished_tx));
        (arrived, go_on, finished)
    }

    /// If `conn_id` is the connection its runner takes work on, forgets that together with all
    /// it reported. Another connection of the same device is not affected.
    fn unroute_locked(&self, db: &mut HomeDb, device_id: &str, conn_id: u64) {
        if let Ok(mut regs) = self.runner_caps.lock()
            && regs.get(device_id).is_some_and(|r| r.owner_conn_id == conn_id)
            && let Some(mut reg) = regs.remove(device_id)
            && let Ok(mut offline) = self.offline_runners.lock()
        {
            // What it is stays on display, what it could take on does not.
            reg.caps.free_slots = 0;
            reg.caps.can_execute = false;
            reg.caps.can_verify = false;
            offline.insert(device_id.to_owned(), reg);
        }
        let Ok(mut routes) = self.runner_routes.lock() else { return };
        if routes.get(device_id) == Some(&conn_id) {
            routes.remove(device_id);
            db.forget_runner(device_id);
        }
    }

    /// Home has welcomed a runner connection. What it reported before was said on other terms.
    fn runner_welcomed(&self, device_id: &str, conn_id: u64, negotiated: &BTreeSet<String>) {
        let Ok(mut db) = self.db.lock() else { return };
        self.unroute_locked(&mut db, device_id, conn_id);
        if let Ok(mut conns) = self.runner_conns.lock()
            && let Some(conn) = conns.iter_mut().find(|c| c.conn_id == conn_id)
        {
            conn.negotiated = Some(negotiated.clone());
        }
    }

    fn runner_generation(&self, device_id: &str) -> Result<Option<u64>> {
        let generations = self
            .runner_generations
            .lock()
            .map_err(|_| NetError::Storage("runner generations poisoned".into()))?;
        Ok(generations.get(device_id).copied())
    }

    fn check_runner_generation(&self, device_id: &str, generation: u64) -> Result<()> {
        if self.runner_generation(device_id)? != Some(generation) {
            return Err(NetError::PermissionDenied("runner connection no longer owns this role".into()));
        }
        Ok(())
    }

    /// Drops only the closing generation's connection state. A replacement retains the device's
    /// current assignments and may return receipts using their original identifiers.
    fn runner_disconnected(&self, device_id: &str, conn_id: u64) {
        let Ok(mut db) = self.db.lock() else {
            return;
        };
        let owns = self.runner_generation(device_id).is_ok_and(|winner| winner == Some(conn_id));
        self.unroute_locked(&mut db, device_id, conn_id);
        let verifying = if let Ok(mut conns) = self.runner_conns.lock()
            && let Some(at) = conns.iter().position(|c| c.conn_id == conn_id)
        {
            conns.remove(at).verifying
        } else {
            BTreeSet::new()
        };
        let mut released = false;
        if owns && let Ok(assignments) = db.list_verification_assignments() {
            for assignment in assignments {
                if assignment.assigned_verifier_device_id.as_deref() == Some(device_id)
                    && verifying.contains(&assignment.assignment_id)
                    && db.reset_verifier_assignment(&assignment.task_id).is_ok()
                {
                    released = true;
                }
            }
        }
        drop(db);
        if released {
            self.dispatch_pending_verifications();
        }
    }

    /// P1-3: Reliably enqueue `VerifyCancel` serialized with `VerifyLease` dispatch. If the runner's
    /// bounded outbound channel is full (`try_send` fails), NEVER silently drop the cancel — close
    /// the runner connection immediately via high-priority `ControlMsg::Shutdown` so the runner's
    /// disconnect handler kills all in-flight verification process groups!
    fn send_verify_cancel_reliable(&self, device_id: &str, frame: &RunnerControlFrame) {
        let Ok(txt) = serde_json::to_string(frame) else {
            return;
        };
        let _guard = self.verify_dispatch_lock.lock();
        let Ok(conns) = self.runner_conns.lock() else {
            return;
        };
        for c in conns.iter().filter(|c| c.device_id == device_id && c.negotiated.is_some()) {
            if c.tx.try_send(RunnerWsOut::Text(txt.clone())).is_err() {
                let _ = c.ctrl_tx.send(ControlMsg::Shutdown);
            }
        }
    }

    /// P1-3: Production serialized `VerifyLease` enqueue — acquires `verify_dispatch_lock`,
    /// re-checks `HomeDb` that `(task_id, assignment_id, verifier_id)` is STILL active, and only
    /// then pushes `VerifyLease` onto the verifier connection!
    fn enqueue_verify_lease_checked(&self, verifier_id: &str, frame: &RunnerControlFrame) {
        let RunnerControlFrame::VerifyLease { ref task_id, ref assignment_id, .. } = *frame else {
            return;
        };
        let _guard = self.verify_dispatch_lock.lock();
        let Ok(db) = self.db.lock() else { return };
        let still_valid = db.get_verification_assignment(task_id).ok().flatten().is_some_and(|a| {
            a.assignment_id == *assignment_id && a.assigned_verifier_device_id.as_deref() == Some(verifier_id)
        });
        if !still_valid {
            return;
        }
        let Ok(text) = serde_json::to_string(frame) else { return };
        // The verifier may have been replaced since it was chosen, by a connection that is none.
        let can_verify = self
            .runner_caps
            .lock()
            .is_ok_and(|regs| regs.get(verifier_id).is_some_and(|r| r.caps.healthy && r.caps.can_verify));
        let sent = can_verify
            && self.with_runner_conn(verifier_id, |c| {
                c.verifying.insert(assignment_id.clone());
                c.tx.try_send(RunnerWsOut::Text(text)).is_ok()
            }) == Some(true);
        // Nobody will answer it, so the next tick assigns it again.
        if !sent {
            let _ = db.reset_verifier_assignment(task_id);
        }
    }

    /// Test-only switch (R7 P1-3): pause `VerifyLease` sending right AFTER `db.assign_verifier`
    /// so tests can deterministically interleave `Cancel` before resuming production enqueue.
    pub fn set_hold_verify_leases_for_test(&self, hold: bool) {
        self.hold_verify_leases_for_test.store(hold, Ordering::SeqCst);
    }

    /// Test-only helper (R7 P1-3): returns number of `VerifyLease` frames currently held after
    /// `db.assign_verifier` and before serialized enqueue.
    pub fn held_verify_lease_count_for_test(&self) -> usize {
        self.held_verify_leases_for_test.lock().map(|v| v.len()).unwrap_or(0)
    }

    /// Test-only helper (R7 P1-3): resume production serialized enqueue for all held `VerifyLease` frames.
    pub fn flush_held_verify_leases_for_test(&self) {
        self.hold_verify_leases_for_test.store(false, Ordering::SeqCst);
        let held =
            self.held_verify_leases_for_test.lock().map(|mut v| std::mem::take(&mut *v)).unwrap_or_default();
        for (verifier_id, frame) in held {
            self.enqueue_verify_lease_checked(&verifier_id, &frame);
        }
    }

    /// Test-only helper (R7 P1-3): push a raw `RunnerControlFrame` directly to a connected Runner
    /// over its live mTLS 1.3 `/v1/runner` WebSocket so tests can inject out-of-order `VerifyCancel`
    /// before `VerifyLease` against a real `RunnerAgent`.
    pub fn send_runner_control_for_test(&self, device_id: &str, frame: &RunnerControlFrame) {
        if let Ok(txt) = serde_json::to_string(frame) {
            self.send_to_runner(device_id, RunnerWsOut::Text(txt));
        }
    }

    fn record_verify_actions(&self, actions: &[Action]) {
        let mut added = false;
        for a in actions {
            if let Action::Verify { task, rev, manifest } = a {
                let Ok(mut db) = self.db.lock() else { continue };
                let Some(t) = db.state().tasks.get(task) else {
                    continue;
                };
                let (attempt_id, epoch, executor) = t
                    .last_attempt
                    .as_ref()
                    .and_then(|aid| db.state().attempts.get(aid))
                    .map(|att| (att.id.clone(), att.epoch, att.runner.clone()))
                    .unwrap_or_else(|| (String::new(), db.state().ws().epoch, String::new()));
                // `Complete.manifest` is a content-addressed SHA-256 object digest in `HomeDb::objects`.
                let (manifest_digest, resolved_manifest) =
                    if manifest.len() == 64 && manifest.bytes().all(|b| b.is_ascii_hexdigit()) {
                        let resolved = db
                            .objects
                            .get(manifest)
                            .ok()
                            .and_then(|b| String::from_utf8(b).ok())
                            .unwrap_or_else(|| manifest.clone());
                        (manifest.to_ascii_lowercase(), resolved)
                    } else {
                        (hex(&sha256(manifest.as_bytes())), manifest.clone())
                    };
                let mut meta = db.get_m3_task_meta(task).ok().flatten().unwrap_or_else(|| M3TaskMeta {
                    task_id: task.clone(),
                    engine: "codex".into(),
                    assigned_runner: (!executor.is_empty()).then_some(executor.clone()),
                    verifier_runner: None,
                    routing_reason: t.reason.clone(),
                    artifact_manifest_json: None,
                    verification_status: "verifying".into(),
                    created_at_ms: self.wall_ms(),
                });
                meta.artifact_manifest_json = Some(resolved_manifest.clone());
                meta.verification_status = "verifying".into();
                let _ = db.put_m3_task_meta(&meta);

                let Ok(binding) = db.device_host(&executor) else { continue };
                if binding.is_some() {
                    let input = (!t.input.is_empty())
                        .then(|| db.objects.get(&t.input).ok())
                        .flatten()
                        .and_then(|body| serde_json::from_slice::<M3TaskPayload>(&body).ok());
                    if let Some(input) = input
                        && let (Some(baseline), Some(verify_cmd)) = (input.baseline_commit, input.verify_cmd)
                        && !baseline.is_empty()
                        && !verify_cmd.is_empty()
                        && !input.allowed_paths.is_empty()
                    {
                        let job = NewVerificationJob {
                            job_id: format!("node-verify:{task}:{rev}"),
                            job_kind: wovra_store::VerificationJobKind::NodeVerify,
                            graph_id: None,
                            graph_version: None,
                            node_id: None,
                            task_publish_key: None,
                            task_id: Some(task.clone()),
                            attempt_id: Some(attempt_id),
                            task_rev: Some(*rev),
                            manifest_digest: Some(manifest_digest.clone()),
                            integration_gen: None,
                            input: json!({
                                "artifact_manifest_sha256": manifest_digest,
                                "baseline_commit": baseline,
                                "template_digest": hex(&sha256(verify_cmd.as_bytes())),
                                "verify_cmd": verify_cmd,
                                "history_access": input.history_access,
                            }),
                            repo_id: self.workspace.clone(),
                            allowed_paths: input.allowed_paths,
                            upstream_devices: vec![executor],
                        };
                        if db.create_verification_job(&job, self.now()).is_ok_and(|result| result.is_ok()) {
                            added = true;
                        }
                    }
                    continue;
                }

                let assignment = VerificationAssignment {
                    task_id: task.clone(),
                    attempt_id,
                    epoch,
                    rev: *rev,
                    executor_device_id: executor,
                    assigned_verifier_device_id: None,
                    verifier_pinned: meta.verifier_runner,
                    manifest_digest,
                    manifest_json: resolved_manifest,
                    dispatched_at_ms: 0,
                    evidence_json: None,
                    assignment_id: String::new(),
                };
                if db.upsert_verification_assignment(&assignment).is_ok() {
                    added = true;
                }
            }
        }
        if added {
            self.dispatch_pending_verifications();
        }
    }

    /// Rebuilds persistent verification assignments from `HomeDb` on startup so Home restart
    /// NEVER leaves any `Verifying` task orphaned (P0-5).
    fn recover_verifying_assignments_on_start(&self) {
        let Ok(db) = self.db.lock() else { return };
        // 1. Reset any pre-restart `assigned_verifier_device_id` so live independent verifiers take over.
        if let Ok(existing) = db.list_verification_assignments() {
            for a in existing {
                let still_verifying = db
                    .state()
                    .tasks
                    .get(&a.task_id)
                    .is_some_and(|t| t.state == TaskState::Verifying && t.rev == a.rev);
                if still_verifying {
                    let _ = db.reset_verifier_assignment(&a.task_id);
                } else {
                    let _ = db.delete_verification_assignment(&a.task_id);
                }
            }
        }
        // 2. Ensure every `TaskState::Verifying` task in `HomeState` has a persisted assignment row.
        for t in db.state().tasks.values() {
            if t.state != TaskState::Verifying {
                continue;
            }
            if db.get_verification_assignment(&t.id).ok().flatten().is_some() {
                continue;
            }
            let (attempt_id, epoch, executor) = t
                .last_attempt
                .as_ref()
                .and_then(|aid| db.state().attempts.get(aid))
                .map(|att| (att.id.clone(), att.epoch, att.runner.clone()))
                .unwrap_or_else(|| (String::new(), db.state().ws().epoch, String::new()));
            let manifest_digest =
                if t.manifest.len() == 64 && t.manifest.bytes().all(|b| b.is_ascii_hexdigit()) {
                    t.manifest.to_ascii_lowercase()
                } else {
                    hex(&sha256(t.manifest.as_bytes()))
                };
            let manifest_json = db
                .objects
                .get(&t.manifest)
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
                .unwrap_or_else(|| t.manifest.clone());
            let verifier_pinned = db.get_m3_task_meta(&t.id).ok().flatten().and_then(|m| m.verifier_runner);
            let _ = db.upsert_verification_assignment(&VerificationAssignment {
                task_id: t.id.clone(),
                attempt_id,
                epoch,
                rev: t.rev,
                executor_device_id: executor,
                assigned_verifier_device_id: None,
                verifier_pinned,
                manifest_digest,
                manifest_json,
                dispatched_at_ms: 0,
                evidence_json: None,
                assignment_id: String::new(),
            });
        }
    }

    fn dispatch_pending_verifications(&self) {
        let now = self.now();
        let connected_runners = self.reachable_runners();
        if connected_runners.is_empty() {
            return;
        }
        let mut to_send: Vec<(String, RunnerControlFrame)> = Vec::new();
        {
            let Ok(db) = self.db.lock() else { return };
            let Ok(regs) = self.runner_caps.lock() else { return };
            let Ok(assignments) = db.list_verification_assignments() else {
                return;
            };
            for pv in assignments {
                if pv.assigned_verifier_device_id.is_some()
                    || !matches!(db.device_host(&pv.executor_device_id), Ok(None))
                {
                    continue;
                }
                let Some(task) = db.state().tasks.get(&pv.task_id) else {
                    let _ = db.delete_verification_assignment(&pv.task_id);
                    continue;
                };
                if task.state != TaskState::Verifying || task.rev != pv.rev {
                    let _ = db.delete_verification_assignment(&pv.task_id);
                    continue;
                }
                let session = task.session.clone();
                let candidate_ok = |dev_id: &str| -> bool {
                    if dev_id == pv.executor_device_id || !connected_runners.contains(dev_id) {
                        return false;
                    }
                    let Some(dev) = db.state().devices.get(dev_id) else {
                        return false;
                    };
                    if dev.revoked || !dev.roles.contains(&Role::Execute) || !dev.access.covers(&session) {
                        return false;
                    }
                    let Some(reg) = regs.get(dev_id) else {
                        return false;
                    };
                    let online = now.mono_ms < reg.last_hb_mono_ms.saturating_add(self.heartbeat_timeout_ms);
                    online && reg.caps.healthy && reg.caps.can_verify
                };

                let chosen = if let Some(ref pinned) = pv.verifier_pinned {
                    candidate_ok(pinned).then(|| pinned.clone())
                } else {
                    connected_runners.iter().find(|id| candidate_ok(id)).cloned()
                };

                if let Some(verifier_id) = chosen {
                    // P0-5 & P0-6: Derive authoritative frozen task verification constraints directly
                    // from Home's immutable `task.input` (`M3TaskPayload`). If it is missing, corrupt
                    // or unbounded, FAIL CLOSED — NEVER dispatch verification with empty constraints!
                    let Ok(frozen) = read_task_payload(&db, &task.id, &task.session, &task.input)
                        .and_then(M3TaskPayload::normalized)
                    else {
                        continue;
                    };
                    let assignment_id =
                        format!("va-{}", hex(&random_bytes(8).unwrap_or_else(|_| vec![0; 8])));
                    if db.assign_verifier(&pv.task_id, &verifier_id, &assignment_id, now.mono_ms).is_err() {
                        continue;
                    }
                    let expected_allowed_paths = frozen.write_paths().to_vec();
                    let expected_baseline_commit =
                        frozen.baseline_commit.or_else(|| (!task.base.is_empty()).then(|| task.base.clone()));
                    let expected_verify_cmd = frozen.verify_cmd;
                    let expected_history_access = frozen.history_access;
                    to_send.push((
                        verifier_id,
                        RunnerControlFrame::VerifyLease {
                            task_id: pv.task_id.clone(),
                            attempt_id: pv.attempt_id.clone(),
                            rev: pv.rev,
                            assignment_id,
                            session,
                            executor_device_id: pv.executor_device_id.clone(),
                            manifest_digest: pv.manifest_digest.clone(),
                            manifest_json: pv.manifest_json.clone(),
                            expected_baseline_commit,
                            expected_verify_cmd,
                            expected_allowed_paths,
                            expected_history_access,
                        },
                    ));
                }
            }
        }
        // R7 P1-3 test hook: if armed, hold outgoing `VerifyLease` frames right AFTER
        // `db.assign_verifier` (DB lock released) and BEFORE serialized `VerifyLease` enqueue so
        // tests can deterministically interleave `Cancel` without blocking Tokio threads!
        if !to_send.is_empty() && self.hold_verify_leases_for_test.load(Ordering::SeqCst) {
            if let Ok(mut held) = self.held_verify_leases_for_test.lock() {
                held.extend(to_send);
            }
            return;
        }

        // P1-3: Serialize `VerifyLease` enqueue with `VerifyCancel` under `verify_dispatch_lock`
        // AND re-check under `HomeDb` that this exact `assignment_id` is STILL active for this
        // verifier before pushing onto the connection queue!
        for (verifier_id, frame) in to_send {
            self.enqueue_verify_lease_checked(&verifier_id, &frame);
        }
    }

    fn dispatch_pending_native_jobs(&self) {
        let (queued, cancellations, pinned, toolchains) = {
            let Ok(mut db) = self.db.lock() else {
                return;
            };
            if db.state().ws().mode != HomeMode::Active {
                return;
            }
            let now = self.now();
            let cancellations = db.expire_verification_jobs(&BTreeSet::new(), now).unwrap_or_default();
            if let Ok(released) = db.verification_jobs(VerificationJobState::Released) {
                for job in released {
                    let _ = db.requeue_verification_job(&job.job_id);
                }
            }
            let queued = db.verification_jobs(VerificationJobState::Queued).unwrap_or_default();
            let pinned: BTreeMap<_, _> = db
                .list_m3_task_meta()
                .unwrap_or_default()
                .into_iter()
                .filter_map(|meta| meta.verifier_runner.map(|runner| (meta.task_id, runner)))
                .collect();
            let toolchains: BTreeMap<_, _> = if self.mac_only_verification.is_empty() {
                BTreeMap::new()
            } else {
                queued
                    .iter()
                    .filter_map(|job| {
                        let input = serde_json::from_slice::<serde_json::Value>(
                            &db.objects.get(&job.input_object).ok()?,
                        )
                        .ok()?;
                        let digest = self.mac_only_verification.get(input["verify_cmd"].as_str()?)?;
                        Some((job.job_id.clone(), digest.clone()))
                    })
                    .collect()
            };
            (queued, cancellations, pinned, toolchains)
        };
        for cancel in cancellations {
            let frame = RunnerControlFrameV2::VerificationJobCancel(VerificationJobCancel {
                schema_version: RUNNER_PROTO_SCHEMA_VERSION_V2,
                required_capabilities: vec![FEATURE_VERIFICATION_JOB_V2.to_owned()],
                assignment_id: cancel.assignment_id,
                job_gen: cancel.job_gen,
                reason: "verification lease is no longer live".into(),
            });
            if let Ok(text) = serde_json::to_string(&frame) {
                self.send_to_runner(&cancel.verifier_device_id, RunnerWsOut::Text(text));
            }
        }
        if queued.is_empty() {
            return;
        }
        let candidates = self.list_runners().unwrap_or_default();
        for job in queued {
            if job.job_kind != wovra_store::VerificationJobKind::NodeVerify {
                continue;
            }
            let fixed = job.task_id.as_ref().and_then(|task| pinned.get(task));
            for candidate in &candidates {
                if candidate.online
                    && candidate.can_verify
                    && fixed.is_none_or(|id| id == &candidate.device_id)
                    && self
                        .dispatch_verification_job(
                            &job.job_id,
                            &candidate.device_id,
                            candidate.free_slots.max(1),
                            toolchains.get(&job.job_id).cloned(),
                        )
                        .is_ok()
                {
                    break;
                }
            }
        }
    }

    fn online_verifiers(&self) -> Vec<OnlineVerifier> {
        let now = self.now().mono_ms;
        let Ok(registrations) = self.runner_caps.lock() else { return Vec::new() };
        registrations
            .iter()
            .filter(|(_, reg)| {
                now < reg.last_hb_mono_ms.saturating_add(self.heartbeat_timeout_ms) && reg.caps.healthy
            })
            .map(|(device, reg)| OnlineVerifier {
                device_id: device.clone(),
                is_mac: reg.caps.os == "macos",
                can_verify: reg.caps.can_verify,
                toolchain_ok: reg.caps.verified_platform,
            })
            .collect()
    }

    /// Dispatches an existing durable job to a currently registered Runner. The caller is a
    /// trusted Home scheduler and supplies the frozen Mac toolchain, when one is required.
    pub fn dispatch_verification_job(
        &self,
        job_id: &str,
        device: &str,
        runner_slots: u32,
        mac_toolchain_digest: Option<String>,
    ) -> Result<()> {
        let mut db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
        let ready = self.with_runner_conn(device, |conn| {
            conn.negotiated.as_ref().is_some_and(|features| features.contains(FEATURE_VERIFICATION_JOB_V2))
        }) == Some(true);
        if !ready {
            return Err(NetError::PermissionDenied(
                "Runner has no negotiated v2 verification connection".into(),
            ));
        }
        let now = self.now();
        let lease = db
            .dispatch_verification_job(
                &DispatchRequest {
                    job_id: job_id.to_owned(),
                    verifier_device_id: device.to_owned(),
                    ttl_ms: self.verification_timeout_ms,
                    runner_slots,
                    online: self.online_verifiers(),
                    mac_toolchain_digest,
                },
                now,
            )?
            .map_err(|refusal| NetError::PermissionDenied(format!("{refusal:?}")))?;
        let id = lease.identity.assignment_id.clone();
        let result = (|| {
            let view = db
                .verification_assignment_view(&id)?
                .ok_or_else(|| NetError::NotFound("assigned job is unavailable".into()))?;
            let input: serde_json::Value = serde_json::from_slice(&db.objects.get(&view.input_object)?)?;
            let manifest = view
                .identity
                .manifest_digest
                .as_deref()
                .map(|digest| {
                    db.objects.get(digest).map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                })
                .transpose()?;
            let trust = match lease.trust {
                wovra_store::VerificationTrust::IndependentVerified => {
                    VerificationTrustLevel::IndependentVerified
                }
                wovra_store::VerificationTrust::SelfVerifiedSingleHost => {
                    VerificationTrustLevel::SelfVerifiedSingleHost
                }
            };
            let frame = VerificationJobLease {
                schema_version: RUNNER_PROTO_SCHEMA_VERSION_V2,
                required_capabilities: vec![FEATURE_VERIFICATION_JOB_V2.to_owned()],
                job: wire_job_identity(&view.identity),
                session: view.session,
                ttl_ms: lease.expires_at_mono.saturating_sub(now.mono_ms),
                write_policy: WritePolicySpec::ReadOnlySnapshot { allowed_read_paths: view.allowed_paths },
                input_trust: trust,
            };
            let mut payload =
                serde_json::to_value(RunnerControlFrameV2::VerificationJobLease(Box::new(frame)))?;
            payload["verifier_host_id"] = json!(view.verifier_host_id);
            payload["binding_generation"] = json!(view.binding_generation);
            payload["upstream_host_ids"] = json!(view.upstream_host_ids);
            payload["upstream_execution_nonces"] = json!(view.upstream_execution_nonces);
            payload["verifier_workdir_nonce"] = json!(view.workdir_nonce);
            payload["executor_device_id"] = json!(view.first_upstream_device.unwrap_or_default());
            payload["manifest_json"] = json!(manifest);
            payload["expected_baseline_commit"] = input["baseline_commit"].clone();
            payload["expected_verify_cmd"] = input["verify_cmd"].clone();
            payload["template_digest"] = input["template_digest"].clone();
            payload["result_tree_sha"] = input["tree_sha"].clone();
            payload["expected_history_access"] = input["history_access"].clone();
            if let Some(grant) = view.self_verify_grant {
                payload["self_verify_grant"] = grant;
            }
            let text = serde_json::to_string(&payload)?;
            if self.with_runner_conn(device, |conn| conn.tx.try_send(RunnerWsOut::Text(text)).is_ok())
                == Some(true)
            {
                Ok(())
            } else {
                Err(NetError::Network("verifier connection could not accept the job".into()))
            }
        })();
        if result.is_err() {
            db.release_verification_job(
                &id,
                lease.identity.job_gen,
                device,
                ReleaseEvidence::NeverStarted,
                now,
            )?;
        }
        result
    }

    fn record_runner_execution_nonce(
        &self,
        identity: &Identity,
        origin: &RunnerOrigin<'_>,
        attempt_id: &str,
        nonce: &str,
    ) -> Result<()> {
        if !(16..=128).contains(&nonce.len())
            || !nonce.bytes().all(|ch| ch.is_ascii_alphanumeric() || ch == b'-' || ch == b'_')
        {
            return Err(NetError::Invalid("malformed execution directory nonce".into()));
        }
        let mut db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
        self.check_runner_generation(&identity.device, origin.conn_id)?;
        let now = self.now();
        let attempt = db
            .state()
            .attempts
            .get(attempt_id)
            .filter(|attempt| {
                attempt.runner == identity.device
                    && attempt.phase == wovra_core::home::Phase::Started
                    && attempt.epoch == db.state().ws().epoch
                    && now.mono_ms < attempt.expires_at
                    && db.state().tasks.get(&attempt.task).is_some_and(|task| {
                        task.active_attempt.as_deref() == Some(attempt_id)
                            && !task.cancel_requested
                            && !task.pause_requested
                    })
            })
            .ok_or_else(|| {
                NetError::PermissionDenied("execution directory belongs to no live attempt".into())
            })?;
        if db.device_host(&attempt.runner)?.is_none() {
            return Err(NetError::PermissionDenied(
                "execution directory needs a Home-issued host binding".into(),
            ));
        }
        db.record_execution_nonce(attempt_id, nonce, now)?;
        Ok(())
    }

    fn handle_verification_job_claim(
        &self,
        identity: &Identity,
        origin: &RunnerOrigin<'_>,
        claim: VerificationJobClaim,
    ) -> Result<()> {
        let mut db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
        self.check_runner_generation(&identity.device, origin.conn_id)?;
        let view = db
            .verification_assignment_view(&claim.assignment_id)?
            .ok_or_else(|| NetError::PermissionDenied("unknown verification assignment".into()))?;
        let grant_id = view.self_verify_grant.as_ref().and_then(|grant| grant["grant_id"].as_str());
        let bound = wire_job_kind(view.identity.job_kind) == claim.job_kind
            && view.identity.verifier_device_id == identity.device
            && claim.verifier_device_id == identity.device
            && view.identity.policy_generation == claim.policy_generation
            && view.binding_generation == claim.binding_generation
            && view.verifier_host_id == claim.verifier_host_id
            && view.upstream_execution_nonces == claim.upstream_execution_nonces
            && grant_id == claim.grant_id.as_deref();
        let (approved, reason) = if bound {
            match db.claim_verification_job(
                &view.identity,
                &identity.device,
                &VerifierFacts {
                    workdir_nonce: claim.verifier_workdir_nonce.clone(),
                    toolchain_digest: claim.trusted_toolchain_digest.clone(),
                    online: self.online_verifiers(),
                },
                self.now(),
            )? {
                Ok(_) => (true, String::new()),
                Err(refusal) => (false, format!("{refusal:?}")),
            }
        } else {
            (false, "claim differs from the Home assignment".into())
        };
        let mut reply = serde_json::to_value(VerificationJobClaimAck {
            assignment_id: claim.assignment_id,
            job_kind: claim.job_kind,
            verifier_device_id: claim.verifier_device_id,
            verifier_host_id: claim.verifier_host_id,
            binding_generation: claim.binding_generation,
            policy_generation: claim.policy_generation,
            trusted_toolchain_digest: claim.trusted_toolchain_digest,
            upstream_execution_nonces: claim.upstream_execution_nonces,
            verifier_workdir_nonce: claim.verifier_workdir_nonce,
            grant_id: claim.grant_id,
            approved,
            reason,
        })?;
        reply["type"] = json!("verification_job_claim_ack");
        origin.reply(&reply);
        Ok(())
    }

    fn handle_v2_verification(
        &self,
        identity: &Identity,
        origin: &RunnerOrigin<'_>,
        frame: RunnerControlFrameV2,
    ) -> Result<()> {
        let mut db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
        let stored_identity = |db: &HomeDb, wire: &VerificationJobIdentity| {
            db.verification_assignment_identity(&wire.assignment_id)?
                .filter(|stored| {
                    wire_job_identity(stored) == *wire && stored.verifier_device_id == identity.device
                })
                .ok_or_else(|| {
                    NetError::PermissionDenied("this Home has issued no such verification job".into())
                })
        };
        let now = self.now();
        match frame {
            RunnerControlFrameV2::VerificationJobRenew(renew) => {
                self.check_runner_generation(&identity.device, origin.conn_id)?;
                let id = stored_identity(&db, &renew.job)?;
                match db.renew_verification_job(&id, &identity.device, self.verification_timeout_ms, now)? {
                    JobRenewOutcome::Renewed { .. } => {}
                    JobRenewOutcome::AssignmentStale { cancel: Some(cancel) } => {
                        origin.reply(&RunnerControlFrameV2::VerificationJobCancel(VerificationJobCancel {
                            schema_version: RUNNER_PROTO_SCHEMA_VERSION_V2,
                            required_capabilities: vec![FEATURE_VERIFICATION_JOB_V2.to_owned()],
                            assignment_id: cancel.assignment_id,
                            job_gen: cancel.job_gen,
                            reason: "assignment expired".into(),
                        }));
                    }
                    JobRenewOutcome::AssignmentStale { cancel: None } => {}
                    JobRenewOutcome::InvalidRequest(reason) => {
                        return Err(NetError::PermissionDenied(format!("{reason:?}")));
                    }
                }
            }
            RunnerControlFrameV2::VerificationJobRelease(release) => {
                if release.job.verifier_device_id != identity.device {
                    return Err(NetError::PermissionDenied(
                        "verification release belongs to another device".into(),
                    ));
                }
                let evidence = match release.reason {
                    VerificationJobReleaseReason::NeverStarted => ReleaseEvidence::NeverStarted,
                    VerificationJobReleaseReason::Stopped => ReleaseEvidence::Stopped,
                    VerificationJobReleaseReason::Indeterminate => ReleaseEvidence::Indeterminate,
                };
                let owns_live_connection = self.runner_generation(&identity.device)? == Some(origin.conn_id);
                if let ReleaseOutcome::Refused(reason) = db.release_verification_job_for_connection(
                    &release.job.assignment_id,
                    release.job.job_gen,
                    &identity.device,
                    evidence,
                    owns_live_connection,
                    now,
                )? {
                    return Err(NetError::PermissionDenied(format!("{reason:?}")));
                }
            }
            RunnerControlFrameV2::VerificationJobReport(report) => {
                let id = stored_identity(&db, &report.job)?;
                if db.verification_receipt_trust(&id.assignment_id)?.is_none() {
                    self.check_runner_generation(&identity.device, origin.conn_id)?;
                }
                let proof = report
                    .proof
                    .ok_or_else(|| NetError::Invalid("verification result proof is required".into()))?;
                if proof.result["passed"] != json!(report.passed)
                    || proof.result["exit_code"] != json!(report.exit_code)
                    || proof.result["log_object_sha256"] != json!(report.log_object)
                {
                    return Err(NetError::Invalid("verification report and complete result disagree".into()));
                }
                let result = db.report_verification_job(
                    &id,
                    &identity.device,
                    &JobReport {
                        result: proof.result,
                        result_digest: report.result_digest.clone(),
                        exit_evidence: if proof.stopped {
                            ReleaseEvidence::Stopped
                        } else {
                            ReleaseEvidence::Indeterminate
                        },
                        facts: VerifierFacts {
                            workdir_nonce: proof.verifier_workdir_nonce,
                            toolchain_digest: proof.trusted_toolchain_digest,
                            online: self.online_verifiers(),
                        },
                    },
                    now,
                )?;
                drop(db);
                let (accepted, message) = match result {
                    Ok(ack) => {
                        if let Some(decision) = ack.decision {
                            let events: Vec<_> = decision
                                .changes
                                .into_iter()
                                .filter_map(|change| match change {
                                    Change::Event(event) => Some(event),
                                    _ => None,
                                })
                                .collect();
                            self.broadcast_events(&events);
                            for (target, body) in decision.send {
                                self.deliver(&target, body);
                            }
                        }
                        (true, String::new())
                    }
                    Err(reason) => (false, format!("{reason:?}")),
                };
                origin.reply(&RunnerControlFrameV2::VerificationJobReportAck(VerificationJobReportAck {
                    schema_version: RUNNER_PROTO_SCHEMA_VERSION_V2,
                    required_capabilities: vec![FEATURE_VERIFICATION_JOB_V2.to_owned()],
                    assignment_id: id.assignment_id,
                    job_gen: id.job_gen,
                    result_digest: report.result_digest,
                    accepted,
                    message,
                }));
            }
            _ => return Err(NetError::Invalid("expected a Runner-originated verification frame".into())),
        }
        Ok(())
    }

    fn handle_runner_control_frame(
        &self,
        identity: &Identity,
        origin: &RunnerOrigin<'_>,
        frame: RunnerControlFrame,
    ) -> Result<()> {
        match frame {
            RunnerControlFrame::RegisterCapabilities(caps) => {
                let mut dispatch = self.commit_runner_report(
                    identity,
                    origin.conn_id,
                    origin.negotiated,
                    RunnerReport::Registration(caps),
                )?;
                for (target, body) in std::mem::take(&mut dispatch.replies) {
                    if target != identity.device || matches!(body, Body::Lease(_)) {
                        self.deliver(&target, body);
                    } else if let Ok(bytes) = self.encode_body(body) {
                        let _ = origin.tx.try_send(RunnerWsOut::Binary(bytes));
                    }
                }
                self.apply_post_dispatch(dispatch);
                self.dispatch_pending_verifications();
                Ok(())
            }
            RunnerControlFrame::VerifyReport {
                task_id,
                attempt_id,
                rev,
                assignment_id,
                manifest_digest,
                result_commit_or_patch,
                passed,
                exit_code,
                log_object,
                summary,
            } => {
                // P0-5 & P1-4: Single-transaction atomic commit (`Verified` + `m3_verify_receipt` +
                // `m3_task_meta` + delete assignment) strictly bound to `assignment_id`, with
                // idempotent ACK on lost-ACK retries!
                let params = CommitVerificationParams {
                    task_id: task_id.clone(),
                    attempt_id: attempt_id.clone(),
                    rev,
                    assignment_id: assignment_id.clone(),
                    verifier_device_id: identity.device.clone(),
                    manifest_digest,
                    result_commit_or_patch,
                    passed,
                    exit_code,
                    log_object,
                    summary,
                };
                let outcome = {
                    let mut db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
                    let now = self.now();
                    db.commit_verification_tx(&params, now)?
                };
                match outcome {
                    Ok(CommitVerificationOutcome::AlreadyCommitted) => {
                        origin.reply(&RunnerControlFrame::VerifyReportAck {
                            task_id,
                            attempt_id,
                            assignment_id,
                            accepted: true,
                            message: "verification already committed (idempotent)".into(),
                        });
                        Ok(())
                    }
                    Ok(CommitVerificationOutcome::Committed(d)) => {
                        let events: Vec<v1::Event> = d
                            .changes
                            .iter()
                            .filter_map(|c| match c {
                                Change::Event(ev) => Some(ev.clone()),
                                _ => None,
                            })
                            .collect();
                        let disconnects: Vec<String> = d
                            .actions
                            .iter()
                            .filter_map(|a| match a {
                                Action::Disconnect { device } => Some(device.clone()),
                                _ => None,
                            })
                            .collect();
                        self.apply_post_dispatch(HomeDispatch {
                            replies: d.send,
                            events,
                            actions: d.actions,
                            disconnects,
                            narrowed_sessions: Vec::new(),
                        });
                        origin.reply(&RunnerControlFrame::VerifyReportAck {
                            task_id,
                            attempt_id,
                            assignment_id,
                            accepted: true,
                            message: "verification committed".into(),
                        });
                        Ok(())
                    }
                    Err((code, cur_rev, msg)) => {
                        origin.reply(&RunnerControlFrame::VerifyReportAck {
                            task_id,
                            attempt_id,
                            assignment_id,
                            accepted: false,
                            message: msg.clone(),
                        });
                        match code {
                            ErrorCode::PermissionDenied => Err(NetError::PermissionDenied(msg)),
                            ErrorCode::VersionConflict => {
                                Err(NetError::VersionConflict { current_rev: cur_rev, message: msg })
                            }
                            _ => Err(NetError::Invalid(msg)),
                        }
                    }
                }
            }
            RunnerControlFrame::VerifyRelease { task_id, attempt_id, rev, assignment_id, reason: _ } => {
                // P1-4 & P1-8: Verifier hit a transient infrastructure/transfer error (NOT a test failure!).
                // Release assignment ONLY if exact `(assigned_verifier, attempt_id, rev, assignment_id)`
                // matches the currently active assignment — stale late releases NEVER reset a newer assignment!
                let released = {
                    let db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
                    self.check_runner_generation(&identity.device, origin.conn_id)?;
                    if !assignment_id.is_empty()
                        && let Some(assign) = db.get_verification_assignment(&task_id)?
                        && assign.assigned_verifier_device_id.as_deref() == Some(identity.device.as_str())
                        && assign.attempt_id == attempt_id
                        && assign.rev == rev
                        && assign.assignment_id == assignment_id
                    {
                        db.reset_verifier_assignment(&task_id)?;
                        true
                    } else {
                        false
                    }
                };
                if released {
                    // Only immediately dispatch if another verifier exists; otherwise next Home tick retries.
                    let other_online = self.reachable_runners().iter().any(|d| *d != identity.device);
                    if other_online {
                        self.dispatch_pending_verifications();
                    }
                }
                Ok(())
            }
            RunnerControlFrame::VerifyRenew { task_id, attempt_id, rev, assignment_id } => {
                // P1-2, P1-3, P1-5 & R8 P1: Renew active verification lease ONLY when task is still
                // `Verifying` and `(task_id, attempt_id, rev, verifier_device_id, assignment_id)`
                // all match. Push targeted `VerifyCancel` ONLY on `AssignmentStale` (with non-empty
                // `assignment_id`); `InvalidRequest` (empty `assignment_id` or bad `rev` against a
                // live matching assignment) rejects the frame WITHOUT cancelling live work!
                let outcome = {
                    let now = self.now();
                    let db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
                    if self.runner_generation(&identity.device)? == Some(origin.conn_id) {
                        db.renew_verifier_assignment(
                            &task_id,
                            &attempt_id,
                            rev,
                            &identity.device,
                            &assignment_id,
                            now.mono_ms,
                        )?
                    } else if assignment_id.is_empty()
                        || db.get_verification_assignment(&task_id)?.is_some_and(|assignment| {
                            assignment.assignment_id == assignment_id
                                && assignment.assigned_verifier_device_id.as_deref()
                                    == Some(identity.device.as_str())
                        })
                    {
                        // A non-owner may observe that its old assignment is gone but may never
                        // extend a live assignment or ask Home to cancel one.
                        VerifyRenewOutcome::InvalidRequest
                    } else {
                        VerifyRenewOutcome::AssignmentStale
                    }
                };
                if outcome == VerifyRenewOutcome::AssignmentStale && !assignment_id.is_empty() {
                    let cancel = RunnerControlFrame::VerifyCancel {
                        task_id,
                        attempt_id,
                        assignment_id,
                        reason: "VerifyRenew rejected: assignment expired, superseded, or task no longer Verifying".into(),
                    };
                    // The verifier must not miss it. If it cannot be told, losing the connection
                    // makes it stop as well.
                    let text = serde_json::to_string(&cancel)?;
                    if origin.tx.try_send(RunnerWsOut::Text(text)).is_err() {
                        let _ = origin.ctrl_tx.send(ControlMsg::Shutdown);
                    }
                }
                Ok(())
            }
            RunnerControlFrame::VerifyLease { .. }
            | RunnerControlFrame::VerifyReportAck { .. }
            | RunnerControlFrame::VerifyCancel { .. } => Err(NetError::Invalid(
                "VerifyLease/VerifyReportAck/VerifyCancel are Home->Runner messages only".into(),
            )),
        }
    }

    fn process_home_message(&self, from: &Identity, body: Body) -> Result<HomeDispatch> {
        self.process_home_message_from(from, body, MessageOrigin::Operator)
    }

    fn check_sync_generation(&self, device: &str, generation: u64) -> Result<()> {
        let conns = self.conns.lock().map_err(|_| NetError::Storage("sync connections poisoned".into()))?;
        if conns.iter().any(|conn| conn.device_id == device && conn.conn_id == generation) {
            Ok(())
        } else {
            Err(NetError::PermissionDenied("this Sync connection was replaced".into()))
        }
    }

    // Called with the database locked. Connection takeover uses the same lock.
    fn check_message_origin(
        &self,
        db: &HomeDb,
        from: &Identity,
        body: &Body,
        origin: MessageOrigin,
    ) -> Result<()> {
        match origin {
            MessageOrigin::Sync(generation) => {
                self.check_sync_generation(&from.device, generation)?;
                if runner_only(body) {
                    return Err(NetError::PermissionDenied("runners report on /v1/runner".into()));
                }
            }
            MessageOrigin::Runner(generation) => {
                let historical_stop = matches!(body, Body::AttemptReport(report)
                    if report.r#ref.as_ref().and_then(|lease| db.state().attempts.get(&lease.attempt))
                        .is_some_and(|attempt| attempt.phase == wovra_core::home::Phase::Closed));
                if matches!(body, Body::Renew(_) | Body::EffectRequestV2(_))
                    || !matches!(body, Body::Hello(_) | Body::Query(_))
                        && !historical_stop
                        && self.runner_generation(&from.device)?.is_some()
                {
                    self.check_runner_generation(&from.device, generation)?;
                }
            }
            MessageOrigin::Operator if runner_only(body) => {
                return Err(NetError::PermissionDenied("runners report on /v1/runner".into()));
            }
            MessageOrigin::Operator => {}
        }
        Ok(())
    }

    fn process_home_message_from(
        &self,
        from: &Identity,
        body: Body,
        origin: MessageOrigin,
    ) -> Result<HomeDispatch> {
        if let Body::Command(ref frame) = body
            && matches!(thaw_command(&frame.payload), Ok(Kind::ConfirmIsolation(_)))
        {
            return Ok(HomeDispatch {
                replies: vec![(
                    from.device.clone(),
                    Body::Error(v1::Error {
                        code: ErrorCode::Unsupported as i32,
                        ref_id: frame.command_id.clone(),
                        message: LEGACY_RESTORE_DISABLED.into(),
                        ..Default::default()
                    }),
                )],
                events: Vec::new(),
                actions: Vec::new(),
                disconnects: Vec::new(),
                narrowed_sessions: Vec::new(),
            });
        }

        // P0-1 (R6): BEFORE reading dynamic policy files or running `git rev-parse` on an explicit
        // baseline branch, check `HomeDb` for an existing idempotent receipt (and device auth)!
        // If `(device, command_id)` already has a receipt, delegate straight to `db.handle` so
        // lost-ACK retries return the original `Accepted` (or `ID_REUSED` on mismatched digest)
        // even if `.wovra/verify.json` was later corrupted or the baseline branch was deleted!
        let maybe_plain_submit = if let Body::Command(ref frame) = body
            && let Ok(Kind::Submit(ref s)) = thaw_command(&frame.payload)
            && s.input.is_empty()
            && !s.text.is_empty()
        {
            let should_enrich = {
                let mut db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
                self.check_message_origin(&db, from, &body, origin)?;
                let (may_enrich, reply) = db.preflight_submit(from, frame, &s.session)?;
                if let Some(reply) = reply {
                    return Ok(HomeDispatch::with_replies(reply.send));
                }
                if may_enrich && self.is_draining_for_update() {
                    return Ok(HomeDispatch {
                        replies: vec![(
                            from.device.clone(),
                            Body::Error(v1::Error {
                                code: ErrorCode::InvalidMessage as i32,
                                ref_id: frame.command_id.clone(),
                                message: "ERR_DAEMON_DRAINING_FOR_UPDATE: Home is paused for pending update installation".into(),
                                ..Default::default()
                            }),
                        )],
                        events: Vec::new(),
                        actions: Vec::new(),
                        disconnects: Vec::new(),
                        narrowed_sessions: Vec::new(),
                    });
                }
                may_enrich
            };
            if should_enrich {
                // Refused like an unusable policy file: nothing is stored, so the same command
                // goes through once the project names the paths its tasks may change.
                let live_policy_res = self.project_defaults.load_live_policy_snapshot().and_then(|policy| {
                    validate_edit_paths(&policy.allowed_paths).map_err(name_paths_hint)?;
                    Ok(policy)
                });
                let frozen_base_res = self
                    .resolve_immutable_baseline((!s.base.is_empty()).then_some(s.base.as_str()))
                    .map_err(|e| e.to_string());
                match (live_policy_res, frozen_base_res) {
                    (Ok(live_policy), Ok(frozen_base)) => Some((
                        frame.command_id.clone(),
                        sha256(&frame.payload),
                        s.clone(),
                        frozen_base,
                        live_policy,
                    )),
                    (Err(err_msg), _) | (_, Err(err_msg)) => {
                        // Re-check under DB lock in case a concurrent duplicate commit just wrote
                        // the receipt before returning policy/baseline error!
                        let mut db =
                            self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
                        self.check_message_origin(&db, from, &body, origin)?;
                        let (_, reply) = db.preflight_submit(from, frame, &s.session)?;
                        if let Some(reply) = reply {
                            return Ok(HomeDispatch::with_replies(reply.send));
                        } else {
                            return Ok(HomeDispatch {
                                replies: vec![(
                                    from.device.clone(),
                                    Body::Error(v1::Error {
                                        code: ErrorCode::InvalidMessage as i32,
                                        ref_id: frame.command_id.clone(),
                                        message: err_msg.to_string(),
                                        ..Default::default()
                                    }),
                                )],
                                events: Vec::new(),
                                actions: Vec::new(),
                                disconnects: Vec::new(),
                                narrowed_sessions: Vec::new(),
                            });
                        }
                    }
                }
            } else {
                None
            }
        } else {
            None
        };

        // Acquire DB lock BEFORE reading clock so expiration/decision ordering is strictly serialized.
        let (d, before_access, known_sessions, policy_gen_after, cancelled_verifications) = {
            let mut db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
            self.check_message_origin(&db, from, &body, origin)?;
            if let Body::Command(frame) = &body
                && let Ok(Kind::DecideV2(decision)) = thaw_command(&frame.payload)
            {
                let reply = db.decide_external_effect_tx(from, frame, &decision, self.now())?;
                let mut replies = Vec::new();
                if matches!(&reply, Body::Accepted(accepted) if !accepted.replayed)
                    && decision.verdict == Verdict::Deny as i32
                    && let Some(runner) = db.external_effect_recipient(&decision.action_id)?
                {
                    replies.push((
                        runner,
                        Body::EffectStatus(v1::EffectStatus {
                            action_id: decision.action_id,
                            state: v1::EffectState::Denied as i32,
                            receipt: String::new(),
                        }),
                    ));
                }
                replies.push((from.device.clone(), reply));
                return Ok(HomeDispatch::with_replies(replies));
            }
            if let Body::EffectRequestV2(message) = &body {
                let reply = self.request_external_effect(&mut db, from, message)?;
                return Ok(HomeDispatch::with_replies(vec![(from.device.clone(), reply)]));
            }
            let offer_effect_v2 = matches!(&body, Body::Hello(hello) if hello.features.iter().any(|feature| feature == FEATURE_EFFECT_V2));
            let draining = self.is_draining_for_update();
            db.set_dispatch_paused(draining);
            // P0-2: Re-check draining flag INSIDE the DB lock for ANY new Submit command
            // (plain WSS Submit OR pre-populated input Submit), while allowing idempotent replays
            // of already-committed receipts AND allowing Cancel/Pause/Chunk/Complete/VerifyReport!
            if draining
                && let Body::Command(ref frame) = body
                && let Ok(Kind::Submit(_)) = thaw_command(&frame.payload)
                && !db.state().receipts.contains_key(&(from.device.clone(), frame.command_id.clone()))
            {
                return Ok(HomeDispatch {
                    replies: vec![(
                        from.device.clone(),
                        Body::Error(v1::Error {
                            code: ErrorCode::InvalidMessage as i32,
                            ref_id: frame.command_id.clone(),
                            message: "ERR_DAEMON_DRAINING_FOR_UPDATE: Home is paused for pending update installation".into(),
                            ..Default::default()
                        }),
                    )],
                    events: Vec::new(),
                    actions: Vec::new(),
                    disconnects: Vec::new(),
                    narrowed_sessions: Vec::new(),
                });
            }
            // A Submit that Home does not complete itself has to bring a payload as good as one
            // Home would have frozen. Without this check it would be a way around admission. What
            // the payload asks of a runner counts, whether or not the sender listed it as a need.
            let mut checked_submit = None;
            if maybe_plain_submit.is_none()
                && let Body::Command(ref frame) = body
                && let Ok(Kind::Submit(mut s)) = thaw_command(&frame.payload)
            {
                match check_submitted_payload(&db, from, &frame.command_id, &s) {
                    Ok(None) => {}
                    Ok(Some(mandatory)) => {
                        merge_needs(&mut s.needs, &mandatory);
                        clear_new_task(&mut db, &s.task, mandatory);
                        checked_submit = Some(Input::SubmitEnriched {
                            from: from.clone(),
                            command_id: frame.command_id.clone(),
                            original_digest: sha256(&frame.payload),
                            submit: Box::new(s),
                        });
                    }
                    Err(message) => {
                        return Ok(HomeDispatch {
                            replies: vec![(
                                from.device.clone(),
                                Body::Error(v1::Error {
                                    code: ErrorCode::InvalidMessage as i32,
                                    ref_id: frame.command_id.clone(),
                                    message,
                                    ..Default::default()
                                }),
                            )],
                            events: Vec::new(),
                            actions: Vec::new(),
                            disconnects: Vec::new(),
                            narrowed_sessions: Vec::new(),
                        });
                    }
                }
            }
            let now = self.now();
            let before_access: BTreeMap<String, Access> =
                db.state().devices.iter().map(|(id, d)| (id.clone(), d.access.clone())).collect();
            let known_sessions: BTreeSet<String> = {
                let mut s = BTreeSet::new();
                s.insert("main".to_owned());
                for t in db.state().tasks.values() {
                    if !t.session.is_empty() {
                        s.insert(t.session.clone());
                    }
                }
                for f in db.state().feeds.keys() {
                    if let Ok(Feed::Session(sess)) = f.parse::<Feed>() {
                        s.insert(sess);
                    }
                }
                s
            };
            // P1-3: Capture any currently assigned verifications on `Verifying` tasks BEFORE
            // applying the message so if `Cancel` transitions a `Verifying` task out of `Verifying`,
            // we emit `RunnerControlFrame::VerifyCancel` immediately after commit!
            let active_verifications: BTreeMap<String, VerificationAssignment> = db
                .list_verification_assignments()
                .unwrap_or_default()
                .into_iter()
                .filter(|a| a.assigned_verifier_device_id.is_some())
                .map(|a| (a.task_id.clone(), a))
                .collect();

            // P0-4: For ordinary non-admin client `Submit` (`input == ""`), freeze `baseline_commit`,
            // `verify_cmd`, `engine`, `min_isolation`, AND `core_needs` BEFORE `wovra-core` dispatches!
            // Uses `Input::SubmitEnriched` so `wovra-core` enforces exact engine/isolation/model routing
            // immediately while preserving `original_digest` on the client's receipt!
            let mut d = if let Some((command_id, original_digest, mut s, frozen_base, live_policy)) =
                maybe_plain_submit
            {
                let engine = s
                    .needs
                    .iter()
                    .find_map(|n| n.strip_prefix("engine:"))
                    .map(str::to_owned)
                    .unwrap_or_else(|| live_policy.default_engine.clone());
                let required_model = s
                    .needs
                    .iter()
                    .find_map(|n| n.strip_prefix("model:"))
                    .or_else(|| {
                        s.needs.iter().find_map(|n| {
                            n.strip_prefix("engine_model:").and_then(|r| r.split_once(':')).map(|(_, m)| m)
                        })
                    })
                    .map(str::to_owned);
                let min_isolation_level = s
                    .needs
                    .iter()
                    .filter_map(|n| n.strip_prefix("isolation:"))
                    .filter_map(|lvl| match lvl {
                        "none" => Some(IsolationLevel::None),
                        "worktree" => Some(IsolationLevel::Worktree),
                        "workspace_sandbox" => Some(IsolationLevel::WorkspaceSandbox),
                        "container" => Some(IsolationLevel::Container),
                        "micro_vm" => Some(IsolationLevel::MicroVm),
                        _ => None,
                    })
                    .max()
                    .unwrap_or(live_policy.default_min_isolation);
                let frozen_verify_cmd = live_policy.verify_cmd;
                let frozen_allowed_paths = live_policy.allowed_paths;

                if let Some(ref base) = frozen_base {
                    s.base = base.clone();
                }
                // P0-1: On production Homes (`enforce_frozen_baseline_and_verify`), if either
                // `baseline_commit` or `verify_cmd` cannot be resolved, keep the session block synced
                // but explicitly hold the task in `Queued` (unmet blocker need) so ZERO Lease is EVER
                // dispatched to any Runner with an empty baseline or empty verify_cmd!
                let mut blocked_reasons: Vec<&'static str> = Vec::new();
                if self.project_defaults.enforce_frozen_baseline_and_verify {
                    if frozen_base.is_none() {
                        s.needs.push("wovra:blocked:missing_frozen_baseline".to_owned());
                        blocked_reasons.push("missing frozen baseline_commit");
                    }
                    if frozen_verify_cmd.is_none() {
                        s.needs.push("wovra:blocked:missing_frozen_verify_cmd".to_owned());
                        blocked_reasons.push("missing frozen verify_cmd (.wovra/verify.json)");
                    }
                }
                let routing_reason = if blocked_reasons.is_empty() {
                    "routed via client Submit with frozen project defaults".to_owned()
                } else {
                    format!(
                        "waiting: {} (refusing to lease without frozen baseline & verify_cmd)",
                        blocked_reasons.join(", ")
                    )
                };

                let payload = M3TaskPayload {
                    task_id: s.task.clone(),
                    session: s.session.clone(),
                    prompt: s.text.clone(),
                    engine: engine.clone(),
                    required_model,
                    baseline_commit: frozen_base,
                    min_isolation_level,
                    allowed_paths: frozen_allowed_paths,
                    verify_cmd: frozen_verify_cmd,
                    history_access: true,
                    schema_version: None,
                    required_capabilities: Vec::new(),
                    task_kind: None,
                    write_policy: None,
                    result_kind: None,
                }
                .normalized()
                .map_err(NetError::Invalid)?;
                let mandatory = payload_needs(&payload);
                merge_needs(&mut s.needs, &mandatory);
                clear_new_task(&mut db, &s.task, mandatory);
                let payload_bytes = serde_json::to_vec(&payload)?;
                s.input = hex(&sha256(&payload_bytes));
                let initial_meta = M3TaskMeta {
                    task_id: s.task.clone(),
                    engine,
                    assigned_runner: None,
                    verifier_runner: None,
                    routing_reason,
                    artifact_manifest_json: None,
                    verification_status: "pending".into(),
                    created_at_ms: now.wall_ms,
                };
                let tid = s.task.clone();
                let sess = s.session.clone();
                db.handle_submit_tx(
                    &Input::SubmitEnriched {
                        from: from.clone(),
                        command_id,
                        original_digest,
                        submit: Box::new(s),
                    },
                    Some((tid.as_str(), sess.as_str(), payload_bytes.as_slice())),
                    Some(&initial_meta),
                    now,
                )?
            } else {
                let input = checked_submit.unwrap_or(Input::Message { from: from.clone(), body });
                db.handle(&input, now)?
            };
            if offer_effect_v2 {
                for (_, reply) in &mut d.send {
                    if let Body::Welcome(welcome) = reply {
                        welcome.features.push(FEATURE_EFFECT_V2.into());
                    }
                }
            }

            let mut cancelled_verifications: Vec<(String, RunnerControlFrame)> = Vec::new();
            for c in &d.changes {
                if let Change::Task(t) = c
                    && t.state != TaskState::Verifying
                    && let Some(assign) = active_verifications.get(&t.id)
                    && let Some(ref vid) = assign.assigned_verifier_device_id
                {
                    cancelled_verifications.push((
                        vid.clone(),
                        RunnerControlFrame::VerifyCancel {
                            task_id: assign.task_id.clone(),
                            attempt_id: assign.attempt_id.clone(),
                            assignment_id: assign.assignment_id.clone(),
                            reason: format!("task left Verifying (state={:?})", t.state),
                        },
                    ));
                }
            }
            let policy_gen_after = db.state().ws().policy_generation;
            (d, before_access, known_sessions, policy_gen_after, cancelled_verifications)
        };

        // P1-3: Notify assigned verifier runners immediately (outside DB lock, serialized with
        // VerifyLease dispatch, and closing connection if outbound queue is full!) to kill & stop
        // any cancelled verification process group!
        for (verifier_id, frame) in cancelled_verifications {
            self.send_verify_cancel_reliable(&verifier_id, &frame);
        }

        let events: Vec<v1::Event> = d
            .changes
            .iter()
            .filter_map(|c| match c {
                Change::Event(ev) => Some(ev.clone()),
                _ => None,
            })
            .collect();
        let disconnects: Vec<String> = d
            .actions
            .iter()
            .filter_map(|a| match a {
                Action::Disconnect { device } => Some(device.clone()),
                _ => None,
            })
            .collect();

        // Detect sessions removed by SetSessionAccess so live WSS connections immediately receive
        // high-priority `Error(REVOKED, ref_id="session:<s>", current_rev=policy_generation)`.
        let mut narrowed_sessions: Vec<(String, Vec<String>, u64)> = Vec::new();
        for c in &d.changes {
            if let Change::Device(after) = c
                && !after.revoked
                && let Some(prev_access) = before_access.get(&after.id)
                && prev_access != &after.access
            {
                let mut candidates = known_sessions.clone();
                if let Access::Only(prev_set) = prev_access {
                    candidates.extend(prev_set.iter().cloned());
                }
                // Also include any session currently subscribed by live connections of this device.
                if let Ok(conns) = self.conns.lock() {
                    for conn in conns.iter().filter(|x| x.device_id == after.id) {
                        if let Ok(fset) = conn.feeds.read() {
                            for f in fset.iter() {
                                if let Ok(Feed::Session(sess)) = f.parse::<Feed>() {
                                    candidates.insert(sess);
                                }
                            }
                        }
                    }
                }
                let removed: Vec<String> = candidates
                    .into_iter()
                    .filter(|s| prev_access.covers(s) && !after.access.covers(s))
                    .collect();
                if !removed.is_empty() {
                    narrowed_sessions.push((after.id.clone(), removed, policy_gen_after));
                }
            }
        }

        Ok(HomeDispatch { replies: d.send, events, actions: d.actions, disconnects, narrowed_sessions })
    }

    fn send_data_to_device(&self, device_id: &str, frame: Vec<u8>) {
        let Ok(conns) = self.conns.lock() else { return };
        for c in conns.iter().filter(|c| c.device_id == device_id) {
            let _ = c.tx.try_send(WsOut::Binary(frame.clone()));
        }
    }

    fn notify_narrowed_sessions(&self, narrowed: &[(String, Vec<String>, u64)]) {
        if narrowed.is_empty() {
            return;
        }
        let Ok(conns) = self.conns.lock() else { return };
        for (dev_id, removed_sessions, policy_gen) in narrowed {
            for sess in removed_sessions {
                let feed_ref = Feed::session(sess).to_string();
                let err_body = Body::Error(v1::Error {
                    code: ErrorCode::Revoked as i32,
                    ref_id: feed_ref.clone(),
                    current_rev: *policy_gen,
                    message: format!("access to session {sess} was withdrawn"),
                    ..Default::default()
                });
                let Ok(bytes) = self.encode_body(err_body) else { continue };
                if self.hold_session_revokes_for_test.load(Ordering::SeqCst) {
                    if let Ok(mut held) = self.held_session_revokes_for_test.lock() {
                        held.push((dev_id.clone(), bytes));
                    }
                    continue;
                }
                for c in conns.iter().filter(|c| c.device_id == *dev_id) {
                    if let Ok(mut fset) = c.feeds.write() {
                        fset.remove(&feed_ref);
                    }
                    let _ = c.ctrl_tx.send(ControlMsg::RevokeSession(bytes.clone()));
                }
            }
        }
    }

    fn disconnect_devices(&self, devices: &[String]) {
        if devices.is_empty() {
            return;
        }
        let policy_gen = self.db.lock().map(|db| db.state().ws().policy_generation).unwrap_or(0);
        let Ok(conns) = self.conns.lock() else { return };
        for dev in devices {
            let revoked_body = Body::Error(v1::Error {
                code: ErrorCode::Revoked as i32,
                ref_id: String::new(),
                current_rev: policy_gen,
                message: "device access revoked".into(),
                ..Default::default()
            });
            if let Ok(bytes) = self.encode_body(revoked_body) {
                for c in conns.iter().filter(|c| c.device_id == *dev) {
                    // Unbounded control channel: guaranteed delivery even when data queue is full.
                    let _ = c.ctrl_tx.send(ControlMsg::RevokeDevice(bytes.clone()));
                }
                if let Ok(rconns) = self.runner_conns.lock() {
                    for c in rconns.iter().filter(|c| c.device_id == *dev) {
                        let _ = c.ctrl_tx.send(ControlMsg::RevokeDevice(bytes.clone()));
                    }
                }
            }
        }
    }

    fn shutdown_all_conns(&self) {
        if let Ok(conns) = self.conns.lock() {
            for c in conns.iter() {
                let _ = c.ctrl_tx.send(ControlMsg::Shutdown);
            }
        }
        if let Ok(rconns) = self.runner_conns.lock() {
            for c in rconns.iter() {
                let _ = c.ctrl_tx.send(ControlMsg::Shutdown);
            }
        }
    }

    fn broadcast_events(&self, events: &[v1::Event]) {
        if events.is_empty() {
            return;
        }
        let Ok(db) = self.db.lock() else { return };
        let Ok(conns) = self.conns.lock() else { return };
        for ev in events {
            let Ok(feed) = ev.feed.parse::<Feed>() else { continue };
            let Ok(bytes) = self.encode_body(Body::Event(ev.clone())) else { continue };
            for c in conns.iter() {
                let subscribed = c.feeds.read().ok().is_some_and(|s| s.contains(&ev.feed));
                if !subscribed {
                    continue;
                }
                let ok = db
                    .state()
                    .active_device(&Identity {
                        workspace: self.workspace.clone(),
                        device: c.device_id.clone(),
                    })
                    .is_some_and(|d| can_read(d, &feed));
                if ok {
                    let _ = c.tx.try_send(WsOut::Binary(bytes.clone()));
                }
            }
        }
    }

    fn upload_lock_for(&self, key: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut map = self.upload_locks.lock().unwrap_or_else(|e| e.into_inner());
        Arc::clone(map.entry(key.to_owned()).or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))))
    }

    fn handle_pair_begin(
        &self,
        req: PairBeginRequest,
    ) -> std::result::Result<PairBeginResponse, (u16, String)> {
        if req.workspace != self.workspace {
            return Err((403, "workspace mismatch".into()));
        }
        if req.device_name.trim().is_empty() || req.device_name.len() > 120 {
            return Err((400, "invalid device_name".into()));
        }
        let pubkey_raw = URL_SAFE_NO_PAD
            .decode(&req.client_pubkey_b64)
            .map_err(|_| (400, "invalid client_pubkey_b64".to_owned()))?;
        let pop_sig =
            URL_SAFE_NO_PAD.decode(&req.pop_sig_b64).map_err(|_| (400, "invalid pop_sig_b64".to_owned()))?;
        if pubkey_raw.len() != 32 {
            return Err((400, "client public key must be 32-byte Ed25519 key".into()));
        }

        // Verify Proof-of-Possession signature AND ensure CSR carries the exact same public key
        // BEFORE entering the DB write transaction.
        let pop_msg = pop_begin_message(&self.workspace, &req.token, self.pki.home_cert_fp(), &pubkey_raw);
        ed25519_verify(&pubkey_raw, &pop_msg, &pop_sig)
            .map_err(|_| (403, "invalid proof-of-possession signature".to_owned()))?;
        let csr_pk = csr_public_key_raw(&req.csr_pem).map_err(|_| (400, "invalid client CSR".to_owned()))?;
        if !constant_time_eq(&csr_pk, &pubkey_raw) {
            return Err((403, "CSR public key does not match client_pubkey".into()));
        }

        let pairing_nonce = hex(&random_bytes(16).map_err(|_| (500, "rng failed".to_owned()))?);
        let pairing_id =
            format!("pair-{}", hex(&random_bytes(8).map_err(|_| (500, "rng failed".to_owned()))?));
        let short_code =
            compute_short_code(&self.workspace, self.pki.home_cert_fp(), &pubkey_raw, &pairing_nonce);

        // Single atomic BEGIN IMMEDIATE SQLite transaction: verify invite is STILL unconsumed
        // and unexpired, then insert pairing_session in the same transaction (P1-4).
        let token_hash = hash_invite_token(&req.token);
        let (record, now_ms) = {
            let mut db = self.db.lock().map_err(|_| (500, "home db unavailable".to_owned()))?;
            let now_ms = self.wall_ms();
            let dev_name = req.device_name.trim().to_owned();
            let csr_pem = req.csr_pem;
            let pid = pairing_id.clone();
            let sc = short_code;
            let pk = pubkey_raw;
            let res = db
                .insert_pairing_session_if_invite_valid(&token_hash, now_ms, |invite| {
                    let record = PairingRecord {
                        pairing_id: pid.clone(),
                        invite_id: invite.invite_id,
                        device_name: dev_name,
                        client_pubkey_raw: pk,
                        csr_pem,
                        short_code: sc,
                        created_at_ms: now_ms,
                        expires_at_ms: invite.expires_at_ms,
                        outcome: PairingOutcome::Pending,
                        pickup_count: 0,
                        receipt_ack: req.receipt_ack,
                        acknowledged: false,
                        device_route_ticket: None,
                    };
                    let body = serde_json::to_string(&record)?;
                    Ok((pid, body, record))
                })
                .map_err(|e| (500, format!("failed to persist pairing session: {e}")))?;
            match res {
                Ok(rec) => (rec, now_ms),
                Err(reason) => return Err((403, reason.to_owned())),
            }
        };
        let expires_at_ms = record.expires_at_ms;
        {
            let mut pairings = self.pairings.lock().map_err(|_| (500, "pairings poisoned".to_owned()))?;
            pairings.retain(|_, p| now_ms < p.expires_at_ms + 60_000);
            pairings.insert(pairing_id.clone(), record);
        }
        Ok(PairBeginResponse { pairing_id, pairing_nonce, expires_at_ms })
    }

    fn handle_pair_ack(&self, req: PairAckRequest) -> Result<()> {
        let signature = URL_SAFE_NO_PAD
            .decode(&req.signature_b64)
            .map_err(|_| NetError::Invalid("invalid pickup ACK signature".into()))?;
        let mut db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
        let now = self.wall_ms();
        let record = db
            .update_pairing_session_tx(&req.pairing_id, |existing| {
                let Some(raw) = existing else {
                    return Ok((None, None));
                };
                let mut record: PairingRecord = serde_json::from_str(raw)?;
                let message = pop_ack_message(
                    &record.pairing_id,
                    &self.workspace,
                    self.pki.home_cert_fp(),
                    &req.short_code,
                );
                if !record.receipt_ack
                    || record.pickup_count == 0
                    || !matches!(record.outcome, PairingOutcome::Approved { .. })
                    || (!record.acknowledged && now >= record.expires_at_ms)
                    || !constant_time_eq(record.short_code.as_bytes(), req.short_code.as_bytes())
                    || ed25519_verify(&record.client_pubkey_raw, &message, &signature).is_err()
                {
                    return Ok((None, None));
                }
                record.acknowledged = true;
                record.device_route_ticket = None;
                Ok((Some(serde_json::to_string(&record)?), Some(record)))
            })?
            .ok_or_else(|| NetError::PermissionDenied("no matching credential pickup for ACK".into()))?;
        drop(db);
        self.pairings
            .lock()
            .map_err(|_| NetError::Storage("pairings poisoned".into()))?
            .insert(req.pairing_id, record);
        Ok(())
    }

    fn handle_pair_finish(
        &self,
        req: PairFinishRequest,
    ) -> std::result::Result<PairFinishResponse, (u16, String)> {
        let sig = URL_SAFE_NO_PAD
            .decode(&req.finish_sig_b64)
            .map_err(|_| (400, "invalid finish_sig_b64".to_owned()))?;

        // Run validation, expiry check, and pickup_count increment inside ONE SQLite transaction
        // so concurrent pickups and restarts are strictly consistent and persistence errors never swallow.
        let tx_out: std::result::Result<(PairFinishResponse, Option<PairingRecord>), (u16, String)> = {
            let mut db = self.db.lock().map_err(|_| (500, "home db unavailable".to_owned()))?;
            let now_ms = self.wall_ms();
            let workspace = self.workspace.clone();
            let home_fp = self.pki.home_cert_fp().to_owned();
            let mut outcome_err: Option<(u16, String)> = None;
            let res = db.update_pairing_session_tx(&req.pairing_id, |existing| {
                let Some(raw) = existing else {
                    outcome_err = Some((404, "unknown pairing_id".into()));
                    return Ok((None, None));
                };
                let mut rec: PairingRecord = serde_json::from_str(raw)?;
                let msg = pop_finish_message(&rec.pairing_id, &workspace, &home_fp, &req.short_code);
                if ed25519_verify(&rec.client_pubkey_raw, &msg, &sig).is_err() {
                    outcome_err = Some((403, "invalid finish signature".into()));
                    return Ok((None, None));
                }
                if !constant_time_eq(rec.short_code.as_bytes(), req.short_code.as_bytes()) {
                    outcome_err = Some((403, "short code mismatch".into()));
                    return Ok((None, None));
                }
                // Enforce expiration strictly for BOTH Pending AND Approved-awaiting-pickup!
                if now_ms >= rec.expires_at_ms {
                    return Ok((
                        None,
                        Some((
                            PairFinishResponse {
                                status: "expired".into(),
                                device_route_ticket: None,
                                relay: None,
                                device_id: None,
                                home_cert_pem: None,
                                client_cert_pem: None,
                                sync_addr: None,
                                home_cert_fp: None,
                                workspace: None,
                                error: Some("pairing expired".into()),
                            },
                            None,
                        )),
                    ));
                }
                match &rec.outcome {
                    PairingOutcome::Pending => Ok((
                        None,
                        Some((
                            PairFinishResponse {
                                status: "pending".into(),
                                device_route_ticket: None,
                                relay: None,
                                device_id: None,
                                home_cert_pem: None,
                                client_cert_pem: None,
                                sync_addr: None,
                                home_cert_fp: None,
                                workspace: None,
                                error: None,
                            },
                            None,
                        )),
                    )),
                    PairingOutcome::Rejected(reason) => Ok((
                        None,
                        Some((
                            PairFinishResponse {
                                status: "rejected".into(),
                                device_route_ticket: None,
                                relay: None,
                                device_id: None,
                                home_cert_pem: None,
                                client_cert_pem: None,
                                sync_addr: None,
                                home_cert_fp: None,
                                workspace: None,
                                error: Some(reason.clone()),
                            },
                            None,
                        )),
                    )),
                    PairingOutcome::Approved { device_id, client_cert_pem, home_cert_pem, sync_addr } => {
                        if rec.acknowledged || (!rec.receipt_ack && rec.pickup_count >= 2) {
                            outcome_err = Some((403, "pairing credentials already collected".into()));
                            return Ok((None, None));
                        }
                        let resp = PairFinishResponse {
                            status: "approved".into(),
                            device_route_ticket: rec.device_route_ticket.clone(),
                            relay: rec
                                .device_route_ticket
                                .as_ref()
                                .and(self.configured_relay.as_ref())
                                .map(|relay| relay.route.clone()),
                            device_id: Some(device_id.clone()),
                            home_cert_pem: Some(home_cert_pem.clone()),
                            client_cert_pem: Some(client_cert_pem.clone()),
                            sync_addr: Some(sync_addr.clone()),
                            home_cert_fp: Some(home_fp.clone()),
                            workspace: Some(workspace.clone()),
                            error: None,
                        };
                        rec.pickup_count = rec.pickup_count.saturating_add(1);
                        let next_body = serde_json::to_string(&rec)?;
                        Ok((Some(next_body), Some((resp, Some(rec)))))
                    }
                }
            });
            match (res, outcome_err) {
                (Err(e), _) => Err((500, format!("pairing persistence error: {e}"))),
                (_, Some(err)) => Err(err),
                (Ok(Some(v)), None) => Ok(v),
                (Ok(None), None) => Err((500, "unexpected empty pairing result".into())),
            }
        };
        let (resp, updated_rec) = tx_out?;
        if let Some(rec) = updated_rec
            && let Ok(mut pairings) = self.pairings.lock()
        {
            pairings.insert(rec.pairing_id.clone(), rec);
        }
        Ok(resp)
    }
}

/// Running Home network server owning both TLS 1.3 accept loops and tracking every active
/// connection task so `stop()` terminates all connections and in-flight work before returning.
pub struct HomeServer {
    runtime: Arc<HomeRuntime>,
    shutdown_tx: watch::Sender<bool>,
    pairing_task: Option<tokio::task::JoinHandle<()>>,
    sync_task: Option<tokio::task::JoinHandle<()>>,
    tick_task: Option<tokio::task::JoinHandle<()>>,
    relay_task: Option<tokio::task::JoinHandle<()>>,
    effect_task: Option<tokio::task::JoinHandle<()>>,
    conn_tasks: Arc<tokio::sync::Mutex<JoinSet<()>>>,
}

impl HomeServer {
    pub async fn start(cfg: HomeServerConfig) -> Result<Self> {
        if let Some(url) = &cfg.relay_url {
            crate::RelayRoute { relay_url: url.clone(), home_route_id: "unregistered".into() }.validate()?;
        }
        fs::create_dir_all(&cfg.home_dir)?;

        // P1-1: Perform ALL fallible setup (PKI, TLS config, TCP port binding) BEFORE acquiring
        // HomeDb writer generation, so a failed bind/startup NEVER invalidates an active Home!
        let advertise_host = cfg.advertise_host.clone().unwrap_or_else(|| {
            if cfg.bind_host == "0.0.0.0" {
                detect_lan_ipv4().unwrap_or_else(|| "127.0.0.1".to_owned())
            } else {
                cfg.bind_host.clone()
            }
        });

        let mut sans = cfg.extra_sans.clone();
        for candidate in [&cfg.bind_host, &advertise_host] {
            if candidate != "0.0.0.0" && !sans.contains(candidate) {
                sans.push(candidate.clone());
            }
        }
        if let Some(lan_ip) = detect_lan_ipv4()
            && !sans.contains(&lan_ip)
        {
            sans.push(lan_ip);
        }
        let pki = Arc::new(HomePki::load_or_create(cfg.home_dir.join("pki"), &cfg.workspace, &sans)?);
        let pairing_acceptor = TlsAcceptor::from(pki.pairing_server_config()?);

        let ports_path = cfg.home_dir.join("ports.json");
        let saved_ports: Option<PersistedPorts> =
            if cfg.persist_ports && cfg.pairing_port == 0 && cfg.sync_port == 0 {
                fs::read_to_string(&ports_path).ok().and_then(|s| serde_json::from_str(&s).ok())
            } else {
                None
            };

        let pairing_listener = match saved_ports.as_ref() {
            Some(sp) if sp.pairing_port > 0 => {
                match TcpListener::bind((cfg.bind_host.as_str(), sp.pairing_port)).await {
                    Ok(l) => l,
                    Err(_) => TcpListener::bind((cfg.bind_host.as_str(), 0)).await?,
                }
            }
            _ => TcpListener::bind((cfg.bind_host.as_str(), cfg.pairing_port)).await?,
        };
        let sync_listener = match saved_ports.as_ref() {
            Some(sp) if sp.sync_port > 0 => {
                match TcpListener::bind((cfg.bind_host.as_str(), sp.sync_port)).await {
                    Ok(l) => l,
                    Err(_) => TcpListener::bind((cfg.bind_host.as_str(), 0)).await?,
                }
            }
            _ => TcpListener::bind((cfg.bind_host.as_str(), cfg.sync_port)).await?,
        };

        let p_local = pairing_listener.local_addr()?;
        let s_local = sync_listener.local_addr()?;

        // P1-1: Now atomically acquire monotonic `run_gen`, load consistent HomeState snapshot,
        // and persist `Init`/`Restarted` inside ONE single `BEGIN IMMEDIATE` SQLite transaction!
        let ws_id = cfg.workspace.clone();
        let home_id = cfg.home_id.clone();
        let budget_total = cfg.budget_total;
        let hb_timeout_ms = cfg.heartbeat_timeout_ms.max(100);
        let lease_ttl_ms = cfg.lease_ttl_ms.max(200);
        let now = Now { mono_ms: 0, wall_ms: now_wall_ms() };
        let mut db = HomeDb::open_and_takeover(
            &cfg.home_dir,
            Durability::Full,
            move || {
                let ws = Workspace {
                    id: ws_id,
                    home_id,
                    epoch: 1 << 32,
                    mode: HomeMode::Active,
                    policy_generation: 1,
                    budget_total,
                    budget_reserved: 0,
                    budget_spent: 0,
                    next_queue_no: 1,
                    next_approval_no: 1,
                    limits: Limits { heartbeat_timeout_ms: hb_timeout_ms, lease_ttl_ms, ..Limits::default() },
                };
                let operator = Device {
                    id: LOCAL_OPERATOR_DEVICE.to_owned(),
                    user: "owner".into(),
                    roles: [Role::Read, Role::Submit, Role::Execute, Role::Approve, Role::Manage]
                        .into_iter()
                        .collect(),
                    access: Access::All,
                    revoked: false,
                };
                (ws, vec![operator])
            },
            now,
        )?;
        let (configured_relay, relay_controller) = if let Some(url) = cfg.relay_url.as_ref() {
            let (relay, controller) =
                ConfiguredHomeRelay::new(&mut db, &cfg.home_dir, url, cfg.relay_ca_pem.clone())?;
            (Some(relay), Some(controller))
        } else {
            (None, None)
        };

        if cfg.persist_ports {
            let persisted = PersistedPorts { pairing_port: p_local.port(), sync_port: s_local.port() };
            if let Ok(json_str) = serde_json::to_string(&persisted) {
                let _ = fs::write(&ports_path, json_str);
            }
        }

        // Reload any unexpired pairing sessions persisted before restart.
        let mut restored_pairings = BTreeMap::new();
        let cur_ms = now_wall_ms();
        if let Ok(rows) = db.load_pairing_sessions() {
            for (pid, body) in rows {
                if let Ok(rec) = serde_json::from_str::<PairingRecord>(&body) {
                    if cur_ms < rec.expires_at_ms + 60_000 {
                        restored_pairings.insert(pid, rec);
                    } else {
                        let _ = db.delete_pairing_session(&pid);
                    }
                }
            }
        }

        let pairing_addr = format!("{advertise_host}:{}", p_local.port());
        let sync_addr = format!("{advertise_host}:{}", s_local.port());
        let discovery = if cfg.discovery_enabled {
            DiscoveryBeacon::enabled(p_local.port(), s_local.port())?
        } else {
            DiscoveryBeacon::disabled()
        };

        let max_pairing_conc = cfg.rate_limit.max_concurrent.max(1);
        let tick_interval_ms = cfg.tick_interval_ms.max(25);
        let verification_timeout_ms = cfg.verification_timeout_ms.max(200);
        let runtime = Arc::new(HomeRuntime {
            home_dir: cfg.home_dir.clone(),
            workspace: cfg.workspace.clone(),
            execute_enabled: cfg.execute_enabled,
            network_mode: cfg.network_mode,
            heartbeat_timeout_ms: hb_timeout_ms,
            verification_timeout_ms,
            project_defaults: cfg.project_defaults.clone(),
            mac_only_verification: cfg.mac_only_verification.clone(),
            external_effect_executor: Arc::clone(&cfg.external_effect_executor),
            configured_relay,
            db: Mutex::new(db),
            pki: Arc::clone(&pki),
            pairing_addr,
            sync_addr,
            discovery,
            started_mono: Instant::now(),
            clock_offset_ms: AtomicI64::new(0),
            ws_delay_ms_for_test: AtomicU64::new(0),
            msg_seq: AtomicU64::new(1),
            conn_seq: AtomicU64::new(1),
            rate_limiter: Mutex::new(RateLimiter::new(cfg.rate_limit)),
            pairings: Mutex::new(restored_pairings),
            conns: Mutex::new(Vec::new()),
            runner_conns: Mutex::new(Vec::new()),
            runner_caps: Mutex::new(BTreeMap::new()),
            offline_runners: Mutex::new(BTreeMap::new()),
            runner_routes: Mutex::new(BTreeMap::new()),
            runner_generations: Mutex::new(BTreeMap::new()),
            upload_locks: Mutex::new(BTreeMap::new()),
            hold_session_revokes_for_test: std::sync::atomic::AtomicBool::new(false),
            held_session_revokes_for_test: Mutex::new(Vec::new()),
            object_http_unavailable_for_test: std::sync::atomic::AtomicBool::new(false),
            fail_stage_read_for_test: std::sync::atomic::AtomicBool::new(false),
            verify_dispatch_lock: Mutex::new(()),
            hold_verify_leases_for_test: std::sync::atomic::AtomicBool::new(false),
            held_verify_leases_for_test: Mutex::new(Vec::new()),
            runner_report_gate_for_test: Mutex::new(None),
            sync_command_gate_for_test: Mutex::new(None),
            draining_for_update: Arc::clone(&cfg.draining_for_update),
            workbench_rpc_handler: cfg.workbench_rpc_handler.clone(),
        });

        // Before any runner can connect: nothing persisted is handed out unchecked.
        if let Ok(mut db) = runtime.db.lock() {
            check_frozen_inputs(&mut db);
        }

        // P0-5: Recover all pending `Verifying` tasks from `HomeDb` on startup.
        runtime.recover_verifying_assignments_on_start();

        // P0-2: Persist a `0o600` local-admin mTLS identity so `wovra` CLI talks to this
        // ALREADY RUNNING Home over mTLS 1.3 instead of opening `home.db` and stealing `run_gen`!
        if let Ok(admin_id) = runtime.issue_local_operator_identity()
            && let Ok(admin_json) = serde_json::to_string_pretty(&admin_id)
        {
            let admin_path = cfg.home_dir.join("local-admin-identity.json");
            let tmp_path = cfg.home_dir.join("local-admin-identity.json.tmp");
            if fs::write(&tmp_path, admin_json).is_ok() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
                }
                let _ = fs::rename(&tmp_path, &admin_path);
            }
        }

        let rt_check = Arc::clone(&runtime);
        let business_acceptor = TlsAcceptor::from(
            pki.business_server_config(Arc::new(move |dev| rt_check.is_device_active(dev)))?,
        );

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let conn_tasks = Arc::new(tokio::sync::Mutex::new(JoinSet::<()>::new()));

        let rt_p = Arc::clone(&runtime);
        let sem_p = Arc::new(Semaphore::new(max_pairing_conc));
        let mut stop_p = shutdown_rx.clone();
        let tasks_p = Arc::clone(&conn_tasks);
        let pairing_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop_p.changed() => {
                        if *stop_p.borrow() { break; }
                    }
                    res = pairing_listener.accept() => match res {
                        Ok((tcp, peer)) => {
                            let Ok(permit) = Arc::clone(&sem_p).try_acquire_owned() else {
                                drop(tcp);
                                continue;
                            };
                            let acceptor = pairing_acceptor.clone();
                            let rt = Arc::clone(&rt_p);
                            let mut conn_stop = stop_p.clone();
                            let mut set = tasks_p.lock().await;
                            // Reap finished tasks so JoinSet stays bounded.
                            while set.try_join_next().is_some() {}
                            set.spawn(async move {
                                let _permit = permit;
                                tokio::select! {
                                    _ = conn_stop.changed() => {}
                                    _ = serve_pairing_conn(Transport::Tcp(tcp), peer, acceptor, rt) => {}
                                }
                            });
                        }
                        Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
                    }
                }
            }
        });

        let rt_s = Arc::clone(&runtime);
        let mut stop_s = shutdown_rx.clone();
        let tasks_s = Arc::clone(&conn_tasks);
        let sync_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop_s.changed() => {
                        if *stop_s.borrow() { break; }
                    }
                    res = sync_listener.accept() => match res {
                        Ok((tcp, _peer)) => {
                            let acceptor = business_acceptor.clone();
                            let rt = Arc::clone(&rt_s);
                            let conn_stop = stop_s.clone();
                            let mut set = tasks_s.lock().await;
                            while set.try_join_next().is_some() {}
                            set.spawn(async move {
                                let _ = serve_business_conn(Transport::Tcp(tcp), acceptor, rt, conn_stop).await;
                            });
                        }
                        Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
                    }
                }
            }
        });

        let rt_tick = Arc::clone(&runtime);
        let mut stop_tick = shutdown_rx;
        let tick_task = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(tick_interval_ms));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = stop_tick.changed() => {
                        if *stop_tick.borrow() { break; }
                    }
                    _ = interval.tick() => {
                        let _ = rt_tick.tick();
                    }
                }
            }
        });

        let effect_runtime = Arc::clone(&runtime);
        let mut effect_stop = shutdown_tx.subscribe();
        let executor = cfg.external_effect_executor;
        let effect_task = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(tick_interval_ms));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = effect_stop.changed() => break,
                    _ = interval.tick() => {
                        let actions = effect_runtime.db.lock().ok()
                            .and_then(|db| db.authorized_external_effects().ok())
                            .unwrap_or_default();
                        for action in actions {
                            tokio::select! {
                                _ = effect_stop.changed() => return,
                                _ = effect_runtime.execute_authorized_external(&action, &executor) => {}
                            }
                        }
                    }
                }
            }
        });

        let mut server = Self {
            runtime,
            shutdown_tx,
            pairing_task: Some(pairing_task),
            sync_task: Some(sync_task),
            tick_task: Some(tick_task),
            relay_task: None,
            effect_task: Some(effect_task),
            conn_tasks,
        };
        if let Some(controller) = relay_controller {
            server.start_configured_relay(controller)?;
        }
        Ok(server)
    }

    pub fn runtime(&self) -> Arc<HomeRuntime> {
        Arc::clone(&self.runtime)
    }

    pub fn pairing_addr(&self) -> &str {
        self.runtime.pairing_addr()
    }

    pub fn sync_addr(&self) -> &str {
        self.runtime.sync_addr()
    }

    pub fn home_cert_fp(&self) -> &str {
        self.runtime.home_cert_fp()
    }

    /// Gracefully stops accept loops, sends immediate shutdown to every live WSS/HTTP connection,
    /// and awaits ALL active connection tasks to exit completely before returning.
    pub async fn stop(mut self) {
        let _ = self.shutdown_tx.send(true);
        self.runtime.shutdown_all_conns();
        if let Some(t) = self.pairing_task.take() {
            let _ = t.await;
        }
        if let Some(t) = self.sync_task.take() {
            let _ = t.await;
        }
        if let Some(t) = self.tick_task.take() {
            let _ = t.await;
        }
        if let Some(t) = self.effect_task.take() {
            let _ = t.await;
        }
        if let Some(t) = self.relay_task.take() {
            let _ = t.await;
        }
        let mut set = self.conn_tasks.lock().await;
        let drain =
            tokio::time::timeout(Duration::from_secs(5), async { while set.join_next().await.is_some() {} })
                .await;
        if drain.is_err() {
            set.abort_all();
            while set.join_next().await.is_some() {}
        }
        if let Ok(mut conns) = self.runtime.conns.lock() {
            conns.clear();
        }
        if let Ok(mut rconns) = self.runtime.runner_conns.lock() {
            rconns.clear();
        }
    }
}

impl Drop for HomeServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        self.runtime.shutdown_all_conns();
    }
}

async fn serve_pairing_conn(
    tcp: Transport,
    peer: SocketAddr,
    acceptor: TlsAcceptor,
    rt: Arc<HomeRuntime>,
) -> Result<()> {
    let mut tls = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp))
        .await
        .map_err(|_| NetError::Network("pairing TLS timeout".into()))?
        .map_err(|e| NetError::Network(format!("pairing TLS error: {e}")))?;

    if rt.home_mode()? == HomeMode::RestoredReadOnly {
        return Err(NetError::PermissionDenied("pairing is disabled during restore".into()));
    }

    let allowed = rt.rate_limiter.lock().map(|mut rl| rl.allow(peer.ip())).unwrap_or(false);
    let head = read_request_head(&mut tls).await?;

    if !allowed {
        write_json_response_with_headers(
            &mut tls,
            429,
            "Too Many Requests",
            &[("Retry-After", "1")],
            &json!({ "error": "ERR_RATE_LIMITED: too many pairing requests" }),
        )
        .await?;
        return Ok(());
    }

    let (path, _) = head.path_and_query();
    if head.method != "POST" {
        write_json_response(
            &mut tls,
            405,
            "Method Not Allowed",
            &json!({ "error": "pairing port accepts POST only" }),
        )
        .await?;
        return Ok(());
    }

    let body = match read_body(&mut tls, &head, MAX_PAIRING_BODY_BYTES).await {
        Ok(b) => b,
        Err(e) => {
            write_json_response(&mut tls, 413, "Payload Too Large", &json!({ "error": e.to_string() }))
                .await?;
            return Ok(());
        }
    };

    match path {
        "/v1/pair/begin" => match serde_json::from_slice::<PairBeginRequest>(&body) {
            Ok(req) => match rt.handle_pair_begin(req) {
                Ok(resp) => write_json_response(&mut tls, 200, "OK", &serde_json::to_value(resp)?).await?,
                Err((status, msg)) => {
                    write_json_response(&mut tls, status, "Forbidden", &json!({ "error": msg })).await?
                }
            },
            Err(e) => {
                write_json_response(&mut tls, 400, "Bad Request", &json!({ "error": e.to_string() })).await?
            }
        },
        "/v1/pair/finish" => match serde_json::from_slice::<PairFinishRequest>(&body) {
            Ok(req) => match rt.handle_pair_finish(req) {
                Ok(resp) => {
                    if let Some(relay) = rt.configured_relay.as_ref()
                        && resp.device_route_ticket.is_some()
                        && relay.sync().await.is_err()
                    {
                        write_json_response(
                            &mut tls,
                            503,
                            "Service Unavailable",
                            &json!({"error": "relay route is synchronizing"}),
                        )
                        .await?;
                    } else {
                        write_json_response(&mut tls, 200, "OK", &serde_json::to_value(resp)?).await?;
                    }
                }
                Err((status, msg)) => {
                    write_json_response(&mut tls, status, "Forbidden", &json!({ "error": msg })).await?
                }
            },
            Err(e) => {
                write_json_response(&mut tls, 400, "Bad Request", &json!({ "error": e.to_string() })).await?
            }
        },
        "/v1/pair/ack" => match serde_json::from_slice::<PairAckRequest>(&body) {
            Ok(req) => match rt.handle_pair_ack(req) {
                Ok(()) => write_json_response(&mut tls, 200, "OK", &json!({ "acknowledged": true })).await?,
                Err(error) => {
                    write_json_response(&mut tls, 403, "Forbidden", &json!({ "error": error.to_string() }))
                        .await?
                }
            },
            Err(error) => {
                write_json_response(&mut tls, 400, "Bad Request", &json!({ "error": error.to_string() }))
                    .await?
            }
        },
        // Pairing port exposes ZERO business routes.
        _ => {
            write_json_response(&mut tls, 404, "Not Found", &json!({ "error": "not a pairing endpoint" }))
                .await?
        }
    }
    Ok(())
}

async fn serve_business_conn(
    tcp: Transport,
    acceptor: TlsAcceptor,
    rt: Arc<HomeRuntime>,
    mut stop_rx: watch::Receiver<bool>,
) -> Result<()> {
    if *stop_rx.borrow() {
        return Ok(());
    }
    let mut tls = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp))
        .await
        .map_err(|_| NetError::Network("business mTLS timeout".into()))?
        .map_err(|e| NetError::TlsUntrusted(format!("mTLS handshake failed: {e}")))?;

    // Extract caller identity strictly from the mTLS-verified client certificate.
    let identity = {
        let (_, conn) = tls.get_ref();
        let peer_certs = conn
            .peer_certificates()
            .ok_or_else(|| NetError::PermissionDenied("missing mTLS client certificate".into()))?;
        let leaf = peer_certs
            .first()
            .ok_or_else(|| NetError::PermissionDenied("empty mTLS client certificate chain".into()))?;
        extract_device_identity(leaf.as_ref())?
    };

    if identity.workspace != rt.workspace || !rt.is_device_active(&identity.device) {
        return Err(NetError::DeviceRevoked("device revoked or wrong workspace".into()));
    }

    let head = tokio::select! {
        _ = stop_rx.changed() => return Ok(()),
        res = read_request_head(&mut tls) => res?,
    };
    let (path, query) = head.path_and_query();

    if rt.home_mode()? == HomeMode::RestoredReadOnly {
        let local = identity.device == LOCAL_OPERATOR_DEVICE
            && tls.get_ref().0.peer_addr().is_some_and(|peer| peer.ip().is_loopback());
        let allowed = path == "/v1/admin/home/confirm-isolation"
            || local
                && matches!(
                    path,
                    "/v1/sync"
                        | "/v1/admin/status"
                        | "/v1/home/declaration"
                        | "/v1/admin/home/precheck-isolation"
                        | "/v1/admin/home/confirm-isolation"
                        | "/v1/admin/home/record-isolation-proof"
                        | "/v1/admin/home/reconcile-restored-state"
                        | "/v1/admin/home/activate-restored-home"
                );
        if !allowed {
            write_json_response(
                &mut tls,
                403,
                "Forbidden",
                &json!({
                    "error": "Home is awaiting local restore operations", "code": "HOME_READ_ONLY"
                }),
            )
            .await?;
            return Ok(());
        }
    }

    // P0-8: If the peer carries a Workspace-CA-signed `X-Wovra-Home-Declaration` header on WSS
    // or HTTP requests, verify it cryptographically and feed `Input::ObservedHome` (forged -> 403!).
    if let Some(hdr_b64) = head.header("x-wovra-home-declaration") {
        let decoded = URL_SAFE_NO_PAD
            .decode(hdr_b64.trim())
            .ok()
            .and_then(|b| serde_json::from_slice::<SignedHomeDeclaration>(&b).ok());
        match decoded {
            Some(decl) => {
                if let Err(e) = rt.observe_signed_home_declaration(&decl) {
                    write_json_response(
                        &mut tls,
                        403,
                        "Forbidden",
                        &json!({ "error": e.to_string(), "code": "SIGNATURE_INVALID" }),
                    )
                    .await?;
                    return Ok(());
                }
            }
            None => {
                write_json_response(
                    &mut tls,
                    400,
                    "Bad Request",
                    &json!({ "error": "malformed X-Wovra-Home-Declaration header" }),
                )
                .await?;
                return Ok(());
            }
        }
    }

    if path == "/v1/sync" && head.is_websocket_upgrade() {
        let mut prefix = head.raw_head;
        prefix.extend_from_slice(&head.leftover);
        let stream = PrefixedStream::new(prefix, tls);
        return serve_wss_sync(stream, identity, rt, stop_rx).await;
    }

    if path == "/v1/runner" && head.is_websocket_upgrade() {
        let has_execute = {
            let db = rt.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
            db.state().active_device(&identity).is_some_and(|d| d.roles.contains(&Role::Execute))
        };
        if !has_execute {
            write_json_response_with_headers(
                &mut tls,
                403,
                "Forbidden",
                &[("X-Wovra-Error-Code", "PERMISSION_DENIED")],
                &json!({ "error": "Execute role required for /v1/runner", "code": "PERMISSION_DENIED" }),
            )
            .await?;
            return Ok(());
        }
        let mut prefix = head.raw_head;
        prefix.extend_from_slice(&head.leftover);
        let stream = PrefixedStream::new(prefix, tls);
        return serve_wss_runner(stream, identity, rt, stop_rx).await;
    }

    if path == "/v1/home/declaration" && head.method == "GET" {
        match rt.issue_signed_home_declaration() {
            Ok(decl) => {
                write_json_response(&mut tls, 200, "OK", &serde_json::to_value(decl)?).await?;
            }
            Err(e) => {
                write_json_response(
                    &mut tls,
                    500,
                    "Internal Server Error",
                    &json!({ "error": e.to_string() }),
                )
                .await?;
            }
        }
        return Ok(());
    }

    if path == "/v1/home/observe" && head.method == "POST" {
        let body = read_body(&mut tls, &head, 16 * 1024).await?;
        match serde_json::from_slice::<SignedHomeDeclaration>(&body) {
            Ok(decl) => match rt.observe_signed_home_declaration(&decl) {
                Ok((mode, sealed_receipt)) => {
                    write_json_response(
                        &mut tls,
                        200,
                        "OK",
                        &json!({
                            "home_mode": home_mode_str(mode),
                            "sealed_receipt": sealed_receipt,
                        }),
                    )
                    .await?;
                }
                Err(NetError::VersionConflict { message, .. }) => {
                    write_json_response(
                        &mut tls,
                        409,
                        "Conflict",
                        &json!({ "error": message, "code": "SUCCESSOR_ALREADY_BOUND" }),
                    )
                    .await?;
                }
                Err(e) => {
                    write_json_response(
                        &mut tls,
                        403,
                        "Forbidden",
                        &json!({ "error": e.to_string(), "code": "SIGNATURE_INVALID" }),
                    )
                    .await?;
                }
            },
            Err(e) => {
                write_json_response(&mut tls, 400, "Bad Request", &json!({ "error": e.to_string() })).await?;
            }
        }
        return Ok(());
    }

    if path == "/v1/workbench/rpc" && head.method == "POST" {
        let initial_active = {
            let db = rt.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
            db.state().active_device(&identity).is_some()
        };
        if !initial_active {
            write_json_response_with_headers(
                &mut tls,
                401,
                "Unauthorized",
                &[("X-Wovra-Error-Code", "REVOKED")],
                &json!({ "error": "device is not authorised", "code": "REVOKED" }),
            )
            .await?;
            return Ok(());
        }
        let Some(handler) = rt.workbench_rpc_handler.clone() else {
            write_json_response(
                &mut tls,
                501,
                "Not Implemented",
                &json!({ "error": "workbench RPC is not enabled on this Home", "code": "UNSUPPORTED" }),
            )
            .await?;
            return Ok(());
        };
        let body = match tokio::time::timeout(
            Duration::from_secs(30),
            read_body(&mut tls, &head, MAX_WORKBENCH_RPC_BODY_BYTES),
        )
        .await
        {
            Ok(Ok(b)) => b,
            Ok(Err(e)) => {
                let status = if e.to_string().contains("exceeds limit") { 413 } else { 400 };
                let reason = if status == 413 { "Payload Too Large" } else { "Bad Request" };
                write_json_response(
                    &mut tls,
                    status,
                    reason,
                    &json!({ "error": e.to_string(), "code": "INVALID" }),
                )
                .await?;
                return Ok(());
            }
            Err(_) => {
                write_json_response(
                    &mut tls,
                    408,
                    "Request Timeout",
                    &json!({ "error": "request body read timed out", "code": "TIMEOUT" }),
                )
                .await?;
                return Ok(());
            }
        };
        // Re-verify active device, roles, and session_access AFTER reading the body so
        // revocation or scope narrowing during upload takes effect before handler dispatch.
        let ctx_opt = {
            let db = rt.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
            db.state().active_device(&identity).map(|dev| WorkbenchRpcContext {
                device_id: dev.id.clone(),
                user: dev.user.clone(),
                roles: dev.roles.clone(),
                session_access: dev.access.clone(),
                workspace: rt.workspace.clone(),
            })
        };
        let Some(ctx) = ctx_opt else {
            write_json_response_with_headers(
                &mut tls,
                401,
                "Unauthorized",
                &[("X-Wovra-Error-Code", "REVOKED")],
                &json!({ "error": "device is not authorised", "code": "REVOKED" }),
            )
            .await?;
            return Ok(());
        };
        #[derive(Deserialize)]
        struct WorkbenchRpcReq {
            method: String,
            #[serde(default)]
            params: Option<serde_json::Value>,
        }
        let req: WorkbenchRpcReq = match serde_json::from_slice::<WorkbenchRpcReq>(&body) {
            Ok(r) if !r.method.trim().is_empty() => r,
            Ok(_) => {
                write_json_response(
                    &mut tls,
                    400,
                    "Bad Request",
                    &json!({ "error": "method must not be empty", "code": "INVALID" }),
                )
                .await?;
                return Ok(());
            }
            Err(e) => {
                write_json_response(
                    &mut tls,
                    400,
                    "Bad Request",
                    &json!({ "error": format!("invalid workbench RPC JSON: {e}"), "code": "INVALID" }),
                )
                .await?;
                return Ok(());
            }
        };
        let params_val = req.params.unwrap_or_else(|| json!({}));
        let params_json = serde_json::to_string(&params_val)?;
        match handler.call(ctx, req.method, params_json).await {
            Ok(result) => {
                write_json_response(&mut tls, 200, "OK", &json!({ "result": result })).await?;
            }
            Err(NetError::DeviceRevoked(m)) => {
                write_json_response_with_headers(
                    &mut tls,
                    401,
                    "Unauthorized",
                    &[("X-Wovra-Error-Code", "REVOKED")],
                    &json!({ "error": m, "code": "REVOKED" }),
                )
                .await?;
            }
            Err(NetError::PermissionDenied(m)) => {
                write_json_response(
                    &mut tls,
                    403,
                    "Forbidden",
                    &json!({ "error": m, "code": "PERMISSION_DENIED" }),
                )
                .await?;
            }
            Err(NetError::NotFound(m)) => {
                write_json_response(
                    &mut tls,
                    404,
                    "Not Found",
                    &json!({ "error": m, "code": "NOT_FOUND" }),
                )
                .await?;
            }
            Err(NetError::VersionConflict { current_rev, message }) => {
                write_json_response(
                    &mut tls,
                    409,
                    "Conflict",
                    &json!({
                        "error": message,
                        "code": "VERSION_CONFLICT",
                        "current_rev": current_rev,
                    }),
                )
                .await?;
            }
            Err(NetError::Invalid(m)) => {
                write_json_response(
                    &mut tls,
                    400,
                    "Bad Request",
                    &json!({ "error": m, "code": "INVALID" }),
                )
                .await?;
            }
            Err(e) => {
                write_json_response(
                    &mut tls,
                    500,
                    "Internal Server Error",
                    &json!({ "error": e.to_string(), "code": "INTERNAL" }),
                )
                .await?;
            }
        }
        return Ok(());
    }

    if path == "/v1/approvals" && head.method == "GET" {
        match rt.list_approvals_for(&identity) {
            Ok(list) => {
                let policy_generation = rt.db.lock().map(|db| db.state().ws().policy_generation).unwrap_or(0);
                write_json_response(
                    &mut tls,
                    200,
                    "OK",
                    &json!({ "approvals": list, "policy_generation": policy_generation }),
                )
                .await?;
            }
            Err(NetError::DeviceRevoked(m)) => {
                write_json_response_with_headers(
                    &mut tls,
                    401,
                    "Unauthorized",
                    &[("X-Wovra-Error-Code", "REVOKED")],
                    &json!({ "error": m, "code": "REVOKED" }),
                )
                .await?;
            }
            Err(e) => {
                write_json_response(
                    &mut tls,
                    403,
                    "Forbidden",
                    &json!({ "error": e.to_string(), "code": "PERMISSION_DENIED" }),
                )
                .await?;
            }
        }
        return Ok(());
    }

    if path == "/v1/sessions" && head.method == "GET" {
        let since_gen = query.get("since_gen").and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
        let cursor = query.get("cursor").and_then(|v| v.parse::<usize>().ok()).unwrap_or(0);
        let limit = query.get("limit").and_then(|v| v.parse::<usize>().ok()).unwrap_or(1024);
        match rt.authorized_sessions_for_page(&identity, since_gen, cursor, limit) {
            Ok(reply) => {
                let mode = if reply.all_sessions { "all" } else { "only" };
                write_json_response(
                    &mut tls,
                    200,
                    "OK",
                    &json!({
                        "session_access_mode": mode,
                        "sessions": reply.sessions,
                        "all_sessions": reply.all_sessions,
                        "policy_generation": reply.policy_generation,
                        "snapshot_policy_gen": reply.snapshot_policy_gen,
                        "session_heads": reply.session_heads,
                        "session_revoked_gens": reply.session_revoked_gens,
                        "narrowed_from_all_events": reply.narrowed_from_all_events,
                        "next_cursor": reply.next_cursor,
                        "has_more": reply.has_more,
                    }),
                )
                .await?;
            }
            Err(NetError::DeviceRevoked(m)) => {
                write_json_response_with_headers(
                    &mut tls,
                    401,
                    "Unauthorized",
                    &[("X-Wovra-Error-Code", "REVOKED")],
                    &json!({ "error": m, "code": "REVOKED" }),
                )
                .await?;
            }
            Err(e) => {
                write_json_response(
                    &mut tls,
                    403,
                    "Forbidden",
                    &json!({ "error": e.to_string(), "code": "PERMISSION_DENIED" }),
                )
                .await?;
            }
        }
        return Ok(());
    }

    if head.method == "GET" && path == "/v1/runner/host-binding" {
        let binding = {
            let db = rt.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
            if !db
                .state()
                .active_device(&identity)
                .is_some_and(|device| device.roles.contains(&Role::Execute))
            {
                return Err(NetError::PermissionDenied("Execute role required for host lookup".into()));
            }
            db.device_host(&identity.device)?
        };
        if let Some(binding) = binding {
            write_json_response(&mut tls, 200, "OK", &serde_json::to_value(binding)?).await?;
        } else {
            write_json_response(
                &mut tls,
                404,
                "Not Found",
                &json!({ "error": "runner has no Home host binding" }),
            )
            .await?;
        }
        return Ok(());
    }

    if let Some(job_path) = path.strip_prefix("/v1/runner/jobs/") {
        return serve_verification_job_http(&mut tls, &head, job_path, &identity, &rt).await;
    }

    if path.starts_with("/v1/admin/") {
        return serve_admin_http(&mut tls, &head, path, &query, &identity, &rt).await;
    }

    if let Some(rest) = path.strip_prefix("/v1/objects/") {
        if let Some(digest) = rest.strip_suffix("/upload-status") {
            return serve_object_upload_status(&mut tls, &head, digest, &query, &identity, &rt).await;
        }
        return serve_object_http(&mut tls, &head, rest, &query, &identity, &rt).await;
    }

    write_json_response(&mut tls, 404, "Not Found", &json!({ "error": "unknown business route" })).await?;
    Ok(())
}

/// Prefix of the capability tag that stands for a negotiated feature.
const FEATURE_TAG: &str = "feature:";

/// Adds a tag for everything the runner's connection settled on. A runner cannot claim such a
/// tag itself.
fn with_feature_tags(negotiated: &BTreeSet<String>, mut tags: Vec<String>) -> Vec<String> {
    tags.retain(|t| !t.starts_with(FEATURE_TAG));
    tags.extend(negotiated.iter().map(|f| format!("{FEATURE_TAG}{f}")));
    tags
}

/// The capability tags a runner has to have to carry out this payload.
fn payload_needs(p: &M3TaskPayload) -> BTreeSet<String> {
    let mut needs = BTreeSet::from(["role:execute".to_owned()]);
    needs.extend(p.required_capabilities.iter().map(|c| format!("{FEATURE_TAG}{c}")));
    let engine = p.engine.trim().to_ascii_lowercase();
    if let Some(model) = &p.required_model {
        let engine = if engine.is_empty() { "codex" } else { &engine };
        needs.insert(format!("engine_model:{engine}:{model}"));
    }
    if !engine.is_empty() {
        needs.insert(format!("engine:{engine}"));
    }
    if p.min_isolation_level > IsolationLevel::None {
        needs.insert(format!("isolation:{}", p.min_isolation_level.as_str()));
    }
    needs
}

fn merge_needs(needs: &mut Vec<String>, mandatory: &BTreeSet<String>) {
    let missing: Vec<String> = mandatory.iter().filter(|n| !needs.contains(n)).cloned().collect();
    needs.extend(missing);
}

/// Lets a task be handed out in the very step that creates it. One that exists keeps what its
/// own input asks for.
fn clear_new_task(db: &mut HomeDb, task: &str, mandatory: BTreeSet<String>) {
    if !db.state().tasks.contains_key(task) {
        db.set_clearance(task, Ok(mandatory));
    }
}

/// Reads the frozen payload that belongs to a task.
fn read_task_payload(
    db: &HomeDb,
    task: &str,
    session: &str,
    input: &str,
) -> std::result::Result<M3TaskPayload, String> {
    if input.is_empty() {
        return Err("ERR_TASK_PAYLOAD_REQUIRED: the task has neither a text nor an input".into());
    }
    let digest_ok = input.len() == 64 && input.bytes().all(|b| b.is_ascii_hexdigit());
    let raw = digest_ok.then(|| db.objects.get(input).ok()).flatten();
    let raw = raw.ok_or("ERR_TASK_PAYLOAD_REQUIRED: the input of the task is not a stored object")?;
    let payload: M3TaskPayload =
        serde_json::from_slice(&raw).map_err(|e| format!("ERR_INVALID_TASK_PAYLOAD: {e}"))?;
    if payload.task_id != task || payload.session != session {
        return Err("ERR_INVALID_TASK_PAYLOAD: the input belongs to another task".into());
    }
    Ok(payload)
}

/// Checks the frozen input of every unfinished task that has not passed yet: those an earlier
/// Home, or an earlier version of this one, left behind. One that fails stays queued, says why,
/// and is never leased.
fn check_frozen_inputs(db: &mut HomeDb) {
    for t in db.uncleared_tasks() {
        let clearance = read_task_payload(db, &t.id, &t.session, &t.input)
            .and_then(M3TaskPayload::normalized)
            .map(|p| payload_needs(&p));
        db.set_clearance(&t.id, clearance);
    }
}

fn name_paths_hint(e: String) -> String {
    format!("{e}; name the paths the task may change in the request or in .wovra/m3-policy.json")
}

/// Checks the frozen payload of a new Submit from a device that may submit, and returns the
/// capability tags that follow from it. `None`: anything else, which is left to the rules of
/// Home. Those answer repeated and unauthorised commands.
fn check_submitted_payload(
    db: &HomeDb,
    from: &Identity,
    command_id: &str,
    submit: &v1::Submit,
) -> std::result::Result<Option<BTreeSet<String>>, String> {
    let state = db.state();
    let active = state.workspace.as_ref().is_some_and(|w| w.mode == v1::HomeMode::Active);
    let allowed = state
        .active_device(from)
        .is_some_and(|d| d.roles.contains(&Role::Submit) && d.access.covers(&submit.session));
    if !active || !allowed || state.receipts.contains_key(&(from.device.clone(), command_id.to_owned())) {
        return Ok(None);
    }
    let payload = read_task_payload(db, &submit.task, &submit.session, &submit.input)?;
    validate_task_payload(&payload)?;
    Ok(Some(payload_needs(&payload)))
}

/// Refuses a message that uses anything the handshake of this connection did not settle on,
/// a `Hello` included. The refusal names the command or feed it is about.
fn check_peer_features(
    negotiated: &BTreeSet<String>,
    env: &v1::Envelope,
) -> std::result::Result<(), v1::Error> {
    check_negotiated(negotiated, env).map_err(|e| {
        let ref_id = match &env.body {
            Some(Body::Command(f)) => f.command_id.clone(),
            Some(Body::Subscribe(m)) => m.feed.clone(),
            Some(Body::SnapshotRequest(m)) => m.feed.clone(),
            Some(Body::HistoryRequest(m)) => m.feed.clone(),
            _ => String::new(),
        };
        v1::Error {
            code: ErrorCode::Unsupported as i32,
            ref_id,
            message: e.to_string(),
            ..Default::default()
        }
    })
}

fn hello_first() -> v1::Error {
    v1::Error {
        code: ErrorCode::Unsupported as i32,
        message: "ERR_HANDSHAKE_REQUIRED: this connection has not been welcomed; send Hello first".into(),
        ..Default::default()
    }
}

/// What Home has granted this device in a `Welcome`. Only that ends a handshake; a `Hello`
/// that was refused changes nothing.
fn granted_features(replies: &[(String, Body)], device: &str) -> Option<BTreeSet<String>> {
    replies.iter().find_map(|(to, body)| match body {
        Body::Welcome(w) if to == device => Some(w.features.iter().cloned().collect()),
        _ => None,
    })
}

fn runner_only(body: &Body) -> bool {
    matches!(
        body,
        Body::Heartbeat(_)
            | Body::Claimed(_)
            | Body::Started(_)
            | Body::Chunk(_)
            | Body::Renew(_)
            | Body::Wait(_)
            | Body::EffectRequest(_)
            | Body::EffectRequestV2(_)
            | Body::Complete(_)
            | Body::AttemptReport(_)
            | Body::InputRead(_)
            | Body::LeadOutcomeReport(_)
    )
}

async fn serve_wss_sync(
    stream: PrefixedStream<TlsStream<Transport>>,
    identity: Identity,
    rt: Arc<HomeRuntime>,
    mut stop_rx: watch::Receiver<bool>,
) -> Result<()> {
    let ws = tokio_tungstenite::accept_async(stream)
        .await
        .map_err(|e| NetError::Network(format!("WebSocket upgrade failed: {e}")))?;
    let (mut ws_sink, mut ws_stream) = ws.split();

    let (tx, mut rx) = mpsc::channel::<WsOut>(256);
    let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<ControlMsg>();
    let feeds = Arc::new(RwLock::new(BTreeSet::<String>::new()));
    // Until a `Hello` arrives, only what every peer of this protocol version knows.
    let mut negotiated = BTreeSet::<String>::new();
    let conn_id = {
        let _db = rt.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
        let conn_id = rt.conn_seq.fetch_add(1, Ordering::Relaxed);
        let mut conns = rt.conns.lock().map_err(|_| NetError::Storage("sync connections poisoned".into()))?;
        conns.retain(|previous| {
            if previous.device_id == identity.device {
                let _ = previous.ctrl_tx.send(ControlMsg::Shutdown);
                false
            } else {
                true
            }
        });
        conns.push(ActiveConn {
            conn_id,
            device_id: identity.device.clone(),
            tx: tx.clone(),
            ctrl_tx: ctrl_tx.clone(),
            feeds: Arc::clone(&feeds),
        });
        conn_id
    };

    let writer = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                ctrl = ctrl_rx.recv() => match ctrl {
                    Some(ControlMsg::RevokeDevice(bytes)) => {
                        let _ = ws_sink.send(WsMessage::Binary(bytes.into())).await;
                        let _ = ws_sink.send(WsMessage::Close(None)).await;
                        let _ = ws_sink.close().await;
                        break;
                    }
                    Some(ControlMsg::RevokeSession(bytes)) => {
                        if ws_sink.send(WsMessage::Binary(bytes.into())).await.is_err() {
                            break;
                        }
                    }
                    Some(ControlMsg::Shutdown) | None => {
                        let _ = ws_sink.send(WsMessage::Close(None)).await;
                        let _ = ws_sink.close().await;
                        break;
                    }
                },
                frame = rx.recv() => match frame {
                    Some(WsOut::Binary(bytes)) => {
                        if ws_sink.send(WsMessage::Binary(bytes.into())).await.is_err() {
                            break;
                        }
                    }
                    Some(WsOut::Pong(payload)) => {
                        if ws_sink.send(WsMessage::Pong(payload.into())).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                }
            }
        }
    });

    loop {
        let msg_opt = tokio::select! {
            biased;
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    let _ = ctrl_tx.send(ControlMsg::Shutdown);
                    break;
                }
                continue;
            }
            item = ws_stream.next() => item,
        };
        let Some(msg_res) = msg_opt else { break };
        let msg = match msg_res {
            Ok(m) => m,
            Err(_) => break,
        };
        let delay_ms = rt.ws_delay_ms_for_test.load(Ordering::SeqCst);
        if delay_ms > 0 && matches!(msg, WsMessage::Binary(_) | WsMessage::Ping(_)) {
            tokio::select! {
                biased;
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        let _ = ctrl_tx.send(ControlMsg::Shutdown);
                        break;
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(delay_ms)) => {}
            }
        }
        let bytes = match msg {
            WsMessage::Binary(b) => b.to_vec(),
            WsMessage::Close(_) => break,
            WsMessage::Ping(p) => {
                // FIFO sync barrier: enqueued on the exact same `tx` channel AFTER all preceding
                // Subscribe / CommandFrame replies have been queued.
                let _ = tx.send(WsOut::Pong(p.to_vec())).await;
                continue;
            }
            WsMessage::Pong(_) => continue,
            _ => continue,
        };

        // Re-check live revocation on every incoming frame.
        if !rt.is_device_active(&identity.device) {
            let err_body = Body::Error(v1::Error {
                code: ErrorCode::Revoked as i32,
                ref_id: String::new(),
                message: "device is revoked".into(),
                ..Default::default()
            });
            if let Ok(frame) = rt.encode_body(err_body) {
                let _ = ctrl_tx.send(ControlMsg::RevokeDevice(frame));
            }
            break;
        }

        let env = match decode(&bytes, DEFAULT_MAX_FRAME) {
            Ok(e) => e,
            Err(e) => {
                let err_body = Body::Error(v1::Error {
                    code: ErrorCode::InvalidMessage as i32,
                    ref_id: String::new(),
                    message: e.to_string(),
                    ..Default::default()
                });
                if let Ok(frame) = rt.encode_body(err_body) {
                    let _ = tx.send(WsOut::Binary(frame)).await;
                }
                continue;
            }
        };
        if env.workspace != rt.workspace {
            let err_body = Body::Error(v1::Error {
                code: ErrorCode::Revoked as i32,
                ref_id: String::new(),
                message: "workspace mismatch".into(),
                ..Default::default()
            });
            if let Ok(frame) = rt.encode_body(err_body) {
                let _ = ctrl_tx.send(ControlMsg::RevokeDevice(frame));
            }
            break;
        }
        if env.body.as_ref().is_some_and(runner_only) {
            if let Ok(frame) = rt.encode_body(Body::Error(v1::Error {
                code: ErrorCode::PermissionDenied as i32,
                message: "runners report on /v1/runner".into(),
                ..Default::default()
            })) {
                let _ = tx.send(WsOut::Binary(frame)).await;
            }
            continue;
        }
        if let Err(refusal) = check_peer_features(&negotiated, &env) {
            if let Ok(frame) = rt.encode_body(Body::Error(refusal)) {
                let _ = tx.send(WsOut::Binary(frame)).await;
            }
            continue;
        }
        let Some(mut body) = env.body else { continue };
        // Security hardening (M3): strip unsigned `Hello.known_home` on WSS so an unverified peer
        // can NEVER seal an active Home without a Workspace-CA-signed `SignedHomeDeclaration`.
        if let Body::Hello(ref mut h) = body {
            h.known_home = None;
        }
        let command_finished = if matches!(body, Body::Command(_)) {
            let gate = rt.sync_command_gate_for_test.lock().unwrap_or_else(|error| error.into_inner()).take();
            if let Some(((arrived, resume), finished)) = gate {
                let _ = arrived.send(());
                let _ = resume.await;
                Some(finished)
            } else {
                None
            }
        } else {
            None
        };

        match &body {
            Body::Subscribe(_) | Body::SnapshotRequest(_) | Body::HistoryRequest(_) => {
                let sub_feed = match &body {
                    Body::Subscribe(s) => Some(s.feed.clone()),
                    Body::SnapshotRequest(s) => Some(s.feed.clone()),
                    _ => None,
                };
                let (mut replies, policy_gen) = {
                    let db = rt.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
                    if rt.check_sync_generation(&identity.device, conn_id).is_err() {
                        break;
                    }
                    (db.serve(&identity, &body)?, db.state().ws().policy_generation)
                };
                // Stamp authoritative policy_generation on any REVOKED error returned by db.serve (R5 P1-1).
                for r in &mut replies {
                    if let Body::Error(e) = r
                        && ErrorCode::try_from(e.code).ok() == Some(ErrorCode::Revoked)
                        && e.current_rev == 0
                    {
                        e.current_rev = policy_gen;
                    }
                }
                let ok_sub = !replies.iter().any(|r| matches!(r, Body::Error(_)));
                if ok_sub
                    && let Some(f) = sub_feed
                    && let Ok(mut set) = feeds.write()
                {
                    set.insert(f);
                }
                for reply in replies {
                    // A peer that never agreed to batches takes a snapshot instead.
                    let reply = match reply {
                        Body::CompactedBatch(b) if !negotiated.contains(FEATURE_COMPACTED_BATCH) => {
                            Body::Error(v1::Error {
                                code: ErrorCode::CursorExpired as i32,
                                ref_id: b.feed,
                                message: "take a snapshot".into(),
                                ..Default::default()
                            })
                        }
                        other => other,
                    };
                    if let Ok(frame) = rt.encode_body(reply) {
                        let _ = tx.send(WsOut::Binary(frame)).await;
                    }
                }
            }
            _ => {
                let result = rt.process_home_message_from(&identity, body, MessageOrigin::Sync(conn_id));
                if let Some(finished) = command_finished {
                    let _ = finished.send(());
                }
                let dispatch = match result {
                    Ok(d) => d,
                    Err(
                        NetError::PermissionDenied(_)
                        | NetError::Store(wovra_store::StoreError::StaleWriter { .. }),
                    ) => {
                        let _ = ctrl_tx.send(ControlMsg::Shutdown);
                        break;
                    }
                    Err(e) => return Err(e),
                };
                let HomeDispatch { replies, events, actions, disconnects, narrowed_sessions } = dispatch;
                if let Some(granted) = granted_features(&replies, &identity.device) {
                    negotiated = granted;
                }
                for (target, reply) in replies {
                    if target != identity.device || matches!(reply, Body::Lease(_)) {
                        rt.deliver(&target, reply);
                    } else if let Ok(frame) = rt.encode_body(reply) {
                        let _ = tx.send(WsOut::Binary(frame)).await;
                    }
                }
                rt.broadcast_events(&events);
                rt.notify_narrowed_sessions(&narrowed_sessions);
                rt.disconnect_devices(&disconnects);
                rt.record_verify_actions(&actions);
                if disconnects.contains(&identity.device) {
                    break;
                }
            }
        }
    }

    if let Ok(mut conns) = rt.conns.lock() {
        conns.retain(|c| c.conn_id != conn_id);
    }
    let _ = ctrl_tx.send(ControlMsg::Shutdown);
    drop(tx);
    drop(ctrl_tx);
    let _ = writer.await;
    Ok(())
}

/// Ends a runner connection however its loop was left: at the end of the stream, by an error,
/// or because the task was cancelled.
struct RunnerConnCleanup {
    rt: Arc<HomeRuntime>,
    device_id: String,
    conn_id: u64,
    ctrl_tx: mpsc::UnboundedSender<ControlMsg>,
}

impl Drop for RunnerConnCleanup {
    fn drop(&mut self) {
        // P0-5: Also releases any pending verification this connection was given, so that another
        // independent verifier immediately takes over!
        self.rt.runner_disconnected(&self.device_id, self.conn_id);
        let _ = self.ctrl_tx.send(ControlMsg::Shutdown);
    }
}

/// Outbound Runner WSS handler (`/v1/runner`, mTLS 1.3 + `Role::Execute` required).
/// Binary frames carry `wovra.v1.Envelope` (Hello/Heartbeat/Claimed/Started/Chunk/Renew/Complete/etc.);
/// Text frames carry `RunnerControlFrame` (RegisterCapabilities / VerifyLease / VerifyReport).
async fn serve_wss_runner(
    stream: PrefixedStream<TlsStream<Transport>>,
    identity: Identity,
    rt: Arc<HomeRuntime>,
    mut stop_rx: watch::Receiver<bool>,
) -> Result<()> {
    let ws = tokio_tungstenite::accept_async(stream)
        .await
        .map_err(|e| NetError::Network(format!("Runner WebSocket upgrade failed: {e}")))?;
    let (mut ws_sink, mut ws_stream) = ws.split();

    let (tx, mut rx) = mpsc::channel::<RunnerWsOut>(256);
    let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<ControlMsg>();
    // `None` until Home has welcomed this very connection. Before that it can only say `Hello`,
    // no matter what other connections of the same device have settled on.
    let mut handshake: Option<BTreeSet<String>> = None;
    let conn_id = rt.conn_seq.fetch_add(1, Ordering::Relaxed);
    if let Ok(mut conns) = rt.runner_conns.lock() {
        conns.push(ActiveRunnerConn {
            conn_id,
            device_id: identity.device.clone(),
            tx: tx.clone(),
            ctrl_tx: ctrl_tx.clone(),
            negotiated: None,
            verifying: BTreeSet::new(),
        });
    }
    let cleanup = RunnerConnCleanup {
        rt: Arc::clone(&rt),
        device_id: identity.device.clone(),
        conn_id,
        ctrl_tx: ctrl_tx.clone(),
    };

    let writer = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                ctrl = ctrl_rx.recv() => match ctrl {
                    Some(ControlMsg::RevokeDevice(bytes)) => {
                        let _ = ws_sink.send(WsMessage::Binary(bytes.into())).await;
                        let _ = ws_sink.send(WsMessage::Close(None)).await;
                        let _ = ws_sink.close().await;
                        break;
                    }
                    Some(ControlMsg::RevokeSession(bytes)) => {
                        if ws_sink.send(WsMessage::Binary(bytes.into())).await.is_err() {
                            break;
                        }
                    }
                    Some(ControlMsg::Shutdown) | None => {
                        let _ = ws_sink.send(WsMessage::Close(None)).await;
                        let _ = ws_sink.close().await;
                        break;
                    }
                },
                frame = rx.recv() => match frame {
                    Some(RunnerWsOut::Binary(bytes)) => {
                        if ws_sink.send(WsMessage::Binary(bytes.into())).await.is_err() {
                            break;
                        }
                    }
                    Some(RunnerWsOut::Text(text)) => {
                        if ws_sink.send(WsMessage::Text(text.into())).await.is_err() {
                            break;
                        }
                    }
                    Some(RunnerWsOut::Pong(p)) => {
                        if ws_sink.send(WsMessage::Pong(p.into())).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                }
            }
        }
    });

    loop {
        let msg_opt = tokio::select! {
            biased;
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    let _ = ctrl_tx.send(ControlMsg::Shutdown);
                    break;
                }
                continue;
            }
            item = ws_stream.next() => item,
        };
        let Some(msg_res) = msg_opt else { break };
        let msg = match msg_res {
            Ok(m) => m,
            Err(_) => break,
        };

        // Re-check live revocation and Execute role on every incoming Runner frame.
        let active_exec = rt
            .db
            .lock()
            .ok()
            .and_then(|db| db.state().active_device(&identity).cloned())
            .is_some_and(|d| d.roles.contains(&Role::Execute));
        if !active_exec {
            let err_body = Body::Error(v1::Error {
                code: ErrorCode::Revoked as i32,
                ref_id: String::new(),
                message: "runner device revoked or Execute role removed".into(),
                ..Default::default()
            });
            if let Ok(frame) = rt.encode_body(err_body) {
                let _ = ctrl_tx.send(ControlMsg::RevokeDevice(frame));
            }
            break;
        }

        match msg {
            WsMessage::Close(_) => break,
            WsMessage::Ping(p) => {
                let _ = tx.send(RunnerWsOut::Pong(p.to_vec())).await;
                continue;
            }
            WsMessage::Pong(_) => continue,
            WsMessage::Text(txt) => {
                let Some(negotiated) = &handshake else {
                    if let Ok(frame) = rt.encode_body(Body::Error(hello_first())) {
                        let _ = tx.send(RunnerWsOut::Binary(frame)).await;
                    }
                    continue;
                };
                let origin = RunnerOrigin { conn_id, negotiated, tx: &tx, ctrl_tx: &ctrl_tx };
                #[derive(Deserialize)]
                struct ExecutionDirectory {
                    #[serde(rename = "type")]
                    frame_type: String,
                    attempt_id: String,
                    nonce: String,
                }
                if negotiated.contains(FEATURE_VERIFICATION_JOB_V2)
                    && let Ok(dir) = serde_json::from_str::<ExecutionDirectory>(txt.as_str())
                    && dir.frame_type == "execution_directory"
                {
                    if let Err(error) =
                        rt.record_runner_execution_nonce(&identity, &origin, &dir.attempt_id, &dir.nonce)
                        && let Ok(frame) = rt.encode_body(Body::Error(v1::Error {
                            code: ErrorCode::PermissionDenied as i32,
                            message: error.to_string(),
                            ..Default::default()
                        }))
                    {
                        let _ = tx.send(RunnerWsOut::Binary(frame)).await;
                    }
                    continue;
                }
                let claim =
                    serde_json::from_str::<serde_json::Value>(txt.as_str()).ok().and_then(|mut value| {
                        let object = value.as_object_mut()?;
                        if object.get("type")?.as_str()? != "verification_job_claim" {
                            return None;
                        }
                        object.remove("type");
                        Some(serde_json::from_value::<VerificationJobClaim>(value))
                    });
                if let Some(claim) = claim {
                    let result = if negotiated.contains(FEATURE_VERIFICATION_JOB_V2) {
                        claim
                            .map_err(NetError::from)
                            .and_then(|claim| rt.handle_verification_job_claim(&identity, &origin, claim))
                    } else {
                        Err(NetError::PermissionDenied("verification_job_v2 is required for a claim".into()))
                    };
                    if let Err(error) = result
                        && let Ok(frame) = rt.encode_body(Body::Error(v1::Error {
                            code: ErrorCode::PermissionDenied as i32,
                            message: error.to_string(),
                            ..Default::default()
                        }))
                    {
                        let _ = tx.send(RunnerWsOut::Binary(frame)).await;
                    }
                    continue;
                }
                match decode_runner_control(txt.as_str(), negotiated) {
                    Ok(RunnerControlMessage::V2(frame)) => {
                        if matches!(*frame, RunnerControlFrameV2::VerificationJobRelease(_)) {
                            rt.pass_runner_report_gate().await;
                        }
                        if let Err(error) = rt.handle_v2_verification(&identity, &origin, *frame)
                            && let Ok(frame) = rt.encode_body(Body::Error(v1::Error {
                                code: ErrorCode::PermissionDenied as i32,
                                message: error.to_string(),
                                ..Default::default()
                            }))
                        {
                            let _ = tx.send(RunnerWsOut::Binary(frame)).await;
                        }
                    }
                    Ok(RunnerControlMessage::V1(ctrl_frame)) => {
                        if matches!(*ctrl_frame, RunnerControlFrame::RegisterCapabilities(_)) {
                            rt.pass_runner_report_gate().await;
                        }
                        if let Err(e) = rt.handle_runner_control_frame(&identity, &origin, *ctrl_frame) {
                            let err_body = Body::Error(v1::Error {
                                code: ErrorCode::PermissionDenied as i32,
                                ref_id: String::new(),
                                message: e.to_string(),
                                ..Default::default()
                            });
                            if let Ok(frame) = rt.encode_body(err_body) {
                                let _ = tx.send(RunnerWsOut::Binary(frame)).await;
                            }
                        }
                    }
                    Err(e) => {
                        let err_body = Body::Error(v1::Error {
                            code: match e {
                                RunnerFrameError::Invalid(_) => ErrorCode::InvalidMessage,
                                _ => ErrorCode::Unsupported,
                            } as i32,
                            ref_id: String::new(),
                            message: format!("invalid runner control frame: {e}"),
                            ..Default::default()
                        });
                        if let Ok(frame) = rt.encode_body(err_body) {
                            let _ = tx.send(RunnerWsOut::Binary(frame)).await;
                        }
                    }
                }
            }
            WsMessage::Binary(b) => {
                let env = match decode(&b, DEFAULT_MAX_FRAME) {
                    Ok(e) => e,
                    Err(e) => {
                        let err_body = Body::Error(v1::Error {
                            code: ErrorCode::InvalidMessage as i32,
                            ref_id: String::new(),
                            message: e.to_string(),
                            ..Default::default()
                        });
                        if let Ok(frame) = rt.encode_body(err_body) {
                            let _ = tx.send(RunnerWsOut::Binary(frame)).await;
                        }
                        continue;
                    }
                };
                if env.workspace != rt.workspace {
                    let err_body = Body::Error(v1::Error {
                        code: ErrorCode::Revoked as i32,
                        ref_id: String::new(),
                        message: "workspace mismatch".into(),
                        ..Default::default()
                    });
                    if let Ok(frame) = rt.encode_body(err_body) {
                        let _ = ctrl_tx.send(ControlMsg::RevokeDevice(frame));
                    }
                    break;
                }
                let checked = match &handshake {
                    None if !matches!(env.body, Some(Body::Hello(_))) => Err(hello_first()),
                    settled => check_peer_features(settled.as_ref().unwrap_or(&BTreeSet::new()), &env),
                };
                if let Err(refusal) = checked {
                    if let Ok(frame) = rt.encode_body(Body::Error(refusal)) {
                        let _ = tx.send(RunnerWsOut::Binary(frame)).await;
                    }
                    continue;
                }
                let Some(mut body) = env.body else { continue };
                if let Body::Hello(ref mut h) = body {
                    h.known_home = None;
                }
                let offer_v2 = matches!(&body, Body::Hello(hello) if hello.features.iter().any(|feature| feature == FEATURE_VERIFICATION_JOB_V2))
                    && rt
                        .db
                        .lock()
                        .map_err(|_| NetError::Storage("home db poisoned".into()))?
                        .device_host(&identity.device)?
                        .is_some();
                let outcome = match body {
                    Body::Heartbeat(hb) => {
                        rt.pass_runner_report_gate().await;
                        let negotiated = handshake.clone().unwrap_or_default();
                        rt.commit_runner_report(&identity, conn_id, &negotiated, RunnerReport::Heartbeat(hb))
                    }
                    body => rt.process_home_message_from(&identity, body, MessageOrigin::Runner(conn_id)),
                };
                let dispatch = match outcome {
                    Ok(d) => d,
                    // Such as a report from a connection that has been replaced. Work it still has
                    // goes on, so it stays open.
                    Err(NetError::PermissionDenied(message)) => {
                        let err_body = Body::Error(v1::Error {
                            code: ErrorCode::PermissionDenied as i32,
                            message,
                            ..Default::default()
                        });
                        if let Ok(frame) = rt.encode_body(err_body) {
                            let _ = tx.send(RunnerWsOut::Binary(frame)).await;
                        }
                        continue;
                    }
                    Err(NetError::Store(wovra_store::StoreError::StaleWriter { .. })) => {
                        let _ = ctrl_tx.send(ControlMsg::Shutdown);
                        break;
                    }
                    Err(e) => return Err(e),
                };
                let HomeDispatch { mut replies, events, actions, disconnects, narrowed_sessions } = dispatch;
                if offer_v2 {
                    for (target, reply) in &mut replies {
                        if target == &identity.device
                            && let Body::Welcome(welcome) = reply
                        {
                            welcome.features.push(FEATURE_VERIFICATION_JOB_V2.to_owned());
                        }
                    }
                }
                if let Some(granted) = granted_features(&replies, &identity.device) {
                    rt.runner_welcomed(&identity.device, conn_id, &granted);
                    handshake = Some(granted);
                }
                for (target, reply) in replies {
                    if target != identity.device || matches!(reply, Body::Lease(_)) {
                        rt.deliver(&target, reply);
                    } else if let Ok(frame) = rt.encode_body(reply) {
                        let _ = tx.send(RunnerWsOut::Binary(frame)).await;
                    }
                }
                rt.broadcast_events(&events);
                rt.notify_narrowed_sessions(&narrowed_sessions);
                rt.disconnect_devices(&disconnects);
                rt.record_verify_actions(&actions);
                rt.dispatch_pending_verifications();
                if disconnects.contains(&identity.device) {
                    break;
                }
            }
            _ => continue,
        }
    }

    drop(cleanup);
    drop(tx);
    drop(ctrl_tx);
    let _ = writer.await;
    Ok(())
}

#[derive(Deserialize, Serialize)]
pub(crate) struct RecordIsolationRequest {
    pub restore_instance_id: String,
    pub old_home_id: String,
    pub old_home_epoch: u64,
    pub proof: IsolationProof,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct ReconcileRestoreRequest {
    pub restore_instance_id: String,
    #[serde(flatten)]
    pub reconcile: RestoreReconcile,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution: Option<RestoreResolution>,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct ActivateRestoreRequest {
    pub restore_instance_id: String,
    pub operator: String,
}

async fn serve_restore_admin(
    tls: &mut TlsStream<Transport>,
    head: &crate::http1::HttpRequestHead,
    path: &str,
    rt: &HomeRuntime,
) -> Result<()> {
    let body = read_body(tls, head, 256 * 1024).await?;
    fn apply(rt: &HomeRuntime, path: &str, body: &[u8]) -> Result<serde_json::Value> {
        match path {
            "/v1/admin/home/record-isolation-proof" => {
                let req: RecordIsolationRequest = serde_json::from_slice(body)?;
                rt.record_isolation_proof(
                    &req.restore_instance_id,
                    &req.old_home_id,
                    req.old_home_epoch,
                    &req.proof,
                )?;
                Ok(json!({ "home_mode": "restored_read_only", "stage": "restored_isolated" }))
            }
            "/v1/admin/home/reconcile-restored-state" => {
                let req: ReconcileRestoreRequest = serde_json::from_slice(body)?;
                if let Some(resolution) = req.resolution {
                    let expected =
                        RestoreReconcile { operator: req.reconcile.operator.clone(), ..Default::default() };
                    if req.reconcile != expected {
                        return Err(NetError::Invalid(
                            "send an individual resolution or a reconcile request".into(),
                        ));
                    }
                    rt.record_restore_resolution(
                        &req.restore_instance_id,
                        &req.reconcile.operator,
                        &resolution,
                    )?;
                    return Ok(json!({ "resolution_recorded": true }));
                }
                Ok(serde_json::to_value(
                    rt.reconcile_restored_state(&req.restore_instance_id, &req.reconcile)?,
                )?)
            }
            "/v1/admin/home/activate-restored-home" => {
                let req: ActivateRestoreRequest = serde_json::from_slice(body)?;
                let mode = rt.activate_restored_home(&req.restore_instance_id, &req.operator)?;
                Ok(json!({ "home_mode": home_mode_str(mode) }))
            }
            _ => Err(NetError::NotFound("unknown restore route".into())),
        }
    }
    match apply(rt, path, &body) {
        Ok(reply) => write_json_response(tls, 200, "OK", &reply).await?,
        Err(e) => {
            let (status, reason) = match e {
                NetError::PermissionDenied(_) => (403, "Forbidden"),
                NetError::VersionConflict { .. } => (409, "Conflict"),
                NetError::Storage(_) => (500, "Internal Server Error"),
                _ => (400, "Bad Request"),
            };
            write_json_response(tls, status, reason, &json!({ "error": e.to_string() })).await?;
        }
    }
    Ok(())
}

async fn serve_verification_job_http(
    tls: &mut TlsStream<Transport>,
    head: &crate::http1::HttpRequestHead,
    path: &str,
    identity: &Identity,
    runtime: &HomeRuntime,
) -> Result<()> {
    let Some((assignment, resource)) = path.split_once('/') else {
        return write_json_response(tls, 404, "Not Found", &json!({ "error": "unknown job endpoint" })).await;
    };
    let job = {
        let db = runtime.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
        db.verification_assignment_identity(assignment)?.filter(|id| id.verifier_device_id == identity.device)
    };
    let Some(job) = job else {
        return write_json_response(
            tls,
            403,
            "Forbidden",
            &json!({ "error": "no active verification authorization" }),
        )
        .await;
    };
    if let Some(digest) = resource.strip_prefix("objects/").filter(|_| head.method == "GET") {
        let bytes = {
            let mut db = runtime.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
            if db.authorize_job_object(&job, &identity.device, digest, runtime.now())?.is_ok() {
                Some(db.objects.get(digest)?)
            } else {
                None
            }
        };
        return match bytes {
            Some(bytes) => {
                write_response(tls, 200, "OK", &[("Content-Type", "application/octet-stream")], &bytes).await
            }
            None => {
                write_json_response(
                    tls,
                    403,
                    "Forbidden",
                    &json!({ "error": "object is outside the active job closure" }),
                )
                .await
            }
        };
    }
    if let Some(kind) = resource.strip_prefix("upload/").filter(|_| head.method == "PUT") {
        let kind = match kind {
            "verify_log" => ObjectKind::VerifyLog,
            "composed_bundle" => ObjectKind::ComposedBundle,
            "conflict_manifest" => ObjectKind::ConflictManifest,
            "candidate_bundle" => ObjectKind::CandidateBundle,
            "integration_diff" => ObjectKind::IntegrationDiff,
            _ => {
                return write_json_response(
                    tls,
                    404,
                    "Not Found",
                    &json!({ "error": "unknown job upload slot" }),
                )
                .await;
            }
        };
        let body = read_body(tls, head, MAX_OBJECT_BYTES).await?;
        let result = {
            let mut db = runtime.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
            db.commit_job_upload(&job, &identity.device, kind, &body, runtime.now())?
        };
        return match result {
            Ok(digest) => write_json_response(tls, 200, "OK", &json!({ "sha256": digest })).await,
            Err(_) => {
                write_json_response(
                    tls,
                    403,
                    "Forbidden",
                    &json!({ "error": "job upload is not authorized" }),
                )
                .await
            }
        };
    }
    write_json_response(tls, 404, "Not Found", &json!({ "error": "unknown job endpoint" })).await
}

/// Authenticated `Role::Manage` HTTP endpoints on the business mTLS 1.3 port so `wovra` CLI and
/// remote `wovrad` manage the **already-running** Home without ever opening `home.db` (P0-2).
async fn serve_admin_http(
    tls: &mut TlsStream<Transport>,
    head: &crate::http1::HttpRequestHead,
    path: &str,
    query: &BTreeMap<String, String>,
    identity: &Identity,
    rt: &Arc<HomeRuntime>,
) -> Result<()> {
    let is_manager = {
        let db = rt.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
        db.state().active_device(identity).is_some_and(|d| d.roles.contains(&Role::Manage))
    };
    if !is_manager {
        write_json_response_with_headers(
            tls,
            403,
            "Forbidden",
            &[("X-Wovra-Error-Code", "PERMISSION_DENIED")],
            &json!({ "error": "Manage role required for /v1/admin/*", "code": "PERMISSION_DENIED" }),
        )
        .await?;
        return Ok(());
    }

    match (head.method.as_str(), path) {
        ("GET", "/v1/admin/status") => match rt.status(true) {
            Ok(st) => write_json_response(tls, 200, "OK", &serde_json::to_value(st)?).await?,
            Err(e) => {
                write_json_response(tls, 500, "Internal Server Error", &json!({ "error": e.to_string() }))
                    .await?
            }
        },
        ("GET", "/v1/admin/pair/pending") => match rt.status(true) {
            Ok(st) => {
                write_json_response(tls, 200, "OK", &json!({ "pending_pairings": st.pending_pairings }))
                    .await?
            }
            Err(e) => {
                write_json_response(tls, 500, "Internal Server Error", &json!({ "error": e.to_string() }))
                    .await?
            }
        },
        ("POST", "/v1/admin/pair/invite") => {
            #[derive(Deserialize)]
            struct InviteBody {
                ttl_secs: Option<u64>,
                version: Option<u32>,
            }
            let body = read_body(tls, head, 16 * 1024).await?;
            let invite = match serde_json::from_slice::<InviteBody>(&body) {
                Ok(request) => match request.version {
                    Some(1) => rt.create_invite(request.ttl_secs),
                    Some(2) => rt.create_configured_invite(request.ttl_secs).await,
                    None if rt.configured_relay.is_some() => {
                        rt.create_configured_invite(request.ttl_secs).await
                    }
                    None => rt.create_invite(request.ttl_secs),
                    _ => Err(NetError::Invalid("unsupported pairing QR version".into())),
                },
                Err(error) => Err(error.into()),
            };
            match invite {
                Ok(inv) => write_json_response(tls, 200, "OK", &serde_json::to_value(inv)?).await?,
                Err(e) => {
                    write_json_response(tls, 400, "Bad Request", &json!({ "error": e.to_string() })).await?
                }
            }
        }
        ("POST", "/v1/admin/pair/approve") => {
            #[derive(Deserialize)]
            struct ApproveBody {
                pairing_id: String,
                short_code: String,
                #[serde(default)]
                device_id: Option<String>,
                roles: Vec<String>,
                session_access: SessionAccessSpec,
            }
            let body = read_body(tls, head, 32 * 1024).await?;
            match serde_json::from_slice::<ApproveBody>(&body) {
                Ok(req) => {
                    let parsed_roles: Result<Vec<Role>> = req.roles.iter().map(|s| parse_role(s)).collect();
                    match parsed_roles.and_then(|roles| {
                        rt.approve_pairing(
                            &req.pairing_id,
                            &req.short_code,
                            req.device_id.as_deref(),
                            roles,
                            req.session_access,
                        )
                    }) {
                        Ok(dev) => write_json_response(tls, 200, "OK", &serde_json::to_value(dev)?).await?,
                        Err(e) => {
                            write_json_response(tls, 403, "Forbidden", &json!({ "error": e.to_string() }))
                                .await?
                        }
                    }
                }
                Err(e) => {
                    write_json_response(tls, 400, "Bad Request", &json!({ "error": e.to_string() })).await?
                }
            }
        }
        ("POST", "/v1/admin/runners/bind-host") => {
            #[derive(Deserialize)]
            struct BindHost {
                device_id: String,
                fingerprint: String,
                choice: HostChoice,
            }
            if identity.device != LOCAL_OPERATOR_DEVICE
                || !tls.get_ref().0.peer_addr().is_some_and(|peer| peer.ip().is_loopback())
            {
                write_json_response(
                    tls,
                    403,
                    "Forbidden",
                    &json!({ "error": "local operator connection required" }),
                )
                .await?;
                return Ok(());
            }
            let body = read_body(tls, head, 16 * 1024).await?;
            let request: BindHost = serde_json::from_slice(&body)?;
            match rt.bind_runner_host(&request.device_id, &request.fingerprint, &request.choice) {
                Ok(binding) => write_json_response(tls, 200, "OK", &serde_json::to_value(binding)?).await?,
                Err(error) => {
                    write_json_response(tls, 403, "Forbidden", &json!({ "error": error.to_string() })).await?
                }
            }
        }
        ("POST", "/v1/admin/home/precheck-isolation") => {
            #[derive(Deserialize)]
            struct PrecheckBody {
                old_home_id: String,
                old_home_epoch: u64,
            }
            let body = read_body(tls, head, 16 * 1024).await?;
            match serde_json::from_slice::<PrecheckBody>(&body) {
                Ok(req) => match rt.precheck_isolation(&req.old_home_id, req.old_home_epoch) {
                    Ok(()) => write_json_response(tls, 200, "OK", &json!({ "ok": true })).await?,
                    Err(e) => {
                        write_json_response(tls, 409, "Conflict", &json!({ "error": e.to_string() })).await?
                    }
                },
                Err(e) => {
                    write_json_response(tls, 400, "Bad Request", &json!({ "error": e.to_string() })).await?
                }
            }
        }
        ("POST", "/v1/admin/home/confirm-isolation") => {
            write_json_response(
                tls,
                410,
                "Gone",
                &json!({
                    "error": LEGACY_RESTORE_DISABLED, "code": "UNSUPPORTED"
                }),
            )
            .await?;
        }
        (
            "POST",
            path @ ("/v1/admin/home/record-isolation-proof"
            | "/v1/admin/home/reconcile-restored-state"
            | "/v1/admin/home/activate-restored-home"),
        ) => {
            if identity.device != LOCAL_OPERATOR_DEVICE
                || !tls.get_ref().0.peer_addr().is_some_and(|peer| peer.ip().is_loopback())
            {
                write_json_response(
                    tls,
                    403,
                    "Forbidden",
                    &json!({
                        "error": "local operator connection required", "code": "PERMISSION_DENIED"
                    }),
                )
                .await?;
                return Ok(());
            }
            serve_restore_admin(tls, head, path, rt).await?;
        }
        ("POST", "/v1/admin/tasks/submit") => {
            let body = read_body(tls, head, 128 * 1024).await?;
            match serde_json::from_slice::<M3TaskSubmitSpec>(&body) {
                Ok(spec) => match rt.submit_m3_task(spec) {
                    Ok(res) => write_json_response(tls, 200, "OK", &serde_json::to_value(res)?).await?,
                    Err(e) => {
                        write_json_response(tls, 400, "Bad Request", &json!({ "error": e.to_string() }))
                            .await?
                    }
                },
                Err(e) => {
                    write_json_response(tls, 400, "Bad Request", &json!({ "error": e.to_string() })).await?
                }
            }
        }
        ("GET", "/v1/admin/tasks") => {
            let sess = query.get("session").map(String::as_str);
            match rt.list_m3_tasks(sess) {
                Ok(tasks) => write_json_response(tls, 200, "OK", &json!({ "tasks": tasks })).await?,
                Err(e) => {
                    write_json_response(tls, 500, "Internal Server Error", &json!({ "error": e.to_string() }))
                        .await?
                }
            }
        }
        ("GET", "/v1/admin/runners") => match rt.list_runners() {
            Ok(runners) => write_json_response(tls, 200, "OK", &json!({ "runners": runners })).await?,
            Err(e) => {
                write_json_response(tls, 500, "Internal Server Error", &json!({ "error": e.to_string() }))
                    .await?
            }
        },
        ("GET", p) if p.starts_with("/v1/admin/tasks/") && p.ends_with("/payload") => {
            let tid = &p["/v1/admin/tasks/".len()..p.len() - "/payload".len()];
            match rt.get_task_payload(tid) {
                Ok(Some(payload)) => {
                    write_json_response(tls, 200, "OK", &serde_json::to_value(payload)?).await?
                }
                Ok(None) => {
                    write_json_response(tls, 404, "Not Found", &json!({ "error": "task payload not found" }))
                        .await?
                }
                Err(e) => {
                    write_json_response(tls, 500, "Internal Server Error", &json!({ "error": e.to_string() }))
                        .await?
                }
            }
        }
        _ => {
            write_json_response(tls, 404, "Not Found", &json!({ "error": "unknown admin route" })).await?;
        }
    }
    Ok(())
}

/// Auth-first resumable upload offset probe (`GET /v1/objects/<sha256>/upload-status?session=<sess>`) (P1-10).
async fn serve_object_upload_status(
    tls: &mut TlsStream<Transport>,
    head: &crate::http1::HttpRequestHead,
    digest: &str,
    query: &BTreeMap<String, String>,
    identity: &Identity,
    rt: &Arc<HomeRuntime>,
) -> Result<()> {
    if rt.object_http_unavailable_for_test.load(Ordering::SeqCst) {
        write_json_response(
            tls,
            503,
            "Service Unavailable",
            &json!({ "error": "object store transiently unavailable" }),
        )
        .await?;
        return Ok(());
    }
    let session = head
        .header("x-wovra-session")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| query.get("session").map(|s| s.trim()).filter(|s| !s.is_empty()).map(str::to_owned));
    let auth_ok = {
        let db = rt.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
        db.state().active_device(identity).is_some_and(|dev| {
            let has_role = dev.roles.contains(&Role::Submit) || dev.roles.contains(&Role::Execute);
            has_role && session.as_deref().is_some_and(|s| dev.access.covers(s))
        })
    };
    if !auth_ok {
        write_json_response_with_headers(
            tls,
            403,
            "Forbidden",
            &[("X-Wovra-Error-Code", "PERMISSION_DENIED")],
            &json!({ "error": "unauthorized for upload status", "code": "PERMISSION_DENIED" }),
        )
        .await?;
        return Ok(());
    }
    let sess = session.unwrap();
    if digest.len() != 64 || !digest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        write_json_response(tls, 400, "Bad Request", &json!({ "error": "invalid sha256" })).await?;
        return Ok(());
    }
    let (upload_key, _, part_path, stage_path) =
        upload_staging_paths(&rt.home_dir, &identity.device, digest, &sess);
    let lock = rt.upload_lock_for(&upload_key);
    let _upload_guard = lock.lock().await;

    let complete_len = {
        let db = rt.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
        if db.object_session_generation(digest, &sess)?.is_some() {
            db.objects.verify_existing(digest).ok().map(|n| n as usize)
        } else {
            None
        }
    };
    if let Some(total) = complete_len {
        let _ = fs::remove_file(&part_path);
        let _ = fs::remove_file(&stage_path);
        write_json_response(tls, 200, "OK", &json!({ "received_through": total, "complete": true })).await?;
        return Ok(());
    }
    let received_through = fs::metadata(&stage_path)
        .or_else(|_| fs::metadata(&part_path))
        .map(|m| m.len() as usize)
        .unwrap_or(0);
    write_json_response(tls, 200, "OK", &json!({ "received_through": received_through, "complete": false }))
        .await?;
    Ok(())
}

fn upload_staging_paths(
    home_dir: &Path,
    device: &str,
    digest: &str,
    sess: &str,
) -> (String, PathBuf, PathBuf, PathBuf) {
    let sess_tag = hex(&sha256(sess.as_bytes()));
    let upload_key = format!("{}.{}.{}", device, digest, &sess_tag[..16]);
    let upload_dir = home_dir.join("objects").join(".uploads");
    let part_path = upload_dir.join(format!("{upload_key}.part"));
    let stage_path = upload_dir.join(format!("{upload_key}.stage"));
    (upload_key, upload_dir, part_path, stage_path)
}

/// Verifies a recoverable `<key>.stage` file against `(expected_digest, expected_len)`,
/// strictly distinguishing:
/// - `Ok(true)`: regular file with exact length and SHA-256 digest;
/// - `Ok(false)`: file opened and inspected cleanly, genuinely mismatched/corrupt/non-regular;
/// - `Err(e)`: transient I/O error (open/metadata/read failure) — caller MUST preserve `.stage`
///   and return retryable HTTP 503!
fn verify_file_sha256_and_len(
    path: &Path,
    expected_digest: &str,
    expected_len: usize,
) -> std::io::Result<bool> {
    let mut f = fs::File::open(path)?;
    let meta = f.metadata()?;
    if !meta.is_file() || meta.len() != expected_len as u64 {
        return Ok(false);
    }
    let mut hasher = <sha2::Sha256 as sha2::Digest>::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        sha2::Digest::update(&mut hasher, &buf[..n]);
    }
    let actual = hex(hasher.finalize().as_slice());
    Ok(constant_time_eq(actual.as_bytes(), expected_digest.as_bytes()))
}

/// Auth-first, session-scoped HTTPS object endpoint supporting:
/// - Streaming 1 MiB `Range` downloads via `File::seek` + `take` (`X-Wovra-Chunk-Sha256` + `X-Wovra-Session-Generation`)
/// - Resumable 1 MiB `Content-Range` chunked uploads with per-chunk & full SHA-256 verification
///   and pre-commit re-authorization inside `HomeDb`.
///
/// Authorization and session ownership are checked BEFORE touching the object store (zero existence oracle).
async fn serve_object_http(
    tls: &mut TlsStream<Transport>,
    head: &crate::http1::HttpRequestHead,
    digest: &str,
    query: &BTreeMap<String, String>,
    identity: &Identity,
    rt: &Arc<HomeRuntime>,
) -> Result<()> {
    if rt.object_http_unavailable_for_test.load(Ordering::SeqCst) {
        write_json_response(
            tls,
            503,
            "Service Unavailable",
            &json!({ "error": "object store transiently unavailable" }),
        )
        .await?;
        return Ok(());
    }
    let session = head
        .header("x-wovra-session")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| query.get("session").map(|s| s.trim()).filter(|s| !s.is_empty()).map(str::to_owned));

    // 1. Check device + role + session authorization BEFORE touching the object store or DB!
    let auth_result: std::result::Result<String, (u16, &'static str, &'static str)> = {
        let db = rt.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
        match db.state().active_device(identity) {
            None => Err((401, "REVOKED", "device revoked or unauthorized")),
            Some(dev) => match session.clone() {
                None => Err((403, "PERMISSION_DENIED", "session header or query parameter required")),
                Some(sess) => match head.method.as_str() {
                    "GET" | "HEAD" => {
                        if dev.roles.contains(&Role::Read) && dev.access.covers(&sess) {
                            Ok(sess)
                        } else {
                            Err((403, "PERMISSION_DENIED", "unauthorized for requested object scope"))
                        }
                    }
                    "PUT" => {
                        let has_role =
                            dev.roles.contains(&Role::Submit) || dev.roles.contains(&Role::Execute);
                        if has_role && dev.access.covers(&sess) {
                            Ok(sess)
                        } else {
                            Err((403, "PERMISSION_DENIED", "unauthorized to upload object"))
                        }
                    }
                    _ => Err((405, "METHOD_NOT_ALLOWED", "method not allowed")),
                },
            },
        }
    };
    let sess = match auth_result {
        Ok(s) => s,
        Err((status, code, msg)) => {
            let reason = match status {
                401 => "Unauthorized",
                403 => "Forbidden",
                _ => "Method Not Allowed",
            };
            write_json_response_with_headers(
                tls,
                status,
                reason,
                &[("X-Wovra-Error-Code", code)],
                &json!({ "error": msg, "code": code }),
            )
            .await?;
            return Ok(());
        }
    };

    // 2. Validate digest syntax only after authorization.
    if digest.len() != 64 || !digest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        write_json_response(tls, 400, "Bad Request", &json!({ "error": "invalid sha256 object digest" }))
            .await?;
        return Ok(());
    }

    match head.method.as_str() {
        "HEAD" => {
            let lookup: std::result::Result<(usize, u64), (u16, &'static str, String)> = {
                let db = rt.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
                match db.object_session_generation(digest, &sess)? {
                    None => Err((404, "Not Found", "object not found in session".into())),
                    Some(obj_gen) => {
                        let cur_gen = db.session_feed_generation(&sess).max(obj_gen).max(1);
                        match db.objects.len(digest) {
                            Ok(n) => Ok((n as usize, cur_gen)),
                            Err(wovra_store::StoreError::Io(e))
                                if e.kind() == std::io::ErrorKind::NotFound =>
                            {
                                Err((404, "Not Found", "object not found".into()))
                            }
                            Err(e) => Err((500, "Internal Server Error", e.to_string())),
                        }
                    }
                }
            };
            match lookup {
                Ok((total, session_gen)) => {
                    let gen_str = session_gen.to_string();
                    write_head_response(
                        tls,
                        200,
                        "OK",
                        total,
                        &[
                            ("Content-Type", "application/octet-stream"),
                            ("Accept-Ranges", "bytes"),
                            ("X-Wovra-Object-Sha256", digest),
                            ("X-Wovra-Session-Generation", &gen_str),
                        ],
                    )
                    .await?;
                }
                Err((status, reason, msg)) => {
                    write_json_response(tls, status, reason, &json!({ "error": msg })).await?;
                }
            }
        }
        "GET" => {
            // Check session ownership in `object_session_ref` AND get object length without loading file!
            let lookup: std::result::Result<(usize, u64), (u16, &'static str, String)> = {
                let db = rt.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
                match db.object_session_generation(digest, &sess)? {
                    None => Err((404, "Not Found", "object not found in session".into())),
                    Some(obj_gen) => {
                        let cur_gen = db.session_feed_generation(&sess).max(obj_gen);
                        match db.objects.len(digest) {
                            Ok(n) => Ok((n as usize, cur_gen)),
                            Err(wovra_store::StoreError::Io(e))
                                if e.kind() == std::io::ErrorKind::NotFound =>
                            {
                                Err((404, "Not Found", "object not found".into()))
                            }
                            Err(e) => Err((500, "Internal Server Error", e.to_string())),
                        }
                    }
                }
            };
            let (total, session_gen) = match lookup {
                Ok(v) => v,
                Err((status, reason, msg)) => {
                    write_json_response(tls, status, reason, &json!({ "error": msg })).await?;
                    return Ok(());
                }
            };
            let gen_str = session_gen.to_string();

            if let Some(range_hdr) = head.header("range") {
                let Some((start, end_incl)) = parse_byte_range(range_hdr, total) else {
                    write_json_response(
                        tls,
                        416,
                        "Range Not Satisfiable",
                        &json!({ "error": "invalid byte range" }),
                    )
                    .await?;
                    return Ok(());
                };
                let capped_end = end_incl.min(start.saturating_add(OBJECT_CHUNK_BYTES - 1));
                let slice_len = capped_end - start + 1;
                let slice = {
                    let db = rt.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
                    db.objects.read_range(digest, start as u64, slice_len)?
                };
                let chunk_sha = hex(&sha256(&slice));
                let content_range = format!("bytes {start}-{capped_end}/{total}");
                write_response(
                    tls,
                    206,
                    "Partial Content",
                    &[
                        ("Content-Type", "application/octet-stream"),
                        ("Accept-Ranges", "bytes"),
                        ("Content-Range", &content_range),
                        ("X-Wovra-Chunk-Sha256", &chunk_sha),
                        ("X-Wovra-Object-Sha256", digest),
                        ("X-Wovra-Session-Generation", &gen_str),
                    ],
                    &slice,
                )
                .await?;
            } else {
                let bytes = {
                    let db = rt.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
                    db.objects.get(digest)?
                };
                let chunk_sha = hex(&sha256(&bytes));
                write_response(
                    tls,
                    200,
                    "OK",
                    &[
                        ("Content-Type", "application/octet-stream"),
                        ("Accept-Ranges", "bytes"),
                        ("X-Wovra-Chunk-Sha256", &chunk_sha),
                        ("X-Wovra-Object-Sha256", digest),
                        ("X-Wovra-Session-Generation", &gen_str),
                    ],
                    &bytes,
                )
                .await?;
            }
        }
        "PUT" => {
            if let Some(cr_hdr) = head.header("content-range") {
                // Resumable 1 MiB chunked upload.
                let Some((start, end_incl, total)) = parse_content_range_span(cr_hdr) else {
                    write_json_response(
                        tls,
                        400,
                        "Bad Request",
                        &json!({ "error": "malformed Content-Range header" }),
                    )
                    .await?;
                    return Ok(());
                };
                let expected_chunk_len = end_incl - start + 1;
                if total > MAX_OBJECT_BYTES || expected_chunk_len > OBJECT_CHUNK_BYTES {
                    write_json_response(
                        tls,
                        413,
                        "Payload Too Large",
                        &json!({ "error": "chunk or total object exceeds maximum limit" }),
                    )
                    .await?;
                    return Ok(());
                }
                let body = read_body(tls, head, OBJECT_CHUNK_BYTES).await?;
                if body.len() != expected_chunk_len {
                    write_json_response(
                        tls,
                        400,
                        "Bad Request",
                        &json!({ "error": "chunk length does not match Content-Range span" }),
                    )
                    .await?;
                    return Ok(());
                }
                let Some(expected_chunk_sha) = head.header("x-wovra-chunk-sha256") else {
                    write_json_response(
                        tls,
                        400,
                        "Bad Request",
                        &json!({ "error": "X-Wovra-Chunk-Sha256 required for chunked upload" }),
                    )
                    .await?;
                    return Ok(());
                };
                let actual_chunk_sha = hex(&sha256(&body));
                if !constant_time_eq(
                    actual_chunk_sha.as_bytes(),
                    expected_chunk_sha.trim().to_ascii_lowercase().as_bytes(),
                ) {
                    write_json_response(
                        tls,
                        400,
                        "Bad Request",
                        &json!({ "error": "ERR_INTEGRITY: chunk sha256 mismatch" }),
                    )
                    .await?;
                    return Ok(());
                }

                let (upload_key, upload_dir, part_path, stage_path) =
                    upload_staging_paths(&rt.home_dir, &identity.device, digest, &sess);
                let lock = rt.upload_lock_for(&upload_key);
                let _upload_guard = lock.lock().await;

                // P1-2: Check authorization and whether this `(digest, session)` is ALREADY
                // verified in ObjectStore + registered in HomeDb BEFORE checking `.part` offset!
                // This makes concurrent multi-chunk commits for the same key idempotent (200 OK, never 409).
                enum PreCheck {
                    AlreadyCommitted(u64, u64),
                    Unauthorized(&'static str),
                    Proceed,
                }
                let pre_check = {
                    let db = rt.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
                    let auth_ok = db.state().active_device(identity).is_some_and(|dev| {
                        (dev.roles.contains(&Role::Submit) || dev.roles.contains(&Role::Execute))
                            && dev.access.covers(&sess)
                    });
                    if !auth_ok {
                        PreCheck::Unauthorized("write authorization revoked before upload commit")
                    } else if let Some(session_gen) = db.object_session_generation(digest, &sess)?
                        && let Ok(existing_len) = db.objects.verify_existing(digest)
                        && existing_len == total as u64
                    {
                        PreCheck::AlreadyCommitted(existing_len, session_gen)
                    } else {
                        PreCheck::Proceed
                    }
                };
                match pre_check {
                    PreCheck::Unauthorized(msg) => {
                        let _ = fs::remove_file(&part_path);
                        let _ = fs::remove_file(&stage_path);
                        write_json_response(
                            tls,
                            403,
                            "Forbidden",
                            &json!({ "error": msg, "code": "PERMISSION_DENIED" }),
                        )
                        .await?;
                        return Ok(());
                    }
                    PreCheck::AlreadyCommitted(sz, session_gen) => {
                        let _ = fs::remove_file(&part_path);
                        let _ = fs::remove_file(&stage_path);
                        write_json_response(
                            tls,
                            200,
                            "OK",
                            &json!({ "sha256": digest, "size": sz, "session": sess, "session_generation": session_gen }),
                        )
                        .await?;
                        return Ok(());
                    }
                    PreCheck::Proceed => {}
                }

                enum StageOutcome {
                    NeedMore,
                    ReadyToCommit,
                    NonContiguous(usize),
                    IntegrityMismatch,
                    TransientIo(String),
                }

                // Recoverable `<key>.stage` from a previously failed publish:
                // - Strictly distinguish transient I/O errors (`Err(e)`) from genuine content/length
                //   mismatch (`Ok(false)`).
                // - On ANY `.stage` stat/open/read I/O error or `.stage -> .part` restore rename
                //   failure, preserve `<key>.stage` untouched, NEVER create/open an empty `.part`,
                //   NEVER delete `<key>.stage` merely because `.part` exists, and return HTTP 503!
                let stage_pre = match fs::symlink_metadata(&stage_path) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => StageOutcome::NeedMore,
                    Err(e) => {
                        StageOutcome::TransientIo(format!("recoverable stage stat failed transiently: {e}"))
                    }
                    Ok(_) => {
                        let verify_res = if rt.fail_stage_read_for_test.load(Ordering::SeqCst) {
                            Err(std::io::Error::new(
                                std::io::ErrorKind::PermissionDenied,
                                "injected transient .stage read I/O error",
                            ))
                        } else {
                            verify_file_sha256_and_len(&stage_path, digest, total)
                        };
                        match verify_res {
                            Err(e) => StageOutcome::TransientIo(format!(
                                "recoverable stage read/verify failed transiently: {e}"
                            )),
                            Ok(true) => {
                                if end_incl + 1 == total {
                                    let _ = fs::remove_file(&part_path);
                                    StageOutcome::ReadyToCommit
                                } else {
                                    // Verified full `.stage` already exists; restore to `.part`
                                    // without ever deleting `.stage` on failure!
                                    if part_path.exists()
                                        && let Err(e) = fs::remove_file(&part_path)
                                        && e.kind() != std::io::ErrorKind::NotFound
                                    {
                                        StageOutcome::TransientIo(format!(
                                            "stale part cleanup before stage restore failed: {e}"
                                        ))
                                    } else if let Err(e) = fs::rename(&stage_path, &part_path) {
                                        StageOutcome::TransientIo(format!(
                                            "stage restore rename failed transiently: {e}"
                                        ))
                                    } else {
                                        StageOutcome::NeedMore
                                    }
                                }
                            }
                            Ok(false) => {
                                // Only delete `.stage` when cleanly confirmed corrupt/mismatched!
                                if let Err(e) = fs::remove_file(&stage_path)
                                    && e.kind() != std::io::ErrorKind::NotFound
                                {
                                    StageOutcome::TransientIo(format!(
                                        "corrupt stage removal failed transiently: {e}"
                                    ))
                                } else {
                                    StageOutcome::NeedMore
                                }
                            }
                        }
                    }
                };

                let stage_outcome = match stage_pre {
                    StageOutcome::ReadyToCommit => StageOutcome::ReadyToCommit,
                    StageOutcome::TransientIo(msg) => StageOutcome::TransientIo(msg),
                    _ => {
                        fs::create_dir_all(&upload_dir)?;
                        let mut f = OpenOptions::new()
                            .create(true)
                            .truncate(false)
                            .read(true)
                            .write(true)
                            .open(&part_path)?;
                        let cur_len = f.metadata()?.len() as usize;
                        if start > cur_len {
                            StageOutcome::NonContiguous(cur_len)
                        } else {
                            f.seek(SeekFrom::Start(start as u64))?;
                            f.write_all(&body)?;
                            f.sync_all()?;
                            if end_incl + 1 < total {
                                StageOutcome::NeedMore
                            } else {
                                // Final chunk received: verify whole-file SHA-256 on disk before commit.
                                f.set_len(total as u64)?;
                                f.sync_all()?;
                                f.seek(SeekFrom::Start(0))?;
                                let mut hasher = <sha2::Sha256 as sha2::Digest>::new();
                                let mut buf = [0u8; 64 * 1024];
                                loop {
                                    let n = f.read(&mut buf)?;
                                    if n == 0 {
                                        break;
                                    }
                                    sha2::Digest::update(&mut hasher, &buf[..n]);
                                }
                                let actual_full = hex(hasher.finalize().as_slice());
                                drop(f);
                                if !constant_time_eq(actual_full.as_bytes(), digest.as_bytes()) {
                                    let _ = fs::remove_file(&part_path);
                                    StageOutcome::IntegrityMismatch
                                } else {
                                    // Move `.part` to deterministic recoverable `<key>.stage` under `_upload_guard`.
                                    match fs::rename(&part_path, &stage_path) {
                                        Ok(()) => StageOutcome::ReadyToCommit,
                                        Err(e) => StageOutcome::TransientIo(format!(
                                            "staging rename failed transiently: {e}"
                                        )),
                                    }
                                }
                            }
                        }
                    }
                };

                match stage_outcome {
                    StageOutcome::NeedMore => {
                        write_json_response(
                            tls,
                            202,
                            "Accepted",
                            &json!({ "received_through": end_incl + 1, "total": total }),
                        )
                        .await?;
                    }
                    StageOutcome::NonContiguous(cur_len) => {
                        write_json_response(
                            tls,
                            409,
                            "Conflict",
                            &json!({ "error": "non-contiguous chunk offset", "received_through": cur_len }),
                        )
                        .await?;
                    }
                    StageOutcome::IntegrityMismatch => {
                        write_json_response(
                            tls,
                            400,
                            "Bad Request",
                            &json!({ "error": "ERR_INTEGRITY: assembled object sha256 mismatch" }),
                        )
                        .await?;
                    }
                    StageOutcome::TransientIo(msg) => {
                        write_json_response(tls, 503, "Service Unavailable", &json!({ "error": msg }))
                            .await?;
                    }
                    StageOutcome::ReadyToCommit => {
                        enum CommitReply {
                            Ok(u64, u64),
                            Forbidden(&'static str),
                            TransientIo(String),
                            Corrupt(String),
                        }
                        let commit_res = {
                            let mut db =
                                rt.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
                            let auth_ok = db.state().active_device(identity).is_some_and(|dev| {
                                (dev.roles.contains(&Role::Submit) || dev.roles.contains(&Role::Execute))
                                    && dev.access.covers(&sess)
                            });
                            if !auth_ok {
                                let _ = fs::remove_file(&stage_path);
                                let _ = fs::remove_file(&part_path);
                                CommitReply::Forbidden("write authorization revoked before upload commit")
                            } else {
                                match db.objects.commit_staged_file(digest, &stage_path) {
                                    Ok(sz) => match db.register_object_for_session(digest, sz, &sess) {
                                        Ok(session_gen) => {
                                            let _ = fs::remove_file(&part_path);
                                            let _ = fs::remove_file(&stage_path);
                                            CommitReply::Ok(sz, session_gen)
                                        }
                                        Err(wovra_store::StoreError::Io(e)) => {
                                            CommitReply::TransientIo(e.to_string())
                                        }
                                        Err(e) => CommitReply::Corrupt(e.to_string()),
                                    },
                                    Err(wovra_store::StoreError::Io(e)) => {
                                        // Preserve recoverable `<key>.stage` on publish I/O failure!
                                        CommitReply::TransientIo(e.to_string())
                                    }
                                    Err(e) => {
                                        // Preserve `<key>.stage` when target is invalid/corrupt!
                                        CommitReply::Corrupt(e.to_string())
                                    }
                                }
                            }
                        };
                        match commit_res {
                            CommitReply::Ok(sz, session_gen) => {
                                write_json_response(
                                    tls,
                                    200,
                                    "OK",
                                    &json!({ "sha256": digest, "size": sz, "session": sess, "session_generation": session_gen }),
                                )
                                .await?;
                            }
                            CommitReply::Forbidden(msg) => {
                                write_json_response(
                                    tls,
                                    403,
                                    "Forbidden",
                                    &json!({ "error": msg, "code": "PERMISSION_DENIED" }),
                                )
                                .await?;
                            }
                            CommitReply::TransientIo(msg) => {
                                write_json_response(
                                    tls,
                                    503,
                                    "Service Unavailable",
                                    &json!({ "error": format!("object publish transiently failed: {msg}") }),
                                )
                                .await?;
                            }
                            CommitReply::Corrupt(msg) => {
                                write_json_response(
                                    tls,
                                    500,
                                    "Internal Server Error",
                                    &json!({ "error": format!("object publish failed: {msg}") }),
                                )
                                .await?;
                            }
                        }
                    }
                }
                return Ok(());
            }

            // Single-shot PUT (<= MAX_OBJECT_BYTES).
            let body = read_body(tls, head, MAX_OBJECT_BYTES).await?;
            let actual = hex(&sha256(&body));
            if !constant_time_eq(actual.as_bytes(), digest.as_bytes()) {
                write_json_response(
                    tls,
                    400,
                    "Bad Request",
                    &json!({ "error": "ERR_INTEGRITY: uploaded object sha256 mismatch" }),
                )
                .await?;
                return Ok(());
            }
            let (upload_key, _, part_path, stage_path) =
                upload_staging_paths(&rt.home_dir, &identity.device, digest, &sess);
            let lock = rt.upload_lock_for(&upload_key);
            let _upload_guard = lock.lock().await;
            // Re-verify write permission before commit.
            enum SingleCommitReply {
                Ok(String, u64),
                Forbidden(&'static str),
                TransientIo(String),
                Corrupt(String),
            }
            let commit_res = {
                let mut db = rt.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
                let auth_ok = db.state().active_device(identity).is_some_and(|dev| {
                    (dev.roles.contains(&Role::Submit) || dev.roles.contains(&Role::Execute))
                        && dev.access.covers(&sess)
                });
                if !auth_ok {
                    let _ = fs::remove_file(&part_path);
                    let _ = fs::remove_file(&stage_path);
                    SingleCommitReply::Forbidden("write authorization revoked before upload commit")
                } else {
                    match db.put_object_for_session(&body, &sess) {
                        Ok((stored, session_gen)) => {
                            let _ = fs::remove_file(&part_path);
                            let _ = fs::remove_file(&stage_path);
                            SingleCommitReply::Ok(stored, session_gen)
                        }
                        Err(wovra_store::StoreError::Io(e)) => SingleCommitReply::TransientIo(e.to_string()),
                        Err(e) => SingleCommitReply::Corrupt(e.to_string()),
                    }
                }
            };
            match commit_res {
                SingleCommitReply::Ok(stored, session_gen) => {
                    write_json_response(
                        tls,
                        200,
                        "OK",
                        &json!({ "sha256": stored, "size": body.len(), "session": sess, "session_generation": session_gen }),
                    )
                    .await?;
                }
                SingleCommitReply::Forbidden(msg) => {
                    write_json_response(
                        tls,
                        403,
                        "Forbidden",
                        &json!({ "error": msg, "code": "PERMISSION_DENIED" }),
                    )
                    .await?;
                }
                SingleCommitReply::TransientIo(msg) => {
                    write_json_response(
                        tls,
                        503,
                        "Service Unavailable",
                        &json!({ "error": format!("object publish transiently failed: {msg}") }),
                    )
                    .await?;
                }
                SingleCommitReply::Corrupt(msg) => {
                    write_json_response(
                        tls,
                        500,
                        "Internal Server Error",
                        &json!({ "error": format!("object publish failed: {msg}") }),
                    )
                    .await?;
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn parse_byte_range(header: &str, total: usize) -> Option<(usize, usize)> {
    if total == 0 {
        return None;
    }
    let spec = header.trim().strip_prefix("bytes=")?;
    let (s, e) = spec.split_once('-')?;
    let start: usize = s.trim().parse().ok()?;
    if start >= total {
        return None;
    }
    let end = if e.trim().is_empty() { total - 1 } else { e.trim().parse::<usize>().ok()?.min(total - 1) };
    if end < start {
        return None;
    }
    Some((start, end))
}

fn validate_device_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 64
        || !id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(NetError::Invalid(format!("invalid device_id {id:?}")));
    }
    Ok(())
}

fn decode_hex_32(hex_str: &str) -> Result<[u8; 32]> {
    let s = hex_str.trim();
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(NetError::Invalid("params_digest_hex must be 64 hex chars".into()));
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
            .map_err(|_| NetError::Invalid("invalid hex byte".into()))?;
    }
    Ok(out)
}

fn device_summary(d: &Device, connected: bool) -> DeviceSummary {
    let (all_sessions, allowed_sessions) = match &d.access {
        Access::All => (true, vec![]),
        Access::Only(set) => (false, set.iter().cloned().collect()),
    };
    DeviceSummary {
        device_id: d.id.clone(),
        user: d.user.clone(),
        roles: d.roles.iter().map(|r| role_to_str(*r).to_owned()).collect(),
        all_sessions,
        allowed_sessions,
        session_access: SessionAccessSpec::from_access(&d.access),
        revoked: d.revoked,
        connected,
        is_local_operator: d.id == LOCAL_OPERATOR_DEVICE,
    }
}

pub fn role_to_str(r: Role) -> &'static str {
    match r {
        Role::Read => "Read",
        Role::Submit => "Submit",
        Role::Execute => "Execute",
        Role::Approve => "Approve",
        Role::Manage => "Manage",
    }
}

pub fn parse_role(s: &str) -> Result<Role> {
    match s.trim().to_ascii_lowercase().as_str() {
        "read" => Ok(Role::Read),
        "submit" => Ok(Role::Submit),
        "execute" => Ok(Role::Execute),
        "approve" => Ok(Role::Approve),
        "manage" => Ok(Role::Manage),
        other => Err(NetError::Invalid(format!("unknown role {other:?}"))),
    }
}

fn home_mode_str(m: HomeMode) -> &'static str {
    match m {
        HomeMode::Active => "active",
        HomeMode::RestoredReadOnly => "restored_read_only",
        HomeMode::Sealed => "sealed",
        HomeMode::Unspecified => "unspecified",
    }
}

fn task_state_str(s: TaskState) -> &'static str {
    match s {
        TaskState::Queued => "queued",
        TaskState::Leased => "leased",
        TaskState::Claimed => "claimed",
        TaskState::Running => "running",
        TaskState::WaitingInput => "waiting_input",
        TaskState::WaitingApproval => "waiting_approval",
        TaskState::PauseRequested => "pause_requested",
        TaskState::Paused => "paused",
        TaskState::CancelRequested => "cancel_requested",
        TaskState::Reconciling => "reconciling",
        TaskState::Verifying => "verifying",
        TaskState::Succeeded => "succeeded",
        TaskState::Failed => "failed",
        TaskState::Cancelled => "cancelled",
        TaskState::Unspecified => "unspecified",
    }
}

fn approval_state_str(s: ApprovalState) -> &'static str {
    match s {
        ApprovalState::Pending => "pending",
        ApprovalState::Approved => "approved",
        ApprovalState::Refused => "denied",
        ApprovalState::Consumed => "consumed",
        ApprovalState::Invalidated => "invalidated",
        ApprovalState::Unspecified => "unspecified",
    }
}

fn wire_job_kind(kind: wovra_store::VerificationJobKind) -> VerificationJobKind {
    use wovra_store::VerificationJobKind as Stored;
    match kind {
        Stored::NodeVerify => VerificationJobKind::NodeVerify,
        Stored::ComposeBaseline => VerificationJobKind::ComposeBaseline,
        Stored::BuildCandidate => VerificationJobKind::BuildCandidate,
        Stored::IntegrateGraph => VerificationJobKind::IntegrateGraph,
    }
}

fn wire_job_identity(job: &wovra_store::VerificationJobIdentity) -> VerificationJobIdentity {
    VerificationJobIdentity {
        home_id: job.home_id.clone(),
        home_epoch: job.home_epoch,
        job_kind: wire_job_kind(job.job_kind),
        graph_id: job.graph_id.clone(),
        graph_version: job.graph_version,
        node_id: job.node_id.clone(),
        task_id: job.task_id.clone(),
        attempt_id: job.attempt_id.clone(),
        task_rev: job.task_rev,
        manifest_digest: job.manifest_digest.clone(),
        job_gen: job.job_gen,
        assignment_id: job.assignment_id.clone(),
        verifier_device_id: job.verifier_device_id.clone(),
        policy_generation: job.policy_generation,
        input_digest: job.input_digest.clone(),
    }
}

fn restore_refusal(refusal: RestoreRefusal, current_rev: u64) -> NetError {
    match refusal {
        RestoreRefusal::InvalidProof(_) => NetError::PermissionDenied(refusal.to_string()),
        _ => NetError::VersionConflict { current_rev, message: refusal.to_string() },
    }
}

fn build_approval_view(
    db: &HomeDb,
    a: &wovra_core::home::Approval,
    session: String,
) -> Result<CachedApproval> {
    let meta = db.get_approval_meta(&a.id)?;
    let eff = db.state().effects.get(&a.action_id);
    let title = meta
        .as_ref()
        .map(|m| m.title.clone())
        .or_else(|| eff.map(|e| e.kind.clone()))
        .unwrap_or_else(|| a.action_id.clone());
    let summary = meta
        .as_ref()
        .map(|m| m.summary.clone())
        .or_else(|| eff.map(|e| e.target.clone()))
        .unwrap_or_default();
    let diff_preview = meta.as_ref().map(|m| m.diff_preview.clone()).unwrap_or_default();
    Ok(CachedApproval {
        approval_id: a.id.clone(),
        task_id: a.task.clone(),
        action_id: a.action_id.clone(),
        session,
        title,
        summary,
        diff_preview,
        params_digest_hex: hex(&a.params_digest),
        policy_generation: a.policy_generation,
        expires_at_ms: a.expires_at_wall_ms,
        status: approval_state_str(a.state).to_owned(),
        metadata_v2: None,
        decided_by: a.decided_by.clone(),
    })
}

fn effect_approval_session_known(db: &HomeDb, approval: &CachedApproval) -> Result<bool> {
    Ok(!approval.session.is_empty()
        && (approval.task_id.is_empty()
            || db.task_session(&approval.task_id)?.as_deref() == Some(&approval.session)))
}

fn error_from_proto(e: &v1::Error) -> NetError {
    match ErrorCode::try_from(e.code).unwrap_or(ErrorCode::Unspecified) {
        ErrorCode::VersionConflict => {
            NetError::VersionConflict { current_rev: e.current_rev, message: e.message.clone() }
        }
        ErrorCode::Revoked => {
            if let Ok(Feed::Session(s)) = e.ref_id.parse::<Feed>() {
                NetError::SessionLocked { session: s, message: e.message.clone() }
            } else {
                NetError::DeviceRevoked(e.message.clone())
            }
        }
        ErrorCode::PermissionDenied => NetError::PermissionDenied(e.message.clone()),
        ErrorCode::NotFound => NetError::NotFound(e.message.clone()),
        _ => NetError::Invalid(format!("{}: {}", e.code, e.message)),
    }
}

#[cfg(test)]
mod effect_tests {
    use super::*;
    use crate::{HttpEffectMethod, HttpEffectPayload};
    use wovra_core::home::{
        CanonicalEffectRequest, EffectKind, EffectSubject, EffectV2, RemoteOutcome, binding_digest,
    };

    #[tokio::test]
    async fn external_send_commits_once_and_ambiguous_404_freezes_the_intent() {
        let dir = tempfile::tempdir().unwrap();
        let mut server = HomeServer::start(HomeServerConfig::local(dir.path(), "ws-effect")).await.unwrap();
        server.effect_task.take().unwrap().abort();
        let runtime = server.runtime();
        let remote = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = format!("http://{}/hook", remote.local_addr().unwrap());
        let body = b"fixture event";
        let request = CanonicalEffectRequest {
            kind: EffectKind::ExternalRemote,
            target: target.clone(),
            expected_old: "fixture-etag".into(),
            canonical_payload: serde_json::to_vec(&HttpEffectPayload {
                method: HttpEffectMethod::Post,
                body: body.to_vec(),
            })
            .unwrap(),
            origin_call_id: "fixture-call".into(),
            durable_call_seq: 1,
        };
        let task_id = "fixture-task";
        let action_id = "fixture-effect";
        let reserved = {
            let mut db = runtime.db.lock().unwrap();
            let now = runtime.now();
            let local = Identity { workspace: "ws-effect".into(), device: LOCAL_OPERATOR_DEVICE.into() };
            let apply = |db: &mut HomeDb, body| {
                db.handle(&Input::Message { from: local.clone(), body }, now).unwrap()
            };
            let frame = freeze_command(
                "fixture-submit",
                Kind::Submit(v1::Submit {
                    task: task_id.into(),
                    session: "main".into(),
                    text: "Call test fixture".into(),
                    budget_units: 3,
                    ..Default::default()
                }),
            )
            .unwrap();
            apply(&mut db, Body::Command(frame));
            db.set_clearance(task_id, Ok(BTreeSet::new()));
            let lease = apply(&mut db, Body::Heartbeat(v1::Heartbeat { capabilities: vec![], slots: 1 }))
                .send
                .into_iter()
                .find_map(|(_, reply)| match reply {
                    Body::Lease(lease) => lease.r#ref,
                    _ => None,
                })
                .expect("fixture task should have an active lease");
            apply(&mut db, Body::Claimed(v1::Claimed { r#ref: Some(lease.clone()), echo: 1 }));
            apply(&mut db, Body::Started(v1::Started { r#ref: Some(lease), echo: 1 }));
            assert_eq!(db.state().tasks[task_id].state, TaskState::Running);

            let subject = EffectSubject::Task(task_id.into());
            let effect = EffectV2 {
                action_id: action_id.into(),
                intent_key: request.intent_key(&subject),
                canonical_request: Some(request.clone()),
                kind: EffectKind::ExternalRemote,
                subject,
                session: "main".into(),
                target,
                expected_old: request.expected_old.clone(),
                params_digest: request.canonical_params_digest(),
                trust: v1::VerificationTrust::IndependentVerified,
                publish: None,
                state: v1::EffectState::Authorized,
                approval: Some("ap/1.1".into()),
                bound_policy_generation: db.state().ws().policy_generation,
                bound_expires_at_ms: now.wall_ms + 30_000,
                send_gen: 0,
                receipt: String::new(),
            };
            let (object, _) = db
                .put_object_with_kind(
                    &serde_json::to_vec(&request).unwrap(),
                    "main",
                    ObjectKind::EffectRequest,
                )
                .unwrap();
            db.connection().execute(
                "INSERT INTO effect_v2 (effect_id, intent_key, session, task_id, kind, state, params_digest, request_object, rev)
                 VALUES (?1, ?2, 'main', ?3, 1, 2, ?4, ?5, 1)",
                rusqlite::params![action_id, effect.intent_key, task_id, &effect.params_digest[..], object],
            ).unwrap();
            db.connection().execute(
                "INSERT INTO approval_v2 (approval_id, effect_id, binding_digest, policy_generation, expires_at_ms, state, decided_by, body)
                 VALUES ('ap/1.1', ?1, ?2, ?3, ?4, 2, ?5, ?6)",
                rusqlite::params![
                    action_id, &binding_digest(&effect)[..], effect.bound_policy_generation as i64, effect.bound_expires_at_ms as i64,
                    LOCAL_OPERATOR_DEVICE, json!({ "verification_trust": 1 }).to_string()
                ],
            ).unwrap();
            db.state().ws().budget_reserved
        };

        let responder = tokio::spawn(async move {
            let (mut stream, _) = remote.accept().await.unwrap();
            let head = read_request_head(&mut stream).await.unwrap();
            assert_eq!(head.method, "POST");
            assert_eq!(head.path_and_query().0, "/hook");
            assert_eq!(head.header("if-match"), Some("fixture-etag"));
            assert_eq!(head.header("x-wovra-send-generation"), Some("1"));
            assert_eq!(read_body(&mut stream, &head, 64).await.unwrap(), body);
            write_response(&mut stream, 404, "Not Found", &[], b"index not caught up").await.unwrap();
        });
        let executor = ExternalEffectExecutor::default();
        let (first, second) = tokio::join!(
            runtime.execute_authorized_external(action_id, &executor),
            runtime.execute_authorized_external(action_id, &executor),
        );
        assert!(matches!(
            (first, second),
            (Ok(RemoteOutcome::NoResponse), Err(NetError::VersionConflict { .. }))
                | (Err(NetError::VersionConflict { .. }), Ok(RemoteOutcome::NoResponse))
        ));
        responder.await.unwrap();
        assert!(runtime.execute_authorized_external(action_id, &executor).await.is_err());
        let approval = runtime.get_approval_view("ap/1.1").unwrap().unwrap();
        assert_eq!(approval.status, "consumed");
        assert_eq!(approval.metadata_v2.unwrap().send_gen, Some(1));
        {
            let db = runtime.db.lock().unwrap();
            assert_eq!(db.state().ws().budget_reserved, reserved);
            assert_eq!(db.state().unified.effects[action_id].state, v1::EffectState::Unknown);
        }
        server.stop().await;
    }
}
