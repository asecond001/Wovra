//! `wovrad`: local background daemon holding a Wovra Replica and serving
//! desktop clients over an owner-only local transport using varint
//! length-prefixed `local.proto` frames.
//!
//! One daemon serves exactly one `(account, workspace, replica)` for its whole lifetime.

#[allow(clippy::all)]
pub mod local_v1 {
    include!(concat!(env!("OUT_DIR"), "/wovra.local.v1.rs"));
}

mod attachments;
mod cli;
mod egress;
mod events;
mod git_github;
mod handoff;
mod home_relay;
mod import_rpc;
mod m1_rpc;
mod m2_rpc;
mod m3_rpc;
mod model_catalog;
mod onboarding;
mod presence;
mod provider_auth;
mod pty_manager;
mod redaction;
mod role;
mod shared_sessions;
mod task_gate;
mod team_orchestrator;
mod team_store;
mod transport;
mod turns;
mod v2_rpc;
mod v2_store;
pub use shared_sessions::AdoptedSessions;

pub use events::EventBus;
pub use home_relay::{CloudHomeConnector, CloudTrustBoundary, UnconfiguredCloudHome};
pub use onboarding::{AccountServiceConfig, OnboardingHost, SecretStore};
pub use role::{DaemonRoleMode, RoleBinding, RoleGuard};
pub use transport::{
    LocalConnection, LocalListener, constant_time_token_eq, is_valid_windows_pipe_name,
    windows_default_pipe_name, windows_token_state_dir,
};

use local_v1::{
    Block, BlockAuthor, BlockChange, BlockChangeKind, BubbleResponse, BubbleState, BubblesResponse,
    CancelOutcome, CancelResponse, DraftResponse, ErrorResponse, FrameResponse, FramesResponse,
    LocalErrorCode, LocalRequest, LocalResponse, M1CallResponse, NextKind, NextResponse, OkResponse,
    OrdRange, PageResponse, PendingBubble, PingResponse, SaveDraftResponse, ScrubResponse, StatsResponse,
    local_request::Body as ReqBody, local_response::Body as ResBody,
};
use prost::Message;
use serde::Deserialize;
use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{Semaphore, broadcast, mpsc, oneshot},
};
use wovra_client::{
    BlockAuthor as CAuthor, BlockChangeKind as CChangeKind, BubbleState as CBubbleState,
    CancelOutcome as CCancelOutcome, ClientError, ClientNext, FollowUpRequest, OpenConfig, Owner,
    PendingBubble as CPendingBubble, Queued, SendRequest, WovraClient,
};
use wovra_m1::{
    AdapterSettings, AuthenticatedSession, CodexConfig, EngineConfig, ErrorCode, M1Engine, M1Error,
    RunLimits, WorkspaceGuard,
    util::{ensure_private_dir, sha256_hex, validate_id},
};
use wovra_store::{StoreError, replica_origin};

/// Upper bound for one local IPC frame (4 MiB; covers a 200-block page safely).
pub const MAX_LOCAL_FRAME: usize = 4 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum IpcError {
    #[error("io: {0}")]
    Io(#[from] io::Error),
    #[error("decode: {0}")]
    Decode(#[from] prost::DecodeError),
    #[error("frame length {len} exceeds maximum {max}")]
    FrameTooLarge { len: usize, max: usize },
    #[error("malformed varint length prefix")]
    MalformedLength,
    #[error("unexpected EOF")]
    Eof,
}

/// Encodes one protobuf message with a varint length prefix.
pub fn encode_frame<M: Message>(msg: &M) -> Result<Vec<u8>, IpcError> {
    let payload = msg.encode_to_vec();
    if payload.len() > MAX_LOCAL_FRAME {
        return Err(IpcError::FrameTooLarge { len: payload.len(), max: MAX_LOCAL_FRAME });
    }
    let mut out = Vec::with_capacity(5 + payload.len());
    prost::encoding::encode_varint(payload.len() as u64, &mut out);
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Reads one varint length-prefixed protobuf message, rejecting oversized frames
/// before allocating their payload buffer.
pub async fn read_frame<R: AsyncRead + Unpin, M: Message + Default>(
    reader: &mut R,
) -> Result<Option<M>, IpcError> {
    let mut len: u64 = 0;
    let mut shift = 0u32;
    for i in 0..5 {
        let mut b = [0u8; 1];
        match reader.read(&mut b).await? {
            0 if i == 0 => return Ok(None),
            0 => return Err(IpcError::Eof),
            _ => {}
        }
        len |= u64::from(b[0] & 0x7f) << shift;
        if b[0] & 0x80 == 0 {
            let len = len as usize;
            if len > MAX_LOCAL_FRAME {
                return Err(IpcError::FrameTooLarge { len, max: MAX_LOCAL_FRAME });
            }
            let mut buf = vec![0u8; len];
            reader.read_exact(&mut buf).await?;
            return Ok(Some(M::decode(&buf[..])?));
        }
        shift += 7;
    }
    Err(IpcError::MalformedLength)
}

pub async fn write_frame<W: AsyncWrite + Unpin, M: Message>(writer: &mut W, msg: &M) -> Result<(), IpcError> {
    let frame = encode_frame(msg)?;
    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(())
}

/// Where the replica of one account's workspace lives unless a path was given. The directory
/// name is a digest, so names that differ only in case stay apart on every file system.
pub fn default_replica_path(base: &Path, account: &str, workspace: &str) -> PathBuf {
    let key = sha256_hex(serde_json::json!([account, workspace]).to_string().as_bytes());
    base.join("replicas").join(&key[..32]).join("replica.db")
}

/// What a daemon serves. Fixed at launch.
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub db_path: PathBuf,
    pub socket_path: PathBuf,
    pub workspace: String,
    pub account: String,
    /// Project directory for tasks and the terminal. Without it both refuse to run.
    pub workspace_dir: Option<PathBuf>,
    /// The user confirmed that a replica holding data without a recorded owner is this account's.
    pub claim_replica: bool,
    /// The user confirmed that the workspace moved to another directory or repository.
    pub rebind_workspace: bool,
    /// Private state directory. Default: `wovra-state` next to the replica.
    pub state_dir: Option<PathBuf>,
    /// Role of this daemon. Default: the one already recorded for this account's workspace,
    /// or [`DaemonRoleMode::EmbeddedHome`] if nothing here points to an earlier Home.
    pub mode: Option<DaemonRoleMode>,
    /// Identity file of the remote Home this device is paired with, if any.
    pub remote_home_identity: Option<PathBuf>,
    pub codex: CodexConfig,
    pub limits: RunLimits,
    /// The other agents and the provider programs. Default: what this computer has.
    pub agents: Option<AgentHost>,
    /// Account service, secure storage and cloud connector. Default: what this computer has.
    pub onboarding: Option<OnboardingHost>,
}

/// Agents and logins that are named instead of looked for, e.g. in tests.
#[derive(Debug, Clone)]
pub struct AgentHost {
    pub settings: AdapterSettings,
    /// Provider programs by provider (`antigravity`, `codex`, `claude`).
    pub binaries: Vec<(&'static str, PathBuf)>,
    /// Directory with `codex/auth.json`, `claude/.credentials.json` and API keys as files in
    /// `api-keys`.
    pub logins: PathBuf,
}

impl DaemonConfig {
    pub fn new(
        db_path: impl Into<PathBuf>,
        workspace: impl Into<String>,
        socket_path: impl Into<PathBuf>,
    ) -> Self {
        Self {
            db_path: db_path.into(),
            socket_path: socket_path.into(),
            workspace: workspace.into(),
            account: "local".into(),
            workspace_dir: None,
            claim_replica: false,
            rebind_workspace: false,
            state_dir: None,
            mode: None,
            remote_home_identity: std::env::var_os("WOVRA_REMOTE_HOME_IDENTITY")
                .filter(|v| !v.to_string_lossy().trim().is_empty())
                .map(PathBuf::from),
            codex: CodexConfig::default(),
            limits: RunLimits::default(),
            agents: None,
            onboarding: None,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error("{0}")]
    Engine(#[from] M1Error),
    #[error("{0}")]
    Replica(#[from] ClientError),
    #[error("{0}")]
    Io(#[from] io::Error),
}

/// Slow methods running at once across all clients.
const MAX_SLOW_CALLS: usize = 16;
/// Requests a client may queue before the daemon stops reading from it.
const QUEUE: usize = 64;

/// Default safety lease duration for `draining_for_update` before automatic release if the
/// caller does not renew or proceed to `daemon.shutdown` (P0-2).
const DEFAULT_DRAIN_LEASE_TTL: Duration = Duration::from_secs(60);

struct DrainState {
    owner_conn_id: Option<u64>,
    expires_at: Option<Instant>,
    lease_seq: u64,
    shutting_down: bool,
    lease_ttl: Duration,
}

impl Default for DrainState {
    fn default() -> Self {
        Self {
            owner_conn_id: None,
            expires_at: None,
            lease_seq: 0,
            shutting_down: false,
            lease_ttl: DEFAULT_DRAIN_LEASE_TTL,
        }
    }
}

/// The open replica and workbench engine of one workspace.
pub struct DaemonState {
    client: Arc<WovraClient>,
    /// The local authority over graphs, memory and policy. A replica has none.
    m1: Option<Arc<M1Engine>>,
    account: String,
    workspace_dir: Option<PathBuf>,
    m2: Arc<m2_rpc::M2HomeManager>,
    m3: Arc<m3_rpc::M3Manager>,
    v2: Arc<v2_rpc::V2Manager>,
    events: Arc<EventBus>,
    socket_path: PathBuf,
    state_root: PathBuf,
    daemon_instance_id: String,
    gate: Arc<task_gate::TaskGate>,
    drain_state: StdMutex<DrainState>,
    conn_seq: AtomicU64,
    shutdown_tx: StdMutex<Option<oneshot::Sender<()>>>,
    slow_calls: Arc<Semaphore>,
    /// Keeps the role claimed for as long as this daemon runs.
    mode: DaemonRoleMode,
    role: StdMutex<RoleGuard>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdatePreflightParams {
    #[serde(default)]
    pause_new_tasks: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DaemonShutdownParams {
    daemon_instance_id: String,
    #[serde(default)]
    force_with_active_tasks: bool,
}

impl DaemonState {
    /// The database and the state directory of a daemon, unless they belong to somebody else.
    fn locate(config: &DaemonConfig) -> Result<(PathBuf, PathBuf), StartError> {
        let file = config.db_path.file_name().ok_or_else(|| {
            M1Error::new(
                ErrorCode::InvalidArgument,
                format!("{} names no database file", config.db_path.display()),
            )
        })?;
        let parent = config.db_path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        fs::create_dir_all(parent)?;
        // One spelling of the path, so the binding check cannot be confused by aliases.
        let parent = fs::canonicalize(parent)?;
        let db_path = parent.join(file);
        validate_id("workspace", &config.workspace)?;
        validate_id("account", &config.account)?;
        let state_root = config.state_dir.clone().unwrap_or_else(|| parent.join("wovra-state"));
        let origin = replica_origin(&db_path).map_err(ClientError::from)?;
        if let Some(o) = origin.and_then(|o| o.owner)
            && (o.account_id != config.account || o.workspace_id != config.workspace)
        {
            return Err(ClientError::from(StoreError::OtherOwner).into());
        }
        Ok((db_path, state_root))
    }

    /// Takes over the sessions all accounts and workspaces shared at first, because the user says
    /// that they are this one's. Refused while its daemon runs.
    pub fn adopt_shared_sessions(config: DaemonConfig) -> Result<AdoptedSessions, StartError> {
        let (db_path, state_root) = Self::locate(&config)?;
        let binding = RoleBinding {
            account: &config.account,
            workspace: &config.workspace,
            replica_path: &db_path,
            remote_identity: config.remote_home_identity.as_deref(),
        };
        let _not_running = RoleGuard::claim(&state_root, &binding, config.mode)?;
        Ok(shared_sessions::adopt(&state_root, &binding, config.workspace_dir.as_deref())?)
    }

    /// Settles the role first, before anything is opened for writing, then opens the replica.
    /// If that belongs to somebody else, nothing is created for this account. Only a daemon
    /// that is itself a Home then opens the workspace engine, which recovers its state.
    /// Opens everything of a binding and writes its role down, for whoever cannot fail after that.
    pub fn open(config: DaemonConfig) -> Result<Arc<Self>, StartError> {
        let state = Self::open_launching(config)?;
        state.keep_role()?;
        Ok(state)
    }

    /// Like `open`, but the role is not on record before `keep_role`. Until then the launch may
    /// still fail without deciding what this machine is.
    pub fn open_launching(config: DaemonConfig) -> Result<Arc<Self>, StartError> {
        let (db_path, state_root) = Self::locate(&config)?;
        let remote_identity = config.remote_home_identity.clone();
        let binding = RoleBinding {
            account: &config.account,
            workspace: &config.workspace,
            replica_path: &db_path,
            remote_identity: remote_identity.as_deref(),
        };
        let home_dir = binding.home_dir(&state_root);
        let role = RoleGuard::claim(&state_root, &binding, config.mode)?;
        let mode = role.mode();
        let owner = Owner { account_id: config.account.clone(), workspace_id: config.workspace.clone() };
        let client = Arc::new(WovraClient::open_with(
            &db_path,
            OpenConfig {
                workspace: config.workspace.clone(),
                owner: Some(owner),
                claim: config.claim_replica,
                // P1-1: Built-in desktop HomeLocal operator does not apply 24h mobile offline lockout.
                enforce_offline_grant: false,
                ..OpenConfig::default()
            },
        )?);
        let draining_for_update = Arc::new(AtomicBool::new(false));
        let instance_bytes = wovra_net::pki::random_bytes(16).map_err(|e| {
            M1Error::new(ErrorCode::Internal, format!("cannot generate daemon_instance_id: {e}"))
        })?;
        let daemon_instance_id = format!("daemon-{}", wovra_protocol::hex(&instance_bytes));
        let m2 = Arc::new(m2_rpc::M2HomeManager::new(
            home_dir,
            config.workspace.clone(),
            role.home_id().map(str::to_owned),
            Arc::clone(&client),
            config.workspace_dir.clone(),
            Arc::clone(&draining_for_update),
            mode,
        ));
        // Also without an engine, a daemon does not serve a directory that is none.
        let workspace_dir = match &config.workspace_dir {
            Some(dir) => {
                let guard = WorkspaceGuard::read_only(dir).map_err(|e| {
                    M1Error::new(
                        ErrorCode::WorkspaceNotConfigured,
                        format!("{}: {}", dir.display(), e.message()),
                    )
                })?;
                Some(wovra_m1::util::canonical_path(guard.root())?)
            }
            None => None,
        };
        let events = Arc::new(EventBus::with_instance(daemon_instance_id.clone()));
        let v2_store =
            Arc::new(v2_store::V2Store::open_bound(&state_root, &binding, workspace_dir.as_deref())?);
        let private_dir = binding.workbench_dir(&state_root);
        let team_store = Arc::new(team_store::TeamStore::open_bound(&state_root, &binding)?);
        let team_worktree_root = private_dir.join("team-worktrees");
        let chat_worktree_root = private_dir.join("chat-worktrees");
        let remote_home = Arc::new(home_relay::RemoteHome::new(
            Arc::clone(&v2_store),
            config.remote_home_identity,
            config.workspace.clone(),
        ));
        let m3 = Arc::new(m3_rpc::M3Manager::new(
            Arc::clone(&m2),
            &state_root,
            config.workspace_dir.clone(),
            Arc::clone(&draining_for_update),
            Arc::clone(&remote_home),
        ));
        let gate = Arc::new(task_gate::TaskGate::new(Arc::clone(&m2), Arc::clone(&m3), draining_for_update));
        let presence = Arc::new(presence::SessionPresenceLeaseManager::new(Arc::clone(&events)));
        let (mut settings, credentials, providers) = match config.agents {
            Some(host) => {
                let credentials = egress::HostCredentials::in_dir(&host.logins);
                let providers = provider_auth::ProviderAuthManager::with_programs(
                    Arc::clone(&events),
                    host.binaries,
                    credentials.clone(),
                );
                (host.settings, credentials, providers)
            }
            None => (
                AdapterSettings::from_env(),
                egress::HostCredentials::of_user(),
                provider_auth::ProviderAuthManager::new(Arc::clone(&events)),
            ),
        };
        let providers = Arc::new(providers);
        // Whoever holds this engine decides about graphs, memory and policy, and finishes what
        // was accepted before a restart. A replica leaves both to its Home.
        let (m1, egress) = if mode.may_run_home() {
            // Ready before the engine, which may go on with earlier work as soon as it is open.
            let egress =
                egress::EgressManager::new(Arc::clone(&v2_store), Arc::clone(&presence), credentials)?
                    .renewed_by(Arc::clone(&providers))
                    .install(&mut settings);
            let engine = M1Engine::open_with(
                EngineConfig {
                    state_root: state_root.clone(),
                    account_id: config.account.clone(),
                    workspace_id: config.workspace,
                    replica_path: db_path,
                    workspace_dir: config.workspace_dir,
                    rebind: config.rebind_workspace,
                    codex: config.codex,
                    limits: config.limits,
                },
                settings,
            )?;
            (Some(Arc::new(engine)), Some(egress))
        } else {
            (None, None)
        };
        let host = config.onboarding.unwrap_or_else(OnboardingHost::of_user);
        let home = home_relay::HomeRelayManager::new(home_relay::Parts {
            store: Arc::clone(&v2_store),
            events: Arc::clone(&events),
            m2: Arc::clone(&m2),
            client: Arc::clone(&client),
            remote: remote_home,
            gate: Arc::clone(&gate),
            staging: private_dir.join("remote-sync-staging"),
            cloud: Arc::clone(&host.cloud),
        })?;
        let onboarding = Arc::new(onboarding::OnboardingManager::new(onboarding::Parts {
            store: Arc::clone(&v2_store),
            events: Arc::clone(&events),
            providers: Arc::clone(&providers),
            home: Arc::new(home),
            host,
            secret_key: onboarding::secret_key(&private_dir),
            default_directory: private_dir.join("account-directory"),
        }));
        let publisher_id =
            load_or_create_publisher_id(&private_dir, role.home_id().unwrap_or("paired-remote"))?;
        let v2 = Arc::new(v2_rpc::V2Manager::new(v2_rpc::Parts {
            store: Arc::clone(&v2_store),
            team_store,
            team_worktree_root,
            chat_worktree_root,
            publisher_id,
            events: Arc::clone(&events),
            client: Arc::clone(&client),
            m1: m1.clone(),
            providers,
            presence,
            egress,
            role_mode: mode,
            onboarding,
            account: config.account.clone(),
            workspace_dir: workspace_dir.clone(),
        }));
        {
            // Weak reference avoids an Arc cycle (`V2Manager -> OnboardingManager -> M2HomeManager -> handler -> V2Manager`)
            // so dropping `DaemonState` cleanly releases all handles, background tasks, and role locks.
            let v2_bridge = Arc::downgrade(&v2);
            m2.set_workbench_rpc_handler(wovra_net::WorkbenchRpcHandler::new(move |ctx, method, params| {
                let v2_weak = v2_bridge.clone();
                async move {
                    let v2_call = v2_weak.upgrade().ok_or_else(|| {
                        wovra_net::NetError::Invalid("daemon workbench is shutting down".into())
                    })?;
                    v2_call.call_remote_workbench(ctx, method, params).await
                }
            }));
        }
        Ok(Arc::new(Self {
            client,
            m1,
            account: config.account,
            workspace_dir,
            m2,
            m3,
            v2,
            events,
            socket_path: config.socket_path,
            state_root,
            daemon_instance_id,
            gate,
            drain_state: StdMutex::new(DrainState::default()),
            conn_seq: AtomicU64::new(1),
            shutdown_tx: StdMutex::new(None),
            slow_calls: Arc::new(Semaphore::new(MAX_SLOW_CALLS)),
            mode,
            role: StdMutex::new(role),
        }))
    }

    /// The workspace engine. `None` in mode paired-remote, where the Home elsewhere decides.
    pub fn engine(&self) -> Option<&Arc<M1Engine>> {
        self.m1.as_ref()
    }

    pub fn account_id(&self) -> &str {
        &self.account
    }

    pub fn workspace_id(&self) -> &str {
        self.client.workspace()
    }

    pub fn workspace_dir(&self) -> Option<&Path> {
        self.workspace_dir.as_deref()
    }

    pub fn daemon_instance_id(&self) -> &str {
        &self.daemon_instance_id
    }

    pub fn role_mode(&self) -> DaemonRoleMode {
        self.mode
    }

    /// Writes the role of this daemon down, and the name of its Home.
    /// See `open_launching`.
    pub fn keep_role(&self) -> Result<(), M1Error> {
        self.role.lock().unwrap_or_else(|e| e.into_inner()).keep()
    }

    pub fn state_root(&self) -> &Path {
        &self.state_root
    }

    /// Test-only helper to shorten the automatic `draining_for_update` safety lease timeout.
    pub fn set_drain_lease_ttl_for_test(&self, ttl: Duration) {
        self.drain_state.lock().unwrap_or_else(|e| e.into_inner()).lease_ttl = ttl;
    }

    /// Test-only helper to inject a pause hook inside `m3.task.merge` (right after download, before CAS publish).
    pub fn set_m3_merge_stage_hook_for_test(&self, hook: Option<wovra_m1::StageHook>) {
        self.m3.set_merge_stage_hook_for_test(hook);
    }

    /// Test-only helper to inject a pause hook inside `v2.home.revoke_device` right before the initial CAS transaction.
    pub fn set_onboarding_revoke_stage_hook_for_test(&self, hook: Option<wovra_m1::StageHook>) {
        self.v2.onboarding().set_revoke_stage_hook_for_test(hook);
    }

    /// Test-only helper to inject a deterministic stage hook in `TeamOrchestrator` (`before_git_cas`,
    /// `after_git_cas`, `after_bundle_landed`, `after_model_completed`, `during_combo_test`).
    pub fn set_team_stage_hook_for_test(&self, hook: Option<wovra_m1::StageHook>) {
        self.v2.set_team_stage_hook_for_test(hook);
    }

    /// Test-only helper to inject a one-shot `StopTimeout` during two-phase worker stop (#2).
    pub fn inject_team_stop_timeout_once_for_test(&self, enabled: bool) {
        self.v2.inject_team_stop_timeout_once_for_test(enabled);
    }

    /// Test-only helper to simulate abnormal signal exit (`code=None`) on `git update-ref --stdin` (Round-8 #5).
    pub fn inject_team_publish_git_signal_once_for_test(&self, enabled: bool) {
        self.v2.inject_team_publish_git_signal_once_for_test(enabled);
    }

    /// Test-only: as if the directory of a team's repository could not be verified any more.
    pub fn fail_team_repo_identity_for_test(&self, enabled: bool) {
        self.v2.fail_team_repo_identity_for_test(enabled);
    }

    /// Test-only: gives directories a second spelling, as on Windows.
    pub fn set_team_spellings_for_test(&self, spellings: fn(&std::path::Path) -> [String; 2]) {
        self.v2.set_team_spellings_for_test(spellings);
    }

    fn next_conn_id(&self) -> u64 {
        self.conn_seq.fetch_add(1, Ordering::Relaxed)
    }

    /// Attaches a one-shot shutdown trigger fired by `daemon.shutdown` RPC so both macOS and
    /// Windows exit gracefully over IPC instead of abrupt process termination.
    pub fn attach_shutdown_sender(&self, tx: oneshot::Sender<()>) {
        *self.shutdown_tx.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
    }

    fn set_draining_flags(&self, draining: bool) {
        if let Some(m1) = &self.m1 {
            m1.set_draining_for_update(draining);
        }
        self.gate.set_closed(draining);
    }

    fn is_draining(&self) -> bool {
        self.gate.is_closed()
    }

    /// Waits for any in-flight M1/M3/Home submission or dispatch critical sections to settle after
    /// toggling `draining_for_update` (P0-2 set-before-recheck barrier).
    async fn sync_in_flight_submissions(&self) {
        if let Some(m1) = self.m1.clone() {
            let _ = tokio::task::spawn_blocking(move || m1.sync_draining_critical_section()).await;
        }
        self.gate.settle().await;
    }

    /// Kicks local Home dispatch after releasing `draining_for_update` so previously queued
    /// tasks immediately receive leases on online runners.
    async fn resume_home_dispatch_if_running(&self) {
        self.gate.resume_dispatch().await;
    }

    /// Clears `draining_for_update` if an active pause lease has expired (never if shutting down).
    /// Must be called while holding `self.gate.lock`.
    async fn expire_drain_if_due_locked(&self) {
        let expired = {
            let mut ds = self.drain_state.lock().unwrap_or_else(|e| e.into_inner());
            if !ds.shutting_down
                && let Some(exp) = ds.expires_at
                && Instant::now() >= exp
            {
                ds.owner_conn_id = None;
                ds.expires_at = None;
                true
            } else {
                false
            }
        };
        if expired {
            self.set_draining_flags(false);
            self.resume_home_dispatch_if_running().await;
        }
    }

    async fn expire_drain_for_seq(&self, expected_seq: u64) {
        let _guard = self.gate.lock.lock().await;
        let expired = {
            let mut ds = self.drain_state.lock().unwrap_or_else(|e| e.into_inner());
            if !ds.shutting_down
                && ds.lease_seq == expected_seq
                && ds.expires_at.is_some_and(|exp| Instant::now() >= exp)
            {
                ds.owner_conn_id = None;
                ds.expires_at = None;
                true
            } else {
                false
            }
        };
        if expired {
            self.set_draining_flags(false);
            self.resume_home_dispatch_if_running().await;
        }
    }

    /// Auto-releases `draining_for_update` when the IPC client connection that enabled the pause
    /// disconnects without completing `daemon.shutdown` (P0-2).
    async fn release_drain_for_connection(&self, conn_id: u64) {
        let _guard = self.gate.lock.lock().await;
        let released = {
            let mut ds = self.drain_state.lock().unwrap_or_else(|e| e.into_inner());
            if !ds.shutting_down && ds.owner_conn_id == Some(conn_id) {
                ds.owner_conn_id = None;
                ds.expires_at = None;
                true
            } else {
                false
            }
        };
        if released {
            self.set_draining_flags(false);
            self.resume_home_dispatch_if_running().await;
        }
    }

    async fn collect_active_update_tasks(&self) -> Result<Vec<serde_json::Value>, M1Error> {
        let m1_blockers = match self.m1.clone() {
            Some(m1) => tokio::task::spawn_blocking(move || m1.active_update_blockers())
                .await
                .map_err(|e| M1Error::new(ErrorCode::Internal, e.to_string()))??,
            None => Vec::new(),
        };
        let m3_blockers = self.m3.active_transitional_tasks().await?;
        let mut active: Vec<serde_json::Value> = m1_blockers
            .into_iter()
            .map(|b| {
                serde_json::json!({
                    "kind": b.kind,
                    "id": b.id,
                    "status": b.status,
                    "detail": b.detail,
                })
            })
            .collect();
        active.extend(m3_blockers);
        active.extend(self.v2.active_team_blockers()?);
        Ok(active)
    }

    async fn daemon_update_preflight(
        self: &Arc<Self>,
        session: &AuthenticatedSession,
        conn_id: u64,
        params: &str,
    ) -> Result<serde_json::Value, M1Error> {
        session.require_user()?;
        let raw = if params.trim().is_empty() { "{}" } else { params };
        let req: UpdatePreflightParams = serde_json::from_str(raw)
            .map_err(|e| M1Error::new(ErrorCode::InvalidArgument, format!("parameters: {e}")))?;
        let _guard = self.gate.lock.lock().await;
        self.expire_drain_if_due_locked().await;

        let active_tasks = match req.pause_new_tasks {
            Some(true) => {
                // P1-1: Refuse to overwrite an active unexpired pause lease owned by another client!
                {
                    let ds = self.drain_state.lock().unwrap_or_else(|e| e.into_inner());
                    if ds.shutting_down {
                        return Err(M1Error::new(
                            ErrorCode::InvalidArgument,
                            "ERR_DAEMON_DRAINING_FOR_UPDATE: daemon is already shutting down",
                        ));
                    }
                    if let Some(owner) = ds.owner_conn_id
                        && owner != conn_id
                    {
                        return Err(M1Error::new(
                            ErrorCode::InvalidArgument,
                            "ERR_DRAIN_HELD_BY_OTHER_CLIENT: update pause lease is already held by another client connection",
                        ));
                    }
                }
                // P0-2: Set draining BEFORE syncing in-flight critical sections and re-scanning!
                let prev_draining = self.is_draining();
                self.set_draining_flags(true);
                self.sync_in_flight_submissions().await;
                let scan = self.collect_active_update_tasks().await;
                match scan {
                    Ok(tasks) if tasks.is_empty() => {
                        let (seq, ttl) = {
                            let mut ds = self.drain_state.lock().unwrap_or_else(|e| e.into_inner());
                            ds.lease_seq = ds.lease_seq.wrapping_add(1);
                            ds.owner_conn_id = Some(conn_id);
                            ds.expires_at = Some(Instant::now() + ds.lease_ttl);
                            (ds.lease_seq, ds.lease_ttl)
                        };
                        let state_timer = Arc::clone(self);
                        tokio::spawn(async move {
                            tokio::time::sleep(ttl).await;
                            state_timer.expire_drain_for_seq(seq).await;
                        });
                        tasks
                    }
                    Ok(tasks) => {
                        if !prev_draining {
                            self.set_draining_flags(false);
                            self.resume_home_dispatch_if_running().await;
                        }
                        tasks
                    }
                    Err(e) => {
                        if !prev_draining {
                            self.set_draining_flags(false);
                            self.resume_home_dispatch_if_running().await;
                        }
                        return Err(e);
                    }
                }
            }
            Some(false) => {
                // P1-1: Only the current lease owner may explicitly release an active pause lease!
                let can_release = {
                    let mut ds = self.drain_state.lock().unwrap_or_else(|e| e.into_inner());
                    if ds.shutting_down {
                        false
                    } else if let Some(owner) = ds.owner_conn_id {
                        if owner != conn_id {
                            return Err(M1Error::new(
                                ErrorCode::InvalidArgument,
                                "ERR_DRAIN_HELD_BY_OTHER_CLIENT: cannot release update pause lease owned by another client connection",
                            ));
                        }
                        ds.owner_conn_id = None;
                        ds.expires_at = None;
                        true
                    } else {
                        false
                    }
                };
                if can_release {
                    self.set_draining_flags(false);
                    self.resume_home_dispatch_if_running().await;
                }
                self.collect_active_update_tasks().await?
            }
            None => self.collect_active_update_tasks().await?,
        };
        let can_install = active_tasks.is_empty();
        Ok(serde_json::json!({
            "can_install": can_install,
            "active_tasks": active_tasks,
            "paused_new_tasks": self.is_draining(),
            "daemon_instance_id": self.daemon_instance_id,
            "daemon_pid": std::process::id(),
        }))
    }

    async fn daemon_shutdown(
        &self,
        session: &AuthenticatedSession,
        params: &str,
    ) -> Result<serde_json::Value, M1Error> {
        session.require_user()?;
        let raw = if params.trim().is_empty() { "{}" } else { params };
        let req: DaemonShutdownParams = serde_json::from_str(raw)
            .map_err(|e| M1Error::new(ErrorCode::InvalidArgument, format!("parameters: {e}")))?;
        if req.daemon_instance_id != self.daemon_instance_id {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                "ERR_DAEMON_INSTANCE_MISMATCH: daemon_instance_id does not match this wovrad instance",
            ));
        }
        let _guard = self.gate.lock.lock().await;
        self.expire_drain_if_due_locked().await;

        // P0-2: Set draining BEFORE syncing in-flight critical sections and re-scanning active tasks!
        let prev_draining = self.is_draining();
        self.set_draining_flags(true);
        self.sync_in_flight_submissions().await;
        let active_tasks = match self.collect_active_update_tasks().await {
            Ok(tasks) => tasks,
            Err(e) => {
                if !prev_draining {
                    self.set_draining_flags(false);
                    self.resume_home_dispatch_if_running().await;
                }
                return Err(e);
            }
        };
        if !req.force_with_active_tasks && !active_tasks.is_empty() {
            if !prev_draining {
                self.set_draining_flags(false);
                self.resume_home_dispatch_if_running().await;
            }
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                format!(
                    "ERR_ACTIVE_TASKS_RUNNING: cannot shut down while {} active task(s) are running",
                    active_tasks.len()
                ),
            ));
        }
        {
            let mut ds = self.drain_state.lock().unwrap_or_else(|e| e.into_inner());
            ds.shutting_down = true;
            ds.owner_conn_id = None;
            ds.expires_at = None;
        }
        let tx = self.shutdown_tx.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(tx) = tx {
            tokio::spawn(async move {
                // Allow the IPC reply frame to flush cleanly before stopping the accept loop.
                tokio::time::sleep(Duration::from_millis(50)).await;
                let _ = tx.send(());
            });
        }
        Ok(serde_json::json!({
            "ok": true,
            "shutting_down": true,
            "daemon_instance_id": self.daemon_instance_id,
        }))
    }

    pub async fn stop_m2_home(&self) {
        let _lifecycle = self.m2.lifecycle().await;
        self.m2.stop_if_running().await;
    }

    /// Unified daemon startup recovery (#2, #9):
    /// 1. Resumes ONLY non-team accepted graphs in `M1Engine` using PERSISTENT ownership
    ///    (`TeamStore` + `V2Store` IDs, NEVER title prefix!) so ordinary user graphs titled `team:...`
    ///    still resume normally while genuine team graphs wait for team reconciliation!
    /// 2. Resumes single-turn runners and reconciles/resumes multi-agent teams via the single team gate.
    pub fn resume_on_startup(&self) -> Result<Vec<String>, M1Error> {
        let mut resumed = Vec::new();
        if let Some(engine) = self.engine() {
            let team_gids = self.v2.team_graph_ids()?;
            resumed.extend(engine.resume_accepted_graphs_where(|g| {
                g.owner.as_ref().and_then(|o| o.team_id.as_deref()).is_none() && !team_gids.contains(&g.id)
            })?);
        }
        resumed.extend(self.v2.resume_turns_and_teams()?);
        Ok(resumed)
    }

    /// Goes on with messages that were waiting for an engine when the daemon stopped. Call it
    /// after the engine has taken up its accepted graphs.
    pub fn resume_turns(&self) -> Result<(), M1Error> {
        self.v2.resume_turns()
    }

    pub fn enable_team_start_graph_tracking_for_test(&self, enabled: bool) {
        self.v2.enable_team_start_graph_tracking_for_test(enabled);
    }

    pub fn team_start_graph_count_for_test(&self, graph_id: &str) -> u64 {
        self.v2.team_start_graph_count_for_test(graph_id)
    }

    pub fn shutdown_v2(&self) {
        self.v2.shutdown();
    }

    pub fn events(&self) -> &Arc<EventBus> {
        &self.events
    }

    /// Test-only helper exposing the desktop replica client (e.g. for controllable clock tests).
    pub fn desktop_client_for_test(&self) -> Arc<WovraClient> {
        Arc::clone(&self.client)
    }

    /// Test-only helper to inject `count` initial local-sync attach failures on `m2.home.start`
    /// so tests can verify the lifecycle-managed background retry task recovers automatically.
    pub fn inject_m2_attach_failures_for_test(&self, count: u32) {
        self.m2.inject_attach_failures_for_test(count);
    }

    /// Test-only helper to tune desktop local sync pass quotas/timeouts for `Incomplete` continuation tests.
    pub fn set_m2_local_sync_limits_for_test(
        &self,
        max_sync_passes: usize,
        max_commands_per_pass: usize,
        sync_pass_timeout: std::time::Duration,
    ) {
        self.m2.set_local_sync_limits_for_test(max_sync_passes, max_commands_per_pass, sync_pass_timeout);
    }

    /// Test-only helper returning the running `HomeRuntime` if M2 Home is started.
    pub async fn m2_home_runtime_for_test(&self) -> Option<Arc<wovra_net::HomeRuntime>> {
        self.m2.running_runtime_for_test().await
    }

    fn current_client(&self) -> Arc<WovraClient> {
        Arc::clone(&self.client)
    }

    /// Checks that a client means this daemon's replica and workspace. Nothing is switched.
    fn check_binding(&self, path: &str, workspace: &str) -> Result<(), M1Error> {
        let path = Path::new(path);
        let resolved = match (path.parent(), path.file_name()) {
            (Some(dir), Some(file)) => fs::canonicalize(dir).ok().map(|d| d.join(file)),
            _ => None,
        };
        if workspace == self.client.workspace() && resolved.as_deref() == Some(self.client.path()) {
            return Ok(());
        }
        Err(M1Error::new(
            ErrorCode::WorkspaceBindingMismatch,
            format!("this daemon serves workspace {:?} only", self.client.workspace()),
        ))
    }

    async fn m1_call(
        self: Arc<Self>,
        session: AuthenticatedSession,
        conn_id: u64,
        method: String,
        params: String,
    ) -> ResBody {
        if method == "daemon.update.preflight" {
            return match self.daemon_update_preflight(&session, conn_id, &params).await {
                Ok(value) => match serde_json::to_string(&value) {
                    Ok(result_json) => ResBody::M1Call(M1CallResponse { result_json }),
                    Err(e) => m1_error(&M1Error::from(e)),
                },
                Err(e) => m1_error(&e),
            };
        }
        if method == "daemon.shutdown" {
            return match self.daemon_shutdown(&session, &params).await {
                Ok(value) => match serde_json::to_string(&value) {
                    Ok(result_json) => ResBody::M1Call(M1CallResponse { result_json }),
                    Err(e) => m1_error(&M1Error::from(e)),
                },
                Err(e) => m1_error(&e),
            };
        }
        if method.starts_with("v2.") {
            return match self.v2.call(&session, conn_id, &method, &params).await {
                Ok(value) => match serde_json::to_string(&value) {
                    Ok(result_json) => ResBody::M1Call(M1CallResponse { result_json }),
                    Err(e) => m1_error(&M1Error::from(e)),
                },
                Err(e) => m1_error(&e),
            };
        }
        if method.starts_with("m2.") {
            return match self.m2.call(&session, &method, &params).await {
                Ok(value) => match serde_json::to_string(&value) {
                    Ok(result_json) => ResBody::M1Call(M1CallResponse { result_json }),
                    Err(e) => m1_error(&M1Error::from(e)),
                },
                Err(e) => m1_error(&e),
            };
        }
        // A task for the fleet is another way around the approval, see `route_message`.
        if method == "m3.task.submit"
            && let Ok(asked) = serde_json::from_str::<serde_json::Value>(&params)
        {
            let to = asked["session"].as_str().filter(|s| !s.trim().is_empty()).unwrap_or("main");
            if let Err(e) = self.v2.route_message(to, "fleet")
                && e.code() == ErrorCode::PolicyDenied
            {
                return m1_error(&e);
            }
        }
        if method.starts_with("m3.") {
            return match self.m3.call(&session, &method, &params).await {
                Ok(value) => match serde_json::to_string(&value) {
                    Ok(result_json) => ResBody::M1Call(M1CallResponse { result_json }),
                    Err(e) => m1_error(&M1Error::from(e)),
                },
                Err(e) => m1_error(&e),
            };
        }
        // All of `m1.*` works on the local authority: also what only reads would show graphs and
        // memory that are not those of the Home.
        let Some(m1) = self.m1.clone() else {
            let e = self.role_mode().check_local_home(&method).err();
            return m1_error(&e.unwrap_or_else(|| M1Error::new(ErrorCode::Internal, "no workspace engine")));
        };
        let v2 = Arc::clone(&self.v2);
        let done = tokio::task::spawn_blocking(move || {
            let value = m1_rpc::call(
                &m1,
                &session,
                &method,
                &params,
                &|graph| v2.check_start(&m1, graph),
                &|graph| v2.ensure_not_team_graph_for_direct_write(&m1, graph),
                &|| v2.workspace_owner(),
            );
            // Also after an error: part of it may have been done.
            if method.starts_with("m1.memory.") {
                v2.memory_changed(&session);
            }
            if method == "m1.graph.discard_node"
                && let Ok(graph) = &value
                && let Some(id) = graph["id"].as_str()
            {
                v2.graph_dropped(id);
            }
            Ok::<_, M1Error>(serde_json::to_string(&value?)?)
        })
        .await;
        match done {
            Ok(Ok(result_json)) => ResBody::M1Call(M1CallResponse { result_json }),
            Ok(Err(e)) => m1_error(&e),
            Err(e) => m1_error(&M1Error::new(ErrorCode::Internal, e.to_string())),
        }
    }

    async fn replica_call(&self, body: ReqBody) -> ResBody {
        self.handle_body(body).await.unwrap_or_else(map_error)
    }

    async fn handle_body(&self, body: ReqBody) -> Result<ResBody, ClientError> {
        match body {
            ReqBody::Ping(_) => {
                let c = self.current_client();
                Ok(ResBody::Ping(PingResponse {
                    pid: std::process::id(),
                    workspace: c.workspace().to_owned(),
                    db_path: c.path().display().to_string(),
                    socket_path: self.socket_path.display().to_string(),
                    workspace_dir: self.workspace_dir().map(|p| p.display().to_string()).unwrap_or_default(),
                    account_id: self.account.clone(),
                    repo_identity: self.engine().and_then(|e| e.repo_identity()).unwrap_or_default(),
                    daemon_role_mode: self.role_mode().to_string(),
                    daemon_instance_id: self.daemon_instance_id().to_owned(),
                }))
            }
            ReqBody::Open(r) => {
                if let Err(e) = self.check_binding(&r.path, &r.workspace) {
                    return Ok(m1_error(&e));
                }
                Ok(ResBody::Ok(OkResponse {}))
            }
            ReqBody::Page(r) => {
                let c = self.current_client();
                let before = r.has_before.then_some(r.before_ord);
                let limit = if r.limit == 0 { 60 } else { r.limit as usize };
                let page = tokio::task::spawn_blocking(move || c.page(&r.session, before, limit))
                    .await
                    .map_err(|e| ClientError::Storage(e.to_string()))??;
                Ok(ResBody::Page(PageResponse {
                    blocks: page
                        .blocks
                        .into_iter()
                        .map(|b| Block {
                            session: b.session,
                            block_id: b.block_id,
                            ord: b.ord,
                            rev: b.rev,
                            text: b.text,
                            submit_command_id: b.submit_command_id.unwrap_or_default(),
                            sealed: b.sealed,
                            deleted: b.deleted,
                            author: match b.author {
                                CAuthor::Unspecified => BlockAuthor::Unspecified as i32,
                                CAuthor::User => BlockAuthor::User as i32,
                                CAuthor::Agent => BlockAuthor::Agent as i32,
                            },
                        })
                        .collect(),
                    gaps: page.gaps.into_iter().map(|g| OrdRange { start: g.start, end: g.end }).collect(),
                    locked: page.locked,
                    has_more: page.has_more,
                }))
            }
            ReqBody::Bubbles(r) => {
                let c = self.current_client();
                let list = tokio::task::spawn_blocking(move || c.bubbles(&r.session))
                    .await
                    .map_err(|e| ClientError::Storage(e.to_string()))??;
                Ok(ResBody::Bubbles(BubblesResponse {
                    bubbles: list.into_iter().map(to_proto_bubble).collect(),
                }))
            }
            ReqBody::Draft(r) => {
                let c = self.current_client();
                let draft = tokio::task::spawn_blocking(move || c.draft_state(&r.session))
                    .await
                    .map_err(|e| ClientError::Storage(e.to_string()))??;
                Ok(ResBody::Draft(DraftResponse {
                    has_draft: draft.text.is_some(),
                    text: draft.text.unwrap_or_default(),
                    version: draft.version,
                }))
            }
            ReqBody::SaveDraft(r) => {
                let c = self.current_client();
                let saved = tokio::task::spawn_blocking(move || {
                    let text = r.has_text.then_some(r.text.as_str());
                    c.save_draft_if(&r.session, text, r.expected_version, r.supersede_command_id.as_deref())
                })
                .await
                .map_err(|e| ClientError::Storage(e.to_string()))??;
                Ok(ResBody::SaveDraft(SaveDraftResponse {
                    version: saved.draft.version,
                    applied: saved.applied,
                    has_draft: saved.draft.text.is_some(),
                    current_text: saved.draft.text.unwrap_or_default(),
                    already_queued: saved.already_queued,
                }))
            }
            ReqBody::Send(r) => {
                let c = self.current_client();
                let sess = r.session.clone();
                // A session with an engine of its own is answered here. Its message is still
                // recorded at the Home, pinned so that no runner of the fleet answers it too.
                let v2 = Arc::clone(&self.v2);
                let local = route(&v2, &r.session, &r.pinned_runner)?;
                let pinned_runner = if local { turns::LOCAL_ENGINE.to_owned() } else { r.pinned_runner };
                let queued = tokio::task::spawn_blocking(move || {
                    let turn = local.then(|| (r.session.clone(), r.command_id.clone(), r.text.clone()));
                    v2.with_turn(
                        turn,
                        |e| ClientError::Storage(e.to_string()),
                        || {
                            c.send(SendRequest {
                                command_id: r.command_id,
                                session: r.session,
                                task: r.task,
                                text: r.text,
                                budget_units: r.budget_units,
                                pinned_runner,
                                retry_safe: r.retry_safe,
                                expected_draft_version: r.expected_draft_version,
                                supersede_command_id: r.supersede_command_id,
                            })
                        },
                    )
                })
                .await
                .map_err(|e| ClientError::Storage(e.to_string()))??;
                self.m2.pump_local_sync(Some(&sess)).await;
                self.events
                    .emit("timeline.updated", serde_json::json!({ "session": sess, "action": "send" }));
                Ok(ResBody::Bubble(bubble_response(queued)))
            }
            ReqBody::FollowUp(r) => {
                let c = self.current_client();
                let sess = r.session.clone();
                let v2 = Arc::clone(&self.v2);
                let queued = tokio::task::spawn_blocking(move || {
                    let local = route(&v2, &r.session, "")?;
                    let turn = local.then(|| (r.session.clone(), r.command_id.clone(), r.text.clone()));
                    v2.with_turn(
                        turn,
                        |e| ClientError::Storage(e.to_string()),
                        || {
                            c.follow_up(FollowUpRequest {
                                command_id: r.command_id,
                                session: r.session,
                                task: r.task,
                                expected_rev: r.has_expected_rev.then_some(r.expected_rev),
                                text: r.text,
                                expected_draft_version: r.expected_draft_version,
                                supersede_command_id: r.supersede_command_id,
                            })
                        },
                    )
                })
                .await
                .map_err(|e| ClientError::Storage(e.to_string()))??;
                self.m2.pump_local_sync(Some(&sess)).await;
                self.events
                    .emit("timeline.updated", serde_json::json!({ "session": sess, "action": "follow_up" }));
                Ok(ResBody::Bubble(bubble_response(queued)))
            }
            ReqBody::Cancel(r) => {
                let c = self.current_client();
                let v2 = Arc::clone(&self.v2);
                let outcome = tokio::task::spawn_blocking(move || {
                    v2.cancel_turn(&r.submit_command_id);
                    c.cancel(&r.submit_command_id, &r.cancel_command_id)
                })
                .await
                .map_err(|e| ClientError::Storage(e.to_string()))??;
                self.m2.pump_local_sync(None).await;
                self.events.emit("timeline.updated", serde_json::json!({ "action": "cancel" }));
                Ok(ResBody::Cancel(CancelResponse {
                    outcome: match outcome {
                        CCancelOutcome::Withdrawn => CancelOutcome::Withdrawn as i32,
                        CCancelOutcome::Queued => CancelOutcome::Queued as i32,
                        CCancelOutcome::NotFound => CancelOutcome::NotFound as i32,
                    },
                }))
            }
            ReqBody::Connected(_) => {
                let c = self.current_client();
                let frame = tokio::task::spawn_blocking(move || c.connected())
                    .await
                    .map_err(|e| ClientError::Storage(e.to_string()))??;
                Ok(ResBody::Frame(FrameResponse { frame }))
            }
            ReqBody::Receive(r) => {
                let c = self.current_client();
                let next = tokio::task::spawn_blocking(move || {
                    if r.has_viewport_first_ord {
                        c.receive_at_viewport(&r.frame, Some(r.viewport_first_ord))
                    } else {
                        c.receive(&r.frame)
                    }
                })
                .await
                .map_err(|e| ClientError::Storage(e.to_string()))??;
                Ok(ResBody::Next(to_proto_next(next)))
            }
            ReqBody::Outgoing(r) => {
                let c = self.current_client();
                let frames = tokio::task::spawn_blocking(move || {
                    let active = (!r.active_session.is_empty()).then_some(r.active_session.as_str());
                    let tail = if r.tail == 0 { 40 } else { r.tail };
                    let page_size = if r.page_size == 0 { 200 } else { r.page_size };
                    let max_commands = if r.max_commands == 0 { 64 } else { r.max_commands as usize };
                    c.outgoing(active, &r.feeds, tail, page_size, max_commands)
                })
                .await
                .map_err(|e| ClientError::Storage(e.to_string()))??;
                Ok(ResBody::Frames(FramesResponse { frames }))
            }
            ReqBody::SetViewport(r) => {
                let c = self.current_client();
                c.set_viewport(&r.session, r.has_first_visible_ord.then_some(r.first_visible_ord));
                Ok(ResBody::Ok(OkResponse {}))
            }
            ReqBody::Scrub(_) => {
                let c = self.current_client();
                let clean = tokio::task::spawn_blocking(move || c.scrub())
                    .await
                    .map_err(|e| ClientError::Storage(e.to_string()))??;
                Ok(ResBody::Scrub(ScrubResponse { clean }))
            }
            ReqBody::Stats(r) => {
                let c = self.current_client();
                let s = tokio::task::spawn_blocking(move || c.stats(&r.session))
                    .await
                    .map_err(|e| ClientError::Storage(e.to_string()))??;
                Ok(ResBody::Stats(StatsResponse {
                    present_blocks: s.present_blocks,
                    max_ord: s.max_ord,
                    gap_count: s.gap_count,
                    pending_bubbles: s.pending_bubbles,
                    has_draft: s.has_draft,
                    locked: s.locked,
                    ready: s.ready,
                    generation: s.generation,
                    seq: s.seq,
                    db_bytes: s.db_bytes,
                    wal_bytes: s.wal_bytes,
                    shm_bytes: s.shm_bytes,
                }))
            }
            // Routed by `serve_connection` before it gets here.
            ReqBody::M1Call(_) | ReqBody::SubscribeEvents(_) => {
                Err(ClientError::Invalid("unexpected routed call".into()))
            }
        }
    }
}

/// Who answers a session. If that cannot be told, the message is refused, not sent elsewhere.
fn route(v2: &v2_rpc::V2Manager, session: &str, runner: &str) -> Result<bool, ClientError> {
    v2.route_message(session, runner).map_err(|e| match e.code() {
        ErrorCode::NotFound | ErrorCode::PolicyDenied => ClientError::Invalid(e.to_string()),
        _ => ClientError::Storage(e.to_string()),
    })
}

fn m1_error(e: &M1Error) -> ResBody {
    let code = match e.code() {
        ErrorCode::Storage | ErrorCode::Io | ErrorCode::Internal | ErrorCode::AuditWriteFailed => {
            LocalErrorCode::Storage
        }
        _ => LocalErrorCode::Invalid,
    };
    error_body(code, e.to_string())
}

fn error_body(code: LocalErrorCode, message: String) -> ResBody {
    ResBody::Error(ErrorResponse { code: code as i32, message, found_version: 0, supported_version: 0 })
}

/// Sends one reply. A reply that is too large becomes an error for that request only.
async fn send_reply<W: AsyncWrite + Unpin>(writer: &mut W, reply: LocalResponse) -> Result<(), IpcError> {
    match write_frame(writer, &reply).await {
        Err(IpcError::FrameTooLarge { len, max }) => {
            let body = error_body(
                LocalErrorCode::Invalid,
                format!("ERR_RESPONSE_TOO_LARGE: the reply has {len} bytes, the limit is {max}"),
            );
            write_frame(writer, &LocalResponse { request_id: reply.request_id, body: Some(body) }).await
        }
        other => other,
    }
}

/// Serves one authenticated connection until the client disconnects.
///
/// Replies carry the request ID and may overtake each other. Replica requests keep their
/// order, and so do quick `m1.*` calls; slow ones run beside both. A merge that takes minutes
/// therefore never holds up a draft being saved.
pub async fn serve_connection(connection: LocalConnection, state: Arc<DaemonState>) -> Result<(), IpcError> {
    let conn_id = state.next_conn_id();
    let LocalConnection { mut reader, mut writer, user, expected_auth_token } = connection;
    let session = AuthenticatedSession::User(user);
    let (replies, mut outbox) = mpsc::channel::<LocalResponse>(QUEUE);
    let writing = tokio::spawn(async move {
        while let Some(reply) = outbox.recv().await {
            send_reply(&mut writer, reply).await?;
        }
        Ok::<_, IpcError>(())
    });
    let (quick, mut quick_queue) = mpsc::channel::<(u64, String, String)>(QUEUE);
    let quick_task = {
        let (state, session, replies) = (Arc::clone(&state), session.clone(), replies.clone());
        tokio::spawn(async move {
            while let Some((request_id, method, params)) = quick_queue.recv().await {
                let body = Arc::clone(&state).m1_call(session.clone(), conn_id, method, params).await;
                // The client left; what the call changed is stored regardless.
                let _ = replies.send(LocalResponse { request_id, body: Some(body) }).await;
            }
        })
    };

    let mut event_sub_task: Option<tokio::task::JoinHandle<()>> = None;

    let read = loop {
        let LocalRequest { request_id, auth_token, body } =
            match read_frame::<_, LocalRequest>(&mut reader).await {
                Ok(Some(req)) => req,
                Ok(None) => break Ok(()),
                Err(e) => break Err(e),
            };
        if let Some(ref expected) = expected_auth_token
            && !constant_time_token_eq(&auth_token, expected)
        {
            let body = error_body(
                LocalErrorCode::Invalid,
                "ERR_UNAUTHORIZED_IPC: missing or invalid local IPC auth_token".into(),
            );
            if replies.send(LocalResponse { request_id, body: Some(body) }).await.is_err() {
                break Ok(());
            }
            continue;
        }
        let body = match body {
            Some(ReqBody::SubscribeEvents(sub_req)) => {
                if let Some(prev) = event_sub_task.take() {
                    prev.abort();
                }
                let events = Arc::clone(&state.events);
                let start = events.subscribe_from(&sub_req.instance_id, sub_req.since_seq);
                if replies
                    .send(LocalResponse { request_id, body: Some(ResBody::Ok(OkResponse {})) })
                    .await
                    .is_err()
                {
                    break Ok(());
                }
                let out_tx = replies.clone();
                event_sub_task = Some(tokio::spawn(async move {
                    let send = |ev| {
                        let reply = LocalResponse { request_id: 0, body: Some(ResBody::Event(ev)) };
                        out_tx.send(reply)
                    };
                    let mut last_seq = 0;
                    let events::Subscription { mut first, mut rx } = start;
                    loop {
                        for ev in first.drain(..) {
                            last_seq = last_seq.max(ev.seq);
                            if send(ev).await.is_err() {
                                return;
                            }
                        }
                        match rx.recv().await {
                            Ok(ev) if ev.seq <= last_seq => {}
                            Ok(ev) => first.push(ev),
                            // Too slow for the live channel: continue from what the bus kept.
                            Err(broadcast::error::RecvError::Lagged(_)) => {
                                events::Subscription { first, rx } = events.resume(last_seq);
                            }
                            Err(broadcast::error::RecvError::Closed) => return,
                        }
                    }
                }));
                continue;
            }
            Some(ReqBody::M1Call(call)) if m1_rpc::is_slow(&call.method) || v2_rpc::is_slow(&call.method) => {
                match Arc::clone(&state.slow_calls).try_acquire_owned() {
                    Ok(permit) => {
                        let (state, session, replies) =
                            (Arc::clone(&state), session.clone(), replies.clone());
                        tokio::spawn(async move {
                            let body = state.m1_call(session, conn_id, call.method, call.params_json).await;
                            drop(permit);
                            let _ = replies.send(LocalResponse { request_id, body: Some(body) }).await;
                        });
                        continue;
                    }
                    Err(_) => error_body(
                        LocalErrorCode::Invalid,
                        "ERR_BUSY: too many tasks are being processed".into(),
                    ),
                }
            }
            Some(ReqBody::M1Call(call)) => {
                if quick.send((request_id, call.method, call.params_json)).await.is_err() {
                    break Ok(());
                }
                continue;
            }
            Some(body) => state.replica_call(body).await,
            None => error_body(LocalErrorCode::Invalid, "request body is empty".into()),
        };
        if replies.send(LocalResponse { request_id, body: Some(body) }).await.is_err() {
            break Ok(());
        }
    };
    // Finish outstanding replies: the client may have closed only its sending side.
    if let Some(sub) = event_sub_task.take() {
        sub.abort();
    }
    drop((quick, replies));
    let _ = quick_task.await;
    // Whoever vouched for the user's presence over this connection no longer does.
    state.v2.connection_closed(conn_id);
    // P0-2: Auto-release any update-pause lease held by this connection if it disconnected
    // without completing `daemon.shutdown`.
    state.release_drain_for_connection(conn_id).await;
    read.and(writing.await.unwrap_or(Ok(())))
}

/// Accepts clients until `shutdown` resolves, then removes the socket.
pub async fn serve_listener(
    listener: LocalListener,
    state: Arc<DaemonState>,
    mut shutdown: oneshot::Receiver<()>,
) {
    loop {
        tokio::select! {
            _ = &mut shutdown => return,
            accepted = listener.accept() => match accepted {
                Ok(connection) => {
                    let state = Arc::clone(&state);
                    tokio::spawn(async move {
                        if let Err(err) = serve_connection(connection, state).await {
                            eprintln!("wovrad: client error: {err}");
                        }
                    });
                }
                Err(e) => {
                    // A rejected peer or a temporary shortage must not end the daemon.
                    eprintln!("wovrad: connection refused: {e}");
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            },
        }
    }
}

fn bubble_response(q: Queued) -> BubbleResponse {
    BubbleResponse {
        bubble: Some(to_proto_bubble(q.bubble)),
        draft_version: q.draft.version,
        draft_cleared: q.draft.text.is_none(),
        already_queued: q.already_queued,
    }
}

fn to_proto_bubble(b: CPendingBubble) -> PendingBubble {
    PendingBubble {
        command_id: b.command_id,
        order: b.order,
        session: b.session,
        task: b.task,
        text: b.text,
        state: match b.state {
            CBubbleState::Saved => BubbleState::Saved as i32,
            CBubbleState::Sent => BubbleState::Sent as i32,
            CBubbleState::Accepted => BubbleState::Accepted as i32,
            CBubbleState::Rejected => BubbleState::Rejected as i32,
            CBubbleState::Withdrawn => BubbleState::Withdrawn as i32,
            CBubbleState::NeedsReview => BubbleState::NeedsReview as i32,
        },
        depends_on: b.depends_on.unwrap_or_default(),
        task_rev: b.task_rev,
        block_id: b.block_id,
        has_error: b.error_code.is_some(),
        error_code: b.error_code.unwrap_or(0),
        error_message: b.error_message.unwrap_or_default(),
    }
}

fn to_proto_next(next: ClientNext) -> NextResponse {
    match next {
        ClientNext::Idle => NextResponse { kind: NextKind::Idle as i32, ..Default::default() },
        ClientNext::Changed { feed, session, full_reload, items_changed, changes, any_before_viewport } => {
            NextResponse {
                kind: NextKind::Changed as i32,
                feed,
                session: session.unwrap_or_default(),
                full_reload,
                items_changed,
                changes: changes
                    .into_iter()
                    .map(|c| BlockChange {
                        block_id: c.block_id,
                        ord: c.ord,
                        rev: c.rev,
                        kind: match c.kind {
                            CChangeKind::Inserted => BlockChangeKind::Inserted as i32,
                            CChangeKind::Updated => BlockChangeKind::Updated as i32,
                            CChangeKind::Deleted => BlockChangeKind::Deleted as i32,
                            CChangeKind::Evicted => BlockChangeKind::Evicted as i32,
                        },
                        insert_index: c.insert_index,
                        before_viewport: c.before_viewport,
                    })
                    .collect(),
                any_before_viewport,
                command_id: String::new(),
            }
        }
        ClientNext::Behind { feed } => {
            NextResponse { kind: NextKind::Behind as i32, feed, ..Default::default() }
        }
        ClientNext::Intent { command_id } => {
            NextResponse { kind: NextKind::Intent as i32, command_id, ..Default::default() }
        }
        ClientNext::Locked { feed } => {
            NextResponse { kind: NextKind::Locked as i32, feed, ..Default::default() }
        }
        ClientNext::DeviceRevoked => {
            NextResponse { kind: NextKind::DeviceRevoked as i32, ..Default::default() }
        }
        ClientNext::OutdatedHome => {
            NextResponse { kind: NextKind::OutdatedHome as i32, ..Default::default() }
        }
    }
}

/// Loads or atomically creates a persistent per-device identity under the workbench directory so
/// `publisher_id` binds to a real device identity (`device-<hex>@home-<home_id>`) rather than a
/// deterministic hash of `(account, workspace)` alone (ADR-002 §1.6).
fn load_or_create_publisher_id(workbench_dir: &Path, home_id: &str) -> Result<String, M1Error> {
    ensure_private_dir(workbench_dir)?;
    let path = workbench_dir.join("publisher_device_id");
    if let Ok(raw) = fs::read_to_string(&path) {
        let trimmed = raw.trim();
        if trimmed.len() == 32 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(format!("device-{}@{home_id}", trimmed.to_ascii_lowercase()));
        }
    }
    let bytes = wovra_net::pki::random_bytes(16).map_err(|e| {
        M1Error::new(ErrorCode::Internal, format!("cannot generate publisher device id: {e}"))
    })?;
    let hex_id = wovra_protocol::hex(&bytes);
    let tmp = workbench_dir.join(format!("publisher_device_id.tmp.{}", std::process::id()));
    {
        use std::io::Write;
        let mut opts = fs::OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp).map_err(|e| {
            M1Error::new(ErrorCode::Internal, format!("cannot create {}: {e}", tmp.display()))
        })?;
        f.write_all(hex_id.as_bytes())
            .map_err(|e| M1Error::new(ErrorCode::Internal, format!("cannot write {}: {e}", tmp.display())))?;
        let _ = f.sync_all();
    }
    fs::rename(&tmp, &path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        M1Error::new(ErrorCode::Internal, format!("cannot persist {}: {e}", path.display()))
    })?;
    Ok(format!("device-{hex_id}@{home_id}"))
}

fn map_error(err: ClientError) -> ResBody {
    let (code, found, supported) = match &err {
        ClientError::Corrupt(_) => (LocalErrorCode::Corrupt, 0, 0),
        ClientError::NewerVersion { found, supported } => (LocalErrorCode::NewerVersion, *found, *supported),
        ClientError::Locked
        | ClientError::DeviceRevoked(_)
        | ClientError::ReverifyRequired(_)
        | ClientError::SessionLocked(_)
        | ClientError::OfflineGrantExpired { .. } => (LocalErrorCode::Locked, 0, 0),
        ClientError::OnlineOnly => (LocalErrorCode::OnlineOnly, 0, 0),
        ClientError::IdReused => (LocalErrorCode::IdReused, 0, 0),
        ClientError::Invalid(_)
        | ClientError::PermissionDenied(_)
        | ClientError::TlsUntrusted(_)
        | ClientError::OwnershipMismatch(_)
        | ClientError::Unclaimed(_)
        | ClientError::Superseded
        | ClientError::PairingFailed(_)
        | ClientError::Conflict { .. }
        | ClientError::NotCachedOffline
        | ClientError::Network(_) => (LocalErrorCode::Invalid, 0, 0),
        ClientError::Storage(_) | ClientError::DiskFull(_) => (LocalErrorCode::Storage, 0, 0),
        ClientError::Closed => (LocalErrorCode::Closed, 0, 0),
    };
    ResBody::Error(ErrorResponse {
        code: code as i32,
        message: err.to_string(),
        found_version: found,
        supported_version: supported,
    })
}
