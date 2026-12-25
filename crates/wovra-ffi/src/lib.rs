//! UniFFI Swift bridge exposing `wovra-client` and `wovra-net` (M2 / Gate 2) to the iOS UIKit shell.

use std::{
    path::PathBuf,
    sync::{Arc, OnceLock},
};
use wovra_client::{
    ApprovalView, BlockAuthor, BlockChange, BlockChangeKind, BlockView, BubbleState, CancelOutcome,
    ClientError, ClientNext, ClientReplicaBinding, FollowUpRequest, OfflineGrantStatus, OpenConfig,
    OrdRange, PageView, PendingBubble, ReplicaStats, SendRequest, TaskView, WovraClient,
};
use wovra_net::{
    NetError, PairedIdentity, PairingSession, SessionAccessSpec, SessionDirectory, SyncClient,
    SyncEvent, SyncMetrics, SyncOutcome, SyncStatus, pair_begin, pair_finish,
};

uniffi::setup_scaffolding!();

fn ffi_runtime() -> Result<&'static tokio::runtime::Runtime, FfiError> {
    static RT: OnceLock<Result<tokio::runtime::Runtime, String>> = OnceLock::new();
    match RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|e| format!("failed to create tokio runtime: {e}"))
    }) {
        Ok(rt) => Ok(rt),
        Err(msg) => Err(FfiError::Network { message: msg.clone() }),
    }
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum FfiError {
    #[error("corrupt database: {message}")]
    Corrupt { message: String },
    #[error("database schema version {found} is newer than supported version {supported}")]
    NewerVersion { found: u64, supported: u64 },
    #[error("session is locked")]
    Locked,
    #[error("command requires online connection")]
    OnlineOnly,
    #[error("command id reused with different payload")]
    IdReused,
    #[error("invalid request: {message}")]
    Invalid { message: String },
    #[error("storage error: {message}")]
    Storage { message: String },
    #[error("client writer queue closed")]
    Closed,
    #[error("disk full: {message}")]
    DiskFull { message: String },
    #[error("permission denied: {message}")]
    PermissionDenied { message: String },
    #[error("session {session} is locked")]
    SessionLocked { session: String },
    #[error("untrusted TLS certificate: {message}")]
    TlsUntrusted { message: String },
    #[error("offline authorization grant expired: {message}")]
    OfflineGrantExpired { message: String },
    #[error("device revoked: {message}")]
    DeviceRevoked { message: String },
    #[error("online re-verification required: {message}")]
    ReverifyRequired { message: String },
    #[error("network error: {message}")]
    Network { message: String },
    #[error("pairing failed: {message}")]
    PairingFailed { message: String },
    #[error("version conflict at rev {current_rev}: {message}")]
    VersionConflict { current_rev: u64, message: String },
    #[error("object is not cached offline")]
    NotCachedOffline,
}

impl From<ClientError> for FfiError {
    fn from(err: ClientError) -> Self {
        match err {
            ClientError::Corrupt(message) => FfiError::Corrupt { message },
            ClientError::NewerVersion { found, supported } => {
                FfiError::NewerVersion { found, supported }
            }
            ClientError::Locked => FfiError::Locked,
            ClientError::OnlineOnly => FfiError::OnlineOnly,
            ClientError::IdReused => FfiError::IdReused,
            ClientError::DiskFull(message) => FfiError::DiskFull { message },
            ClientError::PermissionDenied(message) => FfiError::PermissionDenied { message },
            ClientError::SessionLocked(session) => FfiError::SessionLocked { session },
            ClientError::TlsUntrusted(message) => FfiError::TlsUntrusted { message },
            ClientError::OfflineGrantExpired {
                expires_at_ms,
                policy_generation,
            } => FfiError::OfflineGrantExpired {
                message: format!(
                    "offline grant expired at {expires_at_ms} (policy_generation {policy_generation})"
                ),
            },
            ClientError::DeviceRevoked(message) => FfiError::DeviceRevoked { message },
            ClientError::ReverifyRequired(message) => FfiError::ReverifyRequired { message },
            ClientError::Network(message) => FfiError::Network { message },
            ClientError::PairingFailed(message) => FfiError::PairingFailed { message },
            ClientError::Conflict { current_rev, message } => {
                FfiError::VersionConflict { current_rev, message }
            }
            ClientError::NotCachedOffline => FfiError::NotCachedOffline,
            ClientError::Invalid(message) => FfiError::Invalid { message },
            ClientError::Storage(message) => FfiError::Storage { message },
            e @ (ClientError::OwnershipMismatch(_)
            | ClientError::Unclaimed(_)
            | ClientError::Superseded) => FfiError::Invalid { message: e.to_string() },
            ClientError::Closed => FfiError::Closed,
        }
    }
}

impl From<NetError> for FfiError {
    fn from(err: NetError) -> Self {
        match err {
            NetError::PairingFailed(message) | NetError::RateLimited(message) => {
                FfiError::PairingFailed { message }
            }
            NetError::DeviceRevoked(message) => FfiError::DeviceRevoked { message },
            NetError::ReverifyRequired(message) => FfiError::ReverifyRequired { message },
            NetError::PermissionDenied(message) => FfiError::PermissionDenied { message },
            NetError::SessionLocked { session, .. } => FfiError::SessionLocked { session },
            NetError::TlsUntrusted(message) => FfiError::TlsUntrusted { message },
            NetError::VersionConflict { current_rev, message } => {
                FfiError::VersionConflict { current_rev, message }
            }
            NetError::OnlineOnly(_) => FfiError::OnlineOnly,
            NetError::Network(message) => FfiError::Network { message },
            NetError::Client(e) => FfiError::from(e),
            NetError::Store(e) => FfiError::from(ClientError::from(e)),
            other => FfiError::Invalid { message: other.to_string() },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiBlockAuthor {
    Unspecified,
    User,
    Agent,
}

impl From<BlockAuthor> for FfiBlockAuthor {
    fn from(v: BlockAuthor) -> Self {
        match v {
            BlockAuthor::Unspecified => FfiBlockAuthor::Unspecified,
            BlockAuthor::User => FfiBlockAuthor::User,
            BlockAuthor::Agent => FfiBlockAuthor::Agent,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiBlock {
    pub session: String,
    pub block_id: String,
    pub ord: u64,
    pub rev: u64,
    pub text: String,
    pub sealed: bool,
    pub deleted: bool,
    pub author: FfiBlockAuthor,
    pub task_id: Option<String>,
    pub task_rev: u64,
    pub submit_command_id: Option<String>,
}

impl From<BlockView> for FfiBlock {
    fn from(b: BlockView) -> Self {
        Self {
            session: b.session,
            block_id: b.block_id,
            ord: b.ord,
            rev: b.rev,
            text: b.text,
            sealed: b.sealed,
            deleted: b.deleted,
            author: FfiBlockAuthor::from(b.author),
            task_id: b.task_id,
            task_rev: b.task_rev,
            submit_command_id: b.submit_command_id,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct FfiOrdRange {
    pub start: u64,
    pub end: u64,
}

impl From<OrdRange> for FfiOrdRange {
    fn from(r: OrdRange) -> Self {
        Self { start: r.start, end: r.end }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiPage {
    pub blocks: Vec<FfiBlock>,
    pub gaps: Vec<FfiOrdRange>,
    pub locked: bool,
    pub has_more: bool,
}

impl From<PageView> for FfiPage {
    fn from(p: PageView) -> Self {
        Self {
            blocks: p.blocks.into_iter().map(FfiBlock::from).collect(),
            gaps: p.gaps.into_iter().map(FfiOrdRange::from).collect(),
            locked: p.locked,
            has_more: p.has_more,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiBubbleState {
    Saved,
    Sent,
    Accepted,
    Rejected,
    Withdrawn,
    NeedsReview,
}

impl From<BubbleState> for FfiBubbleState {
    fn from(s: BubbleState) -> Self {
        match s {
            BubbleState::Saved => FfiBubbleState::Saved,
            BubbleState::Sent => FfiBubbleState::Sent,
            BubbleState::Accepted => FfiBubbleState::Accepted,
            BubbleState::Rejected => FfiBubbleState::Rejected,
            BubbleState::Withdrawn => FfiBubbleState::Withdrawn,
            BubbleState::NeedsReview => FfiBubbleState::NeedsReview,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiPendingBubble {
    pub command_id: String,
    pub order: u64,
    pub session: String,
    pub task: String,
    pub text: String,
    pub state: FfiBubbleState,
    pub depends_on: Option<String>,
    pub task_rev: u64,
    pub block_id: String,
    pub error_code: Option<i32>,
    pub error_message: Option<String>,
}

impl From<PendingBubble> for FfiPendingBubble {
    fn from(b: PendingBubble) -> Self {
        Self {
            command_id: b.command_id,
            order: b.order,
            session: b.session,
            task: b.task,
            text: b.text,
            state: FfiBubbleState::from(b.state),
            depends_on: b.depends_on,
            task_rev: b.task_rev,
            block_id: b.block_id,
            error_code: b.error_code,
            error_message: b.error_message,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiSendRequest {
    pub command_id: String,
    pub session: String,
    pub task: String,
    pub text: String,
    pub budget_units: u64,
    pub pinned_runner: String,
    pub retry_safe: bool,
    pub expected_draft_version: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiFollowUpRequest {
    pub command_id: String,
    pub session: String,
    pub task: String,
    pub expected_rev: Option<u64>,
    pub text: String,
    pub expected_draft_version: Option<u64>,
}

/// Authoritative post-transaction send / follow-up outcome including the true SQLite `draft_version`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiQueuedBubble {
    pub bubble: FfiPendingBubble,
    pub draft_version: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiCancelOutcome {
    Withdrawn,
    Queued,
    NotFound,
}

impl From<CancelOutcome> for FfiCancelOutcome {
    fn from(c: CancelOutcome) -> Self {
        match c {
            CancelOutcome::Withdrawn => FfiCancelOutcome::Withdrawn,
            CancelOutcome::Queued => FfiCancelOutcome::Queued,
            CancelOutcome::NotFound => FfiCancelOutcome::NotFound,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiBlockChangeKind {
    Inserted,
    Updated,
    Deleted,
    Evicted,
}

impl From<BlockChangeKind> for FfiBlockChangeKind {
    fn from(k: BlockChangeKind) -> Self {
        match k {
            BlockChangeKind::Inserted => FfiBlockChangeKind::Inserted,
            BlockChangeKind::Updated => FfiBlockChangeKind::Updated,
            BlockChangeKind::Deleted => FfiBlockChangeKind::Deleted,
            BlockChangeKind::Evicted => FfiBlockChangeKind::Evicted,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiBlockChange {
    pub block_id: String,
    pub ord: u64,
    pub rev: u64,
    pub kind: FfiBlockChangeKind,
    pub insert_index: u64,
    pub before_viewport: bool,
}

impl From<BlockChange> for FfiBlockChange {
    fn from(c: BlockChange) -> Self {
        Self {
            block_id: c.block_id,
            ord: c.ord,
            rev: c.rev,
            kind: FfiBlockChangeKind::from(c.kind),
            insert_index: c.insert_index,
            before_viewport: c.before_viewport,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FfiNext {
    Idle,
    Changed {
        feed: String,
        session: Option<String>,
        full_reload: bool,
        items_changed: bool,
        changes: Vec<FfiBlockChange>,
        any_before_viewport: bool,
    },
    Behind {
        feed: String,
    },
    Intent {
        command_id: String,
    },
    Locked {
        feed: String,
    },
    DeviceRevoked,
    OutdatedHome,
}

impl From<ClientNext> for FfiNext {
    fn from(n: ClientNext) -> Self {
        match n {
            ClientNext::Idle => FfiNext::Idle,
            ClientNext::Changed {
                feed,
                session,
                full_reload,
                items_changed,
                changes,
                any_before_viewport,
            } => FfiNext::Changed {
                feed,
                session,
                full_reload,
                items_changed,
                changes: changes.into_iter().map(FfiBlockChange::from).collect(),
                any_before_viewport,
            },
            ClientNext::Behind { feed } => FfiNext::Behind { feed },
            ClientNext::Intent { command_id } => FfiNext::Intent { command_id },
            ClientNext::Locked { feed } => FfiNext::Locked { feed },
            ClientNext::DeviceRevoked => FfiNext::DeviceRevoked,
            ClientNext::OutdatedHome => FfiNext::OutdatedHome,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiReplicaStats {
    pub present_blocks: u64,
    pub max_ord: u64,
    pub gap_count: u64,
    pub pending_bubbles: u64,
    pub has_draft: bool,
    pub locked: bool,
    pub ready: bool,
    pub generation: u64,
    pub seq: u64,
    pub db_bytes: u64,
    pub wal_bytes: u64,
    pub shm_bytes: u64,
}

impl From<ReplicaStats> for FfiReplicaStats {
    fn from(s: ReplicaStats) -> Self {
        Self {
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
        }
    }
}

// ------------------------------------------------------------------ M2 / Gate 2 Records & Enums

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiDraftWithVersion {
    pub text: Option<String>,
    pub version: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiOfflineGrantStatus {
    pub valid: bool,
    pub expires_at_ms: u64,
    pub policy_generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiWipeOutcome {
    pub wiped: bool,
    pub wal_scrubbed: bool,
    pub stale_ignored: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiSessionTask {
    pub task_id: String,
    pub rev: u64,
    pub state: String,
    pub submit_command_id: String,
}

impl From<TaskView> for FfiSessionTask {
    fn from(t: TaskView) -> Self {
        let state = t.state_name().to_owned();
        Self {
            task_id: t.task_id,
            rev: t.rev,
            state,
            submit_command_id: t.submit_command_id.unwrap_or_default(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiSessionAccessMode {
    All,
    Only,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiSessionDirectory {
    pub mode: FfiSessionAccessMode,
    pub sessions: Vec<String>,
    pub policy_generation: u64,
    pub revoked_sessions: Vec<String>,
    pub reauthorized_sessions: Vec<String>,
}

impl From<SessionDirectory> for FfiSessionDirectory {
    fn from(d: SessionDirectory) -> Self {
        let mode = match d.access {
            SessionAccessSpec::All => FfiSessionAccessMode::All,
            SessionAccessSpec::Only { .. } => FfiSessionAccessMode::Only,
        };
        Self {
            mode,
            sessions: d.sessions,
            policy_generation: d.policy_generation,
            revoked_sessions: d.revoked_sessions,
            reauthorized_sessions: d.reauthorized_sessions,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FfiSyncEvent {
    BlocksChanged {
        session: String,
        max_ord: u64,
        generation: u64,
    },
    SessionRevoked {
        session: String,
        reason: String,
        policy_generation: u64,
    },
    DeviceRevoked {
        reason: String,
    },
    Disconnected {
        reason: String,
    },
    ApprovalsUpdated,
    OutboxUpdated {
        session: String,
    },
}

impl From<SyncEvent> for FfiSyncEvent {
    fn from(ev: SyncEvent) -> Self {
        match ev {
            SyncEvent::BlocksChanged {
                session,
                max_ord,
                generation,
            } => FfiSyncEvent::BlocksChanged {
                session,
                max_ord,
                generation,
            },
            SyncEvent::SessionRevoked {
                session,
                reason,
                policy_generation,
            } => FfiSyncEvent::SessionRevoked {
                session,
                reason,
                policy_generation,
            },
            SyncEvent::DeviceRevoked { reason } => FfiSyncEvent::DeviceRevoked { reason },
            SyncEvent::Disconnected { reason } => FfiSyncEvent::Disconnected { reason },
            SyncEvent::ApprovalsUpdated => FfiSyncEvent::ApprovalsUpdated,
            SyncEvent::OutboxUpdated { session } => FfiSyncEvent::OutboxUpdated { session },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiPairingSession {
    pub pairing_id: String,
    pub workspace: String,
    pub home_cert_fp: String,
    pub short_code: String,
    pub pairing_addr: String,
    pub sync_addr: String,
    pub client_key_pem: String,
    pub expires_at_ms: u64,
}

impl From<PairingSession> for FfiPairingSession {
    fn from(s: PairingSession) -> Self {
        Self {
            pairing_id: s.pairing_id,
            workspace: s.workspace,
            home_cert_fp: s.home_cert_fp,
            short_code: s.short_code,
            pairing_addr: s.pairing_addr,
            sync_addr: s.sync_addr,
            client_key_pem: s.client_key_pem,
            expires_at_ms: s.expires_at_ms,
        }
    }
}

impl From<FfiPairingSession> for PairingSession {
    fn from(s: FfiPairingSession) -> Self {
        Self {
            pairing_id: s.pairing_id,
            workspace: s.workspace,
            home_cert_fp: s.home_cert_fp,
            short_code: s.short_code,
            pairing_addr: s.pairing_addr,
            sync_addr: s.sync_addr,
            client_key_pem: s.client_key_pem,
            expires_at_ms: s.expires_at_ms,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiPairedIdentity {
    pub workspace: String,
    pub device_id: String,
    pub home_cert_pem: String,
    pub client_cert_pem: String,
    pub client_key_pem: String,
    pub sync_addr: String,
    pub home_cert_fp: String,
}

impl From<PairedIdentity> for FfiPairedIdentity {
    fn from(id: PairedIdentity) -> Self {
        Self {
            workspace: id.workspace,
            device_id: id.device_id,
            home_cert_pem: id.home_cert_pem,
            client_cert_pem: id.client_cert_pem,
            client_key_pem: id.client_key_pem,
            sync_addr: id.sync_addr,
            home_cert_fp: id.home_cert_fp,
        }
    }
}

impl From<FfiPairedIdentity> for PairedIdentity {
    fn from(id: FfiPairedIdentity) -> Self {
        Self {
            workspace: id.workspace,
            device_id: id.device_id,
            home_cert_pem: id.home_cert_pem,
            client_cert_pem: id.client_cert_pem,
            client_key_pem: id.client_key_pem,
            sync_addr: id.sync_addr,
            home_cert_fp: id.home_cert_fp,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiApproval {
    pub approval_id: String,
    pub task_id: String,
    pub action_id: String,
    pub session: String,
    pub title: String,
    pub summary: String,
    pub diff_preview: String,
    pub params_digest_hex: String,
    pub policy_generation: u64,
    pub expires_at_ms: u64,
    pub status: String,
    pub decided_by: Option<String>,
}

impl From<ApprovalView> for FfiApproval {
    fn from(a: ApprovalView) -> Self {
        Self {
            approval_id: a.approval_id,
            task_id: a.task_id,
            action_id: a.action_id,
            session: a.session,
            title: a.title,
            summary: a.summary,
            diff_preview: a.diff_preview,
            params_digest_hex: a.params_digest_hex,
            policy_generation: a.policy_generation,
            expires_at_ms: a.expires_at_ms,
            status: a.status,
            decided_by: a.decided_by,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiApprovalVerdict {
    Approve,
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiSyncOutcome {
    Complete,
    Incomplete,
    Failed,
}

impl From<SyncOutcome> for FfiSyncOutcome {
    fn from(o: SyncOutcome) -> Self {
        match o {
            SyncOutcome::Complete => FfiSyncOutcome::Complete,
            SyncOutcome::Incomplete => FfiSyncOutcome::Incomplete,
            SyncOutcome::Failed => FfiSyncOutcome::Failed,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiSyncStatus {
    pub connected: bool,
    pub revoked: bool,
    pub outcome: FfiSyncOutcome,
    pub last_sync_ms: u64,
    pub home_id: String,
    pub home_epoch: u64,
    pub policy_generation: u64,
    pub pending_outbox_count: u64,
    pub last_error: Option<String>,
    pub session_directory: Option<FfiSessionDirectory>,
}

impl From<SyncStatus> for FfiSyncStatus {
    fn from(s: SyncStatus) -> Self {
        Self {
            connected: s.connected,
            revoked: s.revoked,
            outcome: FfiSyncOutcome::from(s.outcome),
            last_sync_ms: s.last_sync_ms,
            home_id: s.home_id,
            home_epoch: s.home_epoch,
            policy_generation: s.policy_generation,
            pending_outbox_count: s.pending_outbox_count,
            last_error: s.last_error,
            session_directory: s.session_directory.map(FfiSessionDirectory::from),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiSyncMetrics {
    pub connect_ms: u64,
    pub catchup_ms: u64,
    pub last_event_latency_ms: u64,
    pub bytes_rx: u64,
    pub bytes_tx: u64,
    pub reconnect_count: u64,
}

impl From<SyncMetrics> for FfiSyncMetrics {
    fn from(m: SyncMetrics) -> Self {
        Self {
            connect_ms: m.connect_ms,
            catchup_ms: m.catchup_ms,
            last_event_latency_ms: m.last_event_latency_ms,
            bytes_rx: m.bytes_rx,
            bytes_tx: m.bytes_tx,
            reconnect_count: m.reconnect_count,
        }
    }
}

// ------------------------------------------------------------------ M2 Pairing Functions

#[uniffi::export]
pub fn ffi_pair_begin(
    qr_payload: String,
    device_name: String,
) -> Result<FfiPairingSession, FfiError> {
    let rt = ffi_runtime()?;
    let session = rt.block_on(pair_begin(&qr_payload, &device_name))?;
    Ok(session.into())
}

#[uniffi::export]
pub fn ffi_pair_finish(session: FfiPairingSession) -> Result<FfiPairedIdentity, FfiError> {
    let rt = ffi_runtime()?;
    let native: PairingSession = session.into();
    let identity = rt.block_on(pair_finish(&native))?;
    Ok(identity.into())
}

// ------------------------------------------------------------------ Replica Handle

#[derive(uniffi::Object)]
pub struct WovraReplicaHandle {
    inner: Arc<WovraClient>,
}

#[uniffi::export]
impl WovraReplicaHandle {
    #[uniffi::constructor]
    pub fn open(path: String, workspace: String) -> Result<Arc<Self>, FfiError> {
        let cfg = OpenConfig {
            workspace: if workspace.is_empty() { "w1".to_owned() } else { workspace },
            ..OpenConfig::default()
        };
        let inner = Arc::new(WovraClient::open_with(path, cfg)?);
        Ok(Arc::new(Self { inner }))
    }

    #[uniffi::constructor]
    pub fn open_with_owner(
        path: String,
        account: String,
        workspace: String,
        home_id: String,
        device_id: String,
    ) -> Result<Arc<Self>, FfiError> {
        if workspace.trim().is_empty() || home_id.trim().is_empty() || device_id.trim().is_empty() {
            return Err(FfiError::Invalid {
                message: "workspace, home_id, and device_id are required".into(),
            });
        }
        let binding = ClientReplicaBinding {
            account_id: if account.trim().is_empty() { "default".to_owned() } else { account },
            workspace_id: workspace,
            home_id,
            device_id,
        };
        let inner = Arc::new(WovraClient::open_bound(path, binding, false)?);
        Ok(Arc::new(Self { inner }))
    }

    pub fn set_viewport(&self, session: String, first_visible_ord: Option<u64>) {
        self.inner.set_viewport(&session, first_visible_ord);
    }

    pub fn page(
        &self,
        session: String,
        before: Option<u64>,
        limit: u32,
    ) -> Result<FfiPage, FfiError> {
        Ok(self.inner.page(&session, before, limit as usize)?.into())
    }

    pub fn bubbles(&self, session: String) -> Result<Vec<FfiPendingBubble>, FfiError> {
        Ok(self.inner.bubbles(&session)?.into_iter().map(FfiPendingBubble::from).collect())
    }

    pub fn draft(&self, session: String) -> Result<Option<String>, FfiError> {
        Ok(self.inner.draft(&session)?)
    }

    pub fn draft_with_version(&self, session: String) -> Result<FfiDraftWithVersion, FfiError> {
        let d = self.inner.draft_state(&session)?;
        Ok(FfiDraftWithVersion { text: d.text, version: d.version })
    }

    pub fn save_draft(&self, session: String, text: Option<String>) -> Result<(), FfiError> {
        Ok(self.inner.save_draft(&session, text.as_deref())?)
    }

    pub fn save_draft_cas(
        &self,
        session: String,
        text: Option<String>,
        expected_version: u64,
    ) -> Result<u64, FfiError> {
        let saved =
            self.inner
                .save_draft_if(&session, text.as_deref(), Some(expected_version), None)?;
        if !saved.applied {
            return Err(FfiError::VersionConflict {
                current_rev: saved.draft.version,
                message: format!(
                    "draft version conflict (expected {expected_version}, current {})",
                    saved.draft.version
                ),
            });
        }
        Ok(saved.draft.version)
    }

    pub fn save_offline_grant(
        &self,
        expires_at_ms: u64,
        policy_generation: u64,
    ) -> Result<(), FfiError> {
        Ok(self.inner.save_offline_grant(expires_at_ms, policy_generation)?)
    }

    pub fn check_offline_grant(&self, now_ms: u64) -> Result<FfiOfflineGrantStatus, FfiError> {
        match self.inner.check_offline_grant(now_ms)? {
            OfflineGrantStatus::Valid {
                expires_at_ms,
                policy_generation,
            } => Ok(FfiOfflineGrantStatus {
                valid: true,
                expires_at_ms,
                policy_generation,
            }),
            OfflineGrantStatus::Expired {
                expires_at_ms,
                policy_generation,
            } => Ok(FfiOfflineGrantStatus {
                valid: false,
                expires_at_ms,
                policy_generation,
            }),
            OfflineGrantStatus::Missing => Ok(FfiOfflineGrantStatus {
                valid: false,
                expires_at_ms: 0,
                policy_generation: 0,
            }),
            OfflineGrantStatus::Revoked => Err(FfiError::DeviceRevoked {
                message: "device has been revoked".into(),
            }),
        }
    }

    pub fn send(&self, req: FfiSendRequest) -> Result<FfiQueuedBubble, FfiError> {
        let out = self.inner.send(SendRequest {
            command_id: req.command_id,
            session: req.session,
            task: req.task,
            text: req.text,
            budget_units: req.budget_units,
            pinned_runner: req.pinned_runner,
            retry_safe: req.retry_safe,
            expected_draft_version: req.expected_draft_version,
            supersede_command_id: None,
        })?;
        Ok(FfiQueuedBubble {
            bubble: out.bubble.into(),
            draft_version: out.draft.version,
        })
    }

    pub fn follow_up(&self, req: FfiFollowUpRequest) -> Result<FfiQueuedBubble, FfiError> {
        let out = self.inner.follow_up(FollowUpRequest {
            command_id: req.command_id,
            session: req.session,
            task: req.task,
            expected_rev: req.expected_rev,
            text: req.text,
            expected_draft_version: req.expected_draft_version,
            supersede_command_id: None,
        })?;
        Ok(FfiQueuedBubble {
            bubble: out.bubble.into(),
            draft_version: out.draft.version,
        })
    }

    pub fn cancel(
        &self,
        submit_command_id: String,
        cancel_command_id: String,
    ) -> Result<FfiCancelOutcome, FfiError> {
        Ok(self.inner.cancel(&submit_command_id, &cancel_command_id)?.into())
    }

    pub fn cancel_task(
        &self,
        task_id: String,
        expected_rev: u64,
        cancel_command_id: String,
    ) -> Result<FfiCancelOutcome, FfiError> {
        Ok(self
            .inner
            .cancel_task(&task_id, expected_rev, &cancel_command_id)?
            .into())
    }

    pub fn connected(&self) -> Result<Vec<u8>, FfiError> {
        Ok(self.inner.connected()?)
    }

    pub fn receive(&self, frame: Vec<u8>) -> Result<FfiNext, FfiError> {
        Ok(self.inner.receive(&frame)?.into())
    }

    pub fn receive_at_viewport(
        &self,
        frame: Vec<u8>,
        viewport_first_ord: Option<u64>,
    ) -> Result<FfiNext, FfiError> {
        Ok(self.inner.receive_at_viewport(&frame, viewport_first_ord)?.into())
    }

    pub fn outgoing(
        &self,
        active_session: Option<String>,
        feeds: Vec<String>,
    ) -> Result<Vec<Vec<u8>>, FfiError> {
        Ok(self.inner.outgoing_default(active_session.as_deref(), &feeds)?)
    }

    pub fn scrub(&self) -> Result<bool, FfiError> {
        Ok(self.inner.scrub()?)
    }

    pub fn stats(&self, session: String) -> Result<FfiReplicaStats, FfiError> {
        Ok(self.inner.stats(&session)?.into())
    }

    pub fn apply_revocation_wipe(
        &self,
        session: Option<String>,
    ) -> Result<FfiWipeOutcome, FfiError> {
        let res = self.inner.apply_revocation_wipe_detailed(session.as_deref())?;
        Ok(FfiWipeOutcome {
            wiped: res.wiped,
            wal_scrubbed: res.wal_scrubbed,
            stale_ignored: false,
        })
    }

    /// Generation-aware single-session revocation wipe (R7 P0-3):
    /// Routes through the single-transaction `apply_session_policy_tx` state machine so a delayed
    /// gen-`N` single-session wipe arriving after gen-`N+1` re-authorization committed is safely
    /// ignored (`stale_ignored = true`) without erasing or re-locking the session.
    pub fn apply_session_revocation_wipe_with_gen(
        &self,
        session: String,
        policy_generation: u64,
    ) -> Result<FfiWipeOutcome, FfiError> {
        let res = self
            .inner
            .apply_session_revocation_wipe_with_gen(&session, policy_generation)?;
        Ok(FfiWipeOutcome {
            wiped: res.wiped,
            wal_scrubbed: res.wal_scrubbed,
            stale_ignored: res.stale_ignored,
        })
    }

    pub fn list_session_tasks(&self, session: String) -> Result<Vec<FfiSessionTask>, FfiError> {
        Ok(self
            .inner
            .list_session_tasks(&session)?
            .into_iter()
            .map(FfiSessionTask::from)
            .collect())
    }

    pub fn simulate_disk_full_for_test(&self, enabled: bool) {
        self.inner.simulate_disk_full_for_test(enabled);
    }

    pub fn list_approvals(&self) -> Result<Vec<FfiApproval>, FfiError> {
        Ok(self.inner.list_approvals()?.into_iter().map(FfiApproval::from).collect())
    }

    pub fn get_approval(&self, approval_id: String) -> Result<Option<FfiApproval>, FfiError> {
        Ok(self.inner.get_approval(&approval_id)?.map(FfiApproval::from))
    }

    pub fn decide_approval_online_only(
        &self,
        approval_id: String,
        action_id: String,
        params_digest_hex: String,
        policy_generation: u64,
        verdict: FfiApprovalVerdict,
    ) -> Result<(), FfiError> {
        Ok(self.inner.decide_approval_online_only(
            &approval_id,
            &action_id,
            &params_digest_hex,
            policy_generation,
            verdict == FfiApprovalVerdict::Approve,
        )?)
    }

    pub fn get_cached_object_diff(
        &self,
        object_sha256: String,
        session: String,
    ) -> Result<String, FfiError> {
        Ok(self.inner.get_cached_object_diff(&object_sha256, &session)?)
    }
}

// ------------------------------------------------------------------ M2 Sync Handle

#[derive(uniffi::Object)]
pub struct FfiSyncHandle {
    sync: Arc<SyncClient>,
}

#[uniffi::export]
impl FfiSyncHandle {
    #[uniffi::constructor]
    pub fn connect(
        client: Arc<WovraReplicaHandle>,
        identity: FfiPairedIdentity,
        active_session: String,
        staging_dir: String,
    ) -> Result<Arc<Self>, FfiError> {
        if staging_dir.trim().is_empty() {
            return Err(FfiError::Invalid {
                message: "staging_dir is required for resumable object transfers".into(),
            });
        }
        let rt = ffi_runtime()?;
        let sync = rt.block_on(SyncClient::connect_with_staging(
            Arc::clone(&client.inner),
            identity.into(),
            active_session,
            PathBuf::from(staging_dir),
        ))?;
        Ok(Arc::new(Self { sync }))
    }

    pub fn set_active_session(&self, session: String) -> Result<(), FfiError> {
        let rt = ffi_runtime()?;
        rt.block_on(self.sync.set_active_session(session))?;
        Ok(())
    }

    /// Returns the authoritative authorized session list from Home, returning an explicit
    /// `Err` on network/auth failure (NEVER folds errors into an empty vector, P0-1).
    pub fn authorized_sessions(&self) -> Result<Vec<String>, FfiError> {
        let rt = ffi_runtime()?;
        let sessions = rt.block_on(self.sync.authorized_sessions())?;
        Ok(sessions)
    }

    /// Queries Home `GET /v1/sessions` and returns the structured `FfiSessionDirectory`
    /// (`mode`, `sessions`, `policy_generation`). Network/auth failures return `Err` (P0-1).
    pub fn get_session_directory(&self) -> Result<FfiSessionDirectory, FfiError> {
        let rt = ffi_runtime()?;
        let dir = rt.block_on(self.sync.authorized_session_directory())?;
        Ok(dir.into())
    }

    pub fn authorized_session_directory(&self) -> Result<FfiSessionDirectory, FfiError> {
        self.get_session_directory()
    }

    pub fn reconnect_if_needed(&self) -> Result<FfiSyncStatus, FfiError> {
        let rt = ffi_runtime()?;
        let st = rt.block_on(self.sync.reconnect_if_needed())?;
        Ok(st.into())
    }

    pub fn poll_events(&self, max_events: u32) -> Vec<FfiSyncEvent> {
        self.sync
            .poll_events(max_events as usize)
            .into_iter()
            .map(FfiSyncEvent::from)
            .collect()
    }

    pub fn list_session_tasks(&self, session: String) -> Vec<FfiSessionTask> {
        self.sync
            .list_session_tasks(&session)
            .unwrap_or_default()
            .into_iter()
            .map(FfiSessionTask::from)
            .collect()
    }

    pub fn sync_once(&self) -> Result<FfiSyncStatus, FfiError> {
        let rt = ffi_runtime()?;
        let status = rt.block_on(self.sync.sync_once())?;
        Ok(status.into())
    }

    pub fn status(&self) -> FfiSyncStatus {
        self.sync.status().into()
    }

    pub fn metrics(&self) -> FfiSyncMetrics {
        self.sync.metrics().into()
    }

    pub fn list_approvals(&self) -> Result<Vec<FfiApproval>, FfiError> {
        let rt = ffi_runtime()?;
        let list = rt.block_on(self.sync.list_approvals())?;
        Ok(list.into_iter().map(FfiApproval::from).collect())
    }

    pub fn decide_approval(
        &self,
        approval_id: String,
        action_id: String,
        params_digest_hex: String,
        policy_generation: u64,
        verdict: FfiApprovalVerdict,
    ) -> Result<FfiApproval, FfiError> {
        let rt = ffi_runtime()?;
        let updated = rt.block_on(self.sync.decide_approval(
            &approval_id,
            &action_id,
            &params_digest_hex,
            policy_generation,
            verdict == FfiApprovalVerdict::Approve,
        ))?;
        Ok(updated.into())
    }

    pub fn fetch_object_diff(
        &self,
        object_sha256: String,
        session: String,
    ) -> Result<String, FfiError> {
        let rt = ffi_runtime()?;
        let text = rt.block_on(self.sync.fetch_object_diff(&object_sha256, &session))?;
        Ok(text)
    }

    pub fn disconnect(&self) {
        self.sync.disconnect();
    }
}
