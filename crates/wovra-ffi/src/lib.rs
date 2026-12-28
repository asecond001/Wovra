//! UniFFI Swift bridge exposing `wovra-client` and `wovra-net` (M2 / Gate 2) to the iOS UIKit shell.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex, OnceLock, RwLock, Weak,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use wovra_client::{
    ApprovalView, BlockAuthor, BlockChange, BlockChangeKind, BlockView, BubbleState, CancelOutcome,
    ClientError, ClientNext, ClientReplicaBinding, FollowUpRequest, OfflineGrantStatus, OpenConfig, OrdRange,
    PageView, PendingBubble, ReplicaStats, SendRequest, TaskView, WovraClient,
};
use wovra_net::{
    NetError, PairedIdentity, PairingSession, SessionAccessSpec, SessionDirectory, SyncClient,
    SyncClientOptions, SyncEvent, SyncMetrics, SyncOutcome, SyncStatus,
    http1::send_http_request,
    pair_ack_v2, pair_begin, pair_begin_v2, pair_finish, pair_pickup_v2,
    pki::{mtls_client_config, server_name_for_addr},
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
    #[error("handle is quiesced for background suspension")]
    Quiesced,
}

impl From<ClientError> for FfiError {
    fn from(err: ClientError) -> Self {
        match err {
            ClientError::Corrupt(message) => FfiError::Corrupt { message },
            ClientError::NewerVersion { found, supported } => FfiError::NewerVersion { found, supported },
            ClientError::Locked => FfiError::Locked,
            ClientError::OnlineOnly => FfiError::OnlineOnly,
            ClientError::IdReused => FfiError::IdReused,
            ClientError::DiskFull(message) => FfiError::DiskFull { message },
            ClientError::PermissionDenied(message) => FfiError::PermissionDenied { message },
            ClientError::SessionLocked(session) => FfiError::SessionLocked { session },
            ClientError::TlsUntrusted(message) => FfiError::TlsUntrusted { message },
            ClientError::OfflineGrantExpired { expires_at_ms, policy_generation } => {
                FfiError::OfflineGrantExpired {
                    message: format!(
                        "offline grant expired at {expires_at_ms} (policy_generation {policy_generation})"
                    ),
                }
            }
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
            e @ (ClientError::OwnershipMismatch(_) | ClientError::Unclaimed(_) | ClientError::Superseded) => {
                FfiError::Invalid { message: e.to_string() }
            }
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
            NetError::Network(message) => {
                if message.contains("CertificateRevoked") {
                    FfiError::DeviceRevoked { message }
                } else {
                    FfiError::Network { message }
                }
            }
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
    BlocksChanged { session: String, max_ord: u64, generation: u64 },
    SessionRevoked { session: String, reason: String, policy_generation: u64 },
    DeviceRevoked { reason: String },
    Disconnected { reason: String },
    ApprovalsUpdated,
    OutboxUpdated { session: String },
}

impl From<SyncEvent> for FfiSyncEvent {
    fn from(ev: SyncEvent) -> Self {
        match ev {
            SyncEvent::BlocksChanged { session, max_ord, generation } => {
                FfiSyncEvent::BlocksChanged { session, max_ord, generation }
            }
            SyncEvent::SessionRevoked { session, reason, policy_generation } => {
                FfiSyncEvent::SessionRevoked { session, reason, policy_generation }
            }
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

/// Bounded report returned by [`WovraReplicaHandle::quiesce`] and [`FfiSyncHandle::quiesce`]
/// (ADR-002 §3.4) describing whether in-flight operations, object/staging locks, sync tasks,
/// and `PRAGMA wal_checkpoint(TRUNCATE)` drained cleanly before the background suspension deadline.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct QuiesceReport {
    pub drained_cleanly: bool,
    pub wal_truncated: bool,
    pub cancelled_tasks: u32,
    pub elapsed_ms: u64,
    pub reason: Option<String>,
}

pub const APPROVAL_V2_META_PREFIX: &str = "<!--wovra-approval-v2:";
pub const APPROVAL_V2_META_SUFFIX: &str = "-->";
pub const VERIFICATION_TRUST_INDEPENDENT: &str = "independent_verified";
pub const VERIFICATION_TRUST_SELF_SINGLE_HOST: &str = "self_verified_single_host";

/// Structured Approval V2 metadata carried over the FFI boundary (ADR-002 §2.5 #3, U4).
/// Strict typed JSON schema (`deny_unknown_fields`): unknown or malformed envelopes fail closed.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalV2Metadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_object_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_complete: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_trust: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_log_object: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub send_gen: Option<u64>,
}

/// Encodes structured Approval V2 metadata as a strict JSON trailing envelope on `human_summary`
/// so Home / test harnesses can pass real `diff_object_sha256`, `diff_complete`,
/// `verification_trust`, `test_log_object`, and `send_gen` through `ApprovalView`.
pub fn encode_approval_v2_summary(human_summary: &str, meta: &ApprovalV2Metadata) -> String {
    let Ok(json) = serde_json::to_string(meta) else {
        return human_summary.to_owned();
    };
    if json == "{}" {
        return human_summary.to_owned();
    }
    if human_summary.is_empty() {
        format!("{APPROVAL_V2_META_PREFIX}{json}{APPROVAL_V2_META_SUFFIX}")
    } else {
        format!("{human_summary}\n{APPROVAL_V2_META_PREFIX}{json}{APPROVAL_V2_META_SUFFIX}")
    }
}

fn normalize_sha256_hex(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(trimmed.to_ascii_lowercase())
    } else {
        None
    }
}

/// Fail-closed verification trust normalization (ADR-002 U4 / Astra P0 #1):
/// ONLY explicit `"independent_verified"` yields `"independent_verified"`.
/// Absent, empty, or unrecognized values ALWAYS fail closed to `"self_verified_single_host"`
/// so missing evidence can NEVER bypass human inspection gates.
fn normalize_verification_trust(raw: Option<&str>) -> String {
    match raw.map(str::trim) {
        Some(s)
            if s.eq_ignore_ascii_case("independent_verified")
                || s.eq_ignore_ascii_case("independentverified") =>
        {
            VERIFICATION_TRUST_INDEPENDENT.to_owned()
        }
        _ => VERIFICATION_TRUST_SELF_SINGLE_HOST.to_owned(),
    }
}

/// Parses ONLY explicit structured typed JSON Approval V2 metadata (`<!--wovra-approval-v2:{...}-->`
/// or a strict typed JSON object in `summary`). Never uses loose summary/diff-preview text
/// heuristics; missing or unparseable metadata fails closed with empty/conservative defaults.
fn parse_approval_v2_metadata(summary: &str) -> (String, ApprovalV2Metadata) {
    if let Some(start) = summary.find(APPROVAL_V2_META_PREFIX)
        && let Some(rel_end) = summary[start + APPROVAL_V2_META_PREFIX.len()..].find(APPROVAL_V2_META_SUFFIX)
    {
        let json_start = start + APPROVAL_V2_META_PREFIX.len();
        let json_end = json_start + rel_end;
        let json = summary[json_start..json_end].trim();

        let before = summary[..start].trim_end_matches(['\n', '\r']);
        let after = summary[json_end + APPROVAL_V2_META_SUFFIX.len()..].trim_start_matches(['\n', '\r']);
        let clean_summary = match (before.is_empty(), after.is_empty()) {
            (true, true) => String::new(),
            (false, true) => before.to_owned(),
            (true, false) => after.to_owned(),
            (false, false) => format!("{before}\n{after}"),
        };

        let meta = match serde_json::from_str::<ApprovalV2Metadata>(json) {
            Ok(mut parsed) => {
                parsed.diff_object_sha256 = normalize_sha256_hex(parsed.diff_object_sha256.as_deref());
                parsed.test_log_object = normalize_sha256_hex(parsed.test_log_object.as_deref());
                parsed.send_gen = parsed.send_gen.filter(|&g| g > 0);
                parsed
            }
            Err(_) => ApprovalV2Metadata::default(),
        };
        return (clean_summary, meta);
    }

    let trimmed = summary.trim();
    if trimmed.starts_with('{')
        && trimmed.ends_with('}')
        && let Ok(mut parsed) = serde_json::from_str::<ApprovalV2Metadata>(trimmed)
    {
        parsed.diff_object_sha256 = normalize_sha256_hex(parsed.diff_object_sha256.as_deref());
        parsed.test_log_object = normalize_sha256_hex(parsed.test_log_object.as_deref());
        parsed.send_gen = parsed.send_gen.filter(|&g| g > 0);
        return (String::new(), parsed);
    }

    // Absent or unstructured summary -> fail closed with conservative defaults.
    (summary.to_owned(), ApprovalV2Metadata::default())
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiApproval {
    pub approval_id: String,
    pub task_id: String,
    pub action_id: String,
    pub session_id: String,
    pub title: String,
    pub summary: String,
    pub diff_preview: String,
    pub params_digest_hex: String,
    pub policy_generation: u64,
    pub diff_object_sha256: Option<String>,
    pub diff_complete: bool,
    pub verification_trust: String,
    pub test_log_object: Option<String>,
    pub send_gen: Option<u64>,
    pub expires_at_ms: u64,
    pub status: String,
    pub decided_by: Option<String>,
}

/// Alias matching ADR-002 / M6-2b Approval V2 FFI naming.
pub type FfiApprovalView = FfiApproval;

impl From<ApprovalView> for FfiApproval {
    fn from(a: ApprovalView) -> Self {
        let (clean_summary, meta) = if let Some(metadata) = a.metadata_v2 {
            (
                a.summary,
                ApprovalV2Metadata {
                    session_id: Some(a.session.clone()),
                    diff_object_sha256: normalize_sha256_hex(metadata.diff_object_sha256.as_deref()),
                    diff_complete: Some(metadata.diff_complete),
                    verification_trust: Some(
                        match metadata.verification_trust.as_str_name() {
                            "INDEPENDENT_VERIFIED" => VERIFICATION_TRUST_INDEPENDENT,
                            _ => VERIFICATION_TRUST_SELF_SINGLE_HOST,
                        }
                        .into(),
                    ),
                    test_log_object: normalize_sha256_hex(metadata.test_log_object.as_deref()),
                    send_gen: metadata.send_gen,
                },
            )
        } else {
            parse_approval_v2_metadata(&a.summary)
        };
        let session_id = {
            let trimmed = a.session.trim();
            if !trimmed.is_empty() {
                trimmed.to_owned()
            } else {
                meta.session_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_default()
                    .to_owned()
            }
        };
        // Fail-closed defaults (Astra P0 #1): missing evidence NEVER defaults to independent_verified or diff_complete=true.
        let verification_trust = normalize_verification_trust(meta.verification_trust.as_deref());
        let diff_complete = meta.diff_complete.unwrap_or(false);
        Self {
            approval_id: a.approval_id,
            task_id: a.task_id,
            action_id: a.action_id,
            session_id,
            title: a.title,
            summary: clean_summary,
            diff_preview: a.diff_preview,
            params_digest_hex: a.params_digest_hex,
            policy_generation: a.policy_generation,
            diff_object_sha256: meta.diff_object_sha256,
            diff_complete,
            verification_trust,
            test_log_object: meta.test_log_object,
            send_gen: meta.send_gen.filter(|&g| g > 0),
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
pub fn ffi_pair_begin(qr_payload: String, device_name: String) -> Result<FfiPairingSession, FfiError> {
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

#[derive(Clone, uniffi::Record)]
pub struct FfiPairingCredentialsV2 {
    pub identity: FfiPairedIdentity,
    pub device_route_ticket: Option<String>,
}

#[uniffi::export]
pub fn ffi_pair_begin_v2(qr_payload: String, device_name: String) -> Result<FfiPairingSession, FfiError> {
    let session = ffi_runtime()?.block_on(pair_begin_v2(&qr_payload, &device_name, None))?;
    Ok(session.into())
}

/// Returns the credential to the platform's secure store without acknowledging it.
#[uniffi::export]
pub fn ffi_pair_pickup_v2(session: FfiPairingSession) -> Result<FfiPairingCredentialsV2, FfiError> {
    let native = session.into();
    let credentials = ffi_runtime()?.block_on(pair_pickup_v2(&native, Duration::from_secs(120), None))?;
    Ok(FfiPairingCredentialsV2 {
        identity: credentials.identity.into(),
        device_route_ticket: credentials.device_route_ticket,
    })
}

/// The platform calls this once the credential is durable.
#[uniffi::export]
pub fn ffi_pair_ack_v2(session: FfiPairingSession) -> Result<(), FfiError> {
    let native = session.into();
    ffi_runtime()?.block_on(pair_ack_v2(&native, None))?;
    Ok(())
}

// ------------------------------------------------------------------ Quiesce Coordination (ADR-002 §3.4)

#[derive(Clone)]
enum ReplicaOpenParams {
    Unbound { path: PathBuf, workspace: String },
    Bound { path: PathBuf, binding: ClientReplicaBinding, claim: bool },
}

impl ReplicaOpenParams {
    fn path(&self) -> &Path {
        match self {
            ReplicaOpenParams::Unbound { path, .. } | ReplicaOpenParams::Bound { path, .. } => path.as_path(),
        }
    }

    fn open_client(&self) -> Result<WovraClient, FfiError> {
        match self {
            ReplicaOpenParams::Unbound { path, workspace } => {
                let cfg = OpenConfig {
                    workspace: if workspace.is_empty() { "w1".to_owned() } else { workspace.clone() },
                    ..OpenConfig::default()
                };
                Ok(WovraClient::open_with(path, cfg)?)
            }
            ReplicaOpenParams::Bound { path, binding, claim } => {
                Ok(WovraClient::open_bound(path, binding.clone(), *claim)?)
            }
        }
    }
}

struct PendingDbDrainState {
    done: bool,
    wal_truncated: bool,
    reason: Option<String>,
    completed_at: Option<Instant>,
}

/// Retained background worker executing SQLite close + bounded `PRAGMA wal_checkpoint(TRUNCATE)`
/// so `quiesce(deadline_ms)` NEVER blocks the caller past `deadline` and NEVER detaches an
/// unfinished DB close/checkpoint (Astra P1 #4).
struct PendingDbDrainSlot {
    state: Mutex<PendingDbDrainState>,
    cv: Condvar,
    join: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl PendingDbDrainSlot {
    fn spawn(
        old_client: Option<Arc<WovraClient>>,
        db_path: PathBuf,
        deadline: Instant,
    ) -> Result<Arc<Self>, FfiError> {
        let slot = Arc::new(Self {
            state: Mutex::new(PendingDbDrainState {
                done: false,
                wal_truncated: false,
                reason: None,
                completed_at: None,
            }),
            cv: Condvar::new(),
            join: Mutex::new(None),
        });
        let slot_bg = Arc::clone(&slot);
        let handle = std::thread::Builder::new()
            .name("wovra-ffi-db-drain".into())
            .spawn(move || {
                drop(old_client);
                let res = run_bounded_wal_truncate(&db_path, deadline);
                let finished_at = Instant::now();
                if let Ok(mut s) = slot_bg.state.lock() {
                    s.done = true;
                    s.completed_at = Some(finished_at);
                    match res {
                        Ok(()) => {
                            s.wal_truncated = true;
                            s.reason = None;
                        }
                        Err(err) => {
                            s.wal_truncated = false;
                            s.reason = Some(err);
                        }
                    }
                    slot_bg.cv.notify_all();
                }
            })
            .map_err(|e| FfiError::Storage {
                message: format!("failed to spawn retained DB drain worker: {e}"),
            })?;
        if let Ok(mut j) = slot.join.lock() {
            *j = Some(handle);
        }
        Ok(slot)
    }

    fn is_done(&self) -> bool {
        self.state.lock().map(|s| s.done).unwrap_or(false)
    }

    fn wait_until(&self, deadline: Instant) -> Option<(bool, Option<String>, Instant)> {
        let Ok(mut s) = self.state.lock() else {
            return None;
        };
        while !s.done {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return None;
            }
            match self.cv.wait_timeout(s, remaining) {
                Ok((guard, timeout)) => {
                    s = guard;
                    if timeout.timed_out() && !s.done {
                        return None;
                    }
                }
                Err(_) => return None,
            }
        }
        Some((s.wal_truncated, s.reason.clone(), s.completed_at.unwrap_or_else(Instant::now)))
    }

    /// Joins the worker thread ONLY if `JoinHandle::is_finished()` is already true (non-blocking),
    /// retaining ownership of the `JoinHandle` otherwise so `quiesce`/`resume` NEVER block
    /// unboundedly on thread exit (Astra Round-3 P1 #2).
    fn try_join_nonblocking(&self) -> bool {
        let finished_handle = {
            let Ok(mut g) = self.join.lock() else {
                return false;
            };
            match g.as_ref() {
                None => return true,
                Some(h) if h.is_finished() => g.take(),
                Some(_) => return false,
            }
        };
        if let Some(h) = finished_handle {
            let _ = h.join();
        }
        true
    }

    /// Boundedly waits for `JoinHandle::is_finished()` within `deadline`, then joins non-blockingly.
    /// Retains the `JoinHandle` and returns `false` if the thread has not exited by `deadline`
    /// (Astra Round-3 P1 #2).
    fn try_join_until(&self, deadline: Instant) -> bool {
        if self.try_join_nonblocking() {
            return true;
        }
        let mut spins = 0u32;
        while Instant::now() < deadline {
            if self.try_join_nonblocking() {
                return true;
            }
            if spins < 8 {
                spins += 1;
                std::thread::yield_now();
            } else {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                std::thread::sleep(remaining.min(Duration::from_millis(1)));
            }
        }
        self.try_join_nonblocking()
    }

    fn is_fully_finished(&self) -> bool {
        self.is_done() && self.try_join_nonblocking()
    }
}

/// Retained `SyncClient::shutdown()` task handle owned by `WovraReplicaHandle` so timed-out
/// `quiesce()` calls NEVER drop a `SyncClient` or its `shutdown()` future; both `drained_cleanly`
/// and `resume_from_quiesce()` stay blocked until every retained shutdown has joined (Astra P1 #5).
struct PendingSyncShutdown {
    handle: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl PendingSyncShutdown {
    fn spawn(sync: Arc<SyncClient>, test_delay_ms: u64) -> Arc<Self> {
        let handle = match ffi_runtime() {
            Ok(rt) => Some(rt.spawn(async move {
                sync.shutdown().await;
                if test_delay_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(test_delay_ms)).await;
                }
            })),
            Err(_) => {
                sync.disconnect();
                None
            }
        };
        Arc::new(Self { handle: Mutex::new(handle) })
    }

    fn try_join_nonblocking(&self) -> bool {
        let finished_handle = {
            let Ok(mut g) = self.handle.lock() else {
                return false;
            };
            match g.as_ref() {
                None => return true,
                Some(h) if h.is_finished() => g.take(),
                Some(_) => return false,
            }
        };
        if let Some(h) = finished_handle
            && let Ok(rt) = ffi_runtime()
        {
            let _ = rt.block_on(h);
        }
        true
    }

    fn wait_join_until(&self, deadline: Instant) -> bool {
        let Some(mut h) = self.handle.lock().ok().and_then(|mut g| g.take()) else {
            return true;
        };
        let Ok(rt) = ffi_runtime() else {
            if let Ok(mut g) = self.handle.lock() {
                *g = Some(h);
            }
            return false;
        };
        if h.is_finished() {
            let _ = rt.block_on(h);
            return true;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            if let Ok(mut g) = self.handle.lock() {
                *g = Some(h);
            }
            return false;
        }
        match rt.block_on(async { tokio::time::timeout(remaining, &mut h).await }) {
            Ok(_) => true,
            Err(_) => {
                if let Ok(mut g) = self.handle.lock() {
                    *g = Some(h);
                }
                false
            }
        }
    }
}

/// Bounded condition-variable-backed lifecycle coordinator (Astra P1 #4, P1 #5):
/// - Bounds acquisition of the lifecycle transition lock strictly against the caller's `deadline`.
/// - Persistently retains any in-flight DB close/WAL checkpoint worker AND any in-flight
///   `SyncClient::shutdown()` JoinHandles across timed-out `quiesce()` calls so a subsequent
///   `quiesce()` never falsely reports `drained_cleanly = true` and `resume_from_quiesce()`
///   never re-opens while any drain/shutdown/guard is still active.
struct LifecycleState {
    busy: bool,
    wal_truncated_cleanly: bool,
    pending_db_drain: Option<Arc<PendingDbDrainSlot>>,
}

struct LifecycleCoordinator {
    state: Mutex<LifecycleState>,
    cv: Condvar,
    pending_sync_shutdowns: Mutex<Vec<Arc<PendingSyncShutdown>>>,
}

impl LifecycleCoordinator {
    fn new() -> Self {
        Self {
            state: Mutex::new(LifecycleState {
                busy: false,
                wal_truncated_cleanly: false,
                pending_db_drain: None,
            }),
            cv: Condvar::new(),
            pending_sync_shutdowns: Mutex::new(Vec::new()),
        }
    }

    fn try_acquire_until(&self, deadline: Instant) -> Result<Option<LifecycleGuard<'_>>, FfiError> {
        let mut s =
            self.state.lock().map_err(|_| FfiError::Storage { message: "lifecycle lock poisoned".into() })?;
        while s.busy {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(None);
            }
            let (guard, timeout) = self
                .cv
                .wait_timeout(s, remaining)
                .map_err(|_| FfiError::Storage { message: "lifecycle condvar poisoned".into() })?;
            s = guard;
            if timeout.timed_out() && s.busy {
                return Ok(None);
            }
        }
        s.busy = true;
        Ok(Some(LifecycleGuard { coord: self }))
    }

    fn acquire_blocking(&self) -> Result<LifecycleGuard<'_>, FfiError> {
        let mut s =
            self.state.lock().map_err(|_| FfiError::Storage { message: "lifecycle lock poisoned".into() })?;
        while s.busy {
            s = self
                .cv
                .wait(s)
                .map_err(|_| FfiError::Storage { message: "lifecycle condvar poisoned".into() })?;
        }
        s.busy = true;
        Ok(LifecycleGuard { coord: self })
    }

    fn is_wal_truncated(&self) -> bool {
        self.state.lock().map(|s| s.wal_truncated_cleanly).unwrap_or(false)
    }

    fn set_wal_truncated(&self, truncated: bool) {
        if let Ok(mut s) = self.state.lock() {
            s.wal_truncated_cleanly = truncated;
        }
    }

    fn peek_pending_db_drain(&self) -> Option<Arc<PendingDbDrainSlot>> {
        self.state.lock().ok().and_then(|s| s.pending_db_drain.clone())
    }

    fn set_pending_db_drain(&self, slot: Option<Arc<PendingDbDrainSlot>>) {
        if let Ok(mut s) = self.state.lock() {
            s.pending_db_drain = slot;
        }
    }

    fn push_pending_sync_shutdown(&self, slot: Arc<PendingSyncShutdown>) {
        if let Ok(mut list) = self.pending_sync_shutdowns.lock() {
            list.push(slot);
        }
    }

    fn drain_pending_sync_shutdowns_until(&self, deadline: Instant) -> bool {
        let pending: Vec<Arc<PendingSyncShutdown>> = match self.pending_sync_shutdowns.lock() {
            Ok(mut list) => std::mem::take(&mut *list),
            Err(_) => return false,
        };
        if pending.is_empty() {
            return true;
        }
        let mut still_running = Vec::new();
        for slot in pending {
            if !slot.wait_join_until(deadline) {
                still_running.push(slot);
            }
        }
        let all_done = still_running.is_empty();
        if !still_running.is_empty()
            && let Ok(mut list) = self.pending_sync_shutdowns.lock()
        {
            still_running.extend(list.drain(..));
            *list = still_running;
        }
        all_done
    }

    fn reap_finished_sync_shutdowns_nonblocking(&self) -> usize {
        let pending: Vec<Arc<PendingSyncShutdown>> = match self.pending_sync_shutdowns.lock() {
            Ok(mut list) => std::mem::take(&mut *list),
            Err(_) => return 1,
        };
        let mut still_running = Vec::new();
        for slot in pending {
            if !slot.try_join_nonblocking() {
                still_running.push(slot);
            }
        }
        let count = still_running.len();
        if !still_running.is_empty()
            && let Ok(mut list) = self.pending_sync_shutdowns.lock()
        {
            still_running.extend(list.drain(..));
            *list = still_running;
        }
        count
    }

    fn pending_sync_shutdown_len_locked(&self) -> usize {
        self.pending_sync_shutdowns.lock().map(|list| list.len()).unwrap_or(1)
    }
}

/// Atomically serializes `lifecycle_gen` checks + `quiesced` state + `attached` sync registry
/// between `connect`/`reconnect` publication and `quiesce()` snapshot (Astra P1 #6).
struct SyncRegistryState {
    lifecycle_gen: u64,
    quiesced: bool,
    attached: Vec<Weak<SyncQuiesceControl>>,
}

struct LifecycleGuard<'a> {
    coord: &'a LifecycleCoordinator,
}

impl Drop for LifecycleGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut s) = self.coord.state.lock() {
            s.busy = false;
            self.coord.cv.notify_all();
        }
    }
}

struct QuiesceGateState {
    quiesced: bool,
    in_flight_ops: usize,
    in_flight_locks: usize,
}

struct QuiesceGate {
    state: Mutex<QuiesceGateState>,
    drained_cv: Condvar,
    cancel_tx: tokio::sync::watch::Sender<bool>,
    _cancel_rx: tokio::sync::watch::Receiver<bool>,
}

impl QuiesceGate {
    fn new() -> Self {
        let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        Self {
            state: Mutex::new(QuiesceGateState { quiesced: false, in_flight_ops: 0, in_flight_locks: 0 }),
            drained_cv: Condvar::new(),
            cancel_tx,
            _cancel_rx: cancel_rx,
        }
    }

    fn is_quiesced(&self) -> bool {
        self.state.lock().map(|s| s.quiesced).unwrap_or(true)
    }

    fn has_active_work(&self) -> bool {
        self.state.lock().map(|s| s.in_flight_ops > 0 || s.in_flight_locks > 0).unwrap_or(true)
    }

    fn active_counts(&self) -> (usize, usize) {
        self.state.lock().map(|s| (s.in_flight_ops, s.in_flight_locks)).unwrap_or((1, 0))
    }

    fn subscribe_cancel(&self) -> tokio::sync::watch::Receiver<bool> {
        self.cancel_tx.subscribe()
    }

    fn enter_op(self: &Arc<Self>) -> Result<InFlightOpGuard, FfiError> {
        let mut s =
            self.state.lock().map_err(|_| FfiError::Storage { message: "quiesce gate poisoned".into() })?;
        if s.quiesced {
            return Err(FfiError::Quiesced);
        }
        s.in_flight_ops += 1;
        Ok(InFlightOpGuard { gate: Arc::clone(self) })
    }

    fn enter_staging_lock(self: &Arc<Self>) -> Result<StagingLockGuard, FfiError> {
        let mut s =
            self.state.lock().map_err(|_| FfiError::Storage { message: "quiesce gate poisoned".into() })?;
        if s.quiesced {
            return Err(FfiError::Quiesced);
        }
        s.in_flight_locks += 1;
        Ok(StagingLockGuard { gate: Arc::clone(self) })
    }

    fn flip_quiesced(&self) {
        if let Ok(mut s) = self.state.lock() {
            s.quiesced = true;
        }
        let _ = self.cancel_tx.send_replace(true);
    }

    fn clear_quiesced(&self) {
        let _ = self.cancel_tx.send_replace(false);
        if let Ok(mut s) = self.state.lock() {
            s.quiesced = false;
        }
    }

    fn wait_drained(&self, deadline: Instant) -> (bool, usize, usize) {
        let Ok(mut s) = self.state.lock() else {
            return (false, 0, 0);
        };
        while s.in_flight_ops > 0 || s.in_flight_locks > 0 {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return (false, s.in_flight_ops, s.in_flight_locks);
            }
            match self.drained_cv.wait_timeout(s, remaining) {
                Ok((guard, timeout)) => {
                    s = guard;
                    if timeout.timed_out() && (s.in_flight_ops > 0 || s.in_flight_locks > 0) {
                        return (false, s.in_flight_ops, s.in_flight_locks);
                    }
                }
                Err(_) => return (false, 0, 0),
            }
        }
        (true, 0, 0)
    }
}

/// Runs a strictly deadline-bounded `PRAGMA wal_checkpoint(TRUNCATE)` by dynamically capping
/// SQLite `busy_timeout` to `remaining`, then immediately closing the connection so zero SQLite
/// file descriptors or WAL/SHM locks remain open during iOS background suspension (Astra P1 #5).
fn run_bounded_wal_truncate(db_path: &Path, deadline: Instant) -> Result<(), String> {
    if !db_path.exists() {
        return Ok(());
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err("quiesce deadline expired before WAL checkpoint(TRUNCATE)".into());
    }
    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = rusqlite::Connection::open_with_flags(db_path, flags)
        .map_err(|e| format!("failed to open SQLite for WAL checkpoint: {e}"))?;
    let timeout = deadline.saturating_duration_since(Instant::now());
    if timeout.is_zero() {
        return Err("quiesce deadline expired before setting SQLite busy_timeout".into());
    }
    conn.busy_timeout(timeout).map_err(|e| format!("failed to set bounded busy_timeout: {e}"))?;
    let res = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?))
    });
    drop(conn);
    match res {
        Ok((0, _, _)) => Ok(()),
        Ok((busy, _, _)) => {
            Err(format!("wal_checkpoint(TRUNCATE) blocked by active SQLite reader (busy={busy})"))
        }
        Err(rusqlite::Error::SqliteFailure(err, _))
            if matches!(
                err.code,
                rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
            ) =>
        {
            Err("wal_checkpoint(TRUNCATE) busy within bounded quiesce deadline".into())
        }
        Err(e) => Err(format!("wal_checkpoint(TRUNCATE) failed: {e}")),
    }
}

/// RAII guard for an in-flight replica operation tracked by [`WovraReplicaHandle::quiesce`].
pub struct InFlightOpGuard {
    gate: Arc<QuiesceGate>,
}

impl Drop for InFlightOpGuard {
    fn drop(&mut self) {
        if let Ok(mut s) = self.gate.state.lock() {
            s.in_flight_ops = s.in_flight_ops.saturating_sub(1);
            if s.in_flight_ops == 0 && s.in_flight_locks == 0 {
                self.gate.drained_cv.notify_all();
            }
        }
    }
}

/// RAII guard for an active object/staging file lock tracked by [`WovraReplicaHandle::quiesce`].
pub struct StagingLockGuard {
    gate: Arc<QuiesceGate>,
}

impl Drop for StagingLockGuard {
    fn drop(&mut self) {
        if let Ok(mut s) = self.gate.state.lock() {
            s.in_flight_locks = s.in_flight_locks.saturating_sub(1);
            if s.in_flight_ops == 0 && s.in_flight_locks == 0 {
                self.gate.drained_cv.notify_all();
            }
        }
    }
}

struct SyncQuiesceControl {
    sync: RwLock<Option<Arc<SyncClient>>>,
    quiesced: AtomicBool,
    active_ops: AtomicU32,
    ops_cv_lock: Mutex<()>,
    ops_drained_cv: Condvar,
    cancel_tx: tokio::sync::watch::Sender<bool>,
    _cancel_rx: tokio::sync::watch::Receiver<bool>,
    last_status: RwLock<FfiSyncStatus>,
    last_metrics: RwLock<FfiSyncMetrics>,
}

impl SyncQuiesceControl {
    fn new(sync: Arc<SyncClient>) -> Self {
        let initial_status: FfiSyncStatus = sync.status().into();
        let initial_metrics: FfiSyncMetrics = sync.metrics().into();
        let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        Self {
            sync: RwLock::new(Some(sync)),
            quiesced: AtomicBool::new(false),
            active_ops: AtomicU32::new(0),
            ops_cv_lock: Mutex::new(()),
            ops_drained_cv: Condvar::new(),
            cancel_tx,
            _cancel_rx: cancel_rx,
            last_status: RwLock::new(initial_status),
            last_metrics: RwLock::new(initial_metrics),
        }
    }

    fn is_quiesced(&self) -> bool {
        self.quiesced.load(Ordering::SeqCst)
    }

    fn begin_quiesce(&self) {
        self.quiesced.store(true, Ordering::SeqCst);
        let _ = self.cancel_tx.send_replace(true);
    }

    fn subscribe_cancel(&self) -> tokio::sync::watch::Receiver<bool> {
        self.cancel_tx.subscribe()
    }

    fn snapshot_from_live(&self, live: &SyncClient) {
        if let Ok(mut st) = self.last_status.write() {
            *st = live.status().into();
        }
        if let Ok(mut m) = self.last_metrics.write() {
            *m = live.metrics().into();
        }
    }

    fn wait_active_ops_drained(&self, deadline: Instant) -> bool {
        let Ok(mut guard) = self.ops_cv_lock.lock() else {
            return false;
        };
        while self.active_ops.load(Ordering::SeqCst) > 0 {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return false;
            }
            match self.ops_drained_cv.wait_timeout(guard, remaining) {
                Ok((g, timeout)) => {
                    guard = g;
                    if timeout.timed_out() && self.active_ops.load(Ordering::SeqCst) > 0 {
                        return false;
                    }
                }
                Err(_) => return false,
            }
        }
        true
    }

    /// Cancels all active sync/reconnect/read tasks, awaits their exit bounded by `deadline`,
    /// and detaches `SyncClient` for retained shutdown ownership (Astra P1 #5, P1 #6).
    /// NEVER drops `SyncClient` here — caller MUST pass the returned `Arc<SyncClient>` into
    /// `WovraReplicaHandle::retain_sync_shutdown`.
    fn cancel_and_take_sync_for_shutdown(&self, deadline: Instant) -> (bool, u32, Option<Arc<SyncClient>>) {
        self.quiesced.store(true, Ordering::SeqCst);
        let in_flight = self.active_ops.load(Ordering::SeqCst);
        let _ = self.cancel_tx.send_replace(true);

        let ops_drained = self.wait_active_ops_drained(deadline);

        let sync_opt = self.sync.write().ok().and_then(|mut g| g.take());
        let Some(sync) = sync_opt else {
            return (ops_drained, in_flight, None);
        };

        self.snapshot_from_live(&sync);
        if let Ok(mut st) = self.last_status.write() {
            st.connected = false;
        }
        // Count the active WSS background link / reconnect manager being cancelled.
        let cancelled = in_flight.saturating_add(1);
        (ops_drained, cancelled, Some(sync))
    }
}

struct ActiveSyncOpGuard<'a> {
    ctrl: &'a SyncQuiesceControl,
}

impl<'a> ActiveSyncOpGuard<'a> {
    fn enter(ctrl: &'a SyncQuiesceControl) -> Result<Self, FfiError> {
        if ctrl.is_quiesced() {
            return Err(FfiError::Quiesced);
        }
        ctrl.active_ops.fetch_add(1, Ordering::SeqCst);
        // Re-check after increment so a concurrent quiesce cannot race past us.
        if ctrl.is_quiesced() {
            let prev = ctrl.active_ops.fetch_sub(1, Ordering::SeqCst);
            if prev == 1
                && let Ok(_g) = ctrl.ops_cv_lock.lock()
            {
                ctrl.ops_drained_cv.notify_all();
            }
            return Err(FfiError::Quiesced);
        }
        Ok(Self { ctrl })
    }
}

impl Drop for ActiveSyncOpGuard<'_> {
    fn drop(&mut self) {
        let prev = self.ctrl.active_ops.fetch_sub(1, Ordering::SeqCst);
        if prev == 1
            && let Ok(_g) = self.ctrl.ops_cv_lock.lock()
        {
            self.ctrl.ops_drained_cv.notify_all();
        }
    }
}

// ------------------------------------------------------------------ Replica Handle

#[derive(uniffi::Object)]
pub struct WovraReplicaHandle {
    open_params: ReplicaOpenParams,
    client: RwLock<Option<Arc<WovraClient>>>,
    gate: Arc<QuiesceGate>,
    lifecycle: LifecycleCoordinator,
    disk_full_sim: AtomicBool,
    viewports: Mutex<BTreeMap<String, Option<u64>>>,
    sync_registry: Mutex<SyncRegistryState>,
    sync_shutdown_delay_ms_for_test: AtomicU64,
    connect_publish_barrier_for_test: Mutex<Option<(Arc<std::sync::Barrier>, Arc<std::sync::Barrier>)>>,
}

impl WovraReplicaHandle {
    fn from_open(open_params: ReplicaOpenParams) -> Result<Arc<Self>, FfiError> {
        let inner = Arc::new(open_params.open_client()?);
        Ok(Arc::new(Self {
            open_params,
            client: RwLock::new(Some(inner)),
            gate: Arc::new(QuiesceGate::new()),
            lifecycle: LifecycleCoordinator::new(),
            disk_full_sim: AtomicBool::new(false),
            viewports: Mutex::new(BTreeMap::new()),
            sync_registry: Mutex::new(SyncRegistryState {
                lifecycle_gen: 1,
                quiesced: false,
                attached: Vec::new(),
            }),
            sync_shutdown_delay_ms_for_test: AtomicU64::new(0),
            connect_publish_barrier_for_test: Mutex::new(None),
        }))
    }

    fn lifecycle_gen(&self) -> u64 {
        self.sync_registry.lock().map(|r| r.lifecycle_gen).unwrap_or(0)
    }

    fn mark_quiescing_and_bump_gen(&self) {
        if let Ok(mut reg) = self.sync_registry.lock() {
            reg.lifecycle_gen = reg.lifecycle_gen.wrapping_add(1);
            reg.quiesced = true;
        }
    }

    /// Atomically bumps `lifecycle_gen`, sets `quiesced = true`, snapshots all attached
    /// `SyncQuiesceControl` handles, and signals `begin_quiesce()` on each under the SAME
    /// `sync_registry` mutex that `try_register_sync_at_gen` / `try_install_reconnected_sync_at_gen`
    /// hold during publication (Astra P1 #6).
    fn bump_gen_and_snapshot_syncs(&self) -> Vec<Arc<SyncQuiesceControl>> {
        let Ok(mut reg) = self.sync_registry.lock() else {
            return Vec::new();
        };
        reg.lifecycle_gen = reg.lifecycle_gen.wrapping_add(1);
        reg.quiesced = true;
        reg.attached.retain(|w| w.strong_count() > 0);
        let live: Vec<Arc<SyncQuiesceControl>> = reg.attached.iter().filter_map(Weak::upgrade).collect();
        for ctrl in &live {
            ctrl.begin_quiesce();
        }
        live
    }

    fn clear_quiesced_and_bump_gen_if_no_pending_shutdowns(&self) -> Result<(), FfiError> {
        let mut reg = self
            .sync_registry
            .lock()
            .map_err(|_| FfiError::Storage { message: "sync registry lock poisoned".into() })?;
        // Double-check admission-closed invariants atomically under `sync_registry` before opening
        // admission: zero active op/lock guards AND zero pending sync shutdowns (Astra Round-3 P1 #3).
        if self.gate.has_active_work() {
            let (ops, locks) = self.gate.active_counts();
            return Err(FfiError::Invalid {
                message: format!(
                    "cannot resume from quiesce while drain/locks are still active (ops={ops}, locks={locks})"
                ),
            });
        }
        let pending_shutdowns = self.lifecycle.pending_sync_shutdown_len_locked();
        if pending_shutdowns > 0 {
            return Err(FfiError::Invalid {
                message: format!(
                    "cannot resume from quiesce while {pending_shutdowns} sync shutdown task(s) are still active"
                ),
            });
        }
        reg.lifecycle_gen = reg.lifecycle_gen.wrapping_add(1);
        reg.quiesced = false;
        Ok(())
    }

    fn retain_sync_shutdown(&self, sync: Arc<SyncClient>) {
        let delay = self.sync_shutdown_delay_ms_for_test.load(Ordering::SeqCst);
        let slot = PendingSyncShutdown::spawn(sync, delay);
        self.lifecycle.push_pending_sync_shutdown(slot);
    }

    fn enter_op(&self) -> Result<(InFlightOpGuard, Arc<WovraClient>), FfiError> {
        let guard = self.gate.enter_op()?;
        let client = self
            .client
            .read()
            .map_err(|_| FfiError::Storage { message: "replica client lock poisoned".into() })?
            .clone()
            .ok_or(FfiError::Quiesced)?;
        Ok((guard, client))
    }

    /// Acquires a tracked operation guard + live `Arc<WovraClient>` + current `lifecycle_gen`
    /// for fenced connect/reconnect paths (Astra P1 #6).
    fn enter_connect_op(&self) -> Result<(InFlightOpGuard, u64, Arc<WovraClient>), FfiError> {
        let gen_before = {
            let reg = self
                .sync_registry
                .lock()
                .map_err(|_| FfiError::Storage { message: "sync registry lock poisoned".into() })?;
            if reg.quiesced {
                return Err(FfiError::Quiesced);
            }
            reg.lifecycle_gen
        };
        let guard = self.gate.enter_op()?;
        {
            let reg = self
                .sync_registry
                .lock()
                .map_err(|_| FfiError::Storage { message: "sync registry lock poisoned".into() })?;
            if reg.quiesced || reg.lifecycle_gen != gen_before {
                return Err(FfiError::Quiesced);
            }
        }
        let client = self
            .client
            .read()
            .map_err(|_| FfiError::Storage { message: "replica client lock poisoned".into() })?
            .clone()
            .ok_or(FfiError::Quiesced)?;
        Ok((guard, gen_before, client))
    }

    /// Atomically verifies `lifecycle_gen == gen_before && !quiesced` AND inserts `ctrl` into
    /// `sync_registry.attached` under the SAME mutex held by `quiesce_until` (Astra P1 #6).
    fn try_register_sync_at_gen(&self, gen_before: u64, ctrl: &Arc<SyncQuiesceControl>) -> bool {
        let Ok(mut reg) = self.sync_registry.lock() else {
            return false;
        };
        if reg.quiesced || reg.lifecycle_gen != gen_before {
            return false;
        }
        reg.attached.retain(|w| w.strong_count() > 0);
        reg.attached.push(Arc::downgrade(ctrl));
        true
    }

    /// Atomically verifies `lifecycle_gen == gen_before && !quiesced && !ctrl.is_quiesced()`
    /// AND publishes `new_sync` into `ctrl.sync` under `sync_registry` (Astra P1 #6).
    /// If fenced out, spawns & retains shutdown of `new_sync` without publishing it.
    fn try_install_reconnected_sync_at_gen(
        &self,
        gen_before: u64,
        ctrl: &Arc<SyncQuiesceControl>,
        new_sync: Arc<SyncClient>,
    ) -> bool {
        let installed = {
            let Ok(mut reg) = self.sync_registry.lock() else {
                self.retain_sync_shutdown(new_sync);
                return false;
            };
            if reg.quiesced || reg.lifecycle_gen != gen_before || ctrl.is_quiesced() {
                false
            } else {
                if let Ok(mut g) = ctrl.sync.write() {
                    *g = Some(Arc::clone(&new_sync));
                } else {
                    return false;
                }
                reg.attached.retain(|w| w.strong_count() > 0);
                let already_present = reg
                    .attached
                    .iter()
                    .any(|w| w.upgrade().is_some_and(|existing| Arc::ptr_eq(&existing, ctrl)));
                if !already_present {
                    reg.attached.push(Arc::downgrade(ctrl));
                }
                true
            }
        };
        if !installed {
            self.retain_sync_shutdown(new_sync);
        }
        installed
    }

    fn wait_connect_publish_barrier_for_test(&self) {
        let barriers = self.connect_publish_barrier_for_test.lock().ok().and_then(|g| g.clone());
        if let Some((enter_b, release_b)) = barriers {
            enter_b.wait();
            release_b.wait();
        }
    }

    fn verify_post_resume_authorization(&self, client: &WovraClient) -> Result<(), FfiError> {
        if client.is_device_revoked()? {
            return Err(FfiError::DeviceRevoked { message: "device has been revoked".into() });
        }
        if client.is_reverify_required() {
            return Err(FfiError::ReverifyRequired {
                message: "local revocation state requires online re-verification".into(),
            });
        }
        match client.check_offline_grant(client.current_wall_ms())? {
            OfflineGrantStatus::Revoked => {
                Err(FfiError::DeviceRevoked { message: "device has been revoked".into() })
            }
            OfflineGrantStatus::Expired { expires_at_ms, policy_generation } => {
                Err(FfiError::OfflineGrantExpired {
                    message: format!(
                        "offline grant expired at {expires_at_ms} (policy_generation {policy_generation})"
                    ),
                })
            }
            OfflineGrantStatus::Valid { .. } | OfflineGrantStatus::Missing => Ok(()),
        }
    }

    /// Internal quiesce entry sharing the exact `started` & `deadline` captured at entry
    /// (Astra P1 #4, P1 #5, P1 #6).
    fn quiesce_until(
        &self,
        started: Instant,
        deadline: Instant,
        deadline_ms: u64,
    ) -> Result<QuiesceReport, FfiError> {
        // Flip quiesce gate & advance lifecycle generation IMMEDIATELY before contending on lifecycle lock
        // so new ops/dials are rejected right away even under contention.
        self.mark_quiescing_and_bump_gen();
        self.gate.flip_quiesced();

        let Some(_lifecycle) = self.lifecycle.try_acquire_until(deadline)? else {
            return Ok(QuiesceReport {
                drained_cleanly: false,
                wal_truncated: false,
                cancelled_tasks: 0,
                elapsed_ms: started.elapsed().as_millis() as u64,
                reason: Some("quiesce deadline expired waiting for concurrent lifecycle transition".into()),
            });
        };

        // Re-assert quiesced gate, bump `lifecycle_gen`, and atomically snapshot attached syncs
        // under `sync_registry` mutex (Astra P1 #6).
        let live_syncs = self.bump_gen_and_snapshot_syncs();
        self.gate.flip_quiesced();

        // Step 1: Wait (strictly bounded by `deadline`) for any retained DB close/checkpoint worker
        // from a prior timed-out quiesce, joining ONLY once `is_finished()` is true (Astra Round-3 P1 #2).
        if let Some(prev_db_drain) = self.lifecycle.peek_pending_db_drain() {
            match prev_db_drain.wait_until(deadline) {
                None => {
                    return Ok(QuiesceReport {
                        drained_cleanly: false,
                        wal_truncated: false,
                        cancelled_tasks: 0,
                        elapsed_ms: started.elapsed().as_millis() as u64,
                        reason: Some(
                            "previous background DB close/WAL checkpoint still active at quiesce deadline"
                                .into(),
                        ),
                    });
                }
                Some((prev_wal_ok, _prev_reason, _completed_at)) => {
                    if !prev_db_drain.try_join_until(deadline) {
                        return Ok(QuiesceReport {
                            drained_cleanly: false,
                            wal_truncated: false,
                            cancelled_tasks: 0,
                            elapsed_ms: started.elapsed().as_millis() as u64,
                            reason: Some(
                                "previous background DB drain thread did not finish before quiesce deadline"
                                    .into(),
                            ),
                        });
                    }
                    self.lifecycle.set_pending_db_drain(None);
                    // Only carry forward `wal_truncated_cleanly = true` if the retained worker truncated cleanly.
                    self.lifecycle.set_wal_truncated(prev_wal_ok);
                }
            }
        }

        // Step 2: Cancel active sync ops and move EVERY attached `SyncClient` into retained
        // `PendingSyncShutdown` ownership (NEVER drop on timeout/zero remaining time, Astra P1 #5).
        let mut cancelled_tasks: u32 = 0;
        let mut sync_ops_drained = true;
        let mut reasons: Vec<String> = Vec::new();
        for sync_ctrl in live_syncs {
            let (s_ops_drained, s_cancelled, sync_opt) =
                sync_ctrl.cancel_and_take_sync_for_shutdown(deadline);
            cancelled_tasks = cancelled_tasks.saturating_add(s_cancelled);
            if !s_ops_drained {
                sync_ops_drained = false;
            }
            if let Some(sync) = sync_opt {
                self.retain_sync_shutdown(sync);
            }
        }

        // Await ALL retained sync shutdowns (both newly spawned and carried over from prior timeouts).
        let mut sync_shutdowns_drained = self.lifecycle.drain_pending_sync_shutdowns_until(deadline);

        // Step 3: Wait bounded by `deadline` for ALL in-flight write-queue ops, dials, and staging locks.
        // CRITICAL (Astra P1 #5): NEVER detach `self.client` or report clean drain while ANY guard remains held!
        let (ops_drained, rem_ops, rem_locks) = self.gate.wait_drained(deadline);

        // Re-drain `pending_sync_shutdowns` AFTER `gate.wait_drained` so any racing `connect()` /
        // `reconnect()` that failed atomic publication and retained a stale `SyncClient` shutdown
        // before dropping its op guard is ALSO awaited & joined within `deadline` (Astra P1 #5, P1 #6).
        if !self.lifecycle.drain_pending_sync_shutdowns_until(deadline) {
            sync_shutdowns_drained = false;
        }

        let sync_drained = sync_ops_drained && sync_shutdowns_drained;
        if !sync_drained {
            reasons.push("sync shutdown exceeded quiesce deadline (retained)".into());
        }

        if !ops_drained {
            self.lifecycle.set_wal_truncated(false);
            reasons.push(format!(
                "quiesce deadline expired with {rem_ops} in-flight ops and {rem_locks} active staging locks"
            ));
            return Ok(QuiesceReport {
                drained_cleanly: false,
                wal_truncated: false,
                cancelled_tasks,
                elapsed_ms: started.elapsed().as_millis() as u64,
                reason: Some(reasons.join("; ")),
            });
        }

        if !sync_drained {
            self.lifecycle.set_wal_truncated(false);
            return Ok(QuiesceReport {
                drained_cleanly: false,
                wal_truncated: false,
                cancelled_tasks,
                elapsed_ms: started.elapsed().as_millis() as u64,
                reason: Some(reasons.join("; ")),
            });
        }

        let already_closed = self.client.read().map(|g| g.is_none()).unwrap_or(false);
        if already_closed && self.lifecycle.is_wal_truncated() && cancelled_tasks == 0 {
            // Astra Round-3 P1 #2: Enforce deadline check on ALL clean return paths, including cached clean quiesce!
            if deadline_ms == 0 || Instant::now() > deadline {
                return Ok(QuiesceReport {
                    drained_cleanly: false,
                    wal_truncated: false,
                    cancelled_tasks: 0,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    reason: Some("quiesce deadline expired before confirming clean drain".into()),
                });
            }
            return Ok(QuiesceReport {
                drained_cleanly: true,
                wal_truncated: true,
                cancelled_tasks: 0,
                elapsed_ms: started.elapsed().as_millis() as u64,
                reason: None,
            });
        }

        // Step 4: Check deadline BEFORE spawning DB close & bounded WAL TRUNCATE worker.
        let remaining = deadline.saturating_duration_since(Instant::now());
        if deadline_ms == 0 || remaining.is_zero() {
            self.lifecycle.set_wal_truncated(false);
            reasons.push("quiesce deadline expired before closing SQLite & WAL checkpoint(TRUNCATE)".into());
            return Ok(QuiesceReport {
                drained_cleanly: false,
                wal_truncated: false,
                cancelled_tasks,
                elapsed_ms: started.elapsed().as_millis() as u64,
                reason: Some(reasons.join("; ")),
            });
        }

        // Step 5 (Astra P1 #4, Round-3 P1 #2): Run `WovraClient` close + bounded `PRAGMA wal_checkpoint(TRUNCATE)`
        // on a retained background worker thread with caller wait & thread join strictly bounded by `deadline`!
        let old_client = self.client.write().ok().and_then(|mut g| g.take());
        let db_drain =
            PendingDbDrainSlot::spawn(old_client, self.open_params.path().to_path_buf(), deadline)?;
        self.lifecycle.set_pending_db_drain(Some(Arc::clone(&db_drain)));

        match db_drain.wait_until(deadline) {
            None => {
                // Worker still running past deadline: keep `db_drain` retained on `LifecycleState`!
                self.lifecycle.set_wal_truncated(false);
                reasons.push("DB close/WAL checkpoint exceeded quiesce deadline (drain retained)".into());
                Ok(QuiesceReport {
                    drained_cleanly: false,
                    wal_truncated: false,
                    cancelled_tasks,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    reason: Some(reasons.join("; ")),
                })
            }
            Some((worker_wal_ok, worker_reason, completed_at)) => {
                if !db_drain.try_join_until(deadline) {
                    // Thread has not finished exiting before deadline: keep `db_drain` retained (NEVER unbounded join!).
                    self.lifecycle.set_wal_truncated(false);
                    reasons.push(
                        "DB drain worker thread did not exit before quiesce deadline (drain retained)".into(),
                    );
                    return Ok(QuiesceReport {
                        drained_cleanly: false,
                        wal_truncated: false,
                        cancelled_tasks,
                        elapsed_ms: started.elapsed().as_millis() as u64,
                        reason: Some(reasons.join("; ")),
                    });
                }
                self.lifecycle.set_pending_db_drain(None);
                let exceeded_deadline = completed_at > deadline || Instant::now() > deadline;
                if exceeded_deadline {
                    // Never report `drained_cleanly: true` if completion crossed `deadline` (Astra Round-3 P1 #2).
                    self.lifecycle.set_wal_truncated(false);
                    reasons.push("DB close/WAL checkpoint completed after quiesce deadline expired".into());
                    return Ok(QuiesceReport {
                        drained_cleanly: false,
                        wal_truncated: false,
                        cancelled_tasks,
                        elapsed_ms: started.elapsed().as_millis() as u64,
                        reason: Some(reasons.join("; ")),
                    });
                }
                if !worker_wal_ok && let Some(err) = worker_reason {
                    reasons.push(err);
                }
                self.lifecycle.set_wal_truncated(worker_wal_ok);
                let drained_cleanly = sync_drained && ops_drained && worker_wal_ok;
                Ok(QuiesceReport {
                    drained_cleanly,
                    wal_truncated: worker_wal_ok,
                    cancelled_tasks,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    reason: if drained_cleanly { None } else { Some(reasons.join("; ")) },
                })
            }
        }
    }

    /// Rust test helper: holds an in-flight replica op guard so integration tests can verify
    /// `quiesce(deadline_ms)` drains in-flight ops or returns bounded `drained_cleanly: false`.
    pub fn acquire_in_flight_op_guard_for_test(&self) -> Result<InFlightOpGuard, FfiError> {
        self.gate.enter_op()
    }

    /// Rust test helper: holds an active object/staging file lock guard so integration tests can
    /// verify `quiesce(deadline_ms)` waits for or times out cleanly on staging locks.
    pub fn acquire_staging_lock_guard_for_test(&self) -> Result<StagingLockGuard, FfiError> {
        self.gate.enter_staging_lock()
    }

    /// Rust test helper: returns `true` when the underlying SQLite connections are closed.
    pub fn is_db_handle_closed_for_test(&self) -> bool {
        self.client.read().map(|g| g.is_none()).unwrap_or(false)
    }

    /// Rust test helper: injects an artificial delay into retained `SyncClient::shutdown()` tasks
    /// so tests can deterministically verify P1 #5 shutdown retention across timed-out quiesces.
    pub fn set_sync_shutdown_delay_for_test(&self, delay_ms: u64) {
        self.sync_shutdown_delay_ms_for_test.store(delay_ms, Ordering::SeqCst);
    }

    /// Rust test helper: installs a two-phase `(enter, release)` publication barrier right before
    /// atomic `try_register_sync_at_gen` inside `FfiSyncHandle::connect` so tests can
    /// deterministically reproduce the P1 #6 publication race.
    pub fn set_connect_publish_barrier_for_test(
        &self,
        barriers: Option<(Arc<std::sync::Barrier>, Arc<std::sync::Barrier>)>,
    ) {
        if let Ok(mut b) = self.connect_publish_barrier_for_test.lock() {
            *b = barriers;
        }
    }

    /// Rust test helper: returns the number of retained `SyncClient::shutdown()` tasks still active.
    pub fn pending_sync_shutdown_count_for_test(&self) -> usize {
        self.lifecycle.reap_finished_sync_shutdowns_nonblocking()
    }

    /// Rust test helper: returns `true` when a retained background DB drain worker is still active.
    pub fn has_pending_db_drain_for_test(&self) -> bool {
        self.lifecycle.peek_pending_db_drain().is_some_and(|slot| !slot.is_done())
    }
}

#[uniffi::export]
impl WovraReplicaHandle {
    #[uniffi::constructor]
    pub fn open(path: String, workspace: String) -> Result<Arc<Self>, FfiError> {
        let params = ReplicaOpenParams::Unbound {
            path: PathBuf::from(path),
            workspace: if workspace.is_empty() { "w1".to_owned() } else { workspace },
        };
        Self::from_open(params)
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
        Self::from_open(ReplicaOpenParams::Bound { path: PathBuf::from(path), binding, claim: false })
    }

    pub fn is_quiesced(&self) -> bool {
        self.gate.is_quiesced()
    }

    /// Full-resource awaitable quiesce for iOS background suspension (`0xdead10cc` protection,
    /// ADR-002 §3.4):
    /// 1. Captures `started`/`deadline` at entry and bounds lifecycle contention strictly within it.
    /// 2. Atomically flips the quiesced gate & bumps `lifecycle_gen` so new writes/syncs/dials
    ///    immediately fail with [`FfiError::Quiesced`].
    /// 3. Cancels & awaits attached sync reconnect / polling / object-transfer tasks.
    /// 4. Waits (strictly bounded by `deadline_ms`) for in-flight write-queue ops and staging locks.
    /// 5. Closes SQLite connections and runs `PRAGMA wal_checkpoint(TRUNCATE)` with dynamically
    ///    capped SQLite `busy_timeout` strictly within remaining `deadline_ms`.
    pub fn quiesce(&self, deadline_ms: u64) -> Result<QuiesceReport, FfiError> {
        let started = Instant::now();
        let deadline = started + Duration::from_millis(deadline_ms);
        self.quiesce_until(started, deadline, deadline_ms)
    }

    /// Re-opens the local SQLite replica after background quiesce and immediately runs
    /// authorization / offline-grant re-verification (ADR-002 §3.4).
    /// Refuses reopening while any pending drain or active op/staging lock remains (Astra P1 #5).
    /// Even if offline grant expired or online re-verification is required, the handle is
    /// reopened and un-quiesced so an online sync pass can renew authorization while local
    /// reads/writes remain fail-closed until renewed.
    pub fn resume_from_quiesce(&self) -> Result<(), FfiError> {
        let _lifecycle = self.lifecycle.acquire_blocking()?;

        // Refuse reopening if a retained background DB close/checkpoint worker has not fully exited
        // (never unboundedly `join()` inside resume, Astra Round-3 P1 #2).
        if let Some(prev_db_drain) = self.lifecycle.peek_pending_db_drain() {
            if !prev_db_drain.is_fully_finished() {
                return Err(FfiError::Invalid {
                    message:
                        "cannot resume from quiesce while background DB close/WAL checkpoint is still active"
                            .into(),
                });
            }
            self.lifecycle.set_pending_db_drain(None);
        }

        // Astra Round-3 P1 #3: While admission remains closed (`gate.quiesced == true` & `sync_registry.quiesced == true`),
        // check `active_ops == 0 && active_locks == 0` FIRST so no stale dial can still be holding an op guard
        // ready to enqueue a late `PendingSyncShutdown` AFTER we check pending shutdowns!
        if self.gate.has_active_work() {
            let (ops, locks) = self.gate.active_counts();
            return Err(FfiError::Invalid {
                message: format!(
                    "cannot resume from quiesce while drain/locks are still active (ops={ops}, locks={locks})"
                ),
            });
        }

        // THEN reap & verify zero retained `SyncClient::shutdown()` tasks remain!
        let active_sync_shutdowns = self.lifecycle.reap_finished_sync_shutdowns_nonblocking();
        if active_sync_shutdowns > 0 {
            return Err(FfiError::Invalid {
                message: format!(
                    "cannot resume from quiesce while {active_sync_shutdowns} sync shutdown task(s) are still active"
                ),
            });
        }

        self.lifecycle.set_wal_truncated(false);

        let client = {
            let mut guard = self
                .client
                .write()
                .map_err(|_| FfiError::Storage { message: "replica client lock poisoned".into() })?;
            if let Some(existing) = guard.as_ref() {
                Arc::clone(existing)
            } else {
                let reopened = Arc::new(self.open_params.open_client()?);
                if self.disk_full_sim.load(Ordering::SeqCst) {
                    reopened.simulate_disk_full_for_test(true);
                }
                if let Ok(vp) = self.viewports.lock() {
                    for (session, ord) in vp.iter() {
                        reopened.set_viewport(session, *ord);
                    }
                }
                *guard = Some(Arc::clone(&reopened));
                reopened
            }
        };

        // Atomically verify zero active work & zero pending shutdowns under `sync_registry` before opening admission.
        self.clear_quiesced_and_bump_gen_if_no_pending_shutdowns()?;
        self.gate.clear_quiesced();
        self.verify_post_resume_authorization(&client)
    }

    pub fn set_viewport(&self, session: String, first_visible_ord: Option<u64>) {
        if let Ok(mut vp) = self.viewports.lock() {
            vp.insert(session.clone(), first_visible_ord);
        }
        if let Ok((_guard, client)) = self.enter_op() {
            client.set_viewport(&session, first_visible_ord);
        }
    }

    pub fn page(&self, session: String, before: Option<u64>, limit: u32) -> Result<FfiPage, FfiError> {
        let (_guard, client) = self.enter_op()?;
        Ok(client.page(&session, before, limit as usize)?.into())
    }

    pub fn bubbles(&self, session: String) -> Result<Vec<FfiPendingBubble>, FfiError> {
        let (_guard, client) = self.enter_op()?;
        Ok(client.bubbles(&session)?.into_iter().map(FfiPendingBubble::from).collect())
    }

    pub fn draft(&self, session: String) -> Result<Option<String>, FfiError> {
        let (_guard, client) = self.enter_op()?;
        Ok(client.draft(&session)?)
    }

    pub fn draft_with_version(&self, session: String) -> Result<FfiDraftWithVersion, FfiError> {
        let (_guard, client) = self.enter_op()?;
        let d = client.draft_state(&session)?;
        Ok(FfiDraftWithVersion { text: d.text, version: d.version })
    }

    pub fn save_draft(&self, session: String, text: Option<String>) -> Result<(), FfiError> {
        let (_guard, client) = self.enter_op()?;
        Ok(client.save_draft(&session, text.as_deref())?)
    }

    pub fn save_draft_cas(
        &self,
        session: String,
        text: Option<String>,
        expected_version: u64,
    ) -> Result<u64, FfiError> {
        let (_guard, client) = self.enter_op()?;
        let saved = client.save_draft_if(&session, text.as_deref(), Some(expected_version), None)?;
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

    pub fn save_offline_grant(&self, expires_at_ms: u64, policy_generation: u64) -> Result<(), FfiError> {
        let (_guard, client) = self.enter_op()?;
        Ok(client.save_offline_grant(expires_at_ms, policy_generation)?)
    }

    pub fn check_offline_grant(&self, now_ms: u64) -> Result<FfiOfflineGrantStatus, FfiError> {
        let (_guard, client) = self.enter_op()?;
        match client.check_offline_grant(now_ms)? {
            OfflineGrantStatus::Valid { expires_at_ms, policy_generation } => {
                Ok(FfiOfflineGrantStatus { valid: true, expires_at_ms, policy_generation })
            }
            OfflineGrantStatus::Expired { expires_at_ms, policy_generation } => {
                Ok(FfiOfflineGrantStatus { valid: false, expires_at_ms, policy_generation })
            }
            OfflineGrantStatus::Missing => {
                Ok(FfiOfflineGrantStatus { valid: false, expires_at_ms: 0, policy_generation: 0 })
            }
            OfflineGrantStatus::Revoked => {
                Err(FfiError::DeviceRevoked { message: "device has been revoked".into() })
            }
        }
    }

    pub fn send(&self, req: FfiSendRequest) -> Result<FfiQueuedBubble, FfiError> {
        let (_guard, client) = self.enter_op()?;
        let out = client.send(SendRequest {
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
        Ok(FfiQueuedBubble { bubble: out.bubble.into(), draft_version: out.draft.version })
    }

    pub fn follow_up(&self, req: FfiFollowUpRequest) -> Result<FfiQueuedBubble, FfiError> {
        let (_guard, client) = self.enter_op()?;
        let out = client.follow_up(FollowUpRequest {
            command_id: req.command_id,
            session: req.session,
            task: req.task,
            expected_rev: req.expected_rev,
            text: req.text,
            expected_draft_version: req.expected_draft_version,
            supersede_command_id: None,
        })?;
        Ok(FfiQueuedBubble { bubble: out.bubble.into(), draft_version: out.draft.version })
    }

    pub fn cancel(
        &self,
        submit_command_id: String,
        cancel_command_id: String,
    ) -> Result<FfiCancelOutcome, FfiError> {
        let (_guard, client) = self.enter_op()?;
        Ok(client.cancel(&submit_command_id, &cancel_command_id)?.into())
    }

    pub fn cancel_task(
        &self,
        task_id: String,
        expected_rev: u64,
        cancel_command_id: String,
    ) -> Result<FfiCancelOutcome, FfiError> {
        let (_guard, client) = self.enter_op()?;
        Ok(client.cancel_task(&task_id, expected_rev, &cancel_command_id)?.into())
    }

    pub fn connected(&self) -> Result<Vec<u8>, FfiError> {
        let (_guard, client) = self.enter_op()?;
        Ok(client.connected()?)
    }

    pub fn receive(&self, frame: Vec<u8>) -> Result<FfiNext, FfiError> {
        let (_guard, client) = self.enter_op()?;
        Ok(client.receive(&frame)?.into())
    }

    pub fn receive_at_viewport(
        &self,
        frame: Vec<u8>,
        viewport_first_ord: Option<u64>,
    ) -> Result<FfiNext, FfiError> {
        let (_guard, client) = self.enter_op()?;
        Ok(client.receive_at_viewport(&frame, viewport_first_ord)?.into())
    }

    pub fn outgoing(
        &self,
        active_session: Option<String>,
        feeds: Vec<String>,
    ) -> Result<Vec<Vec<u8>>, FfiError> {
        let (_guard, client) = self.enter_op()?;
        Ok(client.outgoing_default(active_session.as_deref(), &feeds)?)
    }

    pub fn scrub(&self) -> Result<bool, FfiError> {
        let (_guard, client) = self.enter_op()?;
        Ok(client.scrub()?)
    }

    pub fn stats(&self, session: String) -> Result<FfiReplicaStats, FfiError> {
        let (_guard, client) = self.enter_op()?;
        Ok(client.stats(&session)?.into())
    }

    pub fn apply_revocation_wipe(&self, session: Option<String>) -> Result<FfiWipeOutcome, FfiError> {
        let (_guard, client) = self.enter_op()?;
        let res = client.apply_revocation_wipe_detailed(session.as_deref())?;
        Ok(FfiWipeOutcome { wiped: res.wiped, wal_scrubbed: res.wal_scrubbed, stale_ignored: false })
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
        let (_guard, client) = self.enter_op()?;
        let res = client.apply_session_revocation_wipe_with_gen(&session, policy_generation)?;
        Ok(FfiWipeOutcome {
            wiped: res.wiped,
            wal_scrubbed: res.wal_scrubbed,
            stale_ignored: res.stale_ignored,
        })
    }

    pub fn list_session_tasks(&self, session: String) -> Result<Vec<FfiSessionTask>, FfiError> {
        let (_guard, client) = self.enter_op()?;
        Ok(client.list_session_tasks(&session)?.into_iter().map(FfiSessionTask::from).collect())
    }

    pub fn simulate_disk_full_for_test(&self, enabled: bool) {
        self.disk_full_sim.store(enabled, Ordering::SeqCst);
        if let Ok(guard) = self.client.read()
            && let Some(client) = guard.as_ref()
        {
            client.simulate_disk_full_for_test(enabled);
        }
    }

    pub fn list_approvals(&self) -> Result<Vec<FfiApproval>, FfiError> {
        let (_guard, client) = self.enter_op()?;
        Ok(client.list_approvals()?.into_iter().map(FfiApproval::from).collect())
    }

    pub fn get_approval(&self, approval_id: String) -> Result<Option<FfiApproval>, FfiError> {
        let (_guard, client) = self.enter_op()?;
        Ok(client.get_approval(&approval_id)?.map(FfiApproval::from))
    }

    pub fn decide_approval_online_only(
        &self,
        approval_id: String,
        action_id: String,
        params_digest_hex: String,
        policy_generation: u64,
        verdict: FfiApprovalVerdict,
    ) -> Result<(), FfiError> {
        let (_guard, client) = self.enter_op()?;
        Ok(client.decide_approval_online_only(
            &approval_id,
            &action_id,
            &params_digest_hex,
            policy_generation,
            verdict == FfiApprovalVerdict::Approve,
        )?)
    }

    pub fn get_cached_object_diff(&self, object_sha256: String, session: String) -> Result<String, FfiError> {
        let (_guard, client) = self.enter_op()?;
        Ok(client.get_cached_object_diff(&object_sha256, &session)?)
    }
}

// ------------------------------------------------------------------ M2 Sync Handle

#[derive(uniffi::Object)]
pub struct FfiSyncHandle {
    client: Arc<WovraReplicaHandle>,
    identity: FfiPairedIdentity,
    active_session: RwLock<String>,
    staging_dir: PathBuf,
    ctrl: Arc<SyncQuiesceControl>,
}

impl FfiSyncHandle {
    fn enter_sync_op(
        &self,
    ) -> Result<(ActiveSyncOpGuard<'_>, InFlightOpGuard, u64, Arc<SyncClient>), FfiError> {
        let gen_before = self.client.lifecycle_gen();
        if self.ctrl.is_quiesced() || self.client.is_quiesced() {
            return Err(FfiError::Quiesced);
        }
        let op_guard = ActiveSyncOpGuard::enter(&self.ctrl)?;
        let replica_guard = self.client.gate.enter_op()?;
        if self.client.lifecycle_gen() != gen_before {
            return Err(FfiError::Quiesced);
        }
        let sync = self
            .ctrl
            .sync
            .read()
            .map_err(|_| FfiError::Storage { message: "sync handle lock poisoned".into() })?
            .clone()
            .ok_or(FfiError::Quiesced)?;
        Ok((op_guard, replica_guard, gen_before, sync))
    }

    fn run_cancellable<T, F>(&self, fut: F) -> Result<T, FfiError>
    where
        F: std::future::Future<Output = Result<T, FfiError>>,
    {
        let rt = ffi_runtime()?;
        let mut sync_cancel_rx = self.ctrl.subscribe_cancel();
        let mut replica_cancel_rx = self.client.gate.subscribe_cancel();
        if *sync_cancel_rx.borrow()
            || *replica_cancel_rx.borrow()
            || self.ctrl.is_quiesced()
            || self.client.is_quiesced()
        {
            return Err(FfiError::Quiesced);
        }
        rt.block_on(async move {
            tokio::select! {
                biased;
                _ = sync_cancel_rx.wait_for(|&c| c) => Err(FfiError::Quiesced),
                _ = replica_cancel_rx.wait_for(|&c| c) => Err(FfiError::Quiesced),
                res = fut => res,
            }
        })
    }

    /// Fenced reconnect (Astra P1 #5, P1 #6): tracks the dial with both sync + replica op guards and
    /// atomically verifies `lifecycle_gen` + publishes `new_sync` under `sync_registry`. If `quiesce()`
    /// bumped `lifecycle_gen` mid-dial, retains shutdown of the stale handle without publishing it.
    fn reconnect_fresh_sync_client(&self) -> Result<Arc<SyncClient>, FfiError> {
        let _op_guard = ActiveSyncOpGuard::enter(&self.ctrl)?;
        let (_rep_guard, gen_before, client_arc) = self.client.enter_connect_op()?;
        let active_session =
            self.active_session.read().map(|s| s.clone()).unwrap_or_else(|_| "main".to_owned());
        let identity: PairedIdentity = self.identity.clone().into();
        let mut opts = SyncClientOptions::mobile(self.staging_dir.clone());
        opts.shutdown_timeout = Duration::from_millis(250);

        let new_sync = self.run_cancellable(async move {
            Ok(SyncClient::connect_with_options(client_arc, identity, active_session, opts).await?)
        })?;

        let st = new_sync.status();
        self.ctrl.snapshot_from_live(&new_sync);
        if st.revoked {
            self.client.retain_sync_shutdown(new_sync);
            return Err(FfiError::DeviceRevoked {
                message: st.last_error.unwrap_or_else(|| "device has been revoked".into()),
            });
        }
        if !self.client.try_install_reconnected_sync_at_gen(gen_before, &self.ctrl, Arc::clone(&new_sync)) {
            return Err(FfiError::Quiesced);
        }
        Ok(new_sync)
    }

    async fn fetch_approvals_http_strict(
        identity: &PairedIdentity,
    ) -> Result<(Vec<ApprovalView>, u64), FfiError> {
        let tls_cfg =
            mtls_client_config(&identity.home_cert_fp, &identity.client_cert_pem, &identity.client_key_pem)?;
        let sni = server_name_for_addr(&identity.sync_addr)?;
        let tcp = tokio::time::timeout(
            Duration::from_secs(10),
            tokio::net::TcpStream::connect(&identity.sync_addr),
        )
        .await
        .map_err(|_| FfiError::Network { message: "approvals HTTPS connect timed out".into() })?
        .map_err(|e| FfiError::Network { message: format!("approvals HTTPS connect failed: {e}") })?;

        let mut tls = tokio::time::timeout(
            Duration::from_secs(10),
            tokio_rustls::TlsConnector::from(tls_cfg).connect(sni, tcp),
        )
        .await
        .map_err(|_| FfiError::Network { message: "approvals HTTPS mTLS handshake timed out".into() })?
        .map_err(|e| {
            let msg = e.to_string();
            if msg.contains("CertificateRevoked") {
                FfiError::DeviceRevoked { message: format!("mTLS certificate revoked: {msg}") }
            } else if msg.contains("invalid peer certificate") || msg.contains("certificate") {
                FfiError::TlsUntrusted { message: format!("mTLS handshake rejected: {msg}") }
            } else {
                FfiError::Network { message: format!("approvals HTTPS mTLS handshake failed: {msg}") }
            }
        })?;

        let resp = send_http_request(
            &mut tls,
            "GET",
            "/v1/approvals",
            &identity.sync_addr,
            &[],
            &[],
            4 * 1024 * 1024,
        )
        .await?;

        if resp.status == 401 {
            let body_str = String::from_utf8_lossy(&resp.body).to_ascii_lowercase();
            let header_revoked = resp.header("x-wovra-revoked") == Some("1");
            if header_revoked || body_str.contains("revoked") {
                return Err(FfiError::DeviceRevoked { message: "device revoked".into() });
            }
            return Err(FfiError::PermissionDenied { message: "unauthorized for /v1/approvals".into() });
        }
        if resp.status == 403 {
            return Err(FfiError::PermissionDenied {
                message: format!("GET /v1/approvals forbidden (HTTP {})", resp.status),
            });
        }
        if resp.status != 200 {
            return Err(FfiError::Network {
                message: format!("GET /v1/approvals failed (HTTP {})", resp.status),
            });
        }
        let v: serde_json::Value = serde_json::from_slice(&resp.body).map_err(|e| FfiError::Invalid {
            message: format!("malformed /v1/approvals JSON payload: {e}"),
        })?;
        let approvals: Vec<ApprovalView> =
            serde_json::from_value(v.get("approvals").cloned().unwrap_or_else(|| serde_json::json!([])))
                .map_err(|e| FfiError::Invalid { message: format!("invalid approvals list JSON: {e}") })?;
        let pg = v.get("policy_generation").and_then(|x| x.as_u64()).unwrap_or(0);
        Ok((approvals, pg))
    }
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
        let (_connect_guard, gen_before, live_client) = client.enter_connect_op()?;
        let rt = ffi_runtime()?;
        let staging_path = PathBuf::from(&staging_dir);
        let mut opts = SyncClientOptions::mobile(staging_path.clone());
        opts.shutdown_timeout = Duration::from_millis(250);
        let mut cancel_rx = client.gate.subscribe_cancel();
        let native_identity: PairedIdentity = identity.clone().into();
        let session_clone = active_session.clone();
        let sync = rt.block_on(async move {
            tokio::select! {
                biased;
                _ = cancel_rx.wait_for(|&c| c) => Err(FfiError::Quiesced),
                res = SyncClient::connect_with_options(live_client, native_identity, session_clone, opts) => {
                    Ok(res?)
                }
            }
        })?;

        // Test hook allowing deterministic synchronization right before atomic publication (Astra P1 #6).
        client.wait_connect_publish_barrier_for_test();

        let ctrl = Arc::new(SyncQuiesceControl::new(Arc::clone(&sync)));
        if !client.try_register_sync_at_gen(gen_before, &ctrl) {
            // Quiesce advanced `lifecycle_gen` before registration: detach and retain shutdown ownership
            // without ever publishing this stale handle (Astra P1 #5, P1 #6).
            if let Ok(mut g) = ctrl.sync.write() {
                *g = None;
            }
            client.retain_sync_shutdown(sync);
            return Err(FfiError::Quiesced);
        }
        Ok(Arc::new(Self {
            client,
            identity,
            active_session: RwLock::new(active_session),
            staging_dir: staging_path,
            ctrl,
        }))
    }

    pub fn is_quiesced(&self) -> bool {
        self.ctrl.is_quiesced() || self.client.is_quiesced()
    }

    /// Full-resource quiesce across this sync handle AND its underlying replica handle,
    /// capturing `started`/`deadline` immediately at entry (ADR-002 §3.4 / Astra P1 #4).
    pub fn quiesce(&self, deadline_ms: u64) -> Result<QuiesceReport, FfiError> {
        let started = Instant::now();
        let deadline = started + Duration::from_millis(deadline_ms);
        self.ctrl.begin_quiesce();
        self.client.quiesce_until(started, deadline, deadline_ms)
    }

    /// Re-opens the underlying replica handle, re-verifies authorization / offline grant,
    /// and re-establishes the sync connection on foreground return (ADR-002 §3.4).
    pub fn resume_from_quiesce(&self) -> Result<(), FfiError> {
        let replica_auth_res = self.client.resume_from_quiesce();
        if let Err(FfiError::DeviceRevoked { message }) = replica_auth_res {
            return Err(FfiError::DeviceRevoked { message });
        }
        if let Err(FfiError::Invalid { message }) = replica_auth_res {
            return Err(FfiError::Invalid { message });
        }

        let _ = self.ctrl.cancel_tx.send_replace(false);
        self.ctrl.quiesced.store(false, Ordering::SeqCst);

        let needs_reconnect = self.ctrl.sync.read().map(|g| g.is_none()).unwrap_or(true);
        if needs_reconnect {
            match self.reconnect_fresh_sync_client() {
                Ok(_) => {
                    // Online connection re-established. If offline grant was expired or reverify
                    // was required, still surface that error so caller triggers `sync_once()` renewal.
                    return replica_auth_res;
                }
                Err(FfiError::DeviceRevoked { message }) => {
                    return Err(FfiError::DeviceRevoked { message });
                }
                Err(net_err) => {
                    // Offline after resume: prioritize local authorization error if present.
                    replica_auth_res?;
                    return Err(net_err);
                }
            }
        }
        replica_auth_res
    }

    pub fn set_active_session(&self, session: String) -> Result<(), FfiError> {
        let (_op_guard, _rep_guard, _gen, sync) = self.enter_sync_op()?;
        if let Ok(mut s) = self.active_session.write() {
            *s = session.clone();
        }
        self.run_cancellable(async move {
            sync.set_active_session(session).await?;
            Ok(())
        })
    }

    /// Returns the authoritative authorized session list from Home, returning an explicit
    /// `Err` on network/auth failure (NEVER folds errors into an empty vector, P0-1).
    pub fn authorized_sessions(&self) -> Result<Vec<String>, FfiError> {
        let (_op_guard, _rep_guard, _gen, sync) = self.enter_sync_op()?;
        self.run_cancellable(async move { Ok(sync.authorized_sessions().await?) })
    }

    /// Queries Home `GET /v1/sessions` and returns the structured `FfiSessionDirectory`
    /// (`mode`, `sessions`, `policy_generation`). Network/auth failures return `Err` (P0-1).
    pub fn get_session_directory(&self) -> Result<FfiSessionDirectory, FfiError> {
        let (_op_guard, _rep_guard, _gen, sync) = self.enter_sync_op()?;
        self.run_cancellable(async move { Ok(sync.authorized_session_directory().await?.into()) })
    }

    pub fn authorized_session_directory(&self) -> Result<FfiSessionDirectory, FfiError> {
        self.get_session_directory()
    }

    pub fn reconnect_if_needed(&self) -> Result<FfiSyncStatus, FfiError> {
        if self.ctrl.is_quiesced() || self.client.is_quiesced() {
            return Err(FfiError::Quiesced);
        }
        let has_sync = self.ctrl.sync.read().map(|g| g.is_some()).unwrap_or(false);
        if !has_sync {
            let new_sync = self.reconnect_fresh_sync_client()?;
            return Ok(new_sync.status().into());
        }
        let (_op_guard, _rep_guard, _gen, sync) = self.enter_sync_op()?;
        let res: FfiSyncStatus =
            self.run_cancellable(async move { Ok(sync.reconnect_if_needed().await?.into()) })?;
        if let Ok(mut st) = self.ctrl.last_status.write() {
            *st = res.clone();
        }
        Ok(res)
    }

    pub fn poll_events(&self, max_events: u32) -> Vec<FfiSyncEvent> {
        let Ok((_op_guard, _rep_guard, _gen, sync)) = self.enter_sync_op() else {
            return Vec::new();
        };
        sync.poll_events(max_events as usize).into_iter().map(FfiSyncEvent::from).collect()
    }

    pub fn list_session_tasks(&self, session: String) -> Vec<FfiSessionTask> {
        let Ok((_op_guard, _rep_guard, _gen, sync)) = self.enter_sync_op() else {
            return Vec::new();
        };
        sync.list_session_tasks(&session).unwrap_or_default().into_iter().map(FfiSessionTask::from).collect()
    }

    pub fn sync_once(&self) -> Result<FfiSyncStatus, FfiError> {
        let (_op_guard, _rep_guard, _gen, sync) = self.enter_sync_op()?;
        let res: FfiSyncStatus = self.run_cancellable(async move { Ok(sync.sync_once().await?.into()) })?;
        if let Ok(mut st) = self.ctrl.last_status.write() {
            *st = res.clone();
        }
        Ok(res)
    }

    pub fn status(&self) -> FfiSyncStatus {
        if let Some(sync) = self.ctrl.sync.read().ok().and_then(|g| g.clone()) {
            let st: FfiSyncStatus = sync.status().into();
            if let Ok(mut cached) = self.ctrl.last_status.write() {
                *cached = st.clone();
            }
            return st;
        }
        self.ctrl.last_status.read().map(|g| g.clone()).unwrap_or(FfiSyncStatus {
            connected: false,
            revoked: false,
            outcome: FfiSyncOutcome::Incomplete,
            last_sync_ms: 0,
            home_id: String::new(),
            home_epoch: 0,
            policy_generation: 0,
            pending_outbox_count: 0,
            last_error: None,
            session_directory: None,
        })
    }

    pub fn metrics(&self) -> FfiSyncMetrics {
        if let Some(sync) = self.ctrl.sync.read().ok().and_then(|g| g.clone()) {
            let m: FfiSyncMetrics = sync.metrics().into();
            if let Ok(mut cached) = self.ctrl.last_metrics.write() {
                *cached = m.clone();
            }
            return m;
        }
        self.ctrl.last_metrics.read().map(|g| g.clone()).unwrap_or(FfiSyncMetrics {
            connect_ms: 0,
            catchup_ms: 0,
            last_event_latency_ms: 0,
            bytes_rx: 0,
            bytes_tx: 0,
            reconnect_count: 0,
        })
    }

    pub fn list_approvals(&self) -> Result<Vec<FfiApproval>, FfiError> {
        let (_op_guard, _rep_guard, _gen, sync) = self.enter_sync_op()?;
        self.run_cancellable(async move {
            let list = sync.list_approvals().await?;
            Ok(list.into_iter().map(FfiApproval::from).collect())
        })
    }

    /// Strictly online-only authoritative approval refresh directly from Home `GET /v1/approvals`
    /// over mTLS 1.3 (ADR-002 §2.5 #3 / Astra P0 #3).
    /// NEVER falls back to local SQLite cache on network, TLS, disconnect, or HTTP failure.
    pub fn fetch_approvals_online_only(&self) -> Result<Vec<FfiApproval>, FfiError> {
        let (_op_guard, _rep_guard, gen_before, sync) = self.enter_sync_op()?;
        let st = sync.status();
        if st.revoked {
            return Err(FfiError::DeviceRevoked { message: "device has been revoked".into() });
        }
        if !st.connected {
            return Err(FfiError::OnlineOnly);
        }
        let native_identity: PairedIdentity = self.identity.clone().into();
        let (list, pg) =
            self.run_cancellable(async move { Self::fetch_approvals_http_strict(&native_identity).await })?;
        if self.client.lifecycle_gen() != gen_before || self.ctrl.is_quiesced() || self.client.is_quiesced() {
            return Err(FfiError::Quiesced);
        }
        // Best-effort update of local cache after authoritative online fetch succeeded.
        if let Ok((_g, client_arc)) = self.client.enter_op() {
            let active = self.active_session.read().map(|s| s.clone()).unwrap_or_else(|_| "main".to_owned());
            let _ = client_arc.replace_approvals(&active, pg, &list);
        }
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
        let (_op_guard, _rep_guard, _gen, sync) = self.enter_sync_op()?;
        self.run_cancellable(async move {
            let updated = sync
                .decide_approval(
                    &approval_id,
                    &action_id,
                    &params_digest_hex,
                    policy_generation,
                    verdict == FfiApprovalVerdict::Approve,
                )
                .await?;
            Ok(updated.into())
        })
    }

    pub fn fetch_object_diff(&self, object_sha256: String, session: String) -> Result<String, FfiError> {
        let (_op_guard, _rep_guard, _gen, sync) = self.enter_sync_op()?;
        let _staging_guard = self.client.gate.enter_staging_lock()?;
        self.run_cancellable(async move {
            let text = sync.fetch_object_diff(&object_sha256, &session).await?;
            Ok(text)
        })
    }

    pub fn disconnect(&self) {
        if let Some(sync) = self.ctrl.sync.read().ok().and_then(|g| g.clone()) {
            self.ctrl.snapshot_from_live(&sync);
            sync.disconnect();
        }
    }
}
