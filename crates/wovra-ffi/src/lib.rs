//! UniFFI Swift bridge exposing `wovra-client` to the iOS UIKit shell.

use std::sync::Arc;
use wovra_client::{
    BlockAuthor, BlockChange, BlockChangeKind, BlockView, BubbleState, CancelOutcome, ClientError,
    ClientNext, FollowUpRequest, OpenConfig, OrdRange, PageView, PendingBubble, ReplicaStats,
    SendRequest, WovraClient,
};

uniffi::setup_scaffolding!();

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
            ClientError::Invalid(message) => FfiError::Invalid { message },
            ClientError::Storage(message) => FfiError::Storage { message },
            // A mismatch also appears later, once another client has claimed the replica.
            e @ (ClientError::OwnershipMismatch(_) | ClientError::Unclaimed(_) | ClientError::Superseded) => {
                FfiError::Invalid { message: e.to_string() }
            }
            ClientError::Closed => FfiError::Closed,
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
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiFollowUpRequest {
    pub command_id: String,
    pub session: String,
    pub task: String,
    pub expected_rev: Option<u64>,
    pub text: String,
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

#[derive(uniffi::Object)]
pub struct WovraReplicaHandle {
    inner: WovraClient,
}

#[uniffi::export]
impl WovraReplicaHandle {
    #[uniffi::constructor]
    pub fn open(path: String, workspace: String) -> Result<Arc<Self>, FfiError> {
        let cfg = OpenConfig {
            workspace: if workspace.is_empty() { "w1".to_owned() } else { workspace },
            ..OpenConfig::default()
        };
        let inner = WovraClient::open_with(path, cfg)?;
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

    pub fn save_draft(&self, session: String, text: Option<String>) -> Result<(), FfiError> {
        Ok(self.inner.save_draft(&session, text.as_deref())?)
    }

    pub fn send(&self, req: FfiSendRequest) -> Result<FfiPendingBubble, FfiError> {
        let out = self.inner.send(SendRequest {
            command_id: req.command_id,
            session: req.session,
            task: req.task,
            text: req.text,
            budget_units: req.budget_units,
            pinned_runner: req.pinned_runner,
            retry_safe: req.retry_safe,
            expected_draft_version: None,
            supersede_command_id: None,
        })?;
        Ok(out.bubble.into())
    }

    pub fn follow_up(&self, req: FfiFollowUpRequest) -> Result<FfiPendingBubble, FfiError> {
        let out = self.inner.follow_up(FollowUpRequest {
            command_id: req.command_id,
            session: req.session,
            task: req.task,
            expected_rev: req.expected_rev,
            text: req.text,
            expected_draft_version: None,
            supersede_command_id: None,
        })?;
        Ok(out.bubble.into())
    }

    pub fn cancel(
        &self,
        submit_command_id: String,
        cancel_command_id: String,
    ) -> Result<FfiCancelOutcome, FfiError> {
        Ok(self.inner.cancel(&submit_command_id, &cancel_command_id)?.into())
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
}
