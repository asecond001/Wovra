//! Stable client facade shared by both iOS (via UniFFI) and desktop (via `wovrad`).
//!
//! Shells interact only through [`WovraClient`]: they never parse Protobuf,
//! touch SQL, or compare task versions directly. All mutations run on a single
//! dedicated [`WriteQueue`] thread; pagination and read queries run on an
//! independent read-only SQLite connection (`PRAGMA query_only = ON`) so reads
//! never wait behind commits.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::{
        Mutex, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    thread::ThreadId,
};
use wovra_core::replica::{
    self, BlockRow, Coverage, FeedPos, Intent, IntentState, LocalCancel, Next as CoreNext, ReplicaTx,
    SaveError,
};
use wovra_protocol::{
    DEFAULT_MAX_FRAME, Feed, decode, encode, envelope,
    v1::{self, command::Kind, envelope::Body},
};
use wovra_store::{Durability, ReplicaDb, SqlTx, StoreError, WriteQueue};

pub use wovra_core::replica::REV_FROM_DEPENDENCY;
pub use wovra_store::{Durability as ClientDurability, Owner};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ClientError {
    #[error("corrupt replica database: {0}")]
    Corrupt(String),
    #[error("replica schema version {found} is newer than supported version {supported}")]
    NewerVersion { found: u64, supported: u64 },
    /// The replica is recorded as another account's or workspace's. Nothing was read.
    #[error("ERR_REPLICA_OWNERSHIP_MISMATCH: {0}")]
    OwnershipMismatch(String),
    /// User data without a recorded owner; opening it needs [`OpenConfig::claim`].
    #[error("ERR_REPLICA_UNCLAIMED: {0}")]
    Unclaimed(String),
    #[error("session is locked (access revoked)")]
    Locked,
    #[error("command requires an online connection and cannot be queued")]
    OnlineOnly,
    #[error("command id was already used with different payload")]
    IdReused,
    #[error("ERR_COMMAND_SUPERSEDED: another send replaced this command before it was queued")]
    Superseded,
    #[error("invalid argument or protocol frame: {0}")]
    Invalid(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("client writer queue is closed")]
    Closed,
}

impl From<StoreError> for ClientError {
    fn from(err: StoreError) -> Self {
        match err {
            StoreError::NewerSchema { found, supported } => ClientError::NewerVersion {
                found: found.max(0) as u64,
                supported: supported.max(0) as u64,
            },
            e @ StoreError::OtherOwner => ClientError::OwnershipMismatch(e.to_string()),
            e @ StoreError::Unclaimed => ClientError::Unclaimed(e.to_string()),
            e if e.is_corrupt() => ClientError::Corrupt(e.to_string()),
            StoreError::Protocol(p) => ClientError::Invalid(p.to_string()),
            other => ClientError::Storage(other.to_string()),
        }
    }
}

impl From<SaveError<StoreError>> for ClientError {
    fn from(err: SaveError<StoreError>) -> Self {
        match err {
            SaveError::Store(e) => ClientError::from(e),
            SaveError::Invalid(p) => ClientError::Invalid(p.to_string()),
            SaveError::OnlineOnly => ClientError::OnlineOnly,
            SaveError::IdReused => ClientError::IdReused,
            SaveError::Locked => ClientError::Locked,
            SaveError::Superseded => ClientError::Superseded,
        }
    }
}

pub type Result<T> = std::result::Result<T, ClientError>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenConfig {
    pub workspace: String,
    pub durability: Durability,
    pub queue_depth: usize,
    /// Whose data the replica may hold. Recorded on first use and checked ever after.
    pub owner: Option<Owner>,
    /// The user confirmed that an old replica without a recorded owner is theirs.
    pub claim: bool,
}

impl Default for OpenConfig {
    fn default() -> Self {
        Self { workspace: "w1".to_owned(), durability: Durability::Full, queue_depth: 64, owner: None, claim: false }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockAuthor {
    Unspecified,
    User,
    Agent,
}

impl From<i32> for BlockAuthor {
    fn from(v: i32) -> Self {
        match v {
            1 => BlockAuthor::User,
            2 => BlockAuthor::Agent,
            _ => BlockAuthor::Unspecified,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockView {
    pub session: String,
    pub block_id: String,
    pub ord: u64,
    pub rev: u64,
    pub text: String,
    pub sealed: bool,
    pub deleted: bool,
    pub author: BlockAuthor,
}

impl From<BlockRow> for BlockView {
    fn from(r: BlockRow) -> Self {
        Self {
            session: r.session,
            block_id: r.block_id,
            ord: r.ord,
            rev: r.rev,
            text: r.text,
            sealed: r.sealed,
            deleted: r.deleted,
            author: BlockAuthor::from(r.author),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OrdRange {
    pub start: u64,
    pub end: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageView {
    pub blocks: Vec<BlockView>,
    /// Explicit missing ranges inside or directly below the returned page.
    pub gaps: Vec<OrdRange>,
    pub locked: bool,
    pub has_more: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BubbleState {
    Saved,
    Sent,
    Accepted,
    Rejected,
    Withdrawn,
    NeedsReview,
}

impl From<IntentState> for BubbleState {
    fn from(s: IntentState) -> Self {
        match s {
            IntentState::Saved => BubbleState::Saved,
            IntentState::Sent => BubbleState::Sent,
            IntentState::Accepted => BubbleState::Accepted,
            IntentState::Rejected => BubbleState::Rejected,
            IntentState::Withdrawn => BubbleState::Withdrawn,
            IntentState::NeedsReview => BubbleState::NeedsReview,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingBubble {
    pub command_id: String,
    pub order: u64,
    pub session: String,
    pub task: String,
    pub text: String,
    pub state: BubbleState,
    pub depends_on: Option<String>,
    pub task_rev: u64,
    pub block_id: String,
    pub error_code: Option<i32>,
    pub error_message: Option<String>,
}

impl From<Intent> for PendingBubble {
    fn from(i: Intent) -> Self {
        let (error_code, error_message) = match i.error {
            Some((code, msg)) => (Some(code), Some(msg)),
            None => (None, None),
        };
        Self {
            command_id: i.command_id,
            order: i.order,
            session: i.session,
            task: i.task,
            text: i.bubble.unwrap_or_default(),
            state: BubbleState::from(i.state),
            depends_on: i.depends_on,
            task_rev: i.task_rev,
            block_id: i.block_id,
            error_code,
            error_message,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendRequest {
    pub command_id: String,
    pub session: String,
    pub task: String,
    pub text: String,
    pub budget_units: u64,
    pub pinned_runner: String,
    pub retry_safe: bool,
    /// Draft version `text` was taken from. A draft saved since then is kept. `None` clears
    /// whatever draft there is.
    pub expected_draft_version: Option<u64>,
    /// An earlier send this one replaces, whose request may still be on its way. Exactly one
    /// of the two is queued: see [`Queued::already_queued`].
    pub supersede_command_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FollowUpRequest {
    pub command_id: String,
    pub session: String,
    pub task: String,
    /// `None` uses `REV_FROM_DEPENDENCY` so chained offline follow-ups bind once
    /// the preceding command is accepted.
    pub expected_rev: Option<u64>,
    pub text: String,
    /// See [`SendRequest::expected_draft_version`].
    pub expected_draft_version: Option<u64>,
    /// See [`SendRequest::supersede_command_id`].
    pub supersede_command_id: Option<String>,
}

/// The draft of a session as stored right now.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DraftState {
    /// Raised by every save and every clearing; never lowered. 0 if no draft was ever saved.
    pub version: u64,
    pub text: Option<String>,
}

impl DraftState {
    fn read<T: ReplicaTx>(tx: &T, session: &str) -> std::result::Result<Self, T::Error> {
        Ok(Self { version: tx.draft_version(session)?, text: tx.draft(session)? })
    }
}

/// Outcome of a conditional save; `draft` is what is stored afterwards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DraftSaved {
    /// False if the draft was not at the expected version. Nothing was changed then.
    pub applied: bool,
    pub draft: DraftState,
    /// The command to be superseded is already in the outbox (and not withdrawn) and stays
    /// queued. No draft was written when this is set.
    pub already_queued: bool,
}

/// A queued command together with the draft that remained.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Queued {
    pub bubble: PendingBubble,
    pub draft: DraftState,
    /// `bubble` is the command that was to be superseded. The requested one was not queued,
    /// and the draft is unchanged.
    pub already_queued: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelOutcome {
    Withdrawn,
    Queued,
    NotFound,
}

impl From<LocalCancel> for CancelOutcome {
    fn from(c: LocalCancel) -> Self {
        match c {
            LocalCancel::Withdrawn => CancelOutcome::Withdrawn,
            LocalCancel::Queued => CancelOutcome::Queued,
            LocalCancel::NotFound => CancelOutcome::NotFound,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockChangeKind {
    Inserted,
    Updated,
    Deleted,
    Evicted,
}

/// Precise per-block change reported in [`ClientNext::Changed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockChange {
    pub block_id: String,
    pub ord: u64,
    pub rev: u64,
    pub kind: BlockChangeKind,
    /// 0-based index among currently present blocks in ascending `ord` order.
    pub insert_index: u64,
    /// True when `ord < first_visible_ord` of the current viewport, telling the
    /// UI to pin its top visible scroll anchor across this update.
    pub before_viewport: bool,
}

/// Shell-facing instruction returned by [`WovraClient::receive`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientNext {
    Idle,
    Changed {
        feed: String,
        session: Option<String>,
        full_reload: bool,
        items_changed: bool,
        changes: Vec<BlockChange>,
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

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReplicaStats {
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

/// Thread-safe client handle wrapping one single-threaded `WriteQueue` and one
/// independent read-only SQLite connection.
pub struct WovraClient {
    path: PathBuf,
    workspace: String,
    writer: WriteQueue<ReplicaDb>,
    writer_tid: ThreadId,
    reader: Mutex<ReplicaDb>,
    viewports: RwLock<BTreeMap<String, u64>>,
    msg_seq: AtomicU64,
}

impl WovraClient {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_with(path, OpenConfig::default())
    }

    pub fn open_with(path: impl AsRef<Path>, config: OpenConfig) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let rw = ReplicaDb::open_for(&path, config.durability, config.owner.as_ref(), config.claim)?;
        let ro = ReplicaDb::open_readonly(&path, config.owner.as_ref())?;
        let writer = WriteQueue::new(rw, config.queue_depth.max(1));
        let writer_tid =
            writer.run(|_| std::thread::current().id()).ok_or(ClientError::Closed)?;
        Ok(Self {
            path,
            workspace: config.workspace,
            writer,
            writer_tid,
            reader: Mutex::new(ro),
            viewports: RwLock::new(BTreeMap::new()),
            msg_seq: AtomicU64::new(1),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    pub fn writer_thread_id(&self) -> ThreadId {
        self.writer_tid
    }

    /// Records the lowest `ord` currently visible in the UI viewport for
    /// `session`, so [`Self::receive`] can mark `before_viewport` accurately.
    pub fn set_viewport(&self, session: &str, first_visible_ord: Option<u64>) {
        if let Ok(mut map) = self.viewports.write() {
            match first_visible_ord {
                Some(ord) => {
                    map.insert(session.to_owned(), ord);
                }
                None => {
                    map.remove(session);
                }
            }
        }
    }

    pub fn viewport(&self, session: &str) -> Option<u64> {
        self.viewports.read().ok().and_then(|m| m.get(session).copied())
    }

    /// Reads a keyset page of blocks on the independent read-only connection.
    pub fn page(&self, session: &str, before: Option<u64>, limit: usize) -> Result<PageView> {
        let limit = limit.clamp(1, 500);
        let reader = self.reader.lock().map_err(|_| ClientError::Storage("reader poisoned".into()))?;
        let feed = Feed::session(session).to_string();
        let locked = reader.read(|t| Ok(t.pos(&feed)?.is_some_and(|p| p.locked)))?;
        if locked {
            return Ok(PageView { blocks: vec![], gaps: vec![], locked: true, has_more: false });
        }
        let page = reader.page(session, before, limit)?;
        let earliest = page.blocks.first().map(|b| b.ord);
        let has_more = reader.read(|t| {
            let cov = t.coverage(session)?;
            let earlier_gaps = match earliest {
                Some(lo) => cov.gaps().into_iter().any(|(a, _)| a < lo),
                None => !cov.gaps().is_empty(),
            };
            if earlier_gaps {
                return Ok(true);
            }
            match earliest {
                Some(lo) if lo > 1 => Ok(t.present_rank_before(session, lo)? > 0),
                _ => Ok(false),
            }
        })?;
        Ok(PageView {
            blocks: page.blocks.into_iter().map(BlockView::from).collect(),
            gaps: page.gaps.into_iter().map(|(start, end)| OrdRange { start, end }).collect(),
            locked: false,
            has_more,
        })
    }

    /// Pending local bubbles not yet replaced by their formal block (read-only).
    pub fn bubbles(&self, session: &str) -> Result<Vec<PendingBubble>> {
        let reader = self.reader.lock().map_err(|_| ClientError::Storage("reader poisoned".into()))?;
        let intents = reader.read(|t| replica::pending_bubbles(t, session))?;
        Ok(intents.into_iter().map(PendingBubble::from).collect())
    }

    /// Current unsent draft text for `session` (read-only).
    pub fn draft(&self, session: &str) -> Result<Option<String>> {
        let reader = self.reader.lock().map_err(|_| ClientError::Storage("reader poisoned".into()))?;
        Ok(reader.read(|t| t.draft(session))?)
    }

    /// Draft and version from one snapshot (read-only).
    pub fn draft_state(&self, session: &str) -> Result<DraftState> {
        let reader = self.reader.lock().map_err(|_| ClientError::Storage("reader poisoned".into()))?;
        Ok(reader.read(|t| DraftState::read(t, session))?)
    }

    /// Durably saves or clears the draft on the writer thread. Returns only after commit.
    pub fn save_draft(&self, session: &str, text: Option<&str>) -> Result<()> {
        self.save_draft_if(session, text, None, None).map(|_| ())
    }

    /// Like [`Self::save_draft`], but leaves a draft alone that is no longer at `expected`.
    ///
    /// `supersede` names a send whose text went into this draft. If that command is already in
    /// the outbox and has not been withdrawn, nothing is written and `applied = false,
    /// already_queued = true` is returned with the stored draft. Otherwise, in the transaction
    /// that saves the draft, that command is given up for good. If the draft is not saved,
    /// nothing is given up.
    pub fn save_draft_if(
        &self,
        session: &str,
        text: Option<&str>,
        expected: Option<u64>,
        supersede: Option<&str>,
    ) -> Result<DraftSaved> {
        let supersede = supersede.map(|id| command_id(id).map(str::to_owned)).transpose()?;
        let session = session.to_owned();
        let text = text.filter(|t| !t.is_empty()).map(str::to_owned);
        self.writer
            .run(move |db| {
                db.write::<_, StoreError>(|t| {
                    if let Some(old) = &supersede
                        && t.intent(old)?.is_some_and(|i| i.state != IntentState::Withdrawn)
                    {
                        return Ok(DraftSaved {
                            applied: false,
                            draft: DraftState::read(t, &session)?,
                            already_queued: true,
                        });
                    }
                    let applied = replica::save_draft(t, &session, text.as_deref(), expected)?;
                    if applied && let Some(old) = &supersede {
                        t.set_superseded(old, &session)?;
                    }
                    Ok(DraftSaved { applied, draft: DraftState::read(t, &session)?, already_queued: false })
                })
                .map_err(ClientError::from)
            })
            .ok_or(ClientError::Closed)?
    }

    /// Durably queues a `Submit` command and clears the draft it came from atomically.
    pub fn send(&self, req: SendRequest) -> Result<Queued> {
        let take_over = (req.expected_draft_version, req.supersede_command_id);
        let kind = Kind::Submit(v1::Submit {
            task: req.task,
            session: req.session.clone(),
            text: req.text,
            budget_units: req.budget_units.max(1),
            pinned_runner: req.pinned_runner,
            retry_safe: req.retry_safe,
            ..Default::default()
        });
        self.enqueue(&req.command_id, &req.session, kind, take_over)
    }

    /// Durably queues a `FollowUp` command and clears the draft it came from atomically.
    pub fn follow_up(&self, req: FollowUpRequest) -> Result<Queued> {
        let expected_rev = req.expected_rev.unwrap_or(REV_FROM_DEPENDENCY);
        let kind = Kind::FollowUp(v1::FollowUp {
            task: req.task,
            expected_rev,
            text: req.text,
        });
        self.enqueue(&req.command_id, &req.session, kind, (req.expected_draft_version, req.supersede_command_id))
    }

    /// Withdraws an unsent submission locally, or queues a `Cancel` command if
    /// the submission may already have left this device.
    pub fn cancel(&self, submit_command_id: &str, cancel_command_id: &str) -> Result<CancelOutcome> {
        let submit = submit_command_id.to_owned();
        let cancel_id = cancel_command_id.to_owned();
        self.writer
            .run(move |db| {
                db.write::<_, ClientError>(|t| {
                    replica::cancel_submission(t, &submit, &cancel_id)
                        .map(CancelOutcome::from)
                        .map_err(ClientError::from)
                })
            })
            .ok_or(ClientError::Closed)?
    }

    /// Queues any offline-capable command on the writer thread. Online-only
    /// commands (such as `Decide`, `RevokeDevice`, `SetSessionAccess`,
    /// `ConfirmIsolation`) are rejected with [`ClientError::OnlineOnly`].
    pub fn enqueue_command(
        &self,
        command_id: &str,
        session: &str,
        kind: Kind,
    ) -> Result<PendingBubble> {
        self.enqueue(command_id, session, kind, (None, None)).map(|q| q.bubble)
    }

    /// `take_over` holds the draft version the text came from and the command it replaces.
    fn enqueue(
        &self,
        id: &str,
        session: &str,
        kind: Kind,
        (draft_version, supersede): (Option<u64>, Option<String>),
    ) -> Result<Queued> {
        if let Some(old) = &supersede
            && command_id(old)? == id
        {
            return Err(ClientError::Invalid("a command cannot supersede itself".into()));
        }
        let id = id.to_owned();
        let session = session.to_owned();
        self.writer
            .run(move |db| {
                db.write::<_, ClientError>(|t| {
                    // A repeated request that did its work before gets the same answer again.
                    let repeated = t.intent(&id)?.is_some();
                    if let Some(old) = supersede.filter(|_| !repeated) {
                        if let Some(queued) = t.intent(&old)?.filter(|i| i.state != IntentState::Withdrawn) {
                            return Ok(Queued {
                                bubble: queued.into(),
                                draft: DraftState::read(t, &session)?,
                                already_queued: true,
                            });
                        }
                        t.set_superseded(&old, &session)?;
                    }
                    let intent = replica::save_intent_from_draft(t, &id, &session, kind, draft_version)?;
                    Ok(Queued { bubble: intent.into(), draft: DraftState::read(t, &session)?, already_queued: false })
                })
            })
            .ok_or(ClientError::Closed)?
    }

    /// Encodes the initial `Hello` frame for a new connection (read-only).
    pub fn connected(&self) -> Result<Vec<u8>> {
        let reader = self.reader.lock().map_err(|_| ClientError::Storage("reader poisoned".into()))?;
        let body = reader.read(|t| replica::hello(t))?;
        self.encode_body(body)
    }

    /// Decodes, validates and applies one frame from Home on the writer thread,
    /// returning block-level changes relative to the tracked viewport.
    pub fn receive(&self, frame: &[u8]) -> Result<ClientNext> {
        let env = decode(frame, DEFAULT_MAX_FRAME).map_err(|e| ClientError::Invalid(e.to_string()))?;
        let Some(body) = env.body else {
            return Err(ClientError::Invalid("envelope missing body".into()));
        };
        let viewport_first_ord = feed_of_body(&body)
            .and_then(|f| f.parse::<Feed>().ok())
            .and_then(|f| f.session_id().map(str::to_owned))
            .and_then(|s| self.viewport(&s));
        self.apply_body(body, viewport_first_ord)
    }

    /// Same as [`Self::receive`], with an explicit viewport top `ord` override.
    pub fn receive_at_viewport(
        &self,
        frame: &[u8],
        viewport_first_ord: Option<u64>,
    ) -> Result<ClientNext> {
        let env = decode(frame, DEFAULT_MAX_FRAME).map_err(|e| ClientError::Invalid(e.to_string()))?;
        let Some(body) = env.body else {
            return Err(ClientError::Invalid("envelope missing body".into()));
        };
        self.apply_body(body, viewport_first_ord)
    }

    fn apply_body(&self, body: Body, viewport_first_ord: Option<u64>) -> Result<ClientNext> {
        self.writer
            .run(move |db| {
                db.write::<_, ClientError>(|t| {
                    let mut tracker = TrackingTx::new(t);
                    let core_next = replica::receive(&mut tracker, &body)?;
                    Ok(tracker.finish(core_next, viewport_first_ord)?)
                })
            })
            .ok_or(ClientError::Closed)?
    }

    /// Produces the ordered list of frames to send to Home. The `active_session`
    /// feed is always prioritized first; safe to call repeatedly.
    pub fn outgoing(
        &self,
        active_session: Option<&str>,
        feeds: &[String],
        tail: u32,
        page_size: u32,
        max_commands: usize,
    ) -> Result<Vec<Vec<u8>>> {
        let mut ordered = Vec::new();
        let mut seen = BTreeSet::new();
        if let Some(session) = active_session.filter(|s| !s.is_empty()) {
            let f = Feed::session(session);
            if seen.insert(f.to_string()) {
                ordered.push(f);
            }
        }
        for raw in feeds {
            let f = raw
                .parse::<Feed>()
                .map_err(|()| ClientError::Invalid(format!("invalid feed {raw}")))?;
            if seen.insert(f.to_string()) {
                ordered.push(f);
            }
        }
        let bodies = self
            .writer
            .run(move |db| {
                db.write::<_, ClientError>(|t| {
                    let mut all = replica::sync_requests(t, &ordered, tail, page_size)?;
                    all.extend(replica::outgoing(t, max_commands)?);
                    Ok(all)
                })
            })
            .ok_or(ClientError::Closed)??;
        let mut frames = Vec::with_capacity(bodies.len());
        for body in bodies {
            frames.push(self.encode_body(body)?);
        }
        Ok(frames)
    }

    /// Convenience wrapper over [`Self::outgoing`] using standard window sizes.
    pub fn outgoing_default(
        &self,
        active_session: Option<&str>,
        feeds: &[String],
    ) -> Result<Vec<Vec<u8>>> {
        self.outgoing(active_session, feeds, 40, 200, 64)
    }

    /// Truncates the SQLite WAL so deleted/revoked text does not linger on disk.
    pub fn scrub(&self) -> Result<bool> {
        self.writer
            .run(|db| db.scrub().map_err(ClientError::from))
            .ok_or(ClientError::Closed)?
    }

    /// Lightweight read-only stats plus DB/WAL/SHM file sizes for metrics panels.
    pub fn stats(&self, session: &str) -> Result<ReplicaStats> {
        let reader = self.reader.lock().map_err(|_| ClientError::Storage("reader poisoned".into()))?;
        let s = reader.session_stats(session)?;
        let size_of = |suffix: &str| {
            let mut os = self.path.as_os_str().to_os_string();
            os.push(suffix);
            std::fs::metadata(PathBuf::from(os)).map(|m| m.len()).unwrap_or(0)
        };
        Ok(ReplicaStats {
            present_blocks: s.present_blocks,
            max_ord: s.max_ord,
            gap_count: s.gap_count,
            pending_bubbles: s.pending_intents,
            has_draft: s.has_draft,
            locked: s.locked,
            ready: s.ready,
            generation: s.generation,
            seq: s.seq,
            db_bytes: size_of(""),
            wal_bytes: size_of("-wal"),
            shm_bytes: size_of("-shm"),
        })
    }

    /// Drains the writer queue and closes both connections cleanly.
    pub fn close(self) {
        let _ = self.writer.close();
        drop(self.reader);
    }

    fn encode_body(&self, body: Body) -> Result<Vec<u8>> {
        let id = format!("c-{}", self.msg_seq.fetch_add(1, Ordering::Relaxed));
        let env = envelope(&self.workspace, id, body);
        encode(&env).map_err(|e| ClientError::Invalid(e.to_string()))
    }
}

fn command_id(id: &str) -> Result<&str> {
    if id.is_empty() { Err(ClientError::Invalid("empty command id".into())) } else { Ok(id) }
}

fn feed_of_body(body: &Body) -> Option<&str> {
    match body {
        Body::Event(e) => Some(&e.feed),
        Body::Snapshot(s) => Some(&s.feed),
        Body::HistoryPage(h) => Some(&h.feed),
        Body::CompactedBatch(c) => Some(&c.feed),
        _ => None,
    }
}

#[derive(Debug, Clone)]
struct TrackedEntry {
    was_present: bool,
    old_block: Option<BlockRow>,
    final_block: BlockRow,
}

/// Intercepts block and item mutations inside a single `ReplicaTx` so
/// [`ClientNext::Changed`] reports exact block IDs, insert positions and
/// whether changes landed before the current viewport.
struct TrackingTx<'a, 'b> {
    inner: &'a mut SqlTx<'b>,
    cleared_sessions: BTreeSet<String>,
    full_reload: bool,
    items_changed: bool,
    touched: BTreeMap<(String, u64), TrackedEntry>,
}

impl<'a, 'b> TrackingTx<'a, 'b> {
    fn new(inner: &'a mut SqlTx<'b>) -> Self {
        Self {
            inner,
            cleared_sessions: BTreeSet::new(),
            full_reload: false,
            items_changed: false,
            touched: BTreeMap::new(),
        }
    }

    fn finish(
        self,
        core_next: CoreNext,
        viewport_first_ord: Option<u64>,
    ) -> wovra_store::Result<ClientNext> {
        Ok(match core_next {
            CoreNext::Idle => ClientNext::Idle,
            CoreNext::Behind { feed } => ClientNext::Behind { feed },
            CoreNext::Intent { command_id } => ClientNext::Intent { command_id },
            CoreNext::Locked { feed } => ClientNext::Locked { feed },
            CoreNext::DeviceRevoked => ClientNext::DeviceRevoked,
            CoreNext::OutdatedHome => ClientNext::OutdatedHome,
            CoreNext::Changed { feed } => {
                let session = feed.parse::<Feed>().ok().and_then(|f| f.session_id().map(str::to_owned));
                let mut changes = Vec::new();
                let mut any_before_viewport = false;
                if let Some(ref target_session) = session {
                    for ((sess, ord), entry) in self.touched {
                        if &sess != target_session {
                            continue;
                        }
                        let now = &entry.final_block;
                        let kind = match (entry.was_present, now.present) {
                            (false, true) => {
                                if now.deleted {
                                    BlockChangeKind::Deleted
                                } else {
                                    BlockChangeKind::Inserted
                                }
                            }
                            (true, true) => {
                                if entry.old_block.as_ref() == Some(now) {
                                    continue;
                                }
                                if now.deleted {
                                    BlockChangeKind::Deleted
                                } else {
                                    BlockChangeKind::Updated
                                }
                            }
                            (true, false) => BlockChangeKind::Evicted,
                            (false, false) => continue,
                        };
                        let insert_index = self.inner.present_rank_before(&sess, ord)?;
                        let before_viewport =
                            viewport_first_ord.is_some_and(|anchor| ord < anchor);
                        if before_viewport {
                            any_before_viewport = true;
                        }
                        changes.push(BlockChange {
                            block_id: now.block_id.clone(),
                            ord,
                            rev: now.rev,
                            kind,
                            insert_index,
                            before_viewport,
                        });
                    }
                }
                ClientNext::Changed {
                    feed,
                    session,
                    full_reload: self.full_reload,
                    items_changed: self.items_changed,
                    changes,
                    any_before_viewport,
                }
            }
        })
    }
}

impl ReplicaTx for TrackingTx<'_, '_> {
    type Error = StoreError;

    fn pos(&self, feed: &str) -> wovra_store::Result<Option<FeedPos>> {
        self.inner.pos(feed)
    }
    fn set_pos(&mut self, feed: &str, pos: &FeedPos) -> wovra_store::Result<()> {
        self.inner.set_pos(feed, pos)
    }
    fn positions(&self) -> wovra_store::Result<Vec<(String, FeedPos)>> {
        self.inner.positions()
    }
    fn block(&self, session: &str, ord: u64) -> wovra_store::Result<Option<BlockRow>> {
        self.inner.block(session, ord)
    }
    fn has_block(&self, session: &str, block_id: &str) -> wovra_store::Result<bool> {
        self.inner.has_block(session, block_id)
    }
    fn put_block(&mut self, row: &BlockRow) -> wovra_store::Result<()> {
        let key = (row.session.clone(), row.ord);
        if !self.touched.contains_key(&key) {
            let cleared = self.cleared_sessions.contains(&row.session);
            let old_block = if cleared { None } else { self.inner.block(&row.session, row.ord)? };
            let was_present = old_block.as_ref().is_some_and(|b| b.present);
            self.touched.insert(
                key.clone(),
                TrackedEntry { was_present, old_block, final_block: row.clone() },
            );
        } else if let Some(entry) = self.touched.get_mut(&key) {
            entry.final_block = row.clone();
        }
        self.inner.put_block(row)
    }
    fn coverage(&self, session: &str) -> wovra_store::Result<Coverage> {
        self.inner.coverage(session)
    }
    fn set_coverage(&mut self, session: &str, c: &Coverage) -> wovra_store::Result<()> {
        self.inner.set_coverage(session, c)
    }
    fn put_item(&mut self, feed: &str, key: &str, event: &v1::Event) -> wovra_store::Result<()> {
        self.items_changed = true;
        self.inner.put_item(feed, key, event)
    }
    fn stash(&mut self, event: &v1::Event) -> wovra_store::Result<()> {
        self.inner.stash(event)
    }
    fn take_stashed(&mut self, feed: &str, seq: u64) -> wovra_store::Result<Option<v1::Event>> {
        self.inner.take_stashed(feed, seq)
    }
    fn prune_stash(
        &mut self,
        feed: &str,
        generation: u64,
        applied: u64,
    ) -> wovra_store::Result<()> {
        self.inner.prune_stash(feed, generation, applied)
    }
    fn clear_projection(&mut self, feed: &str) -> wovra_store::Result<()> {
        self.full_reload = true;
        if let Ok(Feed::Session(s)) = feed.parse() {
            self.cleared_sessions.insert(s);
        }
        self.inner.clear_projection(feed)
    }
    fn draft(&self, session: &str) -> wovra_store::Result<Option<String>> {
        self.inner.draft(session)
    }
    fn set_draft(&mut self, session: &str, text: Option<&str>) -> wovra_store::Result<()> {
        self.inner.set_draft(session, text)
    }
    fn draft_version(&self, session: &str) -> wovra_store::Result<u64> {
        self.inner.draft_version(session)
    }
    fn intent(&self, command_id: &str) -> wovra_store::Result<Option<Intent>> {
        self.inner.intent(command_id)
    }
    fn put_intent(&mut self, intent: &Intent) -> wovra_store::Result<()> {
        self.inner.put_intent(intent)
    }
    fn delete_intent(&mut self, command_id: &str) -> wovra_store::Result<()> {
        self.inner.delete_intent(command_id)
    }
    fn intents(&self, states: &[IntentState]) -> wovra_store::Result<Vec<Intent>> {
        self.inner.intents(states)
    }
    fn intents_of_task(&self, task: &str) -> wovra_store::Result<Vec<Intent>> {
        self.inner.intents_of_task(task)
    }
    fn superseded(&self, command_id: &str) -> wovra_store::Result<bool> {
        self.inner.superseded(command_id)
    }
    fn set_superseded(&mut self, command_id: &str, session: &str) -> wovra_store::Result<()> {
        self.inner.set_superseded(command_id, session)
    }
    fn home(&self) -> wovra_store::Result<Option<(String, u64)>> {
        self.inner.home()
    }
    fn set_home(&mut self, home_id: &str, epoch: u64) -> wovra_store::Result<()> {
        self.inner.set_home(home_id, epoch)
    }
}
