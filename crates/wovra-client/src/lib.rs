//! Stable client facade shared by both iOS (via UniFFI) and desktop (via `wovrad`).
//!
//! Shells interact only through [`WovraClient`]: they never parse Protobuf,
//! touch SQL, or compare task versions directly. All mutations run on a single
//! dedicated [`WriteQueue`] thread; pagination and read queries run on an
//! independent read-only SQLite connection (`PRAGMA query_only = ON`) so reads
//! never wait behind commits.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering},
    },
    thread::ThreadId,
    time::{SystemTime, UNIX_EPOCH},
};
use wovra_core::replica::{
    self, BlockRow, Coverage, FeedPos, Intent, IntentState, LocalCancel, Next as CoreNext, ReplicaTx,
    SaveError,
};
use wovra_protocol::{
    DEFAULT_MAX_FRAME, Feed, decode, encode, envelope, hex, sha256,
    v1::{self, command::Kind, envelope::Body},
};
use wovra_store::{
    CachedApproval, DeviceState, Durability, OfflineGrant, ReplicaBinding, ReplicaDb,
    SessionPolicyRow, SqlTx, StoreError, WriteQueue,
};

pub use wovra_core::replica::REV_FROM_DEPENDENCY;
pub use wovra_store::{
    CachedApproval as ApprovalView, DeviceState as ClientDeviceState,
    Durability as ClientDurability, OfflineGrant as ClientOfflineGrant, Owner,
    ReplicaBinding as ClientReplicaBinding, SessionPolicyRow as ClientSessionPolicyState,
    TaskProjection as TaskView,
};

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
    #[error("ERR_DISK_FULL: {0}")]
    DiskFull(String),
    #[error("ERR_DEVICE_REVOKED: {0}")]
    DeviceRevoked(String),
    /// Recoverable fail-closed lockout when local revocation sidecar capacity overflows or
    /// local sidecar persistence fails. Only locks local reads/writes until online reconciliation
    /// succeeds — NEVER triggers full device wipe or Keychain deletion!
    #[error("ERR_REVERIFY_REQUIRED: {0}")]
    ReverifyRequired(String),
    #[error("ERR_PERMISSION_DENIED: {0}")]
    PermissionDenied(String),
    #[error("ERR_SESSION_LOCKED: session {0} is locked")]
    SessionLocked(String),
    #[error("ERR_TLS_UNTRUSTED: {0}")]
    TlsUntrusted(String),
    #[error("ERR_OFFLINE_GRANT_EXPIRED (expires_at_ms={expires_at_ms}, policy_generation={policy_generation})")]
    OfflineGrantExpired {
        expires_at_ms: u64,
        policy_generation: u64,
    },
    #[error("ERR_NETWORK: {0}")]
    Network(String),
    #[error("ERR_PAIRING_FAILED: {0}")]
    PairingFailed(String),
    #[error("ERR_VERSION_CONFLICT (rev {current_rev}): {message}")]
    Conflict { current_rev: u64, message: String },
    #[error("ERR_NOT_CACHED_OFFLINE: object is not cached locally")]
    NotCachedOffline,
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
            e if e.is_disk_full() => ClientError::DiskFull(e.to_string()),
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
    /// Optional full binding `(account_id, workspace_id, home_id, device_id)` for production replicas.
    pub binding: Option<ReplicaBinding>,
    /// The user confirmed that an old replica without a recorded owner is theirs.
    pub claim: bool,
    /// Whether to enforce the 24h mobile offline grant expiry on local reads/writes.
    /// `true` by default; `HomeLocal` desktop operator replicas set this to `false` (P1-1).
    pub enforce_offline_grant: bool,
}

impl Default for OpenConfig {
    fn default() -> Self {
        Self {
            workspace: "w1".to_owned(),
            durability: Durability::Full,
            queue_depth: 64,
            owner: None,
            binding: None,
            claim: false,
            enforce_offline_grant: true,
        }
    }
}

/// Outcome of checking the persisted offline authorisation grant against current time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OfflineGrantStatus {
    Valid { expires_at_ms: u64, policy_generation: u64 },
    Expired { expires_at_ms: u64, policy_generation: u64 },
    Missing,
    Revoked,
}

/// Detailed result of [`WovraClient::apply_session_revocation_wipe_with_gen`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionWipeWithGenResult {
    pub wiped: bool,
    pub wal_scrubbed: bool,
    pub pending_scrub: bool,
    pub stale_ignored: bool,
}

/// Detailed result of [`WovraClient::apply_revocation_wipe_detailed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevocationWipeResult {
    pub wiped: bool,
    pub wal_scrubbed: bool,
    pub pending_scrub: bool,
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
    pub task_id: Option<String>,
    pub task_rev: u64,
    pub submit_command_id: Option<String>,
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
            task_id: None,
            task_rev: 0,
            submit_command_id: None,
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

/// Action applied atomically inside a single `WriteQueue` SQLite transaction (R6 P0-2/P0-3/P1-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionPolicyAction {
    Revoke,
    Authorize,
}

/// Outcome of [`WovraClient::apply_session_policy_tx`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionPolicyOutcome {
    /// Incoming generation was stale relative to durably recorded `session_policy_state`; ignored.
    StaleIgnored,
    /// Revocation committed cleanly (wipe + lock + `completed_gen` updated).
    Revoked,
    /// Authorization committed cleanly. When a prior revocation wipe was uncommitted
    /// (`pending_wipe_before_gen > 0`), old drafts/intents/blocks were wiped FIRST in the same tx.
    Authorized {
        was_locked: bool,
        wiped_stale_before_unlock: bool,
    },
}

/// Outcome of [`WovraClient::apply_directory_policy_tx`], serialized atomically inside `WriteQueue`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DirectoryPolicyOutcome {
    /// Sessions accepted as revoked (already locked in memory and sidecar slot).
    pub accepted_revokes: Vec<String>,
    /// Covered sessions unlocked during this reconciliation.
    pub reauthorized_sessions: Vec<String>,
    /// Sessions ignored because the directory carried a stale `policy_generation`.
    pub stale_ignored: Vec<String>,
    /// True if at least one SQLite wipe committed (caller should retry WAL scrub).
    pub wiped_any: bool,
    /// First SQLite write error encountered (never short-circuits locking of subsequent sessions).
    pub first_error: Option<ClientError>,
}

const PENDING_LOCKS_SLOT_SIZE: usize = 8 * 1024;
const PENDING_LOCKS_MAGIC: &[u8; 8] = b"WVPLK02\0";
const PENDING_LOCKS_HEADER_LEN: usize = 8 + 4 + 32;
/// Strictly O(1) bounded payload budget inside the 8 KiB slot for compact pending session wipes.
/// Overflow never causes `encode_fixed()` to fail — it sets `pending_wipe_overflow = true` +
/// `require_online_reverify = true` and still writes cleanly into 8 KiB!
const COMPACT_PENDING_BUDGET_BYTES: usize = 6 * 1024;
const REVERIFY_SLOT_SIZE: usize = 64;
const REVERIFY_MARKER: &[u8; 8] = b"WVRV01\0\x01";

#[derive(Debug, Clone, Default)]
struct PolicySlotState {
    /// ONLY set on authoritative Home device revocation! Never set on sidecar overflow/I/O fault.
    authoritative_device_revoked: bool,
    /// Recoverable fail-closed flag requiring online re-verification before local reads/writes.
    /// NEVER triggers device wipe or Keychain deletion!
    require_online_reverify: bool,
    /// Set when pending revoked sessions exceeded the O(1) compact sidecar budget; implies
    /// `require_online_reverify = true`.
    pending_wipe_overflow: bool,
    /// Bounded compact subset of `(session -> policy_generation)` with uncommitted SQLite wipes.
    compact_pending_sessions: BTreeMap<String, u64>,
}

impl PolicySlotState {
    fn entry_encoded_len(sess: &str) -> usize {
        2 + sess.len() + 8
    }

    fn current_compact_bytes(&self) -> usize {
        self.compact_pending_sessions
            .keys()
            .map(|s| Self::entry_encoded_len(s))
            .sum()
    }

    /// Inserts a pending session wipe within the O(1) compact budget; if it does not fit,
    /// records `pending_wipe_overflow = true` + `require_online_reverify = true` without
    /// exceeding the fixed 8 KiB slot size (and NEVER setting `authoritative_device_revoked`).
    fn insert_compact_pending(&mut self, sess: &str, policy_gen: u64) {
        if let Some(existing) = self.compact_pending_sessions.get_mut(sess) {
            if policy_gen > *existing {
                *existing = policy_gen;
            }
            return;
        }
        let needed = Self::entry_encoded_len(sess);
        if u16::try_from(sess.len()).is_ok()
            && self.current_compact_bytes() + needed <= COMPACT_PENDING_BUDGET_BYTES
        {
            self.compact_pending_sessions
                .insert(sess.to_owned(), policy_gen);
        } else {
            self.pending_wipe_overflow = true;
            self.require_online_reverify = true;
        }
    }

    fn encode_fixed(&self) -> [u8; PENDING_LOCKS_SLOT_SIZE] {
        let mut payload = Vec::with_capacity(256);
        let mut overflow = self.pending_wipe_overflow;
        let mut reverify = self.require_online_reverify || overflow;
        // Collect entries that strictly fit inside COMPACT_PENDING_BUDGET_BYTES.
        let mut fit: Vec<(&str, u64)> = Vec::with_capacity(self.compact_pending_sessions.len());
        let mut used = 0usize;
        for (sess, &policy_gen) in &self.compact_pending_sessions {
            let need = Self::entry_encoded_len(sess);
            if u16::try_from(sess.len()).is_ok() && used + need <= COMPACT_PENDING_BUDGET_BYTES {
                fit.push((sess.as_str(), policy_gen));
                used += need;
            } else {
                overflow = true;
                reverify = true;
            }
        }
        payload.push(u8::from(self.authoritative_device_revoked));
        payload.push(u8::from(reverify));
        payload.push(u8::from(overflow));
        payload.extend_from_slice(&(fit.len() as u32).to_le_bytes());
        for (sess, policy_gen) in fit {
            let b = sess.as_bytes();
            let len = b.len() as u16;
            payload.extend_from_slice(&len.to_le_bytes());
            payload.extend_from_slice(b);
            payload.extend_from_slice(&policy_gen.to_le_bytes());
        }
        let digest = sha256(&payload);
        let mut buf = [0u8; PENDING_LOCKS_SLOT_SIZE];
        buf[0..8].copy_from_slice(PENDING_LOCKS_MAGIC);
        buf[8..12].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        buf[12..44].copy_from_slice(&digest);
        buf[44..44 + payload.len()].copy_from_slice(&payload);
        buf
    }

    fn decode_fixed(buf: &[u8]) -> Self {
        if buf.is_empty() || buf.iter().all(|&b| b == 0) {
            return Self::default();
        }
        if buf.len() < PENDING_LOCKS_HEADER_LEN || &buf[0..8] != PENDING_LOCKS_MAGIC {
            // Corrupt/unrecognized sidecar NEVER implies DeviceRevoked — only ReverifyRequired!
            return Self {
                require_online_reverify: true,
                ..Self::default()
            };
        }
        let len = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]) as usize;
        if len > buf.len().saturating_sub(PENDING_LOCKS_HEADER_LEN) {
            return Self {
                require_online_reverify: true,
                ..Self::default()
            };
        }
        let payload = &buf[44..44 + len];
        if sha256(payload) != buf[12..44] {
            return Self {
                require_online_reverify: true,
                ..Self::default()
            };
        }
        let mut cur = 0usize;
        let read_u8 = |c: &mut usize| -> Option<u8> {
            let v = *payload.get(*c)?;
            *c += 1;
            Some(v)
        };
        let read_u16 = |c: &mut usize| -> Option<u16> {
            let s = payload.get(*c..*c + 2)?;
            *c += 2;
            Some(u16::from_le_bytes([s[0], s[1]]))
        };
        let read_u32 = |c: &mut usize| -> Option<u32> {
            let s = payload.get(*c..*c + 4)?;
            *c += 4;
            Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        };
        let read_u64 = |c: &mut usize| -> Option<u64> {
            let s = payload.get(*c..*c + 8)?;
            *c += 8;
            Some(u64::from_le_bytes([
                s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
            ]))
        };
        let mut parse = || -> Option<Self> {
            let authoritative_device_revoked = read_u8(&mut cur)? != 0;
            let require_online_reverify = read_u8(&mut cur)? != 0;
            let pending_wipe_overflow = read_u8(&mut cur)? != 0;
            let pending_count = read_u32(&mut cur)? as usize;
            let mut compact_pending_sessions = BTreeMap::new();
            for _ in 0..pending_count {
                let nlen = read_u16(&mut cur)? as usize;
                let nb = payload.get(cur..cur + nlen)?;
                cur += nlen;
                let name = std::str::from_utf8(nb).ok()?.to_owned();
                let policy_gen = read_u64(&mut cur)?;
                compact_pending_sessions.insert(name, policy_gen);
            }
            Some(Self {
                authoritative_device_revoked,
                require_online_reverify: require_online_reverify || pending_wipe_overflow,
                pending_wipe_overflow,
                compact_pending_sessions,
            })
        };
        parse().unwrap_or(Self {
            require_online_reverify: true,
            ..Self::default()
        })
    }
}

fn sidecar_slot_path(db_path: &Path) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(".pending-locks.slot");
    PathBuf::from(os)
}

fn reverify_slot_path(db_path: &Path) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(".reverify.slot");
    PathBuf::from(os)
}

fn load_or_preallocate_slot(slot_path: &Path) -> PolicySlotState {
    if slot_path.exists() {
        match fs::File::open(slot_path) {
            Ok(mut f) => {
                let mut buf = Vec::new();
                if f.read_to_end(&mut buf).is_ok() {
                    if buf.len() < PENDING_LOCKS_SLOT_SIZE
                        && let Ok(wf) = OpenOptions::new().read(true).write(true).open(slot_path)
                    {
                        let _ = wf.set_len(PENDING_LOCKS_SLOT_SIZE as u64);
                        let _ = wf.sync_data();
                    }
                    return PolicySlotState::decode_fixed(&buf);
                }
                return PolicySlotState {
                    require_online_reverify: true,
                    ..PolicySlotState::default()
                };
            }
            Err(_) => {
                return PolicySlotState {
                    require_online_reverify: true,
                    ..PolicySlotState::default()
                };
            }
        }
    }
    if let Some(parent) = slot_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(slot_path)
    {
        let zeros = [0u8; PENDING_LOCKS_SLOT_SIZE];
        let _ = f.write_all(&zeros);
        let _ = f.sync_all();
    }
    PolicySlotState::default()
}

fn load_or_preallocate_reverify_slot(path: &Path) -> bool {
    if path.exists() {
        return match fs::File::open(path) {
            Ok(mut f) => {
                let mut buf = Vec::new();
                if f.read_to_end(&mut buf).is_err() {
                    return true;
                }
                !buf.iter().all(|&b| b == 0)
            }
            Err(_) => true,
        };
    }
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(path)
    {
        let zeros = [0u8; REVERIFY_SLOT_SIZE];
        let _ = f.write_all(&zeros);
        let _ = f.sync_all();
    }
    false
}

fn write_slot_in_place(slot_path: &Path, state: &PolicySlotState) -> bool {
    let buf = state.encode_fixed();
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(slot_path)
        .or_else(|_| {
            OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(slot_path)
        });
    let Ok(mut f) = file else { return false };
    if f.seek(SeekFrom::Start(0)).is_err() {
        return false;
    }
    if f.write_all(&buf).is_err() {
        return false;
    }
    f.sync_data().is_ok()
}

fn write_reverify_slot(path: &Path, required: bool) -> bool {
    let mut buf = [0u8; REVERIFY_SLOT_SIZE];
    if required {
        buf[0..8].copy_from_slice(REVERIFY_MARKER);
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .or_else(|_| {
            OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(path)
        });
    let Ok(mut f) = file else { return false };
    if f.seek(SeekFrom::Start(0)).is_err() {
        return false;
    }
    if f.write_all(&buf).is_err() {
        return false;
    }
    f.sync_data().is_ok()
}

/// Shared runtime state accessible from both `WovraClient` fast-path checks and serialized
/// `WriteQueue` transactions. Lock ordering: ALWAYS acquire `slot` before `mem_locked_sessions`.
struct PolicyRuntime {
    slot_path: PathBuf,
    reverify_slot_path: PathBuf,
    slot: Mutex<PolicySlotState>,
    /// Unbounded in-memory map of ALL sessions with uncommitted SQLite revocation wipes
    /// (`session -> revoked_policy_gen`), even when >6 KiB overflowed the compact 8 KiB slot.
    pending_wipes_all: Mutex<BTreeMap<String, u64>>,
    /// Fast in-memory session lockout mirror populated immediately on revocation even under `DiskFull`.
    mem_locked_sessions: RwLock<BTreeSet<String>>,
    /// ONLY true on authoritative Home device revocation (NEVER on storage/capacity failure!).
    mem_device_locked: AtomicBool,
    /// Recoverable fail-closed lockout requiring online re-verification (NEVER DeviceRevoked!).
    mem_require_reverify: AtomicBool,
    disk_full_sim: AtomicBool,
    slot_write_fail_sim: AtomicBool,
}

impl PolicyRuntime {
    fn check_disk_space(&self) -> Result<()> {
        if self.disk_full_sim.load(Ordering::SeqCst) {
            return Err(ClientError::DiskFull("simulated low disk space (ENOSPC)".into()));
        }
        Ok(())
    }

    fn is_session_mem_locked(&self, session: &str) -> bool {
        self.mem_locked_sessions
            .read()
            .ok()
            .is_some_and(|s| s.contains(session))
    }

    fn pending_wipe_gen(&self, session: &str) -> Option<u64> {
        self.pending_wipes_all
            .lock()
            .ok()
            .and_then(|m| m.get(session).copied())
    }

    fn has_pending_session_wipes(&self) -> bool {
        self.pending_wipes_all
            .lock()
            .ok()
            .is_some_and(|m| !m.is_empty())
    }

    fn all_pending_wipe_sessions(&self) -> BTreeMap<String, u64> {
        self.pending_wipes_all
            .lock()
            .map(|m| m.clone())
            .unwrap_or_default()
    }

    fn persist_slot_locked(&self, state: &mut PolicySlotState) {
        let sim_fail = self.slot_write_fail_sim.load(Ordering::SeqCst);
        let ok = !sim_fail && write_slot_in_place(&self.slot_path, state);
        if !ok {
            // Sidecar write failure NEVER escalates to DeviceRevoked — only ReverifyRequired!
            state.require_online_reverify = true;
            self.mem_require_reverify.store(true, Ordering::SeqCst);
            let _ = write_reverify_slot(&self.reverify_slot_path, true);
        } else if state.require_online_reverify || state.pending_wipe_overflow {
            self.mem_require_reverify.store(true, Ordering::SeqCst);
            let _ = write_reverify_slot(&self.reverify_slot_path, true);
        } else {
            self.mem_require_reverify.store(false, Ordering::SeqCst);
            let _ = write_reverify_slot(&self.reverify_slot_path, false);
        }
    }

    fn record_pending_revokes(&self, entries: &[(String, u64)]) {
        if entries.is_empty() {
            return;
        }
        if let Ok(mut pending) = self.pending_wipes_all.lock() {
            for (sess, g) in entries {
                pending
                    .entry(sess.clone())
                    .and_modify(|cur| *cur = (*cur).max(*g))
                    .or_insert(*g);
            }
        }
        if let Ok(mut slot) = self.slot.lock() {
            for (sess, g) in entries {
                slot.insert_compact_pending(sess, *g);
            }
            self.persist_slot_locked(&mut slot);
        } else {
            self.mem_require_reverify.store(true, Ordering::SeqCst);
            let _ = write_reverify_slot(&self.reverify_slot_path, true);
        }
        if let Ok(mut locked) = self.mem_locked_sessions.write() {
            for (sess, _) in entries {
                locked.insert(sess.clone());
            }
        }
    }

    fn clear_pending_after_revoke_commit(&self, session: &str) {
        if let Ok(mut pending) = self.pending_wipes_all.lock() {
            pending.remove(session);
        }
        if let Ok(mut slot) = self.slot.lock()
            && slot.compact_pending_sessions.remove(session).is_some()
        {
            self.persist_slot_locked(&mut slot);
        }
        if let Ok(mut locked) = self.mem_locked_sessions.write() {
            locked.insert(session.to_owned());
        }
    }

    fn clear_session_after_authorize_commit(&self, session: &str) {
        if let Ok(mut pending) = self.pending_wipes_all.lock() {
            pending.remove(session);
        }
        if let Ok(mut slot) = self.slot.lock()
            && slot.compact_pending_sessions.remove(session).is_some()
        {
            self.persist_slot_locked(&mut slot);
        }
        if let Ok(mut locked) = self.mem_locked_sessions.write() {
            locked.remove(session);
        }
    }

    fn clear_reverify_after_online_reconcile(&self) {
        if self.has_pending_session_wipes() {
            return;
        }
        if let Ok(mut slot) = self.slot.lock() {
            slot.require_online_reverify = false;
            slot.pending_wipe_overflow = false;
            slot.compact_pending_sessions.clear();
            self.persist_slot_locked(&mut slot);
        }
    }
}

/// Thread-safe client handle wrapping one single-threaded `WriteQueue` and one
/// independent read-only SQLite connection.
pub struct WovraClient {
    path: PathBuf,
    workspace: String,
    is_bound: bool,
    enforce_offline_grant: bool,
    writer: WriteQueue<ReplicaDb>,
    writer_tid: ThreadId,
    reader: Mutex<ReplicaDb>,
    viewports: RwLock<BTreeMap<String, u64>>,
    policy_rt: Arc<PolicyRuntime>,
    msg_seq: AtomicU64,
    clock_offset_ms: AtomicI64,
}

impl WovraClient {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_with(path, OpenConfig::default())
    }

    pub fn open_bound(
        path: impl AsRef<Path>,
        binding: ReplicaBinding,
        claim: bool,
    ) -> Result<Self> {
        let workspace = binding.workspace_id.clone();
        let owner = Owner {
            account_id: binding.account_id.clone(),
            workspace_id: binding.workspace_id.clone(),
        };
        Self::open_with(
            path,
            OpenConfig {
                workspace,
                owner: Some(owner),
                binding: Some(binding),
                claim,
                ..OpenConfig::default()
            },
        )
    }

    pub fn open_with(path: impl AsRef<Path>, config: OpenConfig) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let effective_owner = config.owner.clone().or_else(|| {
            config.binding.as_ref().map(|b| Owner {
                account_id: b.account_id.clone(),
                workspace_id: b.workspace_id.clone(),
            })
        });
        let rw = match config.binding.as_ref() {
            Some(b) => ReplicaDb::open_bound(&path, config.durability, b, config.claim)?,
            None => ReplicaDb::open_for(&path, config.durability, effective_owner.as_ref(), config.claim)?,
        };
        let ro = ReplicaDb::open_readonly_bound(&path, effective_owner.as_ref(), config.binding.as_ref())?;
        let (db_dev_revoked, db_pending_wipes) = ro.read(|t| {
            let dr = t.device_state()?.device_revoked;
            let pw = t.list_pending_wipe_sessions()?;
            Ok((dr, pw))
        })?;
        let writer = WriteQueue::new(rw, config.queue_depth.max(1));
        let writer_tid =
            writer.run(|_| std::thread::current().id()).ok_or(ClientError::Closed)?;
        let is_bound = config.binding.is_some();
        let enforce_offline_grant = config.enforce_offline_grant;
        let slot_path = sidecar_slot_path(&path);
        let reverify_path = reverify_slot_path(&path);
        let reverify_flag = load_or_preallocate_reverify_slot(&reverify_path);
        let mut loaded_slot = load_or_preallocate_slot(&slot_path);
        if reverify_flag {
            loaded_slot.require_online_reverify = true;
        }
        let mut initial_pending_map = loaded_slot.compact_pending_sessions.clone();
        for (sess, row) in db_pending_wipes {
            initial_pending_map
                .entry(sess)
                .and_modify(|g| *g = (*g).max(row.pending_wipe_before_gen))
                .or_insert(row.pending_wipe_before_gen);
        }
        let initial_locked: BTreeSet<String> = initial_pending_map.keys().cloned().collect();
        let initial_dev_locked = loaded_slot.authoritative_device_revoked || db_dev_revoked;
        let initial_reverify =
            loaded_slot.require_online_reverify || loaded_slot.pending_wipe_overflow;
        let needs_dev_wipe = loaded_slot.authoritative_device_revoked;
        let has_initial_pending = !initial_pending_map.is_empty();
        let policy_rt = Arc::new(PolicyRuntime {
            slot_path,
            reverify_slot_path: reverify_path,
            slot: Mutex::new(loaded_slot),
            pending_wipes_all: Mutex::new(initial_pending_map),
            mem_locked_sessions: RwLock::new(initial_locked),
            mem_device_locked: AtomicBool::new(initial_dev_locked),
            mem_require_reverify: AtomicBool::new(initial_reverify),
            disk_full_sim: AtomicBool::new(false),
            slot_write_fail_sim: AtomicBool::new(false),
        });
        let client = Self {
            path,
            workspace: config.workspace,
            is_bound,
            enforce_offline_grant,
            writer,
            writer_tid,
            reader: Mutex::new(ro),
            viewports: RwLock::new(BTreeMap::new()),
            policy_rt,
            msg_seq: AtomicU64::new(1),
            clock_offset_ms: AtomicI64::new(0),
        };
        // Immediately enforce & retry any uncommitted crash-safe sidecar locks on cold start
        // BEFORE returning the handle (even when offline and old offline grant is still valid!).
        if needs_dev_wipe {
            let _ = client.apply_revocation_wipe_detailed(None);
        } else if has_initial_pending {
            let _ = client.retry_pending_session_wipes();
        }
        // Retry any pending WAL scrub or staging cleanup left over from an earlier busy reader/failure.
        let _ = client.retry_pending_scrub();
        let _ = client.retry_pending_staging_cleanups();
        Ok(client)
    }

    /// Path to the pre-allocated 8 KiB crash-safe revocation lock sidecar slot.
    pub fn pending_locks_slot_path(&self) -> &Path {
        &self.policy_rt.slot_path
    }

    /// Path to the pre-allocated 64-byte emergency online-reverify fallback slot.
    pub fn reverify_slot_path(&self) -> &Path {
        &self.policy_rt.reverify_slot_path
    }

    /// True when local reads/writes are fail-closed pending online re-verification
    /// (recoverable — NEVER triggers full device wipe or Keychain deletion).
    pub fn is_reverify_required(&self) -> bool {
        self.policy_rt.mem_require_reverify.load(Ordering::SeqCst)
    }

    /// Reads the durable SQLite `session_policy_state` row for `session`, if any.
    pub fn session_policy_state(&self, session: &str) -> Result<Option<SessionPolicyRow>> {
        let reader = self.reader.lock().map_err(|_| ClientError::Storage("reader poisoned".into()))?;
        Ok(reader.read(|t| t.session_policy(session))?)
    }

    /// Returns the verified `All`-mode directory policy generation persisted on this replica
    /// (`0` if the device is currently narrowed to `Only` or has not yet synced an `All` directory).
    pub fn verified_all_auth_gen(&self) -> Result<u64> {
        let reader = self.reader.lock().map_err(|_| ClientError::Storage("reader poisoned".into()))?;
        Ok(reader.read(|t| Ok(t.policy_meta()?.0))?)
    }

    /// Returns the safe incremental `since_gen` lower bound for requesting paginated Home
    /// revocation history: `0` whenever `ReverifyRequired` or pending wipes exist or any local
    /// session lacks a committed `completed_gen > 0`; otherwise the minimum `completed_gen`
    /// across all local sessions.
    pub fn min_completed_policy_gen_for_reconcile(&self) -> Result<u64> {
        if self.is_reverify_required() || self.has_pending_session_wipes() {
            return Ok(0);
        }
        let reader = self.reader.lock().map_err(|_| ClientError::Storage("reader poisoned".into()))?;
        Ok(reader.read(|t| t.min_completed_policy_gen())?)
    }

    /// Returns the client's current wall-clock time in ms (including any test clock offset).
    pub fn current_wall_ms(&self) -> u64 {
        let base = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as i128);
        let off = self.clock_offset_ms.load(Ordering::SeqCst) as i128;
        (base + off).max(0) as u64
    }

    /// Returns remaining milliseconds before the persisted offline grant expires, or `None`
    /// if no offline grant is stored or offline-grant enforcement is disabled (`HomeLocal`).
    pub fn offline_grant_remaining_ms(&self) -> Result<Option<u64>> {
        if !self.enforce_offline_grant {
            return Ok(None);
        }
        let now_ms = self.current_wall_ms();
        let reader = self.reader.lock().map_err(|_| ClientError::Storage("reader poisoned".into()))?;
        reader
            .read(|t| {
                Ok(t.offline_grant()?
                    .map(|g| g.expires_at_ms.saturating_sub(now_ms)))
            })
            .map_err(ClientError::from)
    }

    /// Returns `(generation, seq, ready, locked)` for `session` directly from SQLite.
    pub fn feed_position(&self, session: &str) -> Result<Option<(u64, u64, bool, bool)>> {
        let feed = Feed::session(session).to_string();
        let reader = self.reader.lock().map_err(|_| ClientError::Storage("reader poisoned".into()))?;
        reader
            .read(|t| {
                Ok(t.pos(&feed)?
                    .map(|p| (p.generation, p.seq, p.ready, p.locked)))
            })
            .map_err(ClientError::from)
    }

    /// Test-only helper to advance or rewind the local clock used for offline grant expiry checks.
    pub fn advance_clock_ms_for_test(&self, delta_ms: i64) {
        self.clock_offset_ms.fetch_add(delta_ms, Ordering::SeqCst);
    }

    /// Test-only switch to deterministically exercise `ClientError::DiskFull` handling
    /// without filling the host filesystem. Existing drafts and outbox stay untouched.
    pub fn simulate_disk_full_for_test(&self, enabled: bool) {
        self.policy_rt.disk_full_sim.store(enabled, Ordering::SeqCst);
    }

    /// Test-only switch to simulate main sidecar `.pending-locks.slot` write failure
    /// (exercises P0-1 recoverable `ReverifyRequired` fallback without triggering `DeviceRevoked`).
    pub fn simulate_slot_write_failure_for_test(&self, enabled: bool) {
        self.policy_rt
            .slot_write_fail_sim
            .store(enabled, Ordering::SeqCst);
    }

    fn check_disk_space(&self) -> Result<()> {
        self.policy_rt.check_disk_space()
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

    /// Immediately locks the entire device in memory and persists authoritative device revocation
    /// into the pre-allocated 8 KiB sidecar slot (ONLY called on authoritative Home device revoke!).
    pub fn mark_device_revoked_in_slot(&self) {
        self.policy_rt.mem_device_locked.store(true, Ordering::SeqCst);
        if let Ok(mut slot) = self.policy_rt.slot.lock() {
            slot.authoritative_device_revoked = true;
            self.policy_rt.persist_slot_locked(&mut slot);
        }
    }

    /// Immediately locks `session` in memory and persists it into the pre-allocated 8 KiB
    /// sidecar slot (succeeds even when the disk is completely full).
    pub fn mark_session_locked_in_memory(&self, session: &str) {
        let cur_gen = self.applied_session_policy_generation(session).unwrap_or(0);
        self.policy_rt
            .record_pending_revokes(&[(session.to_owned(), cur_gen)]);
    }

    /// Single-transaction SQLite session policy state machine executed inside `WriteQueue`
    /// (R6 P0-2, P0-3, P1-1):
    /// - Atomically compares `incoming_gen` against `session_policy_state` + pending sidecar wipes
    ///   inside the single serialized `WriteQueue` writer thread — zero race between generation
    ///   arbitration and wipe/lock/unlock!
    /// - On `Revoke`: locks in memory + O(1) sidecar slot BEFORE touching SQLite (so even under
    ///   `DiskFull` the session is immediately fail-closed and crash-safe), then wipes & commits
    ///   `completed_gen = incoming_gen, locked = true` in one SQLite tx.
    /// - On `Authorize`: if a prior revocation wipe never committed (`pending_wipe_before_gen > 0`
    ///   or pending in sidecar/overflow), wipes ALL old drafts, old outbox intents, old blocks,
    ///   approvals, and objects FIRST inside the SAME SQLite tx BEFORE unlocking!
    /// - Advances `completed_gen` ONLY when the SQLite tx commits; if `Authorize` fails under
    ///   `DiskFull`, `completed_gen` does NOT advance so retrying the SAME `incoming_gen` later
    ///   unlocks idempotently!
    pub fn apply_session_policy_tx(
        &self,
        session: &str,
        incoming_gen: u64,
        action: SessionPolicyAction,
    ) -> Result<SessionPolicyOutcome> {
        let rt = Arc::clone(&self.policy_rt);
        let sess = session.to_owned();
        let (outcome, did_wipe) = self
            .writer
            .run(move |db| {
                apply_one_session_policy_in_writer(db, &rt, &sess, incoming_gen, action, 0)
            })
            .ok_or(ClientError::Closed)??;
        if did_wipe {
            let _ = self.retry_pending_scrub();
        }
        Ok(outcome)
    }

    /// Generation-aware single-session revocation wipe (R7 P0-3):
    /// Executes through `apply_session_policy_tx(session, policy_generation, Revoke)` so a delayed
    /// gen-`N` single-session wipe arriving after gen-`N+1` re-authorization committed is safely
    /// ignored (`stale_ignored = true`) without erasing or re-locking the session!
    pub fn apply_session_revocation_wipe_with_gen(
        &self,
        session: &str,
        policy_generation: u64,
    ) -> Result<SessionWipeWithGenResult> {
        match self.apply_session_policy_tx(session, policy_generation, SessionPolicyAction::Revoke)? {
            SessionPolicyOutcome::StaleIgnored => Ok(SessionWipeWithGenResult {
                wiped: false,
                wal_scrubbed: false,
                pending_scrub: false,
                stale_ignored: true,
            }),
            SessionPolicyOutcome::Revoked => {
                let pending_scrub = self.device_state()?.pending_scrub;
                Ok(SessionWipeWithGenResult {
                    wiped: true,
                    wal_scrubbed: !pending_scrub,
                    pending_scrub,
                    stale_ignored: false,
                })
            }
            SessionPolicyOutcome::Authorized { .. } => Ok(SessionWipeWithGenResult {
                wiped: false,
                wal_scrubbed: false,
                pending_scrub: false,
                stale_ignored: true,
            }),
        }
    }

    /// Atomic single-`WriteQueue`-turn reconciliation for an authoritative Home `SessionDirectory`
    /// (R7 P0-1, P0-2; R6 P0-1–P0-3, P1-1):
    /// 1. Reads current `session_policy_state` from SQLite (succeeds even under `DiskFull`).
    /// 2. Pre-locks ALL non-stale `not_covered` sessions in memory and persists them to the O(1)
    ///    sidecar slot BEFORE attempting any SQLite write (so first `DiskFull` never skips locking
    ///    subsequent sessions; overflow sets `ReverifyRequired`, NEVER `DeviceRevoked`!).
    /// 3. Attempts single-tx SQLite revoke wipes for ALL pending revoked sessions without
    ///    short-circuiting on the first error.
    /// 4. Attempts single-tx SQLite `Authorize` for each `covered` session using Home's
    ///    authoritative `session_revoked_gens` (`session -> last_revoked_gen`):
    ///    - If `last_revoked_gen > local.completed_gen` (or local pending wipe exists), wipes
    ///      stale old-gen drafts/outbox intents/blocks FIRST inside the SAME tx before unlocking!
    ///    - If never revoked after local commit (`last_revoked_gen <= local.completed_gen`),
    ///      preserves all drafts and valid pending outbox intents verbatim (zero blind wipes!).
    ///    - Leaves `completed_gen` untouched if unlock fails under `DiskFull`.
    /// 5. Clears `require_online_reverify` / `pending_wipe_overflow` ONLY when all wipes and
    ///    unlocks committed with zero errors and no pending wipes remain.
    pub fn apply_directory_policy_tx(
        &self,
        dir_gen: u64,
        is_all_access: bool,
        covered: &[String],
        not_covered: &[String],
        session_revoked_gens: &BTreeMap<String, u64>,
    ) -> Result<DirectoryPolicyOutcome> {
        let rt = Arc::clone(&self.policy_rt);
        let covered = covered.to_vec();
        let not_covered = not_covered.to_vec();
        let revoked_gens = session_revoked_gens.clone();
        let outcome = self
            .writer
            .run(move |db| {
                let device_revoked = db.read(|t| Ok(t.device_state()?.device_revoked))?;
                if device_revoked || rt.mem_device_locked.load(Ordering::SeqCst) {
                    return Err(ClientError::DeviceRevoked("device is revoked".into()));
                }
                let mut out = DirectoryPolicyOutcome::default();

                // Phase 1 & 2: Evaluate ALL `not_covered` sessions first and pre-lock ALL non-stale
                // revokes in memory + O(1) sidecar slot BEFORE any SQLite write!
                let mut to_prelock: Vec<(String, u64)> = Vec::new();
                for sess in &not_covered {
                    let (row_opt, feed_locked) = db.read(|t| {
                        let r = t.session_policy(sess)?;
                        let fl = t
                            .pos(&Feed::session(sess).to_string())?
                            .is_some_and(|p| p.locked);
                        Ok((r, fl))
                    })?;
                    let row = row_opt.unwrap_or_default();
                    let pending_opt = rt.pending_wipe_gen(sess);
                    let effective_applied = row.applied_gen.max(pending_opt.unwrap_or(0));
                    let has_pending = row.pending_wipe_before_gen > 0 || pending_opt.is_some();
                    if dir_gen < effective_applied {
                        out.stale_ignored.push(sess.clone());
                        continue;
                    }
                    if dir_gen > 0 && dir_gen <= row.completed_gen && !row.locked && !has_pending {
                        out.stale_ignored.push(sess.clone());
                        continue;
                    }
                    if row.locked && feed_locked && !has_pending && row.completed_gen >= dir_gen {
                        if let Ok(mut locked) = rt.mem_locked_sessions.write() {
                            locked.insert(sess.clone());
                        }
                        continue;
                    }
                    out.accepted_revokes.push(sess.clone());
                    to_prelock.push((sess.clone(), dir_gen));
                }
                if !to_prelock.is_empty() {
                    rt.record_pending_revokes(&to_prelock);
                }

                // Phase 3: Collect ALL pending revokes not superseded by a strictly newer `covered`
                // authorization and attempt SQLite wipe for EVERY one without short-circuiting.
                let covered_set: BTreeSet<&str> = covered.iter().map(String::as_str).collect();
                let mut wipe_targets: BTreeMap<String, u64> = BTreeMap::new();
                for (sess, g) in &to_prelock {
                    wipe_targets.insert(sess.clone(), *g);
                }
                for (sess, prev_g) in rt.all_pending_wipe_sessions() {
                    let will_authorize_newer =
                        covered_set.contains(sess.as_str()) && dir_gen > prev_g;
                    if !will_authorize_newer {
                        wipe_targets
                            .entry(sess)
                            .and_modify(|cur| *cur = (*cur).max(prev_g))
                            .or_insert(prev_g);
                    }
                }
                if let Ok(db_pending) = db.read(|t| t.list_pending_wipe_sessions()) {
                    for (sess, row) in db_pending {
                        let prev_g = row.pending_wipe_before_gen;
                        let will_authorize_newer =
                            covered_set.contains(sess.as_str()) && dir_gen > prev_g;
                        if !will_authorize_newer {
                            wipe_targets
                                .entry(sess)
                                .and_modify(|cur| *cur = (*cur).max(prev_g))
                                .or_insert(prev_g);
                        }
                    }
                }
                for (sess, target_gen) in wipe_targets {
                    match apply_one_session_policy_in_writer(
                        db,
                        &rt,
                        &sess,
                        target_gen,
                        SessionPolicyAction::Revoke,
                        0,
                    ) {
                        Ok((_, did_wipe)) => {
                            if did_wipe {
                                out.wiped_any = true;
                            }
                        }
                        Err(e) => {
                            if out.first_error.is_none() {
                                out.first_error = Some(e);
                            }
                        }
                    }
                }

                // Phase 4: Process ALL `covered` sessions via single-tx `Authorize`, consulting
                // Home's authoritative `session_revoked_gens` instead of blind overflow wiping!
                for sess in &covered {
                    let auth_rev_gen = revoked_gens.get(sess).copied().unwrap_or(0);
                    match apply_one_session_policy_in_writer(
                        db,
                        &rt,
                        sess,
                        dir_gen,
                        SessionPolicyAction::Authorize,
                        auth_rev_gen,
                    ) {
                        Ok((SessionPolicyOutcome::StaleIgnored, _)) => {
                            out.stale_ignored.push(sess.clone());
                        }
                        Ok((
                            SessionPolicyOutcome::Authorized {
                                was_locked,
                                wiped_stale_before_unlock,
                            },
                            did_wipe,
                        )) => {
                            if did_wipe || wiped_stale_before_unlock {
                                out.wiped_any = true;
                            }
                            if was_locked {
                                out.reauthorized_sessions.push(sess.clone());
                            }
                        }
                        Ok((SessionPolicyOutcome::Revoked, _)) => {}
                        Err(e) => {
                            if out.first_error.is_none() {
                                out.first_error = Some(e);
                            }
                        }
                    }
                }

                // Phase 5: Persist `verified_all_auth_gen` monotonically (set to `dir_gen` when
                // mode == All, cleared to 0 when mode == Only, ignored if stale `dir_gen < last_dir_gen`),
                // and clear recoverable `require_online_reverify` ONLY when every wipe, unlock, and
                // policy_meta commit succeeded with zero pending wipes remaining!
                if out.first_error.is_none() && !rt.has_pending_session_wipes() {
                    let meta_res = rt.check_disk_space().and_then(|()| {
                        db.write::<_, ClientError>(|t| {
                            if t.device_state()?.device_revoked {
                                return Err(ClientError::DeviceRevoked("device is revoked".into()));
                            }
                            let (_cur_all, cur_last_dir) = t.policy_meta()?;
                            if dir_gen >= cur_last_dir {
                                let next_all = if is_all_access { dir_gen } else { 0 };
                                t.set_policy_meta(next_all, dir_gen)?;
                            }
                            Ok(())
                        })
                    });
                    if let Err(e) = meta_res {
                        out.first_error = Some(e);
                    } else {
                        rt.clear_reverify_after_online_reconcile();
                    }
                }

                Ok::<_, ClientError>(out)
            })
            .ok_or(ClientError::Closed)??;

        if outcome.wiped_any {
            let _ = self.retry_pending_scrub();
        }
        Ok(outcome)
    }

    /// Returns the highest applied `policy_generation` recorded for `session` (SQLite + pending sidecar).
    pub fn applied_session_policy_generation(&self, session: &str) -> Option<u64> {
        let db_gen = self
            .reader
            .lock()
            .ok()
            .and_then(|r| r.read(|t| t.session_policy(session)).ok())
            .flatten()
            .map(|row| row.applied_gen);
        let pending_gen = self.policy_rt.pending_wipe_gen(session);
        match (db_gen, pending_gen) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    fn is_session_mem_locked(&self, session: &str) -> bool {
        self.policy_rt.is_session_mem_locked(session)
    }

    /// Returns true if any revoked session's logical SQLite wipe has not yet committed.
    pub fn has_pending_session_wipes(&self) -> bool {
        self.policy_rt.has_pending_session_wipes()
    }

    /// Retries SQLite revocation wipe + WAL scrub for every pending session wipe.
    /// Attempts ALL sessions without short-circuiting on the first error, returning `Ok(())` only
    /// once ALL pending session wipes have committed cleanly.
    pub fn retry_pending_session_wipes(&self) -> Result<()> {
        let targets = self.policy_rt.all_pending_wipe_sessions();
        let mut first_err: Option<ClientError> = None;
        for (sess, gen_num) in targets {
            if let Err(e) =
                self.apply_session_policy_tx(&sess, gen_num, SessionPolicyAction::Revoke)
                && first_err.is_none()
            {
                first_err = Some(e);
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    fn is_session_wipe_pending(&self, session: &str) -> bool {
        self.policy_rt.pending_wipe_gen(session).is_some()
    }

    fn read_checked<R>(
        &self,
        session: Option<&str>,
        f: impl FnOnce(&SqlTx<'_>) -> Result<R>,
    ) -> Result<R> {
        if self.policy_rt.mem_device_locked.load(Ordering::SeqCst) {
            return Err(ClientError::DeviceRevoked("device is locked pending revocation wipe".into()));
        }
        if self.policy_rt.mem_require_reverify.load(Ordering::SeqCst) {
            return Err(ClientError::ReverifyRequired(
                "local revocation state requires online re-verification".into(),
            ));
        }
        if let Some(s) = session
            && ((self.is_bound && self.is_session_mem_locked(s)) || self.is_session_wipe_pending(s))
        {
            return Err(ClientError::SessionLocked(s.to_owned()));
        }
        let now_ms = self.current_wall_ms();
        let enforce_grant = self.enforce_offline_grant;
        let enforce_revoked_and_locked = self.is_bound;
        let reader = self.reader.lock().map_err(|_| ClientError::Storage("reader poisoned".into()))?;
        reader.read(|t| {
            Ok(
                match check_access_in_tx(
                    t,
                    now_ms,
                    session,
                    enforce_grant,
                    enforce_revoked_and_locked,
                ) {
                    Ok(()) => f(t),
                    Err(e) => Err(e),
                },
            )
        })?
    }

    /// Reads a keyset page of blocks on the independent read-only connection.
    pub fn page(&self, session: &str, before: Option<u64>, limit: usize) -> Result<PageView> {
        let limit = limit.clamp(1, 500);
        if self.policy_rt.mem_device_locked.load(Ordering::SeqCst) {
            if self.is_bound {
                return Err(ClientError::DeviceRevoked("device is locked pending revocation wipe".into()));
            }
            return Ok(PageView { blocks: vec![], gaps: vec![], locked: true, has_more: false });
        }
        if self.policy_rt.mem_require_reverify.load(Ordering::SeqCst) {
            return Err(ClientError::ReverifyRequired(
                "local revocation state requires online re-verification".into(),
            ));
        }
        if self.is_session_mem_locked(session) {
            if self.is_bound {
                return Err(ClientError::SessionLocked(session.to_owned()));
            }
            return Ok(PageView { blocks: vec![], gaps: vec![], locked: true, has_more: false });
        }
        let now_ms = self.current_wall_ms();
        let enforce_grant = self.enforce_offline_grant;
        let enforce_revoked_and_locked = self.is_bound;
        let reader = self.reader.lock().map_err(|_| ClientError::Storage("reader poisoned".into()))?;
        let feed = Feed::session(session).to_string();
        let locked = reader.read(|t| {
            Ok(
                match check_access_in_tx(
                    t,
                    now_ms,
                    Some(session),
                    enforce_grant,
                    enforce_revoked_and_locked,
                ) {
                    Ok(()) => Ok(t.pos(&feed)?.is_some_and(|p| p.locked)),
                    Err(e) => Err(e),
                },
            )
        })??;
        if locked {
            return Ok(PageView { blocks: vec![], gaps: vec![], locked: true, has_more: false });
        }
        let page = reader.page(session, before, limit)?;
        let earliest = page.blocks.first().map(|b| b.ord);
        let (has_more, task_map) = reader.read(|t| {
            let cov = t.coverage(session)?;
            let earlier_gaps = match earliest {
                Some(lo) => cov.gaps().into_iter().any(|(a, _)| a < lo),
                None => !cov.gaps().is_empty(),
            };
            let more = if earlier_gaps {
                true
            } else {
                match earliest {
                    Some(lo) if lo > 1 => t.present_rank_before(session, lo)? > 0,
                    _ => false,
                }
            };
            let task_map = t.block_task_map(session)?;
            Ok((more, task_map))
        })?;
        let blocks = page
            .blocks
            .into_iter()
            .map(|r| {
                let mut v = BlockView::from(r);
                if let Some((tid, trev, cmd_id)) = task_map.get(&v.block_id) {
                    v.task_id = Some(tid.clone());
                    v.task_rev = *trev;
                    v.submit_command_id = Some(cmd_id.clone());
                }
                v
            })
            .collect();
        Ok(PageView {
            blocks,
            gaps: page.gaps.into_iter().map(|(start, end)| OrdRange { start, end }).collect(),
            locked: false,
            has_more,
        })
    }

    /// Pending local bubbles not yet replaced by their formal block (read-only).
    pub fn bubbles(&self, session: &str) -> Result<Vec<PendingBubble>> {
        let intents = self.read_checked(Some(session), |t| Ok(replica::pending_bubbles(t, session)?))?;
        Ok(intents.into_iter().map(PendingBubble::from).collect())
    }

    /// Current unsent draft text for `session` (read-only).
    pub fn draft(&self, session: &str) -> Result<Option<String>> {
        self.read_checked(Some(session), |t| Ok(t.draft(session)?))
    }

    /// Draft and version from one snapshot (read-only).
    pub fn draft_state(&self, session: &str) -> Result<DraftState> {
        self.read_checked(Some(session), |t| Ok(DraftState::read(t, session)?))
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
        if self.policy_rt.mem_device_locked.load(Ordering::SeqCst) {
            return Err(ClientError::DeviceRevoked("device is locked pending revocation wipe".into()));
        }
        if self.policy_rt.mem_require_reverify.load(Ordering::SeqCst) {
            return Err(ClientError::ReverifyRequired(
                "local revocation state requires online re-verification".into(),
            ));
        }
        if self.is_session_mem_locked(session) {
            return Err(ClientError::SessionLocked(session.to_owned()));
        }
        self.check_disk_space()?;
        let now_ms = self.current_wall_ms();
        let enforce_grant = self.enforce_offline_grant;
        let supersede = supersede.map(|id| command_id(id).map(str::to_owned)).transpose()?;
        let session = session.to_owned();
        let text = text.filter(|t| !t.is_empty()).map(str::to_owned);
        self.writer
            .run(move |db| {
                db.write::<_, ClientError>(|t| {
                    check_access_in_tx(t, now_ms, Some(&session), enforce_grant, true)?;
                    if let Some(old) = &supersede
                        && t.intent(old)?.is_some_and(|i| i.state != IntentState::Withdrawn)
                    {
                        return Ok(DraftSaved {
                            applied: false,
                            draft: DraftState::read(t, &session)?,
                            already_queued: true,
                        });
                    }
                    let was_new_session = !t.session_has_any_content(&session)?;
                    let applied = replica::save_draft(t, &session, text.as_deref(), expected)?;
                    if applied {
                        if text.is_some() && was_new_session {
                            record_verified_all_policy_for_new_session(t, &session)?;
                        }
                        if let Some(old) = &supersede {
                            t.set_superseded(old, &session)?;
                        }
                    }
                    Ok(DraftSaved { applied, draft: DraftState::read(t, &session)?, already_queued: false })
                })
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
        if self.policy_rt.mem_device_locked.load(Ordering::SeqCst) {
            return Err(ClientError::DeviceRevoked("device is locked pending revocation wipe".into()));
        }
        if self.policy_rt.mem_require_reverify.load(Ordering::SeqCst) {
            return Err(ClientError::ReverifyRequired(
                "local revocation state requires online re-verification".into(),
            ));
        }
        self.check_disk_space()?;
        let now_ms = self.current_wall_ms();
        let enforce_grant = self.enforce_offline_grant;
        let submit = submit_command_id.to_owned();
        let cancel_id = cancel_command_id.to_owned();
        let rt = Arc::clone(&self.policy_rt);
        self.writer
            .run(move |db| {
                db.write::<_, ClientError>(|t| {
                    let target_session = t.intent(&submit)?.map(|i| i.session);
                    if let Some(ref s) = target_session
                        && rt.is_session_mem_locked(s)
                    {
                        return Err(ClientError::SessionLocked(s.clone()));
                    }
                    check_access_in_tx(t, now_ms, target_session.as_deref(), enforce_grant, true)?;
                    replica::cancel_submission(t, &submit, &cancel_id)
                        .map(CancelOutcome::from)
                        .map_err(ClientError::from)
                })
            })
            .ok_or(ClientError::Closed)?
    }

    /// Queues a formal `Cancel` command for any confirmed task by `(task_id, expected_rev)`,
    /// even when the task was created by another device (no local `Submit` intent required).
    pub fn cancel_task(
        &self,
        task_id: &str,
        expected_rev: u64,
        cancel_command_id: &str,
    ) -> Result<CancelOutcome> {
        if self.policy_rt.mem_device_locked.load(Ordering::SeqCst) {
            return Err(ClientError::DeviceRevoked("device is locked pending revocation wipe".into()));
        }
        if self.policy_rt.mem_require_reverify.load(Ordering::SeqCst) {
            return Err(ClientError::ReverifyRequired(
                "local revocation state requires online re-verification".into(),
            ));
        }
        self.check_disk_space()?;
        let now_ms = self.current_wall_ms();
        let enforce_grant = self.enforce_offline_grant;
        let task = task_id.to_owned();
        let cancel_id = command_id(cancel_command_id)?.to_owned();
        if task.is_empty() {
            return Err(ClientError::Invalid("empty task id".into()));
        }
        let rt = Arc::clone(&self.policy_rt);
        self.writer
            .run(move |db| {
                db.write::<_, ClientError>(|t| {
                    let session = t.task_session(&task)?.unwrap_or_default();
                    let sess_opt = (!session.is_empty()).then_some(session.as_str());
                    if let Some(s) = sess_opt
                        && rt.is_session_mem_locked(s)
                    {
                        return Err(ClientError::SessionLocked(s.to_owned()));
                    }
                    check_access_in_tx(t, now_ms, sess_opt, enforce_grant, true)?;
                    replica::cancel_task(t, &session, &task, expected_rev, &cancel_id)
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
        if self.policy_rt.mem_device_locked.load(Ordering::SeqCst) {
            return Err(ClientError::DeviceRevoked("device is locked pending revocation wipe".into()));
        }
        if self.policy_rt.mem_require_reverify.load(Ordering::SeqCst) {
            return Err(ClientError::ReverifyRequired(
                "local revocation state requires online re-verification".into(),
            ));
        }
        if self.is_session_mem_locked(session) {
            return Err(ClientError::SessionLocked(session.to_owned()));
        }
        self.check_disk_space()?;
        let now_ms = self.current_wall_ms();
        let enforce_grant = self.enforce_offline_grant;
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
                    check_access_in_tx(t, now_ms, Some(&session), enforce_grant, true)?;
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
                    let was_new_session = !t.session_has_any_content(&session)?;
                    let intent = replica::save_intent_from_draft(t, &id, &session, kind, draft_version)?;
                    if was_new_session {
                        record_verified_all_policy_for_new_session(t, &session)?;
                    }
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
        self.check_disk_space()?;
        let next = self
            .writer
            .run(move |db| {
                db.write::<_, ClientError>(|t| {
                    let mut tracker = TrackingTx::new(t);
                    let core_next = replica::receive(&mut tracker, &body)?;
                    let client_next = tracker.finish(core_next, viewport_first_ord)?;
                    match &client_next {
                        ClientNext::DeviceRevoked => {
                            t.set_device_state(DeviceState {
                                device_revoked: true,
                                pending_scrub: true,
                            })?;
                            t.clear_offline_grant()?;
                            t.clear_cached_approvals(None)?;
                            t.clear_cached_objects(None)?;
                        }
                        ClientNext::Locked { feed } => {
                            if let Ok(Feed::Session(s)) = feed.parse() {
                                t.clear_cached_approvals(Some(&s))?;
                                t.clear_cached_objects(Some(&s))?;
                            }
                            let mut ds = t.device_state()?;
                            ds.pending_scrub = true;
                            t.set_device_state(ds)?;
                        }
                        _ => {}
                    }
                    Ok(client_next)
                })
            })
            .ok_or(ClientError::Closed)??;
        if matches!(next, ClientNext::DeviceRevoked | ClientNext::Locked { .. }) {
            let _ = self.retry_pending_scrub();
        }
        Ok(next)
    }

    /// Produces the ordered list of frames to send to Home. The `active_session`
    /// feed is always prioritized first; safe to call repeatedly.
    /// Never emits intents or subscriptions for locked / pending-wipe sessions, and refuses
    /// outgoing commands while recoverable `ReverifyRequired` is active.
    pub fn outgoing(
        &self,
        active_session: Option<&str>,
        feeds: &[String],
        tail: u32,
        page_size: u32,
        max_commands: usize,
    ) -> Result<Vec<Vec<u8>>> {
        if self.policy_rt.mem_device_locked.load(Ordering::SeqCst) {
            return Err(ClientError::DeviceRevoked("device is locked pending revocation wipe".into()));
        }
        if self.policy_rt.mem_require_reverify.load(Ordering::SeqCst) {
            return Err(ClientError::ReverifyRequired(
                "local revocation state requires online re-verification".into(),
            ));
        }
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
        let rt = Arc::clone(&self.policy_rt);
        let bodies = self
            .writer
            .run(move |db| {
                db.write::<_, ClientError>(|t| {
                    let mut blocked: BTreeSet<String> = rt
                        .mem_locked_sessions
                        .read()
                        .map(|s| s.clone())
                        .unwrap_or_default();
                    for sess in rt.all_pending_wipe_sessions().into_keys() {
                        blocked.insert(sess);
                    }
                    for (sess, _) in t.list_pending_wipe_sessions()? {
                        blocked.insert(sess);
                    }
                    for (feed_name, pos) in t.positions()? {
                        if pos.locked
                            && let Ok(Feed::Session(s)) = feed_name.parse::<Feed>()
                        {
                            blocked.insert(s);
                        }
                    }
                    let filtered_feeds: Vec<Feed> = ordered
                        .into_iter()
                        .filter(|f| match f {
                            Feed::Session(s) => !blocked.contains(s),
                            _ => true,
                        })
                        .collect();
                    let mut filtered_tx = FilteredOutgoingTx { inner: t, blocked };
                    let mut all =
                        replica::sync_requests(&mut filtered_tx, &filtered_feeds, tail, page_size)?;
                    all.extend(replica::outgoing(&mut filtered_tx, max_commands)?);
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

    /// Approvals are strictly online-only and are NEVER queued into the local outbox.
    /// Offline callers always receive [`ClientError::OnlineOnly`].
    pub fn decide_approval_online_only(
        &self,
        _approval_id: &str,
        _action_id: &str,
        _params_digest_hex: &str,
        _policy_generation: u64,
        _approve: bool,
    ) -> Result<()> {
        Err(ClientError::OnlineOnly)
    }

    /// Immediately locks the revoked session (or all feeds when `session_opt` is `None`),
    /// erases unauthorized cached text/drafts/intents/approvals/objects in one transaction,
    /// and truncates the WAL via [`Self::scrub`]. Returns `true` when both wipe and WAL scrub
    /// completed cleanly; if a concurrent reader blocked WAL truncation, `pending_scrub` is
    /// persisted and retried automatically on subsequent operations or reopen.
    pub fn apply_revocation_wipe(&self, session_opt: Option<&str>) -> Result<bool> {
        let res = self.apply_revocation_wipe_detailed(session_opt)?;
        Ok(res.wiped && res.wal_scrubbed)
    }

    /// Detailed variant of [`Self::apply_revocation_wipe`] distinguishing logical wipe from
    /// physical WAL truncation and persisting `pending_scrub` when WAL truncation is blocked.
    /// Even if SQLite write fails (e.g. `DiskFull`), both single-session and full-device wipes
    /// are immediately locked in memory AND persisted in the pre-allocated 8 KiB sidecar slot
    /// so an abrupt crash + offline reopen remains fail-closed and completes cleanup (R5 P0-1).
    pub fn apply_revocation_wipe_detailed(
        &self,
        session_opt: Option<&str>,
    ) -> Result<RevocationWipeResult> {
        match session_opt {
            Some(s) => self.mark_session_locked_in_memory(s),
            None => self.mark_device_revoked_in_slot(),
        }
        self.check_disk_space()?;
        let session = session_opt.map(str::to_owned);
        let session_for_clear = session.clone();
        self.writer
            .run(move |db| {
                db.write::<_, ClientError>(|t| {
                    match &session {
                        Some(s) => {
                            let feed = Feed::session(s).to_string();
                            replica::revoke_feed(t, &feed)?;
                            t.clear_cached_approvals(Some(s))?;
                            t.clear_cached_objects(Some(s))?;
                            let prev = t.session_policy(s)?.unwrap_or_default();
                            t.put_session_policy(
                                s,
                                SessionPolicyRow {
                                    applied_gen: prev.applied_gen,
                                    completed_gen: prev.completed_gen.max(prev.applied_gen),
                                    pending_wipe_before_gen: 0,
                                    locked: true,
                                },
                            )?;
                            let mut ds = t.device_state()?;
                            ds.pending_scrub = true;
                            t.set_device_state(ds)?;
                        }
                        None => {
                            t.set_device_state(DeviceState {
                                device_revoked: true,
                                pending_scrub: true,
                            })?;
                            t.clear_offline_grant()?;
                            replica::revoke_all(t)?;
                            t.clear_cached_approvals(None)?;
                            t.clear_cached_objects(None)?;
                            t.clear_all_session_policies()?;
                        }
                    }
                    Ok(())
                })
            })
            .ok_or(ClientError::Closed)??;
        let wal_scrubbed = self.retry_pending_scrub()?;
        match session_for_clear {
            Some(s) => {
                self.policy_rt.clear_pending_after_revoke_commit(&s);
            }
            None => {
                if let Ok(mut pending) = self.policy_rt.pending_wipes_all.lock() {
                    pending.clear();
                }
                if let Ok(mut locked) = self.policy_rt.mem_locked_sessions.write() {
                    locked.clear();
                }
                if let Ok(mut slot) = self.policy_rt.slot.lock() {
                    slot.authoritative_device_revoked = false;
                    slot.require_online_reverify = false;
                    slot.pending_wipe_overflow = false;
                    slot.compact_pending_sessions.clear();
                    self.policy_rt.persist_slot_locked(&mut slot);
                }
                self.policy_rt
                    .mem_device_locked
                    .store(false, Ordering::SeqCst);
            }
        }
        Ok(RevocationWipeResult {
            wiped: true,
            wal_scrubbed,
            pending_scrub: !wal_scrubbed,
        })
    }

    /// Retries WAL truncation if `pending_scrub` is set, clearing the flag once `scrub()` succeeds.
    pub fn retry_pending_scrub(&self) -> Result<bool> {
        let needs_scrub = {
            let reader = self.reader.lock().map_err(|_| ClientError::Storage("reader poisoned".into()))?;
            reader.read(|t| Ok(t.device_state()?.pending_scrub))?
        };
        if !needs_scrub {
            return Ok(true);
        }
        let scrubbed = self.scrub()?;
        if scrubbed {
            let _ = self.writer.run(|db| {
                db.write::<_, ClientError>(|t| {
                    let mut ds = t.device_state()?;
                    ds.pending_scrub = false;
                    t.set_device_state(ds)?;
                    Ok(())
                })
            });
        }
        Ok(scrubbed)
    }

    /// Persists an offline authorisation grant expiry and policy generation.
    pub fn save_offline_grant(&self, expires_at_ms: u64, policy_generation: u64) -> Result<()> {
        self.check_disk_space()?;
        self.writer
            .run(move |db| {
                db.write::<_, ClientError>(|t| {
                    if t.device_state()?.device_revoked {
                        return Err(ClientError::DeviceRevoked("device is revoked".into()));
                    }
                    t.set_offline_grant(OfflineGrant { expires_at_ms, policy_generation })?;
                    Ok(())
                })
            })
            .ok_or(ClientError::Closed)?
    }

    /// Checks whether the persisted offline authorisation grant is valid at `now_ms`.
    pub fn check_offline_grant(&self, now_ms: u64) -> Result<OfflineGrantStatus> {
        let reader = self.reader.lock().map_err(|_| ClientError::Storage("reader poisoned".into()))?;
        reader.read(|t| {
            if t.device_state()?.device_revoked {
                return Ok(OfflineGrantStatus::Revoked);
            }
            match t.offline_grant()? {
                None => Ok(OfflineGrantStatus::Missing),
                Some(g) if now_ms >= g.expires_at_ms => Ok(OfflineGrantStatus::Expired {
                    expires_at_ms: g.expires_at_ms,
                    policy_generation: g.policy_generation,
                }),
                Some(g) => Ok(OfflineGrantStatus::Valid {
                    expires_at_ms: g.expires_at_ms,
                    policy_generation: g.policy_generation,
                }),
            }
        })
        .map_err(ClientError::from)
    }

    /// Returns whether device-level revocation has been durably recorded.
    pub fn is_device_revoked(&self) -> Result<bool> {
        let reader = self.reader.lock().map_err(|_| ClientError::Storage("reader poisoned".into()))?;
        Ok(reader.read(|t| Ok(t.device_state()?.device_revoked))?)
    }

    /// Returns durable device revocation / pending-scrub flags.
    pub fn device_state(&self) -> Result<DeviceState> {
        let reader = self.reader.lock().map_err(|_| ClientError::Storage("reader poisoned".into()))?;
        Ok(reader.read(|t| t.device_state())?)
    }

    /// Lists all distinct sessions present anywhere in this replica (feeds, drafts, intents,
    /// blocks, coverage, approval caches, object caches) for full offline narrowing reconciliation.
    pub fn local_sessions(&self) -> Result<BTreeSet<String>> {
        let reader = self.reader.lock().map_err(|_| ClientError::Storage("reader poisoned".into()))?;
        Ok(reader.read(|t| t.all_local_sessions())?)
    }

    /// Unlocks a previously revoked session feed once Home re-authorizes access and resets
    /// its subscription state so the next sync fetches a fresh baseline snapshot.
    /// If the session still had an uncommitted revocation wipe pending, wipes old drafts/intents/blocks
    /// FIRST inside the same SQLite transaction before unlocking.
    pub fn unlock_session(&self, session: &str) -> Result<bool> {
        self.check_disk_space()?;
        let sess = session.to_owned();
        let rt = Arc::clone(&self.policy_rt);
        let (was_locked, did_wipe) = self
            .writer
            .run(move |db| {
                let pending_opt = rt.pending_wipe_gen(&sess);
                let was_mem_locked = rt.is_session_mem_locked(&sess);
                let (was_db_locked, did_wipe) = db.write::<_, ClientError>(|t| {
                    if t.device_state()?.device_revoked {
                        return Err(ClientError::DeviceRevoked("device is revoked".into()));
                    }
                    let feed = Feed::session(&sess).to_string();
                    let row = t.session_policy(&sess)?.unwrap_or_default();
                    let needs_wipe = row.pending_wipe_before_gen > 0 || pending_opt.is_some();
                    if needs_wipe {
                        replica::revoke_feed(t, &feed)?;
                        t.clear_cached_approvals(Some(&sess))?;
                        t.clear_cached_objects(Some(&sess))?;
                        let mut ds = t.device_state()?;
                        ds.pending_scrub = true;
                        t.set_device_state(ds)?;
                    }
                    let was_locked =
                        row.locked || t.pos(&feed)?.is_some_and(|p| p.locked) || needs_wipe;
                    if was_locked {
                        replica::unlock_feed(t, &feed)?;
                        replica::begin_subscription(t, &feed)?;
                    }
                    t.put_session_policy(
                        &sess,
                        SessionPolicyRow {
                            applied_gen: row.applied_gen.max(pending_opt.unwrap_or(0)),
                            completed_gen: row.completed_gen.max(row.applied_gen),
                            pending_wipe_before_gen: 0,
                            locked: false,
                        },
                    )?;
                    Ok((was_locked, needs_wipe))
                })?;
                rt.clear_session_after_authorize_commit(&sess);
                Ok::<_, ClientError>((was_db_locked || was_mem_locked, did_wipe))
            })
            .ok_or(ClientError::Closed)??;
        if did_wipe {
            let _ = self.retry_pending_scrub();
        }
        Ok(was_locked)
    }

    /// Persists a staging directory or file path whose deletion failed so it will be retried
    /// automatically on subsequent operations and reopen.
    pub fn record_pending_staging_cleanup(&self, path: &Path) -> Result<()> {
        let path_str = path.display().to_string();
        self.writer
            .run(move |db| {
                db.write::<_, ClientError>(|t| {
                    t.add_pending_staging_cleanup(&path_str)?;
                    Ok(())
                })
            })
            .ok_or(ClientError::Closed)?
    }

    /// Retries deletion of all persisted staging paths that previously failed cleanup.
    /// Returns `true` when every pending path has been removed cleanly.
    pub fn retry_pending_staging_cleanups(&self) -> Result<bool> {
        let pending = {
            let reader = self.reader.lock().map_err(|_| ClientError::Storage("reader poisoned".into()))?;
            reader.read(|t| t.list_pending_staging_cleanups())?
        };
        if pending.is_empty() {
            return Ok(true);
        }
        let mut all_clean = true;
        let mut cleared = Vec::new();
        for p in pending {
            let path = Path::new(&p);
            if !path.exists() {
                cleared.push(p);
                continue;
            }
            let res = if path.is_dir() {
                std::fs::remove_dir_all(path)
            } else {
                std::fs::remove_file(path)
            };
            if res.is_ok() || !path.exists() {
                cleared.push(p);
            } else {
                all_clean = false;
            }
        }
        if !cleared.is_empty() {
            let _ = self.writer.run(move |db| {
                db.write::<_, ClientError>(|t| {
                    for p in cleared {
                        t.remove_pending_staging_cleanup(&p)?;
                    }
                    Ok(())
                })
            });
        }
        Ok(all_clean)
    }

    /// Lists formal task projections for `session` (so callers can follow up or cancel
    /// accepted tasks even after local pending bubbles merge into formal blocks).
    pub fn list_session_tasks(&self, session: &str) -> Result<Vec<TaskView>> {
        let feed = Feed::session(session).to_string();
        self.read_checked(Some(session), |t| {
            if t.pos(&feed)?.is_some_and(|p| p.locked) {
                return Ok(vec![]);
            }
            Ok(t.list_session_tasks(session)?)
        })
    }

    /// Total rows with session content across ALL sessions (zero after device revocation wipe).
    pub fn residue_all(&self) -> Result<usize> {
        let reader = self.reader.lock().map_err(|_| ClientError::Storage("reader poisoned".into()))?;
        Ok(reader.residue_all()?)
    }

    /// Lists locally projected approval records (read-only).
    pub fn list_approvals(&self) -> Result<Vec<ApprovalView>> {
        self.read_checked(None, |t| Ok(t.list_cached_approvals()?))
    }

    /// Fetches one locally projected approval record (read-only).
    pub fn get_approval(&self, approval_id: &str) -> Result<Option<ApprovalView>> {
        self.read_checked(None, |t| Ok(t.get_cached_approval(approval_id)?))
    }

    /// Upserts locally projected approval records using each record's authoritative session.
    pub fn upsert_approvals(&self, fallback_session: &str, approvals: &[CachedApproval]) -> Result<()> {
        self.check_disk_space()?;
        let session = fallback_session.to_owned();
        let list = approvals.to_vec();
        self.writer
            .run(move |db| {
                db.write::<_, ClientError>(|t| {
                    if t.device_state()?.device_revoked {
                        return Err(ClientError::DeviceRevoked("device is revoked".into()));
                    }
                    for a in &list {
                        t.put_cached_approval(&session, a)?;
                    }
                    Ok(())
                })
            })
            .ok_or(ClientError::Closed)?
    }

    /// Replaces the entire local approval projection atomically for `policy_generation`,
    /// binding each approval to its authoritative `session` and removing stale approvals
    /// from narrowed sessions or older policy generations.
    pub fn replace_approvals(
        &self,
        fallback_session: &str,
        policy_generation: u64,
        approvals: &[CachedApproval],
    ) -> Result<()> {
        self.check_disk_space()?;
        let session = fallback_session.to_owned();
        let list = approvals.to_vec();
        self.writer
            .run(move |db| {
                db.write::<_, ClientError>(|t| {
                    if t.device_state()?.device_revoked {
                        return Err(ClientError::DeviceRevoked("device is revoked".into()));
                    }
                    t.replace_cached_approvals(&session, policy_generation, &list)?;
                    Ok(())
                })
            })
            .ok_or(ClientError::Closed)?
    }

    /// Reads a cached object diff strictly scoped to `(object_sha256, session)` and current
    /// feed generation. Returns [`ClientError::DeviceRevoked`] / [`ClientError::OfflineGrantExpired`]
    /// / [`ClientError::SessionLocked`] when revoked/expired/locked, [`ClientError::NotCachedOffline`]
    /// when absent or stale, and re-verifies SHA-256 on read.
    pub fn get_cached_object_diff(&self, object_sha256: &str, session: &str) -> Result<String> {
        if self.policy_rt.mem_device_locked.load(Ordering::SeqCst) {
            return Err(ClientError::DeviceRevoked("device is locked pending revocation wipe".into()));
        }
        if self.policy_rt.mem_require_reverify.load(Ordering::SeqCst) {
            return Err(ClientError::ReverifyRequired(
                "local revocation state requires online re-verification".into(),
            ));
        }
        if self.is_session_mem_locked(session) {
            return Err(ClientError::SessionLocked(session.to_owned()));
        }
        let feed = Feed::session(session).to_string();
        let now_ms = self.current_wall_ms();
        let enforce_grant = self.enforce_offline_grant;
        let reader = self.reader.lock().map_err(|_| ClientError::Storage("reader poisoned".into()))?;
        let (pos, obj) = reader.read(|t| {
            Ok(match check_access_in_tx(t, now_ms, Some(session), enforce_grant, true) {
                Ok(()) => {
                    let pos = t.pos(&feed)?;
                    let obj = t.get_cached_object(object_sha256, session)?;
                    Ok((pos, obj))
                }
                Err(e) => Err(e),
            })
        })??;
        let Some(obj) = obj else {
            return Err(ClientError::NotCachedOffline);
        };
        if obj.generation == 0 {
            return Err(ClientError::NotCachedOffline);
        }
        if let Some(p) = pos
            && p.generation > 0
            && obj.generation < p.generation
        {
            return Err(ClientError::NotCachedOffline);
        }
        if hex(&sha256(obj.body.as_bytes())) != object_sha256 {
            return Err(ClientError::Corrupt(format!(
                "cached object {object_sha256} failed sha256 verification"
            )));
        }
        Ok(obj.body)
    }

    /// Verifies and caches a fetched object diff locally using the session's current generation (>= 1).
    pub fn put_cached_object_diff(&self, object_sha256: &str, session: &str, body: &str) -> Result<()> {
        let gen_hint = {
            let reader = self.reader.lock().map_err(|_| ClientError::Storage("reader poisoned".into()))?;
            let feed = Feed::session(session).to_string();
            reader.read(|t| Ok(t.pos(&feed)?.map(|p| p.generation).unwrap_or(1).max(1)))?
        };
        self.put_cached_object_diff_with_gen(object_sha256, session, gen_hint, body)
    }

    /// Verifies and caches a fetched object diff locally with an explicit, authoritative
    /// `generation > 0`. Rejects `generation == 0` or stale generations `< feed.generation`
    /// so unknown-generation staging files can NEVER be promoted into the current generation.
    pub fn put_cached_object_diff_with_gen(
        &self,
        object_sha256: &str,
        session: &str,
        generation: u64,
        body: &str,
    ) -> Result<()> {
        self.check_disk_space()?;
        if generation == 0 {
            return Err(ClientError::Invalid(
                "object cache refuses unknown/zero session generation".into(),
            ));
        }
        if hex(&sha256(body.as_bytes())) != object_sha256 {
            return Err(ClientError::Invalid(format!(
                "object content does not match expected sha256 {object_sha256}"
            )));
        }
        let sha = object_sha256.to_owned();
        let session = session.to_owned();
        let text = body.to_owned();
        self.writer
            .run(move |db| {
                db.write::<_, ClientError>(|t| {
                    if t.device_state()?.device_revoked {
                        return Err(ClientError::DeviceRevoked("device is revoked".into()));
                    }
                    let feed = Feed::session(&session).to_string();
                    let pos = t.pos(&feed)?;
                    if pos.as_ref().is_some_and(|p| p.locked) {
                        return Err(ClientError::SessionLocked(session.clone()));
                    }
                    if let Some(p) = pos
                        && p.generation > 0
                        && generation < p.generation
                    {
                        return Err(ClientError::Invalid(format!(
                            "refusing stale object generation {generation} < current feed generation {}",
                            p.generation
                        )));
                    }
                    t.put_cached_object(&sha, &session, generation, &text)?;
                    Ok(())
                })
            })
            .ok_or(ClientError::Closed)?
    }

    /// Total number of unsent/open intents in the local outbox across all sessions.
    pub fn pending_outbox_count(&self) -> Result<u64> {
        let reader = self.reader.lock().map_err(|_| ClientError::Storage("reader poisoned".into()))?;
        let open = reader.read(|t| t.intents(&IntentState::OPEN))?;
        Ok(open.len() as u64)
    }

    /// Paired Home identity `(home_id, epoch)` currently stored in this replica.
    pub fn home_identity(&self) -> Result<Option<(String, u64)>> {
        let reader = self.reader.lock().map_err(|_| ClientError::Storage("reader poisoned".into()))?;
        Ok(reader.read(|t| t.home())?)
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

fn apply_one_session_policy_in_writer(
    db: &mut ReplicaDb,
    rt: &PolicyRuntime,
    session: &str,
    incoming_gen: u64,
    action: SessionPolicyAction,
    authoritative_revoked_gen: u64,
) -> Result<(SessionPolicyOutcome, bool)> {
    let feed = Feed::session(session).to_string();
    let (device_revoked, row_opt, feed_locked) = db.read(|t| {
        let dr = t.device_state()?.device_revoked;
        let row = t.session_policy(session)?;
        let fl = t.pos(&feed)?.is_some_and(|p| p.locked);
        Ok((dr, row, fl))
    })?;
    if device_revoked || rt.mem_device_locked.load(Ordering::SeqCst) {
        return Err(ClientError::DeviceRevoked("device is revoked".into()));
    }
    let row = row_opt.unwrap_or_default();
    let pending_opt = rt.pending_wipe_gen(session);
    let has_pending = row.pending_wipe_before_gen > 0 || pending_opt.is_some();
    let effective_pending_gen = row.pending_wipe_before_gen.max(pending_opt.unwrap_or(0));
    let effective_applied = row.applied_gen.max(effective_pending_gen);
    let is_mem_locked = rt.is_session_mem_locked(session);

    match action {
        SessionPolicyAction::Revoke => {
            if incoming_gen < effective_applied {
                return Ok((SessionPolicyOutcome::StaleIgnored, false));
            }
            if incoming_gen > 0
                && incoming_gen <= row.completed_gen
                && !row.locked
                && !has_pending
            {
                return Ok((SessionPolicyOutcome::StaleIgnored, false));
            }
            // Immediately lock in memory & O(1) sidecar slot BEFORE touching SQLite so even
            // under DiskFull the session is fail-closed and survives crash + offline reopen.
            rt.record_pending_revokes(&[(session.to_owned(), incoming_gen)]);
            rt.check_disk_space()?;
            db.write::<_, ClientError>(|t| {
                if t.device_state()?.device_revoked {
                    return Err(ClientError::DeviceRevoked("device is revoked".into()));
                }
                replica::revoke_feed(t, &feed)?;
                t.clear_cached_approvals(Some(session))?;
                t.clear_cached_objects(Some(session))?;
                let mut ds = t.device_state()?;
                ds.pending_scrub = true;
                t.set_device_state(ds)?;
                t.put_session_policy(
                    session,
                    SessionPolicyRow {
                        applied_gen: effective_applied.max(incoming_gen),
                        completed_gen: row.completed_gen.max(incoming_gen),
                        pending_wipe_before_gen: 0,
                        locked: true,
                    },
                )?;
                Ok(())
            })?;
            rt.clear_pending_after_revoke_commit(session);
            Ok((SessionPolicyOutcome::Revoked, true))
        }
        SessionPolicyAction::Authorize => {
            if incoming_gen < effective_applied {
                return Ok((SessionPolicyOutcome::StaleIgnored, false));
            }
            if incoming_gen > 0
                && incoming_gen == effective_applied
                && (row.locked || has_pending || is_mem_locked || feed_locked)
                && incoming_gen <= row.completed_gen.max(effective_pending_gen)
            {
                return Ok((SessionPolicyOutcome::StaleIgnored, false));
            }
            // R7 P0-1 & P0-2: Rely strictly on Home's authoritative `session_revoked_gens`
            // (and any local uncommitted pending wipe) — NEVER blindly wipe untouched sessions!
            // If Home recorded a revocation for `session` strictly after `row.completed_gen`
            // (even across sidecar overflow or dual sidecar+SQLite failure + crash + re-auth!),
            // wipe old drafts/outbox intents/blocks FIRST inside the same tx before unlocking!
            let revoked_after_local_commit = authoritative_revoked_gen > row.completed_gen;
            let needs_wipe = has_pending || revoked_after_local_commit;
            let was_locked = row.locked || feed_locked || is_mem_locked || needs_wipe;
            let needs_tx = was_locked
                || needs_wipe
                || row.completed_gen < incoming_gen
                || row.applied_gen < incoming_gen
                || row_opt.is_none();
            if !needs_tx {
                return Ok((
                    SessionPolicyOutcome::Authorized {
                        was_locked: false,
                        wiped_stale_before_unlock: false,
                    },
                    false,
                ));
            }
            // P1-1: If DiskFull hits here, we return Err WITHOUT advancing `completed_gen` or
            // `applied_gen`, so retrying the exact SAME `incoming_gen` after space recovers
            // will unlock idempotently!
            rt.check_disk_space()?;
            db.write::<_, ClientError>(|t| {
                if t.device_state()?.device_revoked {
                    return Err(ClientError::DeviceRevoked("device is revoked".into()));
                }
                if needs_wipe {
                    // Atomically wipe ALL old drafts, old outbox intents, old blocks, approvals,
                    // and objects from the revoked generation BEFORE unlocking!
                    replica::revoke_feed(t, &feed)?;
                    t.clear_cached_approvals(Some(session))?;
                    t.clear_cached_objects(Some(session))?;
                    let mut ds = t.device_state()?;
                    ds.pending_scrub = true;
                    t.set_device_state(ds)?;
                }
                if was_locked {
                    replica::unlock_feed(t, &feed)?;
                    replica::begin_subscription(t, &feed)?;
                }
                t.put_session_policy(
                    session,
                    SessionPolicyRow {
                        applied_gen: effective_applied.max(incoming_gen),
                        completed_gen: row.completed_gen.max(incoming_gen),
                        pending_wipe_before_gen: 0,
                        locked: false,
                    },
                )?;
                Ok(())
            })?;
            rt.clear_session_after_authorize_commit(session);
            Ok((
                SessionPolicyOutcome::Authorized {
                    was_locked,
                    wiped_stale_before_unlock: needs_wipe,
                },
                needs_wipe,
            ))
        }
    }
}

/// Wraps `SqlTx` inside [`WovraClient::outgoing`] so locked or pending-wipe sessions can NEVER
/// have their stale outbox intents marked `Sent` or emitted over the wire before old-gen wipe commits.
struct FilteredOutgoingTx<'a, 'b> {
    inner: &'a mut SqlTx<'b>,
    blocked: BTreeSet<String>,
}

impl ReplicaTx for FilteredOutgoingTx<'_, '_> {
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
        self.inner.put_block(row)
    }
    fn coverage(&self, session: &str) -> wovra_store::Result<Coverage> {
        self.inner.coverage(session)
    }
    fn set_coverage(&mut self, session: &str, c: &Coverage) -> wovra_store::Result<()> {
        self.inner.set_coverage(session, c)
    }
    fn put_item(&mut self, feed: &str, key: &str, event: &v1::Event) -> wovra_store::Result<()> {
        self.inner.put_item(feed, key, event)
    }
    fn stash(&mut self, event: &v1::Event) -> wovra_store::Result<()> {
        self.inner.stash(event)
    }
    fn take_stashed(&mut self, feed: &str, seq: u64) -> wovra_store::Result<Option<v1::Event>> {
        self.inner.take_stashed(feed, seq)
    }
    fn prune_stash(&mut self, feed: &str, generation: u64, applied: u64) -> wovra_store::Result<()> {
        self.inner.prune_stash(feed, generation, applied)
    }
    fn clear_projection(&mut self, feed: &str) -> wovra_store::Result<()> {
        self.inner.clear_projection(feed)
    }
    fn draft(&self, session: &str) -> wovra_store::Result<Option<String>> {
        self.inner.draft(session)
    }
    fn draft_sessions(&self) -> wovra_store::Result<Vec<String>> {
        self.inner.draft_sessions()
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
        let all = self.inner.intents(states)?;
        Ok(all
            .into_iter()
            .filter(|i| i.session.is_empty() || !self.blocked.contains(&i.session))
            .collect())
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

/// Registers `session_policy_state(session, completed_gen = verified_all_auth_gen, locked = false)`
/// atomically inside the write transaction that creates a brand-new offline session under a
/// verified `All`-mode directory authorization (R8 P0-2). Never overwrites any existing policy row!
fn record_verified_all_policy_for_new_session(t: &mut SqlTx<'_>, session: &str) -> Result<()> {
    if session.is_empty() || t.session_policy(session)?.is_some() {
        return Ok(());
    }
    let (verified_all, _) = t.policy_meta()?;
    if verified_all == 0 {
        return Ok(());
    }
    t.put_session_policy(
        session,
        SessionPolicyRow {
            applied_gen: verified_all,
            completed_gen: verified_all,
            pending_wipe_before_gen: 0,
            locked: false,
        },
    )?;
    Ok(())
}

fn check_access_in_tx(
    t: &SqlTx<'_>,
    now_ms: u64,
    session: Option<&str>,
    enforce_offline_grant: bool,
    enforce_revoked_and_locked: bool,
) -> Result<()> {
    if enforce_revoked_and_locked && t.device_state()?.device_revoked {
        return Err(ClientError::DeviceRevoked("device has been revoked".into()));
    }
    if enforce_offline_grant
        && let Some(grant) = t.offline_grant()?
        && now_ms >= grant.expires_at_ms
    {
        return Err(ClientError::OfflineGrantExpired {
            expires_at_ms: grant.expires_at_ms,
            policy_generation: grant.policy_generation,
        });
    }
    if enforce_revoked_and_locked
        && let Some(s) = session
        && (t.pos(&Feed::session(s).to_string())?.is_some_and(|p| p.locked)
            || t.session_policy(s)?.is_some_and(|r| r.locked || r.pending_wipe_before_gen > 0))
    {
        return Err(ClientError::SessionLocked(s.to_owned()));
    }
    Ok(())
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
    fn draft_sessions(&self) -> wovra_store::Result<Vec<String>> {
        self.inner.draft_sessions()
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
