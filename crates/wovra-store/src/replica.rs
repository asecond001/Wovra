use crate::{
    Durability, Fault, Result, StoreError, connect, open_readonly, schema_version, serve::WindowSummary,
};
use rusqlite::{Connection, OptionalExtension, Row, Transaction, TransactionBehavior, params};
use std::{
    collections::BTreeSet,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use wovra_core::{
    digest::WindowDigest,
    replica::{BlockRow, Coverage, FeedPos, Intent, IntentState, ReplicaTx},
};
use wovra_protocol::{Feed, decode_event, encode_event, item_bytes, v1};

const SCHEMA: &str = "
CREATE TABLE home (id INTEGER PRIMARY KEY CHECK (id = 1), home_id TEXT NOT NULL, epoch INTEGER NOT NULL);
CREATE TABLE feed (name TEXT PRIMARY KEY, generation INTEGER NOT NULL, seq INTEGER NOT NULL,
                   subscription INTEGER NOT NULL, ready INTEGER NOT NULL, locked INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE block (id INTEGER PRIMARY KEY, session TEXT NOT NULL, ord INTEGER NOT NULL,
                    block_id TEXT NOT NULL, rev INTEGER NOT NULL, text TEXT NOT NULL,
                    sealed INTEGER NOT NULL, deleted INTEGER NOT NULL, author INTEGER NOT NULL,
                    present INTEGER NOT NULL);
CREATE UNIQUE INDEX block_ord ON block (session, ord);
CREATE INDEX block_name ON block (session, block_id);
CREATE TABLE coverage (session TEXT PRIMARY KEY, body TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE item (feed TEXT NOT NULL, key TEXT NOT NULL, seq INTEGER NOT NULL, body BLOB NOT NULL,
                   PRIMARY KEY (feed, key)) WITHOUT ROWID;
CREATE TABLE stash (feed TEXT NOT NULL, seq INTEGER NOT NULL, generation INTEGER NOT NULL, body BLOB NOT NULL,
                    PRIMARY KEY (feed, seq)) WITHOUT ROWID;
CREATE TABLE draft (session TEXT PRIMARY KEY, text TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE intent (ord INTEGER PRIMARY KEY AUTOINCREMENT, command_id TEXT NOT NULL UNIQUE,
                     task TEXT NOT NULL, state INTEGER NOT NULL, body TEXT NOT NULL);
CREATE INDEX intent_state ON intent (state, ord);
CREATE INDEX intent_task ON intent (task, ord);
";

/// Added in version 2: whose data this is, and how often each draft was changed.
const SCHEMA_2: &str = "
CREATE TABLE owner (id INTEGER PRIMARY KEY CHECK (id = 1), account_id TEXT NOT NULL, workspace_id TEXT NOT NULL);
CREATE TABLE draft_version (session TEXT PRIMARY KEY, version INTEGER NOT NULL) WITHOUT ROWID;
INSERT INTO draft_version SELECT session, 1 FROM draft;
";

/// Added in version 3: sends another window replaced before they were queued.
const SCHEMA_3: &str = "
CREATE TABLE superseded_commands (command_id TEXT PRIMARY KEY, session_id TEXT NOT NULL,
                                  superseded_at_ms INTEGER NOT NULL) WITHOUT ROWID;
";

/// Added in version 4: local projection for approvals and verified object diff cache.
const SCHEMA_4: &str = "
CREATE TABLE IF NOT EXISTS approval_cache (
    approval_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    body TEXT NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS object_cache (
    sha256 TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    body TEXT NOT NULL
) WITHOUT ROWID;
";

/// Added in version 5: full device/home replica binding, offline grant expiry, durable
/// revocation/pending-scrub state, generation-scoped object cache keyed by `(sha256, session_id)`,
/// and policy-generation-aware approval cache.
const SCHEMA_5: &str = "
CREATE TABLE IF NOT EXISTS replica_binding (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    account_id TEXT NOT NULL,
    workspace_id TEXT NOT NULL,
    home_id TEXT NOT NULL,
    device_id TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS offline_grant (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    expires_at_ms INTEGER NOT NULL,
    policy_generation INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS device_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    device_revoked INTEGER NOT NULL DEFAULT 0,
    pending_scrub INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS approval_cache_v5 (
    approval_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    policy_generation INTEGER NOT NULL DEFAULT 0,
    body TEXT NOT NULL
) WITHOUT ROWID;
INSERT OR IGNORE INTO approval_cache_v5 (approval_id, session_id, policy_generation, body)
    SELECT approval_id, session_id, 0, body FROM approval_cache;
DROP TABLE IF EXISTS approval_cache;
ALTER TABLE approval_cache_v5 RENAME TO approval_cache;

CREATE TABLE IF NOT EXISTS object_cache_v5 (
    sha256 TEXT NOT NULL,
    session_id TEXT NOT NULL,
    generation INTEGER NOT NULL DEFAULT 0,
    body TEXT NOT NULL,
    PRIMARY KEY (sha256, session_id)
) WITHOUT ROWID;
INSERT OR IGNORE INTO object_cache_v5 (sha256, session_id, generation, body)
    SELECT sha256, session_id, 0, body FROM object_cache;
DROP TABLE IF EXISTS object_cache;
ALTER TABLE object_cache_v5 RENAME TO object_cache;
";

/// Added in version 6: persistent staging cleanup retry queue for revoked sessions.
const SCHEMA_6: &str = "
CREATE TABLE IF NOT EXISTS pending_staging_cleanup (
    path TEXT PRIMARY KEY
) WITHOUT ROWID;
";

/// Added in version 7: per-session monotonic policy generation & pending-wipe state
/// (moves unbounded session policy tracking out of the fixed 8 KiB sidecar slot into SQLite
/// and enables single-transaction policy arbitration).
const SCHEMA_7: &str = "
CREATE TABLE IF NOT EXISTS session_policy_state (
    session TEXT PRIMARY KEY,
    applied_gen INTEGER NOT NULL DEFAULT 0,
    completed_gen INTEGER NOT NULL DEFAULT 0,
    pending_wipe_before_gen INTEGER NOT NULL DEFAULT 0,
    locked INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;
";

/// Added in version 8: verified `All`-mode directory policy generation so brand-new offline
/// sessions created after restoring `All` record their authoritative `completed_gen` atomically
/// on first write without being misclassified as pre-narrowing stale data.
const SCHEMA_8: &str = "
CREATE TABLE IF NOT EXISTS policy_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    verified_all_auth_gen INTEGER NOT NULL DEFAULT 0,
    last_dir_gen INTEGER NOT NULL DEFAULT 0
);
";

/// Added in version 9: features settled on with the peer of the current connection.
const SCHEMA_9: &str = "
CREATE TABLE IF NOT EXISTS peer_feature (name TEXT PRIMARY KEY) WITHOUT ROWID;
";

/// Added in version 10: pages of a snapshot that is not complete yet, and a search index over
/// shared memory. Runs on databases that may have parts of it already.
fn migrate_10(tx: &Connection) -> Result<()> {
    let has = |table: &str, column: &str| -> Result<bool> {
        Ok(tx.prepare("SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2")?.exists([table, column])?)
    };
    if !has("item", "tombstone")? {
        tx.execute_batch("ALTER TABLE item ADD COLUMN tombstone INTEGER NOT NULL DEFAULT 0")?;
    }
    if !has("feed", "feature_digest")? {
        tx.execute_batch("ALTER TABLE feed ADD COLUMN feature_digest BLOB")?;
    }
    tx.execute_batch(crate::snapshot::REPLICA_SCHEMA)?;
    tx.execute_batch(crate::fts::SCHEMA)?;
    let bodies: Vec<Vec<u8>> = tx
        .prepare("SELECT body FROM item WHERE key LIKE 'mem:%'")?
        .query_map([], |r| r.get(0))?
        .collect::<std::result::Result<_, _>>()?;
    for body in bodies {
        index_memory(tx, &decode_event(&body)?)?;
    }
    Ok(())
}

fn is_tombstone(e: &v1::Event) -> bool {
    match &e.kind {
        Some(v1::event::Kind::MemoryChanged(m)) => m.deleted,
        Some(v1::event::Kind::GraphNodeDeleted(_)) => true,
        _ => false,
    }
}

/// Keeps the search index at what the item says.
fn index_memory(tx: &Connection, e: &v1::Event) -> Result<()> {
    match &e.kind {
        Some(v1::event::Kind::MemoryChanged(m)) if m.deleted => crate::fts::remove(tx, &m.memory_id),
        Some(v1::event::Kind::MemoryChanged(m)) => crate::fts::put(tx, &m.memory_id, &m.title, &m.content),
        _ => Ok(()),
    }
}

pub const REPLICA_SCHEMA_VERSION: i64 = 10;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CachedApprovalV2 {
    pub kind: v1::EffectKindV2,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_request_json: Option<String>,
    pub diff_object_sha256: Option<String>,
    pub diff_complete: bool,
    pub verification_trust: v1::VerificationTrust,
    pub test_log_object: Option<String>,
    pub send_gen: Option<u64>,
}

/// Locally projected approval record stored in the replica for offline inspection.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CachedApproval {
    pub approval_id: String,
    pub task_id: String,
    pub action_id: String,
    #[serde(default)]
    pub session: String,
    pub title: String,
    pub summary: String,
    pub diff_preview: String,
    pub params_digest_hex: String,
    pub policy_generation: u64,
    pub expires_at_ms: u64,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_v2: Option<CachedApprovalV2>,
    pub decided_by: Option<String>,
}

/// Locally cached verified object text (e.g., diff payload), scoped to `(sha256, session_id, generation)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedObject {
    pub sha256: String,
    pub session_id: String,
    pub generation: u64,
    pub body: String,
}

/// Full identity binding for a production mobile/desktop replica.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplicaBinding {
    pub account_id: String,
    pub workspace_id: String,
    pub home_id: String,
    pub device_id: String,
}

/// Persisted offline authorisation grant and policy generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfflineGrant {
    pub expires_at_ms: u64,
    pub policy_generation: u64,
}

/// Durable device-level revocation & WAL scrub retry state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DeviceState {
    pub device_revoked: bool,
    pub pending_scrub: bool,
}

/// Durable per-session monotonic policy generation & pending-wipe state (Schema v7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SessionPolicyRow {
    /// Highest `policy_generation` durably observed/accepted for this session.
    pub applied_gen: u64,
    /// Highest `policy_generation` whose effect (wipe+lock or old-wipe+unlock) committed in SQLite.
    pub completed_gen: u64,
    /// Non-zero when a revocation at this generation has not yet committed its wipe in SQLite.
    pub pending_wipe_before_gen: u64,
    /// True when the session is currently locked/revoked.
    pub locked: bool,
}

/// Projected formal task state derived from `item` (`TaskStateChanged`) and `intent` rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskProjection {
    pub task_id: String,
    pub session: String,
    pub rev: u64,
    pub state: i32,
    pub reason: String,
    pub submit_command_id: Option<String>,
}

impl TaskProjection {
    pub fn state_name(&self) -> &'static str {
        match v1::TaskState::try_from(self.state) {
            Ok(v1::TaskState::Queued) => "queued",
            Ok(v1::TaskState::Leased) => "leased",
            Ok(v1::TaskState::Claimed) => "claimed",
            Ok(v1::TaskState::Running) => "running",
            Ok(v1::TaskState::WaitingInput) => "waiting_input",
            Ok(v1::TaskState::WaitingApproval) => "waiting_approval",
            Ok(v1::TaskState::PauseRequested) => "pause_requested",
            Ok(v1::TaskState::Paused) => "paused",
            Ok(v1::TaskState::CancelRequested) => "cancel_requested",
            Ok(v1::TaskState::Verifying) => "verifying",
            Ok(v1::TaskState::Reconciling) => "reconciling",
            Ok(v1::TaskState::Succeeded) => "succeeded",
            Ok(v1::TaskState::Failed) => "failed",
            Ok(v1::TaskState::Cancelled) => "cancelled",
            _ => "unspecified",
        }
    }
}

/// The one account and workspace a replica may hold data of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    pub account_id: String,
    pub workspace_id: String,
}

/// A connection for one owner, or for a replica that nobody owns.
///
/// A replica without an owner may be taken over by another client at any time, so the owner is
/// compared in every transaction, in the same snapshot as the data. From the moment of the
/// takeover this connection reads and writes nothing any more.
pub struct ReplicaDb {
    conn: Connection,
    owner: Option<Owner>,
    binding: Option<ReplicaBinding>,
    fault: Option<Fault>,
}

/// One screenful, ascending by ord.
#[derive(Debug, Clone, PartialEq)]
pub struct Page {
    pub blocks: Vec<BlockRow>,
    /// Missing ranges inside or directly below the page, to show explicitly.
    pub gaps: Vec<(u64, u64)>,
}

/// Lightweight snapshot of a session's local projection state.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SessionStats {
    pub present_blocks: u64,
    pub max_ord: u64,
    pub gap_count: u64,
    pub pending_intents: u64,
    pub has_draft: bool,
    pub locked: bool,
    pub ready: bool,
    pub generation: u64,
    pub seq: u64,
}

impl ReplicaDb {
    /// Opens a replica that belongs to nobody in particular, as on a single-account device.
    pub fn open(path: impl AsRef<Path>, durability: Durability) -> Result<Self> {
        Self::open_for(path, durability, None, false)
    }

    /// Opens the replica of `owner` and records that owner on first use. Any other owner, and
    /// a caller that names none, is refused before anything can be read.
    ///
    /// A replica from before owners were recorded is taken over silently only if it holds no
    /// user input and never synchronised; otherwise `claim` must confirm whose it is. A refused
    /// database keeps its old schema.
    pub fn open_for(
        path: impl AsRef<Path>,
        durability: Durability,
        owner: Option<&Owner>,
        claim: bool,
    ) -> Result<Self> {
        Self::open_for_bound(path, durability, owner, None, claim)
    }

    /// Opens a replica bound to `(account_id, workspace_id, home_id, device_id)` and checks
    /// the binding on every transaction so switching workspaces or Homes can never mix databases.
    pub fn open_bound(
        path: impl AsRef<Path>,
        durability: Durability,
        binding: &ReplicaBinding,
        claim: bool,
    ) -> Result<Self> {
        let owner =
            Owner { account_id: binding.account_id.clone(), workspace_id: binding.workspace_id.clone() };
        Self::open_for_bound(path, durability, Some(&owner), Some(binding), claim)
    }

    fn open_for_bound(
        path: impl AsRef<Path>,
        durability: Durability,
        owner: Option<&Owner>,
        binding: Option<&ReplicaBinding>,
        claim: bool,
    ) -> Result<Self> {
        let mut conn = connect(path.as_ref(), durability)?;

        // Fast read-only check: when the replica is already at `REPLICA_SCHEMA_VERSION` and
        // its recorded owner/binding already satisfy the caller without any write, return
        // immediately WITHOUT executing `BEGIN IMMEDIATE` (zero write-lock contention against
        // concurrent `WriteQueue` commits!).
        {
            let ro_tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
            let version = schema_version(&ro_tx, REPLICA_SCHEMA_VERSION)?;
            if version == REPLICA_SCHEMA_VERSION {
                let recorded = read_owner(&ro_tx)?;
                let recorded_binding = read_binding(&ro_tx)?;
                let owner_ready = match (&recorded, owner) {
                    (None, None) => true,
                    (Some(known), Some(asking)) if known == asking => true,
                    (None, Some(_)) => false,
                    _ => return Err(StoreError::OtherOwner),
                };
                let binding_ready = match (&recorded_binding, binding) {
                    (None, None) => true,
                    (Some(known), Some(asking)) if known == asking => true,
                    (None, Some(_)) => false,
                    _ => return Err(StoreError::OtherOwner),
                };
                if owner_ready && binding_ready {
                    drop(ro_tx);
                    return Ok(Self { conn, owner: owner.cloned(), binding: binding.cloned(), fault: None });
                }
            }
        }

        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let version = schema_version(&tx, REPLICA_SCHEMA_VERSION)?;
        if version < 1 {
            tx.execute_batch(SCHEMA)?;
        }
        if version < 2 {
            tx.execute_batch(SCHEMA_2)?;
        }
        if version < 3 {
            tx.execute_batch(SCHEMA_3)?;
        }
        if version < 4 {
            tx.execute_batch(SCHEMA_4)?;
        }
        if version < 5 {
            tx.execute_batch(SCHEMA_5)?;
        }
        if version < 6 {
            tx.execute_batch(SCHEMA_6)?;
        }
        if version < 7 {
            tx.execute_batch(SCHEMA_7)?;
        }
        if version < 8 {
            tx.execute_batch(SCHEMA_8)?;
        }
        if version < 9 {
            tx.execute_batch(SCHEMA_9)?;
        }
        if version < 10 {
            migrate_10(&tx)?;
            tx.pragma_update(None, "user_version", REPLICA_SCHEMA_VERSION)?;
        }
        let recorded = read_owner(&tx)?;
        match (&recorded, owner) {
            (None, None) => {}
            (None, Some(new)) => {
                let private: bool = tx.query_row(
                    "SELECT EXISTS (SELECT 1 FROM draft) OR EXISTS (SELECT 1 FROM intent) OR EXISTS (SELECT 1 FROM home)",
                    [],
                    |r| r.get(0),
                )?;
                if private && !claim {
                    return Err(StoreError::Unclaimed);
                }
                tx.execute("INSERT INTO owner VALUES (1, ?1, ?2)", [&new.account_id, &new.workspace_id])?;
            }
            (Some(known), Some(asking)) if known == asking => {}
            _ => return Err(StoreError::OtherOwner),
        }
        let recorded_binding = read_binding(&tx)?;
        match (&recorded_binding, binding) {
            (None, None) => {}
            (None, Some(new_b)) => {
                tx.execute(
                    "INSERT INTO replica_binding (id, account_id, workspace_id, home_id, device_id)
                     VALUES (1, ?1, ?2, ?3, ?4)",
                    params![new_b.account_id, new_b.workspace_id, new_b.home_id, new_b.device_id],
                )?;
            }
            (Some(known), Some(asking)) if known == asking => {}
            _ => return Err(StoreError::OtherOwner),
        }
        tx.commit()?;
        Ok(Self { conn, owner: owner.cloned(), binding: binding.cloned(), fault: None })
    }

    /// The recorded owner, whoever that is by now.
    pub fn owner(&self) -> Result<Option<Owner>> {
        read_owner(&self.conn)
    }

    /// The recorded full binding, if any.
    pub fn binding(&self) -> Result<Option<ReplicaBinding>> {
        read_binding(&self.conn)
    }

    /// Opens an existing replica in read-only mode (`SQLITE_OPEN_READ_ONLY` +
    /// `PRAGMA query_only = ON`) for concurrent UI pagination off the writer thread.
    pub fn open_readonly(path: impl AsRef<Path>, owner: Option<&Owner>) -> Result<Self> {
        Self::open_readonly_bound(path, owner, None)
    }

    pub fn open_readonly_bound(
        path: impl AsRef<Path>,
        owner: Option<&Owner>,
        binding: Option<&ReplicaBinding>,
    ) -> Result<Self> {
        let conn = open_readonly(path.as_ref(), REPLICA_SCHEMA_VERSION)?;
        let db = Self { conn, owner: owner.cloned(), binding: binding.cloned(), fault: None };
        db.read(|_| Ok(()))?;
        Ok(db)
    }

    pub fn inject(&mut self, fault: Fault) {
        self.fault = Some(fault);
    }

    /// Runs `f` in one write transaction. An error rolls everything back.
    pub fn write<R, E: From<StoreError>>(
        &mut self,
        f: impl FnOnce(&mut SqlTx<'_>) -> std::result::Result<R, E>,
    ) -> std::result::Result<R, E> {
        let tx =
            self.conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(StoreError::from)?;
        require_owner(&tx, self.owner.as_ref())?;
        require_binding(&tx, self.binding.as_ref())?;
        let mut t = SqlTx { tx };
        let r = f(&mut t)?;
        if self.fault == Some(Fault::BeforeCommit) {
            return Err(StoreError::Crashed(Fault::BeforeCommit).into());
        }
        t.tx.commit().map_err(StoreError::from)?;
        if self.fault == Some(Fault::AfterCommit) {
            return Err(StoreError::Crashed(Fault::AfterCommit).into());
        }
        Ok(r)
    }

    /// Runs `f` on a consistent read snapshot.
    pub fn read<R>(&self, f: impl FnOnce(&SqlTx<'_>) -> Result<R>) -> Result<R> {
        let tx = self.conn.unchecked_transaction()?;
        require_owner(&tx, self.owner.as_ref())?;
        require_binding(&tx, self.binding.as_ref())?;
        f(&SqlTx { tx })
    }

    /// Newest `limit` blocks, or those before `before` when paging up. Only
    /// blocks whose content is held are returned; a locked feed shows nothing.
    pub fn page(&self, session: &str, before: Option<u64>, limit: usize) -> Result<Page> {
        self.read(|t| {
            let feed = Feed::session(session).to_string();
            if t.pos(&feed)?.is_none_or(|p| p.locked) {
                return Ok(Page { blocks: vec![], gaps: vec![] });
            }
            let mut st = t.tx.prepare_cached(
                "SELECT session, block_id, ord, rev, text, sealed, deleted, author, present FROM block
                 WHERE session = ?1 AND ord < ?2 AND present = 1 ORDER BY ord DESC LIMIT ?3",
            )?;
            let hi = before.and_then(|b| i64::try_from(b).ok()).unwrap_or(i64::MAX);
            let mut blocks: Vec<BlockRow> = st
                .query_map(params![session, hi, limit as i64], block_row)?
                .collect::<std::result::Result<_, _>>()?;
            blocks.reverse();
            let lo = blocks.first().map_or(1, |b| b.ord);
            let gaps = t
                .coverage(session)?
                .gaps()
                .into_iter()
                .filter(|&(a, b)| (a as i64) < hi && b + 1 >= lo)
                .collect();
            Ok(Page { blocks, gaps })
        })
    }

    pub fn window_digest(&self) -> Result<WindowSummary> {
        self.read(|t| {
            let mut d = WindowDigest::default();
            let mut st = t.tx.prepare(
                "SELECT session, block_id, ord, rev, text, sealed, deleted, author, present FROM block
                 WHERE present = 1 ORDER BY session, ord",
            )?;
            for row in st.query_map([], block_row)? {
                let row = row?;
                d.block(&row.session, &row.to_wire());
            }
            let mut st = t.tx.prepare("SELECT feed, key, body FROM item ORDER BY feed, key")?;
            let mut q = st.query([])?;
            while let Some(r) = q.next()? {
                let e = decode_event(r.get_ref(2)?.as_blob().map_err(rusqlite::Error::from)?)?;
                d.item(&r.get::<_, String>(0)?, &r.get::<_, String>(1)?, &item_bytes(&e));
            }
            Ok(d.into())
        })
    }

    /// Latest event per item key in a feed.
    pub fn items(&self, feed: &Feed) -> Result<Vec<v1::Event>> {
        self.read(|t| {
            let mut st = t.tx.prepare_cached("SELECT body FROM item WHERE feed = ?1 ORDER BY key")?;
            let mut q = st.query([feed.to_string()])?;
            let mut out = vec![];
            while let Some(r) = q.next()? {
                out.push(decode_event(r.get_ref(0)?.as_blob().map_err(rusqlite::Error::from)?)?);
            }
            Ok(out)
        })
    }

    /// Ids of shared memories that contain every one of `words`, best first. Memory of a feed that
    /// is locked is not in the index any more.
    pub fn search_memory(&self, words: &str, limit: usize) -> Result<Vec<String>> {
        self.read(|t| crate::fts::search(&t.tx, words, limit))
    }

    /// Writes the search index anew from nothing but the live entries.
    pub fn rebuild_memory_index(&mut self) -> Result<()> {
        self.write(|t| crate::fts::rebuild(&t.tx))
    }

    /// Rows with content of a session; zero after revocation. The bare ids of superseded
    /// commands are not counted: they stay barred.
    pub fn residue(&self, session: &str) -> Result<usize> {
        let feed = Feed::session(session).to_string();
        let count = |t: &SqlTx<'_>| {
            Ok(t.tx.query_row(
                "SELECT (SELECT COUNT(*) FROM block WHERE session = ?1)
                  + (SELECT COUNT(*) FROM coverage WHERE session = ?1)
                  + (SELECT COUNT(*) FROM draft WHERE session = ?1)
                  + (SELECT COUNT(*) FROM item WHERE feed = ?2)
                  + (SELECT COUNT(*) FROM stash WHERE feed = ?2)
                  + (SELECT COUNT(*) FROM snapshot_stage_page WHERE feed = ?2)
                  + (SELECT COUNT(*) FROM snapshot_stage_external WHERE feed = ?2)
                  + (SELECT COUNT(*) FROM intent WHERE json_extract(body, '$.session') = ?1)
                  + (SELECT COUNT(*) FROM object_cache WHERE session_id = ?1)
                  + (SELECT COUNT(*) FROM approval_cache WHERE session_id = ?1)",
                [session, &feed],
                |r| r.get::<_, i64>(0),
            )?)
        };
        Ok(self.read(count)? as usize)
    }

    /// Rows with content across ALL sessions; zero after device-level revocation.
    pub fn residue_all(&self) -> Result<usize> {
        let count = |t: &SqlTx<'_>| {
            Ok(t.tx.query_row(
                "SELECT (SELECT COUNT(*) FROM block)
                      + (SELECT COUNT(*) FROM coverage)
                      + (SELECT COUNT(*) FROM draft)
                      + (SELECT COUNT(*) FROM item)
                      + (SELECT COUNT(*) FROM stash)
                      + (SELECT COUNT(*) FROM snapshot_stage_page)
                      + (SELECT COUNT(*) FROM snapshot_stage_external)
                      + (SELECT COUNT(*) FROM memory_fts)
                      + (SELECT COUNT(*) FROM intent)
                      + (SELECT COUNT(*) FROM object_cache)
                      + (SELECT COUNT(*) FROM approval_cache)",
                [],
                |r| r.get::<_, i64>(0),
            )?)
        };
        Ok(self.read(count)? as usize)
    }

    /// Removes erased content from the WAL. Call after a deletion or revocation.
    pub fn scrub(&self) -> Result<bool> {
        self.read(|_| Ok(()))?;
        crate::scrub(&self.conn)
    }

    /// Summary statistics for a single session, computed on the read snapshot.
    pub fn session_stats(&self, session: &str) -> Result<SessionStats> {
        self.read(|t| {
            let feed = Feed::session(session).to_string();
            let pos = t.pos(&feed)?.unwrap_or_default();
            let cov = t.coverage(session)?;
            let present_blocks: i64 =
                t.tx.prepare_cached("SELECT COUNT(*) FROM block WHERE session = ?1 AND present = 1")?
                    .query_row([session], |r| r.get(0))?;
            let pending_intents = wovra_core::replica::pending_bubbles(t, session)?.len() as u64;
            let has_draft = t.draft(session)?.is_some_and(|d| !d.is_empty());
            Ok(SessionStats {
                present_blocks: present_blocks as u64,
                max_ord: cov.max_ord,
                gap_count: cov.gaps().len() as u64,
                pending_intents,
                has_draft,
                locked: pos.locked,
                ready: pos.ready,
                generation: pos.generation,
                seq: pos.seq,
            })
        })
    }

    /// The bare connection, for diagnosis and tests. Nothing checks the owner here.
    pub fn connection(&self) -> &Connection {
        &self.conn
    }
}

/// Whose replica a file holds and which Home its data came from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReplicaOrigin {
    pub owner: Option<Owner>,
    pub home_id: Option<String>,
}

/// Looks into a replica of any known version without changing it, for decisions that have to
/// be made before it is opened. `None` if there is no such file.
pub fn replica_origin(path: &Path) -> Result<Option<ReplicaOrigin>> {
    if !path.try_exists()? {
        return Ok(None);
    }
    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags)?;
    conn.busy_timeout(crate::SQLITE_BUSY_TIMEOUT)?;
    schema_version(&conn, REPLICA_SCHEMA_VERSION)?;
    let has = |table: &str| -> Result<bool> {
        let sql = "SELECT EXISTS (SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?1)";
        Ok(conn.query_row(sql, [table], |r| r.get(0))?)
    };
    let owner = if has("owner")? { read_owner(&conn)? } else { None };
    let mut home_id = None;
    if has("replica_binding")? {
        home_id = read_binding(&conn)?.map(|b| b.home_id);
    }
    if home_id.is_none() && has("home")? {
        home_id = conn.query_row("SELECT home_id FROM home", [], |r| r.get(0)).optional()?;
    }
    Ok(Some(ReplicaOrigin { owner, home_id }))
}

/// Open transaction implementing the storage side of the replica rules.
pub struct SqlTx<'a> {
    tx: Transaction<'a>,
}

/// Whose a Home database is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HomeLineage {
    /// The workspace it was set up for. A restored Home keeps it. `None` if there is no Home in it.
    pub workspace_id: Option<String>,
    /// Every Home id it has gone by: its own and, if it was restored from a backup, the one before.
    pub home_ids: Vec<String>,
}

/// Reads whose Home a database is, without changing anything. `None` if there is no such file.
pub fn home_lineage(path: &Path) -> Result<Option<HomeLineage>> {
    if !path.try_exists()? {
        return Ok(None);
    }
    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags)?;
    conn.busy_timeout(crate::SQLITE_BUSY_TIMEOUT)?;
    let has = |table: &str| -> Result<bool> {
        let sql = "SELECT EXISTS (SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?1)";
        Ok(conn.query_row(sql, [table], |r| r.get(0))?)
    };
    let mut out = HomeLineage::default();
    if has("workspace")? {
        let body: Option<String> =
            conn.query_row("SELECT body FROM workspace", [], |r| r.get(0)).optional()?;
        if let Some(body) = body {
            let ws: wovra_core::home::Workspace = serde_json::from_str(&body)?;
            (out.workspace_id, out.home_ids) = (Some(ws.id), vec![ws.home_id]);
        }
    }
    if out.workspace_id.is_some() && has("home_restore_origin")? {
        let old: Option<String> =
            conn.query_row("SELECT old_home_id FROM home_restore_origin", [], |r| r.get(0)).optional()?;
        out.home_ids.extend(old);
    }
    Ok(Some(out))
}

fn read_owner(conn: &Connection) -> Result<Option<Owner>> {
    let row = |r: &Row<'_>| Ok(Owner { account_id: r.get(0)?, workspace_id: r.get(1)? });
    Ok(conn.prepare_cached("SELECT account_id, workspace_id FROM owner")?.query_row([], row).optional()?)
}

fn require_owner(conn: &Connection, expected: Option<&Owner>) -> Result<()> {
    if read_owner(conn)?.as_ref() == expected { Ok(()) } else { Err(StoreError::OtherOwner) }
}

fn read_binding(conn: &Connection) -> Result<Option<ReplicaBinding>> {
    let row = |r: &Row<'_>| {
        Ok(ReplicaBinding {
            account_id: r.get(0)?,
            workspace_id: r.get(1)?,
            home_id: r.get(2)?,
            device_id: r.get(3)?,
        })
    };
    Ok(conn
        .prepare_cached(
            "SELECT account_id, workspace_id, home_id, device_id FROM replica_binding WHERE id = 1",
        )?
        .query_row([], row)
        .optional()?)
}

fn require_binding(conn: &Connection, expected: Option<&ReplicaBinding>) -> Result<()> {
    let actual = read_binding(conn)?;
    match (actual.as_ref(), expected) {
        (None, None) => Ok(()),
        (Some(a), Some(e)) if a == e => Ok(()),
        _ => Err(StoreError::OtherOwner),
    }
}

fn block_row(r: &Row<'_>) -> rusqlite::Result<BlockRow> {
    Ok(BlockRow {
        session: r.get(0)?,
        block_id: r.get(1)?,
        ord: r.get::<_, i64>(2)? as u64,
        rev: r.get::<_, i64>(3)? as u64,
        text: r.get(4)?,
        sealed: r.get(5)?,
        deleted: r.get(6)?,
        author: r.get(7)?,
        present: r.get(8)?,
    })
}

fn pos_row(r: &Row<'_>, at: usize) -> rusqlite::Result<FeedPos> {
    Ok(FeedPos {
        generation: r.get::<_, i64>(at)? as u64,
        seq: r.get::<_, i64>(at + 1)? as u64,
        subscription: r.get::<_, i64>(at + 2)? as u64,
        ready: r.get(at + 3)?,
        locked: r.get(at + 4)?,
    })
}

impl SqlTx<'_> {
    pub(crate) fn raw(&self) -> &Connection {
        &self.tx
    }

    /// 0-based index of `ord` among currently present blocks in `session`.
    pub fn present_rank_before(&self, session: &str, ord: u64) -> Result<u64> {
        let count: i64 = self
            .tx
            .prepare_cached("SELECT COUNT(*) FROM block WHERE session = ?1 AND present = 1 AND ord < ?2")?
            .query_row(params![session, ord as i64], |r| r.get(0))?;
        Ok(count as u64)
    }

    fn load_intents(&self, sql: &str, p: impl rusqlite::Params) -> Result<Vec<Intent>> {
        let mut st = self.tx.prepare_cached(sql)?;
        let mut q = st.query(p)?;
        let mut out = vec![];
        while let Some(r) = q.next()? {
            let mut i: Intent = serde_json::from_str(r.get_ref(1)?.as_str().map_err(rusqlite::Error::from)?)?;
            i.order = r.get::<_, i64>(0)? as u64;
            out.push(i);
        }
        Ok(out)
    }

    pub fn offline_grant(&self) -> Result<Option<OfflineGrant>> {
        Ok(self
            .tx
            .prepare_cached("SELECT expires_at_ms, policy_generation FROM offline_grant WHERE id = 1")?
            .query_row([], |r| {
                Ok(OfflineGrant {
                    expires_at_ms: r.get::<_, i64>(0)? as u64,
                    policy_generation: r.get::<_, i64>(1)? as u64,
                })
            })
            .optional()?)
    }

    pub fn set_offline_grant(&mut self, grant: OfflineGrant) -> Result<()> {
        self.tx
            .prepare_cached(
                "INSERT OR REPLACE INTO offline_grant (id, expires_at_ms, policy_generation)
                 VALUES (1, ?1, ?2)",
            )?
            .execute(params![grant.expires_at_ms as i64, grant.policy_generation as i64])?;
        Ok(())
    }

    pub fn clear_offline_grant(&mut self) -> Result<()> {
        self.tx.prepare_cached("DELETE FROM offline_grant")?.execute([])?;
        Ok(())
    }

    pub fn device_state(&self) -> Result<DeviceState> {
        Ok(self
            .tx
            .prepare_cached("SELECT device_revoked, pending_scrub FROM device_state WHERE id = 1")?
            .query_row([], |r| {
                Ok(DeviceState {
                    device_revoked: r.get::<_, i64>(0)? != 0,
                    pending_scrub: r.get::<_, i64>(1)? != 0,
                })
            })
            .optional()?
            .unwrap_or_default())
    }

    pub fn set_device_state(&mut self, state: DeviceState) -> Result<()> {
        self.tx
            .prepare_cached(
                "INSERT OR REPLACE INTO device_state (id, device_revoked, pending_scrub)
                 VALUES (1, ?1, ?2)",
            )?
            .execute(params![i64::from(state.device_revoked), i64::from(state.pending_scrub)])?;
        Ok(())
    }

    pub fn session_policy(&self, session: &str) -> Result<Option<SessionPolicyRow>> {
        Ok(self
            .tx
            .prepare_cached(
                "SELECT applied_gen, completed_gen, pending_wipe_before_gen, locked
                 FROM session_policy_state WHERE session = ?1",
            )?
            .query_row([session], |r| {
                Ok(SessionPolicyRow {
                    applied_gen: r.get::<_, i64>(0)? as u64,
                    completed_gen: r.get::<_, i64>(1)? as u64,
                    pending_wipe_before_gen: r.get::<_, i64>(2)? as u64,
                    locked: r.get::<_, i64>(3)? != 0,
                })
            })
            .optional()?)
    }

    pub fn put_session_policy(&mut self, session: &str, row: SessionPolicyRow) -> Result<()> {
        self.tx
            .prepare_cached(
                "INSERT OR REPLACE INTO session_policy_state
                 (session, applied_gen, completed_gen, pending_wipe_before_gen, locked)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )?
            .execute(params![
                session,
                row.applied_gen as i64,
                row.completed_gen as i64,
                row.pending_wipe_before_gen as i64,
                i64::from(row.locked),
            ])?;
        Ok(())
    }

    pub fn list_pending_wipe_sessions(&self) -> Result<Vec<(String, SessionPolicyRow)>> {
        let mut st = self.tx.prepare_cached(
            "SELECT session, applied_gen, completed_gen, pending_wipe_before_gen, locked
             FROM session_policy_state WHERE pending_wipe_before_gen > 0 ORDER BY session",
        )?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                SessionPolicyRow {
                    applied_gen: r.get::<_, i64>(1)? as u64,
                    completed_gen: r.get::<_, i64>(2)? as u64,
                    pending_wipe_before_gen: r.get::<_, i64>(3)? as u64,
                    locked: r.get::<_, i64>(4)? != 0,
                },
            ))
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn clear_all_session_policies(&mut self) -> Result<()> {
        self.tx.prepare_cached("DELETE FROM session_policy_state")?.execute([])?;
        self.tx.prepare_cached("DELETE FROM policy_meta")?.execute([])?;
        Ok(())
    }

    /// Returns `(verified_all_auth_gen, last_dir_gen)` persisted from the latest verified directory sync.
    pub fn policy_meta(&self) -> Result<(u64, u64)> {
        Ok(self
            .tx
            .prepare_cached("SELECT verified_all_auth_gen, last_dir_gen FROM policy_meta WHERE id = 1")?
            .query_row([], |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64)))
            .optional()?
            .unwrap_or((0, 0)))
    }

    pub fn set_policy_meta(&mut self, verified_all_auth_gen: u64, last_dir_gen: u64) -> Result<()> {
        self.tx
            .prepare_cached(
                "INSERT OR REPLACE INTO policy_meta (id, verified_all_auth_gen, last_dir_gen)
                 VALUES (1, ?1, ?2)",
            )?
            .execute(params![verified_all_auth_gen as i64, last_dir_gen as i64])?;
        Ok(())
    }

    /// Returns `true` if `session` already has ANY persisted user/projection rows in this replica
    /// (blocks, coverage, drafts, open/historical intents, approval/object caches, or feed pos).
    pub fn session_has_any_content(&self, session: &str) -> Result<bool> {
        let feed = Feed::session(session).to_string();
        let exists: i64 = self.tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM feed WHERE name = ?2)
                 OR EXISTS(SELECT 1 FROM block WHERE session = ?1)
                 OR EXISTS(SELECT 1 FROM coverage WHERE session = ?1)
                 OR EXISTS(SELECT 1 FROM draft WHERE session = ?1)
                 OR EXISTS(SELECT 1 FROM intent WHERE json_extract(body, '$.session') = ?1)
                 OR EXISTS(SELECT 1 FROM object_cache WHERE session_id = ?1)
                 OR EXISTS(SELECT 1 FROM approval_cache WHERE session_id = ?1)",
            [session, &feed],
            |r| r.get(0),
        )?;
        Ok(exists != 0)
    }

    /// Computes the safe incremental `since_gen` lower bound across all local sessions:
    /// returns `0` if any local session lacks a `session_policy_state` row, has `completed_gen == 0`,
    /// or has an uncommitted pending wipe; otherwise returns the minimum `completed_gen` across all
    /// local sessions (or `verified_all_auth_gen` if no local sessions exist yet).
    pub fn min_completed_policy_gen(&self) -> Result<u64> {
        let locals = self.all_local_sessions()?;
        if locals.is_empty() {
            let (verified_all, last_dir) = self.policy_meta()?;
            return Ok(verified_all.max(last_dir));
        }
        let mut min_gen = u64::MAX;
        for sess in locals {
            let Some(row) = self.session_policy(&sess)? else {
                return Ok(0);
            };
            if row.pending_wipe_before_gen > 0 || row.completed_gen == 0 {
                return Ok(0);
            }
            min_gen = min_gen.min(row.completed_gen);
        }
        Ok(if min_gen == u64::MAX { 0 } else { min_gen })
    }

    pub fn put_cached_approval(&mut self, session_id: &str, approval: &CachedApproval) -> Result<()> {
        let eff_session = if approval.session.is_empty() { session_id } else { &approval.session };
        self.tx
            .prepare_cached(
                "INSERT OR REPLACE INTO approval_cache (approval_id, session_id, policy_generation, body)
                 VALUES (?1, ?2, ?3, ?4)",
            )?
            .execute(params![
                approval.approval_id,
                eff_session,
                approval.policy_generation as i64,
                serde_json::to_string(approval)?
            ])?;
        Ok(())
    }

    /// Replaces cached approvals atomically for the given policy generation using each
    /// approval's authoritative `session`, pruning stale records from older generations or
    /// sessions no longer returned by Home.
    pub fn replace_cached_approvals(
        &mut self,
        fallback_session: &str,
        policy_generation: u64,
        approvals: &[CachedApproval],
    ) -> Result<()> {
        self.tx.prepare_cached("DELETE FROM approval_cache")?.execute([])?;
        for a in approvals {
            let eff_session = if a.session.is_empty() { fallback_session } else { &a.session };
            self.tx
                .prepare_cached(
                    "INSERT OR REPLACE INTO approval_cache (approval_id, session_id, policy_generation, body)
                     VALUES (?1, ?2, ?3, ?4)",
                )?
                .execute(params![
                    a.approval_id,
                    eff_session,
                    policy_generation.max(a.policy_generation) as i64,
                    serde_json::to_string(a)?
                ])?;
        }
        Ok(())
    }

    pub fn list_cached_approvals(&self) -> Result<Vec<CachedApproval>> {
        let mut st = self.tx.prepare_cached("SELECT body FROM approval_cache ORDER BY approval_id DESC")?;
        let rows = st.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for body in rows {
            out.push(serde_json::from_str(&body?)?);
        }
        Ok(out)
    }

    pub fn get_cached_approval(&self, approval_id: &str) -> Result<Option<CachedApproval>> {
        let body: Option<String> = self
            .tx
            .prepare_cached("SELECT body FROM approval_cache WHERE approval_id = ?1")?
            .query_row([approval_id], |r| r.get(0))
            .optional()?;
        Ok(body.map(|b| serde_json::from_str(&b)).transpose()?)
    }

    pub fn clear_cached_approvals(&mut self, session: Option<&str>) -> Result<()> {
        match session {
            Some(s) => {
                self.tx.prepare_cached("DELETE FROM approval_cache WHERE session_id = ?1")?.execute([s])?;
            }
            None => {
                self.tx.prepare_cached("DELETE FROM approval_cache")?.execute([])?;
            }
        }
        Ok(())
    }

    pub fn put_cached_object(
        &mut self,
        sha256: &str,
        session_id: &str,
        generation: u64,
        body: &str,
    ) -> Result<()> {
        self.tx
            .prepare_cached(
                "INSERT OR REPLACE INTO object_cache (sha256, session_id, generation, body)
                 VALUES (?1, ?2, ?3, ?4)",
            )?
            .execute(params![sha256, session_id, generation as i64, body])?;
        Ok(())
    }

    /// Reads a cached object strictly scoped to `(sha256, session_id)` (never crosses sessions).
    pub fn get_cached_object(&self, sha256: &str, session_id: &str) -> Result<Option<CachedObject>> {
        Ok(self
            .tx
            .prepare_cached(
                "SELECT sha256, session_id, generation, body
                 FROM object_cache WHERE sha256 = ?1 AND session_id = ?2",
            )?
            .query_row(params![sha256, session_id], |r| {
                Ok(CachedObject {
                    sha256: r.get(0)?,
                    session_id: r.get(1)?,
                    generation: r.get::<_, i64>(2)? as u64,
                    body: r.get(3)?,
                })
            })
            .optional()?)
    }

    pub fn clear_cached_objects(&mut self, session: Option<&str>) -> Result<()> {
        match session {
            Some(s) => {
                self.tx.prepare_cached("DELETE FROM object_cache WHERE session_id = ?1")?.execute([s])?;
            }
            None => {
                self.tx.prepare_cached("DELETE FROM object_cache")?.execute([])?;
            }
        }
        Ok(())
    }

    /// Lists formal task projections for `session` from `item` (`TaskStateChanged` events)
    /// enriched with local `intent` `submit_command_id`s so callers can follow up or cancel
    /// tasks even after pending bubbles merge into formal blocks.
    pub fn list_session_tasks(&self, session: &str) -> Result<Vec<TaskProjection>> {
        let mut by_task: std::collections::BTreeMap<String, TaskProjection> =
            std::collections::BTreeMap::new();
        let dir_feed = Feed::Directory.to_string();
        let sess_feed = Feed::session(session).to_string();
        let mut st =
            self.tx.prepare_cached("SELECT body FROM item WHERE feed IN (?1, ?2) ORDER BY seq ASC")?;
        let mut q = st.query(params![dir_feed, sess_feed])?;
        while let Some(r) = q.next()? {
            let ev = decode_event(r.get_ref(0)?.as_blob().map_err(rusqlite::Error::from)?)?;
            if let Some(v1::event::Kind::TaskChanged(t)) = ev.kind
                && t.session == session
            {
                by_task
                    .entry(t.task.clone())
                    .and_modify(|e| {
                        if t.rev >= e.rev {
                            e.rev = t.rev;
                            e.state = t.state;
                            e.reason = t.reason.clone();
                        }
                    })
                    .or_insert_with(|| TaskProjection {
                        task_id: t.task,
                        session: t.session,
                        rev: t.rev,
                        state: t.state,
                        reason: t.reason,
                        submit_command_id: None,
                    });
            }
        }
        // Correlate submit_command_id and any accepted local intents for tasks in this session.
        let intents = self.intents(&IntentState::ALL)?;
        for intent in intents {
            if intent.session != session || intent.task.is_empty() {
                continue;
            }
            let entry = by_task.entry(intent.task.clone()).or_insert_with(|| TaskProjection {
                task_id: intent.task.clone(),
                session: intent.session.clone(),
                rev: intent.task_rev,
                state: v1::TaskState::Queued as i32,
                reason: String::new(),
                submit_command_id: None,
            });
            if intent.task_rev > entry.rev {
                entry.rev = intent.task_rev;
            }
            if entry.submit_command_id.is_none() && intent.depends_on.is_none() {
                entry.submit_command_id = Some(intent.command_id);
            }
        }
        Ok(by_task.into_values().collect())
    }

    /// Maps `block_id` -> `(task_id, task_rev, command_id)` for formal blocks originating from
    /// this device's intents (or matched via `u/<device>/<command_id>`).
    pub fn block_task_map(
        &self,
        session: &str,
    ) -> Result<std::collections::BTreeMap<String, (String, u64, String)>> {
        let mut map = std::collections::BTreeMap::new();
        for i in self.intents(&IntentState::ALL)? {
            if i.session == session && !i.block_id.is_empty() && !i.task.is_empty() {
                map.insert(i.block_id, (i.task, i.task_rev, i.command_id));
            }
        }
        Ok(map)
    }

    /// Resolves the session owning `task_id` from synced `TaskChanged` items or local intents.
    pub fn task_session(&self, task_id: &str) -> Result<Option<String>> {
        let mut st = self.tx.prepare_cached("SELECT body FROM item ORDER BY seq DESC")?;
        let mut q = st.query([])?;
        while let Some(r) = q.next()? {
            if let Ok(ev) = decode_event(r.get_ref(0)?.as_blob().map_err(rusqlite::Error::from)?)
                && let Some(v1::event::Kind::TaskChanged(t)) = ev.kind
                && t.task == task_id
                && !t.session.is_empty()
            {
                return Ok(Some(t.session));
            }
        }
        for i in self.intents_of_task(task_id)? {
            if !i.session.is_empty() {
                return Ok(Some(i.session));
            }
        }
        Ok(None)
    }

    /// Lists all distinct sessions referenced anywhere in local feeds, drafts, intents,
    /// approval caches, or object caches (used for full offline narrowing reconciliation).
    pub fn all_local_sessions(&self) -> Result<BTreeSet<String>> {
        let mut sessions = std::collections::BTreeSet::new();
        for (feed, _) in self.positions()? {
            if let Ok(Feed::Session(s)) = feed.parse::<Feed>() {
                sessions.insert(s);
            }
        }
        for s in self.draft_sessions()? {
            sessions.insert(s);
        }
        for i in self.intents(&IntentState::ALL)? {
            if !i.session.is_empty() {
                sessions.insert(i.session);
            }
        }
        for sql in [
            "SELECT DISTINCT session_id FROM approval_cache",
            "SELECT DISTINCT session_id FROM object_cache",
            "SELECT DISTINCT session FROM block",
            "SELECT DISTINCT session FROM coverage",
            "SELECT DISTINCT session FROM session_policy_state",
        ] {
            let mut st = self.tx.prepare_cached(sql)?;
            let rows = st.query_map([], |r| r.get::<_, String>(0))?;
            for s in rows {
                let s = s?;
                if !s.is_empty() {
                    sessions.insert(s);
                }
            }
        }
        Ok(sessions)
    }

    pub fn add_pending_staging_cleanup(&mut self, path: &str) -> Result<()> {
        self.tx
            .prepare_cached("INSERT OR IGNORE INTO pending_staging_cleanup (path) VALUES (?1)")?
            .execute([path])?;
        Ok(())
    }

    pub fn list_pending_staging_cleanups(&self) -> Result<Vec<String>> {
        let mut st = self.tx.prepare_cached("SELECT path FROM pending_staging_cleanup ORDER BY path")?;
        let rows = st.query_map([], |r| r.get(0))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn remove_pending_staging_cleanup(&mut self, path: &str) -> Result<()> {
        self.tx.prepare_cached("DELETE FROM pending_staging_cleanup WHERE path = ?1")?.execute([path])?;
        Ok(())
    }
}

impl ReplicaTx for SqlTx<'_> {
    type Error = StoreError;

    fn pos(&self, feed: &str) -> Result<Option<FeedPos>> {
        Ok(self
            .tx
            .prepare_cached("SELECT generation, seq, subscription, ready, locked FROM feed WHERE name = ?1")?
            .query_row([feed], |r| pos_row(r, 0))
            .optional()?)
    }
    fn set_pos(&mut self, feed: &str, p: &FeedPos) -> Result<()> {
        self.tx
            .prepare_cached(
                "INSERT INTO feed (name, generation, seq, subscription, ready, locked)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT (name) DO UPDATE SET generation = excluded.generation, seq = excluded.seq,
                   subscription = excluded.subscription, ready = excluded.ready, locked = excluded.locked",
            )?
            .execute(params![
                feed,
                p.generation as i64,
                p.seq as i64,
                p.subscription as i64,
                p.ready,
                p.locked
            ])?;
        Ok(())
    }
    fn positions(&self) -> Result<Vec<(String, FeedPos)>> {
        let mut st = self.tx.prepare_cached(
            "SELECT name, generation, seq, subscription, ready, locked FROM feed ORDER BY name",
        )?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, pos_row(r, 1)?)))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    fn block(&self, session: &str, ord: u64) -> Result<Option<BlockRow>> {
        Ok(self
            .tx
            .prepare_cached(
                "SELECT session, block_id, ord, rev, text, sealed, deleted, author, present
                 FROM block WHERE session = ?1 AND ord = ?2",
            )?
            .query_row(params![session, ord as i64], block_row)
            .optional()?)
    }
    fn has_block(&self, session: &str, block_id: &str) -> Result<bool> {
        Ok(self
            .tx
            .prepare_cached("SELECT 1 FROM block WHERE session = ?1 AND block_id = ?2 AND present = 1")?
            .exists([session, block_id])?)
    }
    fn put_block(&mut self, b: &BlockRow) -> Result<()> {
        self.tx
            .prepare_cached(
                "INSERT INTO block (session, ord, block_id, rev, text, sealed, deleted, author, present)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT (session, ord) DO UPDATE SET
                   block_id = excluded.block_id, rev = excluded.rev, text = excluded.text,
                   sealed = excluded.sealed, deleted = excluded.deleted,
                   author = excluded.author, present = excluded.present",
            )?
            .execute(params![
                b.session,
                b.ord as i64,
                b.block_id,
                b.rev as i64,
                b.text,
                b.sealed,
                b.deleted,
                b.author,
                b.present
            ])?;
        Ok(())
    }
    fn coverage(&self, session: &str) -> Result<Coverage> {
        let body: Option<String> = self
            .tx
            .prepare_cached("SELECT body FROM coverage WHERE session = ?1")?
            .query_row([session], |r| r.get(0))
            .optional()?;
        Ok(body.map(|b| serde_json::from_str(&b)).transpose()?.unwrap_or_default())
    }
    fn set_coverage(&mut self, session: &str, c: &Coverage) -> Result<()> {
        self.tx
            .prepare_cached("INSERT OR REPLACE INTO coverage (session, body) VALUES (?1, ?2)")?
            .execute(params![session, serde_json::to_string(c)?])?;
        Ok(())
    }

    fn item(&self, feed: &str, key: &str) -> Result<Option<v1::Event>> {
        let body: Option<Vec<u8>> = self
            .tx
            .prepare_cached("SELECT body FROM item WHERE feed = ?1 AND key = ?2")?
            .query_row([feed, key], |r| r.get(0))
            .optional()?;
        Ok(body.map(|b| decode_event(&b)).transpose()?)
    }
    fn feed_items(&self, feed: &str) -> Result<Vec<(String, v1::Event)>> {
        let mut st = self.tx.prepare_cached("SELECT key, body FROM item WHERE feed = ?1 ORDER BY key")?;
        let rows = st.query_map([feed], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        rows.map(|row| {
            let (key, body) = row?;
            Ok((key, decode_event(&body)?))
        })
        .collect()
    }
    fn put_item(&mut self, feed: &str, key: &str, e: &v1::Event) -> Result<()> {
        let changed = self
            .tx
            .prepare_cached(
                "INSERT INTO item (feed, key, seq, body, tombstone) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT (feed, key) DO UPDATE SET seq = excluded.seq, body = excluded.body, tombstone = excluded.tombstone
                 WHERE excluded.seq > item.seq",
            )?
            .execute(params![feed, key, e.seq as i64, encode_event(e), is_tombstone(e)])?;
        if changed > 0 {
            index_memory(&self.tx, e)?;
        }
        Ok(())
    }

    fn stash(&mut self, e: &v1::Event) -> Result<()> {
        self.tx
            .prepare_cached(
                "INSERT OR REPLACE INTO stash (feed, seq, generation, body) VALUES (?1, ?2, ?3, ?4)",
            )?
            .execute(params![e.feed, e.seq as i64, e.generation as i64, encode_event(e)])?;
        Ok(())
    }
    fn take_stashed(&mut self, feed: &str, seq: u64) -> Result<Option<v1::Event>> {
        let body: Option<Vec<u8>> = self
            .tx
            .prepare_cached("DELETE FROM stash WHERE feed = ?1 AND seq = ?2 RETURNING body")?
            .query_row(params![feed, seq as i64], |r| r.get(0))
            .optional()?;
        Ok(body.map(|b| decode_event(&b)).transpose()?)
    }
    fn prune_stash(&mut self, feed: &str, generation: u64, applied: u64) -> Result<()> {
        self.tx
            .prepare_cached("DELETE FROM stash WHERE feed = ?1 AND (seq <= ?2 OR generation <> ?3)")?
            .execute(params![feed, applied as i64, generation as i64])?;
        Ok(())
    }

    fn clear_projection(&mut self, feed: &str) -> Result<()> {
        if let Ok(Feed::Session(s)) = feed.parse() {
            self.tx.prepare_cached("DELETE FROM block WHERE session = ?1")?.execute([&s])?;
            self.tx.prepare_cached("DELETE FROM coverage WHERE session = ?1")?.execute([&s])?;
            self.tx.prepare_cached("DELETE FROM object_cache WHERE session_id = ?1")?.execute([&s])?;
            self.tx.prepare_cached("DELETE FROM approval_cache WHERE session_id = ?1")?.execute([&s])?;
        }
        self.tx
            .prepare_cached(
                "DELETE FROM memory_fts WHERE memory_id IN
                   (SELECT substr(key, 5) FROM item WHERE feed = ?1 AND key LIKE 'mem:%')",
            )?
            .execute([feed])?;
        crate::snapshot::drop_stage(&self.tx, feed)?;
        self.tx.prepare_cached("DELETE FROM item WHERE feed = ?1")?.execute([feed])?;
        self.tx.prepare_cached("DELETE FROM stash WHERE feed = ?1")?.execute([feed])?;
        Ok(())
    }

    fn draft(&self, session: &str) -> Result<Option<String>> {
        Ok(self
            .tx
            .prepare_cached("SELECT text FROM draft WHERE session = ?1")?
            .query_row([session], |r| r.get(0))
            .optional()?)
    }
    fn draft_sessions(&self) -> Result<Vec<String>> {
        let mut st = self.tx.prepare_cached("SELECT session FROM draft ORDER BY session")?;
        let rows = st.query_map([], |r| r.get(0))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }
    fn set_draft(&mut self, session: &str, text: Option<&str>) -> Result<()> {
        let changed = match text {
            Some(t) => self
                .tx
                .prepare_cached("INSERT OR REPLACE INTO draft (session, text) VALUES (?1, ?2)")?
                .execute([session, t])?,
            None => self.tx.prepare_cached("DELETE FROM draft WHERE session = ?1")?.execute([session])?,
        };
        if changed > 0 {
            self.tx
                .prepare_cached(
                    "INSERT INTO draft_version VALUES (?1, 1) ON CONFLICT (session) DO UPDATE SET version = version + 1",
                )?
                .execute([session])?;
        }
        Ok(())
    }
    fn draft_version(&self, session: &str) -> Result<u64> {
        let version: Option<i64> = self
            .tx
            .prepare_cached("SELECT version FROM draft_version WHERE session = ?1")?
            .query_row([session], |r| r.get(0))
            .optional()?;
        Ok(version.unwrap_or_default() as u64)
    }

    fn intent(&self, command_id: &str) -> Result<Option<Intent>> {
        Ok(self.load_intents("SELECT ord, body FROM intent WHERE command_id = ?1", [command_id])?.pop())
    }
    fn put_intent(&mut self, i: &Intent) -> Result<()> {
        self.tx
            .prepare_cached(
                "INSERT INTO intent (command_id, task, state, body) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (command_id) DO UPDATE SET state = excluded.state, body = excluded.body",
            )?
            .execute(params![i.command_id, i.task, i.state as i32, serde_json::to_string(i)?])?;
        Ok(())
    }
    fn delete_intent(&mut self, command_id: &str) -> Result<()> {
        self.tx.prepare_cached("DELETE FROM intent WHERE command_id = ?1")?.execute([command_id])?;
        Ok(())
    }
    fn intents(&self, states: &[IntentState]) -> Result<Vec<Intent>> {
        let mut out = vec![];
        for s in states {
            out.extend(
                self.load_intents("SELECT ord, body FROM intent WHERE state = ?1 ORDER BY ord", [*s as i32])?,
            );
        }
        out.sort_by_key(|i| i.order);
        Ok(out)
    }
    fn intents_of_task(&self, task: &str) -> Result<Vec<Intent>> {
        self.load_intents("SELECT ord, body FROM intent WHERE task = ?1 ORDER BY ord", [task])
    }

    fn superseded(&self, command_id: &str) -> Result<bool> {
        Ok(self
            .tx
            .prepare_cached("SELECT 1 FROM superseded_commands WHERE command_id = ?1")?
            .exists([command_id])?)
    }
    fn set_superseded(&mut self, command_id: &str, session: &str) -> Result<()> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64);
        self.tx
            .prepare_cached("INSERT OR IGNORE INTO superseded_commands VALUES (?1, ?2, ?3)")?
            .execute(params![command_id, session, now])?;
        Ok(())
    }

    fn home(&self) -> Result<Option<(String, u64)>> {
        Ok(self
            .tx
            .prepare_cached("SELECT home_id, epoch FROM home")?
            .query_row([], |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u64)))
            .optional()?)
    }
    fn set_home(&mut self, home_id: &str, epoch: u64) -> Result<()> {
        self.tx
            .prepare_cached("INSERT OR REPLACE INTO home (id, home_id, epoch) VALUES (1, ?1, ?2)")?
            .execute(params![home_id, epoch as i64])?;
        Ok(())
    }
    fn features(&self) -> Result<BTreeSet<String>> {
        let mut st = self.tx.prepare_cached("SELECT name FROM peer_feature")?;
        let rows = st.query_map([], |r| r.get(0))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }
    fn set_features(&mut self, features: &BTreeSet<String>) -> Result<()> {
        self.tx.prepare_cached("DELETE FROM peer_feature")?.execute([])?;
        let mut st = self.tx.prepare_cached("INSERT INTO peer_feature (name) VALUES (?1)")?;
        for f in features {
            st.execute([f])?;
        }
        Ok(())
    }
}
