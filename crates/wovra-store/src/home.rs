use crate::{Durability, Fault, ObjectStore, Result, StoreError, open, serve};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};
use wovra_core::{
    Now,
    home::{Access, Approval, Change, Decision, Device, Effect, HomeState, Identity, Input, Task, is_terminal},
};
use wovra_protocol::{
    Feed, encode_event, item_key, sha256, thaw_command,
    v1::{self, ApprovalState, EffectState, ErrorCode, HomeMode, TaskState, command, envelope::Body, event::Kind},
};

const M2_EXTRA_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS pairing_invite (
    invite_id TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    consumed_at_ms INTEGER,
    consumed_device_id TEXT
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS pairing_session (
    pairing_id TEXT PRIMARY KEY,
    body TEXT NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS approval_meta (
    approval_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    diff_preview TEXT NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS object_session_ref (
    sha256 TEXT NOT NULL,
    session TEXT NOT NULL,
    generation INTEGER NOT NULL,
    PRIMARY KEY (sha256, session)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS home_runtime_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    run_gen INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS device_session_revocation (
    device_id TEXT NOT NULL,
    session TEXT NOT NULL,
    last_revoked_gen INTEGER NOT NULL,
    PRIMARY KEY (device_id, session)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS device_narrow_event (
    device_id TEXT NOT NULL,
    policy_gen INTEGER NOT NULL,
    kept_sessions_json TEXT NOT NULL,
    PRIMARY KEY (device_id, policy_gen)
) WITHOUT ROWID;
";

/// Stored metadata for a single-use pairing invite. Plaintext token is never persisted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingInviteRecord {
    pub invite_id: String,
    pub token_hash: String,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub consumed_at_ms: Option<u64>,
    pub consumed_device_id: Option<String>,
}

/// Display metadata attached to a Home approval record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalMeta {
    pub approval_id: String,
    pub title: String,
    pub summary: String,
    pub diff_preview: String,
}

pub(crate) const SCHEMA: &str = "
CREATE TABLE workspace (id INTEGER PRIMARY KEY CHECK (id = 1), body TEXT NOT NULL);
CREATE TABLE device    (id TEXT PRIMARY KEY, body TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE task      (id TEXT PRIMARY KEY, rev INTEGER NOT NULL, state INTEGER NOT NULL, body TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE attempt   (id TEXT PRIMARY KEY, task TEXT NOT NULL, body TEXT NOT NULL) WITHOUT ROWID;
CREATE INDEX attempt_task ON attempt (task);
CREATE TABLE receipt   (device TEXT NOT NULL, command_id TEXT NOT NULL, body TEXT NOT NULL,
                        PRIMARY KEY (device, command_id)) WITHOUT ROWID;
CREATE TABLE effect    (id TEXT PRIMARY KEY, body TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE approval  (id TEXT PRIMARY KEY, body TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE cancel_mark (body TEXT PRIMARY KEY) WITHOUT ROWID;
CREATE TABLE input     (task TEXT NOT NULL, no INTEGER NOT NULL, body TEXT NOT NULL,
                        PRIMARY KEY (task, no)) WITHOUT ROWID;
CREATE TABLE chunk     (attempt TEXT NOT NULL, no INTEGER NOT NULL, digest BLOB NOT NULL,
                        PRIMARY KEY (attempt, no)) WITHOUT ROWID;
CREATE TABLE quarantine (attempt TEXT NOT NULL, manifest TEXT NOT NULL,
                        PRIMARY KEY (attempt, manifest)) WITHOUT ROWID;
CREATE TABLE object    (digest TEXT PRIMARY KEY, size INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE feed      (name TEXT PRIMARY KEY, body TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE event     (id INTEGER PRIMARY KEY, feed TEXT NOT NULL, seq INTEGER NOT NULL,
                        at_ms INTEGER NOT NULL, body BLOB NOT NULL);
CREATE UNIQUE INDEX event_pos ON event (feed, seq);
CREATE TABLE item      (feed TEXT NOT NULL, key TEXT NOT NULL, seq INTEGER NOT NULL, body BLOB NOT NULL,
                        PRIMARY KEY (feed, key)) WITHOUT ROWID;
CREATE INDEX item_seq ON item (feed, seq);
CREATE TABLE block     (id INTEGER PRIMARY KEY, session TEXT NOT NULL, ord INTEGER NOT NULL,
                        block_id TEXT NOT NULL UNIQUE, rev INTEGER NOT NULL, author INTEGER NOT NULL,
                        attempt TEXT, sealed INTEGER NOT NULL, deleted INTEGER NOT NULL,
                        len INTEGER NOT NULL, last_seq INTEGER NOT NULL DEFAULT 0,
                        text TEXT NOT NULL DEFAULT '');
CREATE UNIQUE INDEX block_ord ON block (session, ord);
CREATE INDEX block_changed ON block (session, last_seq);
";

/// The Home database plus the state it implies.
pub struct HomeDb {
    conn: Connection,
    state: HomeState,
    pub objects: ObjectStore,
    fault: Option<Fault>,
    run_gen: Option<u64>,
}

fn json<T: Serialize>(v: &T) -> Result<String> {
    Ok(serde_json::to_string(v)?)
}

fn verify_run_gen(tx: &Transaction<'_>, expected: Option<u64>) -> Result<()> {
    let Some(expected_gen) = expected else {
        return Ok(());
    };
    let actual: Option<i64> = tx
        .prepare_cached("SELECT run_gen FROM home_runtime_meta WHERE id = 1")?
        .query_row([], |r| r.get(0))
        .optional()?;
    let actual_gen = actual.unwrap_or(0) as u64;
    if actual_gen != expected_gen {
        return Err(StoreError::StaleWriter {
            expected: expected_gen,
            actual: actual_gen,
        });
    }
    Ok(())
}

impl HomeDb {
    /// `dir` holds `home.db` and `objects/`.
    pub fn open(dir: impl AsRef<Path>, durability: Durability) -> Result<Self> {
        let dir = dir.as_ref();
        std::fs::create_dir_all(dir)?;
        let conn = open(&dir.join("home.db"), durability, SCHEMA)?;
        conn.execute_batch(M2_EXTRA_SCHEMA)?;
        let state = load(&conn)?;
        Ok(Self {
            conn,
            state,
            objects: ObjectStore::open(dir.join("objects"))?,
            fault: None,
            run_gen: None,
        })
    }

    /// Opens HomeDb and atomically acquires a new monotonic writer generation, loads the
    /// consistent state snapshot from THAT SAME `BEGIN IMMEDIATE` transaction, and commits
    /// either `Input::Init` (if empty) or `Input::Restarted` before returning.
    /// Eliminates any window where an old Home could commit between `load` and `run_gen` takeover.
    pub fn open_and_takeover(
        dir: impl AsRef<Path>,
        durability: Durability,
        init_if_empty: impl FnOnce() -> (wovra_core::home::Workspace, Vec<Device>),
        now: Now,
    ) -> Result<Self> {
        let dir = dir.as_ref();
        std::fs::create_dir_all(dir)?;
        let mut conn = open(&dir.join("home.db"), durability, SCHEMA)?;
        conn.execute_batch(M2_EXTRA_SCHEMA)?;
        let objects = ObjectStore::open(dir.join("objects"))?;

        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let prev: Option<i64> = tx
            .prepare_cached("SELECT run_gen FROM home_runtime_meta WHERE id = 1")?
            .query_row([], |r| r.get(0))
            .optional()?;
        let next_gen = (prev.unwrap_or(0) as u64).saturating_add(1);
        tx.execute(
            "INSERT OR REPLACE INTO home_runtime_meta (id, run_gen) VALUES (1, ?1)",
            [next_gen as i64],
        )?;

        let mut state = load(&tx)?;
        let input = if state.workspace.is_none() {
            let (ws, devices) = init_if_empty();
            Input::Init {
                workspace: Box::new(ws),
                devices,
            }
        } else {
            Input::Restarted
        };
        let d = state.decide(&input, now);
        for c in &d.changes {
            persist(&tx, c, now)?;
        }
        tx.commit()?;
        d.changes.iter().for_each(|c| state.apply(c));

        Ok(Self {
            conn,
            state,
            objects,
            fault: None,
            run_gen: Some(next_gen),
        })
    }

    /// Acquires a new monotonic writer generation in `home_runtime_meta`.
    /// Any previously opened `HomeDb` holding an older generation will fail on its next write
    /// transaction with [`StoreError::StaleWriter`].
    pub fn acquire_writer_generation(&mut self) -> Result<u64> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let prev: Option<i64> = tx
            .prepare_cached("SELECT run_gen FROM home_runtime_meta WHERE id = 1")?
            .query_row([], |r| r.get(0))
            .optional()?;
        let next = (prev.unwrap_or(0) as u64).saturating_add(1);
        tx.execute(
            "INSERT OR REPLACE INTO home_runtime_meta (id, run_gen) VALUES (1, ?1)",
            [next as i64],
        )?;
        tx.commit()?;
        self.run_gen = Some(next);
        Ok(next)
    }

    pub fn writer_generation(&self) -> Option<u64> {
        self.run_gen
    }

    pub fn state(&self) -> &HomeState {
        &self.state
    }

    /// The next write crashes at this point.
    pub fn inject(&mut self, fault: Fault) {
        self.fault = Some(fault);
    }

    /// Decides, commits, then applies. The caller may send the messages and run
    /// the actions only once this returns. After any error, drop and reopen.
    pub fn handle(&mut self, input: &Input, now: Now) -> Result<Decision> {
        if let Some(refusal) = self.restore_gate(input) {
            return Ok(refusal);
        }
        let d = self.state.decide(input, now);
        if d.changes.iter().any(|c| !matches!(c, Change::Liveness(..))) {
            let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            verify_run_gen(&tx, self.run_gen)?;
            for c in &d.changes {
                persist(&tx, c, now)?;
            }
            record_device_revocations(&tx, &self.state, &d.changes)?;
            if self.fault == Some(Fault::BeforeCommit) {
                return Err(StoreError::Crashed(Fault::BeforeCommit));
            }
            tx.commit()?;
            if self.fault == Some(Fault::AfterCommit) {
                return Err(StoreError::Crashed(Fault::AfterCommit));
            }
        }
        d.changes.iter().for_each(|c| self.state.apply(c));
        Ok(d)
    }

    /// A restored Home may not be activated while objects it refers to are lost.
    fn restore_gate(&self, input: &Input) -> Option<Decision> {
        let Input::Message { from, body: Body::Command(f) } = input else { return None };
        if self.state.workspace.as_ref()?.mode != HomeMode::RestoredReadOnly
            || !matches!(thaw_command(&f.payload), Ok(command::Kind::ConfirmIsolation(_)))
        {
            return None;
        }
        let message = match self.missing_objects() {
            Ok(m) if m.is_empty() => return None,
            Ok(m) => format!("{} referenced objects are missing or damaged", m.len()),
            Err(e) => format!("object check failed: {e}"),
        };
        Some(Decision {
            send: vec![(
                from.device.clone(),
                Body::Error(v1::Error {
                    code: ErrorCode::HomeReadOnly as i32,
                    ref_id: f.command_id.clone(),
                    message,
                    ..Default::default()
                }),
            )],
            ..Default::default()
        })
    }

    /// Answers a read request (subscribe, snapshot, history) for a device.
    pub fn serve(&self, who: &Identity, request: &Body) -> Result<Vec<Body>> {
        serve(&self.conn, who, request)
    }

    /// Stores an object durably and then registers the reference.
    pub fn put_object(&mut self, bytes: &[u8]) -> Result<String> {
        let digest = self.objects.put(bytes)?;
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        tx.execute(
            "INSERT OR IGNORE INTO object (digest, size) VALUES (?1, ?2)",
            params![digest, bytes.len() as i64],
        )?;
        tx.commit()?;
        Ok(digest)
    }

    /// Returns the current feed generation for a session (defaults to 1 if feed not created yet).
    pub fn session_feed_generation(&self, session: &str) -> u64 {
        let feed_name = Feed::session(session).to_string();
        self.state
            .feeds
            .get(&feed_name)
            .map(|f| f.generation)
            .unwrap_or(1)
    }

    /// Stores an object durably and binds it to `(session, session_generation)` in `object_session_ref`.
    pub fn put_object_for_session(&mut self, bytes: &[u8], session: &str) -> Result<(String, u64)> {
        let digest = self.objects.put(bytes)?;
        let generation = self.register_object_for_session(&digest, bytes.len() as u64, session)?;
        Ok((digest, generation))
    }

    /// Registers an already-stored content-addressed object into `object` and `object_session_ref`
    /// atomically under the current writer generation.
    pub fn register_object_for_session(
        &mut self,
        digest: &str,
        size: u64,
        session: &str,
    ) -> Result<u64> {
        let generation = self.session_feed_generation(session);
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        tx.execute(
            "INSERT OR IGNORE INTO object (digest, size) VALUES (?1, ?2)",
            params![digest, size as i64],
        )?;
        tx.execute(
            "INSERT INTO object_session_ref (sha256, session, generation) VALUES (?1, ?2, ?3)
             ON CONFLICT (sha256, session) DO UPDATE SET generation = excluded.generation",
            params![digest, session, generation as i64],
        )?;
        tx.commit()?;
        Ok(generation)
    }

    /// Returns the recorded generation if `(digest, session)` is bound in `object_session_ref`.
    pub fn object_session_generation(&self, digest: &str, session: &str) -> Result<Option<u64>> {
        let generation: Option<i64> = self
            .conn
            .prepare_cached(
                "SELECT generation FROM object_session_ref WHERE sha256 = ?1 AND session = ?2",
            )?
            .query_row(params![digest, session], |r| r.get(0))
            .optional()?;
        Ok(generation.map(|g| g as u64))
    }

    /// Returns the authoritative per-session `last_revoked_gen` map recorded for `device_id`.
    pub fn device_session_revocations(&self, device_id: &str) -> Result<BTreeMap<String, u64>> {
        Ok(self
            .device_session_revocations_since(device_id, 0)?
            .into_iter()
            .collect())
    }

    /// Returns authoritative `(session, last_revoked_gen)` pairs with `last_revoked_gen > since_gen`,
    /// deterministically ordered by `session ASC` for snapshot-bound pagination.
    pub fn device_session_revocations_since(
        &self,
        device_id: &str,
        since_gen: u64,
    ) -> Result<Vec<(String, u64)>> {
        let mut st = self.conn.prepare_cached(
            "SELECT session, last_revoked_gen FROM device_session_revocation
             WHERE device_id = ?1 AND last_revoked_gen > ?2 ORDER BY session ASC",
        )?;
        let rows = st.query_map(params![device_id, since_gen as i64], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64))
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Returns all `Access::All -> Access::Only(kept)` narrowing events recorded for `device_id`,
    /// sorted by `policy_gen`, so even offline-only sessions unknown to Home are accurately detected
    /// as revoked at `policy_gen` without falsely wiping sessions that remained in `kept`.
    pub fn device_narrow_events(&self, device_id: &str) -> Result<Vec<(u64, Vec<String>)>> {
        self.device_narrow_events_since(device_id, 0)
    }

    /// Returns `Access::All -> Access::Only(kept)` narrowing events with `policy_gen > since_gen`,
    /// deterministically ordered by `policy_gen ASC` for snapshot-bound pagination.
    pub fn device_narrow_events_since(
        &self,
        device_id: &str,
        since_gen: u64,
    ) -> Result<Vec<(u64, Vec<String>)>> {
        let mut st = self.conn.prepare_cached(
            "SELECT policy_gen, kept_sessions_json FROM device_narrow_event
             WHERE device_id = ?1 AND policy_gen > ?2 ORDER BY policy_gen ASC",
        )?;
        let rows = st.query_map(params![device_id, since_gen as i64], |r| {
            Ok((r.get::<_, i64>(0)? as u64, r.get::<_, String>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (pg, raw) = row?;
            let kept: Vec<String> = serde_json::from_str(&raw)?;
            out.push((pg, kept));
        }
        Ok(out)
    }

    /// Persists a serialized pairing session record for server restart recovery.
    pub fn save_pairing_session(&self, pairing_id: &str, body_json: &str) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO pairing_session (pairing_id, body) VALUES (?1, ?2)",
            params![pairing_id, body_json],
        )?;
        Ok(())
    }

    /// Loads all persisted pairing sessions.
    pub fn load_pairing_sessions(&self) -> Result<Vec<(String, String)>> {
        let mut st = self
            .conn
            .prepare_cached("SELECT pairing_id, body FROM pairing_session")?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Deletes a persisted pairing session record.
    pub fn delete_pairing_session(&self, pairing_id: &str) -> Result<()> {
        self.conn.execute(
            "DELETE FROM pairing_session WHERE pairing_id = ?1",
            [pairing_id],
        )?;
        Ok(())
    }

    pub fn object_refs(&self) -> Result<Vec<String>> {
        let mut st = self.conn.prepare_cached("SELECT digest FROM object ORDER BY digest")?;
        let rows = st.query_map([], |r| r.get(0))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Referenced objects that are absent or fail verification.
    pub fn missing_objects(&self) -> Result<Vec<String>> {
        Ok(self.object_refs()?.into_iter().filter(|d| self.objects.get(d).is_err()).collect())
    }

    /// Consistent copy of the database and every object it references.
    pub fn backup(&self, dir: impl AsRef<Path>) -> Result<PathBuf> {
        let dir = dir.as_ref();
        std::fs::create_dir_all(dir)?;
        let file = dir.join("home.db");
        self.conn.backup("main", &file, None::<fn(rusqlite::backup::Progress)>)?;
        let copy = Connection::open(&file)?;
        let ok: String = copy.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        if ok != "ok" {
            return Err(StoreError::Corrupt(ok));
        }
        // Read references from the copy: that is the state being protected.
        let target = ObjectStore::open(dir.join("objects"))?;
        let mut st = copy.prepare("SELECT digest FROM object")?;
        for d in st.query_map([], |r| r.get::<_, String>(0))? {
            self.objects.copy_to(&d?, &target)?;
        }
        Ok(dir.to_owned())
    }

    /// Opens a restored copy as a new Home. It stays read-only until a manager
    /// confirms that the previous Home can no longer act.
    pub fn open_restored(
        dir: impl AsRef<Path>,
        durability: Durability,
        home_id: &str,
        now: Now,
    ) -> Result<(Self, Decision)> {
        let mut db = Self::open(dir, durability)?;
        if db.state.workspace.is_none() {
            return Err(StoreError::Corrupt("backup holds no workspace".into()));
        }
        let d = db.handle(&Input::Restored { home_id: home_id.to_owned() }, now)?;
        Ok((db, d))
    }

    /// Compacts events recorded before `cutoff_ms`. Returns events removed.
    pub fn compact_before(&mut self, cutoff_ms: u64, now: Now) -> Result<usize> {
        let targets: Vec<(String, u64)> = {
            let mut st = self
                .conn
                .prepare_cached("SELECT feed, MAX(seq) FROM event WHERE at_ms < ?1 GROUP BY feed")?;
            let rows = st.query_map([cutoff_ms as i64], |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u64)))?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        let before = self.event_count()?;
        for (feed, through) in targets {
            if let Ok(feed) = feed.parse::<Feed>() {
                self.handle(&Input::Compact { feed, through }, now)?;
            }
        }
        Ok(before - self.event_count()?)
    }

    /// Removes erased content from the WAL. Call after a deletion or revocation.
    pub fn scrub(&self) -> Result<bool> {
        crate::scrub(&self.conn)
    }

    pub fn event_count(&self) -> Result<usize> {
        let n: i64 = self.conn.query_row("SELECT COUNT(*) FROM event", [], |r| r.get(0))?;
        Ok(n as usize)
    }

    pub fn quarantined(&self) -> Result<Vec<(String, String)>> {
        let mut st = self.conn.prepare_cached("SELECT attempt, manifest FROM quarantine")?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Events still stored for a feed whose bytes contain `needle`.
    pub fn events_containing(&self, feed: &Feed, needle: &str) -> Result<usize> {
        let mut st = self.conn.prepare_cached("SELECT body FROM event WHERE feed = ?1")?;
        let rows = st.query_map([feed.to_string()], |r| r.get::<_, Vec<u8>>(0))?;
        let mut n = 0;
        for body in rows {
            n += body?.windows(needle.len()).any(|w| w == needle.as_bytes()) as usize;
        }
        Ok(n)
    }

    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    /// Stores a new single-use pairing invite (only its SHA-256 token hash is persisted).
    pub fn create_pairing_invite(
        &self,
        invite_id: &str,
        token_hash: &str,
        created_at_ms: u64,
        expires_at_ms: u64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO pairing_invite (invite_id, token_hash, created_at_ms, expires_at_ms)
             VALUES (?1, ?2, ?3, ?4)",
            params![invite_id, token_hash, created_at_ms as i64, expires_at_ms as i64],
        )?;
        Ok(())
    }

    /// Looks up a pairing invite by its SHA-256 token hash.
    pub fn lookup_pairing_invite_by_hash(&self, token_hash: &str) -> Result<Option<PairingInviteRecord>> {
        Ok(self
            .conn
            .prepare_cached(
                "SELECT invite_id, token_hash, created_at_ms, expires_at_ms, consumed_at_ms, consumed_device_id
                 FROM pairing_invite WHERE token_hash = ?1",
            )?
            .query_row([token_hash], |r| {
                Ok(PairingInviteRecord {
                    invite_id: r.get(0)?,
                    token_hash: r.get(1)?,
                    created_at_ms: r.get::<_, i64>(2)? as u64,
                    expires_at_ms: r.get::<_, i64>(3)? as u64,
                    consumed_at_ms: r.get::<_, Option<i64>>(4)?.map(|v| v as u64),
                    consumed_device_id: r.get(5)?,
                })
            })
            .optional()?)
    }

    /// Atomically verifies inside ONE `BEGIN IMMEDIATE` transaction that the pairing invite
    /// identified by `token_hash` exists, is still unconsumed (`consumed_at_ms IS NULL`), and
    /// is unexpired (`now_ms < expires_at_ms`), then inserts the new `pairing_session` row.
    /// Returns `Ok(Err(reason))` without writing anything if the invite is missing/used/expired.
    pub fn insert_pairing_session_if_invite_valid<R>(
        &mut self,
        token_hash: &str,
        now_ms: u64,
        build: impl FnOnce(PairingInviteRecord) -> std::result::Result<(String, String, R), StoreError>,
    ) -> Result<std::result::Result<R, &'static str>> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        let inv: Option<PairingInviteRecord> = tx
            .prepare_cached(
                "SELECT invite_id, token_hash, created_at_ms, expires_at_ms, consumed_at_ms, consumed_device_id
                 FROM pairing_invite WHERE token_hash = ?1",
            )?
            .query_row([token_hash], |r| {
                Ok(PairingInviteRecord {
                    invite_id: r.get(0)?,
                    token_hash: r.get(1)?,
                    created_at_ms: r.get::<_, i64>(2)? as u64,
                    expires_at_ms: r.get::<_, i64>(3)? as u64,
                    consumed_at_ms: r.get::<_, Option<i64>>(4)?.map(|v| v as u64),
                    consumed_device_id: r.get(5)?,
                })
            })
            .optional()?;
        let Some(invite) = inv else {
            return Ok(Err("invalid pairing token"));
        };
        if invite.consumed_at_ms.is_some() {
            return Ok(Err("pairing invite already used"));
        }
        if now_ms >= invite.expires_at_ms {
            return Ok(Err("pairing invite expired"));
        }
        let (pairing_id, body_json, out) = build(invite)?;
        tx.execute(
            "INSERT INTO pairing_session (pairing_id, body) VALUES (?1, ?2)",
            params![pairing_id, body_json],
        )?;
        tx.commit()?;
        Ok(Ok(out))
    }

    /// Atomically reads all `pairing_session` rows inside ONE `BEGIN IMMEDIATE` transaction,
    /// validates the target attempt is still `Pending` and its invite is still unconsumed &
    /// unexpired, consumes the invite, commits `Input::AddDevice`, persists the approved target
    /// AND terminal rejections for every sibling pending attempt sharing the same `invite_id`.
    #[allow(clippy::type_complexity)]
    pub fn approve_pairing_tx<R>(
        &mut self,
        pairing_id: &str,
        now: Now,
        plan: impl FnOnce(
            &str,
            &[(String, String)],
        ) -> std::result::Result<(String, Device, Vec<(String, String)>, R), StoreError>,
    ) -> Result<R> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        let all_rows: Vec<(String, String)> = {
            let mut st = tx.prepare_cached("SELECT pairing_id, body FROM pairing_session")?;
            let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        let target_body = all_rows
            .iter()
            .find(|(pid, _)| pid == pairing_id)
            .map(|(_, b)| b.as_str())
            .ok_or_else(|| StoreError::Corrupt(format!("pairing {pairing_id} not found")))?;
        let (invite_id, device, pairing_updates, out) = plan(target_body, &all_rows)?;
        if self.state.devices.contains_key(&device.id) {
            return Err(StoreError::Corrupt("device id already exists".into()));
        }
        let changed = tx.execute(
            "UPDATE pairing_invite
             SET consumed_at_ms = ?2, consumed_device_id = ?3
             WHERE invite_id = ?1 AND consumed_at_ms IS NULL AND expires_at_ms > ?2",
            params![invite_id, now.wall_ms as i64, device.id],
        )?;
        if changed != 1 {
            return Err(StoreError::Corrupt(
                "invite already consumed or expired".into(),
            ));
        }
        let d = self.state.decide(&Input::AddDevice(device.clone()), now);
        for c in &d.changes {
            persist(&tx, c, now)?;
        }
        for (pid, body) in &pairing_updates {
            tx.execute(
                "INSERT OR REPLACE INTO pairing_session (pairing_id, body) VALUES (?1, ?2)",
                params![pid, body],
            )?;
        }
        tx.commit()?;
        d.changes.iter().for_each(|c| self.state.apply(c));
        Ok(out)
    }

    /// Atomically verifies inside ONE `BEGIN IMMEDIATE` transaction that `pairing_id` is still
    /// `Pending` AND its invite is still unconsumed & unexpired before writing the terminal
    /// rejection state.
    pub fn reject_pairing_tx<R>(
        &mut self,
        pairing_id: &str,
        now_ms: u64,
        plan: impl FnOnce(&str) -> std::result::Result<(String, String, R), StoreError>,
    ) -> Result<R> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        let existing: Option<String> = tx
            .prepare_cached("SELECT body FROM pairing_session WHERE pairing_id = ?1")?
            .query_row([pairing_id], |r| r.get(0))
            .optional()?;
        let raw = existing
            .ok_or_else(|| StoreError::Corrupt(format!("pairing {pairing_id} not found")))?;
        let (invite_id, next_body, out) = plan(&raw)?;
        let inv_state: Option<(Option<i64>, i64)> = tx
            .prepare_cached(
                "SELECT consumed_at_ms, expires_at_ms FROM pairing_invite WHERE invite_id = ?1",
            )?
            .query_row([invite_id.as_str()], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        let Some((consumed_at, expires_at)) = inv_state else {
            return Err(StoreError::Corrupt("pairing invite not found".into()));
        };
        if consumed_at.is_some() {
            return Err(StoreError::Corrupt("pairing invite already consumed".into()));
        }
        if now_ms >= expires_at as u64 {
            return Err(StoreError::Corrupt("pairing invite expired".into()));
        }
        tx.execute(
            "INSERT OR REPLACE INTO pairing_session (pairing_id, body) VALUES (?1, ?2)",
            params![pairing_id, next_body],
        )?;
        tx.commit()?;
        Ok(out)
    }

    /// Atomically consumes a single-use unexpired pairing invite, commits `Input::AddDevice`,
    /// persists the approved pairing session pickup payload, AND persists terminal rejections
    /// for sibling pending pairings sharing the same invite — all in ONE `BEGIN IMMEDIATE`
    /// SQLite transaction. Any error rolls back the entire approval.
    pub fn consume_invite_and_approve_pairing(
        &mut self,
        invite_id: &str,
        device: Device,
        pairing_updates: &[(String, String)],
        now: Now,
    ) -> Result<bool> {
        if self.state.devices.contains_key(&device.id) {
            return Ok(false);
        }
        let d = self.state.decide(&Input::AddDevice(device.clone()), now);
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        let changed = tx.execute(
            "UPDATE pairing_invite
             SET consumed_at_ms = ?2, consumed_device_id = ?3
             WHERE invite_id = ?1 AND consumed_at_ms IS NULL AND expires_at_ms > ?2",
            params![invite_id, now.wall_ms as i64, device.id],
        )?;
        if changed != 1 {
            return Ok(false);
        }
        for c in &d.changes {
            persist(&tx, c, now)?;
        }
        for (pid, body) in pairing_updates {
            tx.execute(
                "INSERT OR REPLACE INTO pairing_session (pairing_id, body) VALUES (?1, ?2)",
                params![pid, body],
            )?;
        }
        tx.commit()?;
        d.changes.iter().for_each(|c| self.state.apply(c));
        Ok(true)
    }

    /// Atomically reads, validates, and updates a `pairing_session` row inside ONE
    /// `BEGIN IMMEDIATE` SQLite transaction (verifying `run_gen`), preventing concurrent
    /// double-pickup races or swallowed persistence errors.
    pub fn update_pairing_session_tx<R>(
        &mut self,
        pairing_id: &str,
        f: impl FnOnce(Option<&str>) -> std::result::Result<(Option<String>, R), StoreError>,
    ) -> Result<R> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        let existing: Option<String> = tx
            .prepare_cached("SELECT body FROM pairing_session WHERE pairing_id = ?1")?
            .query_row([pairing_id], |r| r.get(0))
            .optional()?;
        let (next_body, out) = f(existing.as_deref())?;
        if let Some(body) = next_body {
            tx.execute(
                "INSERT OR REPLACE INTO pairing_session (pairing_id, body) VALUES (?1, ?2)",
                params![pairing_id, body],
            )?;
        }
        tx.commit()?;
        Ok(out)
    }

    /// Atomically consumes a single-use unexpired pairing invite AND commits `Input::AddDevice`
    /// in one `BEGIN IMMEDIATE` SQLite transaction. Returns `Ok(false)` if the invite was already
    /// consumed, expired, or missing, or if the device id already exists.
    pub fn consume_invite_and_add_device(
        &mut self,
        invite_id: &str,
        device: Device,
        now: Now,
    ) -> Result<bool> {
        if self.state.devices.contains_key(&device.id) {
            return Ok(false);
        }
        let d = self.state.decide(&Input::AddDevice(device.clone()), now);
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        let changed = tx.execute(
            "UPDATE pairing_invite
             SET consumed_at_ms = ?2, consumed_device_id = ?3
             WHERE invite_id = ?1 AND consumed_at_ms IS NULL AND expires_at_ms > ?2",
            params![invite_id, now.wall_ms as i64, device.id],
        )?;
        if changed != 1 {
            return Ok(false);
        }
        for c in &d.changes {
            persist(&tx, c, now)?;
        }
        tx.commit()?;
        d.changes.iter().for_each(|c| self.state.apply(c));
        Ok(true)
    }

    pub fn put_approval_meta(&self, meta: &ApprovalMeta) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO approval_meta (approval_id, title, summary, diff_preview)
             VALUES (?1, ?2, ?3, ?4)",
            params![meta.approval_id, meta.title, meta.summary, meta.diff_preview],
        )?;
        Ok(())
    }

    pub fn get_approval_meta(&self, approval_id: &str) -> Result<Option<ApprovalMeta>> {
        Ok(self
            .conn
            .prepare_cached(
                "SELECT approval_id, title, summary, diff_preview FROM approval_meta WHERE approval_id = ?1",
            )?
            .query_row([approval_id], |r| {
                Ok(ApprovalMeta {
                    approval_id: r.get(0)?,
                    title: r.get(1)?,
                    summary: r.get(2)?,
                    diff_preview: r.get(3)?,
                })
            })
            .optional()?)
    }

    /// Creates a real pending approval, effect, and (if absent) task in one atomic HomeDb
    /// transaction, invalidating any prior undecided approvals for the same `action_id` and
    /// emitting `ApprovalChanged` events on `Feed::Approvals`. Both desktop and mobile
    /// `Decide` commands then race against this exact record inside `HomeDb::handle`.
    #[allow(clippy::too_many_arguments)]
    pub fn create_pending_approval(
        &mut self,
        task_id: &str,
        session: &str,
        action_id: &str,
        title: &str,
        summary: &str,
        diff_preview: &str,
        ttl_ms: u64,
        creator_device: &str,
        now: Now,
    ) -> Result<(Approval, Vec<v1::Event>)> {
        let mut ws = self
            .state
            .workspace
            .clone()
            .ok_or_else(|| StoreError::Corrupt("workspace is not initialised".into()))?;
        let inc = (ws.epoch >> 32).max(1);
        let approval_id = format!("ap/{inc}.{}", ws.next_approval_no);
        ws.next_approval_no += 1;

        let digest_input = serde_json::json!({
            "task_id": task_id,
            "action_id": action_id,
            "title": title,
            "summary": summary,
            "diff_preview": diff_preview,
        })
        .to_string();
        let params_digest = sha256(digest_input.as_bytes());
        let expires_at_wall_ms = now.wall_ms.saturating_add(ttl_ms.max(1));

        let feed_name = Feed::Approvals.to_string();
        let mut feed_state = self
            .state
            .feeds
            .get(&feed_name)
            .cloned()
            .unwrap_or(wovra_core::home::FeedState { generation: 1, ..Default::default() });

        let mut changes: Vec<Change> = Vec::new();
        let mut events: Vec<v1::Event> = Vec::new();

        // Atomically invalidate any prior pending/unused approvals for this same `action_id`
        // so an older approval with different params can NEVER be accepted after params change.
        let prior_effect = self.state.effects.get(action_id).cloned();
        for existing in self.state.approvals.values() {
            if existing.action_id == action_id
                && matches!(existing.state, ApprovalState::Pending | ApprovalState::Approved)
            {
                let mut inv = existing.clone();
                inv.state = ApprovalState::Invalidated;
                feed_state.seq += 1;
                let inv_ev = v1::Event {
                    feed: feed_name.clone(),
                    generation: feed_state.generation,
                    seq: feed_state.seq,
                    cause: approval_id.clone(),
                    kind: Some(Kind::ApprovalChanged(v1::ApprovalChanged {
                        approval: inv.id.clone(),
                        action_id: inv.action_id.clone(),
                        task: inv.task.clone(),
                        state: ApprovalState::Invalidated as i32,
                        kind: prior_effect
                            .as_ref()
                            .map(|e| e.kind.clone())
                            .unwrap_or_default(),
                        target: prior_effect
                            .as_ref()
                            .map(|e| e.target.clone())
                            .unwrap_or_default(),
                        expected_old: prior_effect
                            .as_ref()
                            .map(|e| e.expected_old.clone())
                            .unwrap_or_default(),
                        params_digest: inv.params_digest.to_vec(),
                        policy_generation: inv.policy_generation,
                        expires_at_ms: inv.expires_at_wall_ms,
                    })),
                };
                changes.push(Change::Approval(inv));
                changes.push(Change::Event(inv_ev.clone()));
                events.push(inv_ev);
            }
        }

        let approval = Approval {
            id: approval_id.clone(),
            action_id: action_id.to_owned(),
            task: task_id.to_owned(),
            params_digest,
            policy_generation: ws.policy_generation,
            expires_at_wall_ms,
            state: ApprovalState::Pending,
            decided_by: None,
        };
        let effect = Effect {
            action_id: action_id.to_owned(),
            task: task_id.to_owned(),
            kind: title.to_owned(),
            target: summary.to_owned(),
            expected_old: String::new(),
            params_digest,
            state: EffectState::Proposed,
            approval: Some(approval_id.clone()),
            proven_absent: false,
            receipt: String::new(),
            sends: 0,
        };
        let task = match self.state.tasks.get(task_id).cloned() {
            Some(mut t) => {
                t.rev += 1;
                t.barrier = t.rev;
                t.state = TaskState::WaitingApproval;
                t.reason = "approval needed".into();
                t
            }
            None => Task {
                id: task_id.to_owned(),
                rev: 1,
                barrier: 1,
                state: TaskState::WaitingApproval,
                reason: "approval needed".into(),
                session: session.to_owned(),
                creator: creator_device.to_owned(),
                submit_command: format!("approval-seed-{approval_id}"),
                input: String::new(),
                base: String::new(),
                needs: vec![],
                pinned_runner: None,
                retry_safe: false,
                reserved: 0,
                fence: 0,
                active_attempt: None,
                last_attempt: None,
                unproven: Default::default(),
                auto_retries: 0,
                cancel_requested: false,
                pause_requested: false,
                needs_review: false,
                checkpoint: String::new(),
                manifest: String::new(),
                queue_no: 0,
                next_input: 1,
                inputs_read: 0,
            },
        };

        feed_state.seq += 1;
        let ev = v1::Event {
            feed: feed_name.clone(),
            generation: feed_state.generation,
            seq: feed_state.seq,
            cause: approval_id.clone(),
            kind: Some(Kind::ApprovalChanged(v1::ApprovalChanged {
                approval: approval_id.clone(),
                action_id: action_id.to_owned(),
                task: task_id.to_owned(),
                state: ApprovalState::Pending as i32,
                kind: effect.kind.clone(),
                target: effect.target.clone(),
                expected_old: effect.expected_old.clone(),
                params_digest: params_digest.to_vec(),
                policy_generation: approval.policy_generation,
                expires_at_ms: approval.expires_at_wall_ms,
            })),
        };
        events.push(ev.clone());

        changes.push(Change::Workspace(ws));
        changes.push(Change::Task(task));
        changes.push(Change::Effect(effect));
        changes.push(Change::Approval(approval.clone()));
        changes.push(Change::Feed(feed_name, feed_state));
        changes.push(Change::Event(ev));

        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        for c in &changes {
            persist(&tx, c, now)?;
        }
        tx.execute(
            "INSERT OR REPLACE INTO approval_meta (approval_id, title, summary, diff_preview)
             VALUES (?1, ?2, ?3, ?4)",
            params![approval_id, title, summary, diff_preview],
        )?;
        tx.commit()?;
        changes.iter().for_each(|c| self.state.apply(c));
        Ok((approval, events))
    }
}

fn record_device_revocations(
    tx: &Transaction<'_>,
    prev_state: &HomeState,
    changes: &[Change],
) -> Result<()> {
    let new_pg = changes
        .iter()
        .find_map(|c| match c {
            Change::Workspace(w) => Some(w.policy_generation),
            _ => None,
        })
        .unwrap_or_else(|| prev_state.workspace.as_ref().map_or(0, |w| w.policy_generation));
    if new_pg == 0 {
        return Ok(());
    }

    let collect_known_sessions = |tx: &Transaction<'_>| -> Result<BTreeSet<String>> {
        let mut known = BTreeSet::new();
        known.insert("main".to_owned());
        for t in prev_state.tasks.values() {
            if !t.session.is_empty() {
                known.insert(t.session.clone());
            }
        }
        for name in prev_state.feeds.keys() {
            if let Ok(Feed::Session(s)) = name.parse::<Feed>() {
                known.insert(s);
            }
        }
        let mut st = tx.prepare_cached("SELECT DISTINCT session FROM object_session_ref")?;
        let rows = st.query_map([], |r| r.get::<_, String>(0))?;
        for r in rows {
            let s = r?;
            if !s.is_empty() {
                known.insert(s);
            }
        }
        Ok(known)
    };

    let upsert_rev = |tx: &Transaction<'_>, dev_id: &str, sess: &str, pg: u64| -> Result<()> {
        tx.prepare_cached(
            "INSERT INTO device_session_revocation (device_id, session, last_revoked_gen)
             VALUES (?1, ?2, ?3)
             ON CONFLICT (device_id, session) DO UPDATE SET
               last_revoked_gen = MAX(last_revoked_gen, excluded.last_revoked_gen)",
        )?
        .execute(params![dev_id, sess, pg as i64])?;
        Ok(())
    };

    for c in changes {
        let Change::Device(new_dev) = c else { continue };
        let Some(old_dev) = prev_state.devices.get(&new_dev.id) else {
            continue;
        };
        if !old_dev.revoked && new_dev.revoked {
            let mut revoked_set = collect_known_sessions(tx)?;
            if let Access::Only(old_only) = &old_dev.access {
                revoked_set.extend(old_only.iter().cloned());
            }
            for s in revoked_set {
                upsert_rev(tx, &new_dev.id, &s, new_pg)?;
            }
            if matches!(old_dev.access, Access::All) {
                tx.prepare_cached(
                    "INSERT OR REPLACE INTO device_narrow_event (device_id, policy_gen, kept_sessions_json)
                     VALUES (?1, ?2, '[]')",
                )?
                .execute(params![new_dev.id, new_pg as i64])?;
            }
            continue;
        }
        if new_dev.revoked {
            continue;
        }
        match (&old_dev.access, &new_dev.access) {
            (Access::Only(old_set), Access::Only(new_set)) => {
                for s in old_set {
                    if !s.is_empty() && !new_set.contains(s) {
                        upsert_rev(tx, &new_dev.id, s, new_pg)?;
                    }
                }
            }
            (Access::All, Access::Only(new_set)) => {
                let mut kept: Vec<String> = new_set
                    .iter()
                    .filter(|s| !s.is_empty())
                    .cloned()
                    .collect();
                kept.sort();
                let kept_json = serde_json::to_string(&kept)?;
                tx.prepare_cached(
                    "INSERT OR REPLACE INTO device_narrow_event (device_id, policy_gen, kept_sessions_json)
                     VALUES (?1, ?2, ?3)",
                )?
                .execute(params![new_dev.id, new_pg as i64, kept_json])?;
                for s in collect_known_sessions(tx)? {
                    if !new_set.contains(&s) {
                        upsert_rev(tx, &new_dev.id, &s, new_pg)?;
                    }
                }
            }
            (Access::Only(_), Access::All) | (Access::All, Access::All) => {}
        }
    }
    Ok(())
}

fn persist(tx: &Transaction<'_>, c: &Change, now: Now) -> Result<()> {
    match c {
        Change::Workspace(w) => {
            tx.prepare_cached("INSERT OR REPLACE INTO workspace (id, body) VALUES (1, ?1)")?
                .execute([json(w)?])?;
        }
        Change::Device(d) => {
            tx.prepare_cached("INSERT OR REPLACE INTO device (id, body) VALUES (?1, ?2)")?
                .execute(params![d.id, json(d)?])?;
        }
        Change::Task(t) => {
            tx.prepare_cached("INSERT OR REPLACE INTO task (id, rev, state, body) VALUES (?1, ?2, ?3, ?4)")?
                .execute(params![t.id, t.rev as i64, t.state as i32, json(t)?])?;
            if is_terminal(t.state) {
                tx.prepare_cached("DELETE FROM input WHERE task = ?1")?.execute([&t.id])?;
            }
        }
        Change::Attempt(a) => {
            tx.prepare_cached("INSERT OR REPLACE INTO attempt (id, task, body) VALUES (?1, ?2, ?3)")?
                .execute(params![a.id, a.task, json(a)?])?;
        }
        Change::Receipt(r) => {
            // Plain INSERT: a second receipt for one command must fail loudly.
            tx.prepare_cached("INSERT INTO receipt (device, command_id, body) VALUES (?1, ?2, ?3)")?
                .execute(params![r.device, r.command_id, json(r)?])?;
        }
        Change::Effect(e) => {
            tx.prepare_cached("INSERT OR REPLACE INTO effect (id, body) VALUES (?1, ?2)")?
                .execute(params![e.action_id, json(e)?])?;
        }
        Change::Approval(a) => {
            tx.prepare_cached("INSERT OR REPLACE INTO approval (id, body) VALUES (?1, ?2)")?
                .execute(params![a.id, json(a)?])?;
        }
        Change::CancelMark(m) => {
            tx.prepare_cached("INSERT OR IGNORE INTO cancel_mark (body) VALUES (?1)")?.execute([json(m)?])?;
        }
        Change::Input(i) => {
            tx.prepare_cached("INSERT INTO input (task, no, body) VALUES (?1, ?2, ?3)")?.execute(params![
                i.task,
                i.no as i64,
                json(i)?
            ])?;
        }
        Change::Feed(name, f) => {
            tx.prepare_cached("INSERT OR REPLACE INTO feed (name, body) VALUES (?1, ?2)")?
                .execute(params![name, json(f)?])?;
        }
        Change::Block(b) => {
            tx.prepare_cached(
                "INSERT INTO block (session, ord, block_id, rev, author, attempt, sealed, deleted, len)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT (block_id) DO UPDATE SET
                   rev = excluded.rev, sealed = excluded.sealed,
                   deleted = excluded.deleted, len = excluded.len",
            )?
            .execute(params![
                b.session,
                b.ord as i64,
                b.id,
                b.rev as i64,
                b.author as i32,
                b.attempt,
                b.sealed,
                b.deleted,
                b.len as i64
            ])?;
        }
        Change::BlockText { block, text, .. } => {
            tx.prepare_cached("UPDATE block SET text = text || ?2 WHERE block_id = ?1")?
                .execute(params![block, text])?;
        }
        Change::EraseText { block } => {
            tx.prepare_cached("UPDATE block SET text = '' WHERE block_id = ?1")?.execute([block])?;
        }
        Change::Event(e) => {
            tx.prepare_cached("INSERT INTO event (feed, seq, at_ms, body) VALUES (?1, ?2, ?3, ?4)")?
                .execute(params![e.feed, e.seq as i64, now.wall_ms as i64, encode_event(e)])?;
            let block = match &e.kind {
                Some(Kind::BlockAppended(m)) => Some(&m.block_id),
                Some(Kind::BlockSealed(m)) => Some(&m.block_id),
                Some(Kind::BlockDeleted(m)) => Some(&m.block_id),
                _ => None,
            };
            if let Some(id) = block {
                tx.prepare_cached("UPDATE block SET last_seq = ?2 WHERE block_id = ?1")?
                    .execute(params![id, e.seq as i64])?;
            } else if let Some(key) = item_key(e) {
                tx.prepare_cached(
                    "INSERT OR REPLACE INTO item (feed, key, seq, body) VALUES (?1, ?2, ?3, ?4)",
                )?
                .execute(params![e.feed, key, e.seq as i64, encode_event(e)])?;
            }
        }
        Change::TrimEvents { feed, through } => {
            tx.prepare_cached("DELETE FROM event WHERE feed = ?1 AND seq <= ?2")?
                .execute(params![feed, *through as i64])?;
        }
        Change::Chunk { attempt, no, digest } => {
            tx.prepare_cached("INSERT INTO chunk (attempt, no, digest) VALUES (?1, ?2, ?3)")?
                .execute(params![attempt, *no as i64, &digest[..]])?;
        }
        Change::DropChunks { attempt } => {
            tx.prepare_cached("DELETE FROM chunk WHERE attempt = ?1")?.execute([attempt])?;
        }
        Change::Quarantine { attempt, manifest } => {
            tx.prepare_cached("INSERT OR IGNORE INTO quarantine (attempt, manifest) VALUES (?1, ?2)")?
                .execute([attempt, manifest])?;
        }
        Change::Liveness(..) => {}
    }
    Ok(())
}

fn load(conn: &Connection) -> Result<HomeState> {
    fn rows<T: DeserializeOwned>(conn: &Connection, sql: &str) -> Result<Vec<T>> {
        let mut st = conn.prepare(sql)?;
        let mut q = st.query([])?;
        let mut out = vec![];
        while let Some(r) = q.next()? {
            out.push(serde_json::from_str(r.get_ref(0)?.as_str().map_err(rusqlite::Error::from)?)?);
        }
        Ok(out)
    }
    let mut s = HomeState::default();
    let mut put = |c: Change| s.apply(&c);
    rows(conn, "SELECT body FROM workspace")?.into_iter().for_each(|x| put(Change::Workspace(x)));
    rows(conn, "SELECT body FROM device")?.into_iter().for_each(|x| put(Change::Device(x)));
    rows(conn, "SELECT body FROM task")?.into_iter().for_each(|x| put(Change::Task(x)));
    rows(conn, "SELECT body FROM attempt")?.into_iter().for_each(|x| put(Change::Attempt(x)));
    rows(conn, "SELECT body FROM receipt")?.into_iter().for_each(|x| put(Change::Receipt(x)));
    rows(conn, "SELECT body FROM effect")?.into_iter().for_each(|x| put(Change::Effect(x)));
    rows(conn, "SELECT body FROM approval")?.into_iter().for_each(|x| put(Change::Approval(x)));
    rows(conn, "SELECT body FROM cancel_mark")?.into_iter().for_each(|x| put(Change::CancelMark(x)));
    rows(conn, "SELECT body FROM input")?.into_iter().for_each(|x| put(Change::Input(x)));

    let mut st = conn.prepare("SELECT name, body FROM feed")?;
    let feeds = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
    for f in feeds {
        let (name, body) = f?;
        put(Change::Feed(name, serde_json::from_str(&body)?));
    }
    let mut st = conn.prepare(
        "SELECT block_id, session, ord, rev, author, attempt, len, sealed, deleted,
                CASE WHEN sealed THEN '' ELSE text END FROM block",
    )?;
    let mut q = st.query([])?;
    while let Some(r) = q.next()? {
        let meta = wovra_core::home::BlockMeta {
            id: r.get(0)?,
            session: r.get(1)?,
            ord: r.get::<_, i64>(2)? as u64,
            rev: r.get::<_, i64>(3)? as u64,
            author: v1::Author::try_from(r.get::<_, i32>(4)?).unwrap_or_default(),
            attempt: r.get(5)?,
            len: r.get::<_, i64>(6)? as u64,
            sealed: r.get(7)?,
            deleted: r.get(8)?,
        };
        let id = meta.id.clone();
        let text: String = r.get(9)?;
        put(Change::Block(meta));
        put(Change::BlockText { block: id, base: 0, text });
    }
    let mut st = conn.prepare("SELECT attempt, no, digest FROM chunk")?;
    let mut q = st.query([])?;
    while let Some(r) = q.next()? {
        let digest: Vec<u8> = r.get(2)?;
        put(Change::Chunk {
            attempt: r.get(0)?,
            no: r.get::<_, i64>(1)? as u64,
            digest: digest.try_into().map_err(|_| StoreError::Corrupt("chunk digest".into()))?,
        });
    }
    Ok(s)
}
