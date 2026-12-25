use crate::{Durability, Fault, Result, StoreError, connect, open_readonly, schema_version, serve::WindowSummary};
use rusqlite::{Connection, OptionalExtension, Row, Transaction, TransactionBehavior, params};
use std::{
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

pub const REPLICA_SCHEMA_VERSION: i64 = 3;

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
        let mut conn = connect(path.as_ref(), durability)?;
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
        tx.commit()?;
        Ok(Self { conn, owner: owner.cloned(), fault: None })
    }

    /// The recorded owner, whoever that is by now.
    pub fn owner(&self) -> Result<Option<Owner>> {
        read_owner(&self.conn)
    }

    /// Opens an existing replica in read-only mode (`SQLITE_OPEN_READ_ONLY` +
    /// `PRAGMA query_only = ON`) for concurrent UI pagination off the writer thread.
    pub fn open_readonly(path: impl AsRef<Path>, owner: Option<&Owner>) -> Result<Self> {
        let conn = open_readonly(path.as_ref(), REPLICA_SCHEMA_VERSION)?;
        let db = Self { conn, owner: owner.cloned(), fault: None };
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

    /// Rows with content of a session; zero after revocation. The bare ids of superseded
    /// commands are not counted: they stay barred.
    pub fn residue(&self, session: &str) -> Result<usize> {
        let feed = Feed::session(session).to_string();
        let count = |t: &SqlTx<'_>| Ok(t.tx.query_row(
            "SELECT (SELECT COUNT(*) FROM block WHERE session = ?1)
                  + (SELECT COUNT(*) FROM coverage WHERE session = ?1)
                  + (SELECT COUNT(*) FROM draft WHERE session = ?1)
                  + (SELECT COUNT(*) FROM item WHERE feed = ?2)
                  + (SELECT COUNT(*) FROM stash WHERE feed = ?2)
                  + (SELECT COUNT(*) FROM intent WHERE json_extract(body, '$.session') = ?1)",
            [session, &feed],
            |r| r.get::<_, i64>(0),
        )?);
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
            let present_blocks: i64 = t.tx.prepare_cached(
                "SELECT COUNT(*) FROM block WHERE session = ?1 AND present = 1",
            )?.query_row([session], |r| r.get(0))?;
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

/// Open transaction implementing the storage side of the replica rules.
pub struct SqlTx<'a> {
    tx: Transaction<'a>,
}

fn read_owner(conn: &Connection) -> Result<Option<Owner>> {
    let row = |r: &Row<'_>| Ok(Owner { account_id: r.get(0)?, workspace_id: r.get(1)? });
    Ok(conn.prepare_cached("SELECT account_id, workspace_id FROM owner")?.query_row([], row).optional()?)
}

fn require_owner(conn: &Connection, expected: Option<&Owner>) -> Result<()> {
    if read_owner(conn)?.as_ref() == expected { Ok(()) } else { Err(StoreError::OtherOwner) }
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
    /// 0-based index of `ord` among currently present blocks in `session`.
    pub fn present_rank_before(&self, session: &str, ord: u64) -> Result<u64> {
        let count: i64 = self
            .tx
            .prepare_cached(
                "SELECT COUNT(*) FROM block WHERE session = ?1 AND present = 1 AND ord < ?2",
            )?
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
                "INSERT OR REPLACE INTO feed (name, generation, seq, subscription, ready, locked)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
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

    fn put_item(&mut self, feed: &str, key: &str, e: &v1::Event) -> Result<()> {
        self.tx
            .prepare_cached(
                "INSERT INTO item (feed, key, seq, body) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (feed, key) DO UPDATE SET seq = excluded.seq, body = excluded.body
                 WHERE excluded.seq > item.seq",
            )?
            .execute(params![feed, key, e.seq as i64, encode_event(e)])?;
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
        }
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
        Ok(self.tx.prepare_cached("SELECT 1 FROM superseded_commands WHERE command_id = ?1")?.exists([command_id])?)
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
}
