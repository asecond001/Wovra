use crate::{Durability, Fault, ObjectStore, Result, StoreError, open, serve};
use rusqlite::{Connection, Transaction, TransactionBehavior, params};
use serde::{Serialize, de::DeserializeOwned};
use std::path::{Path, PathBuf};
use wovra_core::{
    Now,
    home::{Change, Decision, HomeState, Identity, Input, is_terminal},
};
use wovra_protocol::{
    Feed, encode_event, item_key, thaw_command,
    v1::{self, ErrorCode, HomeMode, command, envelope::Body, event::Kind},
};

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
}

fn json<T: Serialize>(v: &T) -> Result<String> {
    Ok(serde_json::to_string(v)?)
}

impl HomeDb {
    /// `dir` holds `home.db` and `objects/`.
    pub fn open(dir: impl AsRef<Path>, durability: Durability) -> Result<Self> {
        let dir = dir.as_ref();
        std::fs::create_dir_all(dir)?;
        let conn = open(&dir.join("home.db"), durability, SCHEMA)?;
        let state = load(&conn)?;
        Ok(Self { conn, state, objects: ObjectStore::open(dir.join("objects"))?, fault: None })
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
            for c in &d.changes {
                persist(&tx, c, now)?;
            }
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
        self.conn.execute(
            "INSERT OR IGNORE INTO object (digest, size) VALUES (?1, ?2)",
            params![digest, bytes.len() as i64],
        )?;
        Ok(digest)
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
