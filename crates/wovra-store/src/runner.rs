use crate::{
    Durability, Fault, RUNNER_SCHEMA_VERSION, Result, StoreError, connect, schema_version, util::immediate,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::path::Path;
use wovra_core::runner::{RunnerInput, RunnerOut, RunnerState};

const SCHEMA: &str = "
CREATE TABLE home (id INTEGER PRIMARY KEY CHECK (id = 1), home_id TEXT NOT NULL, epoch INTEGER NOT NULL);
CREATE TABLE run (attempt TEXT PRIMARY KEY, body TEXT NOT NULL) WITHOUT ROWID;
";

/// Added in version 2: assignments of verification jobs, what was reported about them, and
/// publications under way.
const SCHEMA_2: &str = "
CREATE TABLE job_run (assignment_id TEXT PRIMARY KEY CHECK (assignment_id <> ''), job_gen INTEGER NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('leased', 'claimed', 'running', 'stopping', 'exited', 'reported')), workdir_nonce TEXT NOT NULL,
  claim_echo TEXT, stop_deadline INTEGER, pid INTEGER, pid_start TEXT) WITHOUT ROWID;
CREATE TABLE job_tombstone (assignment_id TEXT PRIMARY KEY, at_ms INTEGER NOT NULL) WITHOUT ROWID;
CREATE INDEX job_tombstone_age ON job_tombstone (at_ms);
CREATE TABLE job_report (assignment_id TEXT PRIMARY KEY, result_digest BLOB NOT NULL, body TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE publish_intent (effect_id TEXT NOT NULL, send_gen INTEGER NOT NULL, binding_json TEXT NOT NULL, state TEXT NOT NULL,
  PRIMARY KEY (effect_id, send_gen)) WITHOUT ROWID;
";

/// How many closed assignments are remembered.
const TOMBSTONES: i64 = 2048;

fn open(path: &Path, durability: Durability) -> Result<Connection> {
    let conn = connect(path, durability)?;
    if schema_version(&conn, RUNNER_SCHEMA_VERSION)? < RUNNER_SCHEMA_VERSION {
        let tx = immediate(&conn)?;
        let version = schema_version(&tx, RUNNER_SCHEMA_VERSION)?;
        if version < 1 {
            tx.execute_batch(SCHEMA)?;
        }
        if version < 2 {
            tx.execute_batch(SCHEMA_2)?;
            tx.pragma_update(None, "user_version", RUNNER_SCHEMA_VERSION)?;
        }
        tx.commit()?;
    }
    Ok(conn)
}

/// Durable claim ledger. A launch is returned only after its record committed.
pub struct RunnerDb {
    conn: Connection,
    state: RunnerState,
    fault: Option<Fault>,
}

impl RunnerDb {
    pub fn open(path: impl AsRef<Path>, device: &str, durability: Durability) -> Result<Self> {
        let conn = open(path.as_ref(), durability)?;
        let mut state = RunnerState::new(device);
        state.home = conn
            .query_row("SELECT home_id, epoch FROM home", [], |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u64)))
            .optional()?;
        {
            let mut st = conn.prepare("SELECT attempt, body FROM run")?;
            let mut q = st.query([])?;
            while let Some(r) = q.next()? {
                let body: String = r.get(1)?;
                state.runs.insert(r.get(0)?, serde_json::from_str(&body)?);
            }
        }
        Ok(Self { conn, state, fault: None })
    }

    pub fn state(&self) -> &RunnerState {
        &self.state
    }

    /// Remembers that an assignment is closed, so that a lease that arrives late is refused.
    pub fn close_assignment(&mut self, assignment_id: &str, at_ms: u64) -> Result<()> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT OR IGNORE INTO job_tombstone VALUES (?1, ?2)",
            params![assignment_id, at_ms as i64],
        )?;
        tx.execute(
            "DELETE FROM job_tombstone WHERE assignment_id IN
               (SELECT assignment_id FROM job_tombstone ORDER BY at_ms DESC, assignment_id LIMIT -1 OFFSET ?1)",
            [TOMBSTONES],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn is_closed(&self, assignment_id: &str) -> Result<bool> {
        Ok(self
            .conn
            .prepare_cached("SELECT 1 FROM job_tombstone WHERE assignment_id = ?1")?
            .exists([assignment_id])?)
    }

    /// Keeps a report until Home has answered it.
    pub fn save_report(&mut self, assignment_id: &str, result_digest: &[u8], body: &str) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO job_report VALUES (?1, ?2, ?3)",
            params![assignment_id, result_digest, body],
        )?;
        Ok(())
    }

    /// Reports without an answer, as `(assignment, digest, body)`. To be sent again after a restart.
    pub fn pending_reports(&self) -> Result<Vec<(String, Vec<u8>, String)>> {
        let mut st = self
            .conn
            .prepare("SELECT assignment_id, result_digest, body FROM job_report ORDER BY assignment_id")?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn report_answered(&mut self, assignment_id: &str) -> Result<()> {
        self.conn.execute("DELETE FROM job_report WHERE assignment_id = ?1", [assignment_id])?;
        Ok(())
    }

    pub fn inject(&mut self, fault: Fault) {
        self.fault = Some(fault);
    }

    /// After any error, drop this handle and reopen: memory is ahead of disk.
    pub fn step(&mut self, input: RunnerInput, now: u64) -> Result<RunnerOut> {
        let home = self.state.home.clone();
        let out = self.state.step(input, now);
        if out.dirty.is_empty() && home == self.state.home {
            return Ok(out);
        }
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for id in &out.dirty {
            if let Some(run) = self.state.runs.get(id) {
                tx.prepare_cached("INSERT OR REPLACE INTO run (attempt, body) VALUES (?1, ?2)")?
                    .execute(params![id, serde_json::to_string(run)?])?;
            }
        }
        if let (true, Some((id, epoch))) = (home != self.state.home, &self.state.home) {
            tx.execute(
                "INSERT OR REPLACE INTO home (id, home_id, epoch) VALUES (1, ?1, ?2)",
                params![id, *epoch as i64],
            )?;
        }
        if self.fault == Some(Fault::BeforeCommit) {
            return Err(StoreError::Crashed(Fault::BeforeCommit));
        }
        tx.commit()?;
        if self.fault == Some(Fault::AfterCommit) {
            return Err(StoreError::Crashed(Fault::AfterCommit));
        }
        Ok(out)
    }
}
