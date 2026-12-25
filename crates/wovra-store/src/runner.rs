use crate::{Durability, Fault, Result, StoreError, open};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::path::Path;
use wovra_core::runner::{RunnerInput, RunnerOut, RunnerState};

const SCHEMA: &str = "
CREATE TABLE home (id INTEGER PRIMARY KEY CHECK (id = 1), home_id TEXT NOT NULL, epoch INTEGER NOT NULL);
CREATE TABLE run (attempt TEXT PRIMARY KEY, body TEXT NOT NULL) WITHOUT ROWID;
";

/// Durable claim ledger. A launch is returned only after its record committed.
pub struct RunnerDb {
    conn: Connection,
    state: RunnerState,
    fault: Option<Fault>,
}

impl RunnerDb {
    pub fn open(path: impl AsRef<Path>, device: &str, durability: Durability) -> Result<Self> {
        let conn = open(path.as_ref(), durability, SCHEMA)?;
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
