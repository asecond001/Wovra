//! SQLite persistence for Home, Replica and Runner.
//!
//! Each database has one writer. Changes from one decision commit in one
//! transaction, and nothing is acknowledged before that commit returns.

mod home;
mod objects;
mod queue;
mod replica;
mod runner;
mod serve;

pub use home::HomeDb;
pub use objects::ObjectStore;
pub use queue::WriteQueue;
pub use replica::{Page, ReplicaDb, SessionStats, SqlTx};
pub use runner::RunnerDb;
pub use serve::{HomeReader, serve, window_digest};

use rusqlite::Connection;
use std::path::Path;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("stored record: {0}")]
    Json(#[from] serde_json::Error),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("protocol: {0}")]
    Protocol(#[from] wovra_protocol::ProtocolError),
    #[error("corrupt database: {0}")]
    Corrupt(String),
    #[error("database schema version {found} is newer than supported version {supported}")]
    NewerSchema { found: i64, supported: i64 },
    /// A test-injected crash. The handle is dead; reopen the database.
    #[error("injected crash {0:?}")]
    Crashed(Fault),
}

pub const SUPPORTED_SCHEMA_VERSION: i64 = 1;

impl StoreError {
    /// True when the error indicates a corrupt or non-SQLite database file.
    pub fn is_corrupt(&self) -> bool {
        match self {
            StoreError::Corrupt(_) => true,
            StoreError::Sqlite(rusqlite::Error::SqliteFailure(err, _)) => matches!(
                err.code,
                rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase
            ),
            _ => false,
        }
    }
}

pub type Result<T> = std::result::Result<T, StoreError>;

/// Crash points for fault tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// The transaction is lost.
    BeforeCommit,
    /// The transaction is durable but nobody was told.
    AfterCommit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Durability {
    /// `synchronous = FULL`, and on macOS a real cache flush (`F_FULLFSYNC`).
    /// Survives power loss. The only mode for real data.
    #[default]
    Full,
    /// `synchronous = FULL` with plain fsync. On macOS the drive may still hold
    /// the data in its cache. Provided for measurement.
    FullNoBarrier,
    /// No syncing. Survives a process crash but not power loss. Simulation only.
    Off,
}

fn open(path: &Path, durability: Durability, schema: &str) -> Result<Connection> {
    let conn = Connection::open(path)?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    let mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))?;
    if mode != "wal" {
        return Err(StoreError::Corrupt(format!("WAL unavailable, got {mode}")));
    }
    let (sync, barrier) = match durability {
        Durability::Full => ("FULL", "ON"),
        Durability::FullNoBarrier => ("FULL", "OFF"),
        Durability::Off => ("OFF", "OFF"),
    };
    // secure_delete: erased text must not linger in free pages.
    conn.execute_batch(&format!(
        "PRAGMA synchronous = {sync};
         PRAGMA fullfsync = {barrier};
         PRAGMA checkpoint_fullfsync = {barrier};
         PRAGMA secure_delete = ON;
         PRAGMA foreign_keys = ON;
         PRAGMA cache_size = -16000;"
    ))?;
    conn.set_prepared_statement_cache_capacity(128);
    let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    match version {
        0 => conn.execute_batch(&format!(
            "BEGIN IMMEDIATE; {schema} PRAGMA user_version = {SUPPORTED_SCHEMA_VERSION}; COMMIT;"
        ))?,
        v if v == SUPPORTED_SCHEMA_VERSION => {}
        v if v > SUPPORTED_SCHEMA_VERSION => {
            return Err(StoreError::NewerSchema { found: v, supported: SUPPORTED_SCHEMA_VERSION });
        }
        v => return Err(StoreError::Corrupt(format!("invalid negative schema version {v}"))),
    }
    Ok(conn)
}

pub(crate) fn open_readonly(path: &Path) -> Result<Connection> {
    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags)?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    conn.execute_batch("PRAGMA query_only = ON; PRAGMA cache_size = -16000;")?;
    conn.set_prepared_statement_cache_capacity(128);
    let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    match version {
        v if v == SUPPORTED_SCHEMA_VERSION => Ok(conn),
        v if v > SUPPORTED_SCHEMA_VERSION => {
            Err(StoreError::NewerSchema { found: v, supported: SUPPORTED_SCHEMA_VERSION })
        }
        v => Err(StoreError::Corrupt(format!("unexpected schema version {v} in read-only replica"))),
    }
}

/// Moves the WAL into the database and truncates it. Erased rows are zeroed in the
/// main file by `secure_delete`, but their old images stay in the WAL until then.
/// Returns false when a reader blocked it; try again later.
fn scrub(conn: &Connection) -> Result<bool> {
    let busy: i64 = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))?;
    Ok(busy == 0)
}
