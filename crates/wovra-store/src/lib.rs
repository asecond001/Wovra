//! SQLite persistence for Home, Replica and Runner.
//!
//! Each database has one writer. Changes from one decision commit in one
//! transaction, and nothing is acknowledged before that commit returns.

mod backup;
mod effect_exec;
mod fts;
mod home;
mod home_schema;
mod jobs;
mod m1_migrate;
mod objects;
mod private;
mod queue;
mod replica;
mod restore;
mod runner;
mod serve;
mod snapshot;
mod util;

pub use backup::{
    BackupCreateSummary, BackupVerifySummary, GC_GRACE_MS, RecursiveClosureCheck, RestoreFaultForTest,
    collect_recursive_object_closure, create_encrypted_backup, restore_encrypted_backup,
    restore_encrypted_backup_with_fault_for_test, verify_encrypted_backup,
};
pub use effect_exec::ExternalSend;
pub use home::{
    ApprovalMeta, CheckedRevokeOutcome, CommitVerificationOutcome, CommitVerificationParams, HomeDb,
    HomeDeviceRecord, IsolationProofRecord, M3TaskMeta, ObjectKind, PairingInviteRecord, RelayTicketRecord,
    RestoreOrigin, RevokeTargetCheck, SealSuccessorOutcome, TicketRelay, VerificationAssignment,
    VerifyRenewOutcome, home_device_records, home_persisted_id,
};
pub use jobs::{
    CancelTarget, DeviceHost, DispatchRequest, HostChoice, JobRefusal, JobRenewOutcome, JobReport, JobResult,
    NewVerificationJob, OnlineVerifier, PathLock, ReleaseEvidence, ReleaseOutcome, ReportAck, RunnerSlot,
    UnprovenStop, VerificationAssignmentView, VerificationJob, VerificationJobIdentity, VerificationJobKind,
    VerificationJobLease, VerificationJobState, VerificationTrust, VerifierEligibility, VerifierFacts,
    WorkspacePolicy, compute_test_digest, host_fingerprint, job_result_digest,
};
pub use m1_migrate::{
    ArchivedM1Graph, LocalQuarantineItem, M1MigrationBlocker, M1MigrationFault, M1MigrationOutcome,
    M1MigrationReport, ScopeMigrationCounts, migrate_m1_db_scope_first, migrate_m1_db_scope_first_with_fault,
};
pub use objects::ObjectStore;
pub use private::{
    DirMasterKeyStore, MasterKeyStore, MemoryMasterKeyStore, PRIVATE_SCHEMA_VERSION, PrivateAuditRow,
    PrivateDestroyFault, PrivateGrantRecord, PrivateImportLedgerSummary, PrivateImportRowEntry,
    PrivateMemoryDb, PrivateMemoryInput, PrivateMemoryPayload, PrivateMemoryRecord, PrivateMemoryRefusal,
    PrivateProposalInput, PrivateProposalPayload, PrivateProposalRecord,
};
pub use queue::WriteQueue;
pub use replica::{
    CachedApproval, CachedApprovalV2, CachedObject, DeviceState, HomeLineage, OfflineGrant, Owner, Page,
    REPLICA_SCHEMA_VERSION, ReplicaBinding, ReplicaDb, ReplicaOrigin, SessionPolicyRow, SessionStats, SqlTx,
    TaskProjection, home_lineage, replica_origin,
};
pub use restore::{
    Resolution, RestoreItem, RestoreReconcile, RestoreReconciled, RestoreRefusal, RestoreResolution,
    RestoreResult, RestoreStage,
};
pub use runner::RunnerDb;
pub use serve::{HomeReader, serve, window_digest};
pub use snapshot::{
    SNAPSHOT_MAX_PAGE_BYTES, SnapshotExternalItemRef, SnapshotManifest, SnapshotPage, SnapshotRefusal,
    StageDiscard, StageOutcome,
};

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
    /// Does not say whose it is.
    #[error("this replica belongs to another account or workspace")]
    OtherOwner,
    #[error(
        "this replica holds drafts or commands but does not say whose they are; it has to be claimed explicitly"
    )]
    Unclaimed,
    /// Another Home writer superseded this instance's generation.
    #[error("stale Home writer generation (expected {expected}, actual {actual})")]
    StaleWriter { expected: u64, actual: u64 },
    /// A test-injected crash. The handle is dead; reopen the database.
    #[error("injected crash {0:?}")]
    Crashed(Fault),
}

/// Version of `home.db`. Every database counts its own: see also [`RUNNER_SCHEMA_VERSION`],
/// [`REPLICA_SCHEMA_VERSION`] and [`PRIVATE_SCHEMA_VERSION`].
pub const HOME_SCHEMA_VERSION: i64 = 3;

/// Version of `runner.db`.
pub const RUNNER_SCHEMA_VERSION: i64 = 2;

/// Former common version of the Home and Runner databases, kept so that existing callers build.
#[doc(hidden)]
pub const SUPPORTED_SCHEMA_VERSION: i64 = HOME_SCHEMA_VERSION;

impl StoreError {
    /// True when the error indicates a corrupt or non-SQLite database file.
    pub fn is_corrupt(&self) -> bool {
        match self {
            StoreError::Corrupt(_) => true,
            StoreError::Sqlite(rusqlite::Error::SqliteFailure(err, _)) => {
                matches!(err.code, rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase)
            }
            _ => false,
        }
    }

    /// True when the error indicates the local disk or quota is exhausted.
    pub fn is_disk_full(&self) -> bool {
        match self {
            StoreError::Sqlite(rusqlite::Error::SqliteFailure(err, _)) => {
                err.code == rusqlite::ErrorCode::DiskFull
            }
            StoreError::Io(e) => {
                e.kind() == std::io::ErrorKind::StorageFull || matches!(e.raw_os_error(), Some(28 | 69 | 112))
            }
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

/// The stored version, if this build can handle it. 0 is an empty database.
fn schema_version(conn: &Connection, supported: i64) -> Result<i64> {
    match conn.query_row("PRAGMA user_version", [], |r| r.get(0))? {
        found if found > supported => Err(StoreError::NewerSchema { found, supported }),
        found if found < 0 => Err(StoreError::Corrupt(format!("invalid negative schema version {found}"))),
        found => Ok(found),
    }
}

/// Generous SQLite busy timeout so concurrent opens/readers never fail with `SQLITE_BUSY`
/// under sustained `Durability::Full` writes on slower virtualized disks (e.g. Windows CI).
pub(crate) const SQLITE_BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

fn connect(path: &Path, durability: Durability) -> Result<Connection> {
    let conn = Connection::open(path)?;
    conn.busy_timeout(SQLITE_BUSY_TIMEOUT)?;
    // Read current journal_mode first (read-only query, acquires NO write lock).
    // Only invoke `PRAGMA journal_mode = WAL` (which takes an exclusive lock even when already
    // in WAL mode) if the database is not yet in WAL mode!
    let current_mode: String = conn.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
    if !current_mode.eq_ignore_ascii_case("wal") {
        let mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(StoreError::Corrupt(format!("WAL unavailable, got {mode}")));
        }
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
    Ok(conn)
}

pub(crate) fn open_readonly(path: &Path, version: i64) -> Result<Connection> {
    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags)?;
    conn.busy_timeout(SQLITE_BUSY_TIMEOUT)?;
    conn.execute_batch("PRAGMA query_only = ON; PRAGMA cache_size = -16000;")?;
    conn.set_prepared_statement_cache_capacity(128);
    match schema_version(&conn, version)? {
        v if v == version => Ok(conn),
        v => Err(StoreError::Corrupt(format!("unexpected schema version {v} in read-only replica"))),
    }
}

/// Whether a Home that is restored can be called that.
pub(crate) fn check_home_id(id: &str) -> Result<()> {
    if wovra_protocol::is_home_id(id) {
        return Ok(());
    }
    Err(StoreError::Corrupt(
        "ERR_HOME_ID_INVALID: no device can connect to a Home of that name; use 1 to 64 of the characters A-Z a-z 0-9 - _ . : / #".into(),
    ))
}

/// Moves the WAL into the database and truncates it. Erased rows are zeroed in the
/// main file by `secure_delete`, but their old images stay in the WAL until then.
/// Returns false when a reader blocked it; try again later.
fn scrub(conn: &Connection) -> Result<bool> {
    let busy: i64 = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))?;
    Ok(busy == 0)
}
