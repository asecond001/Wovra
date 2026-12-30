use crate::{Durability, Fault, ObjectStore, Result, StoreError, home_schema::open_home, serve};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};
use wovra_core::{
    Now,
    home::{
        Access, Approval, Change, Clearance, Decision, Device, Effect, HomeState, Identity, Input, Receipt,
        Role, Task, is_terminal,
    },
};
use wovra_protocol::{
    Feed, encode_event, item_key, sha256, thaw_command,
    v1::{
        self, ApprovalState, EffectState, ErrorCode, HomeMode, TaskState, command, envelope::Body,
        event::Kind,
    },
};

/// Tables that came without a version of their own. A database of the current version may have been
/// written before them, so `ensure_device_history` looks after them whenever one is opened.
const DEVICE_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS home_relay_state (
    home_id TEXT PRIMARY KEY,
    sync_seq INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS home_relay_ticket (
    home_id TEXT NOT NULL,
    ticket_id TEXT NOT NULL,
    device_id TEXT,
    body TEXT NOT NULL,
    PRIMARY KEY (home_id, ticket_id)
) WITHOUT ROWID;
-- Every relay that was ever told to let a ticket through, and the policy generation with which it
-- confirmed that the ticket is revoked. Only that relay can confirm it, whichever is used now.
-- An empty relay_url stands for one nobody wrote down, from before this table existed.
CREATE TABLE IF NOT EXISTS home_ticket_relay (
    home_id TEXT NOT NULL,
    ticket_id TEXT NOT NULL,
    relay_url TEXT NOT NULL,
    confirmed_generation INTEGER,
    PRIMARY KEY (home_id, ticket_id, relay_url)
) WITHOUT ROWID;
-- What a device said about itself when it was paired. Pairing sessions are deleted soon after.
CREATE TABLE IF NOT EXISTS home_device_detail (
    device_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    ed25519_pubkey TEXT NOT NULL
) WITHOUT ROWID;
-- With which policy generation a device was revoked first. Later changes of the policy, also for
-- other devices, do not change it.
CREATE TABLE IF NOT EXISTS home_device_revocation (
    device_id TEXT PRIMARY KEY,
    policy_generation INTEGER NOT NULL
) WITHOUT ROWID;
";

pub(crate) const M2_EXTRA_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS external_effect_origin (
    task_id TEXT NOT NULL,
    origin_call_id TEXT NOT NULL,
    durable_call_seq INTEGER NOT NULL,
    effect_id TEXT NOT NULL UNIQUE REFERENCES effect_v2(effect_id),
    attempt_id TEXT NOT NULL,
    PRIMARY KEY (task_id, origin_call_id, durable_call_seq)
) WITHOUT ROWID;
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
CREATE TABLE IF NOT EXISTS m3_task_meta (
    task_id TEXT PRIMARY KEY,
    body TEXT NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS home_restore_origin (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    old_home_id TEXT NOT NULL,
    old_home_epoch INTEGER NOT NULL,
    old_home_sealed INTEGER NOT NULL DEFAULT 0,
    restore_instance_id TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS m3_verification_assignment (
    task_id TEXT PRIMARY KEY,
    attempt_id TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    rev INTEGER NOT NULL,
    executor_device_id TEXT NOT NULL,
    assigned_verifier_device_id TEXT,
    verifier_pinned TEXT,
    manifest_digest TEXT NOT NULL,
    manifest_json TEXT NOT NULL,
    dispatched_at_ms INTEGER NOT NULL DEFAULT 0,
    evidence_json TEXT,
    assignment_id TEXT NOT NULL DEFAULT ''
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS object_kind (
    digest TEXT PRIMARY KEY,
    kind TEXT NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS home_isolation_proof (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    old_home_id TEXT NOT NULL,
    old_home_epoch INTEGER NOT NULL,
    proof_kind TEXT NOT NULL,
    proof_json TEXT NOT NULL,
    confirmed_at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS m3_verify_receipt (
    task_id TEXT NOT NULL,
    attempt_id TEXT NOT NULL,
    verifier_device_id TEXT NOT NULL,
    passed INTEGER NOT NULL,
    evidence_json TEXT NOT NULL,
    committed_at_ms INTEGER NOT NULL,
    assignment_id TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (task_id, attempt_id, verifier_device_id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS home_sealed_successor (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    old_home_id TEXT NOT NULL,
    successor_home_id TEXT NOT NULL,
    successor_epoch INTEGER NOT NULL,
    successor_restore_instance_id TEXT NOT NULL DEFAULT '',
    sealed_at_epoch INTEGER NOT NULL,
    receipt_json TEXT NOT NULL
);
";

/// Outcome of atomically sealing an old Home for a single unique successor (P0-2).
#[derive(Debug)]
pub enum SealSuccessorOutcome {
    /// Old Home just transitioned to `Sealed` and durably bound `(successor_home_id, successor_restore_instance_id)`.
    SealedNewly { decision: Decision, receipt_json: String },
    /// Old Home was already bound to this exact successor restore instance; idempotently returns the same receipt.
    AlreadyBoundSameSuccessor { receipt_json: String },
    /// Old Home is already permanently bound to a DIFFERENT successor — refuses minting another receipt!
    ConflictBoundOtherSuccessor { bound_home_id: String, bound_epoch: u64, bound_restore_instance_id: String },
    /// Declaration did not supersede this Home (remains in its current mode).
    NotSealed { mode: HomeMode, decision: Decision },
}

/// Explicit content-addressed object classification used for typed recursive backup closure (P1-9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectKind {
    RawBlob,
    M3TaskPayload,
    RestrictedSnapshotManifest,
    ArtifactManifest,
    BaselineManifest,
    RootBundle,
    ComposedBundle,
    GraphPlan,
    CandidateBundle,
    ConflictManifest,
    IntegrationDiff,
    VerificationJobInput,
    VerificationJobResult,
    VerifyLog,
    SnapshotEvent,
    SnapshotBlock,
    EffectRequest,
    EffectApproval,
    EffectParams,
    EffectDiff,
    Checkpoint,
}

impl ObjectKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ObjectKind::RawBlob => "raw_blob",
            ObjectKind::M3TaskPayload => "m3_task_payload",
            ObjectKind::RestrictedSnapshotManifest => "restricted_snapshot_manifest",
            ObjectKind::ArtifactManifest => "artifact_manifest",
            ObjectKind::BaselineManifest => "baseline_manifest",
            ObjectKind::RootBundle => "root_bundle",
            ObjectKind::ComposedBundle => "composed_bundle",
            ObjectKind::GraphPlan => "graph_plan",
            ObjectKind::CandidateBundle => "candidate_bundle",
            ObjectKind::ConflictManifest => "conflict_manifest",
            ObjectKind::IntegrationDiff => "integration_diff",
            ObjectKind::VerificationJobInput => "verification_job_input",
            ObjectKind::VerificationJobResult => "verification_job_result",
            ObjectKind::VerifyLog => "verify_log",
            ObjectKind::SnapshotEvent => "snapshot_event",
            ObjectKind::SnapshotBlock => "snapshot_block",
            ObjectKind::EffectRequest => "effect_request",
            ObjectKind::EffectApproval => "effect_approval",
            ObjectKind::EffectParams => "effect_params",
            ObjectKind::EffectDiff => "effect_diff",
            ObjectKind::Checkpoint => "checkpoint",
        }
    }

    /// The kind of that name, or `None` if this build does not know it.
    pub fn parse_strict(s: &str) -> Option<Self> {
        Some(match s {
            "raw_blob" => ObjectKind::RawBlob,
            "m3_task_payload" => ObjectKind::M3TaskPayload,
            "restricted_snapshot_manifest" => ObjectKind::RestrictedSnapshotManifest,
            "artifact_manifest" => ObjectKind::ArtifactManifest,
            "baseline_manifest" => ObjectKind::BaselineManifest,
            "root_bundle" => ObjectKind::RootBundle,
            "composed_bundle" => ObjectKind::ComposedBundle,
            "graph_plan" => ObjectKind::GraphPlan,
            "candidate_bundle" => ObjectKind::CandidateBundle,
            "conflict_manifest" => ObjectKind::ConflictManifest,
            "integration_diff" => ObjectKind::IntegrationDiff,
            "verification_job_input" => ObjectKind::VerificationJobInput,
            "verification_job_result" => ObjectKind::VerificationJobResult,
            "verify_log" => ObjectKind::VerifyLog,
            "snapshot_event" => ObjectKind::SnapshotEvent,
            "snapshot_block" => ObjectKind::SnapshotBlock,
            "effect_request" => ObjectKind::EffectRequest,
            "effect_approval" => ObjectKind::EffectApproval,
            "effect_params" => ObjectKind::EffectParams,
            "effect_diff" => ObjectKind::EffectDiff,
            "checkpoint" => ObjectKind::Checkpoint,
            _ => return None,
        })
    }

    /// Like [`Self::parse_strict`], with an unknown kind read as a blob. Whoever follows
    /// references must not use this: an object of unknown kind may have some.
    pub fn parse(s: &str) -> Self {
        Self::parse_strict(s).unwrap_or(ObjectKind::RawBlob)
    }
}

/// Same as the default of the server, which takes assignments back after this time.
const LEGACY_LEASE_MS: u64 = 30_000;

/// Persisted cryptographic or operator isolation proof authorizing activation of a restored Home (P0-7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsolationProofRecord {
    pub old_home_id: String,
    pub old_home_epoch: u64,
    pub proof_kind: String,
    pub proof_json: String,
    pub confirmed_at_ms: u64,
}

/// Parameters for single-transaction atomic independent verification commit (P0-5).
#[derive(Debug, Clone)]
pub struct CommitVerificationParams {
    pub task_id: String,
    pub attempt_id: String,
    pub rev: u64,
    pub assignment_id: String,
    pub verifier_device_id: String,
    pub manifest_digest: String,
    pub result_commit_or_patch: String,
    pub passed: bool,
    pub exit_code: i32,
    pub log_object: Option<String>,
    pub summary: String,
}

/// Result of [`HomeDb::commit_verification_tx`].
#[derive(Debug)]
pub enum CommitVerificationOutcome {
    Committed(Decision),
    AlreadyCommitted,
}

/// Result of [`HomeDb::renew_verifier_assignment`] distinguishing malformed/mismatched
/// requests (which must NEVER trigger `VerifyCancel` against a live assignment) from
/// genuinely stale/superseded assignments (which may trigger targeted `VerifyCancel`) (R8 P1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyRenewOutcome {
    /// Exact active assignment matched and `dispatched_at_ms` was renewed.
    Renewed,
    /// Malformed or mismatched request (empty `assignment_id`, or `rev`/`attempt_id` mismatch
    /// while the same `(task_id, verifier_device_id, assignment_id)` is still LIVE on a
    /// `Verifying` task). Reject this frame only — NEVER send `VerifyCancel`!
    InvalidRequest,
    /// Non-empty `assignment_id` is genuinely stale (task left `Verifying`, assignment removed,
    /// or superseded by another `assignment_id` / verifier). Safe to push targeted `VerifyCancel`.
    AssignmentStale,
}

/// Persisted provenance of a backup-restored Home (P0-2, P0-8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreOrigin {
    pub old_home_id: String,
    pub old_home_epoch: u64,
    pub old_home_sealed: bool,
    #[serde(default)]
    pub restore_instance_id: String,
}

/// Persisted independent verification assignment bound to `(task, attempt, epoch, rev, manifest)` (P0-5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationAssignment {
    pub task_id: String,
    pub attempt_id: String,
    pub epoch: u64,
    pub rev: u64,
    pub executor_device_id: String,
    pub assigned_verifier_device_id: Option<String>,
    pub verifier_pinned: Option<String>,
    pub manifest_digest: String,
    pub manifest_json: String,
    pub dispatched_at_ms: u64,
    pub evidence_json: Option<String>,
    #[serde(default)]
    pub assignment_id: String,
}

/// M3 multi-machine routing, artifact manifest, and verification metadata persisted on Home.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct M3TaskMeta {
    pub task_id: String,
    pub engine: String,
    pub assigned_runner: Option<String>,
    pub verifier_runner: Option<String>,
    pub routing_reason: String,
    pub artifact_manifest_json: Option<String>,
    pub verification_status: String,
    pub created_at_ms: u64,
}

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
    pub(crate) home_dir: PathBuf,
    pub(crate) conn: Connection,
    pub(crate) state: HomeState,
    pub objects: ObjectStore,
    pub(crate) fault: Option<Fault>,
    pub(crate) run_gen: Option<u64>,
    /// How long an assignment of the previous interface lives without a renewal.
    pub(crate) legacy_lease_ms: u64,
}

fn is_sha256_hex_str(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn json<T: Serialize>(v: &T) -> Result<String> {
    Ok(serde_json::to_string(v)?)
}

pub(crate) fn verify_run_gen(tx: &Transaction<'_>, expected: Option<u64>) -> Result<()> {
    let Some(expected_gen) = expected else {
        return Ok(());
    };
    let actual: Option<i64> = tx
        .prepare_cached("SELECT run_gen FROM home_runtime_meta WHERE id = 1")?
        .query_row([], |r| r.get(0))
        .optional()?;
    let actual_gen = actual.unwrap_or(0) as u64;
    if actual_gen != expected_gen {
        return Err(StoreError::StaleWriter { expected: expected_gen, actual: actual_gen });
    }
    Ok(())
}

pub(crate) fn ensure_m2_migrations(conn: &Connection) -> Result<()> {
    let has_col = |table: &str, col: &str| -> Result<bool> {
        let mut st = conn.prepare(&format!("PRAGMA table_info({table})"))?;
        let names: Vec<String> =
            st.query_map([], |r| r.get::<_, String>(1))?.collect::<std::result::Result<_, _>>()?;
        Ok(names.iter().any(|n| n == col))
    };
    if !has_col("home_restore_origin", "restore_instance_id")? {
        conn.execute(
            "ALTER TABLE home_restore_origin ADD COLUMN restore_instance_id TEXT NOT NULL DEFAULT ''",
            [],
        )?;
    }
    if !has_col("home_sealed_successor", "successor_restore_instance_id")? {
        conn.execute(
            "ALTER TABLE home_sealed_successor ADD COLUMN successor_restore_instance_id TEXT NOT NULL DEFAULT ''",
            [],
        )?;
    }
    if !has_col("m3_verification_assignment", "assignment_id")? {
        conn.execute(
            "ALTER TABLE m3_verification_assignment ADD COLUMN assignment_id TEXT NOT NULL DEFAULT ''",
            [],
        )?;
    }
    if !has_col("m3_verify_receipt", "assignment_id")? {
        conn.execute("ALTER TABLE m3_verify_receipt ADD COLUMN assignment_id TEXT NOT NULL DEFAULT ''", [])?;
    }
    Ok(())
}

/// Creates what an earlier build of the same version did not have, and writes down what is not known
/// about its devices: a ticket without a relay on record was handed out for one that nobody can
/// name any more. That is not the same as a ticket no relay ever heard of.
pub(crate) fn ensure_device_history(conn: &Connection) -> Result<()> {
    const TICKETS: &str = "SELECT t.home_id, t.ticket_id, '', NULL FROM home_relay_ticket t
        WHERE t.device_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM home_ticket_relay r
            WHERE r.home_id = t.home_id AND r.ticket_id = t.ticket_id)";
    // The sessions a device lost with its revocation were recorded with the same generation. If
    // even that is missing, the current one is certainly not too early.
    const REVOKED: &str = "SELECT d.id, coalesce(
            (SELECT max(s.last_revoked_gen) FROM device_session_revocation s WHERE s.device_id = d.id),
            (SELECT json_extract(w.body, '$.policy_generation') FROM workspace w), 0)
        FROM device d WHERE json_extract(d.body, '$.revoked')
            AND NOT EXISTS (SELECT 1 FROM home_device_revocation r WHERE r.device_id = d.id)";
    let known: i64 = conn.query_row(
        "SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name IN
             ('home_relay_state', 'home_relay_ticket', 'home_ticket_relay', 'home_device_detail', 'home_device_revocation')",
        [],
        |r| r.get(0),
    )?;
    let missing = |rows: &str| -> Result<bool> {
        Ok(conn.query_row(&format!("SELECT EXISTS ({rows})"), [], |r| r.get(0))?)
    };
    if known == 5 && !missing(TICKETS)? && !missing(REVOKED)? {
        return Ok(());
    }
    let tx = crate::util::immediate(conn)?;
    tx.execute_batch(DEVICE_SCHEMA)?;
    tx.execute(&format!("INSERT OR IGNORE INTO home_ticket_relay {TICKETS}"), [])?;
    tx.execute(&format!("INSERT OR IGNORE INTO home_device_revocation {REVOKED}"), [])?;
    tx.commit()?;
    Ok(())
}

/// One device as its Home has it on record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HomeDeviceRecord {
    pub device_id: String,
    pub revoked: bool,
    /// Policy generation with which it was revoked first.
    pub revoked_generation: Option<u64>,
    /// Missing if it was paired before this was recorded.
    pub name: Option<String>,
    /// Base64url without padding.
    pub ed25519_pubkey: Option<String>,
    pub relay_ticket_id: Option<String>,
    /// The relays that let its ticket through, unless they confirmed that it is revoked.
    pub relays: Vec<TicketRelay>,
}

/// A relay that was told about the ticket of a device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketRelay {
    /// `None` if it was told before that was recorded. Nobody can confirm in its place.
    pub relay_url: Option<String>,
    /// Policy generation of the snapshot with which it confirmed the revocation.
    pub confirmed_generation: Option<u64>,
}

fn read_device_records(conn: &Connection) -> Result<Vec<HomeDeviceRecord>> {
    let has = |table: &str| -> Result<bool> {
        let sql = "SELECT EXISTS (SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?1)";
        Ok(conn.query_row(sql, [table], |r| r.get(0))?)
    };
    if !has("device")? {
        return Ok(vec![]);
    }
    let mut out = vec![];
    let mut devices = conn.prepare("SELECT body FROM device ORDER BY id")?;
    for body in devices.query_map([], |r| r.get::<_, String>(0))? {
        let d: Device = serde_json::from_str(&body?)?;
        out.push(HomeDeviceRecord {
            device_id: d.id,
            revoked: d.revoked,
            revoked_generation: None,
            name: None,
            ed25519_pubkey: None,
            relay_ticket_id: None,
            relays: vec![],
        });
    }
    if has("home_device_detail")? {
        let mut q =
            conn.prepare("SELECT name, ed25519_pubkey FROM home_device_detail WHERE device_id = ?1")?;
        for d in &mut out {
            if let Some((name, key)) =
                q.query_row([&d.device_id], |r| Ok((r.get(0)?, r.get(1)?))).optional()?
            {
                (d.name, d.ed25519_pubkey) = (Some(name), Some(key));
            }
        }
    }
    if has("home_relay_ticket")? {
        let mut q = conn.prepare("SELECT ticket_id FROM home_relay_ticket WHERE device_id = ?1")?;
        for d in &mut out {
            d.relay_ticket_id = q.query_row([&d.device_id], |r| r.get(0)).optional()?;
        }
    }
    if has("home_ticket_relay")? {
        let mut q = conn.prepare(
            "SELECT relay_url, confirmed_generation FROM home_ticket_relay WHERE ticket_id = ?1 ORDER BY relay_url",
        )?;
        for d in &mut out {
            let rows = q.query_map([&d.relay_ticket_id], |r| {
                let confirmed: Option<i64> = r.get(1)?;
                let url = Some(r.get(0)?).filter(|url: &String| !url.is_empty());
                Ok(TicketRelay { relay_url: url, confirmed_generation: confirmed.map(|g| g as u64) })
            })?;
            d.relays = rows.collect::<rusqlite::Result<_>>()?;
        }
    }
    if has("home_device_revocation")? {
        let mut q =
            conn.prepare("SELECT policy_generation FROM home_device_revocation WHERE device_id = ?1")?;
        for d in &mut out {
            let generation: Option<i64> = q.query_row([&d.device_id], |r| r.get(0)).optional()?;
            d.revoked_generation = generation.map(|g| g as u64);
        }
    }
    // A stopped Home that nobody has opened since is read as `ensure_device_history` would leave it.
    for d in out.iter_mut().filter(|d| d.relay_ticket_id.is_some() && d.relays.is_empty()) {
        d.relays.push(TicketRelay { relay_url: None, confirmed_generation: None });
    }
    Ok(out)
}

/// The route ticket handed to a device when it is paired.
#[derive(Debug, Clone, Copy)]
pub struct RelayTicketRecord<'a> {
    pub ticket_id: &'a str,
    pub body: &'a str,
    /// The relay it was issued for.
    pub relay_url: &'a str,
}

/// The devices of the Home in `dir` while it is stopped. Changes nothing there, and in particular
/// does not take the Home over. `None` if there is no Home.
pub fn home_device_records(dir: &Path) -> Result<Option<Vec<HomeDeviceRecord>>> {
    let file = dir.join("home.db");
    if !file.try_exists()? {
        return Ok(None);
    }
    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(file, flags)?;
    conn.busy_timeout(crate::SQLITE_BUSY_TIMEOUT)?;
    read_device_records(&conn).map(Some)
}

/// Reads the current persisted `workspace.home_id` from `dir/home.db` without opening a writer
/// or consulting restore lineage. Returns `None` if `home.db` or its `workspace` row does not exist.
pub fn home_persisted_id(dir: &Path) -> Result<Option<String>> {
    let file = dir.join("home.db");
    if !file.try_exists()? {
        return Ok(None);
    }
    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(file, flags)?;
    conn.busy_timeout(crate::SQLITE_BUSY_TIMEOUT)?;
    let has_workspace: bool = conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'workspace')",
        [],
        |r| r.get(0),
    )?;
    if !has_workspace {
        return Ok(None);
    }
    let home_id: Option<String> = conn
        .query_row("SELECT json_extract(body, '$.home_id') FROM workspace WHERE id = 1", [], |r| r.get(0))
        .optional()?;
    Ok(home_id.filter(|id| !id.is_empty()))
}

/// Target identity verified inside the `BEGIN IMMEDIATE` write transaction before a Home device
/// revocation commits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevokeTargetCheck<'a> {
    pub expected_home_id: &'a str,
    pub device_id: &'a str,
    pub expected_pubkey: Option<&'a str>,
}

/// Result of [`HomeDb::handle_revoke_checked`].
#[derive(Debug)]
pub enum CheckedRevokeOutcome {
    Applied(Decision),
    AlreadyRevoked,
    NotPaired,
    HomeIdMismatch { actual: String },
    KeyConflict,
}

impl HomeDb {
    /// `dir` holds `home.db` and `objects/`.
    pub fn open(dir: impl AsRef<Path>, durability: Durability) -> Result<Self> {
        let dir = dir.as_ref();
        std::fs::create_dir_all(dir)?;
        let conn = open_home(dir, durability)?;
        let state = load(&conn)?;
        Ok(Self {
            home_dir: dir.to_path_buf(),
            conn,
            state,
            objects: ObjectStore::open(dir.join("objects"))?,
            fault: None,
            run_gen: None,
            legacy_lease_ms: LEGACY_LEASE_MS,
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
        let mut conn = open_home(dir, durability)?;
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
        tx.execute("UPDATE effect_v2 SET state = 4, rev = rev + 1 WHERE kind = 1 AND state = 3", [])?;
        crate::effect_exec::restore_external_send_fences(&tx, &mut state)?;
        let input = if state.workspace.is_none() {
            let (ws, devices) = init_if_empty();
            Input::Init { workspace: Box::new(ws), devices }
        } else {
            Input::Restarted
        };
        let d = state.decide(&input, now);
        for c in &d.changes {
            persist(&tx, c, now)?;
        }
        // Nothing of the previous run is connected or has a valid deadline any more.
        crate::jobs::seal_previous_run(&tx, "home_restarted", now)?;
        tx.commit()?;
        d.changes.iter().for_each(|c| state.apply(c));

        Ok(Self {
            home_dir: dir.to_path_buf(),
            conn,
            state,
            objects,
            fault: None,
            run_gen: Some(next_gen),
            legacy_lease_ms: LEGACY_LEASE_MS,
        })
    }

    pub fn home_dir(&self) -> &Path {
        &self.home_dir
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
        tx.execute("INSERT OR REPLACE INTO home_runtime_meta (id, run_gen) VALUES (1, ?1)", [next as i64])?;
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

    /// Pauses or resumes dispatching new `Lease`s to queued tasks while draining for an update.
    pub fn set_dispatch_paused(&mut self, paused: bool) {
        self.state.dispatch_paused = paused;
    }

    /// From now on only tasks with a clearance are handed out, each only to runners that have
    /// what it asks for. Returns the unfinished tasks that have none, with their input, and
    /// forgets clearances of tasks that never came to be.
    pub fn uncleared_tasks(&mut self) -> Vec<Task> {
        let HomeState { clearances, live_tasks, tasks, .. } = &mut self.state;
        let all = clearances.get_or_insert_default();
        all.retain(|id, _| live_tasks.contains(id));
        let open = |id: &&String| !matches!(all.get(*id), Some(Ok(_)));
        live_tasks.iter().filter(open).filter_map(|id| tasks.get(id)).cloned().collect()
    }

    /// Records what the host found out about the input of a task.
    pub fn set_clearance(&mut self, task: &str, clearance: Clearance) {
        self.state.clearances.get_or_insert_default().insert(task.to_owned(), clearance);
    }

    /// Forgets the capabilities of a runner that is gone, so that nothing is leased to it
    /// until it reports again.
    pub fn forget_runner(&mut self, device: &str) {
        self.state.liveness.remove(device);
    }

    /// Decides, commits, then applies. The caller may send the messages and run
    /// the actions only once this returns. After any error, drop and reopen.
    pub fn handle(&mut self, input: &Input, now: Now) -> Result<Decision> {
        self.handle_inner(input, None, None, now)
    }

    /// Atomically verifies the live persisted `workspace.home_id` (not restore lineage), device
    /// presence, and `home_device_detail.ed25519_pubkey` inside the SAME `BEGIN IMMEDIATE` write
    /// transaction as the revocation decision. Performs zero writes on mismatch or absence.
    pub fn handle_revoke_checked(
        &mut self,
        check: RevokeTargetCheck<'_>,
        input: &Input,
        now: Now,
    ) -> Result<CheckedRevokeOutcome> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        let live_home_id: Option<String> = tx
            .query_row("SELECT json_extract(body, '$.home_id') FROM workspace WHERE id = 1", [], |r| r.get(0))
            .optional()?;
        let actual = live_home_id.unwrap_or_default();
        if actual != check.expected_home_id {
            return Ok(CheckedRevokeOutcome::HomeIdMismatch { actual });
        }
        let exists: Option<i64> =
            tx.query_row("SELECT 1 FROM device WHERE id = ?1", [check.device_id], |r| r.get(0)).optional()?;
        if exists.is_none() {
            return Ok(CheckedRevokeOutcome::NotPaired);
        }
        let has_detail: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'home_device_detail')",
            [],
            |r| r.get(0),
        )?;
        let live_key: Option<String> = if has_detail {
            tx.query_row(
                "SELECT ed25519_pubkey FROM home_device_detail WHERE device_id = ?1",
                [check.device_id],
                |r| r.get(0),
            )
            .optional()?
        } else {
            None
        };
        if live_key.as_deref() != check.expected_pubkey {
            return Ok(CheckedRevokeOutcome::KeyConflict);
        }
        if self.state.devices.get(check.device_id).is_some_and(|d| d.revoked) {
            return Ok(CheckedRevokeOutcome::AlreadyRevoked);
        }
        let d = self.state.decide(input, now);
        if d.changes.iter().any(|c| !matches!(c, Change::Liveness(..))) {
            for c in &d.changes {
                persist(&tx, c, now)?;
            }
            record_device_revocations(&tx, &self.state, &d.changes)?;
            tx.commit()?;
        }
        d.changes.iter().for_each(|c| self.state.apply(c));
        Ok(CheckedRevokeOutcome::Applied(d))
    }

    /// Fences a Submit before the caller consults dynamic project policy or its Git worktree.
    pub fn preflight_submit(
        &mut self,
        who: &Identity,
        frame: &v1::CommandFrame,
        session: &str,
    ) -> Result<(bool, Option<Decision>)> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        let input = || Input::Message { from: who.clone(), body: Body::Command(frame.clone()) };
        if self.state.ws().mode != HomeMode::Active {
            return Ok((false, Some(self.state.decide(&input(), Now::default()))));
        }
        let Some(device) = self.state.active_device(who) else {
            return Ok((false, Some(self.state.decide(&input(), Now::default()))));
        };
        let body: Option<String> = tx
            .query_row(
                "SELECT body FROM receipt WHERE device = ?1 AND command_id = ?2",
                params![who.device, frame.command_id],
                |row| row.get(0),
            )
            .optional()?;
        let receipt = body.as_deref().map(serde_json::from_str::<Receipt>).transpose()?;
        let cached = self.state.receipts.get(&(who.device.clone(), frame.command_id.clone()));
        if receipt.as_ref() != cached {
            return Err(StoreError::Corrupt("Submit receipt disagrees with the durable record".into()));
        }
        if receipt.is_some() {
            // Decide checks the original frame digest and the receipt's visibility using the same identity.
            return Ok((false, Some(self.state.decide(&input(), Now::default()))));
        }
        Ok((device.roles.contains(&Role::Submit) && device.access.covers(session), None))
    }

    /// Resolves session ownership from the authoritative task row on a cache miss.
    pub fn task_session(&self, task_id: &str) -> Result<Option<String>> {
        if let Some(task) = self.state.tasks.get(task_id) {
            return Ok(Some(task.session.clone()).filter(|session| !session.is_empty()));
        }
        let body: Option<String> = self
            .conn
            .query_row("SELECT body FROM task WHERE id = ?1", [task_id], |row| row.get(0))
            .optional()?;
        Ok(body
            .as_deref()
            .map(serde_json::from_str::<Task>)
            .transpose()?
            .filter(|task| task.id == task_id && !task.session.is_empty())
            .map(|task| task.session))
    }

    /// Executes `Submit` / `SubmitEnriched` inside ONE `BEGIN IMMEDIATE` transaction, atomically
    /// persisting `frozen_payload` (if provided) and `INSERT OR IGNORE INTO m3_task_meta` ONLY
    /// when `self.state.decide` actually created the new `Change::Task` (P0-4 + P1-7).
    /// Rejected submits, `ID_REUSED`, or duplicate `task_id`s NEVER overwrite existing metadata!
    pub fn handle_submit_tx(
        &mut self,
        input: &Input,
        frozen_payload: Option<(&str, &str, &[u8])>,
        initial_meta: Option<&M3TaskMeta>,
        now: Now,
    ) -> Result<Decision> {
        self.handle_inner(input, frozen_payload, initial_meta, now)
    }

    /// Backward-compatible wrapper around [`Self::handle_submit_tx`].
    pub fn handle_with_frozen_submit_input(
        &mut self,
        input: &Input,
        frozen_payload: Option<(&str, &str, &[u8])>,
        now: Now,
    ) -> Result<Decision> {
        self.handle_inner(input, frozen_payload, None, now)
    }

    fn handle_inner(
        &mut self,
        input: &Input,
        frozen_payload: Option<(&str, &str, &[u8])>,
        initial_meta: Option<&M3TaskMeta>,
        now: Now,
    ) -> Result<Decision> {
        if let Some(refusal) = self.restore_gate(input, false) {
            return Ok(refusal);
        }
        let clamped;
        let input = match input {
            // Whoever is fetching a snapshot still needs the events after it.
            Input::Compact { feed, through } => {
                let limit = crate::snapshot::compaction_limit(&self.conn, &feed.to_string(), now)?;
                clamped = Input::Compact {
                    feed: feed.clone(),
                    through: limit.map_or(*through, |l| l.min(*through)),
                };
                &clamped
            }
            other => other,
        };
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        let mut d = self.state.decide(input, now);
        let mut frozen_obj: Option<(String, u64, String, u64)> = None;
        if let Some((task_id, session, payload_bytes)) = frozen_payload {
            let task_created = d.changes.iter().any(|c| {
                matches!(c, Change::Task(t) if t.id == task_id && !self.state.tasks.contains_key(task_id))
            });
            if task_created {
                let digest = self.objects.put(payload_bytes)?;
                let feed = Feed::session(session).to_string();
                let generation = self.state.feeds.get(&feed).map_or(1, |feed| feed.generation);
                for c in &mut d.changes {
                    if let Change::Task(t) = c
                        && t.id == task_id
                        && t.input.is_empty()
                    {
                        t.input = digest.clone();
                    }
                }
                for (_, body) in &mut d.send {
                    if let Body::Lease(l) = body
                        && l.r#ref.as_ref().is_some_and(|r| r.task == task_id)
                        && l.input.is_empty()
                    {
                        l.input = digest.clone();
                    }
                }
                frozen_obj = Some((digest, payload_bytes.len() as u64, session.to_owned(), generation));
            }
        }
        // P1-7: Persist initial `m3_task_meta` ONLY when this transaction actually accepted a BRAND-NEW
        // task (`!self.state.tasks.contains_key(&meta.task_id)` AND `Change::Task` emitted)!
        let meta_to_insert: Option<&M3TaskMeta> = initial_meta.filter(|m| {
            !self.state.tasks.contains_key(&m.task_id)
                && d.changes.iter().any(|c| matches!(c, Change::Task(t) if t.id == m.task_id))
        });
        if d.changes.iter().any(|c| !matches!(c, Change::Liveness(..))) {
            if let Some((ref digest, size, ref session, generation)) = frozen_obj {
                tx.execute(
                    "INSERT OR IGNORE INTO object (digest, size) VALUES (?1, ?2)",
                    params![digest, size as i64],
                )?;
                tx.execute(
                    "INSERT INTO object_session_ref (sha256, session, generation) VALUES (?1, ?2, ?3)
                     ON CONFLICT (sha256, session) DO UPDATE SET generation = excluded.generation",
                    params![digest, session, generation as i64],
                )?;
                tx.execute(
                    "INSERT OR REPLACE INTO object_kind (digest, kind) VALUES (?1, ?2)",
                    params![digest, ObjectKind::M3TaskPayload.as_str()],
                )?;
            }
            for c in &d.changes {
                persist(&tx, c, now)?;
                // Whoever verifies a task that no longer waits for it has to stop, and until
                // that is proven it keeps occupying the runner.
                if let Change::Task(t) = c
                    && t.state != TaskState::Verifying
                    && self.state.tasks.get(&t.id).is_some_and(|prev| prev.state == TaskState::Verifying)
                {
                    crate::jobs::left_verifying(&tx, &t.id, "superseded", now)?;
                }
            }
            if let Some(meta) = meta_to_insert {
                tx.execute(
                    "INSERT OR IGNORE INTO m3_task_meta (task_id, body) VALUES (?1, ?2)",
                    params![meta.task_id, serde_json::to_string(meta)?],
                )?;
            }
            record_device_revocations(&tx, &self.state, &d.changes)?;
            match input {
                Input::Restarted => crate::jobs::seal_previous_run(&tx, "home_restarted", now)?,
                Input::Restored { .. } => {
                    crate::jobs::seal_previous_run(&tx, "restored", now)?;
                    // Always UPSERT `home_restore_origin` (including first-time restores via
                    // `HomeDb::backup` -> `HomeDb::open_restored`) so a restored Home can never
                    // lack restore provenance or a fresh `restore_instance_id`.
                    if let Some(old) = &self.state.workspace {
                        let instance = crate::util::random_id("")?;
                        tx.execute(
                            "INSERT INTO home_restore_origin
                               (id, old_home_id, old_home_epoch, old_home_sealed, restore_instance_id)
                             VALUES (1, ?1, ?2, 0, ?3)
                             ON CONFLICT (id) DO UPDATE SET
                               old_home_id = excluded.old_home_id,
                               old_home_epoch = excluded.old_home_epoch,
                               old_home_sealed = 0,
                               restore_instance_id = excluded.restore_instance_id",
                            params![old.home_id, old.epoch as i64, instance],
                        )?;
                    }
                    tx.execute("DELETE FROM home_isolation_proof", [])?;
                    crate::restore::ensure_stage(&tx)?;
                }
                _ => {}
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

    /// Unconditionally blocks legacy one-step `ConfirmIsolation` whenever Home is in a restored
    /// read-only mode (regardless of whether `home_restore_origin` or missing objects exist!).
    /// Restored Homes MUST activate via the explicit 3-phase flow:
    /// `record_isolation_proof_tx` -> `reconcile_restored_state_tx` -> `activate_restored_home_tx`.
    fn restore_gate(&self, input: &Input, _verified_confirm_tx: bool) -> Option<Decision> {
        let Input::Message { from, body: Body::Command(f) } = input else { return None };
        let in_restored_mode =
            self.state.workspace.as_ref().is_some_and(|w| w.mode == HomeMode::RestoredReadOnly)
                || self.restore_stage().ok().flatten().is_some_and(|s| s != crate::RestoreStage::Active);
        if !in_restored_mode {
            return None;
        }
        let Ok(command::Kind::ConfirmIsolation(_)) = thaw_command(&f.payload) else {
            return None;
        };
        Some(Decision {
            send: vec![(
                from.device.clone(),
                Body::Error(v1::Error {
                    code: ErrorCode::Unsupported as i32,
                    ref_id: f.command_id.clone(),
                    message: "legacy ConfirmIsolation is unsupported; use 3-phase restore (RecordIsolationProof -> ReconcileRestoredState -> ActivateRestoredHome)".into(),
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
        self.state.feeds.get(&feed_name).map(|f| f.generation).unwrap_or(1)
    }

    /// Stores an object durably and binds it to `(session, session_generation)` in `object_session_ref`.
    pub fn put_object_for_session(&mut self, bytes: &[u8], session: &str) -> Result<(String, u64)> {
        self.put_object_with_kind(bytes, session, ObjectKind::RawBlob)
    }

    /// Stores an object durably, binds it to `(session, session_generation)`, and records its
    /// explicit [`ObjectKind`] in `object_kind` for typed recursive backup closure (P1-9).
    pub fn put_object_with_kind(
        &mut self,
        bytes: &[u8],
        session: &str,
        kind: ObjectKind,
    ) -> Result<(String, u64)> {
        let digest = self.objects.put(bytes)?;
        let generation =
            self.register_object_for_session_with_kind(&digest, bytes.len() as u64, session, kind)?;
        Ok((digest, generation))
    }

    /// Registers an already-stored content-addressed object into `object` and `object_session_ref`
    /// atomically under the current writer generation (defaulting its `object_kind` to `RawBlob`
    /// unless already classified more specifically).
    pub fn register_object_for_session(&mut self, digest: &str, size: u64, session: &str) -> Result<u64> {
        self.register_object_for_session_with_kind(digest, size, session, ObjectKind::RawBlob)
    }

    /// Registers an already-stored object with an explicit [`ObjectKind`] in one transaction (P1-9).
    pub fn register_object_for_session_with_kind(
        &mut self,
        digest: &str,
        size: u64,
        session: &str,
        kind: ObjectKind,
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
        if kind == ObjectKind::RawBlob {
            tx.execute(
                "INSERT OR IGNORE INTO object_kind (digest, kind) VALUES (?1, ?2)",
                params![digest, kind.as_str()],
            )?;
        } else {
            tx.execute(
                "INSERT OR REPLACE INTO object_kind (digest, kind) VALUES (?1, ?2)",
                params![digest, kind.as_str()],
            )?;
        }
        tx.commit()?;
        Ok(generation)
    }

    /// Explicitly classifies an existing object digest in `object_kind` (P1-9).
    pub fn set_object_kind(&self, digest: &str, kind: ObjectKind) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO object_kind (digest, kind) VALUES (?1, ?2)",
            params![digest.to_ascii_lowercase(), kind.as_str()],
        )?;
        Ok(())
    }

    pub fn get_object_kind(&self, digest: &str) -> Result<ObjectKind> {
        let raw: Option<String> = self
            .conn
            .prepare_cached("SELECT kind FROM object_kind WHERE digest = ?1")?
            .query_row([digest.to_ascii_lowercase()], |r| r.get(0))
            .optional()?;
        Ok(raw.as_deref().map(ObjectKind::parse).unwrap_or(ObjectKind::RawBlob))
    }

    /// Returns the recorded generation if `(digest, session)` is bound in `object_session_ref`.
    pub fn object_session_generation(&self, digest: &str, session: &str) -> Result<Option<u64>> {
        let generation: Option<i64> = self
            .conn
            .prepare_cached("SELECT generation FROM object_session_ref WHERE sha256 = ?1 AND session = ?2")?
            .query_row(params![digest, session], |r| r.get(0))
            .optional()?;
        Ok(generation.map(|g| g as u64))
    }

    /// Returns the authoritative per-session `last_revoked_gen` map recorded for `device_id`.
    pub fn device_session_revocations(&self, device_id: &str) -> Result<BTreeMap<String, u64>> {
        Ok(self.device_session_revocations_since(device_id, 0)?.into_iter().collect())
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
        let mut st = self.conn.prepare_cached("SELECT pairing_id, body FROM pairing_session")?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Deletes a persisted pairing session record.
    pub fn delete_pairing_session(&self, pairing_id: &str) -> Result<()> {
        self.conn.execute("DELETE FROM pairing_session WHERE pairing_id = ?1", [pairing_id])?;
        Ok(())
    }

    pub fn object_refs(&self) -> Result<Vec<String>> {
        let mut st = self.conn.prepare_cached("SELECT digest FROM object ORDER BY digest")?;
        let rows = st.query_map([], |r| r.get(0))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Referenced objects across the FULL recursive closure that are absent or fail SHA-256 verification (P1-9).
    pub fn missing_objects(&self) -> Result<Vec<String>> {
        let check = crate::backup::collect_recursive_object_closure(&self.conn, &self.objects)?;
        let mut bad: BTreeSet<String> = check.missing.into_iter().collect();
        bad.extend(check.tampered);
        Ok(bad.into_iter().collect())
    }

    pub fn get_restore_origin(&self) -> Result<Option<RestoreOrigin>> {
        self.conn
            .prepare_cached(
                "SELECT old_home_id, old_home_epoch, old_home_sealed, restore_instance_id
                 FROM home_restore_origin WHERE id = 1",
            )?
            .query_row([], |r| {
                Ok(RestoreOrigin {
                    old_home_id: r.get(0)?,
                    old_home_epoch: r.get::<_, i64>(1)? as u64,
                    old_home_sealed: r.get::<_, i64>(2)? != 0,
                    restore_instance_id: r.get(3)?,
                })
            })
            .optional()
            .map_err(StoreError::from)
    }

    pub fn set_restore_origin(
        &self,
        old_home_id: &str,
        old_home_epoch: u64,
        restore_instance_id: &str,
    ) -> Result<()> {
        crate::jobs::legacy_write(self, |tx| {
            tx.execute(
                "INSERT OR REPLACE INTO home_restore_origin
                 (id, old_home_id, old_home_epoch, old_home_sealed, restore_instance_id)
                 VALUES (1, ?1, ?2, 0, ?3)",
                params![old_home_id, old_home_epoch as i64, restore_instance_id],
            )?;
            crate::restore::ensure_stage(tx)
        })
    }

    pub fn mark_old_home_sealed(&self) -> Result<()> {
        self.conn.execute("UPDATE home_restore_origin SET old_home_sealed = 1 WHERE id = 1", [])?;
        Ok(())
    }

    pub fn get_isolation_proof(&self) -> Result<Option<IsolationProofRecord>> {
        self.conn
            .prepare_cached(
                "SELECT old_home_id, old_home_epoch, proof_kind, proof_json, confirmed_at_ms
                 FROM home_isolation_proof WHERE id = 1",
            )?
            .query_row([], |r| {
                Ok(IsolationProofRecord {
                    old_home_id: r.get(0)?,
                    old_home_epoch: r.get::<_, i64>(1)? as u64,
                    proof_kind: r.get(2)?,
                    proof_json: r.get(3)?,
                    confirmed_at_ms: r.get::<_, i64>(4)? as u64,
                })
            })
            .optional()
            .map_err(StoreError::from)
    }

    /// Legacy one-step confirmation path.
    ///
    /// For any restored Home (`home_restore_origin` present), one-step activation is **disabled**
    /// (returns `ErrorCode::Unsupported` and keeps `HomeMode::RestoredReadOnly`) so restored Homes
    /// MUST complete the explicit 3-phase flow:
    /// 1. [`Self::record_isolation_proof_tx`]
    /// 2. [`Self::reconcile_restored_state_tx`]
    /// 3. [`Self::activate_restored_home_tx`]
    pub fn confirm_isolation_tx(
        &mut self,
        input: &Input,
        proof: &IsolationProofRecord,
        mark_old_sealed: bool,
        now: Now,
    ) -> Result<Decision> {
        if let Some(refusal) = self.restore_gate(input, true) {
            return Ok(refusal);
        }
        let d = self.state.decide(input, now);
        let became_active =
            d.changes.iter().any(|c| matches!(c, Change::Workspace(w) if w.mode == HomeMode::Active));
        if became_active && self.get_restore_origin()?.is_some() {
            let (device, ref_id) = match input {
                Input::Message { from, body: Body::Command(f) } => {
                    (from.device.clone(), f.command_id.clone())
                }
                _ => return Err(StoreError::Corrupt("activation without a command".into())),
            };
            return Ok(Decision {
                send: vec![(
                    device,
                    Body::Error(v1::Error {
                        code: ErrorCode::Unsupported as i32,
                        ref_id,
                        message: "legacy ConfirmIsolation is unsupported; use 3-phase restore (RecordIsolationProof -> ReconcileRestoredState -> ActivateRestoredHome)".into(),
                        ..Default::default()
                    }),
                )],
                ..Default::default()
            });
        }
        if d.changes.iter().any(|c| !matches!(c, Change::Liveness(..))) {
            let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            verify_run_gen(&tx, self.run_gen)?;
            for c in &d.changes {
                persist(&tx, c, now)?;
                // Whoever verifies a task that no longer waits for it has to stop, and until
                // that is proven it keeps occupying the runner.
                if let Change::Task(t) = c
                    && t.state != TaskState::Verifying
                    && self.state.tasks.get(&t.id).is_some_and(|prev| prev.state == TaskState::Verifying)
                {
                    crate::jobs::left_verifying(&tx, &t.id, "superseded", now)?;
                }
            }
            if became_active {
                tx.execute(
                    "INSERT OR REPLACE INTO home_isolation_proof
                     (id, old_home_id, old_home_epoch, proof_kind, proof_json, confirmed_at_ms)
                     VALUES (1, ?1, ?2, ?3, ?4, ?5)",
                    params![
                        proof.old_home_id,
                        proof.old_home_epoch as i64,
                        proof.proof_kind,
                        proof.proof_json,
                        proof.confirmed_at_ms as i64,
                    ],
                )?;
                if mark_old_sealed {
                    tx.execute("UPDATE home_restore_origin SET old_home_sealed = 1 WHERE id = 1", [])?;
                }
            }
            tx.commit()?;
        }
        d.changes.iter().for_each(|c| self.state.apply(c));
        Ok(d)
    }

    /// Atomically binds this old Home to ONE unique successor restore instance
    /// `(successor_home_id, successor_restore_instance_id)` inside a single `BEGIN IMMEDIATE`
    /// SQLite transaction (P0-2):
    /// - Re-observing the SAME successor restore instance (even if the successor restarted and
    ///   incremented its running epoch!) idempotently returns the original persisted receipt;
    /// - Observing a DIFFERENT restore instance (even if restored with the SAME `new_home_id`!)
    ///   returns `ConflictBoundOtherSuccessor` and NEVER mints a second sealed receipt!
    pub fn seal_for_successor_tx(
        &mut self,
        successor_home_id: &str,
        successor_epoch: u64,
        successor_restore_instance_id: &str,
        build_receipt: impl FnOnce(&str, u64) -> Result<String>,
        now: Now,
    ) -> Result<SealSuccessorOutcome> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;

        // 1. Check whether this old Home is already permanently bound to a successor.
        let existing: Option<(String, i64, String, String)> = tx
            .prepare_cached(
                "SELECT successor_home_id, successor_epoch, successor_restore_instance_id, receipt_json
                 FROM home_sealed_successor WHERE id = 1",
            )?
            .query_row([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .optional()?;
        if let Some((bound_id, bound_ep_i, bound_restore_id, receipt_json)) = existing {
            let bound_ep = bound_ep_i as u64;
            let same_successor = if !bound_restore_id.is_empty() || !successor_restore_instance_id.is_empty()
            {
                bound_id == successor_home_id
                    && !bound_restore_id.is_empty()
                    && bound_restore_id == successor_restore_instance_id
            } else {
                bound_id == successor_home_id && bound_ep == successor_epoch
            };
            if same_successor {
                return Ok(SealSuccessorOutcome::AlreadyBoundSameSuccessor { receipt_json });
            }
            return Ok(SealSuccessorOutcome::ConflictBoundOtherSuccessor {
                bound_home_id: bound_id,
                bound_epoch: bound_ep,
                bound_restore_instance_id: bound_restore_id,
            });
        }

        // 2. Run `ObservedHome` transition inside this same transaction.
        let d = self.state.decide(
            &Input::ObservedHome { home_id: successor_home_id.to_owned(), epoch: successor_epoch },
            now,
        );
        let ws_after = d
            .changes
            .iter()
            .find_map(|c| match c {
                Change::Workspace(w) => Some(w.clone()),
                _ => None,
            })
            .unwrap_or_else(|| self.state.ws().clone());

        if ws_after.mode != HomeMode::Sealed {
            for c in &d.changes {
                persist(&tx, c, now)?;
                // Whoever verifies a task that no longer waits for it has to stop, and until
                // that is proven it keeps occupying the runner.
                if let Change::Task(t) = c
                    && t.state != TaskState::Verifying
                    && self.state.tasks.get(&t.id).is_some_and(|prev| prev.state == TaskState::Verifying)
                {
                    crate::jobs::left_verifying(&tx, &t.id, "superseded", now)?;
                }
            }
            tx.commit()?;
            d.changes.iter().for_each(|c| self.state.apply(c));
            return Ok(SealSuccessorOutcome::NotSealed { mode: ws_after.mode, decision: d });
        }

        // 3. Home is now Sealed -> mint receipt bound to `(old_home_id, sealed_at_epoch)` and
        //    persist `home_sealed_successor` atomically in the SAME transaction!
        let old_home_id = ws_after.home_id.clone();
        let sealed_at_epoch = ws_after.epoch;
        let receipt_json = build_receipt(&old_home_id, sealed_at_epoch)?;
        for c in &d.changes {
            persist(&tx, c, now)?;
            if let Change::Task(t) = c
                && t.state != TaskState::Verifying
                && self.state.tasks.get(&t.id).is_some_and(|prev| prev.state == TaskState::Verifying)
            {
                crate::jobs::left_verifying(&tx, &t.id, "home_sealed", now)?;
            }
        }
        tx.execute(
            "INSERT INTO home_sealed_successor
             (id, old_home_id, successor_home_id, successor_epoch, successor_restore_instance_id, sealed_at_epoch, receipt_json)
             VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                old_home_id,
                successor_home_id,
                successor_epoch as i64,
                successor_restore_instance_id,
                sealed_at_epoch as i64,
                receipt_json,
            ],
        )?;
        tx.commit()?;
        d.changes.iter().for_each(|c| self.state.apply(c));
        Ok(SealSuccessorOutcome::SealedNewly { decision: d, receipt_json })
    }

    /// Atomically validates and commits an independent verification report inside ONE `BEGIN IMMEDIATE`
    /// SQLite transaction (P0-5):
    /// 1. Idempotency check against `m3_verify_receipt` (returns `AlreadyCommitted` on lost-ACK retry!).
    /// 2. Validates `m3_verification_assignment` (`assigned_verifier == verifier != executor`, exact
    ///    `attempt_id`, `rev`, `manifest_digest`).
    /// 3. For `passed == true`: requires `exit_code == 0`, non-empty `result_commit_or_patch`
    ///    matching `ArtifactManifest`, and non-empty verified `log_object` in `ObjectStore`.
    /// 4. Commits `Input::Verified` + persists `m3_verify_receipt(evidence_json)` + updates
    ///    `m3_task_meta` + deletes `m3_verification_assignment` atomically (any DB error rolls back all!).
    pub fn commit_verification_tx(
        &mut self,
        p: &CommitVerificationParams,
        now: Now,
    ) -> Result<std::result::Result<CommitVerificationOutcome, (ErrorCode, u64, String)>> {
        let manifest_digest_norm = p.manifest_digest.to_ascii_lowercase();
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;

        // 1. Idempotent receipt check for lost VerifyReportAck retries, bound to `assignment_id` (P1-4)!
        let existing_receipt: Option<(i64, String)> = tx
            .prepare_cached(
                "SELECT passed, assignment_id FROM m3_verify_receipt
                 WHERE task_id = ?1 AND attempt_id = ?2 AND verifier_device_id = ?3",
            )?
            .query_row(params![p.task_id, p.attempt_id, p.verifier_device_id], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        if let Some((prev_passed, prev_asg)) = existing_receipt {
            let asg_matches = prev_asg.is_empty() || prev_asg == p.assignment_id;
            if (prev_passed != 0) == p.passed && asg_matches {
                return Ok(Ok(CommitVerificationOutcome::AlreadyCommitted));
            }
            return Ok(Err((
                ErrorCode::VersionConflict,
                p.rev,
                "conflicting or stale-assignment duplicate verification verdict for already-committed attempt".into(),
            )));
        }

        // 2. P1-3: Strictly verify current task is STILL in `TaskState::Verifying` with exact `rev`
        //    BEFORE consulting assignment or writing any receipt/verified metadata!
        let Some(cur_task) = self.state.tasks.get(&p.task_id) else {
            return Ok(Err((
                ErrorCode::VersionConflict,
                p.rev,
                format!("task {} does not exist", p.task_id),
            )));
        };
        if cur_task.state != TaskState::Verifying || cur_task.rev != p.rev {
            return Ok(Err((
                ErrorCode::VersionConflict,
                cur_task.rev,
                format!(
                    "task {} is no longer Verifying at rev {} (current state={:?}, rev={})",
                    p.task_id, p.rev, cur_task.state, cur_task.rev
                ),
            )));
        }

        // 3. Load and validate active assignment inside the SAME transaction (incl. `assignment_id`, P1-4).
        let assign_opt: Option<VerificationAssignment> = tx
            .prepare_cached(
                "SELECT task_id, attempt_id, epoch, rev, executor_device_id, assigned_verifier_device_id,
                        verifier_pinned, manifest_digest, manifest_json, dispatched_at_ms, evidence_json, assignment_id
                 FROM m3_verification_assignment WHERE task_id = ?1",
            )?
            .query_row([&p.task_id], |r| {
                Ok(VerificationAssignment {
                    task_id: r.get(0)?,
                    attempt_id: r.get(1)?,
                    epoch: r.get::<_, i64>(2)? as u64,
                    rev: r.get::<_, i64>(3)? as u64,
                    executor_device_id: r.get(4)?,
                    assigned_verifier_device_id: r.get(5)?,
                    verifier_pinned: r.get(6)?,
                    manifest_digest: r.get(7)?,
                    manifest_json: r.get(8)?,
                    dispatched_at_ms: r.get::<_, i64>(9)? as u64,
                    evidence_json: r.get(10)?,
                    assignment_id: r.get(11)?,
                })
            })
            .optional()?;
        let Some(assign) = assign_opt else {
            return Ok(Err((
                ErrorCode::VersionConflict,
                p.rev,
                format!("no pending verification assignment for task {}", p.task_id),
            )));
        };
        if p.verifier_device_id == assign.executor_device_id {
            return Ok(Err((
                ErrorCode::PermissionDenied,
                assign.rev,
                "executor runner cannot self-verify its own attempt".into(),
            )));
        }
        if assign.assigned_verifier_device_id.as_deref() != Some(p.verifier_device_id.as_str()) {
            return Ok(Err((
                ErrorCode::PermissionDenied,
                assign.rev,
                format!(
                    "device {} is not the assigned verifier for task {}",
                    p.verifier_device_id, p.task_id
                ),
            )));
        }
        if assign.rev != p.rev
            || assign.attempt_id != p.attempt_id
            || assign.manifest_digest != manifest_digest_norm
            || assign.assignment_id.is_empty()
            || assign.assignment_id != p.assignment_id
        {
            return Ok(Err((
                ErrorCode::VersionConflict,
                assign.rev,
                "verification report (attempt_id/rev/assignment_id/manifest_digest) does not match active assignment"
                    .into(),
            )));
        }

        // 3. Enforce mandatory non-empty evidence binding for passed reports!
        if p.passed {
            if p.exit_code != 0 {
                return Ok(Err((
                    ErrorCode::InvalidMessage,
                    assign.rev,
                    "passed verification report must have exit_code == 0".into(),
                )));
            }
            if p.result_commit_or_patch.trim().is_empty() {
                return Ok(Err((
                    ErrorCode::InvalidMessage,
                    assign.rev,
                    "passed verification report must include non-empty result_commit_or_patch".into(),
                )));
            }
            let Some(ref log_sha) = p.log_object else {
                return Ok(Err((
                    ErrorCode::InvalidMessage,
                    assign.rev,
                    "passed verification report must include non-empty log_object digest".into(),
                )));
            };
            if !is_sha256_hex_str(log_sha) || self.objects.get(log_sha).is_err() {
                return Ok(Err((
                    ErrorCode::InvalidMessage,
                    assign.rev,
                    "verification report log_object missing or corrupt in ObjectStore".into(),
                )));
            }
            let mv: serde_json::Value = serde_json::from_str(&assign.manifest_json)?;
            let expected_commit = mv.get("result_commit_or_patch").and_then(|x| x.as_str()).unwrap_or("");
            if expected_commit.is_empty() || expected_commit != p.result_commit_or_patch {
                return Ok(Err((
                    ErrorCode::VersionConflict,
                    assign.rev,
                    "verification report result_commit_or_patch does not match ArtifactManifest".into(),
                )));
            }
        }

        // 4. Decide `Input::Verified` and persist ALL changes + receipt + task meta atomically!
        let d = self
            .state
            .decide(&Input::Verified { task: p.task_id.clone(), rev: p.rev, passed: p.passed }, now);
        let transitioned = d.changes.iter().any(|c| {
            matches!(
                c,
                Change::Task(t) if t.id == p.task_id && t.state != TaskState::Verifying
            )
        });
        if !transitioned {
            return Ok(Err((
                ErrorCode::VersionConflict,
                cur_task.rev,
                format!("Input::Verified did not transition task {} out of Verifying", p.task_id),
            )));
        }
        for c in &d.changes {
            persist(&tx, c, now)?;
        }

        let evidence_json = serde_json::to_string(&serde_json::json!({
            "verifier": p.verifier_device_id,
            "task_id": p.task_id,
            "attempt_id": p.attempt_id,
            "rev": p.rev,
            "assignment_id": p.assignment_id,
            "manifest_digest": manifest_digest_norm,
            "result_commit_or_patch": p.result_commit_or_patch,
            "exit_code": p.exit_code,
            "log_object": p.log_object,
            "summary": p.summary,
            "passed": p.passed,
            "committed_at_ms": now.wall_ms,
        }))?;
        tx.execute(
            "INSERT INTO m3_verify_receipt
             (task_id, attempt_id, verifier_device_id, passed, evidence_json, committed_at_ms, assignment_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                p.task_id,
                p.attempt_id,
                p.verifier_device_id,
                if p.passed { 1i64 } else { 0i64 },
                evidence_json,
                now.wall_ms as i64,
                p.assignment_id,
            ],
        )?;
        // Its verifier has reported, so nothing of this assignment runs any more.
        crate::jobs::clear_legacy(&tx, &p.task_id)?;
        crate::jobs::left_verifying(&tx, &p.task_id, "verified_elsewhere", now)?;

        let existing_meta: Option<String> = tx
            .prepare_cached("SELECT body FROM m3_task_meta WHERE task_id = ?1")?
            .query_row([&p.task_id], |r| r.get(0))
            .optional()?;
        let mut meta = match existing_meta {
            Some(raw) => serde_json::from_str::<M3TaskMeta>(&raw)?,
            None => M3TaskMeta {
                task_id: p.task_id.clone(),
                engine: "codex".into(),
                assigned_runner: Some(assign.executor_device_id.clone()),
                verifier_runner: None,
                routing_reason: String::new(),
                artifact_manifest_json: Some(assign.manifest_json.clone()),
                verification_status: "verifying".into(),
                created_at_ms: now.wall_ms,
            },
        };
        meta.verifier_runner = Some(p.verifier_device_id.clone());
        meta.verification_status = if p.passed { "verified".into() } else { "failed".into() };
        tx.execute(
            "INSERT OR REPLACE INTO m3_task_meta (task_id, body) VALUES (?1, ?2)",
            params![meta.task_id, serde_json::to_string(&meta)?],
        )?;

        tx.commit()?;
        d.changes.iter().for_each(|c| self.state.apply(c));
        Ok(Ok(CommitVerificationOutcome::Committed(d)))
    }

    /// Reads a committed verification receipt `(passed, evidence_json)` for audit & testing (P0-5).
    pub fn get_verify_receipt(
        &self,
        task_id: &str,
        attempt_id: &str,
        verifier_device_id: &str,
    ) -> Result<Option<(bool, String)>> {
        self.conn
            .prepare_cached(
                "SELECT passed, evidence_json FROM m3_verify_receipt
                 WHERE task_id = ?1 AND attempt_id = ?2 AND verifier_device_id = ?3",
            )?
            .query_row(params![task_id, attempt_id, verifier_device_id], |r| {
                Ok((r.get::<_, i64>(0)? != 0, r.get::<_, String>(1)?))
            })
            .optional()
            .map_err(StoreError::from)
    }

    pub fn upsert_verification_assignment(&self, a: &VerificationAssignment) -> Result<()> {
        crate::jobs::legacy_write(self, |tx| {
            if self
                .get_verification_assignment(&a.task_id)?
                .is_some_and(|old| old.assignment_id != a.assignment_id)
            {
                crate::jobs::seal_legacy(tx, &a.task_id, "replaced", crate::util::wall_ms())?;
            }
            tx.execute(
                "INSERT OR REPLACE INTO m3_verification_assignment
             (task_id, attempt_id, epoch, rev, executor_device_id, assigned_verifier_device_id,
              verifier_pinned, manifest_digest, manifest_json, dispatched_at_ms, evidence_json, assignment_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    a.task_id,
                    a.attempt_id,
                    a.epoch as i64,
                    a.rev as i64,
                    a.executor_device_id,
                    a.assigned_verifier_device_id,
                    a.verifier_pinned,
                    a.manifest_digest,
                    a.manifest_json,
                    a.dispatched_at_ms as i64,
                    a.evidence_json,
                    a.assignment_id,
                ],
            )?;
            Ok(())
        })
    }

    pub fn assign_verifier(
        &self,
        task_id: &str,
        verifier_device_id: &str,
        assignment_id: &str,
        dispatched_at_ms: u64,
    ) -> Result<()> {
        crate::jobs::legacy_write(self, |tx| {
            let same =
                self.get_verification_assignment(task_id)?.is_some_and(|a| a.assignment_id == assignment_id);
            if !same {
                crate::jobs::seal_legacy(tx, task_id, "replaced", crate::util::wall_ms())?;
            }
            tx.execute(
                "UPDATE m3_verification_assignment
                 SET assigned_verifier_device_id = ?2, assignment_id = ?3, dispatched_at_ms = ?4
                 WHERE task_id = ?1",
                params![task_id, verifier_device_id, assignment_id, dispatched_at_ms as i64],
            )?;
            Ok(())
        })
    }

    /// Takes the assignment back. What its verifier may still be running keeps its record in
    /// [`Self::unproven_stops`].
    pub fn reset_verifier_assignment(&self, task_id: &str) -> Result<()> {
        crate::jobs::legacy_write(self, |tx| {
            crate::jobs::seal_legacy(tx, task_id, "reset", crate::util::wall_ms())?;
            crate::jobs::clear_legacy(tx, task_id)
        })
    }

    /// How long an assignment of [`Self::assign_verifier`] can be renewed after its last renewal.
    /// Hosts that reset assignments sooner should set the same limit here.
    pub fn set_verifier_lease_ms(&mut self, lease_ms: u64) {
        self.legacy_lease_ms = lease_ms;
    }

    /// Renews the active verification assignment lease timestamp ONLY when the task is STILL
    /// `TaskState::Verifying` at exact `rev` AND ALL of `(task_id, attempt_id, rev,
    /// verifier_device_id, assignment_id)` match the live assignment (P1-3, P1-5, R8 P1).
    ///
    /// Checks and writes in one transaction. An assignment at or past its deadline is over: it is
    /// taken back here, not at the next tick, and the answer is `AssignmentStale`.
    pub fn renew_verifier_assignment(
        &self,
        task_id: &str,
        attempt_id: &str,
        rev: u64,
        verifier_device_id: &str,
        assignment_id: &str,
        now_mono_ms: u64,
    ) -> Result<VerifyRenewOutcome> {
        if assignment_id.is_empty() {
            return Ok(VerifyRenewOutcome::InvalidRequest);
        }
        let Some(task) = self.state.tasks.get(task_id) else {
            return Ok(VerifyRenewOutcome::AssignmentStale);
        };
        if task.state != TaskState::Verifying {
            return Ok(VerifyRenewOutcome::AssignmentStale);
        }
        let tx = crate::util::immediate(&self.conn)?;
        verify_run_gen(&tx, self.run_gen)?;
        let Some(assign) = self.get_verification_assignment(task_id)? else {
            return Ok(VerifyRenewOutcome::AssignmentStale);
        };
        if assign.assigned_verifier_device_id.as_deref() != Some(verifier_device_id)
            || assign.assignment_id != assignment_id
        {
            return Ok(VerifyRenewOutcome::AssignmentStale);
        }
        // Live `(task_id, verifier_device_id, assignment_id)` on a `Verifying` task: if only
        // `rev` or `attempt_id` disagrees, reject this frame as `InvalidRequest` without cancelling!
        if task.rev != rev || assign.rev != rev || assign.attempt_id != attempt_id {
            return Ok(VerifyRenewOutcome::InvalidRequest);
        }
        if now_mono_ms >= assign.dispatched_at_ms.saturating_add(self.legacy_lease_ms) {
            crate::jobs::seal_legacy(&tx, task_id, "expired", crate::util::wall_ms())?;
            crate::jobs::clear_legacy(&tx, task_id)?;
            tx.commit()?;
            return Ok(VerifyRenewOutcome::AssignmentStale);
        }
        let updated = tx.execute(
            "UPDATE m3_verification_assignment
             SET dispatched_at_ms = ?6
             WHERE task_id = ?1
               AND attempt_id = ?2
               AND rev = ?3
               AND assigned_verifier_device_id = ?4
               AND assignment_id = ?5",
            params![task_id, attempt_id, rev as i64, verifier_device_id, assignment_id, now_mono_ms as i64,],
        )?;
        tx.commit()?;
        if updated > 0 { Ok(VerifyRenewOutcome::Renewed) } else { Ok(VerifyRenewOutcome::AssignmentStale) }
    }

    pub fn get_verification_assignment(&self, task_id: &str) -> Result<Option<VerificationAssignment>> {
        self.conn
            .prepare_cached(
                "SELECT task_id, attempt_id, epoch, rev, executor_device_id, assigned_verifier_device_id,
                        verifier_pinned, manifest_digest, manifest_json, dispatched_at_ms, evidence_json, assignment_id
                 FROM m3_verification_assignment WHERE task_id = ?1",
            )?
            .query_row([task_id], |r| {
                Ok(VerificationAssignment {
                    task_id: r.get(0)?,
                    attempt_id: r.get(1)?,
                    epoch: r.get::<_, i64>(2)? as u64,
                    rev: r.get::<_, i64>(3)? as u64,
                    executor_device_id: r.get(4)?,
                    assigned_verifier_device_id: r.get(5)?,
                    verifier_pinned: r.get(6)?,
                    manifest_digest: r.get(7)?,
                    manifest_json: r.get(8)?,
                    dispatched_at_ms: r.get::<_, i64>(9)? as u64,
                    evidence_json: r.get(10)?,
                    assignment_id: r.get(11)?,
                })
            })
            .optional()
            .map_err(StoreError::from)
    }

    pub fn list_verification_assignments(&self) -> Result<Vec<VerificationAssignment>> {
        let mut st = self.conn.prepare_cached(
            "SELECT task_id, attempt_id, epoch, rev, executor_device_id, assigned_verifier_device_id,
                    verifier_pinned, manifest_digest, manifest_json, dispatched_at_ms, evidence_json, assignment_id
             FROM m3_verification_assignment ORDER BY task_id",
        )?;
        let rows = st.query_map([], |r| {
            Ok(VerificationAssignment {
                task_id: r.get(0)?,
                attempt_id: r.get(1)?,
                epoch: r.get::<_, i64>(2)? as u64,
                rev: r.get::<_, i64>(3)? as u64,
                executor_device_id: r.get(4)?,
                assigned_verifier_device_id: r.get(5)?,
                verifier_pinned: r.get(6)?,
                manifest_digest: r.get(7)?,
                manifest_json: r.get(8)?,
                dispatched_at_ms: r.get::<_, i64>(9)? as u64,
                evidence_json: r.get(10)?,
                assignment_id: r.get(11)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn delete_verification_assignment(&self, task_id: &str) -> Result<()> {
        crate::jobs::legacy_write(self, |tx| {
            crate::jobs::seal_legacy(tx, task_id, "deleted", crate::util::wall_ms())?;
            tx.execute("DELETE FROM m3_verification_assignment WHERE task_id = ?1", [task_id])?;
            Ok(())
        })
    }

    /// Takes an online consistent SQLite snapshot of `home.db` into `dest_file` using `rusqlite::backup`.
    pub fn snapshot_sqlite_to(&self, dest_file: impl AsRef<Path>) -> Result<()> {
        self.conn.backup("main", dest_file.as_ref(), None::<fn(rusqlite::backup::Progress)>)?;
        Ok(())
    }

    pub fn put_m3_task_meta(&self, meta: &M3TaskMeta) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO m3_task_meta (task_id, body) VALUES (?1, ?2)",
            params![meta.task_id, serde_json::to_string(meta)?],
        )?;
        Ok(())
    }

    pub fn get_m3_task_meta(&self, task_id: &str) -> Result<Option<M3TaskMeta>> {
        let raw: Option<String> = self
            .conn
            .prepare_cached("SELECT body FROM m3_task_meta WHERE task_id = ?1")?
            .query_row([task_id], |r| r.get(0))
            .optional()?;
        raw.map(|s| serde_json::from_str(&s)).transpose().map_err(StoreError::from)
    }

    pub fn list_m3_task_meta(&self) -> Result<Vec<M3TaskMeta>> {
        let mut st = self.conn.prepare_cached("SELECT body FROM m3_task_meta ORDER BY task_id")?;
        let rows = st.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?)?);
        }
        Ok(out)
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
        // Before the database is touched, which stays the Home it was.
        crate::check_home_id(home_id)?;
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

    /// Searches shared memories via FTS5 (which runs with `secure-delete` enabled).
    /// Excludes tombstoned rows and any scope isolated due to missing post-backup deletion watermarks.
    pub fn search_memory(&self, words: &str, limit: usize) -> Result<Vec<String>> {
        crate::fts::search_home_live(&self.conn, words, limit)
    }

    /// Rebuilds and optimizes the FTS5 index over live, non-isolated shared memories with
    /// `secure-delete` enabled.
    pub fn rebuild_memory_index(&mut self) -> Result<()> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        crate::fts::rebuild_home_live(&tx)?;
        tx.commit()?;
        Ok(())
    }

    /// Returns whether a shared memory scope is currently isolated (e.g. missing deletion watermark after restore).
    pub fn is_memory_scope_isolated(&self, scope_kind: &str, scope_id: &str) -> Result<bool> {
        Ok(self
            .conn
            .prepare_cached("SELECT 1 FROM isolated_memory_scope WHERE scope_kind = ?1 AND scope_id = ?2")?
            .exists([scope_kind, scope_id])?)
    }

    /// Lists live, non-isolated shared memories for model injection in `(scope_kind, scope_id)`.
    /// Returns empty when the scope is isolated.
    pub fn list_injectable_shared_memories(
        &self,
        scope_kind: &str,
        scope_id: &str,
    ) -> Result<Vec<(String, String)>> {
        if self.is_memory_scope_isolated(scope_kind, scope_id)? {
            return Ok(vec![]);
        }
        let mut st = self.conn.prepare_cached(
            "SELECT m.memory_id, m.body FROM memory m
             WHERE m.scope_kind = ?1 AND m.scope_id = ?2 AND m.tombstoned = 0 AND m.isolated = 0
               AND NOT EXISTS (
                 SELECT 1 FROM isolated_memory_scope s
                 WHERE s.scope_kind = m.scope_kind AND s.scope_id = m.scope_id
               )
             ORDER BY m.memory_id",
        )?;
        let rows = st.query_map([scope_kind, scope_id], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Lists shared memory proposals in `(scope_kind, scope_id)`.
    /// Returns empty when the scope is isolated due to a missing post-backup deletion watermark.
    pub fn list_shared_proposals(&self, scope_kind: &str, scope_id: &str) -> Result<Vec<(String, String)>> {
        if self.is_memory_scope_isolated(scope_kind, scope_id)? {
            return Ok(vec![]);
        }
        let mut st = self.conn.prepare_cached(
            "SELECT p.proposal_id, p.body FROM memory_proposal p
             WHERE p.scope_kind = ?1 AND p.scope_id = ?2
               AND NOT EXISTS (
                 SELECT 1 FROM isolated_memory_scope s
                 WHERE s.scope_kind = p.scope_kind AND s.scope_id = p.scope_id
               )
             ORDER BY p.proposal_id",
        )?;
        let rows = st.query_map([scope_kind, scope_id], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Explicitly clears an isolated memory scope after verifying its post-backup deletion watermark,
    /// re-indexing its live rows into `memory_fts`.
    pub fn clear_isolated_memory_scope(
        &mut self,
        scope_kind: &str,
        scope_id: &str,
        deletion_watermark: u64,
        operator: &str,
        now: Now,
    ) -> Result<()> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        tx.execute(
            "INSERT INTO memory_scope_state (scope_kind, scope_id, deletion_watermark, revision)
             VALUES (?1, ?2, ?3, 1)
             ON CONFLICT (scope_kind, scope_id) DO UPDATE SET
               deletion_watermark = max(memory_scope_state.deletion_watermark, excluded.deletion_watermark),
               revision = memory_scope_state.revision + 1",
            params![scope_kind, scope_id, deletion_watermark as i64],
        )?;
        tx.execute(
            "DELETE FROM isolated_memory_scope WHERE scope_kind = ?1 AND scope_id = ?2",
            [scope_kind, scope_id],
        )?;
        tx.execute(
            "UPDATE memory SET isolated = 0 WHERE scope_kind = ?1 AND scope_id = ?2",
            [scope_kind, scope_id],
        )?;
        crate::fts::rebuild_home_live(&tx)?;
        crate::jobs::audit(
            &tx,
            now,
            operator,
            "clear_isolated_memory_scope",
            &format!("{scope_kind}:{scope_id}"),
            true,
            &format!("deletion_watermark={deletion_watermark}"),
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Tombstones a shared memory, clears its FTS5 entry (under `secure-delete`), advances the
    /// scope deletion watermark, and truncates the WAL.
    pub fn erase_shared_memory(&mut self, memory_id: &str) -> Result<bool> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        crate::restore::erase_memory(&tx, memory_id)?;
        tx.commit()?;
        self.scrub()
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
        self.approve_pairing_with_relay_tx(pairing_id, now, None, None, plan)
    }

    #[allow(clippy::type_complexity)]
    pub fn approve_pairing_with_relay_tx<R>(
        &mut self,
        pairing_id: &str,
        now: Now,
        relay_record: Option<RelayTicketRecord<'_>>,
        detail: Option<(&str, &str)>,
        plan: impl FnOnce(
            &str,
            &[(String, String)],
        ) -> std::result::Result<(String, Device, Vec<(String, String)>, R), StoreError>,
    ) -> Result<R> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        if self.state.ws().mode != v1::HomeMode::Active {
            return Err(StoreError::Corrupt("only an active Home can approve pairing".into()));
        }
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
            return Err(StoreError::Corrupt("invite already consumed or expired".into()));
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
        if let Some((name, ed25519_pubkey)) = detail {
            tx.execute(
                "INSERT OR REPLACE INTO home_device_detail VALUES (?1, ?2, ?3)",
                params![device.id, name, ed25519_pubkey],
            )?;
        }
        if let Some(r) = relay_record {
            let home = &self.state.ws().home_id;
            tx.execute(
                "INSERT INTO home_relay_ticket VALUES (?1, ?2, ?3, ?4)",
                params![home, r.ticket_id, device.id, r.body],
            )?;
            tx.execute(
                "INSERT INTO home_ticket_relay VALUES (?1, ?2, ?3, NULL)",
                params![home, r.ticket_id, r.relay_url],
            )?;
        }
        tx.commit()?;
        d.changes.iter().for_each(|c| self.state.apply(c));
        Ok(out)
    }

    pub fn initialize_relay_state(&mut self) -> Result<()> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        let home = &self.state.ws().home_id;
        tx.execute("INSERT OR IGNORE INTO home_relay_state (home_id) VALUES (?1)", [home])?;
        tx.commit()?;
        Ok(())
    }

    pub fn next_relay_sync_seq(&mut self) -> Result<u64> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        let sequence: i64 = tx.query_row(
            "UPDATE home_relay_state SET sync_seq = sync_seq + 1 WHERE home_id = ?1 RETURNING sync_seq",
            [&self.state.ws().home_id],
            |row| row.get(0),
        )?;
        tx.commit()?;
        Ok(sequence as u64)
    }

    pub fn check_relay_writer(&mut self) -> Result<()> {
        let tx = self.conn.transaction()?;
        verify_run_gen(&tx, self.run_gen)?;
        Ok(())
    }

    pub fn save_pairing_relay_ticket(&mut self, ticket: &str, body: &str) -> Result<()> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        if self.state.ws().mode != v1::HomeMode::Active {
            return Err(StoreError::Corrupt("only an active Home can issue relay tickets".into()));
        }
        tx.execute(
            "INSERT INTO home_relay_ticket VALUES (?1, ?2, NULL, ?3)",
            params![self.state.ws().home_id, ticket, body],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Writes down that `relay_url` is about to be told of all tickets that are not revoked.
    pub fn offer_tickets_to_relay(&mut self, relay_url: &str) -> Result<()> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        let home = &self.state.ws().home_id;
        let tickets: Vec<(String, String)> = tx
            .prepare_cached(
                "SELECT ticket_id, device_id FROM home_relay_ticket WHERE home_id = ?1 AND device_id IS NOT NULL",
            )?
            .query_map([home], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        for (ticket, device) in tickets {
            if self.state.devices.get(&device).is_some_and(|d| !d.revoked) {
                tx.execute(
                    "INSERT OR IGNORE INTO home_ticket_relay VALUES (?1, ?2, ?3, NULL)",
                    params![home, ticket, relay_url],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Writes down that `relay_url` applied the snapshot of `generation`, in which `revoked` were
    /// revoked. Says nothing about any other relay.
    pub fn relay_confirmed_revoked(
        &mut self,
        relay_url: &str,
        revoked: &[String],
        generation: u64,
    ) -> Result<()> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        for ticket in revoked {
            tx.execute(
                "UPDATE home_ticket_relay SET confirmed_generation = ?4
                 WHERE home_id = ?1 AND ticket_id = ?2 AND relay_url = ?3
                   AND (confirmed_generation IS NULL OR confirmed_generation <
                        (SELECT r.policy_generation FROM home_device_revocation r
                         JOIN home_relay_ticket t ON t.device_id = r.device_id
                         WHERE t.home_id = ?1 AND t.ticket_id = ?2))",
                params![self.state.ws().home_id, ticket, relay_url, generation as i64],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Everything recorded about the devices of this Home.
    pub fn device_records(&self) -> Result<Vec<HomeDeviceRecord>> {
        read_device_records(&self.conn)
    }

    pub fn relay_ticket_snapshot(&self) -> Result<(Vec<String>, Vec<String>)> {
        let mut statement = self.conn.prepare_cached(
            "SELECT ticket_id, device_id, body FROM home_relay_ticket WHERE home_id = ?1 ORDER BY ticket_id",
        )?;
        let rows = statement.query_map([&self.state.ws().home_id], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?, row.get::<_, String>(2)?))
        })?;
        let mut revoked = Vec::new();
        let mut active = Vec::new();
        for row in rows {
            let (ticket, device, body) = row?;
            if device.as_ref().is_some_and(|device| self.state.devices.get(device).is_none_or(|d| d.revoked))
            {
                revoked.push(ticket);
            } else {
                active.push(body);
            }
        }
        Ok((revoked, active))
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
        let raw = existing.ok_or_else(|| StoreError::Corrupt(format!("pairing {pairing_id} not found")))?;
        let (invite_id, next_body, out) = plan(&raw)?;
        let inv_state: Option<(Option<i64>, i64)> = tx
            .prepare_cached("SELECT consumed_at_ms, expires_at_ms FROM pairing_invite WHERE invite_id = ?1")?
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
                        kind: prior_effect.as_ref().map(|e| e.kind.clone()).unwrap_or_default(),
                        target: prior_effect.as_ref().map(|e| e.target.clone()).unwrap_or_default(),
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

pub(crate) fn record_device_revocations(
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
                let mut kept: Vec<String> = new_set.iter().filter(|s| !s.is_empty()).cloned().collect();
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

pub(crate) fn register_object(tx: &Connection, digest: &str, size: u64, kind: ObjectKind) -> Result<()> {
    tx.prepare_cached("INSERT OR IGNORE INTO object (digest, size) VALUES (?1, ?2)")?
        .execute(params![digest, size as i64])?;
    tx.prepare_cached(
        "INSERT INTO object_kind (digest, kind) VALUES (?1, ?2)
         ON CONFLICT (digest) DO UPDATE SET kind = excluded.kind WHERE kind = 'raw_blob'",
    )?
    .execute([digest, kind.as_str()])?;
    Ok(())
}

pub(crate) fn persist(tx: &Transaction<'_>, c: &Change, now: Now) -> Result<()> {
    match c {
        Change::Workspace(w) => {
            tx.prepare_cached("INSERT OR REPLACE INTO workspace (id, body) VALUES (1, ?1)")?
                .execute([json(w)?])?;
        }
        Change::Device(d) => {
            tx.prepare_cached("INSERT OR REPLACE INTO device (id, body) VALUES (?1, ?2)")?
                .execute(params![d.id, json(d)?])?;
            if d.revoked {
                // The workspace comes before the devices of a decision, so this is its generation.
                tx.prepare_cached(
                    "INSERT OR IGNORE INTO home_device_revocation (device_id, policy_generation)
                     SELECT ?1, json_extract(body, '$.policy_generation') FROM workspace WHERE id = 1",
                )?
                .execute([&d.id])?;
            }
        }
        Change::Task(t) => {
            // Jobs and graphs refer to the row, so it is updated in place.
            tx.prepare_cached(
                "INSERT INTO task (id, rev, state, body) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (id) DO UPDATE SET rev = excluded.rev, state = excluded.state, body = excluded.body",
            )?
            .execute(params![t.id, t.rev as i64, t.state as i32, json(t)?])?;
            if is_sha256_hex_str(&t.input) {
                tx.prepare_cached("INSERT OR IGNORE INTO object_kind (digest, kind) VALUES (?1, ?2)")?
                    .execute(params![t.input.to_ascii_lowercase(), ObjectKind::M3TaskPayload.as_str()])?;
            }
            if is_sha256_hex_str(&t.manifest) {
                tx.prepare_cached("INSERT OR REPLACE INTO object_kind (digest, kind) VALUES (?1, ?2)")?
                    .execute(params![
                        t.manifest.to_ascii_lowercase(),
                        ObjectKind::ArtifactManifest.as_str()
                    ])?;
            }
            if is_terminal(t.state) {
                tx.prepare_cached("DELETE FROM input WHERE task = ?1")?.execute([&t.id])?;
            }
        }
        Change::Attempt(a) => {
            tx.prepare_cached("INSERT OR REPLACE INTO attempt (id, task, body) VALUES (?1, ?2, ?3)")?
                .execute(params![a.id, a.task, json(a)?])?;
            if is_sha256_hex_str(&a.manifest) {
                tx.prepare_cached("INSERT OR REPLACE INTO object_kind (digest, kind) VALUES (?1, ?2)")?
                    .execute(params![
                        a.manifest.to_ascii_lowercase(),
                        ObjectKind::ArtifactManifest.as_str()
                    ])?;
            }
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
            let session: Option<String> = tx
                .prepare_cached("SELECT session FROM block WHERE block_id = ?1")?
                .query_row([block], |r| r.get(0))
                .optional()?;
            if let Some(s) = session {
                crate::snapshot::drop_for_feed(tx, &Feed::session(s).to_string())?;
            }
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
            if is_sha256_hex_str(manifest) {
                tx.prepare_cached("INSERT OR REPLACE INTO object_kind (digest, kind) VALUES (?1, ?2)")?
                    .execute(params![manifest.to_ascii_lowercase(), ObjectKind::ArtifactManifest.as_str()])?;
            }
        }
        Change::Liveness(..) => {}
    }
    Ok(())
}

pub(crate) fn load(conn: &Connection) -> Result<HomeState> {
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
    crate::jobs::load_host_bindings(conn, &mut s)?;
    Ok(s)
}
